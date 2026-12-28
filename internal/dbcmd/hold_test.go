package dbcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/store"
)

// D110 revised 2026-12-28: a provider that answers provider.ErrHoldFromSeed
// -- its feed is not there, and the operator asked for the seed's data to be
// held in that case -- does not abort the build. Driven through Update and
// Push, the callers, for the reason carryforward_test.go gives.
//
// "Held-A" and "Held-B" collide with no package name or advisory id here.

// goneProvider is a provider whose feed is not found. emitFirst is what it
// emits before saying so, which a real one never does: Photon emits only
// after every file was read.
type goneProvider struct {
	name      string
	emitFirst []advisory.Advisory
	err       error
}

func (g goneProvider) Name() string { return g.name }

func (g goneProvider) Fetch(_ context.Context, emit func(advisory.Advisory) error) (store.Provenance, error) {
	for _, a := range g.emitFirst {
		if err := emit(a); err != nil {
			return store.Provenance{}, err
		}
	}
	return store.Provenance{}, g.err
}

func heldErr() error {
	return fmt.Errorf("gone: fetch https://example.invalid/feed.json: 404 Not Found: %w", provider.ErrHoldFromSeed)
}

func nineGo() []advisory.Advisory {
	var out []advisory.Advisory
	for i := 1; i <= 9; i++ {
		out = append(out, adv(fmt.Sprintf("OSV-GO-%d", i), affects("Go", "alpha")))
	}
	return out
}

// holdSeed is the published database: osv covering Go, and "gone" covering
// two keys with three records.
func holdSeed(t *testing.T) string {
	t.Helper()
	return carrySeed(t, map[string]store.Provenance{
		"osv":  {Ecosystems: []string{"Go"}, DataAsOf: seedFreezeTime.AddDate(0, 0, 5)},
		"gone": {Source: "https://example.invalid/feed.json", Ecosystems: []string{"Held-A", "Held-B"}, DataAsOf: seedFreezeTime, Records: 3},
	}, append(nineGo(),
		adv("GONE-1", affects("Held-A", "delta")),
		adv("GONE-2", affects("Held-A", "delta"), affects("Held-B", "epsilon")),
		adv("GONE-3", affects("Held-B", "epsilon")),
	)...)
}

func osvNine() fakeProvider {
	return fakeProvider{name: "osv", covers: []string{"Go"}, advs: nineGo()}
}

func TestHold_FeedNotFoundHoldsTheSeedsKeysAndPublishes(t *testing.T) {
	seedPath := holdSeed(t)
	dst, code, logs := build(t, seedPath, osvNine(), goneProvider{name: "gone", err: heldErr()})
	if code != 0 {
		t.Fatalf("Update = %d, want 0 (held from seed):\n%s", code, logs)
	}
	db, m := openOut(t, dst)

	if got := lookupIDs(t, db, "Held-A", "delta"); !slices.Equal(got, []string{"GONE-1", "GONE-2"}) {
		t.Errorf("Lookup(Held-A, delta) = %v, want [GONE-1 GONE-2] held from the seed", got)
	}
	if got := lookupIDs(t, db, "Held-B", "epsilon"); !slices.Equal(got, []string{"GONE-2", "GONE-3"}) {
		t.Errorf("Lookup(Held-B, epsilon) = %v, want [GONE-2 GONE-3] held from the seed", got)
	}
	p, ok := m.Providers["gone"]
	if !ok {
		t.Fatalf("Providers has no entry for gone: %+v", m.Providers)
	}
	if !slices.Equal(p.Ecosystems, []string{"Held-A", "Held-B"}) {
		t.Errorf("gone.Ecosystems = %v, want both held keys still declared", p.Ecosystems)
	}
	for _, key := range []string{"Held-A", "Held-B"} {
		if got := p.Frozen[key]; !got.Equal(seedFreezeTime) {
			t.Errorf("Frozen[%s] = %v, want the seed's data date %v", key, got, seedFreezeTime)
		}
		b := p.FrozenBasis[key]
		if !b.Uncertain || !strings.Contains(b.Reason, "feed was not found") {
			t.Errorf("FrozenBasis[%s] = %+v, want an uncertain basis saying the feed was not found", key, b)
		}
	}
	if !p.DataAsOf.Equal(seedFreezeTime) {
		t.Errorf("gone.DataAsOf = %v, want the seed's %v: nothing was fetched tonight (D12)", p.DataAsOf, seedFreezeTime)
	}
	// The line an operator and the workflow's annotation both read.
	const said = "warning: gone: feed not found; holding the seed's 2 key(s) frozen instead of failing the build"
	if !strings.Contains(logs, said) {
		t.Errorf("stderr does not say %q:\n%s", said, logs)
	}
	if !strings.Contains(logs, "(not found upstream; held from seed)") {
		t.Errorf("the timing table does not mark the held provider:\n%s", logs)
	}

	// The publish guard accepts it: nothing the published artifact covers
	// was lost.
	ref := liveRegistry(t)
	var out, errOut bytes.Buffer
	if code := Push(context.Background(), seedPath, ref, false, &out, &errOut); code != 0 {
		t.Fatalf("Push(seed) = %d, want 0:\n%s", code, errOut.String())
	}
	errOut.Reset()
	if code := Push(context.Background(), dst, ref, false, &out, &errOut); code != 0 {
		t.Errorf("Push(held build) = %d, want 0:\n%s", code, errOut.String())
	}
}

// The second night holds from the first night's output: the freeze date
// stays the first night's, and the night the feed is back the keys are live
// again with no freeze left.
func TestHold_SecondNightKeepsTheDateAndAReturnedFeedUnfreezes(t *testing.T) {
	first := mustBuild(t, holdSeed(t), osvNine(), goneProvider{name: "gone", err: heldErr()})
	second := mustBuild(t, first, osvNine(), goneProvider{name: "gone", err: heldErr()})
	db, m := openOut(t, second)
	if got := lookupIDs(t, db, "Held-A", "delta"); !slices.Equal(got, []string{"GONE-1", "GONE-2"}) {
		t.Errorf("second night Lookup(Held-A, delta) = %v, want [GONE-1 GONE-2]", got)
	}
	if got := m.Providers["gone"].Frozen["Held-B"]; !got.Equal(seedFreezeTime) {
		t.Errorf("second night Frozen[Held-B] = %v, want the first freeze %v", got, seedFreezeTime)
	}

	back := fakeProvider{name: "gone", covers: []string{"Held-A", "Held-B"}, advs: []advisory.Advisory{
		adv("GONE-1", affects("Held-A", "delta")),
		adv("GONE-3", affects("Held-B", "epsilon")),
	}}
	third := mustBuild(t, second, osvNine(), back)
	db3, m3 := openOut(t, third)
	if len(m3.Providers["gone"].Frozen) != 0 {
		t.Errorf("Frozen = %v after the feed returned, want none", m3.Providers["gone"].Frozen)
	}
	// GONE-2 is not re-emitted by the returned feed: a withdrawal (D16).
	if got := lookupIDs(t, db3, "Held-A", "delta"); !slices.Equal(got, []string{"GONE-1"}) {
		t.Errorf("after the feed returned Lookup(Held-A, delta) = %v, want [GONE-1]", got)
	}
}

func TestHold_RefusedWhereThereIsNothingSoundToHold(t *testing.T) {
	osvOnlySeed := func(t *testing.T) string {
		return carrySeed(t, map[string]store.Provenance{
			"osv": {Ecosystems: []string{"Go"}, DataAsOf: seedFreezeTime},
		}, nineGo()...)
	}
	for _, tc := range []struct {
		name string
		seed func(t *testing.T) string
		p    goneProvider
		want string
	}{
		{"no seed", func(*testing.T) string { return "" },
			goneProvider{name: "gone", err: heldErr()},
			"there is no seed to hold its data from"},
		{"seed never held the provider", osvOnlySeed,
			goneProvider{name: "gone", err: heldErr()},
			"holds no key of it"},
		{"records were emitted before the feed was found missing", holdSeed,
			goneProvider{name: "gone", err: heldErr(), emitFirst: []advisory.Advisory{adv("GONE-9", affects("Held-A", "delta"))}},
			"it had already emitted 1 record(s)"},
		{"another failure", holdSeed,
			goneProvider{name: "gone", err: errors.New("gone: decode feed.json: unexpected end of JSON input")},
			"unexpected end of JSON input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst, code, logs := build(t, tc.seed(t), osvNine(), tc.p)
			if code != 2 {
				t.Errorf("Update = %d, want 2:\n%s", code, logs)
			}
			if !strings.Contains(logs, tc.want) {
				t.Errorf("stderr does not say %q:\n%s", tc.want, logs)
			}
			if strings.Contains(logs, "holding the seed's") || strings.Contains(logs, "held from seed)") {
				t.Errorf("stderr claims a hold on a refused build:\n%s", logs)
			}
			if !strings.Contains(logs, " (failed)\n") {
				t.Errorf("the timing table does not mark the provider failed:\n%s", logs)
			}
			if _, err := os.Stat(dst); !os.IsNotExist(err) {
				t.Errorf("a refused build left a database at %s (stat err=%v)", dst, err)
			}
		})
	}
}
