package dbcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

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
	if got := publishedMeta(t, ref).Held; got == nil || len(got) != 0 {
		t.Errorf("an artifact that holds nothing annotates %v, want {} (written, empty)", got)
	}
	errOut.Reset()
	if code := Push(context.Background(), dst, ref, false, &out, &errOut); code != 0 {
		t.Errorf("Push(held build) = %d, want 0:\n%s", code, errOut.String())
	}
	// What the alert that stays open reads, dated by the seed's data.
	want := map[string]time.Time{"Held-A": seedFreezeTime, "Held-B": seedFreezeTime}
	if got := publishedMeta(t, ref).Held; !maps.EqualFunc(got, want, time.Time.Equal) {
		t.Errorf("published Held = %v, want %v", got, want)
	}
	// A second held night, and a ratings-only build of it, still say so.
	second := mustBuild(t, dst, osvNine(), goneProvider{name: "gone", err: heldErr()})
	ro, code, logs := buildRatingsOnly(t, second)
	if code != 0 {
		t.Fatalf("ratings-only build = %d\n%s", code, logs)
	}
	if code, errOut := pushTo(t, ro, ref, false); code != 0 {
		t.Fatalf("Push(ratings-only) = %d\n%s", code, errOut)
	}
	if got := publishedMeta(t, ref).Held; !maps.EqualFunc(got, want, time.Time.Equal) {
		t.Errorf("after a second night Held = %v, want %v", got, want)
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

// Cross-check of 2026-12-28, additional item 3. The seed's metadata says
// which keys it covers and not what is under them, and the hold's warning
// counted the metadata: a seed declaring two keys with nothing stored built
// and said two were held. What is held is counted from the database now, and
// a key that is not is explained or the build fails.
func TestHold_WhatIsHeldIsCountedFromTheRecords(t *testing.T) {
	gone := func(n int, recs ...advisory.Advisory) func(*testing.T) string {
		return func(t *testing.T) string {
			return carrySeed(t, map[string]store.Provenance{
				"osv":  {Ecosystems: []string{"Go"}, DataAsOf: seedFreezeTime},
				"gone": {Ecosystems: []string{"Held-A", "Held-B"}, DataAsOf: seedFreezeTime, Records: n},
			}, append(nineGo(), recs...)...)
		}
	}
	a1, a2 := adv("GONE-1", affects("Held-A", "delta")), adv("GONE-2", affects("Held-A", "delta"), affects("Held-B", "epsilon"))
	b1 := adv("GONE-3", affects("Held-B", "epsilon"))
	taking := func(keys []string, recs ...advisory.Advisory) fakeProvider {
		p := osvNine()
		p.covers = append(p.covers, keys...)
		p.advs = append(p.advs, recs...)
		return p
	}
	newA := []advisory.Advisory{adv("NEW-1", affects("Held-A", "delta")), adv("NEW-2", affects("Held-A", "delta"))}
	newB := adv("NEW-3", affects("Held-B", "epsilon"))
	for _, tc := range []struct {
		name  string
		seed  func(*testing.T) string
		other fakeProvider
		// refuse is what a refused build says; "" builds, and held is then
		// each held key's records.
		refuse string
		held   map[string][]string
		say    []string
	}{
		{"both keys whole", gone(3, a1, a2, b1), osvNine(), "",
			map[string][]string{"Held-A": {"GONE-1", "GONE-2"}, "Held-B": {"GONE-2", "GONE-3"}},
			[]string{"holding the seed's 2 key(s) frozen instead of failing the build (Held-A: 2 advisories, Held-B: 2 advisories)"}},
		{"the seed declares both and holds nothing", gone(0), osvNine(),
			"the seed declares Held-A and holds no advisory under it; the seed declares Held-B and holds no advisory under it", nil, nil},
		{"the seed holds one of the two", gone(0, a1), osvNine(),
			"the seed declares Held-B and holds no advisory under it", nil, nil},
		{"the seed holds fewer than its build recorded", gone(3, a1, b1), osvNine(),
			"the seed's build recorded 3 advisories and the seed holds 2", nil, nil},
		{"one key moved to a provider that serves it", gone(3, a1, a2, b1), taking([]string{"Held-A"}, newA...), "",
			map[string][]string{"Held-B": {"GONE-2", "GONE-3"}},
			[]string{"holding the seed's 1 key(s) frozen instead of failing the build (Held-B: 2 advisories)",
				"warning: gone: Held-A is not held: osv declares it this run with 2 advisories (the seed held 2)"}},
		{"one key claimed by a provider with nothing under it", gone(3, a1, a2, b1), taking([]string{"Held-A"}),
			"osv declares Held-A this run and stored no advisory under it, where the seed held 2", nil, nil},
		{"every key moved", gone(3, a1, a2, b1), taking([]string{"Held-A", "Held-B"}, append(newA, newB)...),
			"nothing is left to hold: every key the seed declares for it is another provider's this run", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst, code, logs := build(t, tc.seed(t), tc.other, goneProvider{name: "gone", err: heldErr()})
			if tc.refuse != "" {
				if code != 2 || !strings.Contains(logs, "error: provider gone is not held from the seed: "+tc.refuse+"\n") {
					t.Errorf("Update = %d, want 2 saying %q:\n%s", code, tc.refuse, logs)
				}
				if !strings.Contains(logs, "404 Not Found") {
					t.Errorf("stderr does not keep the feed's own error:\n%s", logs)
				}
				if strings.Contains(logs, "holding the seed's") || strings.Contains(logs, "held from seed)") || !strings.Contains(logs, " (failed)\n") {
					t.Errorf("stderr claims a hold on a refused build:\n%s", logs)
				}
				if _, err := os.Stat(dst); !os.IsNotExist(err) {
					t.Errorf("a refused build left a database at %s (stat err=%v)", dst, err)
				}
				return
			}
			if code != 0 {
				t.Fatalf("Update = %d, want 0:\n%s", code, logs)
			}
			for _, want := range tc.say {
				if !strings.Contains(logs, want) {
					t.Errorf("stderr does not say %q:\n%s", want, logs)
				}
			}
			db, m := openOut(t, dst)
			p := m.Providers["gone"]
			for _, key := range []string{"Held-A", "Held-B"} {
				want, held := tc.held[key]
				if _, frozen := p.Frozen[key]; frozen != held || slices.Contains(p.Ecosystems, key) != held || p.FrozenBasis[key].Held != held {
					t.Errorf("%s: frozen %v, declared %v, basis held %v; want %v for each", key, frozen, slices.Contains(p.Ecosystems, key), p.FrozenBasis[key].Held, held)
				}
				pkg := map[string]string{"Held-A": "delta", "Held-B": "epsilon"}[key]
				if !held {
					want = []string{"NEW-1", "NEW-2"}
				}
				if got := lookupIDs(t, db, key, pkg); !slices.Equal(got, want) {
					t.Errorf("Lookup(%s) = %v, want %v", key, got, want)
				}
			}
		})
	}
}

// A key frozen before the feed went is carried through the hold and is not
// one of the keys held: its reason and its date are its own, and the date is
// what would put the alert at its last stage on the first night. A seed
// written by the first hold, before the Held field, says so in its reason.
func TestHold_AKeyFrozenEarlierIsNotHeld(t *testing.T) {
	old := seedFreezeTime.AddDate(-1, 0, 0)
	const served = "the upstream stopped serving the key and withdrew none of the advisories carried"
	for _, tc := range []struct {
		name  string
		basis map[string]store.FreezeBasis
		held  bool
	}{
		{"stopped upstream", map[string]store.FreezeBasis{"Held-B": {Reason: served}}, false},
		{"no reason recorded", nil, false},
		{"held by a build without the field", map[string]store.FreezeBasis{"Held-B": {Uncertain: true,
			Reason: "gone's feed was not found, so the seed's advisories are held; what the upstream withdrew or fixed since is not in them"}}, true},
		{"held", map[string]store.FreezeBasis{"Held-B": {Uncertain: true, Held: true, Reason: "x"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := carrySeed(t, map[string]store.Provenance{
				"osv": {Ecosystems: []string{"Go"}, DataAsOf: seedFreezeTime},
				"gone": {Ecosystems: []string{"Held-A", "Held-B"}, DataAsOf: seedFreezeTime,
					Frozen: map[string]time.Time{"Held-B": old}, FrozenBasis: tc.basis},
			}, append(nineGo(), adv("GONE-1", affects("Held-A", "delta")), adv("GONE-3", affects("Held-B", "epsilon")))...)
			want := map[string]time.Time{"Held-A": seedFreezeTime}
			if tc.held {
				want["Held-B"] = old
			}
			ref := liveRegistry(t)
			// Two nights: the second reads what the first wrote.
			for night := 1; night <= 2; night++ {
				dst = mustBuild(t, dst, osvNine(), goneProvider{name: "gone", err: heldErr()})
				if code, errOut := pushTo(t, dst, ref, false); code != 0 {
					t.Fatalf("night %d: Push = %d\n%s", night, code, errOut)
				}
				if got := publishedMeta(t, ref).Held; !maps.EqualFunc(got, want, time.Time.Equal) {
					t.Errorf("night %d: published Held = %v, want %v", night, got, want)
				}
				db, m := openOut(t, dst)
				p := m.Providers["gone"]
				if got := lookupIDs(t, db, "Held-B", "epsilon"); !slices.Equal(got, []string{"GONE-3"}) || !p.Frozen["Held-B"].Equal(old) {
					t.Errorf("night %d: Held-B holds %v since %v, want GONE-3 since %v", night, got, p.Frozen["Held-B"], old)
				}
				if r := p.FrozenBasis["Held-B"].Reason; strings.Contains(r, "feed was not found") != tc.held {
					t.Errorf("night %d: Held-B's reason is %q", night, r)
				}
				if tc.name == "stopped upstream" && (p.FrozenBasis["Held-B"].Reason != served || p.FrozenBasis["Held-B"].Uncertain) {
					t.Errorf("night %d: Held-B's basis is %+v, want the seed's own", night, p.FrozenBasis["Held-B"])
				}
			}
		})
	}
}

// A key an ordinary carry-forward freezes is not one held from the seed.
func TestHold_AnOrdinaryFreezeIsNotAHold(t *testing.T) {
	_, m := openOut(t, mustBuild(t, t1Seed(t), goOnly()))
	b, ok := m.Providers["osv"].FrozenBasis["Retired-Eco"]
	if !ok || b.Held {
		t.Errorf("FrozenBasis[Retired-Eco] = %+v, %v; want a basis that is not a hold", b, ok)
	}
}
