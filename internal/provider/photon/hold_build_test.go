package photon

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/dbcmd"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/store"
)

// buildWith runs `db build` (dbcmd.Update) with this provider alone, against
// a server scripted by script and, when seeded, a published database.
func buildWith(t *testing.T, hold bool, seed string, script map[string][]int) (dst string, code int, logs string) {
	t.Helper()
	defer fetchBackoffForTest()()
	srv, _ := scriptedServer(t, retryRows, script)
	defer srv.Close()
	dst = filepath.Join(t.TempDir(), "out.db")
	var errOut bytes.Buffer
	p := New(Options{Majors: threeMajors, BaseURL: srv.URL + "/", HoldWhenMissing: hold, Progress: &errOut})
	code = dbcmd.Update(context.Background(), dst, seed, "", false, []provider.Provider{p}, nil, nil, nil, io.Discard, &errOut)
	return dst, code, errOut.String()
}

// The operator's switch, end to end: the provider that reads the feed and
// the build that holds its keys. Held on one state alone -- every file "404
// Not Found" on every request, the switch on, a seed with Photon data -- and
// every other one fails the build with nothing left behind, whatever the
// seed holds.
func TestBuild_AHoldNeedsEveryFileGoneTheSwitchAndASeedWithData(t *testing.T) {
	seed, code, logs := buildWith(t, false, "", nil)
	if code != 0 {
		t.Fatalf("the published build = %d:\n%s", code, logs)
	}
	seedDate := func() time.Time {
		db, err := store.Open(seed)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		m, err := db.Meta()
		if err != nil {
			t.Fatal(err)
		}
		return m.Providers[(&Provider{}).Name()].DataAsOf
	}()
	// A database that declares the three keys and stores nothing under them.
	hollow := filepath.Join(t.TempDir(), "hollow.db")
	w, err := store.Create(hollow)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-1", Database: "GHSA", Affected: []advisory.Affected{{Ecosystem: "Go", Name: "a"}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{BuiltAt: seedDate, Providers: map[string]store.Provenance{
		(&Provider{}).Name(): {Ecosystems: []string{"Photon OS:3", "Photon OS:4", "Photon OS:5"}, DataAsOf: seedDate},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	flaky := []int{http.StatusServiceUnavailable, http.StatusNotFound, http.StatusNotFound}
	for _, tc := range []struct {
		name   string
		hold   bool
		seed   string
		script map[string][]int
		want   string // what a refused build says; "" is a hold
	}{
		{"every file gone", true, seed, allGone(), ""},
		{"the switch off", false, seed, allGone(), "cve_data_photon3.0.json: 404 Not Found"},
		{"no seed", true, "", allGone(), "there is no seed to hold its data from"},
		{"a seed with no Photon data", true, hollow, allGone(), "the seed declares Photon OS:3 and holds no advisory under it"},
		{"one file answers", true, seed, with("4.0", nil), "2 of 3 file(s) not found while the rest answered"},
		{"every file 410", true, seed, map[string][]int{"3.0": always(http.StatusGone), "4.0": always(http.StatusGone), "5.0": always(http.StatusGone)}, "410 Gone"},
		{"every file 503", true, seed, map[string][]int{"3.0": always(503), "4.0": always(503), "5.0": always(503)}, "503"},
		{"one file 503 once, then gone", true, seed, with("5.0", flaky), "Photon OS:5: after 3 attempts"},
		{"one body cut short", true, seed, with("5.0", always(statusTruncate)), "decode"},
		{"one body that is a page", true, seed, with("5.0", always(statusHTML)), "decode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst, code, logs := buildWith(t, tc.hold, tc.seed, tc.script)
			if tc.want != "" {
				if code != 2 || !strings.Contains(logs, tc.want) {
					t.Errorf("Update = %d, want 2 saying %q:\n%s", code, tc.want, logs)
				}
				if strings.Contains(logs, "holding the seed's") {
					t.Errorf("a refused build claims a hold:\n%s", logs)
				}
				if _, err := os.Stat(dst); !os.IsNotExist(err) {
					t.Errorf("a refused build left a database (stat err=%v)", err)
				}
				return
			}
			if code != 0 || !strings.Contains(logs, "holding the seed's 3 key(s) frozen instead of failing the build (Photon OS:3: 1 advisories, Photon OS:4: 1 advisories, Photon OS:5: 1 advisories)") {
				t.Fatalf("Update = %d, want 0 and three keys of one advisory held:\n%s", code, logs)
			}
			db, err := store.Open(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			m, err := db.Meta()
			if err != nil {
				t.Fatal(err)
			}
			p := m.Providers[(&Provider{}).Name()]
			for _, maj := range threeMajors {
				if got := p.Frozen[maj.Ecosystem]; !got.Equal(seedDate) || !p.FrozenBasis[maj.Ecosystem].Held {
					t.Errorf("%s: frozen %v, basis %+v; want held since the seed's data date %v", maj.Ecosystem, got, p.FrozenBasis[maj.Ecosystem], seedDate)
				}
				ids, err := db.IDsUnder(maj.Ecosystem)
				if want := retryRows[maj.Version][0].CVEID; err != nil || len(ids) != 1 || !strings.HasSuffix(ids[0], want) {
					t.Errorf("%s holds %v, %v; want the seed's %s", maj.Ecosystem, ids, err, want)
				}
			}
			if !slices.Equal(m.Ecosystems, []string{"Photon OS:3", "Photon OS:4", "Photon OS:5"}) {
				t.Errorf("Ecosystems = %v, want the three keys still covered", m.Ecosystems)
			}

			// The night the feed is back: nothing is held any more.
			back, code, logs := buildWith(t, true, dst, nil)
			if code != 0 {
				t.Fatalf("the returned feed's build = %d:\n%s", code, logs)
			}
			db2, err := store.Open(back)
			if err != nil {
				t.Fatal(err)
			}
			defer db2.Close()
			m2, err := db2.Meta()
			if err != nil {
				t.Fatal(err)
			}
			if p := m2.Providers[(&Provider{}).Name()]; len(p.Frozen) != 0 || len(p.FrozenBasis) != 0 {
				t.Errorf("still frozen after the feed returned: %v %v", p.Frozen, p.FrozenBasis)
			}
		})
	}
}
