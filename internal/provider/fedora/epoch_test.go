package fedora

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// stable is one update of one or more builds: a number is each build's epoch
// as Bodhi answers it.
func stable(rel, alias, date string, builds map[string]int) updateFixture {
	u := updateFixture{alias: alias, title: "update of CVE-2031-7001", severity: "high", dateStable: date,
		relName: rel, relVersion: strings.TrimPrefix(rel, "F")}
	for nvr, epoch := range builds {
		u.builds = append(u.builds, buildFixture{nvr: nvr, epoch: &epoch})
	}
	return u
}

// fetchReleases serves each release's updates as Bodhi does and fetches F43,
// F44 and F45, or those of them that have any, into emit.
func fetchReleases(t *testing.T, updates []updateFixture, emit func(advisory.Advisory) error) (store.Provenance, string, error) {
	t.Helper()
	by := map[string][]updateFixture{}
	for _, u := range updates {
		by[u.relName] = append(by[u.relName], u)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ups := by[r.URL.Query().Get("releases")]
		w.Write(bodhiPageJSON(t, ups, 1, 1, len(ups)))
	}))
	defer srv.Close()
	var releases []Release
	for _, n := range []string{"43", "44", "45"} {
		if len(by["F"+n]) > 0 {
			releases = append(releases, Release{Name: "F" + n, Ecosystem: "Fedora:" + n})
		}
	}
	var log bytes.Buffer
	prov, err := New(Options{Releases: releases, BaseURL: srv.URL, Progress: &log}).Fetch(context.Background(), emit)
	return prov, log.String(), err
}

// From Bodhi's answer to the verdict. Bodhi gives nginx-1.30.4-1.fc45 epoch 0
// where the build has 2, so every nginx of Fedora 45 was above the fix and
// judged clean, nothing skipped.
func TestFetch_AFixBodhiGaveNoEpochIsJudgedAtThePackagesEpoch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	prov, _, err := fetchReleases(t, []updateFixture{
		stable("F45", "FEDORA-2026-d1cd8e3d25", "2026-07-20 20:55:51", map[string]int{"nginx-1.30.4-1.fc45": 0}),
		stable("F44", "FEDORA-2026-00000000a4", "2026-07-20 02:00:00", map[string]int{"nginx-1.30.4-1.fc44": 2}),
	}, w.Put)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"fedora": prov}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for version, findings := range map[string]int{"2:1.30.2-1.fc45": 1, "2:1.30.4-1.fc45": 0} {
		res, err := matcher.New(s).Match(pkgmeta.Target{Packages: []pkgmeta.Package{
			{Name: "nginx-core", Version: version, Type: "rpm", Ecosystem: "Fedora:45", Source: &pkgmeta.SourcePackage{Name: "nginx"}}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != findings || len(res.Skipped) != 0 {
			t.Fatalf("nginx-core %s: %d findings and %d skipped, want %d and 0", version, len(res.Findings), len(res.Skipped), findings)
		}
		if findings == 1 && res.Findings[0].Advisory.ID != "FEDORA-2026-d1cd8e3d25" {
			t.Errorf("finding is %s, want FEDORA-2026-d1cd8e3d25", res.Findings[0].Advisory.ID)
		}
	}
}

// What settles the epoch of a build Bodhi gives 0, and what does not. The
// build asked about is thing-5.0-1.fc44, stable on 1 June.
func TestFetch_WhichUpdatesSettleAnEpoch(t *testing.T) {
	const june = "2026-06-01 00:00:00"
	asked := func(epoch int) updateFixture {
		return stable("F44", "FEDORA-2026-asked", june, map[string]int{"thing-5.0-1.fc44": epoch})
	}
	const restored, contradicted, neither = "1 fix(es) at epoch 0 given the epoch the package's other updates state, 0 left at 0 although",
		"0 fix(es) at epoch 0 given the epoch the package's other updates state, 1 left at 0 although",
		"0 fix(es) at epoch 0 given the epoch the package's other updates state, 0 left at 0 although"
	for _, tc := range []struct {
		name  string
		epoch int
		other []updateFixture
		want  string
		log   string
	}{
		{"an earlier build of the release", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "2026-05-01 00:00:00", map[string]int{"thing-4.0-1.fc44": 3})}, "3:5.0-1.fc44", restored},
		{"an earlier build with a higher version: an epoch never goes down", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "2026-05-01 00:00:00", map[string]int{"thing-9.0-1.fc44": 3})}, "3:5.0-1.fc44", restored},
		{"a build stable at the same moment", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", june, map[string]int{"thing-4.0-1.fc44": 3})}, "3:5.0-1.fc44", restored},
		{"an earlier build of an older release", 0, []updateFixture{
			stable("F43", "FEDORA-2026-o1", "2026-05-01 00:00:00", map[string]int{"thing-4.0-1.fc43": 3})}, "3:5.0-1.fc44", restored},
		{"the highest of several", 0, []updateFixture{
			stable("F43", "FEDORA-2026-o1", "2026-04-01 00:00:00", map[string]int{"thing-3.0-1.fc43": 3}),
			stable("F44", "FEDORA-2026-o2", "2026-05-01 00:00:00", map[string]int{"thing-4.0-1.fc44": 1}),
			stable("F43", "FEDORA-2026-o3", "2026-05-02 00:00:00", map[string]int{"thing-3.0-2.fc43": 2})}, "3:5.0-1.fc44", restored},
		{"the same build number in a newer release, later", 0, []updateFixture{
			stable("F45", "FEDORA-2026-o1", "2026-07-01 00:00:00", map[string]int{"thing-5.0-1.fc45": 3})}, "3:5.0-1.fc44", restored},
		// A package gets an epoch when its version goes down: the 5.0 of June
		// had none, and 3:4.0 came after it.
		{"a later build with a lower version", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "2026-07-01 00:00:00", map[string]int{"thing-4.0-1.fc44": 3})}, "5.0-1.fc44", contradicted},
		{"the next build of the same version, later", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "2026-07-01 00:00:00", map[string]int{"thing-5.0-2.fc44": 3})}, "5.0-1.fc44", contradicted},
		{"an earlier build of a newer release, which gets its epoch first", 0, []updateFixture{
			stable("F45", "FEDORA-2026-o1", "2026-05-01 00:00:00", map[string]int{"thing-4.0-1.fc45": 3})}, "5.0-1.fc44", contradicted},
		{"a build with no date", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "", map[string]int{"thing-4.0-1.fc44": 3})}, "5.0-1.fc44", contradicted},
		{"another package", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "2026-05-01 00:00:00", map[string]int{"thing-libs-5.0-1.fc44": 3})}, "5.0-1.fc44", neither},
		{"other builds at epoch 0 as well", 0, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "2026-05-01 00:00:00", map[string]int{"thing-4.0-1.fc44": 0})}, "5.0-1.fc44", neither},
		{"an epoch Bodhi did state is kept", 1, []updateFixture{
			stable("F44", "FEDORA-2026-o1", "2026-05-01 00:00:00", map[string]int{"thing-4.0-1.fc44": 3})}, "1:5.0-1.fc44", neither},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ""
			_, log, err := fetchReleases(t, append([]updateFixture{asked(tc.epoch)}, tc.other...), func(a advisory.Advisory) error {
				if a.ID == "FEDORA-2026-asked" {
					got = a.Affected[0].Ranges[0].Events[1].Fixed
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("stored fix = %q, want %q", got, tc.want)
			}
			if !strings.Contains(log, tc.log) {
				t.Errorf("log = %q\nwant it to contain %q", log, tc.log)
			}
		})
	}
}

// A rebuild for one release puts a number after the dist tag. It is the same
// build as another release's rebuild of that number, and not as the build it
// was made from.
func TestFetch_ARebuildsNumberComesAfterTheDistTag(t *testing.T) {
	for other, want := range map[string]string{"thing-5.0-1.fc45.1": "3:5.0-1.fc44.1", "thing-5.0-1.fc45": "5.0-1.fc44.1"} {
		got := ""
		_, _, err := fetchReleases(t, []updateFixture{
			stable("F44", "FEDORA-2026-asked", "2026-06-01 00:00:00", map[string]int{"thing-5.0-1.fc44.1": 0}),
			stable("F45", "FEDORA-2026-o1", "2026-07-01 00:00:00", map[string]int{other: 3}),
		}, func(a advisory.Advisory) error {
			if a.ID == "FEDORA-2026-asked" {
				got = a.Affected[0].Ranges[0].Events[1].Fixed
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("beside %s: stored fix = %q, want %q", other, got, want)
		}
	}
}

// A key with no release number is not older than any release, so its builds
// give no epoch to another release's.
func TestRestoreEpochs_AKeyWithNoReleaseNumber(t *testing.T) {
	fix := func(eco, fixed string, at time.Time) advisory.Advisory {
		return advisory.Advisory{Modified: at, Affected: []advisory.Affected{{Ecosystem: eco, Name: "thing",
			Ranges: []advisory.Range{{Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
	}
	may := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	advs := []advisory.Advisory{fix("Fedora:rawhide", "3:4.0-1.fc46", may), fix("Fedora:44", "5.0-1.fc44", may.AddDate(0, 1, 0))}
	var st stats
	restoreEpochs(advs, nil, &st)
	if got := advs[1].Affected[0].Ranges[0].Events[1].Fixed; got != "5.0-1.fc44" || st.EpochsContradicted != 1 {
		t.Errorf("stored fix = %q with %d counted as left, want 5.0-1.fc44 with 1", got, st.EpochsContradicted)
	}
}

// Every record that is held is emitted, once, unchanged but for its epoch, and
// a refusal from the store still stops the build.
func TestFetch_HeldRecordsAreEmitted(t *testing.T) {
	updates := []updateFixture{
		stable("F43", "FEDORA-2026-a1", "2026-05-01 00:00:00", map[string]int{"one-1.0-1.fc43": 0}),
		stable("F43", "FEDORA-2026-a2", "2026-05-02 00:00:00", map[string]int{"two-1.0-1.fc43": 4}),
		stable("F44", "FEDORA-2026-a3", "2026-05-03 00:00:00", map[string]int{"one-2.0-1.fc44": 0}),
	}
	var ids []string
	prov, _, err := fetchReleases(t, updates, func(a advisory.Advisory) error {
		blob, err := json.Marshal(a.Affected)
		ids = append(ids, a.ID+" "+a.Affected[0].Ranges[0].Events[1].Fixed)
		if err == nil && !strings.Contains(string(blob), a.Affected[0].Ecosystem) {
			t.Errorf("%s: affected = %s", a.ID, blob)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(ids, ", "), "FEDORA-2026-a1 1.0-1.fc43, FEDORA-2026-a2 4:1.0-1.fc43, FEDORA-2026-a3 2.0-1.fc44"; got != want || prov.Records != 3 {
		t.Errorf("emitted %q with %d records, want %q with 3", got, prov.Records, want)
	}
	full := errors.New("the store is full")
	if _, _, err := fetchReleases(t, updates, func(advisory.Advisory) error { return full }); !errors.Is(err, full) {
		t.Errorf("err = %v, want the store's own", err)
	}
}
