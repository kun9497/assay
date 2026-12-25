package arch

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// group is one Fixed group on the named packages.
func group(name, affected, fixed string, packages ...string) rawRow {
	return rawRow{Name: name, Packages: packages, Status: "Fixed", Affected: affected, Fixed: fixed, Issues: []string{"CVE-2031-7001"}}
}

// fetchInto serves rows as the tracker does, and returns the provenance and
// the build log.
func fetchInto(t *testing.T, rows []rawRow, emit func(advisory.Advisory) error) (store.Provenance, string) {
	t.Helper()
	srv := archServer(t, rows, "")
	defer srv.Close()
	var log bytes.Buffer
	prov, err := New(Options{URL: srv.URL + "/issues/all.json", Progress: &log}).Fetch(context.Background(), emit)
	if err != nil {
		t.Fatal(err)
	}
	return prov, log.String()
}

// From the tracker to the verdict, with its own two groups on go: AVG-2896
// leaves out the epoch every go build has, so the go of May 2025 was clean of
// it, nothing skipped.
func TestFetch_AFixWithNoEpochIsJudgedAtThePackagesEpoch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	prov, _ := fetchInto(t, []rawRow{
		group("AVG-2896", "1.24.3-1", "1.24.4-1", "go"),
		group("AVG-2878", "2:1.24.2-1", "2:1.24.3-1", "go"),
	}, w.Put)
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"arch": prov}}); err != nil {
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
	for installed, findings := range map[string]int{"2:1.24.3-1": 1, "2:1.24.4-1": 0} {
		res, err := matcher.New(s).Match(pkgmeta.Target{Packages: []pkgmeta.Package{
			{Name: "go", Version: installed, Type: "alpm", Ecosystem: Ecosystem}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != findings || len(res.Skipped) != 0 {
			t.Fatalf("go %s: %d findings and %d skipped, want %d and 0", installed, len(res.Findings), len(res.Skipped), findings)
		}
		if findings == 1 && res.Findings[0].Advisory.ID != "AVG-2896" {
			t.Errorf("finding is %s, want AVG-2896", res.Findings[0].Advisory.ID)
		}
	}
}

// Which groups give a fix its epoch. The fix asked about is AVG-500's, on
// thing.
func TestFetch_WhichGroupsStateAFixsEpoch(t *testing.T) {
	const (
		restored = "1 fix(es) with no epoch given the one an earlier group states, 0 left without one although a group states one for the package"
		left     = "0 fix(es) with no epoch given the one an earlier group states, 1 left without one although a group states one for the package"
		neither  = "0 fix(es) with no epoch given the one an earlier group states, 0 left without one although a group states one for the package"
	)
	for _, tc := range []struct {
		name  string
		fixed string
		other []rawRow
		want  string
		log   string
	}{
		{"an earlier group on a lower version", "5.0-1", []rawRow{
			group("AVG-99", "3:4.0-1", "3:4.0-2", "thing")}, "3:5.0-1", restored},
		{"an earlier group on this very version", "5.0-1", []rawRow{
			group("AVG-99", "3:5.0-1", "3:5.0-2", "thing")}, "3:5.0-1", restored},
		{"an earlier group nothing came of", "5.0-1", []rawRow{
			{Name: "AVG-99", Packages: []string{"thing"}, Status: "Not affected", Affected: "3:4.0-1"}}, "3:5.0-1", restored},
		{"the highest of several", "5.0-1", []rawRow{
			group("AVG-97", "1:3.0-1", "1:3.1-1", "thing"), group("AVG-98", "3:4.0-1", "3:4.0-2", "thing"),
			group("AVG-99", "2:3.0-1", "2:3.1-1", "thing")}, "3:5.0-1", restored},
		{"a later group", "5.0-1", []rawRow{
			group("AVG-1000", "3:4.0-1", "3:4.0-2", "thing")}, "5.0-1", left},
		// ffmpeg 1:4.2.3 was looked at after groups on 2:4.4.
		{"an earlier group on a higher version", "5.0-1", []rawRow{
			group("AVG-99", "3:5.0-2", "3:6.0-1", "thing")}, "5.0-1", left},
		{"an epoch only the earlier group's fix states", "5.0-1", []rawRow{
			group("AVG-99", "4.0-1", "3:4.0-2", "thing")}, "5.0-1", left},
		{"an epoch only an unnumbered group's affected states", "5.0-1", []rawRow{
			{Name: "AVG-x", Packages: []string{"thing"}, Status: "Vulnerable", Affected: "3:4.0-1"}}, "5.0-1", left},
		{"an epoch no group writes as a number", "5.0-1", []rawRow{
			group("AVG-99", "x:4.0-1", "y:4.0-2", "thing")}, "5.0-1", neither},
		{"another package of the earlier group", "5.0-1", []rawRow{
			group("AVG-99", "3:4.0-1", "3:4.0-2", "thing-libs")}, "5.0-1", neither},
		{"a version that cannot be ordered", "5.0-1", []rawRow{
			group("AVG-99", "3:4 0-1", "3:4.0-2", "thing")}, "5.0-1", left},
		{"an epoch that is no number", "5.0-1", []rawRow{
			group("AVG-99", "x:4.0-1", "3:4.0-2", "thing")}, "5.0-1", left},
		{"a group with no number, which has no place in the order", "5.0-1", []rawRow{
			group("AVG-x", "3:4.0-1", "3:4.0-2", "thing")}, "5.0-1", left},
		{"an epoch with no version behind it", "5.0-1", []rawRow{
			group("AVG-99", "3:", "3:4.0-2", "thing")}, "5.0-1", left},
		{"an epoch of 0", "5.0-1", []rawRow{
			group("AVG-99", "0:4.0-1", "0:4.0-2", "thing")}, "5.0-1", neither},
		{"a fix that states its own epoch", "1:5.0-1", []rawRow{
			group("AVG-99", "3:4.0-1", "3:4.0-2", "thing")}, "1:5.0-1", neither},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got advisory.Advisory
			_, log := fetchInto(t, append([]rawRow{group("AVG-500", "4.9-1", tc.fixed, "thing")}, tc.other...), func(a advisory.Advisory) error {
				if a.ID == "AVG-500" {
					got = a
				}
				return nil
			})
			if fixed := findAffected(t, got, Ecosystem, "thing").Ranges[0].Events[1].Fixed; fixed != tc.want {
				t.Errorf("stored fix = %q, want %q", fixed, tc.want)
			}
			if !strings.Contains(log, tc.log) {
				t.Errorf("log = %q\nwant it to contain %q", log, tc.log)
			}
		})
	}
}

// A group whose name has no number has no place in the order, so nothing is
// before it.
func TestFetch_AGroupWithNoNumberIsGivenNoEpoch(t *testing.T) {
	var got advisory.Advisory
	fetchInto(t, []rawRow{
		group("AVG-later", "4.9-1", "5.0-1", "thing"),
		group("AVG-99", "3:4.0-1", "3:4.0-2", "thing"),
	}, func(a advisory.Advisory) error {
		if a.ID == "AVG-later" {
			got = a
		}
		return nil
	})
	if fixed := findAffected(t, got, Ecosystem, "thing").Ranges[0].Events[1].Fixed; fixed != "5.0-1" {
		t.Errorf("stored fix = %q, want 5.0-1", fixed)
	}
}

// One group, two packages, one of which has an epoch: each gets its own.
func TestFetch_AGroupsPackagesHaveTheirOwnEpochs(t *testing.T) {
	var got advisory.Advisory
	fetchInto(t, []rawRow{
		group("AVG-500", "4.9-1", "5.0-1", "plain", "thing", "other"),
		group("AVG-99", "3:4.0-1", "3:4.0-2", "thing"),
	}, func(a advisory.Advisory) error {
		if a.ID == "AVG-500" {
			got = a
		}
		return nil
	})
	for pkg, want := range map[string]string{"plain": "5.0-1", "thing": "3:5.0-1", "other": "5.0-1"} {
		if fixed := findAffected(t, got, Ecosystem, pkg).Ranges[0].Events[1].Fixed; fixed != want {
			t.Errorf("%s: stored fix = %q, want %q", pkg, fixed, want)
		}
	}
}
