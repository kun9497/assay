package photon

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// Review of 3c259232, distro-G3, through the provider, the store and the
// matcher. Every fix below is the feed's own (database of 2026-12-13) and
// every installed build is one Photon published.
func TestFetch_ABuildIsJudgedByItsOwnLinesFix(t *testing.T) {
	fixed := func(cve, pkg string, vers ...string) (rs []rawRow) {
		for _, v := range vers {
			rs = append(rs, rawRow{CVEID: cve, Pkg: pkg, ResVer: v, Status: "Fixed"})
		}
		return rs
	}
	var rows []rawRow
	rows = append(rows, fixed("CVE-2023-6246", "glibc", "2.36-23.1.1.ph5", "2.36-9.ph5")...)
	rows = append(rows, fixed("CVE-2026-4437", "glibc", "2.43-7.ph5", "2.36-23.ph5", "2.36-23.1.1.ph5")...)
	rows = append(rows, fixed("CVE-2024-0727", "openssl", "3.5.7-2.ph5", "3.0.9-10.ph5")...)
	rows = append(rows, fixed("CVE-2026-43083", "linux", "6.1.174-2.ph5", "6.1.175-8.ph5")...)
	rows = append(rows, fixed("CVE-2025-40135", "linux", "6.12.103-3.ph5", "6.1.177-1.ph5", "6.12.78-5.ph5")...)
	rows = append(rows, fixed("CVE-2026-8458", "curl", "8.22.0-1.ph5", "8.21.0-0.0.1.ph5")...)
	rows = append(rows, fixed("CVE-2026-4892", "dnsmasq", "2.90-4.2.ph5", "2.90-4.1.ph5")...)
	rows = append(rows, fixed("CVE-2026-1001", "stalld", "20231122-1.ph5", "20240101-1.ph5")...)
	// A pre-release of the next series sorts below the series' own start
	// ("3.6~rc1" below "3.6"): no line is read for the key (the final
	// review, 2026-12-25). No version of the feed is written so.
	rows = append(rows, fixed("CVE-2026-1002", "nettle", "3.5.7-2.ph5", "3.6~rc1-1.ph5")...)

	srv := photonServer(t, map[string][]rawRow{"5.0": rows}, nil)
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "v.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var progress bytes.Buffer
	prov, err := New(Options{Majors: oneMajor5, BaseURL: srv.URL + "/", Progress: &progress}).Fetch(context.Background(), w.Put)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{BuiltAt: time.Now(), Providers: map[string]store.Provenance{SourceName: prov}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for _, tc := range []struct {
		pkg, installed string
		want           []string // "CVE fix"
	}{
		// The main line has its own fix; the branch cut later says nothing.
		{"glibc", "2.36-22.ph5", []string{"CVE-2026-4437 2.36-23.ph5"}},
		{"glibc", "2.36-8.ph5", []string{"CVE-2023-6246 2.36-9.ph5", "CVE-2026-4437 2.36-23.ph5"}},
		// Above the old line's fix and below its own: still reported, which
		// the lowest fix alone would have cleared.
		{"glibc", "2.43-6.ph5", []string{"CVE-2026-4437 2.43-7.ph5"}},
		{"glibc", "2.43-7.ph5", nil},
		// A later version of the line that has the fix.
		{"openssl", "3.0.18-2.ph5", nil},
		{"openssl", "3.0.9-9.ph5", []string{"CVE-2024-0727 3.0.9-10.ph5"}},
		{"openssl", "3.5.6-3.ph5", []string{"CVE-2024-0727 3.5.7-2.ph5"}},
		// Of neither line: held to the next fix above it, as before.
		{"openssl", "3.2.1-1.ph5", []string{"CVE-2024-0727 3.5.7-2.ph5"}},
		// Two fixes of one line: the higher decides, as before. The first
		// build Photon listed for CVE-2026-43083 did not have it.
		{"linux", "6.1.174-3.ph5", []string{"CVE-2025-40135 6.1.177-1.ph5", "CVE-2026-43083 6.1.175-8.ph5"}},
		{"linux", "6.1.177-1.ph5", nil},
		{"linux", "6.12.96-1.ph5", []string{"CVE-2025-40135 6.12.103-3.ph5"}},
		{"dnsmasq", "2.90-4.1.ph5", []string{"CVE-2026-4892 2.90-4.2.ph5"}},
		// A branch's fix clears its own builds and no main one.
		{"curl", "8.21.0-0.0.1.ph5", nil},
		{"curl", "8.21.0-2.ph5", []string{"CVE-2026-8458 8.22.0-1.ph5"}},
		// No line to read in a date: the higher decides.
		{"stalld", "20231122-1.ph5", []string{"CVE-2026-1001 20240101-1.ph5"}},
		// Opened at "3.6", the second range closed below its start and never
		// again: every build from 3.6 on was reported, and an unfixed
		// pre-release was in neither range.
		{"nettle", "3.6.0-1.ph5", nil},
		{"nettle", "3.7.0-1.ph5", nil},
		{"nettle", "3.6~rc0-1.ph5", []string{"CVE-2026-1002 3.6~rc1-1.ph5"}},
		{"nettle", "3.5.7-1.ph5", []string{"CVE-2026-1002 3.6~rc1-1.ph5"}},
	} {
		res, err := matcher.New(db).Match(pkgmeta.Target{Packages: []pkgmeta.Package{
			{Name: tc.pkg, Version: tc.installed, Type: "rpm", Ecosystem: "Photon OS:5"}}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, strings.TrimPrefix(f.Advisory.ID, "PHOTON-")+" "+f.Evidence.Fixed)
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) || len(res.Skipped) != 0 {
			t.Errorf("%s %s: %q (skipped %v), want %q", tc.pkg, tc.installed, got, res.Skipped, tc.want)
		}
	}

	// Five of the nine keys have more than one line; the date's and the
	// pre-release's cannot be read, and the fixes of CVE-2026-43083 and
	// dnsmasq's are of one.
	if want := "9 key(s) carried more than one distinct fixed version, 5 of them held to each fix's own build line, 2 with a version no line could be read from"; !strings.Contains(progress.String(), want) {
		t.Errorf("progress = %q, want it to contain %q", progress.String(), want)
	}
}

func TestRangesFor(t *testing.T) {
	for _, tc := range []struct {
		name        string
		in          []string
		want        string // "start fix; ...", "start fix <limit" and, undetermined, "start ? <limit"
		lines, read bool
	}{
		{"one fix", []string{"1.2-3.ph5"}, "0 1.2-3.ph5", false, true},
		{"one fix with no line to read", []string{"20231122-1.ph5"}, "0 20231122-1.ph5", false, true},
		{"one line, two versions", []string{"6.1.177-1.ph5", "6.1.161-4.ph5"},
			"0 6.1.161-4.ph5; 0 6.1.177-1.ph5", false, true},
		{"ordered by rpm, not by text", []string{"6.1.99-1.ph5", "6.1.100-1.ph5"},
			"0 6.1.99-1.ph5; 0 6.1.100-1.ph5", false, true},
		{"three lines", []string{"7.3.9-1.ph5", "6.1.177-1.ph5", "6.12.78-5.ph5", "6.12.103-3.ph5"},
			"0 6.1.177-1.ph5; 6.2 6.12.78-5.ph5; 6.2 6.12.103-3.ph5; 6.13 7.3.9-1.ph5", true, true},
		{"a branch cut above the main fix", []string{"2.36-9.ph5", "2.36-23.1.1.ph5"},
			"0 2.36-9.ph5; 2.36-23.0 2.36-23.1.1.ph5", true, true},
		{"a branch cut from the fixed build itself", []string{"1.2.13-5.ph5", "1.2.13-5.0.1.ph5"},
			"0 1.2.13-5.ph5; 1.2.13-5.0 1.2.13-5.0.1.ph5", true, true},
		{"a branch cut below the main fix", []string{"9.20.29-0.0.1.ph5", "9.20.29-2.ph5"},
			"0 9.20.29-0.0.1.ph5; 9.20.29-1 9.20.29-2.ph5", true, true},
		// Main build 3 is above the first plain fix and below the second, and
		// stays reported; so does main build 6, above the branch's.
		{"a branch between two main fixes", []string{"1.4-2.ph5", "1.4-5.0.1.ph5", "1.4-5.0.2.ph5", "1.4-7.ph5"},
			"0 1.4-2.ph5; 0 1.4-5.0.1.ph5; 0 1.4-5.0.2.ph5; 1.4-6 1.4-7.ph5", true, true},
		{"two branches below the main fix", []string{"1.4-2.1.ph5", "1.4-5.1.ph5", "1.4-7.ph5"},
			"0 1.4-2.1.ph5; 1.4-3 1.4-5.1.ph5; 1.4-6 1.4-7.ph5", true, true},
		{"one version spelled two ways", []string{"1.02-2.1.ph5", "1.2-5.ph5"},
			"0 1.02-2.1.ph5; 1.02-3 1.2-5.ph5", true, true},
		{"one branch, fixed twice", []string{"2.90-4.1.ph5", "2.90-4.2.ph5"},
			"0 2.90-4.1.ph5; 0 2.90-4.2.ph5", false, true},
		{"a branch alone, then another series", []string{"8.21.0-0.0.1.ph5", "8.22.0-1.ph5"},
			"0 8.21.0-0.0.1.ph5; 8.21.0-1 8.22.0-1.ph5 <8.22.0-0; 8.22.0-1 8.22.0-1.ph5; 8.22.0-0 ? <8.22.0-1", true, true},
		// The branch is of an older version of the series: main builds of it
		// are still held to the series' own higher fix, and its sub-release
		// builds from their own fix on to neither.
		{"a branch of an earlier version of one series", []string{"3.5.7-0.1.ph5", "3.5.8-1.ph5"},
			"0 3.5.7-0.1.ph5; 0 3.5.8-1.ph5 <3.5.7-0.1.ph5; 3.5.7-1 3.5.8-1.ph5 <3.5.8-0; 3.5.8-1 3.5.8-1.ph5; " +
				"3.5.7-0.1.ph5 ? <3.5.7-1; 3.5.8-0 ? <3.5.8-1", false, true},
		{"a branch of an earlier version, cut later than the main fix", []string{"3.5.7-4.1.ph5", "3.5.8-1.ph5"},
			"0 3.5.7-4.1.ph5; 0 3.5.8-1.ph5", false, true},
		{"an untagged main fix above a sub-release one", []string{"8.21.0-0.0.1.ph5", "8.22.0-1"},
			"0 8.21.0-0.0.1.ph5; 8.21.0-1 8.22.0-1 <8.22.0-0; 8.22.0-0 ? <8.22.0-1", true, true},
		{"the sub-release line fixed last", []string{"3.5.7-2.ph5", "3.6.1-0.1.ph5"},
			"0 3.5.7-2.ph5; 3.6 3.6.1-0.1.ph5", true, true},
		{"one second number under two first ones", []string{"3.5.7-2.ph5", "4.5.1-1.ph5"},
			"0 3.5.7-2.ph5; 3.6 4.5.1-1.ph5", true, true},
		{"a main fix, then a branch of a later version", []string{"3.5.7-2.ph5", "3.5.8-0.1.ph5", "4.0-1.ph5"},
			"0 3.5.7-2.ph5; 0 3.5.8-0.1.ph5; 3.5.8-1 4.0-1.ph5 <3.5.8.0; 4 4.0-1.ph5 <4.0-0; 4.0-1 4.0-1.ph5; " +
				"3.5.8.0 ? <4; 4.0-0 ? <4.0-1", true, true},
		{"one with an epoch: no line is read", []string{"1:3.0.18-2.ph5", "1:3.5.7-2.ph5"},
			"0 1:3.0.18-2.ph5; 0 1:3.5.7-2.ph5", false, false},
		{"one with a date for a version", []string{"3.0.18-2.ph5", "20231122-1.ph5"},
			"0 3.0.18-2.ph5; 0 20231122-1.ph5", false, false},
		{"one with a release of another shape", []string{"3.0.18-2.ph5", "3.5.7-rc1.ph5"},
			"0 3.0.18-2.ph5; 0 3.5.7-rc1.ph5", false, false},
		{"one with a number past any real one", []string{"3.0.18-2.ph5", "3.5000000000-1.ph5"},
			"0 3.0.18-2.ph5; 0 3.5000000000-1.ph5", false, false},
		{"one the comparer refuses", []string{"3.0.18-2.ph5", "3.5.7 -2.ph5"},
			"0 3.0.18-2.ph5; 0 3.5.7 -2.ph5", false, false},
		{"no dist tag", []string{"1.22.7-2", "1.24.1-1"}, "0 1.22.7-2; 1.23 1.24.1-1", true, true},
		// A start has to sort below the fix it opens for. "3.6~rc1" sorts
		// below "3.6", where the series above 3.5 opens.
		{"a pre-release of the next series", []string{"3.5.7-2.ph5", "3.6~rc1-1.ph5"},
			"0 3.5.7-2.ph5; 0 3.6~rc1-1.ph5", false, false},
		{"a pre-release of the next series, three fixes", []string{"3.5.7-2.ph5", "3.6~rc1-1.ph5", "4.1.0-1.ph5"},
			"0 3.5.7-2.ph5; 0 3.6~rc1-1.ph5; 0 4.1.0-1.ph5", false, false},
		// The whole key: a range that had a line, below the one that cannot
		// have one, opens at 0 too.
		{"a pre-release of the next series, above a series with a line", []string{"3.4.1-1.ph5", "3.5.7-2.ph5", "3.6~rc1-1.ph5"},
			"0 3.4.1-1.ph5; 0 3.5.7-2.ph5; 0 3.6~rc1-1.ph5", false, false},
		// A start EQUAL to its fix is an empty window, which the range
		// evaluation takes out and judges empty (D154): the branch build at
		// its own fix stays clean. The first form of the guard took it for
		// an inverted range and opened the whole key at 0, which reported
		// that build (the review of the corrections, 2026-12-25). The feed
		// writes a few fixes with no dist tag, and only those can be equal.
		{"an untagged main fix one release above a branch", []string{"1.22.7-1.1.ph5", "1.22.7-2"},
			"0 1.22.7-1.1.ph5; 1.22.7-2 1.22.7-2", true, true},
		// A pre-release inside a version is above its series' start.
		{"a pre-release written after the third number", []string{"3.5.7-2.ph5", "3.6.0~rc1-1.ph5"},
			"0 3.5.7-2.ph5; 3.6 3.6.0~rc1-1.ph5", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ranges, lines, read := rangesFor(tc.in, tc.in)
			var got []string
			for _, r := range ranges {
				if r.Type != advisory.RangeEcosystem {
					t.Fatalf("range %+v", r)
				}
				if r.FixState == advisory.FixStateUndetermined {
					if len(r.Events) != 2 || r.Events[1].Fixed != "" {
						t.Fatalf("undetermined range %+v", r)
					}
					got = append(got, r.Events[0].Introduced+" ? <"+r.Events[1].Limit)
					continue
				}
				if len(r.Events) == 3 && r.Events[2].Limit != "" {
					got = append(got, r.Events[0].Introduced+" "+r.Events[1].Fixed+" <"+r.Events[2].Limit)
					continue
				}
				if len(r.Events) != 2 {
					t.Fatalf("range %+v", r)
				}
				got = append(got, r.Events[0].Introduced+" "+r.Events[1].Fixed)
				// Whatever the lines are, no range closes below its start.
				if in := r.Events[0].Introduced; in != "0" && rpmCompare(in, r.Events[1].Fixed) > 0 {
					t.Errorf("range [%s, %s) opens above its fix", in, r.Events[1].Fixed)
				}
			}
			if s := strings.Join(got, "; "); s != tc.want || lines != tc.lines || read != tc.read {
				t.Errorf("%q lines %v read %v, want %q lines %v read %v", s, lines, read, tc.want, tc.lines, tc.read)
			}
		})
	}
}
