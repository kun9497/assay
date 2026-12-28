package osv

import (
	"fmt"
	"maps"
	"strings"
	"testing"
)

// Item 6 of the 2026-12-28 cross-check (D190 revised). The caller's tests: a
// secdb file that keeps its package names, version keys and identifiers, and
// whose versions stopped being versions, is not a file with fixes. The
// measured case put "!invalid-" before every version of v3.25's community
// file other than "0": the supplement went from 198 rows to 73, the build
// succeeded, and both per-file records stood where they were, so `db push`
// had nothing to refuse.

// communityOf is n packages of one CVE fix each, the version of the ones
// spoiled reports made unreadable.
func communityOf(n int, spoiled func(i int) bool) map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for i := 0; i < n; i++ {
		v := "1.0-r0"
		if spoiled(i) {
			v = "!invalid-1.0-r0"
		}
		out[fmt.Sprintf("pkg%03d", i)] = map[string][]string{v: {fmt.Sprintf("CVE-2026-1%03d", i)}}
	}
	return out
}

func TestFetch_D190_AFileWhoseVersionsStoppedReadingFailsTheBuild(t *testing.T) {
	// 400 aom fixes the archive holds, so the community file's own rows stay
	// under the fifth of all pairs the join check refuses.
	records, main321 := alpineFixture(400)
	good := secdbJSON(map[string]map[string][]string{"aom": main321})
	for _, tc := range []struct {
		name    string
		n       int
		spoiled func(int) bool
		refuse  string
		bearing int
	}{
		{"every version reads", 40, func(int) bool { return false }, "", 40},
		{"every version spoiled", 40, func(int) bool { return true }, "40 of the 40 CVE fix(es) in it are under a version", 0},
		{"a quarter spoiled", 40, func(i int) bool { return i%4 == 0 }, "10 of the 40 CVE fix(es) in it are under a version", 0},
		// secdb writes a few of its own (4.8.0.-r1, 2.4.4-40: at most 34 of
		// a file, under 1% of any, 2026-12-14 and 12-28). Built, and not
		// counted as packages with a fix, which is what the push is held to.
		{"a few, fewer than ten", 40, func(i int) bool { return i < 9 }, "", 31},
		{"a small file, every one", 5, func(int) bool { return true }, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secdb := map[string]string{"/v3.21/main.json": good, "/v3.21/community.json": secdbJSON(communityOf(tc.n, tc.spoiled))}
			got, prov, progress, err := secdbFetch(t, records, secdb)
			if tc.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), "/v3.21/community.json: "+tc.refuse) ||
					!strings.Contains(err.Error(), "!invalid-1.0-r0") {
					t.Fatalf("err = %v, want the file named with %q and a version it holds", err, tc.refuse)
				}
				if len(got) != 0 {
					t.Errorf("%d supplement record(s) emitted by a build that failed", len(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, progress)
			}
			if want := map[string]int{"v3.21/main": 1, "v3.21/community": tc.n}; !maps.Equal(prov.SecDBFiles, want) {
				t.Errorf("SecDBFiles = %v, want %v (the packages are still named)", prov.SecDBFiles, want)
			}
			if want := map[string]int{"v3.21/main": 1, "v3.21/community": tc.bearing}; !maps.Equal(prov.SecDBFixBearing, want) {
				t.Errorf("SecDBFixBearing = %v, want %v (a version that does not read is no fix)", prov.SecDBFixBearing, want)
			}
			if len(got) != tc.bearing {
				t.Errorf("%d supplement record(s), want %d", len(got), tc.bearing)
			}
		})
	}
}

// What must not read as that loss: a fix the archive carries already still
// counts its package, "0" (not affected) is no fix and no unreadable version,
// a package keeping one readable fix beside an unreadable one still counts,
// and a real withdrawal -- one package leaving the file -- builds.
func TestFetch_D190_ReadableFixesAreCountedApartFromTheRest(t *testing.T) {
	records, main321 := alpineFixture(400)
	records["ALPINE-CVE-2026-0008.json"] = alpineRecord("CVE-2026-0008", "croc", "v3.21", "10.0.11-r0")
	secdb := map[string]string{
		"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom": main321}),
		"/v3.21/community.json": secdbJSON(map[string]map[string][]string{
			"croc":  {"10.0.11-r0": {"CVE-2026-0008"}},
			"zero":  {"0": {"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006", "CVE-2026-0007", "CVE-2026-0010", "CVE-2026-0011", "CVE-2026-0012", "CVE-2026-0013"}},
			"mixed": {"4.8.0.-r1": {"CVE-2026-0020"}, "4.8.1-r0": {"CVE-2026-0021"}},
			"typo":  {"4.8.0.-r1": {"CVE-2026-0022"}},
		}),
	}
	got, prov, progress, err := secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("%v\n%s", err, progress)
	}
	if n := prov.SecDBFixBearing["v3.21/community"]; n != 2 {
		t.Errorf("SecDBFixBearing[community] = %d, want 2 (croc and mixed)", n)
	}
	if len(got) != 1 || got["ALPINE-SECDB-CVE-2026-0021"] == nil {
		t.Errorf("supplement = %v, want CVE-2026-0021 alone", got)
	}
	if !strings.Contains(progress, "2 pair(s) with a version this does not read") {
		t.Errorf("progress does not count the two unreadable pairs:\n%s", progress)
	}
}

// A release whose every version stopped reading holds no fix, whatever the
// size of its files.
func TestFetch_D190_AReleaseWithNoReadableFixFailsTheBuild(t *testing.T) {
	records, main321 := alpineFixture(40)
	records["ALPINE-CVE-2026-0101.json"] = alpineRecord("CVE-2026-0101", "curl", "v3.20", "8.0.0-r0")
	secdb := map[string]string{
		"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom": main321}),
		"/v3.20/main.json": secdbJSON(map[string]map[string][]string{"curl": {"!invalid-8.0.0-r0": {"CVE-2026-0101"}}}),
	}
	if _, _, _, err := secdbFetch(t, records, secdb); err == nil || !strings.Contains(err.Error(), "no fix pair was read for Alpine:v3.20") {
		t.Errorf("err = %v, want v3.20 refused", err)
	}
}
