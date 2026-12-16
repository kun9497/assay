package osv

import (
	"maps"
	"strings"
	"testing"
)

// D190, revised 2026-12-16. The caller's test: through Fetch, each secdb
// file read is in Provenance.SecDBFixBearing with the packages in it that
// name a CVE fix -- a CVE identifier, as the reader takes one, under a
// version other than "0". The package count (SecDBFiles) does not move when
// a file keeps its packages and loses their fixes; this one does. A trimmed
// history that leaves each package its newest CVE fix moves neither.
func TestFetch_D190_EachSecDBFileRecordsThePackagesThatNameACVEFix(t *testing.T) {
	records, main321 := alpineFixture(40)
	// aom with an older version beside its 40 pairs at 3.9.1-r0: the
	// history a trim removes.
	history := maps.Clone(main321)
	history["3.9.0-r0"] = []string{"CVE-2024-1001", "CVE-2024-1002"}
	mainFile := func(aom map[string][]string) string {
		return secdbJSON(map[string]map[string][]string{
			"aom":    aom,                                           // a CVE fix: counted
			"libpng": {"1.6.59-r0": {"CVE-2026-46675"}},             // counted
			"comma":  {"1.0-r0": {"CVE-2026-0002,"}},                // a trailing comma is not part of the id: counted
			"mixed":  {"1.0-r0": {"XSA-2 CVE-2026-0003"}},           // a CVE beside another identifier: counted
			"xsa":    {"1.0-r0": {"XSA-1"}},                         // no CVE: not counted
			"ghsa":   {"1.0-r0": {"GHSA-abcd-efgh-ijkl"}},           // no CVE: not counted
			"zero":   {"0": {"CVE-2026-0004"}},                      // "not affected", no fix: not counted
			"badcve": {"1.0-r0": {"CVE-2017-17434-1"}},              // written as a CVE and not one: not counted
			"later":  {"2.0-r0": {"XSA-3"}, "0": {"CVE-2026-0005"}}, // neither
		})
	}
	community := func(rows map[string]map[string][]string) string { return secdbJSON(rows) }
	healthy := map[string]map[string][]string{
		// libpng's fix again, which the supplement has already taken from
		// main: still a package of this file that names a CVE fix.
		"libpng": {"1.6.59-r0": {"CVE-2026-46675"}},
		"croc":   {"10.0.11-r0": {"CVE-2026-0011"}, "10.0.10-r0": {"CVE-2026-0012"}},
		"curl":   {"8.0.0-r0": {"CVE-2026-0013"}},
		"zlib":   {"1.3.1-r0": {"CVE-2026-0014"}},
	}
	secdb := map[string]string{
		"/v3.21/main.json":      mainFile(history),
		"/v3.21/community.json": community(healthy),
	}
	_, prov, progress, err := secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("%v\n%s", err, progress)
	}
	wantFiles := map[string]int{"v3.21/main": 9, "v3.21/community": 4}
	wantBearing := map[string]int{"v3.21/main": 4, "v3.21/community": 4}
	if !maps.Equal(prov.SecDBFiles, wantFiles) {
		t.Errorf("SecDBFiles = %v, want %v", prov.SecDBFiles, wantFiles)
	}
	if !maps.Equal(prov.SecDBFixBearing, wantBearing) {
		t.Errorf("SecDBFixBearing = %v, want %v", prov.SecDBFixBearing, wantBearing)
	}
	if !strings.Contains(progress, "8 of 13 package(s) the files name a CVE fix") {
		t.Errorf("progress does not say how many packages name a CVE fix:\n%s", progress)
	}

	// A history trim that keeps every package's newest CVE fix: aom loses
	// 3.9.0-r0, croc 10.0.10-r0. Neither count moves.
	trimmed := maps.Clone(healthy)
	trimmed["croc"] = map[string][]string{"10.0.11-r0": {"CVE-2026-0011"}}
	secdb["/v3.21/main.json"] = mainFile(main321)
	secdb["/v3.21/community.json"] = community(trimmed)
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("trimmed: %v\n%s", err, progress)
	}
	if !maps.Equal(prov.SecDBFiles, wantFiles) || !maps.Equal(prov.SecDBFixBearing, wantBearing) {
		t.Errorf("trimmed: SecDBFiles = %v, SecDBFixBearing = %v; want %v, %v", prov.SecDBFiles, prov.SecDBFixBearing, wantFiles, wantBearing)
	}

	// Half of community's packages with their CVE rows rewritten to other
	// identifiers: the file names the same four packages, two of which
	// name a CVE fix.
	rewritten := maps.Clone(healthy)
	rewritten["curl"] = map[string][]string{"8.0.0-r0": {"GHSA-0000-1111-2222"}}
	rewritten["zlib"] = map[string][]string{"1.3.1-r0": {"OSV-2026-14"}}
	secdb["/v3.21/community.json"] = community(rewritten)
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("rewritten: %v\n%s", err, progress)
	}
	if !maps.Equal(prov.SecDBFiles, wantFiles) {
		t.Errorf("rewritten: SecDBFiles = %v, want %v (the packages are still named)", prov.SecDBFiles, wantFiles)
	}
	if want := map[string]int{"v3.21/main": 4, "v3.21/community": 2}; !maps.Equal(prov.SecDBFixBearing, want) {
		t.Errorf("rewritten: SecDBFixBearing = %v, want %v", prov.SecDBFixBearing, want)
	}

	// The same two packages with their fixed versions turned into "0".
	zeroed := maps.Clone(healthy)
	zeroed["curl"] = map[string][]string{"0": {"CVE-2026-0013"}}
	zeroed["zlib"] = map[string][]string{"0": {"CVE-2026-0014"}}
	secdb["/v3.21/community.json"] = community(zeroed)
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("zeroed: %v\n%s", err, progress)
	}
	if want := map[string]int{"v3.21/main": 4, "v3.21/community": 2}; !maps.Equal(prov.SecDBFixBearing, want) || !maps.Equal(prov.SecDBFiles, wantFiles) {
		t.Errorf("zeroed: SecDBFiles = %v, SecDBFixBearing = %v; want %v and community at 2", prov.SecDBFiles, prov.SecDBFixBearing, wantFiles)
	}

	// An empty file is recorded at zero in both, a 404 in neither.
	secdb["/v3.21/community.json"] = secdbJSON(nil)
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("empty: %v\n%s", err, progress)
	}
	if want := map[string]int{"v3.21/main": 4, "v3.21/community": 0}; !maps.Equal(prov.SecDBFixBearing, want) {
		t.Errorf("empty: SecDBFixBearing = %v, want %v", prov.SecDBFixBearing, want)
	}
	delete(secdb, "/v3.21/community.json")
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("404: %v\n%s", err, progress)
	}
	if want := map[string]int{"v3.21/main": 4}; !maps.Equal(prov.SecDBFixBearing, want) {
		t.Errorf("404: SecDBFixBearing = %v, want %v", prov.SecDBFixBearing, want)
	}
}
