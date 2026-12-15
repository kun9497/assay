package osv

import (
	"context"
	"maps"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// Codex review 2026-12-14, R2. The caller's test: through Fetch, a secdb
// file whose packages list holds an element that is not a package with
// fixes -- or whose object repeats a key -- fails the build with the file
// and the switch named. Each of these built green, the file read as one
// with no fixes, and v3.25's community file replaced this way took 50 of
// 192 supplement records out of the build.
func TestFetch_D190_AMalformedPackageEntryFailsTheBuild(t *testing.T) {
	records, main321 := alpineFixture(10)
	good := secdbJSON(map[string]map[string][]string{"aom": main321})
	const head = `{"distroversion":"v3.21","reponame":"community",`
	kelvinPkg := "p" + string(rune(0x212a)) + "g" // folds to "pkg" as encoding/json matches a field
	for name, tc := range map[string]struct{ community, want string }{
		"a null element":       {head + `"packages":[null]}`, "packages[0] is null"},
		"an empty element":     {head + `"packages":[{}]}`, "packages[0] has no pkg object"},
		"a null pkg":           {head + `"packages":[{"pkg":null}]}`, "packages[0] has no pkg object"},
		"a pkg without a name": {head + `"packages":[{"pkg":{"secfixes":{"1.0-r0":["CVE-2026-0001"]}}}]}`, "packages[0] names no package"},
		"a null name":          {head + `"packages":[{"pkg":{"name":null,"secfixes":{"1.0-r0":["CVE-2026-0001"]}}}]}`, "packages[0] names no package"},
		"null secfixes":        {head + `"packages":[{"pkg":{"name":"croc","secfixes":null}}]}`, "packages[0] (croc) has no secfixes object"},
		"no secfixes":          {head + `"packages":[{"pkg":{"name":"croc"}}]}`, "packages[0] (croc) has no secfixes object"},
		"empty secfixes":       {head + `"packages":[{"pkg":{"name":"croc","secfixes":{}}}]}`, "packages[0] (croc) lists no fixed version"},
		"a version naming nothing": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":null}}}]}`,
			`packages[0] (croc) version "1.0-r0" names no identifier`},
		// The second element is the bad one: the first is not the only one read.
		"a later null element": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"]}}},null]}`, "packages[1] is null"},
		// Review after db37d0c3 (2026-12-15), item 6: inside secfixes. A null
		// identifier decodes to "", and it, a blank one and a blank version
		// key each built green with the package still counted, so the
		// per-file record `db push` holds was unchanged while v3.25's
		// community file lost 125 of its 198 supplement rows. None of the
		// 10,451 names, 42,038 version keys or 124,415 identifiers in the 47
		// files of 2026-12-14 is null or blank.
		"a blank name": {head + `"packages":[{"pkg":{"name":" \t","secfixes":{"1.0-r0":["CVE-2026-0008"]}}}]}`, "packages[0] names no package"},
		"a null identifier": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":[null]}}}]}`,
			`packages[0] (croc) version "1.0-r0": identifier 0 is null or blank`},
		"an empty identifier": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":[""]}}}]}`,
			`packages[0] (croc) version "1.0-r0": identifier 0 is null or blank`},
		"a blank identifier after a good one": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008 XSA-1"," "]}}}]}`,
			`packages[0] (croc) version "1.0-r0": identifier 1 is null or blank`},
		"a null identifier in a later package": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"]}}},` +
			`{"pkg":{"name":"libpng","secfixes":{"0":["CVE-2026-0009"],"1.6.59-r0":["CVE-2026-46675",null]}}}]}`,
			`packages[1] (libpng) version "1.6.59-r0": identifier 1 is null or blank`},
		"an empty version key": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"":["CVE-2026-0008"]}}}]}`,
			`packages[0] (croc) has a blank fixed version ""`},
		"a padded name":        {head + `"packages":[{"pkg":{"name":" croc","secfixes":{"1.0-r0":["CVE-2026-0008"]}}}]}`, "packages[0] has white space around its name"},
		"a padded version key": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0 ":["CVE-2026-0008"]}}}]}`, "packages[0] (croc) has white space around its fixed version"},
		"a blank version key": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"]," ":["CVE-2026-0009"]}}}]}`,
			`packages[0] (croc) has a blank fixed version " "`},
		// encoding/json keeps the last of a repeated key, so the real list
		// was replaced by the empty one after it.
		"packages twice": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"]}}}],"packages":[]}`,
			`the key "packages" appears twice`},
		"packages twice, the second spelled differently": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"]}}}],"Packages":[]}`,
			`the key "Packages" appears twice`},
		"pkg twice in an element": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"]}},"` + kelvinPkg + `":{"name":"x","secfixes":{"1.0-r0":["CVE-2026-0009"]}}}]}`,
			`the key "` + kelvinPkg + `" appears twice`},
		"name twice in a pkg": {head + `"packages":[{"pkg":{"name":"croc","name":"other","secfixes":{"1.0-r0":["CVE-2026-0008"]}}}]}`,
			`the key "name" appears twice`},
		"a version twice in secfixes": {head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"],"1.0-r0":["CVE-2026-0009"]}}}]}`,
			`the key "1.0-r0" appears twice`},
		"distroversion twice": {`{"distroversion":"v3.25","distroversion":"v3.21","reponame":"community","packages":[]}`,
			`the key "distroversion" appears twice`},
	} {
		srv, _ := alpineServer(t, records, map[string]string{"/v3.21/main.json": good, "/v3.21/community.json": tc.community})
		p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
		p.alpineSecDBURL = srv.URL
		got, _, err := alpineFetch(t, p)
		if err == nil || !strings.Contains(err.Error(), "/v3.21/community.json: "+tc.want) ||
			!strings.Contains(err.Error(), "set ALPINE_SECDB_ENABLE=0 to build without it") {
			t.Errorf("%s: err = %v, want the community file named with %q and the switch", name, err, tc.want)
		}
		for id := range got {
			if strings.HasPrefix(id, alpineSecDBPrefix) {
				t.Errorf("%s: %s was emitted by a supplement that failed", name, id)
			}
		}
	}
	// Keys that differ only in case are two versions in secfixes (a map,
	// matched exactly), and build.
	srv, _ := alpineServer(t, records, map[string]string{"/v3.21/main.json": good,
		"/v3.21/community.json": head + `"packages":[{"pkg":{"name":"croc","secfixes":{"1.0-r0":["CVE-2026-0008"],"1.0-R0":["CVE-2026-0009"]}}}]}`})
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv.URL
	if _, _, err := alpineFetch(t, p); err != nil {
		t.Errorf("two versions differing in case: %v", err)
	}
}

// Item 6's other half: what the refusal of null and blank values must not
// refuse. Every identifier shape the 47 files of 2026-12-14 write builds --
// several identifiers in one row, a note in parentheses, a placeholder
// beside an XSA, identifiers that are not CVEs alone, the version "0" -- and
// the CVEs in them are read as before.
func TestFetch_D190_TheIdentifierShapesSecDBWritesBuild(t *testing.T) {
	records, main321 := alpineFixture(40)
	secdb := map[string]string{
		"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom": main321}),
		"/v3.21/community.json": secdbJSON(map[string]map[string][]string{
			"tcpdump": {"4.9.3-r0": {"CVE-2026-0011 (AoE)", "CVE-2026-0012 (SMB - partially fixed, but SMB printing disabled)"}},
			"zabbix":  {"3.2.7-r0": {"CVE N/A ZBX-11023", "CVE-2026-0013 ZBX-11024"}},
			"xen":     {"4.13.0-r0": {"CVE-????-????? XSA-312", "XSA-313", "CVE-2026-0014, GHSA-q23r-hr55-xmpg"}},
			"gnutls":  {"3.6.14-r0": {"CVE-2026-0015 GNUTLS-SA-2020-06-03"}, "0": {"CVE-2026-0016"}},
			"rust":    {"1.50.0-r0": {"RUSTSEC-2020-0059", "ALPINE-13661", "GCVE-25-2026-09-50-1", "CVE pending (#2039)"}},
		}),
	}
	got, _, progress, err := secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("%v\n%s", err, progress)
	}
	var ids []string
	for id := range got {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	want := "ALPINE-SECDB-CVE-2026-0011 ALPINE-SECDB-CVE-2026-0012 ALPINE-SECDB-CVE-2026-0013 ALPINE-SECDB-CVE-2026-0014 ALPINE-SECDB-CVE-2026-0015"
	if strings.Join(ids, " ") != want {
		t.Errorf("supplement = %v, want %s", ids, want)
	}
}

// secdbFetch runs Fetch over records and secdb, and returns the supplement
// ids, the provenance and the progress.
func secdbFetch(t *testing.T, records, secdb map[string]string) (map[string][]string, store.Provenance, string, error) {
	t.Helper()
	srv, _ := alpineServer(t, records, secdb)
	var progress strings.Builder
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true).WithProgress(&progress)
	p.alpineSecDBURL = srv.URL
	got := map[string][]string{}
	prov, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		if strings.HasPrefix(a.ID, alpineSecDBPrefix) {
			for _, af := range a.Affected {
				got[a.ID] = append(got[a.ID], af.Ecosystem+" "+af.Name)
			}
		}
		return nil
	})
	return got, prov, progress.String(), err
}

// R2, the record `db push` holds the next candidate to
// (secdbFileRegression). Through Fetch: each file read is in
// Provenance.SecDBFiles with the packages it names, counted within that
// file -- a package listed twice in one file once, a package two files
// carry in each -- an empty file at zero, and a file that answered 404 not
// at all; the progress says how many were recorded. A package's history
// trimmed to its newest version leaves the count where it was: secdb drops
// old versions of a large package on its own (dotnet11-runtime, 11 versions
// to 1, in the week to 2026-12-14), and a count of fix pairs would read
// that as a loss. The build itself compares nothing: the 404 of a file is
// still "not published", and the loss is refused at push.
func TestFetch_D190_EachSecDBFileReadIsRecordedInProvenance(t *testing.T) {
	records, main321 := alpineFixture(40)
	// v3.20: main only, as v3.2 publishes no community file.
	records["ALPINE-CVE-2026-0101.json"] = alpineRecord("CVE-2026-0101", "curl", "v3.20", "8.0.0-r0")
	records["ALPINE-CVE-2026-0008.json"] = alpineRecord("CVE-2026-0008", "croc", "v3.21", "10.0.11-r0")
	// aom with an older version beside its 40 pairs at 3.9.1-r0: the
	// history a trim removes.
	history := maps.Clone(main321)
	history["3.9.0-r0"] = []string{"CVE-2024-1001", "CVE-2024-1002"}
	const community = `{"distroversion":"v3.21","reponame":"community","packages":[` +
		`{"pkg":{"name":"croc","secfixes":{"10.0.11-r0":["CVE-2026-0008"]}}},` +
		`{"pkg":{"name":"libpng","secfixes":{"1.6.59-r0":["CVE-2026-46675"]}}},` +
		// croc listed a second time: still one package of this file.
		`{"pkg":{"name":"croc","secfixes":{"10.0.10-r0":["CVE-2026-0008"]}}}]}`
	secdb := map[string]string{
		"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom": history, "libpng": {"1.6.59-r0": {"CVE-2026-46675"}}}),
		// libpng again: counted in this file as well as in main's.
		"/v3.21/community.json": community,
		"/v3.20/main.json":      secdbJSON(map[string]map[string][]string{"curl": {"8.0.0-r0": {"CVE-2026-0101"}}}),
		// v3.20/community answers 404.
	}
	got, prov, progress, err := secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("%v\n%s", err, progress)
	}
	want := map[string]int{"v3.20/main": 1, "v3.21/main": 2, "v3.21/community": 2}
	if !maps.Equal(prov.SecDBFiles, want) {
		t.Errorf("SecDBFiles = %v, want %v (packages named per file)", prov.SecDBFiles, want)
	}
	if got["ALPINE-SECDB-CVE-2026-46675"] == nil {
		t.Errorf("supplement missing: %v", got)
	}
	if !strings.Contains(progress, "osv: alpine secdb (D190): recorded 3 file(s) and the packages each names for `db push` to hold the next build to") {
		t.Errorf("progress does not say what was recorded:\n%s", progress)
	}

	// aom's history trimmed to 3.9.1-r0: two pairs fewer, the same packages.
	secdb["/v3.21/main.json"] = secdbJSON(map[string]map[string][]string{"aom": main321, "libpng": {"1.6.59-r0": {"CVE-2026-46675"}}})
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("trimmed history: %v\n%s", err, progress)
	}
	if !maps.Equal(prov.SecDBFiles, want) {
		t.Errorf("SecDBFiles = %v, want %v (a trimmed history names the same packages)", prov.SecDBFiles, want)
	}

	// An empty list (v3.3's community file) is a file, recorded at zero.
	secdb["/v3.21/community.json"] = secdbJSON(nil)
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("empty community file: %v\n%s", err, progress)
	}
	if want := map[string]int{"v3.20/main": 1, "v3.21/main": 2, "v3.21/community": 0}; !maps.Equal(prov.SecDBFiles, want) {
		t.Errorf("SecDBFiles = %v, want %v (an empty file is recorded at zero)", prov.SecDBFiles, want)
	}

	// The community file answering 404 builds, and is not recorded.
	delete(secdb, "/v3.21/community.json")
	_, prov, progress, err = secdbFetch(t, records, secdb)
	if err != nil {
		t.Fatalf("community file 404: %v\n%s", err, progress)
	}
	if want := map[string]int{"v3.20/main": 1, "v3.21/main": 2}; !maps.Equal(prov.SecDBFiles, want) {
		t.Errorf("SecDBFiles = %v, want %v (a 404 is not recorded)", prov.SecDBFiles, want)
	}
}

// What the walker treats as one key: encoding/json's field match for the
// outer three objects, the exact bytes below them.
func TestSecDBRepeatedKey(t *testing.T) {
	for doc, want := range map[string]string{
		`{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}]}`: "",
		`{"a":1,"A":2}`: `"A" appears twice`,
		`{"packages":[{"pkg":{"secfixes":{"x":["1"],"X":["2"]}}}]}`: "",
		`{"packages":[{"pkg":{"secfixes":{"x":["1"],"x":["2"]}}}]}`: `"x" appears twice`,
		`{"packages":[{"pkg":{"name":"a","Name":"b"}}]}`:            `"Name" appears twice`,
		`{"a":[],"b":{},"c":"x","a":[]}`:                            `"a" appears twice`,
		`null`:                                                      "",
		`[1,{"k":1,"k":2}]`:                                         `"k" appears twice`,
	} {
		err := secdbRepeatedKey([]byte(doc))
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: err = %v, want %q", doc, err, want)
		}
	}
	if foldKey("p"+string(rune(0x212a))+"g") != foldKey("pkg") || foldKey("PKG") != foldKey("pkg") || foldKey("pkh") == foldKey("pkg") {
		t.Error("foldKey does not fold as bytes.EqualFold")
	}
}

// A body over the bound is refused, not read in part.
func TestFetch_D190_AnOversizedSecDBFileFailsTheBuild(t *testing.T) {
	records, main321 := alpineFixture(10)
	good := secdbJSON(map[string]map[string][]string{"aom": main321})
	defer func(n int) { maxSecDBFileBytes = n }(maxSecDBFileBytes)
	maxSecDBFileBytes = len(good) - 1
	srv, _ := alpineServer(t, records, map[string]string{"/v3.21/main.json": good})
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv.URL
	if _, _, err := alpineFetch(t, p); err == nil || !strings.Contains(err.Error(), "/v3.21/main.json: the document is larger than") {
		t.Errorf("err = %v, want the oversized file refused", err)
	}
	maxSecDBFileBytes = len(good)
	if _, _, err := alpineFetch(t, p); err != nil {
		t.Errorf("a file at the bound: %v", err)
	}
}
