package osv

import (
	"context"
	"fmt"
	"maps"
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

// secdbFetch runs Fetch with seed handed to the provider as a seeded build
// hands it (nil seed: an unseeded build, SeedFrom never called), and returns
// the supplement ids, the provenance and the progress.
func secdbFetch(t *testing.T, records, secdb map[string]string, seed *store.Provenance) (map[string][]string, store.Provenance, string, error) {
	t.Helper()
	srv, _ := alpineServer(t, records, secdb)
	var progress strings.Builder
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true).WithProgress(&progress)
	p.alpineSecDBURL = srv.URL
	if seed != nil {
		p.SeedFrom(*seed)
	}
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

// R2, the loss of a file that existed. Through Fetch on a seeded build: a
// file the seed's build read is read again and holds about as many pairs,
// or the build fails naming it and the switch. A file never recorded that
// answers 404 is still "not published", and a file recorded empty that is
// still empty builds.
func TestFetch_D190_ASeededBuildHoldsEachSecDBFileToTheSeedsRecord(t *testing.T) {
	records, main321 := alpineFixture(40)
	// v3.20: main only, as v3.2 publishes no community file.
	records["ALPINE-CVE-2026-0101.json"] = alpineRecord("CVE-2026-0101", "curl", "v3.20", "8.0.0-r0")
	main320 := secdbJSON(map[string]map[string][]string{"curl": {"8.0.0-r0": {"CVE-2026-0101"}}})
	community := func(n int) string {
		fixes := map[string][]string{}
		for i := 1; i <= n; i++ {
			fixes[fmt.Sprintf("1.%d-r0", i)] = []string{fmt.Sprintf("CVE-2026-2%03d", i)}
		}
		return secdbJSON(map[string]map[string][]string{"croc": fixes})
	}
	// Twenty community pairs, so one fewer is inside the tolerance
	// (ceil(5%) = 1) and two fewer is not. The archive knows them, so they
	// are pairs and not supplement records: what is held is the count.
	for i := 1; i <= 20; i++ {
		cve := fmt.Sprintf("CVE-2026-2%03d", i)
		records["ALPINE-"+cve+".json"] = alpineRecord(cve, "croc", "v3.21", fmt.Sprintf("1.%d-r0", i))
	}
	full := map[string]string{
		// libpng's pair is written twice in one version's rows: one pair.
		"/v3.21/main.json":      secdbJSON(map[string]map[string][]string{"aom": main321, "libpng": {"1.6.59-r0": {"CVE-2026-46675", "CVE-2026-46675 XSA-1"}}}),
		"/v3.21/community.json": community(20),
		"/v3.20/main.json":      main320,
	}
	// The first build: no seed record, nothing compared, the baseline
	// recorded and said to be.
	got, prov, progress, err := secdbFetch(t, records, full, nil)
	if err != nil {
		t.Fatalf("first build: %v\n%s", err, progress)
	}
	want := map[string]int{"v3.20/main": 1, "v3.21/main": 41, "v3.21/community": 20}
	if !maps.Equal(prov.SecDBFiles, want) {
		t.Fatalf("SecDBFiles = %v, want %v", prov.SecDBFiles, want)
	}
	if got["ALPINE-SECDB-CVE-2026-46675"] == nil {
		t.Fatalf("supplement missing on the first build: %v", got)
	}
	if !strings.Contains(progress, "osv: alpine secdb (D190): no per-file record in a seed to hold these files to; recorded 3 file(s) as the baseline") {
		t.Errorf("the first build does not say it recorded the baseline:\n%s", progress)
	}
	// A seed that recorded nothing (built before the record, or with the
	// supplement off) is the same first build.
	if _, _, progress, err := secdbFetch(t, records, full, &store.Provenance{}); err != nil ||
		!strings.Contains(progress, "recorded 3 file(s) as the baseline") {
		t.Errorf("seed without a record: err %v\n%s", err, progress)
	}

	seed := prov
	with := func(path, body string) map[string]string {
		m := maps.Clone(full)
		if body == "" {
			delete(m, path)
		} else {
			m[path] = body
		}
		return m
	}
	for name, tc := range map[string]struct {
		secdb map[string]string
		want  string // "" builds
	}{
		"the same files":            {full, ""},
		"one pair fewer":            {with("/v3.21/community.json", community(19)), ""},
		"a pair more":               {with("/v3.21/community.json", community(21)), ""},
		"two pairs fewer":           {with("/v3.21/community.json", community(18)), "v3.21/community 20 -> 18"},
		"a recorded file now 404s":  {with("/v3.21/community.json", ""), "/v3.21/community.json answers 404, and the seed's build read it with 20 fix pair(s)"},
		"a recorded file now empty": {with("/v3.21/community.json", secdbJSON(nil)), "v3.21/community 20 -> 0"},
		// The release's only file: the per-release zero guard would refuse
		// it too, and the seed comparison, which runs first, names it.
		"a one-pair file now empty": {with("/v3.20/main.json", `{"distroversion":"v3.20","reponame":"main","packages":[]}`), "v3.20/main 1 -> 0"},
		// v3.20's community file was never recorded: its 404 is still a
		// repository the release does not publish.
		"a file never recorded 404s": {full, ""},
	} {
		got, prov, progress, err := secdbFetch(t, records, tc.secdb, &seed)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if !strings.Contains(progress, "osv: alpine secdb (D190): 3 file(s) held to the seed's per-file record (3 recorded there); none lost") {
				t.Errorf("%s: progress does not say what was compared:\n%s", name, progress)
			}
			if prov.SecDBFiles["v3.21/community"] == 0 {
				t.Errorf("%s: SecDBFiles = %v", name, prov.SecDBFiles)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "set ALPINE_SECDB_ENABLE=0 to build without it") {
			t.Errorf("%s: err = %v, want %q and the switch", name, err, tc.want)
		}
		if len(got) > 0 {
			t.Errorf("%s: supplement records emitted by a build that failed: %v", name, got)
		}
	}
}

// A one-pair file emptied is a fall at any size (store.CountFell), and it is
// the seed comparison that refuses it when the release's other file still
// holds pairs -- the per-release zero guard cannot.
func TestFetch_D190_ASeededBuildRefusesAOnePairFileGoneEmpty(t *testing.T) {
	records, main321 := alpineFixture(40)
	records["ALPINE-CVE-2026-0008.json"] = alpineRecord("CVE-2026-0008", "croc", "v3.21", "10.0.11-r0")
	main := secdbJSON(map[string]map[string][]string{"aom": main321})
	seed := store.Provenance{SecDBFiles: map[string]int{"v3.21/main": 40, "v3.21/community": 1}}
	_, _, _, err := secdbFetch(t, records, map[string]string{"/v3.21/main.json": main,
		"/v3.21/community.json": `{"distroversion":"v3.21","reponame":"community","packages":[]}`}, &seed)
	if err == nil || !strings.Contains(err.Error(), "v3.21/community 1 -> 0") {
		t.Errorf("err = %v, want the emptied community file named", err)
	}
	// The same file holding its pair builds.
	if _, _, _, err := secdbFetch(t, records, map[string]string{"/v3.21/main.json": main,
		"/v3.21/community.json": secdbJSON(map[string]map[string][]string{"croc": {"10.0.11-r0": {"CVE-2026-0008"}}})}, &seed); err != nil {
		t.Errorf("unchanged: %v", err)
	}
}

// A file recorded with an empty list (v3.3's community file) that is still
// empty builds; a release the archive no longer covers is not asked for and
// its recorded files are not compared.
func TestFetch_D190_ASeededBuildKeepsWhatIsLegitimatelyEmptyOrNotAsked(t *testing.T) {
	records, main321 := alpineFixture(10)
	main := secdbJSON(map[string]map[string][]string{"aom": main321})
	seed := store.Provenance{SecDBFiles: map[string]int{"v3.21/main": 10, "v3.21/community": 0, "v3.19/main": 500}}
	_, prov, progress, err := secdbFetch(t, records, map[string]string{"/v3.21/main.json": main, "/v3.21/community.json": secdbJSON(nil)}, &seed)
	if err != nil {
		t.Fatalf("%v\n%s", err, progress)
	}
	if want := map[string]int{"v3.21/main": 10, "v3.21/community": 0}; !maps.Equal(prov.SecDBFiles, want) {
		t.Errorf("SecDBFiles = %v, want %v (an empty file is recorded at zero)", prov.SecDBFiles, want)
	}
	// The empty file, recorded at zero, now answering 404 was a file and is
	// lost.
	_, _, _, err = secdbFetch(t, records, map[string]string{"/v3.21/main.json": main}, &seed)
	if err == nil || !strings.Contains(err.Error(), "/v3.21/community.json answers 404, and the seed's build read it with 0 fix pair(s)") {
		t.Errorf("err = %v, want the recorded empty file's 404 refused", err)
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
