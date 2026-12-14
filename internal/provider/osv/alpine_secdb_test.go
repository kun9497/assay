package osv

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// D190. alpineRecord is an ALPINE-CVE record as OSV exports it.
func alpineRecord(cve, pkg, release, fixed string) string {
	return `{"id":"ALPINE-` + cve + `","upstream":["` + cve + `"],"affected":[{"package":{"name":"` + pkg + `","ecosystem":"Alpine:` + release +
		`"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]}`
}

// alpineFixture is an archive of n aom CVEs on v3.21 and a secdb that lists
// the same ones, so a test's own rows are a small share of the pairs.
func alpineFixture(n int) (records map[string]string, main321 map[string][]string) {
	records = map[string]string{}
	main321 = map[string][]string{}
	for i := 1; i <= n; i++ {
		cve := fmt.Sprintf("CVE-2024-10%02d", i)
		records["ALPINE-"+cve+".json"] = alpineRecord(cve, "aom", "v3.21", "3.9.1-r0")
		main321["3.9.1-r0"] = append(main321["3.9.1-r0"], cve)
	}
	return records, main321
}

func secdbJSON(pkgs map[string]map[string][]string) string {
	var names []string
	for n := range pkgs {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		var fixes []string
		var vs []string
		for v := range pkgs[n] {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		for _, v := range vs {
			fixes = append(fixes, `"`+v+`":["`+strings.Join(pkgs[n][v], `","`)+`"]`)
		}
		out = append(out, `{"pkg":{"name":"`+n+`","secfixes":{`+strings.Join(fixes, ",")+`}}}`)
	}
	return secdbHead + `"packages":[` + strings.Join(out, ",") + `]}`
}

// secdbHead opens every secdbJSON fixture; alpineServer rewrites it to the
// release and repository of the path it serves the fixture at.
const secdbHead = `{"distroversion":"v3.21","reponame":"main",`

// alpineServer serves the archive and secdb files by path, and records the
// secdb paths requested.
func alpineServer(t *testing.T, records map[string]string, secdb map[string]string) (*httptest.Server, *[]string) {
	t.Helper()
	body := zipWith(t, records)
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/all.zip") {
			w.Write(body)
			return
		}
		asked = append(asked, r.URL.Path)
		doc, ok := secdb[r.URL.Path]
		switch {
		case !ok:
			http.NotFound(w, r)
		case strings.HasPrefix(doc, "status "):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			// A fixture written by secdbJSON is the file at whatever
			// path it is served from, as a real one names its own
			// release and repository. One written by hand is served as
			// written, which is how a test serves a file that is not
			// the one asked for.
			if parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/"); len(parts) == 2 {
				doc = strings.Replace(doc, secdbHead, `{"distroversion":"`+parts[0]+`","reponame":"`+strings.TrimSuffix(parts[1], ".json")+`",`, 1)
			}
			// main is the newer file and is read first: the newest of
			// the files is what the line reports, not the last one read.
			lm := "Fri, 04 Dec 2026 02:11:03 GMT"
			if strings.HasSuffix(r.URL.Path, "/community.json") {
				lm = "Thu, 03 Dec 2026 02:11:03 GMT"
			}
			w.Header().Set("Last-Modified", lm)
			w.Write([]byte(doc))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &asked
}

func alpineFetch(t *testing.T, p *Provider) (map[string][]string, int, error) {
	t.Helper()
	got := map[string][]string{}
	prov, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		for _, aff := range a.Affected {
			for _, rng := range aff.Ranges {
				fixed := ""
				for _, e := range rng.Events {
					if e.Fixed != "" {
						fixed = e.Fixed
					}
				}
				got[a.ID] = append(got[a.ID], aff.Ecosystem+" "+aff.Name+" "+fixed)
			}
		}
		return nil
	})
	for id := range got {
		sort.Strings(got[id])
	}
	return got, prov.Records, err
}

// The caller's test: through Fetch, a fix secdb records and the archive
// does not becomes a record under the supplement's own id, and one the
// archive has is left to the archive.
func TestFetch_D190_AddsTheFixesOSVsAlpineFeedLacks(t *testing.T) {
	records, main321 := alpineFixture(40)
	// The archive knows this CVE on v3.20 only; secdb also fixes it on v3.21.
	records["ALPINE-CVE-2026-0001.json"] = alpineRecord("CVE-2026-0001", "curl", "v3.20", "8.0.0-r0")
	// Withdrawn in the archive: not put back.
	records["ALPINE-CVE-2026-0002.json"] = strings.Replace(alpineRecord("CVE-2026-0002", "curl", "v3.21", "8.0.0-r0"), `{"id"`, `{"withdrawn":"2026-01-01T00:00:00Z","id"`, 1)
	secdb := map[string]string{
		"/v3.21/main.json": secdbJSON(map[string]map[string][]string{
			"aom": main321,
			"curl": {
				"8.0.0-r0": {"CVE-2026-0001", "CVE-2026-0002"},
			},
			"libpng": {
				// A CVE OSV's copy of NVD does not hold; the second
				// identifier of a row; one with a trailing comma; and
				// identifiers that are not CVEs.
				"1.6.59-r0": {"CVE-2026-46675", "CVE-2026-0003 CVE-2026-0004 XSA-295", "CVE-2026-0005, GHSA-aaaa-bbbb-cccc",
					// Written as CVEs and not ones: counted, not read.
					"CVE-2017-17434-1", "CVE-2021-35940.patch CVE_2019-2426"},
				// secdb's "not affected".
				"0": {"CVE-2026-0006"},
			},
			"varnish": {
				// A version the apk comparer does not read.
				"7.6.4.-r0": {"CVE-2026-0007"},
			},
		}),
		"/v3.20/main.json": secdbJSON(map[string]map[string][]string{"curl": {"8.0.0-r0": {"CVE-2026-0001"}}}),
		// v3.20 publishes no community file; v3.21's adds one pair, and
		// repeats one of main's, which is one pair and not two.
		"/v3.21/community.json": secdbJSON(map[string]map[string][]string{"croc": {"10.0.11-r0": {"CVE-2026-0008"}},
			"libpng": {"1.6.59-r0": {"CVE-2026-46675"}}}),
	}
	srv, asked := alpineServer(t, records, secdb)
	var progress strings.Builder
	p := New([]string{"Alpine"}, srv.URL).WithProgress(&progress).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv.URL
	got, n, err := alpineFetch(t, p)
	if err != nil {
		t.Fatalf("Fetch: %v\n%s", err, progress.String())
	}
	want := map[string][]string{
		"ALPINE-SECDB-CVE-2026-0001":  {"Alpine:v3.21 curl 8.0.0-r0"},
		"ALPINE-SECDB-CVE-2026-46675": {"Alpine:v3.21 libpng 1.6.59-r0"},
		"ALPINE-SECDB-CVE-2026-0003":  {"Alpine:v3.21 libpng 1.6.59-r0"},
		"ALPINE-SECDB-CVE-2026-0004":  {"Alpine:v3.21 libpng 1.6.59-r0"},
		"ALPINE-SECDB-CVE-2026-0005":  {"Alpine:v3.21 libpng 1.6.59-r0"},
		"ALPINE-SECDB-CVE-2026-0008":  {"Alpine:v3.21 croc 10.0.11-r0"},
	}
	var extra []string
	for id, entries := range got {
		if !strings.HasPrefix(id, alpineSecDBPrefix) {
			continue
		}
		if w, ok := want[id]; !ok || strings.Join(entries, "|") != strings.Join(w, "|") {
			extra = append(extra, id+" "+strings.Join(entries, "|"))
		}
		delete(want, id)
	}
	if len(extra) > 0 || len(want) > 0 {
		t.Errorf("supplement records: unexpected %v, missing %v", extra, want)
	}
	// The archive's own records are as they were, and counted with the six.
	if got["ALPINE-CVE-2026-0001"] == nil || got["ALPINE-CVE-2026-0002"] != nil || n != 41+6 {
		t.Errorf("archive records: 0001 %v, withdrawn 0002 %v, %d records in all; want 0001 kept, 0002 dropped, 47", got["ALPINE-CVE-2026-0001"], got["ALPINE-CVE-2026-0002"], n)
	}
	sort.Strings(*asked)
	if strings.Join(*asked, " ") != "/v3.20/community.json /v3.20/main.json /v3.21/community.json /v3.21/main.json" {
		t.Errorf("secdb requests = %v, want main and community for the two releases the archive covers", *asked)
	}
	// 40 aom + 2 curl + 4 libpng + 1 varnish on v3.21 main, 1 on v3.20, 1 community.
	const line = "osv: alpine secdb (D190): 3 file(s) read (1 not published), 49 fix pair(s), newest file 2026-12-04T02:11:03Z; " +
		"7 absent from OSV's archive: 6 record(s) added, 1 pair(s) with a version this does not read; " +
		"3 identifier(s) written as a CVE and not one, not read\n"
	if !strings.Contains(progress.String(), line) {
		t.Errorf("progress lacks %q:\n%s", line, progress.String())
	}
}

// Off, which is New()'s default: secdb is not requested, nothing is added,
// and the build says what it did not consult. And a build that does not
// fetch Alpine does neither.
func TestFetch_D190_DisabledAndWithoutAlpine(t *testing.T) {
	records, main321 := alpineFixture(10)
	secdb := map[string]string{"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom": main321, "libpng": {"1.6.59-r0": {"CVE-2026-46675"}}})}
	srv, asked := alpineServer(t, records, secdb)
	var progress strings.Builder
	p := New([]string{"Alpine"}, srv.URL).WithProgress(&progress)
	p.alpineSecDBURL = srv.URL
	got, n, err := alpineFetch(t, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(*asked) != 0 || got["ALPINE-SECDB-CVE-2026-46675"] != nil || n != 10 {
		t.Errorf("requests %v, supplement %v, %d records; want none, none, 10", *asked, got["ALPINE-SECDB-CVE-2026-46675"], n)
	}
	if !strings.Contains(progress.String(), alpineSecDBDisabledDisclosure+"\n") {
		t.Errorf("progress lacks the disclosure:\n%s", progress.String())
	}

	srv2, asked2 := alpineServer(t, map[string]string{"GHSA-x.json": `{"id":"GHSA-x","affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`}, secdb)
	progress.Reset()
	p = New([]string{"npm"}, srv2.URL).WithProgress(&progress).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv2.URL
	if _, _, err := alpineFetch(t, p); err != nil {
		t.Fatal(err)
	}
	if len(*asked2) != 0 || strings.Contains(progress.String(), "alpine") || strings.Contains(progress.String(), "ALPINE") {
		t.Errorf("requests %v, progress %q; want neither a request nor a line about Alpine", *asked2, progress.String())
	}
}

// A secdb that cannot be used stops the build and names the switch.
func TestFetch_D190_AnUnusableSecDBFailsTheBuild(t *testing.T) {
	records, main321 := alpineFixture(10)
	good := secdbJSON(map[string]map[string][]string{"aom": main321})
	for name, tc := range map[string]struct {
		secdb map[string]string
		want  string
	}{
		"a server error": {map[string]string{"/v3.21/main.json": "status 500"}, "500"},
		"not JSON":       {map[string]string{"/v3.21/main.json": "<html>"}, "/v3.21/main.json"},
		"nothing there":  {map[string]string{}, "no fix pair was read for Alpine:v3.21"},
		// A file with secdb's envelope and an empty list is a file (v3.3's
		// community file is one); a release whose files hold no pair at
		// all is not a quiet release.
		"no fix pair": {map[string]string{"/v3.21/main.json": secdbJSON(nil)}, "no fix pair was read for Alpine:v3.21"},
		// Codex review 2026-12-14, R7: a body that parses is not yet the
		// file. Each of these was read as an empty file, or as this
		// release's, and the build succeeded without the supplement or
		// with another release's fixes.
		"a null body":          {map[string]string{"/v3.21/main.json": good, "/v3.21/community.json": `null`}, "/v3.21/community.json: the document has no packages list"},
		"an empty object":      {map[string]string{"/v3.21/main.json": good, "/v3.21/community.json": `{}`}, "/v3.21/community.json: the document has no packages list"},
		"a null packages list": {map[string]string{"/v3.21/main.json": good, "/v3.21/community.json": `{"distroversion":"v3.21", "reponame":"community", "packages":null}`}, "/v3.21/community.json: the document has no packages list"},
		"another release's file": {map[string]string{"/v3.21/main.json": `{"distroversion":"v3.25", "reponame":"main", "packages":[{"pkg":{"name":"aom","secfixes":{"3.9.1-r0":["CVE-2026-1000"]}}}]}`},
			`the document says it is "v3.25" "main", not v3.21 main`},
		"another repository's file": {map[string]string{"/v3.21/main.json": good, "/v3.21/community.json": `{"distroversion":"v3.21", "reponame":"main", "packages":[]}`},
			`the document says it is "v3.21" "main", not v3.21 community`},
		"a file that names nothing": {map[string]string{"/v3.21/main.json": `{"packages":[]}`}, `the document says it is "" "", not v3.21 main`},
		"data after the document":   {map[string]string{"/v3.21/main.json": good + "<html>gateway error</html>"}, "/v3.21/main.json: data follows the JSON document"},
		// Every pair absent: the two no longer name things alike. Stored,
		// the whole feed would be duplicated under the supplement's ids.
		"a join that no longer meets": {map[string]string{"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom-renamed": main321})},
			"10 of 10 secdb fix pair(s) have no record in OSV's Alpine archive"},
		// Three absent of thirteen is over a fifth.
		"over a fifth absent": {map[string]string{"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom": main321,
			"x": {"1.0-r0": {"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"}}})}, "3 of 13 secdb fix pair(s)"},
	} {
		srv, _ := alpineServer(t, records, tc.secdb)
		p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
		p.alpineSecDBURL = srv.URL
		got, _, err := alpineFetch(t, p)
		if err == nil || !strings.Contains(err.Error(), "alpine secdb: ") || !strings.Contains(err.Error(), tc.want) ||
			!strings.Contains(err.Error(), "set ALPINE_SECDB_ENABLE=0 to build without it") {
			t.Errorf("%s: err = %v, want an alpine secdb error naming %q and the switch", name, err, tc.want)
		}
		for id := range got {
			if strings.HasPrefix(id, alpineSecDBPrefix) {
				t.Errorf("%s: %s was emitted by a supplement that failed", name, id)
			}
		}
	}
	// What a release legitimately serves still builds: a repository with an
	// empty list beside one that has fixes, and a repository it does not
	// publish at all.
	for name, secdb := range map[string]map[string]string{
		"an empty community file": {"/v3.21/main.json": good, "/v3.21/community.json": secdbJSON(nil)},
		"no community file":       {"/v3.21/main.json": good},
		"a trailing newline":      {"/v3.21/main.json": good + "\n"},
	} {
		srv, _ := alpineServer(t, records, secdb)
		p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
		p.alpineSecDBURL = srv.URL
		if _, _, err := alpineFetch(t, p); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Two absent of twelve is under a fifth, and builds.
	srv, _ := alpineServer(t, records, map[string]string{"/v3.21/main.json": secdbJSON(map[string]map[string][]string{"aom": main321,
		"x": {"1.0-r0": {"CVE-2026-0001", "CVE-2026-0002"}}})})
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv.URL
	if _, _, err := alpineFetch(t, p); err != nil {
		t.Errorf("two absent of twelve: %v", err)
	}
}

// What the archive is taken to hold: a CVE named by a record's id, its
// aliases, its upstream or its related list, for each Alpine package and
// release the record names, and nothing for another ecosystem.
func TestAlpineCoverage_Observe(t *testing.T) {
	c := newAlpineCoverage()
	c.observe([]byte(`{"id":"ALPINE-CVE-2024-0001","aliases":["CVE-2024-0002"],"upstream":["CVE-2024-0003"],"related":["CVE-2024-0004","XSA-1"],
		"affected":[{"package":{"name":"a","ecosystem":"Alpine:v3.21"}},{"package":{"name":"b","ecosystem":"Alpine:v3.20"}},{"package":{"name":"c","ecosystem":"Debian:12"}}]}`))
	c.observe([]byte(`not json`))
	var got []string
	for k := range c.triples {
		got = append(got, strings.ReplaceAll(k, "\x00", " "))
	}
	sort.Strings(got)
	want := []string{
		"Alpine:v3.20 b CVE-2024-0001", "Alpine:v3.20 b CVE-2024-0002", "Alpine:v3.20 b CVE-2024-0003", "Alpine:v3.20 b CVE-2024-0004",
		"Alpine:v3.21 a CVE-2024-0001", "Alpine:v3.21 a CVE-2024-0002", "Alpine:v3.21 a CVE-2024-0003", "Alpine:v3.21 a CVE-2024-0004",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("triples = %v\nwant %v", got, want)
	}
	var none *alpineCoverage
	none.observe([]byte(`{}`)) // nil-safe
}

// What a supplement record is: the archive's shape, so everything that
// reads an ALPINE-CVE record reads this one. The CVE is in upstream, which
// is what joins it to a rating and to another database's record.
func TestFetch_D190_TheRecordIsShapedLikeTheArchives(t *testing.T) {
	records, main321 := alpineFixture(10)
	srv, _ := alpineServer(t, records, map[string]string{"/v3.21/main.json": secdbJSON(map[string]map[string][]string{
		"aom": main321, "libpng": {"1.6.59-r0": {"CVE-2026-46675"}}})})
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv.URL
	var got *advisory.Advisory
	if _, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		if a.ID == "ALPINE-SECDB-CVE-2026-46675" {
			got = &a
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("no supplement record")
	}
	if got.Database != "ALPINE" || len(got.Upstream) != 1 || got.Upstream[0] != "CVE-2026-46675" || len(got.Aliases) != 0 ||
		got.Kind != advisory.KindVulnerability || !strings.Contains(got.Summary, "secdb") || !strings.Contains(got.Summary, "CVE-2026-46675") ||
		got.Modified.Format("2006-01-02") != "2026-12-04" {
		t.Errorf("record = %+v", *got)
	}
	if len(got.Affected) != 1 || len(got.Affected[0].Ranges) != 1 || got.Affected[0].Ranges[0].Type != advisory.RangeEcosystem ||
		len(got.Affected[0].Ranges[0].Events) != 2 || got.Affected[0].Ranges[0].Events[0].Introduced != "0" || got.Affected[0].Ranges[0].Events[1].Fixed != "1.6.59-r0" {
		t.Errorf("affected = %+v", got.Affected)
	}
}

// Branch review: one CVE fixed at two versions of one package is one range
// carrying both fixes, as OSV writes the same secdb row, in version order.
// Two ranges from 0 reported a build between the two as affected.
func TestFetch_D190_TwoFixesOfOneCVEAreOneRange(t *testing.T) {
	records, main321 := alpineFixture(20)
	srv, _ := alpineServer(t, records, map[string]string{"/v3.21/main.json": secdbJSON(map[string]map[string][]string{
		"aom": main321,
		// 1.10 sorts before 1.9 as text and after it as a version.
		"docker": {"1.10.0-r0": {"CVE-2026-9999"}, "1.9.0-r0": {"CVE-2026-9999"}},
		"other":  {"2.0-r0": {"CVE-2026-9999"}},
	})})
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv.URL
	var got []string
	if _, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		if a.ID != "ALPINE-SECDB-CVE-2026-9999" {
			return nil
		}
		for _, aff := range a.Affected {
			for _, rng := range aff.Ranges {
				var ev []string
				for _, e := range rng.Events {
					ev = append(ev, e.Introduced+e.Fixed)
				}
				got = append(got, aff.Name+" "+strings.Join(ev, " "))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := "docker 0 1.9.0-r0 1.10.0-r0|other 0 2.0-r0"; strings.Join(got, "|") != want {
		t.Errorf("ranges = %v, want %s", got, want)
	}
}

// The guard is "more than a fifth": exactly a fifth builds.
func TestFetch_D190_ExactlyAFifthAbsentBuilds(t *testing.T) {
	records, main321 := alpineFixture(8)
	srv, _ := alpineServer(t, records, map[string]string{"/v3.21/main.json": secdbJSON(map[string]map[string][]string{
		"aom": main321, "x": {"1.0-r0": {"CVE-2026-0001", "CVE-2026-0002"}}})})
	p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
	p.alpineSecDBURL = srv.URL
	if _, _, err := alpineFetch(t, p); err != nil {
		t.Errorf("two absent of ten: %v", err)
	}
}
