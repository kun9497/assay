package scancmd

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/provider/osv"
	"github.com/kun9497/assay/internal/store"
)

// boundDB converts each raw OSV record the way `db build` does and stores
// it, so the test runs from the record GitHub publishes to the verdict.
func boundDB(t *testing.T, records map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ecosystems := map[string]bool{}
	for raw, ecosystem := range records {
		ad, ok, err := osv.Convert([]byte(raw), ecosystem)
		if err != nil || !ok {
			t.Fatalf("convert for %s: %v %t\n%s", ecosystem, err, ok, raw)
		}
		if err := w.Put(ad); err != nil {
			t.Fatal(err)
		}
		ecosystems[ecosystem] = true
	}
	var keys []string
	for e := range ecosystems {
		keys = append(keys, e)
	}
	sort.Strings(keys)
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: keys}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// GitHub writes an advisory that has an upper bound and no patched version
// as "affected: < X, patched: none". OSV has no event for that, so the
// export is a range with `introduced` alone and the bound in the entry's
// database_specific.last_known_affected_version_range. Read without it, the
// range is every version for ever: nothing a user upgrades to clears the
// finding, and 256 entries of the language archives are of this shape
// (review of 2026-12-24, fourth round: nuxt 4, xlsx 0.20.3, Keycloak 26.7.3,
// Undertow 2.4.3 and Mautic 7.2.0 were reported, each past its bound).
//
// OSV's own list of versions for such an entry is enumerated from the open
// range and runs past the bound too, so closing the range alone would leave
// the version reported through the list.
func TestRun_AGitHubRangeWithNoPatchEndsAtTheBoundTheRecordStates(t *testing.T) {
	const (
		maven     = "GHSA-r4kb-0001-0001"
		packagist = "GHSA-r4kb-0002-0002"
		golang    = "GHSA-r4kb-0003-0003"
		npm       = "GHSA-r4kb-0004-0004"
	)
	db := boundDB(t, map[string]string{
		// One open range from 0, with OSV's list running past the bound.
		`{"schema_version":"1.7.0","modified":"2026-12-01T00:00:00Z","id":"` + maven + `","affected":[
		 {"package":{"ecosystem":"Maven","name":"org.example:gateway-core"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
		  "versions":["2.3.0.Final","2.3.18.Final","2.4.0.Beta1","2.4.0.RC4","2.4.3.Final"],
		  "database_specific":{"source":"https://example.invalid/a.json","last_known_affected_version_range":"< 2.4.0.Beta1"}}]}`: "Maven",
		// The bound on the oldest line, and the later lines with their fixes.
		`{"schema_version":"1.7.0","modified":"2026-12-01T00:00:00Z","id":"` + packagist + `","affected":[
		 {"package":{"ecosystem":"Packagist","name":"example/crm-core"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.3.0"}]}],
		  "versions":["1.3.0","4.4.12","4.4.13","5.2.0","7.2.0"],
		  "database_specific":{"last_known_affected_version_range":"< 4.4.13"}},
		 {"package":{"ecosystem":"Packagist","name":"example/crm-core"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"5.0.0"},{"fixed":"5.2.11"}]}],"versions":["5.2.0"]},
		 {"package":{"ecosystem":"Packagist","name":"example/crm-core"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"7.0.0"},{"fixed":"7.1.2"}]}],"versions":["7.1.0"]}]}`: "Packagist",
		// No list at all, as GitHub's Go records are.
		`{"schema_version":"1.7.0","modified":"2026-12-01T00:00:00Z","id":"` + golang + `","affected":[
		 {"package":{"ecosystem":"Go","name":"example.com/svc/agent"},
		  "ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],
		  "database_specific":{"last_known_affected_version_range":"< 1.4.2"}}]}`: "Go",
		// A range that opens above 0.
		`{"schema_version":"1.7.0","modified":"2026-12-01T00:00:00Z","id":"` + npm + `","affected":[
		 {"package":{"ecosystem":"npm","name":"relay-kit"},
		  "ranges":[{"type":"SEMVER","events":[{"introduced":"3.0.0"}]}],
		  "database_specific":{"last_known_affected_version_range":"< 4.0.0"}}]}`: "npm",
	})
	for _, tc := range []struct{ purl, want, bound string }{
		{"pkg:maven/org.example/gateway-core@2.3.18.Final", maven, "2.4.0.Beta1"},
		{"pkg:maven/org.example/gateway-core@2.4.0.Beta1", "", ""},
		// Listed by OSV, and past the bound.
		{"pkg:maven/org.example/gateway-core@2.4.0.RC4", "", ""},
		{"pkg:maven/org.example/gateway-core@2.4.3.Final", "", ""},
		{"pkg:composer/example/crm-core@4.4.12", packagist, "4.4.13"},
		{"pkg:composer/example/crm-core@4.4.13", "", ""},
		{"pkg:composer/example/crm-core@4.9.0", "", ""},
		{"pkg:composer/example/crm-core@7.2.0", "", ""},
		// The lines with a fix are read as they were.
		{"pkg:composer/example/crm-core@5.2.0", packagist, ""},
		{"pkg:composer/example/crm-core@7.1.0", packagist, ""},
		{"pkg:composer/example/crm-core@1.2.9", "", ""},
		{"pkg:golang/example.com/svc/agent@v1.4.1", golang, "1.4.2"},
		{"pkg:golang/example.com/svc/agent@v1.4.2", "", ""},
		{"pkg:golang/example.com/svc/agent@v1.9.0", "", ""},
		{"pkg:npm/relay-kit@3.21.7", npm, "4.0.0"},
		{"pkg:npm/relay-kit@4.0.0", "", ""},
		{"pkg:npm/relay-kit@4.7.1", "", ""},
		{"pkg:npm/relay-kit@2.9.9", "", ""},
	} {
		name, ver, _ := strings.Cut(tc.purl[strings.LastIndex(tc.purl, "/")+1:], "@")
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"`+name+
			`","version":"`+ver+`","purl":"`+tc.purl+`"}]}`)
		r := runQA(t, db, sbom, Options{FailOnUnknown: true, FailOnIncomplete: true})
		var got []string
		for _, f := range r.doc.Findings {
			got = append(got, f.Advisory.ID)
			// D10: the bound is what the version was found below, and it
			// is no fix. Asserted as the sentence, because the version and
			// the bound each appear elsewhere in a finding.
			sentence := "and below " + tc.bound + ", where the range the advisory states as affected ends, with no fixed version recorded"
			if said := strings.Contains(f.Evidence.Reason, sentence); said != (tc.bound != "") {
				t.Errorf("%s: reason %q; the bound is named when it is what closed the range (%q), and only then", tc.purl, f.Evidence.Reason, tc.bound)
			}
			if tc.bound != "" && (f.Evidence.Fixed != "" || f.AdvisedFix != "") {
				t.Errorf("%s: fixed %q, advised %q; a bound is no fix", tc.purl, f.Evidence.Fixed, f.AdvisedFix)
			}
		}
		wantCode := 0
		if tc.want != "" {
			wantCode = 1
		}
		if strings.Join(got, " ") != tc.want || r.code != wantCode || len(r.doc.Skipped) != 0 {
			t.Errorf("%s: findings %v, exit %d, %d skipped; want [%s], exit %d, none skipped\n%s", tc.purl, got, r.code, len(r.doc.Skipped), tc.want, wantCode, r.out)
		}
	}
}

// What the bound is NOT read from. Each of these is reported as before.
func TestRun_ARangeIsLeftOpenWhenItsBoundDoesNotCloseIt(t *testing.T) {
	entry := func(id, ecosystem, name, events, specific string) (string, string) {
		return `{"schema_version":"1.7.0","modified":"2026-12-01T00:00:00Z","id":"` + id + `","affected":[
		 {"package":{"ecosystem":"` + ecosystem + `","name":"` + name + `"},
		  "ranges":[{"type":"ECOSYSTEM","events":[` + events + `]}]` + specific + `}]}`, ecosystem
	}
	records := map[string]string{}
	add := func(raw, ecosystem string) { records[raw] = ecosystem }
	// No bound stated: the range is open because the record says so.
	add(entry("GHSA-r4kb-0011-0011", "npm", "open-kit", `{"introduced":"0"}`, ``))
	// An inclusive bound on an open range: no entry of the archives has one
	// (GitHub writes those as last_affected), so the shape is not guessed at.
	add(entry("GHSA-r4kb-0012-0012", "npm", "inclusive-kit", `{"introduced":"0"}`, `,"database_specific":{"last_known_affected_version_range":"<= 1.2.3"}`))
	// A bound that is no version of the ecosystem.
	add(entry("GHSA-r4kb-0013-0013", "npm", "unreadable-kit", `{"introduced":"0"}`, `,"database_specific":{"last_known_affected_version_range":"< one.two"}`))
	// A bound at or below the version the range opens at: the window it
	// would leave is empty, and a record is not read into saying nothing.
	add(entry("GHSA-r4kb-0014-0014", "npm", "contrary-kit", `{"introduced":"5.0.0"}`, `,"database_specific":{"last_known_affected_version_range":"< 4.0.0"}`))
	// Two bounds in one string.
	add(entry("GHSA-r4kb-0015-0015", "npm", "twofold-kit", `{"introduced":"0"}`, `,"database_specific":{"last_known_affected_version_range":"< 1.0.0, < 2.0.0"}`))
	// A fix beside the bound: the record's own close stands, and the
	// versions between the two are reported with that fix.
	add(entry("GHSA-r4kb-0016-0016", "PyPI", "fixed-kit", `{"introduced":"0"},{"fixed":"5.8.1"}`, `,"database_specific":{"last_known_affected_version_range":"< 5.8.0"}`))
	db := boundDB(t, records)
	for _, tc := range []struct{ purl, want, fixed string }{
		{"pkg:npm/open-kit@9.9.9", "GHSA-r4kb-0011-0011", ""},
		{"pkg:npm/inclusive-kit@9.9.9", "GHSA-r4kb-0012-0012", ""},
		{"pkg:npm/unreadable-kit@9.9.9", "GHSA-r4kb-0013-0013", ""},
		{"pkg:npm/contrary-kit@5.1.0", "GHSA-r4kb-0014-0014", ""},
		{"pkg:npm/contrary-kit@3.0.0", "", ""},
		{"pkg:npm/twofold-kit@9.9.9", "GHSA-r4kb-0015-0015", ""},
		{"pkg:pypi/fixed-kit@5.8.0", "GHSA-r4kb-0016-0016", "5.8.1"},
		{"pkg:pypi/fixed-kit@5.8.1", "", ""},
	} {
		name, ver, _ := strings.Cut(tc.purl[strings.LastIndex(tc.purl, "/")+1:], "@")
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"`+name+
			`","version":"`+ver+`","purl":"`+tc.purl+`"}]}`)
		r := runQA(t, db, sbom, Options{FailOnUnknown: true, FailOnIncomplete: true})
		var got []string
		for _, f := range r.doc.Findings {
			got = append(got, f.Advisory.ID)
			if f.Evidence.Fixed != tc.fixed || strings.Contains(f.Evidence.Reason, "where the range the advisory states") {
				t.Errorf("%s: fixed %q, reason %q; want fixed %q and no bound named", tc.purl, f.Evidence.Fixed, f.Evidence.Reason, tc.fixed)
			}
		}
		if strings.Join(got, " ") != tc.want || r.code == 2 || len(r.doc.Skipped) != 0 {
			t.Errorf("%s: findings %v, exit %d, %d skipped; want [%s]\n%s", tc.purl, got, r.code, len(r.doc.Skipped), tc.want, r.out)
		}
	}
}
