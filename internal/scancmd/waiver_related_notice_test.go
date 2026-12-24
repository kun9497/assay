package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// Canonical's record for one CVE lists in `related` every USN that ever
// mentioned that CVE, for whatever package and release, and the matcher
// keeps those ids among the finding's identifiers so that the report and
// --explain can show them. A waiver read them as names of the finding: a
// rule for the rsync notice USN-5573-1 suppressed zlib's critical
// UBUNTU-CVE-2022-37434, and 50 of the 84 findings on jammy's libssl3 could
// be waived by a notice of another package or release (review of
// 2026-12-24, fourth round). D172 had said it: a notice is no name of the
// CVE findings it announced, and a waiver naming one matches nothing once
// the notice is folded.
func TestRun_AWaiverNamingANoticeWaivesNoCVEFinding(t *testing.T) {
	const (
		eco      = "Ubuntu:22.04:LTS"
		cve      = "CVE-2031-7201"
		ubuntu   = "UBUNTU-CVE-2031-7201"
		ownUSN   = "USN-7201-1" // zlib's notice for the CVE: folds into its finding
		otherUSN = "USN-7299-1" // a notice of another package that mentions the CVE
		kept     = "USN-7250-1" // a notice that stays a finding: its CVE is not reported
		purl     = "pkg:deb/ubuntu/zlib1g@1:1.2.11.dfsg-2ubuntu9.1?arch=amd64&distro=ubuntu-22.04&upstream=zlib"
	)
	crit := []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	zlib := []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
		Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2ubuntu9.2"}}}}}}
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []advisory.Advisory{
		// It relates to kept as well: a waiver of that notice waives the
		// notice's own finding, and is then told nothing about this one.
		{ID: ubuntu, Database: "UBUNTU", Upstream: []string{cve}, Related: []string{ownUSN, otherUSN, kept}, Affected: zlib, Severity: crit},
		{ID: ownUSN, Database: "USN", Upstream: []string{cve, ubuntu}, Affected: zlib},
		{ID: kept, Database: "USN", Upstream: []string{"CVE-2031-7250"}, Affected: zlib},
	} {
		a.Kind = advisory.KindVulnerability
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib1g",`+
		`"version":"1:1.2.11.dfsg-2ubuntu9.1","purl":"`+purl+`"}]}`)

	const noticeWarning = "names a distributor's notice"
	for _, tc := range []struct {
		name, waive string
		reported    string // the ids still reported, joined
		suppressed  string // the ids suppressed, joined
		code        int
		warns       bool // the scan says why the notice waived nothing
	}{
		{"another package's notice", otherUSN, ubuntu + " " + kept, "", 1, true},
		{"the finding's own folded notice", ownUSN, ubuntu + " " + kept, "", 1, true},
		{"the notice in lower case", strings.ToLower(otherUSN), ubuntu + " " + kept, "", 1, true},
		// Controls: the names the finding does have, and a notice that is a
		// finding of its own, are waived as before.
		{"the CVE", cve, kept, ubuntu, 0, false},
		{"Canonical's id for the CVE", ubuntu, kept, ubuntu, 0, false},
		{"a notice that is a finding of its own", kept, ubuntu, kept, 1, false},
		{"an id nothing carries", "USN-7777-1", ubuntu + " " + kept, "", 1, false},
	} {
		for _, how := range []string{"ignore", "vex"} {
			t.Run(tc.name+" by "+how, func(t *testing.T) {
				band := severity.High
				opts := Options{Output: "json", FailOn: &band, IgnoreFile: IgnoreNone}
				if how == "ignore" {
					opts.IgnoreFile = ignoreRules(t, tc.waive)
				} else {
					opts.VEXFiles = []string{writeVEX(t, stmt(tc.waive, product("pkg:deb/ubuntu/zlib1g")))}
				}
				var out, errOut bytes.Buffer
				code := Run(context.Background(), path, sbom, opts, &out, &errOut)
				var doc report.Document
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("decode: %v\n%s", err, errOut.String())
				}
				var reported, suppressed []string
				for _, f := range doc.Findings {
					reported = append(reported, f.Advisory.ID)
				}
				for _, s := range doc.Suppressed {
					suppressed = append(suppressed, s.Advisory.ID)
				}
				sort.Strings(reported)
				sort.Strings(suppressed)
				if code != tc.code || strings.Join(reported, " ") != tc.reported || strings.Join(suppressed, " ") != tc.suppressed {
					t.Errorf("exit %d, reported %v, suppressed %v; want exit %d, [%s], [%s]\n%s",
						code, reported, suppressed, tc.code, tc.reported, tc.suppressed, errOut.String())
				}
				if got := strings.Contains(errOut.String(), noticeWarning); got != tc.warns {
					t.Errorf("says the notice waived nothing: %v, want %v\n%s", got, tc.warns, errOut.String())
				}
			})
		}
	}
}

// A statement that reached the finding by the CVE is not told its notice
// alias waived nothing: it waived the finding.
func TestRun_AStatementThatMatchedIsNotWarnedAboutItsNoticeAlias(t *testing.T) {
	const eco = "Ubuntu:22.04:LTS"
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "UBUNTU-CVE-2031-7240", Database: "UBUNTU", Kind: advisory.KindVulnerability,
		Upstream: []string{"CVE-2031-7240"}, Related: []string{"USN-7240-1"},
		Affected: []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
			Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2ubuntu9.2"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib1g",`+
		`"version":"1:1.2.11.dfsg-2ubuntu9.1","purl":"pkg:deb/ubuntu/zlib1g@1:1.2.11.dfsg-2ubuntu9.1?arch=amd64&distro=ubuntu-22.04&upstream=zlib"}]}`)
	vexPath := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-7240","aliases":["USN-7240-1"]},"products":[{"@id":"pkg:deb/ubuntu/zlib1g"}],`+
		`"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), path, sbom, Options{Output: "json", IgnoreFile: IgnoreNone, FailOnUnknown: true, VEXFiles: []string{vexPath}}, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, errOut.String())
	}
	if code != 0 || len(doc.Findings) != 0 || len(doc.Suppressed) != 1 || strings.Contains(errOut.String(), "names a distributor's notice") {
		t.Errorf("exit %d, %d reported, %d suppressed; want 0, 0, 1 and no word about a notice\n%s", code, len(doc.Findings), len(doc.Suppressed), errOut.String())
	}
}

// The ignore file's rules run before a VEX document's statements, and the
// line that tells a rule its notice waived nothing was decided between the
// two: it said a finding was "still reported" that a statement then waived,
// and told the author to waive what was waived (the final review,
// 2026-12-25). It is asked of what the scan reports in the end.
func TestRun_AnIgnoreRuleNamingANoticeIsToldNothingWhereAStatementWaivesTheFinding(t *testing.T) {
	const eco = "Ubuntu:22.04:LTS"
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "UBUNTU-CVE-2031-7260", Database: "UBUNTU", Kind: advisory.KindVulnerability,
		Upstream: []string{"CVE-2031-7260"}, Related: []string{"USN-7260-1"},
		Affected: []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
			Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2ubuntu9.2"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib1g",`+
		`"version":"1:1.2.11.dfsg-2ubuntu9.1","purl":"pkg:deb/ubuntu/zlib1g@1:1.2.11.dfsg-2ubuntu9.1?arch=amd64&distro=ubuntu-22.04&upstream=zlib"}]}`)
	rules := ignoreRules(t, "USN-7260-1")
	for _, tc := range []struct {
		name, vexFor         string
		reported, suppressed int
		warnings             int
	}{
		{"a statement waives the finding", "CVE-2031-7260", 0, 1, 0},
		// Controls: with no statement, and with one about another CVE, the
		// finding is reported and the rule is told why it waived nothing.
		{"no statement", "", 1, 0, 1},
		{"a statement about another CVE", "CVE-2031-7999", 1, 0, 1},
	} {
		opts := Options{Output: "json", IgnoreFile: rules, FailOnUnknown: true}
		if tc.vexFor != "" {
			opts.VEXFiles = []string{writeVEX(t, stmt(tc.vexFor, product("pkg:deb/ubuntu/zlib1g")))}
		}
		var out, errOut bytes.Buffer
		Run(context.Background(), path, sbom, opts, &out, &errOut)
		var doc report.Document
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: decode: %v\n%s", tc.name, err, errOut.String())
		}
		if len(doc.Findings) != tc.reported || len(doc.Suppressed) != tc.suppressed {
			t.Errorf("%s: %d reported, %d suppressed; want %d and %d\n%s", tc.name, len(doc.Findings), len(doc.Suppressed), tc.reported, tc.suppressed, errOut.String())
		}
		if got := strings.Count(errOut.String(), "ignore rule 1 names a distributor's notice (USN-7260-1)"); got != tc.warnings {
			t.Errorf("%s: the rule is told its notice waived nothing %d time(s), want %d\n%s", tc.name, got, tc.warnings, errOut.String())
		}
	}
}

// The word is for the rule, once, however many findings relate to its notice,
// and an expired rule is told that it expired and nothing more: it waives
// nothing for that reason, whatever it names.
func TestRun_AnIgnoreRuleNamingANoticeIsToldOnceAndNotWhenExpired(t *testing.T) {
	const eco = "Ubuntu:22.04:LTS"
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zlib := []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
		Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2ubuntu9.2"}}}}}}
	for _, id := range []string{"7271", "7272"} {
		if err := w.Put(advisory.Advisory{ID: "UBUNTU-CVE-2031-" + id, Database: "UBUNTU", Kind: advisory.KindVulnerability,
			Upstream: []string{"CVE-2031-" + id}, Related: []string{"USN-7270-1"}, Affected: zlib}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib1g",`+
		`"version":"1:1.2.11.dfsg-2ubuntu9.1","purl":"pkg:deb/ubuntu/zlib1g@1:1.2.11.dfsg-2ubuntu9.1?arch=amd64&distro=ubuntu-22.04&upstream=zlib"}]}`)
	for _, tc := range []struct {
		name, expires     string
		told, saidExpired int
	}{
		{"a live rule, two findings that relate to its notice", "2999-12-31", 1, 0},
		{"the same rule, expired", "2001-01-01", 0, 1},
	} {
		rules := filepath.Join(t.TempDir(), ".assay.yaml")
		if err := os.WriteFile(rules, []byte("ignore:\n  - vulnerability: USN-7270-1\n    reason: reviewed\n    expires: "+tc.expires+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		Run(context.Background(), path, sbom, Options{Output: "json", IgnoreFile: rules, FailOnUnknown: true}, &out, &errOut)
		var doc report.Document
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: decode: %v\n%s", tc.name, err, errOut.String())
		}
		if len(doc.Findings) != 2 || len(doc.Suppressed) != 0 {
			t.Fatalf("%s: %d reported, %d suppressed; want both findings reported\n%s", tc.name, len(doc.Findings), len(doc.Suppressed), errOut.String())
		}
		if got := strings.Count(errOut.String(), "names a distributor's notice (USN-7270-1)"); got != tc.told {
			t.Errorf("%s: told its notice waived nothing %d time(s), want %d\n%s", tc.name, got, tc.told, errOut.String())
		}
		if got := strings.Count(errOut.String(), "ignore rule 1 expired 2001-01-01"); got != tc.saidExpired {
			t.Errorf("%s: told it expired %d time(s), want %d\n%s", tc.name, got, tc.saidExpired, errOut.String())
		}
	}
}

// A finding that IS a notice is waived by the notice's id, whatever another
// record joined to it relates to. No feed joins a notice to the record of one
// of its CVEs today (OSV links them by `upstream`, which is not identity);
// the two records here share an alias so that they are one finding.
func TestRun_ANoticeThatIsTheFindingIsWaivedByItsOwnId(t *testing.T) {
	const eco = "Ubuntu:22.04:LTS"
	zlib := []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
		Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2ubuntu9.2"}}}}}}
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []advisory.Advisory{
		{ID: "UBUNTU-CVE-2031-7260", Database: "UBUNTU", Aliases: []string{"QA-JOIN-7260"}, Related: []string{"USN-7260-1"}, Affected: zlib},
		{ID: "USN-7260-1", Database: "USN", Aliases: []string{"QA-JOIN-7260"}, Affected: zlib},
	} {
		a.Kind = advisory.KindVulnerability
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib1g",`+
		`"version":"1:1.2.11.dfsg-2ubuntu9.1","purl":"pkg:deb/ubuntu/zlib1g@1:1.2.11.dfsg-2ubuntu9.1?arch=amd64&distro=ubuntu-22.04&upstream=zlib"}]}`)
	r := runQA(t, path, sbom, Options{FailOnUnknown: true, IgnoreFile: ignoreRules(t, "USN-7260-1")})
	if r.code != 0 || len(r.doc.Findings) != 0 || len(r.doc.Suppressed) != 1 {
		t.Errorf("exit %d, %d reported, %d suppressed; want 0, 0, 1: the finding is that notice", r.code, len(r.doc.Findings), len(r.doc.Suppressed))
	}
}

// What a record lists in `related` that is neither a notice nor a bundled CVE
// is still a name a waiver may use. No published record needs that today (the
// record here is made for the test): only a notice announces fixes for other
// packages too, and only a notice is taken out.
func TestRun_ARelatedIdThatIsNoNoticeStillNamesTheFinding(t *testing.T) {
	const eco = "AlmaLinux:9"
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	a := advisory.Advisory{ID: "ALSA-2031:7203", Database: "ALSA", Kind: advisory.KindVulnerability,
		Upstream: []string{"CVE-2031-7203"}, Related: []string{"RHSA-2031:7203"},
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		Affected: []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
			Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:1.2.11-41.el9"}}}}}}}
	if err := w.Put(a); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib",`+
		`"version":"1.2.11-40.el9","purl":"pkg:rpm/almalinux/zlib@1.2.11-40.el9?arch=x86_64&distro=almalinux-9.4"}]}`)
	band := severity.High
	r := runQA(t, path, sbom, Options{FailOn: &band, IgnoreFile: ignoreRules(t, "RHSA-2031:7203")})
	if r.code != 0 || len(r.doc.Findings) != 0 || len(r.doc.Suppressed) != 1 {
		t.Errorf("exit %d, %d reported, %d suppressed; want 0, 0, 1: the errata it rebuilds names it", r.code, len(r.doc.Findings), len(r.doc.Suppressed))
	}
}

// The warning is for a statement that would have waived the finding: one
// about the finding's package, with a status that waives. A statement that
// names the same notice for another package, or that says "affected", never
// waived anything, and is told nothing (found by the translation's check of
// the documents against the code, 2026-12-24).
func TestRun_AVEXStatementIsWarnedAboutANoticeOnlyWhereItWouldHaveWaived(t *testing.T) {
	const (
		eco    = "Ubuntu:22.04:LTS"
		ubuntu = "UBUNTU-CVE-2031-7231"
		notice = "USN-7231-9" // a notice of another package that mentions the CVE
		purl   = "pkg:deb/ubuntu/zlib1g@1:1.2.11.dfsg-2ubuntu9.1?arch=amd64&distro=ubuntu-22.04&upstream=zlib"
	)
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: ubuntu, Database: "UBUNTU", Kind: advisory.KindVulnerability,
		Upstream: []string{"CVE-2031-7231"}, Related: []string{notice},
		Affected: []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
			Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2ubuntu9.2"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib1g",`+
		`"version":"1:1.2.11.dfsg-2ubuntu9.1","purl":"`+purl+`"}]}`)
	statement := func(status, product string) string {
		s := `{"vulnerability":{"name":"` + notice + `"},"products":[{"@id":"` + product + `"}],"status":"` + status + `"`
		if status == "not_affected" {
			s += `,"justification":"inline_mitigations_already_exist"`
		}
		return s + "}"
	}
	for _, tc := range []struct {
		label, status, product string
		warnings               int
	}{
		{"not_affected about the package", "not_affected", "pkg:deb/ubuntu/zlib1g", 1},
		{"fixed about the package", "fixed", "pkg:deb/ubuntu/zlib1g", 1},
		{"affected about the package", "affected", "pkg:deb/ubuntu/zlib1g", 0},
		{"under_investigation about the package", "under_investigation", "pkg:deb/ubuntu/zlib1g", 0},
		{"not_affected about another package", "not_affected", "pkg:deb/ubuntu/rsync", 0},
		{"not_affected about another version of the package", "not_affected", "pkg:deb/ubuntu/zlib1g@9.9.9", 0},
	} {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), path, sbom, Options{Output: "json", FailOnUnknown: true, IgnoreFile: IgnoreNone,
			VEXFiles: []string{writeVEX(t, statement(tc.status, tc.product))}}, &out, &errOut)
		var doc report.Document
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: decode: %v\n%s", tc.label, err, errOut.String())
		}
		// The finding is reported in every row: the notice names it in none.
		if code != 1 || len(doc.Findings) != 1 || len(doc.Suppressed) != 0 {
			t.Errorf("%s: exit %d, %d findings, %d suppressed; want the finding reported", tc.label, code, len(doc.Findings), len(doc.Suppressed))
		}
		if got := strings.Count(errOut.String(), "names a distributor's notice"); got != tc.warnings {
			t.Errorf("%s: warned %d time(s), want %d\n%s", tc.label, got, tc.warnings, errOut.String())
		}
	}

	// The notice may be the statement's alias or its @id, and the warning
	// names it where the statement's label does not.
	const tail = `"products":[{"@id":"pkg:deb/ubuntu/zlib1g"}],"status":"not_affected","justification":"inline_mitigations_already_exist"}`
	for label, tc := range map[string]struct{ statement, says string }{
		"the notice as an alias": {`{"vulnerability":{"name":"QA-ANOTHER-NAME","aliases":["` + notice + `"]},` + tail, "(" + notice + ")"},
		"the notice as the @id":  {`{"vulnerability":{"@id":"` + notice + `"},` + tail, "(" + notice + ") names a distributor's notice,"},
	} {
		var out, errOut bytes.Buffer
		Run(context.Background(), path, sbom, Options{Output: "json", FailOnUnknown: true, IgnoreFile: IgnoreNone,
			VEXFiles: []string{writeVEX(t, tc.statement)}}, &out, &errOut)
		if strings.Count(errOut.String(), "names a distributor's notice") != 1 || !strings.Contains(errOut.String(), tc.says) {
			t.Errorf("%s: want one warning holding %q\n%s", label, tc.says, errOut.String())
		}
	}
}

// The warning explains a finding that is still reported. Where another rule or
// statement waives the finding, the one naming the notice changed nothing the
// reader can see, and under an ignore file the first rule to match was always
// the one that waived (found by the branch's verification, 2026-12-25). And a
// rule held to another package never waived this one.
func TestRun_AWaiverNamingANoticeIsToldNothingWhereTheFindingIsNotItsOwnLoss(t *testing.T) {
	const (
		eco    = "Ubuntu:22.04:LTS"
		cve    = "CVE-2031-7232"
		notice = "USN-7232-9"
		purl   = "pkg:deb/ubuntu/zlib1g@1:1.2.11.dfsg-2ubuntu9.1?arch=amd64&distro=ubuntu-22.04&upstream=zlib"
	)
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "UBUNTU-" + cve, Database: "UBUNTU", Kind: advisory.KindVulnerability,
		Upstream: []string{cve}, Related: []string{notice},
		Affected: []advisory.Affected{{Ecosystem: eco, Name: "zlib", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
			Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2ubuntu9.2"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"zlib1g",`+
		`"version":"1:1.2.11.dfsg-2ubuntu9.1","purl":"`+purl+`"}]}`)
	rules := func(body string) string {
		p := filepath.Join(t.TempDir(), ".assay.yaml")
		if err := os.WriteFile(p, []byte("ignore:\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rule := func(id, pkg string) string {
		s := "  - vulnerability: " + id + "\n"
		if pkg != "" {
			s += "    package: " + pkg + "\n"
		}
		return s + "    reason: reviewed\n"
	}
	for _, tc := range []struct {
		label    string
		opts     Options
		waived   bool
		warnings int
	}{
		{"ignore: the CVE first, the notice second", Options{IgnoreFile: rules(rule(cve, "") + rule(notice, ""))}, true, 0},
		{"ignore: the notice first, the CVE second", Options{IgnoreFile: rules(rule(notice, "") + rule(cve, ""))}, true, 0},
		{"ignore: the notice for another package", Options{IgnoreFile: rules(rule(notice, "rsync"))}, false, 0},
		{"ignore: the notice for this package", Options{IgnoreFile: rules(rule(notice, "zlib1g"))}, false, 1},
		{"vex: a statement about the CVE beside one about the notice", Options{IgnoreFile: IgnoreNone,
			VEXFiles: []string{writeVEX(t, stmt(cve, product("pkg:deb/ubuntu/zlib1g")), stmt(notice, product("pkg:deb/ubuntu/zlib1g")))}}, true, 0},
		{"vex: the statement about the notice alone", Options{IgnoreFile: IgnoreNone,
			VEXFiles: []string{writeVEX(t, stmt(notice, product("pkg:deb/ubuntu/zlib1g")))}}, false, 1},
	} {
		tc.opts.Output, tc.opts.FailOnUnknown = "json", true
		var out, errOut bytes.Buffer
		code := Run(context.Background(), path, sbom, tc.opts, &out, &errOut)
		var doc report.Document
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: decode: %v\n%s", tc.label, err, errOut.String())
		}
		if waived := len(doc.Suppressed) == 1 && len(doc.Findings) == 0 && code == 0; waived != tc.waived {
			t.Errorf("%s: exit %d, %d findings, %d suppressed; want waived %v\n%s", tc.label, code, len(doc.Findings), len(doc.Suppressed), tc.waived, errOut.String())
		}
		if got := strings.Count(errOut.String(), "names a distributor's notice"); got != tc.warnings {
			t.Errorf("%s: warned %d time(s), want %d\n%s", tc.label, got, tc.warnings, errOut.String())
		}
	}
}
