package report

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
)

// F13: --explain answers the DSA a finding's notices name, with every finding
// that cites it and none that does not; a USN that is an alias still answers
// as before. The notice stays out of otherIDs: it is not an identity of the
// record, and a waiver reaches only what otherIDs names (D172).
func TestExplain_QA1202_F13_ANoticeIDFindsTheFindingsThatCiteIt(t *testing.T) {
	a := findingFixture("DEBIAN-CVE-2031-0001", "curl", severity.Critical, 9.8, "8.0", "")
	a.Notices = []string{"DSA-9001-1"}
	b := findingFixture("DEBIAN-CVE-2031-0002", "curl", severity.High, 7.5, "8.0", "")
	b.Notices = []string{"DSA-9001-1"}
	c := findingFixture("DEBIAN-CVE-2031-0003", "curl", severity.High, 7.5, "8.0", "")
	res := matcher.Result{Findings: []matcher.Finding{a, b, c}}
	var buf bytes.Buffer
	n, err := Explain(&buf, res, "DSA-9001-1")
	if err != nil || n != 2 {
		t.Fatalf("Explain(DSA-9001-1) = %d, %v; want the 2 findings that cite it", n, err)
	}
	var shown []string
	for _, l := range strings.Split(buf.String(), "\n") {
		if id, ok := strings.CutPrefix(l, "advisory: "); ok {
			shown = append(shown, id)
		}
	}
	if strings.Join(shown, ",") != "DEBIAN-CVE-2031-0001,DEBIAN-CVE-2031-0002" {
		t.Errorf("explained %v, want the two citing findings", shown)
	}
	for _, id := range otherIDs(a) {
		if id == "DSA-9001-1" {
			t.Errorf("otherIDs names the notice %q: the lookup became an identity", id)
		}
	}
	if n, _ := Explain(&bytes.Buffer{}, res, "DSA-9002-1"); n != 0 {
		t.Errorf("an uncited notice explained %d findings, want 0", n)
	}
	// A waived finding is looked up the same way.
	sres := matcher.Result{Suppressed: []matcher.Suppressed{{Finding: a, Reason: "r", Source: "vex"}}}
	if n, _ := Explain(&bytes.Buffer{}, sres, "DSA-9001-1"); n != 1 {
		t.Errorf("a suppressed finding citing the notice explained %d, want 1", n)
	}
}

// C12, the not-evaluated half: a skipped package's location is a URI that
// resolves to its file too.
func TestSARIF_QA1202_C12_SkipLocationResolvesToTheFile(t *testing.T) {
	res := matcher.Result{Skipped: []matcher.Skipped{{
		Package: pkgmeta.Package{Name: "left", Version: "x", Ecosystem: "npm",
			Locations: []pkgmeta.Location{{Path: "services/#legacy/package-lock.json"}}},
		Reason: "unparseable", Cause: matcher.SkipTarget,
	}}}
	rs := resultsOf(t, run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1})))
	if len(rs) != 1 {
		t.Fatalf("results = %d, want 1", len(rs))
	}
	uri := rs[0]["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"].(string)
	u, err := url.Parse(uri)
	if err != nil || u.Path != "services/#legacy/package-lock.json" || u.Fragment != "" {
		t.Errorf("uri %q parses to path %q fragment %q (%v); want the file", uri, u.Path, u.Fragment, err)
	}
}

func TestPathURI(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"services/plain/package-lock.json", "services/plain/package-lock.json"},
		{"/var/lib/dpkg/status", "/var/lib/dpkg/status"},
		{"services/#legacy/package-lock.json", "services/%23legacy/package-lock.json"},
		{"a b/c?d/e%f", "a%20b/c%3Fd/e%25f"},
		// A colon in the first segment of a relative path reads as a scheme.
		{"Debian:12/curl", "Debian%3A12/curl"},
		{"npm/@scope/name:x", "npm/@scope/name:x"},
	} {
		if got := pathURI(tc.in); got != tc.want {
			t.Errorf("pathURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
		u, err := url.Parse(pathURI(tc.in))
		if err != nil || u.Scheme != "" || u.Path != tc.in {
			t.Errorf("pathURI(%q) does not round-trip: %+v %v", tc.in, u, err)
		}
	}
}

// L7: every result of a run with a suppressed one carries the property,
// not-evaluated notes included.
func TestSARIF_QA1203_L7_EveryResultCarriesSuppressionsWhenOneDoes(t *testing.T) {
	waived := findingFixture("CVE-2031-0007", "curl", severity.High, 7.5, "8.0", "")
	active := findingFixture("CVE-2031-0008", "curl", severity.High, 7.5, "8.0", "")
	res := matcher.Result{
		Findings:   []matcher.Finding{active},
		Suppressed: []matcher.Suppressed{{Finding: waived, Reason: "r", Source: "vex"}},
		Skipped:    []matcher.Skipped{{Package: pkgmeta.Package{Name: "x", Ecosystem: "npm"}, Reason: "r", Cause: matcher.SkipCoverage}},
	}
	rs := resultsOf(t, run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 2, Cataloged: 2})))
	if len(rs) != 3 {
		t.Fatalf("results = %d, want 3", len(rs))
	}
	for _, r := range rs {
		sup, ok := r["suppressions"].([]any)
		if !ok {
			t.Errorf("%v carries no suppressions array", r["ruleId"])
			continue
		}
		if want := r["ruleId"] == "CVE-2031-0007-curl"; (len(sup) == 1) != want {
			t.Errorf("%v suppressions = %v", r["ruleId"], sup)
		}
	}
}
