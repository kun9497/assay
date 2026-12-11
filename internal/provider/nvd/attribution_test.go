package nvd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-04 H5: NVD's response for CVE-2023-52636 carries NIST's own 5.5
// (Primary) beside a CNA's 8.2 (Secondary). The report showed one row,
// "NVD 8.2 High", and NIST's score could not be recovered. These tests drive
// the whole path a real build and scan take - NVD's metrics as published,
// through convert, into a bolt store, through scancmd.Run's renderers - and
// assert what a customer sees, so deleting any one hop goes red here.
//
// testdata/qa-h5 is NVD's own response for each CVE, cut to its id and CVSS
// metrics (QA round 7's upstream-metrics.json records the same values).

type attrAssessment struct {
	Scorer, Type, Version, Vector, Severity string
	Score, StatedScore                      float64
}

type attrRating struct {
	Database, AdvisoryID, Severity string
	Score                          float64
	Assessments                    []attrAssessment
}

type attrDoc struct {
	SchemaVersion int
	Findings      []struct {
		Severity string
		Score    float64
		Ratings  []attrRating
	}
}

// scanFixture converts testdata/qa-h5/<name>.json, stores it beside one OSV
// record naming the CVE, and scans an SBOM holding the affected package.
// withAssessments=false strips the new field before storing, which is
// exactly what a database built before it holds.
func scanFixture(t *testing.T, name string, withAssessments bool, opts scancmd.Options) (string, int, string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "qa-h5", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var v rawVulnerability
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	rating, ok := convert(v)
	if !ok {
		t.Fatalf("%s: convert refused a scored record", name)
	}
	if !withAssessments {
		rating.Assessments = nil
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "h5.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	a := advisory.Advisory{
		ID: "GHSA-h5qa-0000-0000", Source: "osv", Database: "GHSA", Kind: "upstream",
		Aliases:  []string{v.CVE.ID},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "h5-demo", Versions: []string{"1.0.0"}}},
	}
	if err := w.Put(a); err != nil {
		t.Fatal(err)
	}
	if err := w.PutRatings([]advisory.Rating{rating}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := w.SetMeta(store.Meta{
		BuiltAt:   now,
		Providers: map[string]store.Provenance{"osv": {Records: 1, DataAsOf: now, Ecosystems: []string{"npm"}}},
		Ratings:   map[string]store.Provenance{SourceName: {Records: 1, DataAsOf: now}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := filepath.Join(dir, "h5.cdx.json")
	if err := os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"h5-demo","version":"1.0.0","purl":"pkg:npm/h5-demo@1.0.0"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	rc := scancmd.Run(context.Background(), db, "sbom:"+sbom, opts, &out, &diag)
	return out.String(), rc, diag.String()
}

func nvdRating(t *testing.T, out string) (attrDoc, attrRating) {
	t.Helper()
	var doc attrDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if len(doc.Findings) != 1 {
		t.Fatalf("findings = %d, want 1\n%s", len(doc.Findings), out)
	}
	for _, r := range doc.Findings[0].Ratings {
		if r.Database == SourceName {
			return doc, r
		}
	}
	t.Fatalf("no NVD rating\n%s", out)
	return doc, attrRating{}
}

func TestScan_NVDRatingNamesEachScorer(t *testing.T) {
	out, rc, diag := scanFixture(t, "nist-lower", true, scancmd.Options{Output: "json"})
	if rc != 0 {
		t.Fatalf("exit %d, want 0\n%s", rc, diag)
	}
	doc, r := nvdRating(t, out)
	if doc.SchemaVersion != 33 {
		t.Errorf("schemaVersion = %d, want 33", doc.SchemaVersion)
	}
	// The rating row and the finding are what schema 25 said: the highest
	// across the vectors (D25), unchanged by attribution.
	if r.Severity != "high" || r.Score != 8.2 {
		t.Errorf("NVD rating = %s %v, want high 8.2", r.Severity, r.Score)
	}
	if f := doc.Findings[0]; f.Severity != "high" || f.Score != 8.2 {
		t.Errorf("finding = %s %v, want high 8.2", f.Severity, f.Score)
	}
	want := []attrAssessment{
		{Scorer: "nvd@nist.gov", Type: "Primary", Version: "3.1",
			Vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", Severity: "medium", Score: 5.5, StatedScore: 5.5},
		{Scorer: "416baaa9-dc9f-4396-8d5f-8c081fb06d67", Type: "Secondary", Version: "3.1",
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H", Severity: "high", Score: 8.2, StatedScore: 8.2},
	}
	if len(r.Assessments) != len(want) {
		t.Fatalf("assessments = %+v, want %+v", r.Assessments, want)
	}
	for i := range want {
		if r.Assessments[i] != want[i] {
			t.Errorf("assessments[%d] = %+v, want %+v", i, r.Assessments[i], want[i])
		}
	}
}

// The gate reads the highest across scorers exactly as before: NIST's lower
// Primary score must not pull the band down to medium.
func TestScan_NVDAttributionLeavesTheGateOnTheHighestScore(t *testing.T) {
	high, crit := severity.High, severity.Critical
	if _, rc, diag := scanFixture(t, "nist-lower", true, scancmd.Options{Output: "json", FailOn: &high}); rc != 1 {
		t.Errorf("--fail-on high: exit %d, want 1 (the CNA's 8.2 still sets the band)\n%s", rc, diag)
	}
	if _, rc, diag := scanFixture(t, "nist-lower", true, scancmd.Options{Output: "json", FailOn: &crit}); rc != 0 {
		t.Errorf("--fail-on critical: exit %d, want 0\n%s", rc, diag)
	}
}

func TestScan_NVDSingleScorerControlUnchanged(t *testing.T) {
	out, _, _ := scanFixture(t, "nist-only-control", true, scancmd.Options{Output: "json"})
	_, r := nvdRating(t, out)
	if r.Severity != "high" || r.Score != 7.8 {
		t.Errorf("NVD rating = %s %v, want high 7.8", r.Severity, r.Score)
	}
	if len(r.Assessments) != 1 || r.Assessments[0].Scorer != "nvd@nist.gov" || r.Assessments[0].Type != "Primary" || r.Assessments[0].Score != 7.8 {
		t.Errorf("assessments = %+v, want one NIST Primary 7.8", r.Assessments)
	}
}

// A database built before the field: the scan still runs, the band is the
// same, and the key is absent rather than an empty array or a guess.
func TestScan_NVDRatingFromAnOlderDatabaseOmitsAttribution(t *testing.T) {
	out, rc, diag := scanFixture(t, "nist-lower", false, scancmd.Options{Output: "json"})
	if rc != 0 {
		t.Fatalf("exit %d\n%s", rc, diag)
	}
	_, r := nvdRating(t, out)
	if r.Severity != "high" || r.Score != 8.2 {
		t.Errorf("NVD rating = %s %v, want high 8.2", r.Severity, r.Score)
	}
	if strings.Contains(out, `"assessments"`) {
		t.Errorf("an unattributed rating printed an assessments key:\n%s", out)
	}
}

func TestExplain_NVDRatingNamesEachScorer(t *testing.T) {
	out, rc, diag := scanFixture(t, "nist-lower", true, scancmd.Options{Explain: "CVE-2023-52636"})
	if rc != 0 {
		t.Fatalf("exit %d\n%s", rc, diag)
	}
	for _, want := range []string{
		"scored by nvd@nist.gov (Primary, CVSS 3.1): medium (5.5)",
		"scored by 416baaa9-dc9f-4396-8d5f-8c081fb06d67 (Secondary, CVSS 3.1): high (8.2)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("--explain lacks %q:\n%s", want, out)
		}
	}
	// The attribution sits under the NVD line, not under GHSA's.
	nvd := strings.Index(out, "  NVD ")
	nist := strings.Index(out, "scored by nvd@nist.gov")
	if nvd < 0 || nist < nvd {
		t.Errorf("attribution not after the NVD rating line:\n%s", out)
	}
}

func TestSARIF_NVDRatingNamesEachScorer(t *testing.T) {
	out, rc, diag := scanFixture(t, "nist-lower", true, scancmd.Options{Output: "sarif"})
	if rc != 0 {
		t.Fatalf("exit %d\n%s", rc, diag)
	}
	if !strings.Contains(out, "scored by nvd@nist.gov (Primary): medium (5.5)") {
		t.Errorf("SARIF help lacks NIST's attribution:\n%s", out)
	}
}

// Every metric version carries its scorer: a v4.0 Secondary beside a v3.1
// one, neither from NIST.
func TestConvert_AttributesEveryMetricVersion(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "qa-h5", "no-nist.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v rawVulnerability
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	r, ok := convert(v)
	if !ok {
		t.Fatal("convert refused")
	}
	if len(r.Assessments) != len(r.Severity) {
		t.Fatalf("%d assessments for %d vectors", len(r.Assessments), len(r.Severity))
	}
	versions := map[string]bool{}
	for i, a := range r.Assessments {
		if a.Vector != r.Severity[i].Score {
			t.Errorf("assessment %d vector %q != severity %q", i, a.Vector, r.Severity[i].Score)
		}
		if a.Scorer != "disclosure@vulncheck.com" || a.Type != "Secondary" || a.BaseScore == 0 || a.BaseSeverity == "" {
			t.Errorf("assessment %d = %+v", i, a)
		}
		versions[a.Version] = true
	}
	if !versions["3.1"] || !versions["4.0"] {
		t.Errorf("versions = %v, want 3.1 and 4.0", versions)
	}
}

// v2 states baseSeverity on the metric, not inside cvssData.
func TestConvert_V2SeverityWordFromTheMetric(t *testing.T) {
	var v rawVulnerability
	if err := json.Unmarshal([]byte(`{"cve":{"id":"CVE-2010-0001","metrics":{"cvssMetricV2":[
		{"source":"nvd@nist.gov","type":"Primary","baseSeverity":"HIGH",
		 "cvssData":{"version":"2.0","vectorString":"AV:N/AC:L/Au:N/C:P/I:P/A:P","baseScore":7.5}}]}}}`), &v); err != nil {
		t.Fatal(err)
	}
	r, ok := convert(v)
	if !ok || len(r.Assessments) != 1 {
		t.Fatalf("convert = %+v, %v", r, ok)
	}
	if got := r.Assessments[0]; got.BaseSeverity != "HIGH" || got.Version != "2.0" || got.BaseScore != 7.5 {
		t.Errorf("v2 assessment = %+v", got)
	}
}
