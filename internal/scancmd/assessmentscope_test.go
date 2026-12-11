package scancmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// D179, step 1: a target with packages keyed to an Alpine ecosystem says, on
// every renderer, that assay's Alpine assessment is the fixes the
// distribution has published. The sentence describes the data's scope and
// never the outcome of the scan; whether packages were evaluated stays with
// the counters.
const (
	alpineScopeStatement = "Assay's Alpine assessment covers the fixes the distribution has published. " +
		"A CVE with no recorded fix may exist."
	alpineScopeNote = "note: " + alpineScopeStatement
	alpineScopeRule = "assay/assessment-scope"
)

type assessmentScopeDoc struct {
	SchemaVersion   int `json:"schemaVersion"`
	AssessmentScope []struct {
		Distribution  string   `json:"distribution"`
		Ecosystems    []string `json:"ecosystems"`
		Basis         string   `json:"basis"`
		Supplementary string   `json:"supplementary"`
		Statement     string   `json:"statement"`
	} `json:"assessmentScope"`
	Summary struct {
		Components       int `json:"components"`
		Evaluated        int `json:"evaluated"`
		NotEvaluated     int `json:"notEvaluated"`
		TargetIncomplete int `json:"targetIncomplete"`
		Findings         int `json:"findings"`
	} `json:"summary"`
}

func TestRun_D179_TableRunSaysTheAlpineScopeOnStderr(t *testing.T) {
	out, errOut, code := scanImage(t, testDB(t), alpine319Files(), Options{})
	if code != 0 {
		t.Fatalf("Run = %d\nstderr: %s", code, errOut)
	}
	if !slicesContainLine(errOut, alpineScopeNote) {
		t.Fatalf("stderr lacks the line %q:\n%s", alpineScopeNote, errOut)
	}
	if strings.Contains(out, "Alpine assessment") {
		t.Errorf("the scope statement reached stdout:\n%s", out)
	}
}

func TestRun_D179_JSONCarriesTheAlpineScope(t *testing.T) {
	// The strict gate too: the statement is not incompleteness, so a clean
	// Alpine image stays exit 0 under --fail-on-incomplete.
	out, errOut, code := scanImage(t, testDB(t), alpine319Files(), Options{Output: "json", FailOnIncomplete: true})
	if code != 0 {
		t.Fatalf("Run = %d, want 0: the scope statement must not gate\nstderr: %s", code, errOut)
	}
	var doc assessmentScopeDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("JSON does not parse: %v", err)
	}
	if doc.SchemaVersion != 36 {
		t.Errorf("schemaVersion = %d, want 36", doc.SchemaVersion)
	}
	if len(doc.AssessmentScope) != 1 {
		t.Fatalf("assessmentScope = %+v, want one record", doc.AssessmentScope)
	}
	s := doc.AssessmentScope[0]
	if s.Distribution != "Alpine" || len(s.Ecosystems) != 1 || s.Ecosystems[0] != "Alpine:v3.19" ||
		s.Basis != "distribution-recorded-fixes" || s.Supplementary != "none" || s.Statement != alpineScopeStatement {
		t.Errorf("assessmentScope[0] = %+v", s)
	}
	if doc.Summary.Evaluated != 1 || doc.Summary.NotEvaluated != 0 || doc.Summary.TargetIncomplete != 0 {
		t.Errorf("summary = %+v; the statement must leave the counters alone", doc.Summary)
	}
	if !slicesContainLine(errOut, alpineScopeNote) {
		t.Errorf("a JSON run's stderr lacks the note:\n%s", errOut)
	}
}

func TestRun_D179_SARIFCarriesTheAlpineScopeResult(t *testing.T) {
	out, errOut, code := scanImage(t, testDB(t), alpine319Files(), Options{Output: "sarif"})
	if code != 0 {
		t.Fatalf("Run = %d\nstderr: %s", code, errOut)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string                `json:"ruleId"`
				Level     string                `json:"level"`
				Message   struct{ Text string } `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Fingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
			Invocations []struct {
				Notes []struct {
					Level   string                `json:"level"`
					Message struct{ Text string } `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("SARIF does not parse: %v", err)
	}
	r := doc.Runs[0]
	declared := false
	for _, rule := range r.Tool.Driver.Rules {
		declared = declared || rule.ID == alpineScopeRule
	}
	if !declared {
		t.Errorf("rule %s is not declared in driver.rules", alpineScopeRule)
	}
	found := 0
	sum := sha256.Sum256([]byte(alpineScopeRule))
	for _, res := range r.Results {
		if res.RuleID != alpineScopeRule {
			continue
		}
		found++
		if res.Level != "note" || res.Message.Text != alpineScopeStatement+" (Alpine:v3.19)" {
			t.Errorf("result = %+v", res)
		}
		// GitHub code scanning does not display a result with no location.
		if len(res.Locations) != 1 || !strings.HasPrefix(res.Locations[0].PhysicalLocation.ArtifactLocation.URI, "docker-archive:") {
			t.Errorf("result locations = %+v, want the scanned target", res.Locations)
		}
		if res.Fingerprints["assay/pkg-advisory/v1"] != hex.EncodeToString(sum[:]) {
			t.Errorf("fingerprint %v is not keyed on the rule alone", res.Fingerprints)
		}
	}
	if found != 1 {
		t.Errorf("%d %s results, want 1", found, alpineScopeRule)
	}
	noted := false
	for _, inv := range r.Invocations {
		for _, n := range inv.Notes {
			noted = noted || (n.Level == "note" && n.Message.Text == alpineScopeStatement+" (Alpine:v3.19)")
		}
	}
	if !noted {
		t.Error("no assessment-scope notification")
	}
	// The person running the scan reads stderr whatever the output format.
	if !slicesContainLine(errOut, alpineScopeNote) {
		t.Errorf("a SARIF run printed no scope note on stderr: %q", errOut)
	}
}

// d179DB holds one Alpine advisory and one npm advisory, so one document can
// explain a finding of each kind.
func d179DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []advisory.Advisory{
		{ID: "ALPINE-2031-0001", Database: "ALPINE", Kind: advisory.KindVulnerability, Upstream: []string{"CVE-2031-7001"},
			Affected: []advisory.Affected{{Ecosystem: "Alpine:v3.19", Name: "busybox", Ranges: []advisory.Range{{Type: "ECOSYSTEM",
				Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.36.1-r21"}}}}}}},
		{ID: "GHSA-d179-0000-0002", Database: "GHSA", Kind: advisory.KindVulnerability, Aliases: []string{"CVE-2031-7002"},
			Affected: []advisory.Affected{{Ecosystem: "npm", Name: "left-pad", Ranges: []advisory.Range{{Type: "SEMVER",
				Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.0.0"}}}}}}},
	} {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19", "npm"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

const d179SBOM = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` +
	`{"type":"library","name":"busybox","version":"1.36.1-r20","purl":"pkg:apk/alpine/busybox@1.36.1-r20?arch=x86_64&distro=alpine-3.19.9"},` +
	`{"type":"library","name":"left-pad","version":"1.0.0","purl":"pkg:npm/left-pad@1.0.0"}]}`

// --explain prints the scope under an Alpine package's finding, and not
// under another ecosystem's in the same document.
func TestRun_D179_ExplainSaysTheScopeForAnAlpinePackageOnly(t *testing.T) {
	db := d179DB(t)
	sbom := writeSBOM(t, "cyclonedx", d179SBOM)
	alp, errOut, _ := provRun(t, db, sbom, Options{Explain: "CVE-2031-7001"})
	if !slicesContainLine(alp, "scope:    "+alpineScopeStatement) {
		t.Errorf("--explain of an Alpine finding lacks the scope line:\n%s\nstderr: %s", alp, errOut)
	}
	npm, npmErr, _ := provRun(t, db, sbom, Options{Explain: "CVE-2031-7002"})
	// Nor on stderr: an --explain run is about the one finding it prints, and
	// the target-wide note beside an npm finding would read as being about it.
	if strings.Contains(npmErr, "Alpine assessment") || strings.Contains(errOut, "Alpine assessment") {
		t.Errorf("an --explain run printed the target-wide note on stderr: %q %q", npmErr, errOut)
	}
	if !strings.Contains(npm, "left-pad") || strings.Contains(npm, "Alpine assessment") {
		t.Errorf("--explain of an npm finding carries the Alpine scope, or found nothing:\n%s", npm)
	}
}

// An SBOM is a target too: the statement follows the ecosystem key, not the
// target kind. And a target with no Alpine key says nothing.
func TestRun_D179_FollowsTheEcosystemKeyNotTheTargetKind(t *testing.T) {
	db := d179DB(t)
	out, errOut, _ := provRun(t, db, writeSBOM(t, "cyclonedx", d179SBOM), Options{Output: "json"})
	var doc assessmentScopeDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("JSON does not parse: %v", err)
	}
	if len(doc.AssessmentScope) != 1 || doc.AssessmentScope[0].Ecosystems[0] != "Alpine:v3.19" || !slicesContainLine(errOut, alpineScopeNote) {
		t.Errorf("an Alpine SBOM lacks the scope: %+v\nstderr: %s", doc.AssessmentScope, errOut)
	}

	dir := t.TempDir()
	writeManifest(t, dir, "go.mod", "module example.com/d179\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n")
	for _, output := range []string{"", "json", "sarif"} {
		var o, e bytes.Buffer
		if code := Run(context.Background(), testDB(t), "dir:"+dir, Options{Output: output}, &o, &e); code != 0 {
			t.Fatalf("Run = %d\nstderr: %s", code, e.String())
		}
		if strings.Contains(e.String(), "Alpine assessment") || strings.Contains(o.String(), "assessmentScope") ||
			strings.Contains(o.String(), alpineScopeRule) {
			t.Errorf("output %q: a target with no Alpine key carries the Alpine scope\nstdout: %s\nstderr: %s", output, o.String(), e.String())
		}
	}
}

// The statement is about the data, never about this scan. A release the
// database does not carry evaluates nothing and exits 2; the statement is
// still there, and claims no assessment.
func TestRun_D179_AReleaseTheDatabaseLacksStillStatesScopeAndClaimsNothing(t *testing.T) {
	// Alpine packages only, as in the measured control (19 APKs, 0 evaluated):
	// with nothing evaluated at all the scan cannot be trusted.
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`+
		`{"type":"library","name":"busybox","version":"1.36.1-r20","purl":"pkg:apk/alpine/busybox@1.36.1-r20?arch=x86_64&distro=alpine-3.99.0"}]}`)
	out, errOut, code := provRun(t, d179DB(t), sbom, Options{Output: "json"})
	if code != 2 {
		t.Fatalf("Run = %d, want 2: Alpine:v3.99 is not in the database\nstderr: %s", code, errOut)
	}
	var doc assessmentScopeDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("JSON does not parse: %v", err)
	}
	if len(doc.AssessmentScope) != 1 || doc.AssessmentScope[0].Ecosystems[0] != "Alpine:v3.99" {
		t.Fatalf("assessmentScope = %+v, want the Alpine:v3.99 key", doc.AssessmentScope)
	}
	if doc.Summary.Evaluated != 0 || doc.Summary.NotEvaluated != 1 {
		t.Errorf("summary = %+v; want 0 evaluated of 1", doc.Summary)
	}
	for _, claim := range []string{"evaluated", "judged", "checked", "scanned"} {
		if strings.Contains(strings.ToLower(doc.AssessmentScope[0].Statement), claim) {
			t.Errorf("the statement claims the packages were %s: %q", claim, doc.AssessmentScope[0].Statement)
		}
	}
}

// slicesContainLine reports whether text has line as one whole line, so a
// longer line that merely contains it does not satisfy the assertion.
func slicesContainLine(text, line string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimRight(l, "\r") == line {
			return true
		}
	}
	return false
}
