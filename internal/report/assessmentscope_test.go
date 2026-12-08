package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
)

// The branches scancmd's tests cannot reach with one image: a sibling
// distribution whose key merely starts with the same letters, two Alpine
// releases in one inventory, and keys handed over unsorted.
func TestAssessmentScope_NamesAlpineKeysOnly(t *testing.T) {
	cov := Coverage{Keys: []CoverageRecord{
		{Ecosystem: "npm"}, {Ecosystem: "Alpine:v3.25"}, {Ecosystem: "Alpaquita:23"},
		{Ecosystem: "Alpine:v3.19"}, {Ecosystem: "Wolfi"}, {Ecosystem: "Alpine"},
	}}
	got := cov.AssessmentScope()
	if len(got) != 1 {
		t.Fatalf("AssessmentScope = %+v, want one Alpine record", got)
	}
	if want := []string{"Alpine:v3.19", "Alpine:v3.25"}; !reflect.DeepEqual(got[0].Ecosystems, want) {
		t.Errorf("ecosystems = %v, want %v: Alpaquita and a bare \"Alpine\" are not Alpine releases", got[0].Ecosystems, want)
	}
	if msg := assessmentScopeMessage(got[0]); msg != alpineScopeStatement+" (Alpine:v3.19, Alpine:v3.25)" {
		t.Errorf("SARIF message = %q", msg)
	}

	for _, keys := range [][]CoverageRecord{nil, {{Ecosystem: "Alpaquita:23"}, {Ecosystem: "Debian:12"}}} {
		c := Coverage{Keys: keys}
		var buf bytes.Buffer
		AssessmentScopeNote(&buf, c)
		if c.AssessmentScope() != nil || buf.Len() != 0 {
			t.Errorf("keys %v: scope %+v, note %q; want neither", keys, c.AssessmentScope(), buf.String())
		}
	}
}

// A target the caller could not name still gets a location: GitHub code
// scanning drops a result that has none, and an empty URI is not one.
func TestSARIF_AssessmentScopeResultHasALocationWithoutATarget(t *testing.T) {
	cov := Coverage{Keys: []CoverageRecord{{Ecosystem: "Alpine:v3.19", Packages: 1, Evaluated: 1, State: CoverageLive}}}
	for target, want := range map[string]string{"": "target", "alpine:3.19": "alpine:3.19"} {
		var buf bytes.Buffer
		if _, err := SARIF(&buf, matcher.Result{}, cyclonedx.Stats{Components: 1, Cataloged: 1}, nil, target, "", "v0", EOLStatus{}, cov); err != nil {
			t.Fatal(err)
		}
		var doc sarifDocument
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, r := range doc.Runs[0].Results {
			if r.RuleID != assessmentScopeRuleID {
				continue
			}
			found++
			if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != want {
				t.Errorf("target %q: locations = %+v, want one at %q", target, r.Locations, want)
			}
		}
		if found != 1 {
			t.Errorf("target %q: %d assessment-scope results, want 1", target, found)
		}
	}
}
