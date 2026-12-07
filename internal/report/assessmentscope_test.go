package report

import (
	"bytes"
	"reflect"
	"testing"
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
