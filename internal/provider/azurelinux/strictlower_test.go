package azurelinux

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/version"
)

// QA 2026-12-02 A6: OVAL's "greater than" is a strict lower bound, and the
// record the provider writes must keep it strict through the store (JSON, as
// the bolt store marshals) and the matcher's own entry point. The bound
// itself (1.0) is not affected; above it is; the fix is not. A ">=" control
// keeps OSV's inclusive reading.
func TestParseOVAL_StrictLowerBoundSurvivesStoreAndMatch(t *testing.T) {
	const lo, hi = "0:1.0-1.azl3", "0:2.0-1.azl3"
	for _, tc := range []struct {
		op   string
		want map[string]bool
	}{
		{"greater than", map[string]bool{"0:0.9-1.azl3": false, lo: false, "0:1.1-1.azl3": true, hi: false}},
		{"greater than or equal", map[string]bool{"0:0.9-1.azl3": false, lo: true, "0:1.1-1.azl3": true, hi: false}},
	} {
		t.Run(tc.op, func(t *testing.T) {
			var o ovalBuilder
			criteria := o.criterion("demo", tc.op, lo) + o.fixedCriterion("demo", hi)
			doc := o.doc("2026-08-27T13:07:55Z", definitionXML("boundary", "Boundary", "CVE-2026-1000", "", "High", criteria))
			var st stats
			records, _, err := parseOVAL("3", strings.NewReader(doc), &st)
			if err != nil || len(records) != 1 {
				t.Fatal(len(records), err)
			}
			if st.UnrecognizedOperation != 0 {
				t.Fatalf("%q counted as unrecognized", tc.op)
			}
			blob, err := json.Marshal(records[0])
			if err != nil {
				t.Fatal(err)
			}
			var back advisory.Advisory
			if err := json.Unmarshal(blob, &back); err != nil {
				t.Fatal(err)
			}
			for v, want := range tc.want {
				hit, ev, _, err := version.AffectsVersion(version.RPM{}, v, back.Affected[0])
				if err != nil {
					t.Fatal(err)
				}
				if hit != want {
					t.Errorf("%s: affected=%v, want %v (%s)", v, hit, want, ev.Reason)
				}
				if hit && tc.op == "greater than" && !strings.Contains(ev.Reason, "is above "+lo) {
					t.Errorf("%s: reason %q does not say the bound is exclusive", v, ev.Reason)
				}
			}
		})
	}
}

// The stored spelling is the compatibility surface (an old binary reading a
// new database, a new binary reading an old one): the operator lives in the
// range's database_specific object, and the standard introduced event is
// unchanged, so a reader that ignores the extension still reads OSV.
func TestParseOVAL_StrictLowerBoundStoredSpelling(t *testing.T) {
	var o ovalBuilder
	criteria := o.introducedCriterion("demo", "0:1.0-1.azl3") + o.fixedCriterion("demo", "0:2.0-1.azl3")
	doc := o.doc("2026-08-27T13:07:55Z", definitionXML("b", "B", "CVE-2026-1000", "", "High", criteria))
	var st stats
	records, _, err := parseOVAL("3", strings.NewReader(doc), &st)
	if err != nil || len(records) != 1 {
		t.Fatal(len(records), err)
	}
	blob, _ := json.Marshal(records[0].Affected[0].Ranges[0])
	const want = `{"type":"ECOSYSTEM","events":[{"introduced":"0:1.0-1.azl3"},{"fixed":"0:2.0-1.azl3"}],"database_specific":{"introduced_operation":"greater than"}}`
	if string(blob) != want {
		t.Errorf("stored range\n got %s\nwant %s", blob, want)
	}
	// A database written before A6 has no database_specific: the same range
	// read back is OSV's inclusive introduced, as every earlier binary read it.
	var old advisory.Range
	if err := json.Unmarshal([]byte(`{"type":"ECOSYSTEM","events":[{"introduced":"0:1.0-1.azl3"},{"fixed":"0:2.0-1.azl3"}]}`), &old); err != nil {
		t.Fatal(err)
	}
	if hit, _, err := version.InRange(version.RPM{}, "0:1.0-1.azl3", old); err != nil || !hit {
		t.Errorf("old-database range at the bound: hit=%v err=%v, want the inclusive reading", hit, err)
	}
}
