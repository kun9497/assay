package report

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
)

// The branch the scan cannot reach with one archive: a result with no levels
// sharing rule, version and joined path with one that has levels. That is a
// file named "x.jar!a.jar" beside x.jar holding a.jar in one directory. The
// result without levels keeps D55's fingerprint and has no logical location;
// only the nested one is rehashed.
func TestSARIF_ALevellessResultKeepsItsFingerprintBesideANestedOne(t *testing.T) {
	finding := func(levels []string) matcher.Finding {
		return matcher.Finding{
			Package: pkgmeta.Package{Name: "g:a", Version: "1.0", Ecosystem: "Maven",
				Locations: []pkgmeta.Location{{Path: "x.jar!a.jar", EntryPath: levels}}},
			Advisory: advisory.Advisory{ID: "GHSA-test-0000-0001"},
			Severity: severity.High,
		}
	}
	res := matcher.Result{Findings: []matcher.Finding{finding(nil), finding([]string{"a.jar"})}}
	rs := resultsOf(t, run0(t, sarifOf(t, res, cyclonedx.Stats{})))
	if len(rs) < 2 {
		t.Fatalf("%d results", len(rs))
	}
	base := fingerprint(finding(nil))
	plain := rs[0]["partialFingerprints"].(map[string]any)[fingerprintKey]
	nested := rs[1]["partialFingerprints"].(map[string]any)[fingerprintKey]
	if plain != base {
		t.Errorf("the levelless result's fingerprint = %v, want D55's %s", plain, base)
	}
	if nested != hash(base, `"a.jar"`) {
		t.Errorf("the nested result's fingerprint = %v, want D55's rehashed with its levels", nested)
	}
	loc := func(r map[string]any) map[string]any {
		return r["locations"].([]any)[0].(map[string]any)
	}
	if _, ok := loc(rs[0])["logicalLocations"]; ok {
		t.Errorf("the levelless result carries logicalLocations: %v", loc(rs[0]))
	}
	ll, _ := loc(rs[1])["logicalLocations"].([]any)
	if len(ll) != 1 || ll[0].(map[string]any)["fullyQualifiedName"] != `"a.jar"` || ll[0].(map[string]any)["name"] != "a.jar" {
		t.Errorf("the nested result's logicalLocations = %v", ll)
	}
}
