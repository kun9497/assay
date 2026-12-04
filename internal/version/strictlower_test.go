package version

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// QA A6, the degenerate window: splitDegenerate takes [X, X] out of the walk
// and judges it on its own, so the strict bound must reach that path too. A
// window (X, X] holds nothing; [X, X] holds X.
func TestInRange_StrictLowerBoundOnDegenerateWindow(t *testing.T) {
	const x = "0:1.0-1.azl3"
	for _, tc := range []struct {
		spec *advisory.RangeSpecific
		want bool
	}{
		{nil, true},
		{&advisory.RangeSpecific{IntroducedOperation: "greater than or equal"}, true},
		{&advisory.RangeSpecific{IntroducedOperation: advisory.IntroducedOperationGreater}, false},
	} {
		r := advisory.Range{Type: advisory.RangeEcosystem,
			Events:           []advisory.Event{{Introduced: x}, {LastAffected: x}},
			DatabaseSpecific: tc.spec}
		hit, _, err := InRange(RPM{}, x, r)
		if err != nil {
			t.Fatal(err)
		}
		if hit != tc.want {
			t.Errorf("spec %+v: hit=%v, want %v", tc.spec, hit, tc.want)
		}
	}
}
