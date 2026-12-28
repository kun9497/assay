package version

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// Review of 2026-12-28. A range stored as undetermined with a limit -- a
// Photon or Oracle build whose release line the data does not identify, a
// Red Hat support-channel bound -- was explained as "below X, where the
// range the advisory states as affected ends", beside a fixState saying
// nothing has been stated. The sentence must not say the advisory states the
// build affected.
func TestInRange_AnUndeterminedRangeIsNotCalledAffected(t *testing.T) {
	r := advisory.Range{
		Type:     advisory.RangeEcosystem,
		Events:   []advisory.Event{{Introduced: "0:22.23.5"}, {Limit: "0:23"}},
		FixState: advisory.FixStateUndetermined,
	}
	hit, ev, err := InRange(RPM{}, "0:22.24.0-1.ph5", r)
	if err != nil || !hit {
		t.Fatalf("InRange = %v, %v; want a hit", hit, err)
	}
	if strings.Contains(ev.Reason, "states as affected") {
		t.Errorf("reason calls an undetermined range affected: %q", ev.Reason)
	}
	const want = "0:22.24.0-1.ph5 is at or above 0:22.23.5 and below 0:23, the builds for which it is not determined whether the package is affected"
	if ev.Reason != want {
		t.Errorf("reason = %q, want %q", ev.Reason, want)
	}

	// The same bounds on a range that IS stated affected keep their sentence.
	r.FixState = ""
	_, ev, _ = InRange(RPM{}, "0:22.24.0-1.ph5", r)
	if !strings.Contains(ev.Reason, "where the range the advisory states as affected ends") {
		t.Errorf("an affected range lost its sentence: %q", ev.Reason)
	}
}
