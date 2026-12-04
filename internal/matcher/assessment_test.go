package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
)

// The caller path (NVD response -> store -> scan -> JSON/explain/SARIF) is
// held in internal/provider/nvd/attribution_test.go. These are the branches
// it does not reach with real data: ordering independent of the feed's own,
// a v2 vector, and a vector nothing scores.
func TestAssessmentsOf(t *testing.T) {
	if got := assessmentsOf(nil); got != nil {
		t.Errorf("nil in = %+v, want nil (so the report omits the key)", got)
	}
	in := []advisory.Assessment{
		{Scorer: "z-cna", Type: "Secondary", Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H", BaseScore: 8.2},
		{Scorer: "a-cna", Type: "Secondary", Version: "3.1", Vector: "garbage"},
		{Scorer: "nvd@nist.gov", Type: "Primary", Version: "2.0", Vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P", BaseScore: 7.5},
		{Scorer: "nvd@nist.gov", Type: "Primary", Version: "3.1", Vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", BaseScore: 5.5},
	}
	got := assessmentsOf(in)
	want := []struct {
		scorer, version string
		band            severity.Band
		score, stated   float64
	}{
		{"nvd@nist.gov", "3.1", severity.Medium, 5.5, 5.5},
		{"nvd@nist.gov", "2.0", severity.High, 7.5, 7.5},
		{"a-cna", "3.1", severity.Unknown, 0, 0},
		{"z-cna", "3.1", severity.High, 8.2, 8.2},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Scorer != w.scorer || g.Version != w.version || g.Severity != w.band || g.Score != w.score || g.StatedScore != w.stated {
			t.Errorf("[%d] = %+v, want %+v", i, g, w)
		}
	}
}
