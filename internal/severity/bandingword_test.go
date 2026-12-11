package severity

import "testing"

// D192: which input set the band, a vendor's word or a vector.
func TestBandingWord(t *testing.T) {
	const (
		v98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // 9.8
		v68 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N" // 6.8
		v2  = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
	)
	for _, tc := range []struct {
		name string
		in   []string
		want string
	}{
		{"a word above the vector", []string{v68, "Critical"}, "Critical"},
		{"listed the other way round", []string{"Critical", v68}, "Critical"},
		{"a vector above the word", []string{"Moderate", v98}, ""},
		{"a word alone", []string{"Important"}, "Important"},
		{"the higher of two words", []string{"Low", "Important"}, "Important"},
		{"a vector alone", []string{v98}, ""},
		{"v2 alone is a vector", []string{v2}, ""},
		{"v2 beside a word: the word bands, v2 being a fallback", []string{v2, "Low"}, "Low"},
		{"Canonical's priority alone", []string{"low"}, "low"},
		{"the higher of two priorities", []string{"low", "high"}, "high"},
		{"a priority beside a vector never bands", []string{v68, "critical"}, ""},
		{"a priority beside v2 never bands", []string{v2, "critical"}, ""},
		{"a word this does not know", []string{"Severe"}, ""},
		{"nothing", nil, ""},
	} {
		if got := BandingWord(tc.in); got != tc.want {
			t.Errorf("%s: BandingWord(%v) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
		// And it agrees with the band: a word is named only when the band
		// HighestDetail returns is that word's.
		if got := BandingWord(tc.in); got != "" {
			band, _, fromV2 := HighestDetail(tc.in)
			wb, _, _ := HighestDetail([]string{got})
			if fromV2 || band != wb {
				t.Errorf("%s: the word %q bands %s, the whole %s (v2 %v)", tc.name, got, wb, band, fromV2)
			}
		}
	}
	// At an equal score the vector is the answer, either way round: a real
	// 7.0 beside "Important", whose band stands at 7.0.
	const v70 = "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"
	if _, score, _ := Of(v70); score != 7.0 {
		t.Fatalf("fixture: %s scores %.1f, not 7.0; the tie would not be exercised", v70, score)
	}
	for _, in := range [][]string{{v70, "Important"}, {"Important", v70}} {
		if got := BandingWord(in); got != "" {
			t.Errorf("BandingWord(%v) = %q, want the vector at a tie", in, got)
		}
	}
}
