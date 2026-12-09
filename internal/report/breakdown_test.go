package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
)

// breakdownFindings builds one finding per band given, each on its own
// package so no two rows merge.
func breakdownFindings(bands ...severity.Band) matcher.Result {
	var res matcher.Result
	for i, b := range bands {
		res.Findings = append(res.Findings, matcher.Finding{
			Package:  pkgmeta.Package{Name: "pkg" + string(rune('a'+i)), Version: "1.0.0", Ecosystem: "Go"},
			Advisory: advisory.Advisory{ID: "GHSA-brk-" + string(rune('a'+i))},
			Severity: b,
		})
	}
	return res
}

// lineAfterSummary returns the line directly under the summary line, which
// is where the breakdown belongs: it splits the count that line just gave.
func lineAfterSummary(t *testing.T, out string) string {
	t.Helper()
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if strings.Contains(l, "component(s) seen") {
			if i+1 < len(lines) {
				return lines[i+1]
			}
			return ""
		}
	}
	t.Fatalf("no summary line in:\n%s", out)
	return ""
}

// The whole line is compared, not one count: "1 low" is a substring of
// "11 low", and a count landing under the wrong band would satisfy a
// Contains on the number alone.
func TestTable_SeverityBreakdownUnderTheSummary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bands []severity.Band
		want  string
	}{
		{
			name: "every band, each with a different count",
			bands: []severity.Band{
				severity.Critical,
				severity.High, severity.High,
				severity.Medium, severity.Medium, severity.Medium,
				severity.Low, severity.Low, severity.Low, severity.Low,
				severity.Unknown, severity.Unknown, severity.Unknown, severity.Unknown, severity.Unknown,
			},
			want: "by severity: 1 critical, 2 high, 3 medium, 4 low, 5 unknown",
		},
		{
			name:  "a band with no finding is printed as zero, not left out",
			bands: []severity.Band{severity.Medium},
			want:  "by severity: 0 critical, 0 high, 1 medium, 0 low, 0 unknown",
		},
		{
			name:  "a none-rated finding is counted, so the line adds up to the total",
			bands: []severity.Band{severity.None, severity.High},
			want:  "by severity: 0 critical, 1 high, 0 medium, 0 low, 0 unknown, 1 none",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := breakdownFindings(tc.bands...)
			var buf bytes.Buffer
			n := len(res.Findings)
			if _, err := Table(&buf, res, cyclonedx.Stats{Components: n, Cataloged: n}, nil, EOLStatus{}, Coverage{}, false); err != nil {
				t.Fatal(err)
			}
			if got := lineAfterSummary(t, buf.String()); got != tc.want {
				t.Errorf("line under the summary = %q, want %q\n%s", got, tc.want, buf.String())
			}
		})
	}
}

// A scan with no finding has nothing to split, and a row of zeros under
// "No known vulnerabilities found" would be noise on the cleanest output.
func TestTable_NoSeverityBreakdownWithoutFindings(t *testing.T) {
	var buf bytes.Buffer
	if _, err := Table(&buf, matcher.Result{}, cyclonedx.Stats{Components: 1, Cataloged: 1}, nil, EOLStatus{}, Coverage{}, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "by severity") {
		t.Errorf("a scan with no finding printed a breakdown:\n%s", buf.String())
	}
}

// Each non-zero count takes its band's color and is reset before the comma;
// a zero stays plain, as the summary's own "0 finding(s)" does.
func TestTable_SeverityBreakdownIsColoredByBand(t *testing.T) {
	res := breakdownFindings(severity.Critical, severity.High, severity.Low, severity.Unknown)
	var buf bytes.Buffer
	if _, err := Table(&buf, res, cyclonedx.Stats{Components: 4, Cataloged: 4}, nil, EOLStatus{}, Coverage{}, true); err != nil {
		t.Fatal(err)
	}
	want := "by severity: " +
		ansiBoldRed + "1 critical" + ansiReset + ", " +
		ansiRed + "1 high" + ansiReset + ", " +
		"0 medium, " +
		ansiCyan + "1 low" + ansiReset + ", " +
		ansiDim + "1 unknown" + ansiReset
	if got := lineAfterSummary(t, buf.String()); got != want {
		t.Errorf("colored breakdown = %q, want %q", got, want)
	}

	// The two parts the scan above leaves at zero or out.
	res = breakdownFindings(severity.Medium, severity.None)
	buf.Reset()
	if _, err := Table(&buf, res, cyclonedx.Stats{Components: 2, Cataloged: 2}, nil, EOLStatus{}, Coverage{}, true); err != nil {
		t.Fatal(err)
	}
	want = "by severity: 0 critical, 0 high, " +
		ansiYellow + "1 medium" + ansiReset + ", 0 low, 0 unknown, " +
		ansiDim + "1 none" + ansiReset
	if got := lineAfterSummary(t, buf.String()); got != want {
		t.Errorf("colored breakdown = %q, want %q", got, want)
	}
}

// The five bands a finding can be shown in must not share a color: low and
// unknown were both dim, so an unrated finding read as a low one.
func TestSeverityColor_EveryBandIsDistinct(t *testing.T) {
	seen := map[string]severity.Band{}
	for _, b := range []severity.Band{severity.Critical, severity.High, severity.Medium, severity.Low, severity.Unknown} {
		c := severityColor(b)
		if other, dup := seen[c]; dup {
			t.Errorf("%s and %s share the color %q", b, other, c)
		}
		seen[c] = b
	}
}
