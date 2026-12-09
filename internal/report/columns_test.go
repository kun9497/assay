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
	"github.com/kun9497/assay/internal/version"
)

// The column order is what a reader scans by. FIXED IN answers VERSION, so
// it sits beside it; ALIASES is the one column whose width has no bound, so
// it is last and pushes nothing.
func TestTable_ColumnOrder(t *testing.T) {
	// Forty aliases: wider than any terminal. With ALIASES before FIXED IN,
	// this one finding moved every row's fix past the right edge.
	var aliases []string
	for i := 0; i < 40; i++ {
		aliases = append(aliases, "CVE-2099-"+strings.Repeat("7", 4)+string(rune('a'+i%26)))
	}
	res := matcher.Result{Findings: []matcher.Finding{
		{
			Package:     pkgmeta.Package{Name: "wide", Version: "1.0.0", Ecosystem: "Go"},
			Advisory:    advisory.Advisory{ID: "GHSA-col-wide"},
			Identifiers: append([]string{"GHSA-col-wide"}, aliases...),
			Severity:    severity.High,
			Score:       7.5,
			Evidence:    version.Evidence{Fixed: "1.0.1"},
		},
		{
			Package:  pkgmeta.Package{Name: "narrow", Version: "2.0.0", Ecosystem: "Go"},
			Advisory: advisory.Advisory{ID: "GHSA-col-narrow"},
			Severity: severity.Low,
			Score:    2.0,
			Evidence: version.Evidence{Fixed: "2.0.9"},
		},
	}}
	var buf bytes.Buffer
	if _, err := Table(&buf, res, cyclonedx.Stats{Components: 2, Cataloged: 2}, nil, EOLStatus{}, Coverage{}, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(buf.String(), "\n")
	header := lines[0]

	want := []string{"PACKAGE", "VERSION", "FIXED IN", "ECOSYSTEM", "ADVISORY", "SEVERITY", "ALIASES"}
	starts := columnStarts(header)
	if len(starts) != len(want) {
		t.Fatalf("header has %d columns, want %d: %q", len(starts), len(want), header)
	}
	for i, w := range want {
		if got := sliceColumn(header, starts, i); got != w {
			t.Errorf("column %d = %q, want %q (header %q)", i, got, w, header)
		}
	}

	// The cells follow the header, not only the words in it.
	if got := cellAt(t, buf.String(), "GHSA-col-wide", "FIXED IN"); got != "1.0.1" {
		t.Errorf("FIXED IN of the wide row = %q, want 1.0.1", got)
	}
	if got := cellAt(t, buf.String(), "GHSA-col-narrow", "FIXED IN"); got != "2.0.9" {
		t.Errorf("FIXED IN of the narrow row = %q, want 2.0.9", got)
	}
	if got := cellAt(t, buf.String(), "GHSA-col-narrow", "ALIASES"); got != "-" {
		t.Errorf("ALIASES of the narrow row = %q, want -", got)
	}

	// The long alias list widens nothing but its own row: every column
	// starts within a terminal's width, and the row without aliases is short.
	if last := starts[len(starts)-1]; last > 100 {
		t.Errorf("ALIASES starts at column %d; a long alias list is widening the columns before it:\n%s", last, header)
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "wide") && len(l) < 400 {
			t.Fatalf("the wide row is only %d wide; the fixture's alias list did not reach the table: %q", len(l), l)
		}
		if strings.HasPrefix(l, "narrow") && len(l) > 110 {
			t.Errorf("the row without aliases is %d wide; it is being padded to the alias list:\n%q", len(l), l)
		}
	}
}

// The severity cell is still colored where it now sits, between ADVISORY
// and ALIASES, and the fix beside the version is left plain.
func TestTable_ColorsSeverityInItsNewPlace(t *testing.T) {
	res := matcher.Result{Findings: []matcher.Finding{{
		Package:     pkgmeta.Package{Name: "pkg", Version: "1.0.0", Ecosystem: "Go"},
		Advisory:    advisory.Advisory{ID: "GHSA-col-color"},
		Identifiers: []string{"GHSA-col-color", "CVE-2099-0001"},
		Severity:    severity.High,
		Score:       7.5,
		Evidence:    version.Evidence{Fixed: "1.0.1"},
	}}}
	var buf bytes.Buffer
	if _, err := Table(&buf, res, cyclonedx.Stats{Components: 1, Cataloged: 1}, nil, EOLStatus{}, Coverage{}, true); err != nil {
		t.Fatal(err)
	}
	row := strings.Split(buf.String(), "\n")[1]
	want := "GHSA-col-color  " + ansiRed + "high (7.5)" + ansiReset + "  CVE-2099-0001"
	if !strings.Contains(row, want) {
		t.Errorf("row does not carry %q:\n%q", want, row)
	}
	if !strings.Contains(row, "1.0.0    1.0.1     Go") {
		t.Errorf("the fix is not plain beside the version:\n%q", row)
	}
}
