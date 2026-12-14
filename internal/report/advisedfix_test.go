package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/version"
)

func groupedFinding(advised string) matcher.Result {
	return matcher.Result{Findings: []matcher.Finding{{
		Package:    pkgmeta.Package{Name: "path-to-regexp", Version: "0.1.7", Ecosystem: "npm", Type: "npm"},
		Advisory:   advisory.Advisory{ID: "GHSA-9wv6-86v2-598j", Database: "GHSA"},
		Evidence:   version.Evidence{RangeType: advisory.RangeSemver, Introduced: "0", Fixed: "0.1.10", Reason: "0.1.7 is below the fix 0.1.10"},
		AdvisedFix: advised,
		Severity:   severity.High,
		Ratings:    []matcher.Rating{{Database: "GHSA", AdvisoryID: "GHSA-9wv6-86v2-598j", Severity: severity.High, Fixed: "0.1.10"}},
	}}}
}

var onePkg = cyclonedx.Stats{Components: 1, Cataloged: 1}

// D185 in every renderer: the fix a reader is told to upgrade to is the one
// that clears the row, and the record's own lower fix stays where the
// record is described.
func TestRenderers_D185_NameTheFixThatClearsTheFinding(t *testing.T) {
	var table bytes.Buffer
	if _, err := Table(&table, groupedFinding("0.1.13"), onePkg, nil, EOLStatus{}, Coverage{}, false); err != nil {
		t.Fatal(err)
	}
	row := ""
	for _, line := range strings.Split(table.String(), "\n") {
		if strings.HasPrefix(line, "path-to-regexp") {
			row = line
		}
	}
	if fields := strings.Fields(row); len(fields) < 3 || fields[2] != "0.1.13" {
		t.Errorf("table row = %q, want FIXED IN 0.1.13", row)
	}

	var js bytes.Buffer
	if _, err := JSON(&js, groupedFinding("0.1.13"), onePkg, nil, EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			AdvisedFix string `json:"advisedFix"`
			Evidence   struct {
				Fixed string `json:"fixed"`
			} `json:"evidence"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(js.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].AdvisedFix != "0.1.13" || doc.Findings[0].Evidence.Fixed != "0.1.10" {
		t.Errorf("JSON finding = %+v, want advisedFix 0.1.13 beside evidence.fixed 0.1.10", doc.Findings)
	}

	var sarif bytes.Buffer
	if _, err := SARIF(&sarif, groupedFinding("0.1.13"), onePkg, nil, "app", "app", "test", EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sarif.String(), "Fixed in 0.1.13.") || strings.Contains(sarif.String(), "Fixed in 0.1.10.") {
		t.Errorf("SARIF message does not name 0.1.13 as the fix:\n%s", sarif.String())
	}

	// The rule's help text carries the remediation as its own line.
	if !strings.Contains(sarif.String(), "upgrade to 0.1.13") || strings.Contains(sarif.String(), "upgrade to 0.1.10") {
		t.Errorf("SARIF remediation does not say to upgrade to 0.1.13:\n%s", sarif.String())
	}

	var ex bytes.Buffer
	if n, err := Explain(&ex, groupedFinding("0.1.13"), "GHSA-9wv6-86v2-598j"); err != nil || n != 1 {
		t.Fatalf("explain n=%d err=%v", n, err)
	}
	const line = "upgrade:  0.1.13 clears every record grouped into this finding; the range above is GHSA-9wv6-86v2-598j's alone"
	if !strings.Contains(ex.String(), line) || !strings.Contains(ex.String(), `fixed="0.1.10"`) {
		t.Errorf("explain lacks the upgrade line or the record's own range:\n%s", ex.String())
	}

	// With nothing raised every renderer is as it was, and the JSON carries
	// no key.
	js.Reset()
	if _, err := JSON(&js, groupedFinding(""), onePkg, nil, EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(js.String(), "advisedFix") {
		t.Errorf("advisedFix is emitted empty:\n%s", js.String())
	}
	ex.Reset()
	if _, err := Explain(&ex, groupedFinding(""), "GHSA-9wv6-86v2-598j"); err != nil || strings.Contains(ex.String(), "upgrade:") {
		t.Errorf("explain prints an upgrade line with nothing raised:\n%s", ex.String())
	}
}

// D197 in every renderer: a fix that is not known to end the finding is
// shown as the record's own statement and said to be unverified; no
// renderer says "Fixed in" or "upgrade to" without the caveat.
func TestRenderers_D197_SayAFixIsNotVerified(t *testing.T) {
	res := groupedFinding("")
	res.Findings[0].FixUnverified = true

	var js bytes.Buffer
	if _, err := JSON(&js, res, onePkg, nil, EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js.String(), `"fixUnverified": true`) {
		t.Errorf("JSON lacks fixUnverified:\n%s", js.String())
	}

	var table bytes.Buffer
	if _, err := Table(&table, res, onePkg, nil, EOLStatus{}, Coverage{}, false); err != nil {
		t.Fatal(err)
	}
	if want := "1 finding(s) name a fix that another record of the same vulnerability, or another range of the same record, still reports at that version: upgrading to it may not clear them (JSON `fixUnverified` marks each)\n"; !strings.Contains(table.String(), want) {
		t.Errorf("table lacks %q:\n%s", want, table.String())
	}

	var sarif bytes.Buffer
	if _, err := SARIF(&sarif, res, onePkg, nil, "app", "app", "test", EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sarif.String(), "Fixed in 0.1.10.") ||
		!strings.Contains(sarif.String(), "GHSA-9wv6-86v2-598j names 0.1.10 as the fix; another record of the same vulnerability, or another range of this one, still reports that version.") ||
		!strings.Contains(sarif.String(), "upgrade to 0.1.10 (another record of the same vulnerability, or another range of this one, still reports that version)") {
		t.Errorf("SARIF states the fix without the caveat:\n%s", sarif.String())
	}

	var ex bytes.Buffer
	if n, err := Explain(&ex, res, "GHSA-9wv6-86v2-598j"); err != nil || n != 1 {
		t.Fatalf("explain n=%d err=%v", n, err)
	}
	if want := "upgrade:  no version is known to clear this finding; at 0.1.10 another record of the same vulnerability, or another range of this one, still reports it"; !strings.Contains(ex.String(), want) {
		t.Errorf("explain lacks %q:\n%s", want, ex.String())
	}

	// Verified, every renderer is as it was and the key is absent.
	clean := groupedFinding("")
	js.Reset()
	table.Reset()
	JSON(&js, clean, onePkg, nil, EOLStatus{}, Coverage{})
	Table(&table, clean, onePkg, nil, EOLStatus{}, Coverage{}, false)
	if strings.Contains(js.String(), "fixUnverified") || strings.Contains(table.String(), "name a fix that another record") {
		t.Errorf("a verified fix is marked:\n%s\n%s", js.String(), table.String())
	}
}
