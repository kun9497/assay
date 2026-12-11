package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
)

// D188: a finding in the state Debian's tracker calls undetermined is
// reported in full and does not trip `--fail-on <band>`. Every other gate
// reads it as before.

func d188Fixture(t *testing.T, withAffected bool) (db, sbom string) {
	t.Helper()
	advs := []matrixAdv{{id: "DEBIAN-CVE-2025-8941", pkg: "undet", vectors: []string{vecCritical},
		unfixable: true, fixState: advisory.FixStateUndetermined}}
	pkgs := []matrixPkg{{name: "undet", purlType: "golang"}}
	if withAffected {
		advs = append(advs, matrixAdv{id: "DEBIAN-CVE-2025-6020", pkg: "open", vectors: []string{vecCritical},
			unfixable: true, fixState: advisory.FixStateNotFixed})
		pkgs = append(pkgs, matrixPkg{name: "open", purlType: "golang"})
	}
	return buildMatrixDB(t, advs), buildMatrixSBOM(t, pkgs)
}

func TestRun_D188_UndeterminedDoesNotTripTheBand(t *testing.T) {
	high, critical := severity.High, severity.Critical
	const note = "are not counted by it: the distribution has not determined whether the package is affected (fixState undetermined, D188)"
	for _, tc := range []struct {
		name         string
		withAffected bool
		opts         Options
		want         int
		wantNote     string
	}{
		{"the band alone", false, Options{FailOn: &high}, 0, "note: 1 finding(s) at or above --fail-on high " + note},
		{"the band it sits exactly on", false, Options{FailOn: &critical}, 0, "note: 1 finding(s) at or above --fail-on critical " + note},
		{"no gate, no note", false, Options{}, 0, ""},
		// An affected finding beside it trips the band as it always did,
		// and the note still says what was passed over.
		{"beside an affected finding", true, Options{FailOn: &high}, 1, "note: 1 finding(s) at or above --fail-on high " + note},
		// The gates a caller names for a fact about the finding itself.
		{"--fail-on-unfixable reads it as before", false, Options{FailOnUnfixable: true}, 1, ""},
		{"--fail-on-unfixable=wont-fix does not", false, Options{FailOnUnfixableWontFix: true}, 0, ""},
		{"--fail-on-unfixable beside the band", false, Options{FailOn: &high, FailOnUnfixable: true}, 1, "note: 1 finding(s)"},
	} {
		db, sbom := d188Fixture(t, tc.withAffected)
		var out, errOut bytes.Buffer
		if got := Run(context.Background(), db, sbom, tc.opts, &out, &errOut); got != tc.want {
			t.Errorf("%s: exit = %d, want %d\n%s", tc.name, got, tc.want, errOut.String())
		}
		switch {
		case tc.wantNote == "" && strings.Contains(errOut.String(), "are not counted by it"):
			t.Errorf("%s: a note was printed with nothing passed over:\n%s", tc.name, errOut.String())
		case tc.wantNote != "" && !strings.Contains(errOut.String(), tc.wantNote):
			t.Errorf("%s: stderr lacks %q:\n%s", tc.name, tc.wantNote, errOut.String())
		}
	}
}

// The state reaches every place a reader looks: the finding and its rating
// in JSON, the summary's own count, the table's cell, footnote and summary
// line.
func TestRun_D188_UndeterminedIsShownEverywhere(t *testing.T) {
	db, sbom := d188Fixture(t, true)
	var out, errOut bytes.Buffer
	Run(context.Background(), db, sbom, Options{Output: "json"}, &out, &errOut)
	var doc struct {
		Summary struct {
			Findings     int `json:"findings"`
			Unfixable    int `json:"unfixable"`
			Undetermined int `json:"undetermined"`
		} `json:"summary"`
		Findings []struct {
			Package   struct{ Name string } `json:"package"`
			Unfixable bool                  `json:"unfixable"`
			FixState  string                `json:"fixState"`
			Ratings   []struct {
				FixState string `json:"fixState"`
			} `json:"ratings"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	if doc.Summary.Findings != 2 || doc.Summary.Unfixable != 2 || doc.Summary.Undetermined != 1 {
		t.Errorf("summary = %+v, want 2 findings, both unfixable, 1 undetermined", doc.Summary)
	}
	states := map[string]string{}
	for _, f := range doc.Findings {
		states[f.Package.Name] = f.FixState
		if f.Package.Name == "example.com/undet" && (!f.Unfixable || len(f.Ratings) == 0 || f.Ratings[0].FixState != "undetermined") {
			t.Errorf("the undetermined finding = %+v, want unfixable with its rating saying undetermined", f)
		}
	}
	if states["example.com/undet"] != "undetermined" || states["example.com/open"] != "not-fixed" {
		t.Errorf("fixState by package = %v, want undet undetermined and open not-fixed", states)
	}

	out.Reset()
	Run(context.Background(), db, sbom, Options{}, &out, &errOut)
	table := out.String()
	var row string
	for _, line := range strings.Split(table, "\n") {
		if strings.Contains(line, "DEBIAN-CVE-2025-8941") {
			row = line
		}
	}
	if !strings.Contains(row, " undetermined ") && !strings.HasSuffix(strings.TrimSpace(row), "undetermined") {
		t.Errorf("the finding's row does not carry the cell:\n%q\n%s", row, table)
	}
	for _, want := range []string{
		"the distribution has not determined whether the package is affected; reported, and not counted by --fail-on",
		", 1 undetermined",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("table lacks %q:\n%s", want, table)
		}
	}

	// And a scan with none says nothing of it.
	db, sbom = buildMatrixDB(t, []matrixAdv{{id: "X-1", pkg: "open", vectors: []string{vecCritical}, unfixable: true, fixState: advisory.FixStateNotFixed}}),
		buildMatrixSBOM(t, []matrixPkg{{name: "open", purlType: "golang"}})
	out.Reset()
	Run(context.Background(), db, sbom, Options{}, &out, &errOut)
	if strings.Contains(out.String(), "undetermined") {
		t.Errorf("a scan with no undetermined finding mentions it:\n%s", out.String())
	}
}

// Branch review: an undetermined record grouped with a record that calls
// the same package affected is an affected finding. Ranked above the
// record that states no reason, undetermined took it out from under the
// band.
func TestRun_D188_ARecordThatSaysAffectedOutranksUndetermined(t *testing.T) {
	db := buildMatrixDB(t, []matrixAdv{
		{id: "DEBIAN-CVE-2025-8941", pkg: "undet", vectors: []string{vecCritical}, aliases: []string{"CVE-2025-8941"},
			unfixable: true, fixState: advisory.FixStateUndetermined},
		{id: "OSV-2025-1", pkg: "undet", vectors: []string{vecCritical}, aliases: []string{"CVE-2025-8941"}, unfixable: true},
	})
	sbom := buildMatrixSBOM(t, []matrixPkg{{name: "undet", purlType: "golang"}})
	high := severity.High
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), db, sbom, Options{Output: "json", FailOn: &high}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1: another record calls the package affected\n%s", code, errOut.String())
	}
	var doc struct {
		Summary struct {
			Findings     int `json:"findings"`
			Undetermined int `json:"undetermined"`
		} `json:"summary"`
		Findings []struct {
			FixState string `json:"fixState"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Findings != 1 || doc.Summary.Undetermined != 0 || doc.Findings[0].FixState != "unknown" {
		t.Errorf("summary %+v, fixState %q; want the one finding, not undetermined", doc.Summary, doc.Findings[0].FixState)
	}
	if strings.Contains(errOut.String(), "are not counted by it") {
		t.Errorf("a note says a finding was passed over:\n%s", errOut.String())
	}
}

// --explain shows the state on the rating that states it, and the SARIF
// run summary counts it.
func TestRun_D188_ExplainAndSARIFSummary(t *testing.T) {
	db, sbom := d188Fixture(t, true)
	var out, errOut bytes.Buffer
	Run(context.Background(), db, sbom, Options{Explain: "DEBIAN-CVE-2025-8941"}, &out, &errOut)
	if !strings.Contains(out.String(), "fixed -  (undetermined: the distribution has not said whether the package is affected)") {
		t.Errorf("--explain does not mark the rating:\n%s", out.String())
	}
	out.Reset()
	Run(context.Background(), db, sbom, Options{Explain: "DEBIAN-CVE-2025-6020"}, &out, &errOut)
	if strings.Contains(out.String(), "undetermined") {
		t.Errorf("--explain marks a rating that is not undetermined:\n%s", out.String())
	}
	out.Reset()
	Run(context.Background(), db, sbom, Options{Output: "sarif"}, &out, &errOut)
	if !strings.Contains(out.String(), "2 with no fix available (0 will not be fixed, 1 undetermined)") {
		t.Errorf("the SARIF run summary lacks the count:\n%.2000s", out.String())
	}
	if !strings.Contains(out.String(), "Fix: the distribution has not determined whether the package is affected") {
		t.Errorf("the SARIF rule help lacks the fix sentence")
	}
}

// The note counts what the band would have counted: an undetermined
// finding below --fail-on was never the band's, and is not mentioned.
func TestRun_D188_TheNoteCountsOnlyWhatIsAtTheBand(t *testing.T) {
	db := buildMatrixDB(t, []matrixAdv{
		{id: "DEBIAN-CVE-2026-0001", pkg: "low", vectors: []string{vecMedium}, unfixable: true, fixState: advisory.FixStateUndetermined},
		{id: "DEBIAN-CVE-2026-0002", pkg: "top", vectors: []string{vecCritical}, unfixable: true, fixState: advisory.FixStateUndetermined},
	})
	sbom := buildMatrixSBOM(t, []matrixPkg{{name: "low", purlType: "golang"}, {name: "top", purlType: "golang"}})
	high := severity.High
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), db, sbom, Options{FailOn: &high}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "note: 1 finding(s) at or above --fail-on high are not counted by it") {
		t.Errorf("stderr does not count the one finding at the band:\n%s", errOut.String())
	}
}
