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
	const note = "did not count toward the exit code: the distribution has not determined whether the package is affected (fixState undetermined, D188)"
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
		case tc.wantNote == "" && strings.Contains(errOut.String(), "did not count toward the exit code"):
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
