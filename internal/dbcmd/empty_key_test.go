package dbcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
)

// QA 2026-12-04, crosscheck 3 (P1): a key the upstream stopped serving, under
// which nothing the seed held is left to carry, is not covered. Its two
// advisories also affected Debian:12, which the provider still serves, and
// left it with no withdrawal (D16), so carry-forward restored nothing -- yet
// the key was frozen and declared, and a strict CI gate judged both packages
// evaluated and clean, exit 0. A build with no seed says not evaluated, exit
// 2, and so must this one. Each shape is scanned with the gate a customer CI
// runs, not only read from the metadata, and against the controls that must
// stay covered.

// strictScan is wdScan with --fail-on high --fail-on-incomplete=target, and
// the report's summary.
func strictScan(t *testing.T, db, pkg string) (int, map[string]any) {
	t.Helper()
	sbom := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
		`{"type":"operating-system","name":"debian","version":"6.0"},`+
		`{"type":"library","name":%q,"version":"1.0","purl":"pkg:deb/debian/%s@1.0?arch=amd64&distro=debian-6.0"}]}`, pkg, pkg)
	p := filepath.Join(t.TempDir(), "target.cdx.json")
	if err := os.WriteFile(p, []byte(sbom), 0o600); err != nil {
		t.Fatal(err)
	}
	high := severity.High
	var out, errOut bytes.Buffer
	rc := scancmd.Run(context.Background(), db, "sbom:"+p, scancmd.Options{
		Output: "json", FailOn: &high, FailOnIncomplete: true, FailOnIncompleteTarget: true,
	}, &out, &errOut)
	var doc struct {
		Summary map[string]any `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("scan output: %v\n%s\n%s", err, out.String(), errOut.String())
	}
	return rc, doc.Summary
}

func TestCarryForward_AKeyWithNothingLeftIsNotCovered(t *testing.T) {
	pinCarryClock(t)
	live := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")
	one := wdRecord("DEBIAN-CVE-2026-80000", "qa-one", false, "Debian:6.0", "Debian:12")
	two := wdRecord("DEBIAN-CVE-2026-80001", "qa-two", false, "Debian:6.0", "Debian:12")
	alone := wdRecord("DEBIAN-CVE-2026-80002", "qa-alone", false, "Debian:6.0")

	type want struct {
		covered             bool
		withdrawn, vanished int
		uncertain           bool
		reason              string // a fragment the stored reason must hold
	}
	for _, tc := range []struct {
		name string
		day1 []map[string]any
		day2 []map[string]any
		scan map[string]int // package -> strict-gate exit
		want want
	}{
		{
			// Codex's bulk/all-inferred: both advisories left with no word.
			name: "every advisory vanished with no withdrawal",
			day1: []map[string]any{one, two, live},
			day2: []map[string]any{live},
			scan: map[string]int{"qa-one": 2, "qa-two": 2},
			want: want{vanished: 2, uncertain: true, reason: "none of the 2 advisories the seed held under it is left: each also left a key osv still serves with no withdrawal to say why"},
		},
		{
			// Codex's bulk/mixed-retired: one withdrawn, one vanished.
			name: "one withdrawn, one vanished",
			day1: []map[string]any{one, two, live},
			day2: []map[string]any{wdRecord("DEBIAN-CVE-2026-80000", "qa-one", true, "Debian:6.0", "Debian:12"), live},
			scan: map[string]int{"qa-one": 2, "qa-two": 2},
			want: want{withdrawn: 1, vanished: 1, uncertain: true, reason: "1 withdrawn upstream, and 1 also left a key osv still serves with no withdrawal to say why"},
		},
		{
			name: "every advisory explicitly withdrawn",
			day1: []map[string]any{one, two, live},
			day2: []map[string]any{wdRecord("DEBIAN-CVE-2026-80000", "qa-one", true, "Debian:6.0", "Debian:12"), wdRecord("DEBIAN-CVE-2026-80001", "qa-two", true, "Debian:6.0", "Debian:12"), live},
			scan: map[string]int{"qa-one": 2, "qa-two": 2},
			want: want{withdrawn: 2, reason: "every advisory the seed held under it (2) was withdrawn upstream"},
		},
		{
			// Control: one vanished, one carried -- frozen, covered, and
			// the vanished one named apart from any withdrawal.
			name: "one vanished, one carried",
			day1: []map[string]any{one, alone, live},
			day2: []map[string]any{live},
			scan: map[string]int{"qa-alone": 1, "qa-one": 0},
			want: want{covered: true, vanished: 1, uncertain: true, reason: "1 advisor(ies) also left keys it still serves"},
		},
		{
			// Control: a plain omission (D110) -- frozen, covered, certain.
			name: "plain omission",
			day1: []map[string]any{alone, live},
			day2: []map[string]any{live},
			scan: map[string]int{"qa-alone": 1},
			want: want{covered: true, reason: "withdrew none of the advisories carried"},
		},
		{
			// Control: the provider still serves the key.
			name: "the key is still served",
			day1: []map[string]any{one, two, live},
			day2: []map[string]any{wdRecord("DEBIAN-CVE-2026-80002", "qa-alone", false, "Debian:6.0"), live},
			scan: map[string]int{"qa-alone": 1, "qa-one": 0},
			want: want{covered: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed, _ := wdNight(t, "", wdArchive(t, tc.day1...))
			db, log := wdNight(t, seed, wdArchive(t, tc.day2...))
			// The day after, the same feed again: the decision and its
			// evidence must hold on a night that brings nothing new.
			db3, _ := wdNight(t, db, wdArchive(t, tc.day2...))
			for day, path := range map[string]string{"day 2": db, "day 3": db3} {
				prov, b := wdMeta(t, path)
				_, frozen := prov.Frozen["Debian:6.0"]
				declared := slices.Contains(prov.Ecosystems, "Debian:6.0")
				if declared != tc.want.covered || (frozen && !tc.want.covered) {
					t.Fatalf("%s: declared=%v frozen=%v, want covered=%v\n%s", day, declared, frozen, tc.want.covered, log)
				}
				for pkg, exit := range tc.scan {
					rc, s := strictScan(t, path, pkg)
					if rc != exit {
						t.Fatalf("%s: strict scan of %s = %d (summary %v), want %d\n%s", day, pkg, rc, s, exit, log)
					}
					if !tc.want.covered && (s["evaluated"] != float64(0) || s["notEvaluated"] != float64(1)) {
						t.Fatalf("%s: %s summary %v, want evaluated 0, notEvaluated 1", day, pkg, s)
					}
				}
				if tc.name == "the key is still served" {
					_ = b
					continue
				}
				basis, ok := prov.Retired["Debian:6.0"]
				if tc.want.covered {
					if ok {
						t.Fatalf("%s: a covered key is also retired: %+v", day, basis)
					}
					basis, ok = prov.FrozenBasis["Debian:6.0"]
				}
				if !ok {
					t.Fatalf("%s: no basis recorded for Debian:6.0: %+v", day, prov)
				}
				if len(basis.Withdrawn) != tc.want.withdrawn || len(basis.Vanished) != tc.want.vanished || basis.Uncertain != tc.want.uncertain {
					t.Fatalf("%s: basis withdrawn=%d vanished=%d uncertain=%v, want %d/%d/%v: %+v",
						day, len(basis.Withdrawn), len(basis.Vanished), basis.Uncertain, tc.want.withdrawn, tc.want.vanished, tc.want.uncertain, basis)
				}
				if !strings.Contains(basis.Reason, tc.want.reason) {
					t.Fatalf("%s: reason %q, want it to hold %q", day, basis.Reason, tc.want.reason)
				}
				if tc.want.withdrawn == 0 && strings.Contains(basis.Reason, "was withdrawn upstream") {
					t.Fatalf("%s: a basis with no explicit withdrawal says one: %q", day, basis.Reason)
				}
				// The text status shows the same counts on the key's line.
				var text bytes.Buffer
				if code := Status(path, &text, &bytes.Buffer{}); code != 0 {
					t.Fatalf("status = %d", code)
				}
				prefix := "basis:      Debian:6.0 (osv)"
				if !tc.want.covered {
					prefix = "retired:    Debian:6.0 (osv)"
				}
				var line string
				for _, l := range strings.Split(text.String(), "\n") {
					if strings.HasPrefix(l, prefix) {
						line = l
					}
				}
				if tc.want.withdrawn > 0 || tc.want.vanished > 0 || tc.want.uncertain {
					if line == "" {
						t.Fatalf("%s: no %q line:\n%s", day, prefix, text.String())
					}
					if got := strings.Contains(line, fmt.Sprintf("[vanished %d]", tc.want.vanished)); got != (tc.want.vanished > 0) {
						t.Fatalf("%s: line %q, vanished %d", day, line, tc.want.vanished)
					}
					if got := strings.Contains(line, fmt.Sprintf("[withdrawn %d,", tc.want.withdrawn)); got != (tc.want.withdrawn > 0) {
						t.Fatalf("%s: line %q, withdrawn %d", day, line, tc.want.withdrawn)
					}
				}
				if !tc.want.covered {
					// db status says the same as the metadata and the scan.
					var out bytes.Buffer
					if code := StatusJSON(path, &out, &bytes.Buffer{}); code != 0 {
						t.Fatalf("status = %d", code)
					}
					var doc struct {
						Providers []struct {
							Name    string                 `json:"name"`
							Frozen  []struct{ Key string } `json:"frozen"`
							Retired []struct {
								Key   string      `json:"key"`
								Basis statusBasis `json:"basis"`
							} `json:"retired"`
						} `json:"providers"`
						Covers []string `json:"covers"`
					}
					if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
						t.Fatal(err)
					}
					for _, p := range doc.Providers {
						if p.Name != "osv" {
							continue
						}
						if len(p.Retired) != 1 || p.Retired[0].Key != "Debian:6.0" ||
							p.Retired[0].Basis.Withdrawn != tc.want.withdrawn || p.Retired[0].Basis.Vanished != tc.want.vanished {
							t.Fatalf("%s: status retired = %+v", day, p.Retired)
						}
						for _, f := range p.Frozen {
							if f.Key == "Debian:6.0" {
								t.Fatalf("%s: status lists a retired key frozen", day)
							}
						}
					}
				}
			}
		})
	}
}
