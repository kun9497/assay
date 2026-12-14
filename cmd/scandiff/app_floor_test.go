package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// runOfflineMode is runOfflineGate for either mode: weekly (no flag) or the
// nightly publish gate (-regressions-only).
func runOfflineMode(t *testing.T, target Target, assayBytes []byte, regressionsOnly bool) (int, string) {
	t.Helper()
	targetsPath := writeTargetsFile(t, []Target{target})
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		target.Name + ".assay.json": assayBytes,
		target.Name + ".grype.json": grypeDoc(nil),
	})
	args := []string{"-targets", targetsPath, "-offline", dir}
	if regressionsOnly {
		args = append(args, "-regressions-only")
	}
	var stdout, stderr bytes.Buffer
	got := run(args, &stdout, &stderr, noExec(t))
	return got, stderr.String()
}

// QA 2026-11-10 ⑤ against the floors file CI reads: every target that names
// a minApplicationPackages floor holds it with the coverage its 2026-11-09
// weekly capture measured, and breaches it in BOTH modes once the npm and Go
// rows are gone -- the QA's "without-go-npm" variant, which the gate judged
// ok in both modes before D167. Since R8 (2026-12-14) every probed
// ecosystem's rows are removed, not npm's and Go's alone, and the table holds
// the five targets R8 floored. Only this floor's line is asserted: the
// synthetic document holds no findings, so the finding floors breach on
// their own, which is not what this test is about.
func TestCommittedTargets_ApplicationPackageFloors(t *testing.T) {
	measured := map[string][]assayCoverage{
		"ubi8n18":             {{Ecosystem: "npm", Packages: 236}, {Ecosystem: "Red Hat:8", Packages: 289}},
		"bci156":              {{Ecosystem: "Go", Packages: 1}, {Ecosystem: "SUSE:15.6", Packages: 120}},
		"archlinux":           {{Ecosystem: "Go", Packages: 3}, {Ecosystem: "Arch:rolling", Packages: 130}},
		"cleanstart-postgres": {{Ecosystem: "Go", Packages: 3}, {Ecosystem: "CleanStart", Packages: 40}},
		// R8, 2026-12-14: bitnami-legacy-pg from the 2026-12-14 capture, the
		// four new targets from their first live run.
		"bitnami-legacy-pg": {{Ecosystem: "Bitnami", Packages: 18}, {Ecosystem: "Debian:12", Packages: 114}, {Ecosystem: "Maven", Packages: 3}},
		"fluentd":           {{Ecosystem: "Alpine:v3.19", Packages: 28}, {Ecosystem: "RubyGems", Packages: 31}},
		"phpmyadmin":        {{Ecosystem: "Alpine:v3.21", Packages: 88}, {Ecosystem: "Packagist", Packages: 56}, {Ecosystem: "npm", Packages: 1}},
		"mealie":            {{Ecosystem: "Debian:12", Packages: 118}, {Ecosystem: "Go", Packages: 1}, {Ecosystem: "PyPI", Packages: 135}},
		"kavita":            {{Ecosystem: "NuGet", Packages: 85}, {Ecosystem: "Ubuntu:20.04:LTS", Packages: 166}},
	}
	targets, err := loadTargets("../../.github/scanner-diff-targets.json")
	if err != nil {
		t.Fatal(err)
	}
	floored := 0
	for _, tg := range targets {
		if len(tg.MinApplicationPackages) == 0 {
			continue
		}
		floored++
		cov, ok := measured[tg.Name]
		if !ok {
			t.Errorf("%s names a minApplicationPackages floor with no measurement in this test; add its capture's coverage", tg.Name)
			continue
		}
		tg.Trivy = nil
		var osOnly []assayCoverage
		for _, c := range cov {
			if !probedEcosystems[c.Ecosystem] {
				osOnly = append(osOnly, c)
			}
		}
		for _, mode := range []bool{false, true} {
			original, _ := json.Marshal(assayDocument{SchemaVersion: 20, Coverage: cov})
			if _, stderr := runOfflineMode(t, tg, original, mode); strings.Contains(stderr, "floor=minApplicationPackages") {
				t.Errorf("%s (regressions-only=%v): the measured capture breaches its own floor:\n%s", tg.Name, mode, stderr)
			}
			removed, _ := json.Marshal(assayDocument{SchemaVersion: 20, Coverage: osOnly})
			got, stderr := runOfflineMode(t, tg, removed, mode)
			if got != exitFindings || !strings.Contains(stderr, "breach: target="+tg.Name+" floor=minApplicationPackages.") {
				t.Errorf("%s (regressions-only=%v): exit %d with every application package removed, want a minApplicationPackages breach:\n%s", tg.Name, mode, got, stderr)
			}
		}
	}
	if floored != len(measured) {
		t.Errorf("%d targets carry a minApplicationPackages floor, want %d (one per entry of the measured table)", floored, len(measured))
	}
}

// The floor reads the spelling assay writes (coverage[].ecosystem and
// .packages), sums one key's rows, and counts an absent key as 0; a target
// holding every finding floor still breaches on this one alone, and the
// floor's own value is the boundary.
func TestRun_ApplicationPackagesFromAssaySpelling(t *testing.T) {
	target := Target{Name: "app", Ref: "unused", MaxFindings: 50, MinApplicationPackages: map[string]int{"npm": 118, "Go": 1}}
	for _, tc := range []struct {
		name, coverage string
		want           []string
		code           int
	}{
		{"at the floor", `[{"ecosystem":"npm","packages":118},{"ecosystem":"Go","packages":1}]`, nil, exitOK},
		{"one under", `[{"ecosystem":"npm","packages":117},{"ecosystem":"Go","packages":1}]`, []string{"breach: target=app floor=minApplicationPackages.npm want=>=118 got=117"}, exitFindings},
		{"rows sum", `[{"ecosystem":"npm","packages":100},{"ecosystem":"npm","packages":18},{"ecosystem":"Go","packages":1}]`, nil, exitOK},
		{"absent keys are 0", `[{"ecosystem":"Red Hat:8","packages":289}]`, []string{
			"breach: target=app floor=minApplicationPackages.Go want=>=1 got=0",
			"breach: target=app floor=minApplicationPackages.npm want=>=118 got=0",
		}, exitFindings},
		{"no coverage at all", `null`, []string{"floor=minApplicationPackages.Go", "floor=minApplicationPackages.npm"}, exitFindings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := []byte(`{"schemaVersion":20,"findings":[],"summary":{"components":0,"notEvaluated":0,"incompleteChecks":0,"targetIncomplete":0,"findings":0},"coverage":` + tc.coverage + `}`)
			for _, mode := range []bool{false, true} {
				code, stderr := runOfflineMode(t, target, doc, mode)
				if code != tc.code {
					t.Errorf("regressions-only=%v: exit %d, want %d\n%s", mode, code, tc.code, stderr)
				}
				for _, w := range tc.want {
					if !strings.Contains(stderr, w) {
						t.Errorf("regressions-only=%v: stderr lacks %q:\n%s", mode, w, stderr)
					}
				}
				if len(tc.want) == 0 && strings.Contains(stderr, "minApplicationPackages") {
					t.Errorf("regressions-only=%v: unexpected floor line:\n%s", mode, stderr)
				}
			}
			// Sorted: Go's line before npm's on every run.
			if _, stderr := runOfflineMode(t, target, doc, false); len(tc.want) == 2 && strings.Index(stderr, tc.want[0]) > strings.Index(stderr, tc.want[1]) {
				t.Errorf("breach lines out of order:\n%s", stderr)
			}
		})
	}
}

func TestLoadTargets_ApplicationPackagesValidated(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"npm":118,"Go":1}`, ""},
		{`{"go":1}`, `minApplicationPackages key "go" is not an ecosystem an image scan probes (npm, PyPI, Go, RubyGems, Packagist, NuGet, Maven)`},
		{`{"gem":1}`, `minApplicationPackages key "gem" is not an ecosystem an image scan probes`},
		{`{"Hex":3}`, `key "Hex" is not an ecosystem`},
		{`{"npm":0}`, "minApplicationPackages.npm must be at least 1 (got 0)"},
		{`{"Go":-1}`, "minApplicationPackages.Go must be at least 1 (got -1)"},
	} {
		path := filepath.Join(t.TempDir(), "targets.json")
		if err := os.WriteFile(path, []byte(`[{"name":"n","ref":"r","minApplicationPackages":`+tc.body+`}]`), 0o644); err != nil {
			t.Fatal(err)
		}
		targets, err := loadTargets(path)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.body, err)
		case tc.want == "" && (targets[0].MinApplicationPackages["npm"] != 118 || targets[0].MinApplicationPackages["Go"] != 1):
			t.Errorf("%s parsed as %v", tc.body, targets[0].MinApplicationPackages)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: err = %v, want %q", tc.body, err, tc.want)
		}
	}
}

// R8: a probed ecosystem the capture holds and the target floors nowhere is
// named on an info line with its count, through run, in both modes -- and the
// exit code is the one the same capture gets without that row, whether the
// target otherwise holds (0) or breaches (1). A floored key, a non-probed key
// and a probed key whose rows sum to 0 print nothing; rows of one key sum.
func TestRun_UnflooredApplicationEcosystemIsInfo(t *testing.T) {
	doc := func(coverage string) []byte {
		return []byte(`{"schemaVersion":20,"findings":[],"summary":{"components":0,"notEvaluated":0,"incompleteChecks":0,"targetIncomplete":0,"findings":0},"coverage":` + coverage + `}`)
	}
	const base = `{"ecosystem":"npm","packages":118},{"ecosystem":"Red Hat:8","packages":289},{"ecosystem":"Maven","packages":0}`
	const extra = `,{"ecosystem":"PyPI","packages":100},{"ecosystem":"PyPI","packages":35},{"ecosystem":"NuGet","packages":85}`
	wantLines := []string{
		"info: target=app ecosystem=NuGet packages=85 (not judged: no minApplicationPackages floor names it)",
		"info: target=app ecosystem=PyPI packages=135 (not judged: no minApplicationPackages floor names it)",
	}
	for _, tc := range []struct {
		name   string
		target Target
		code   int
	}{
		{"holds", Target{Name: "app", Ref: "unused", MaxFindings: 50, MinApplicationPackages: map[string]int{"npm": 118}}, exitOK},
		{"breaches", Target{Name: "app", Ref: "unused", MaxFindings: 50, MinApplicationPackages: map[string]int{"npm": 119}}, exitFindings},
	} {
		for _, mode := range []bool{false, true} {
			without, plain := runOfflineMode(t, tc.target, doc(`[`+base+`]`), mode)
			with, stderr := runOfflineMode(t, tc.target, doc(`[`+base+extra+`]`), mode)
			if without != tc.code || with != tc.code {
				t.Errorf("%s regressions-only=%v: exit %d without the unfloored rows and %d with them, want %d both\n%s", tc.name, mode, without, with, tc.code, stderr)
			}
			if strings.Contains(plain, "ecosystem=") {
				t.Errorf("%s regressions-only=%v: info line with no unfloored ecosystem:\n%s", tc.name, mode, plain)
			}
			for _, w := range wantLines {
				if !strings.Contains(stderr, w) {
					t.Errorf("%s regressions-only=%v: stderr lacks %q:\n%s", tc.name, mode, w, stderr)
				}
			}
			if strings.Index(stderr, wantLines[0]) > strings.Index(stderr, wantLines[1]) {
				t.Errorf("%s regressions-only=%v: info lines out of order:\n%s", tc.name, mode, stderr)
			}
			for _, never := range []string{"ecosystem=npm", "ecosystem=Maven", "ecosystem=Red Hat", "breach: target=app floor=minApplicationPackages.PyPI", "breach: target=app floor=minApplicationPackages.NuGet"} {
				if strings.Contains(stderr, never) {
					t.Errorf("%s regressions-only=%v: stderr carries %q:\n%s", tc.name, mode, never, stderr)
				}
			}
		}
	}
}

// R8 (Codex review, 2026-12-14): every ecosystem an image scan probes is held
// by a minApplicationPackages floor on at least one committed target, so a
// candidate that stops producing one ecosystem's packages altogether fails the
// gate instead of passing on the targets that happen to carry none. A new
// probed ecosystem added to probedEcosystems without a target to hold it turns
// this red.
func TestCommittedTargets_EveryProbedEcosystemHasAFloor(t *testing.T) {
	targets, err := loadTargets("../../.github/scanner-diff-targets.json")
	if err != nil {
		t.Fatal(err)
	}
	held := map[string][]string{}
	for _, tg := range targets {
		for eco := range tg.MinApplicationPackages {
			held[eco] = append(held[eco], tg.Name)
		}
	}
	ecos := make([]string, 0, len(probedEcosystems))
	for eco := range probedEcosystems {
		ecos = append(ecos, eco)
	}
	sort.Strings(ecos)
	for _, eco := range ecos {
		if len(held[eco]) == 0 {
			t.Errorf("no committed target carries a minApplicationPackages floor for %s; add a digest-pinned target whose image holds %s packages", eco, eco)
		}
	}
}

// D187: a floor can be held on the three ecosystems the image scan reads
// since.
func TestLoadTargets_D187EcosystemsCanHoldAFloor(t *testing.T) {
	if err := validateApplicationPackages(map[string]int{"RubyGems": 31, "Packagist": 56, "NuGet": 85, "Maven": 197}); err != nil {
		t.Errorf("validateApplicationPackages: %v", err)
	}
}
