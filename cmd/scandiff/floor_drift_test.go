package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// driftRun judges one target offline against five assay findings, four of
// which grype also reports, and returns the exit code and stderr.
func driftRun(t *testing.T, target Target, regressionsOnly bool) (int, string) {
	t.Helper()
	var findings []assayFinding
	var matches []grypeMatch
	for i := 1; i <= 5; i++ {
		cve := fmt.Sprintf("CVE-2031-%04d", 7000+i)
		findings = append(findings, assayFinding{Package: assayPackage{Name: "libdrift"}, Advisory: assayAdvisory{ID: fmt.Sprintf("OSV-DRIFT-%d", i), Aliases: []string{cve}}})
		if i <= 4 {
			matches = append(matches, grypeMatch{Artifact: grypeArtifact{Name: "libdrift"}, Vulnerability: grypeVuln{ID: cve}})
		}
	}
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		target.Name + ".assay.json": assayDoc(0, findings),
		target.Name + ".grype.json": grypeDoc(matches),
	})
	args := []string{"-targets", writeTargetsFile(t, []Target{target}), "-offline", dir}
	if regressionsOnly {
		args = append(args, "-regressions-only")
	}
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, noExec(t))
	return code, stderr.String()
}

// D145 revised (2026-12-23). A regression floor that has fallen under half of
// what the capture measures is named on an info line, in both modes, so a
// floor seeded months ago is seen drifting: on 2026-12-22 four committed
// targets held floors of 1 to 5 against 132 to 190 findings, and a candidate
// that lost 95% of photon5's matches was judged ok. Information only: the
// exit code is the one the same capture gets with floors that hold close.
// Exactly half is not under half, an unset floor (0) says nothing, and a
// target whose floors are low on purpose says so in lowFloors and is left
// alone.
func TestRun_AFloorUnderHalfOfTheMeasuredCountIsInfo(t *testing.T) {
	const (
		agreeLine    = "info: target=drift floor=minAgree 1 is under half of the 4 measured (not judged: re-seed it, D145)"
		findingsLine = "info: target=drift floor=minFindings 2 is under half of the 5 measured (not judged: re-seed it, D145)"
	)
	for _, tc := range []struct {
		name   string
		target Target
		want   []string
	}{
		{"both floors under half", Target{Name: "drift", Ref: "unused", MinAgree: 1, MinFindings: 2, MaxFindings: 50}, []string{agreeLine, findingsLine}},
		{"only the agreement floor", Target{Name: "drift", Ref: "unused", MinAgree: 1, MinFindings: 3, MaxFindings: 50}, []string{agreeLine}},
		{"only the findings floor", Target{Name: "drift", Ref: "unused", MinAgree: 2, MinFindings: 2, MaxFindings: 50}, []string{findingsLine}},
		{"exactly half and above", Target{Name: "drift", Ref: "unused", MinAgree: 2, MinFindings: 3, MaxFindings: 50}, nil},
		{"unset floors", Target{Name: "drift", Ref: "unused", MaxFindings: 50}, nil},
		{"low on purpose", Target{Name: "drift", Ref: "unused", MinAgree: 1, MinFindings: 2, MaxFindings: 50, LowFloors: "the bridge moves this count with another scanner's feed"}, nil},
	} {
		for _, mode := range []bool{false, true} {
			code, stderr := driftRun(t, tc.target, mode)
			if code != exitOK {
				t.Errorf("%s regressions-only=%v: exit %d, want %d: the line is information\n%s", tc.name, mode, code, exitOK, stderr)
			}
			for _, w := range tc.want {
				if !strings.Contains(stderr, w) {
					t.Errorf("%s regressions-only=%v: stderr lacks %q:\n%s", tc.name, mode, w, stderr)
				}
			}
			if got := strings.Count(stderr, "is under half of"); got != len(tc.want) {
				t.Errorf("%s regressions-only=%v: %d drift lines, want %d:\n%s", tc.name, mode, got, len(tc.want), stderr)
			}
		}
	}
	// minAgree's line before minFindings', on every run.
	if _, stderr := driftRun(t, Target{Name: "drift", Ref: "unused", MinAgree: 1, MinFindings: 2, MaxFindings: 50}, false); strings.Index(stderr, agreeLine) > strings.Index(stderr, findingsLine) {
		t.Errorf("drift lines out of order:\n%s", stderr)
	}
}

// The committed floors file: after the 2026-12-23 re-seed no target's floor
// is under half of the lowest count its last fourteen nightly captures
// showed (the numbers are in D145's revision), except the targets that say
// why in lowFloors. This holds the file against the low of that window, so
// a floor lowered back toward zero fails here.
func TestCommittedTargets_NoFloorUnderHalfOfTheLastMeasuredLow(t *testing.T) {
	// target -> {lowest assay tuples, lowest agreement} over the nightly
	// captures of 2026-12-10 to 2026-12-22.
	low := map[string][2]int{
		"ubuntu2204": {272, 259}, "ubi9": {769, 759}, "rocky9": {623, 618}, "alma9": {435, 434},
		"ol9": {383, 383}, "fedora": {276, 221}, "az2023": {225, 211}, "leap156": {450, 0},
		"bci156": {628, 593}, "alpaquita": {123, 75}, "liberica21": {149, 101}, "photon4": {62, 62},
		"photon5": {160, 160}, "archlinux": {53, 9}, "hummingbird": {181, 144}, "amazonlinux2": {81, 81},
		// Re-seeded 2026-12-31 from the three nightly gates since the Ubuntu
		// Pro-only entries arrived (2026-12-28 to 12-30), D145's addendum.
		"kavita": {8643, 1006},
	}
	targets, err := loadTargets("../../.github/scanner-diff-targets.json")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tg := range targets {
		l, ok := low[tg.Name]
		if !ok {
			continue
		}
		seen++
		if tg.LowFloors != "" {
			t.Errorf("%s: lowFloors is set (%q); this target was re-seeded and holds real floors", tg.Name, tg.LowFloors)
		}
		if tg.MinFindings*2 < l[0] {
			t.Errorf("%s: minFindings %d is under half of %d", tg.Name, tg.MinFindings, l[0])
		}
		if tg.MinAgree*2 < l[1] {
			t.Errorf("%s: minAgree %d is under half of %d", tg.Name, tg.MinAgree, l[1])
		}
		// And not above the low itself: the re-seed is 85% of it, so the
		// captures it was measured on still hold.
		if tg.MinFindings > l[0] || tg.MinAgree > l[1] {
			t.Errorf("%s: floors %d/%d are above the measured low %d/%d", tg.Name, tg.MinFindings, tg.MinAgree, l[0], l[1])
		}
	}
	if seen != len(low) {
		t.Errorf("%d of %d re-seeded targets found in the floors file", seen, len(low))
	}
	// The two targets whose floors are low for a recorded reason say so.
	for _, tg := range targets {
		if (tg.Name == "wolfi" || tg.Name == "cleanstart-postgres") && tg.LowFloors == "" {
			t.Errorf("%s: lowFloors is empty; its floors are low on purpose (D145) and the reason belongs in the file", tg.Name)
		}
	}
}
