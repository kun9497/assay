package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// --- fixture helpers -------------------------------------------------------

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func writeTargetsFile(t *testing.T, targets []Target) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "targets.json")
	if err := os.WriteFile(path, mustMarshal(t, targets), 0o644); err != nil {
		t.Fatalf("write targets file: %v", err)
	}
	return path
}

// assayDoc builds a minimal, schema-8-shaped assay document. Collision-free
// per-test identifiers are the caller's job (CLAUDE.md's substring rule);
// this helper only assembles the shape.
func assayDoc(notEvaluated int, findings []assayFinding) []byte {
	b, _ := json.Marshal(assayDocument{
		SchemaVersion: 8,
		Findings:      findings,
		Summary:       assaySummary{NotEvaluated: notEvaluated, Findings: len(findings)},
	})
	return b
}

func grypeDoc(matches []grypeMatch) []byte {
	// A report's matches is always an array; grype writes `[]` for nothing
	// and `null` only in its diagnostic object (release check 2026-11-11).
	if matches == nil {
		matches = []grypeMatch{}
	}
	b, _ := json.Marshal(grypeDocument{Matches: matches})
	return b
}

func trivyDocBytes(results []trivyResult) []byte {
	b, _ := json.Marshal(trivyDocument{SchemaVersion: 2, Results: results})
	return b
}

// stub is one canned execFunc response.
type stub struct {
	out  []byte
	code int
	err  error
}

// newFakeExec routes assay calls ("scan <ref> --output json") and grype
// calls ("<ref> -o json") to canned responses keyed by ref. No test in this
// file ever launches a real process -- that is the whole point of D93's
// execScan seam.
func newFakeExec(t *testing.T, assayStubs, grypeStubs map[string]stub) execFunc {
	t.Helper()
	return func(bin string, args ...string) ([]byte, int, error) {
		if len(args) > 0 && args[0] == "scan" {
			ref := args[1]
			s, ok := assayStubs[ref]
			if !ok {
				t.Fatalf("no assay stub registered for ref %q (args=%v)", ref, args)
			}
			return s.out, s.code, s.err
		}
		ref := args[0]
		s, ok := grypeStubs[ref]
		if !ok {
			t.Fatalf("no grype stub registered for ref %q (args=%v)", ref, args)
		}
		return s.out, s.code, s.err
	}
}

// newFakeExecWithTrivy extends newFakeExec with a third scanner: trivy is
// invoked as `trivy image --format json --quiet <ref>`, so args[0] ==
// "image" is what distinguishes a trivy call from grype's (args[0] == the
// ref itself) and assay's (args[0] == "scan"). Only tests that exercise a
// target with a trivy block use this helper -- every test that does NOT
// need trivy keeps using newFakeExec unchanged, and that absence is itself
// load-bearing: newFakeExec has no "image" case, so if run.go ever called
// execScan for trivy on a target with no trivy block, it would fall into
// the grype branch, look up grypeStubs["image"], find nothing registered,
// and t.Fatalf loudly -- see TestRun_TargetWithoutTrivyBlock_NeverInvokesTrivy.
func newFakeExecWithTrivy(t *testing.T, assayStubs, grypeStubs, trivyStubs map[string]stub) execFunc {
	t.Helper()
	return func(bin string, args ...string) ([]byte, int, error) {
		if len(args) > 0 && args[0] == "scan" {
			ref := args[1]
			s, ok := assayStubs[ref]
			if !ok {
				t.Fatalf("no assay stub registered for ref %q (args=%v)", ref, args)
			}
			return s.out, s.code, s.err
		}
		if len(args) > 0 && args[0] == "image" {
			ref := args[len(args)-1]
			s, ok := trivyStubs[ref]
			if !ok {
				t.Fatalf("no trivy stub registered for ref %q (args=%v)", ref, args)
			}
			return s.out, s.code, s.err
		}
		ref := args[0]
		s, ok := grypeStubs[ref]
		if !ok {
			t.Fatalf("no grype stub registered for ref %q (args=%v)", ref, args)
		}
		return s.out, s.code, s.err
	}
}

func noExec(t *testing.T) execFunc {
	t.Helper()
	return func(bin string, args ...string) ([]byte, int, error) {
		t.Fatalf("execScan must not be called in this test (bin=%s args=%v)", bin, args)
		return nil, 0, nil
	}
}

// --- caller-first tests: run()'s observable behaviour -----------------------

func TestRun_AllFloorsHeld_ExitOK(t *testing.T) {
	target := Target{Name: "held", Ref: "ref-held", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{
		{Package: assayPackage{Name: "openssl"}, Advisory: assayAdvisory{ID: "OSV-1", Aliases: []string{"CVE-2024-1111"}}},
	})
	grypeBytes := grypeDoc([]grypeMatch{
		{Artifact: grypeArtifact{Name: "openssl"}, Vulnerability: grypeVuln{ID: "CVE-2024-1111"}},
	})
	exec := newFakeExec(t,
		map[string]stub{"ref-held": {out: assayBytes, code: 0}},
		map[string]stub{"ref-held": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	captureDir := t.TempDir()
	got := run([]string{"-targets", targetsPath, "-assay", "assay.exe", "-grype", "grype.exe", "-capture", captureDir},
		&stdout, &stderr, exec)

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	if !strings.Contains(stdout.String(), "held") || !strings.Contains(stdout.String(), "ok") {
		t.Errorf("stdout table = %q, want it to name the target and verdict ok", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty when every floor holds", stderr.String())
	}
	// Captures were written for a human to re-judge locally (D93's own point
	// of the -capture directory).
	for _, kind := range []string{"assay", "grype"} {
		p := filepath.Join(captureDir, "held."+kind+".json")
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected capture file %s to exist: %v", p, err)
		}
	}
}

func TestRun_AgreeCollapse_ExitFindingsNamingTargetAndFloor(t *testing.T) {
	// D90's own shape: findings are present on both sides, but they stopped
	// agreeing with each other -- the failure minFindings alone would miss.
	target := Target{Name: "agree-collapse", Ref: "ref-collapse", MinAgree: 2, MinFindings: 1, MaxFindings: 10}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{
		{Package: assayPackage{Name: "libx"}, Advisory: assayAdvisory{ID: "OSV-2", Aliases: []string{"CVE-2025-2222"}}},
		{Package: assayPackage{Name: "liby"}, Advisory: assayAdvisory{ID: "OSV-3", Aliases: []string{"CVE-2025-3333"}}},
	})
	grypeBytes := grypeDoc([]grypeMatch{
		{Artifact: grypeArtifact{Name: "libz"}, Vulnerability: grypeVuln{ID: "CVE-2025-4444"}},
	})
	exec := newFakeExec(t,
		map[string]stub{"ref-collapse": {out: assayBytes, code: 0}},
		map[string]stub{"ref-collapse": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "target=agree-collapse floor=minAgree want=>=2 got=0"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}

func TestRun_FindingsBelowMinFindings_ExitFindings(t *testing.T) {
	target := Target{Name: "below-min", Ref: "ref-below-min", MinAgree: 0, MinFindings: 3, MaxFindings: 10}
	targetsPath := writeTargetsFile(t, []Target{target})

	doc := []assayFinding{{Package: assayPackage{Name: "curl"}, Advisory: assayAdvisory{ID: "OSV-4", Aliases: []string{"CVE-2026-5555"}}}}
	assayBytes := assayDoc(0, doc)
	grypeBytes := grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: "curl"}, Vulnerability: grypeVuln{ID: "CVE-2026-5555"}}})
	exec := newFakeExec(t,
		map[string]stub{"ref-below-min": {out: assayBytes, code: 0}},
		map[string]stub{"ref-below-min": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "target=below-min floor=minFindings want=>=3 got=1"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}

// D177: maxFindings counts every finding, which grows as feeds publish fixes
// for a pinned image, so the weekly run prints it as information and exits 0.
func TestRun_FindingsAboveMaxFindings_IsInfoNotBreach(t *testing.T) {
	target := Target{Name: "above-max", Ref: "ref-above-max", MinAgree: 0, MinFindings: 0, MaxFindings: 1}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{
		{Package: assayPackage{Name: "pkg-a"}, Advisory: assayAdvisory{ID: "OSV-5", Aliases: []string{"CVE-2026-6001"}}},
		{Package: assayPackage{Name: "pkg-b"}, Advisory: assayAdvisory{ID: "OSV-6", Aliases: []string{"CVE-2026-6002"}}},
	})
	grypeBytes := grypeDoc(nil)
	exec := newFakeExec(t,
		map[string]stub{"ref-above-max": {out: assayBytes, code: 0}},
		map[string]stub{"ref-above-max": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	want := "info: target=above-max ceiling=maxFindings want=<=1 got=2 (not judged: growth, D177)"
	if !slices.Contains(strings.Split(strings.TrimRight(stderr.String(), "\r\n"), "\n"), want) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), want)
	}
	if strings.Contains(stderr.String(), "breach:") {
		t.Errorf("stderr = %q, want no breach: line", stderr.String())
	}
	if f := rowFields(t, stdout.String(), "above-max"); f[len(f)-1] != "ok" {
		t.Errorf("row = %v, want verdict ok", f)
	}
	assertNoInfoOnStdout(t, stdout.String())
}

func TestRun_NotEvaluatedAppearsWhereFloorIsZero_ExitFindings(t *testing.T) {
	target := Target{Name: "not-eval-zero", Ref: "ref-not-eval-zero", MinAgree: 0, MinFindings: 0, MaxFindings: 10}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(1, nil)
	grypeBytes := grypeDoc(nil)
	exec := newFakeExec(t,
		map[string]stub{"ref-not-eval-zero": {out: assayBytes, code: 0}},
		map[string]stub{"ref-not-eval-zero": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "target=not-eval-zero floor=maxNotEvaluated want=<=0 got=1"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}

func TestRun_NotEvaluatedGrowsPastMax_ExitFindings(t *testing.T) {
	target := Target{Name: "not-eval-grow", Ref: "ref-not-eval-grow", MaxNotEvaluated: 2}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(3, nil)
	grypeBytes := grypeDoc(nil)
	exec := newFakeExec(t,
		map[string]stub{"ref-not-eval-grow": {out: assayBytes, code: 0}},
		map[string]stub{"ref-not-eval-grow": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "target=not-eval-grow floor=maxNotEvaluated want=<=2 got=3"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}

func TestRun_AssayScanExitsTwo_ExitError(t *testing.T) {
	target := Target{Name: "assay-fatal", Ref: "ref-assay-fatal"}
	targetsPath := writeTargetsFile(t, []Target{target})

	exec := newFakeExec(t,
		map[string]stub{"ref-assay-fatal": {out: nil, code: 2}},
		map[string]stub{"ref-assay-fatal": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=assay-fatal") || !strings.Contains(stderr.String(), "assay scan exited 2") {
		t.Errorf("stderr = %q, want it to name the target and the assay exit-2 reason", stderr.String())
	}
	if !strings.Contains(stdout.String(), "assay-fatal") || !strings.Contains(stdout.String(), "ERROR") {
		t.Errorf("stdout = %q, want the table to still list assay-fatal with verdict ERROR", stdout.String())
	}
}

func TestRun_Live_MalformedGrypeJSON_ExitError(t *testing.T) {
	target := Target{Name: "grype-garbage", Ref: "ref-grype-garbage"}
	targetsPath := writeTargetsFile(t, []Target{target})

	exec := newFakeExec(t,
		map[string]stub{"ref-grype-garbage": {out: assayDoc(0, nil), code: 0}},
		map[string]stub{"ref-grype-garbage": {out: []byte("not json"), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=grype-garbage") || !strings.Contains(stderr.String(), "malformed grype JSON") {
		t.Errorf("stderr = %q, want it to name the target and say malformed grype JSON", stderr.String())
	}
}

func TestRun_Live_GrypeHardFailure_ExitError(t *testing.T) {
	target := Target{Name: "grype-crash", Ref: "ref-grype-crash"}
	targetsPath := writeTargetsFile(t, []Target{target})

	exec := newFakeExec(t,
		map[string]stub{"ref-grype-crash": {out: assayDoc(0, nil), code: 0}},
		map[string]stub{"ref-grype-crash": {out: nil, code: 1}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "grype hard failure (exit 1)") {
		t.Errorf("stderr = %q, want it to say grype hard failure with the exit code, distinct from malformed JSON", stderr.String())
	}
}

func TestRun_Live_MalformedAssayJSON_ExitError(t *testing.T) {
	target := Target{Name: "assay-garbage", Ref: "ref-assay-garbage"}
	targetsPath := writeTargetsFile(t, []Target{target})

	exec := newFakeExec(t,
		map[string]stub{"ref-assay-garbage": {out: []byte("<<not json>>"), code: 0}},
		map[string]stub{"ref-assay-garbage": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=assay-garbage") || !strings.Contains(stderr.String(), "malformed assay JSON") {
		t.Errorf("stderr = %q, want it to name the target and say malformed assay JSON", stderr.String())
	}
}

func TestRun_TargetsFileMissing_ExitErrorWithUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	// -offline given (not live flags): isolates this from the separate
	// "live mode requires -assay/-grype/-capture" check below, which would
	// otherwise also fire on an empty *targetsPath-derived targets slice and
	// mask a deleted loadTargets error check (caught by mutation testing --
	// the first version of this test passed even with that check deleted).
	got := run([]string{"-targets", filepath.Join(t.TempDir(), "does-not-exist.json"), "-offline", t.TempDir()},
		&stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Errorf("stderr = %q, want usage to be printed", stderr.String())
	}
	if !strings.Contains(stderr.String(), "does-not-exist.json") {
		t.Errorf("stderr = %q, want it to name the unreadable targets file", stderr.String())
	}
}

func TestRun_TargetsFileInvalidJSON_ExitErrorWithUsage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.json")
	if err := os.WriteFile(path, []byte("{not valid json"), 0o644); err != nil {
		t.Fatalf("write invalid targets file: %v", err)
	}

	var stdout, stderr bytes.Buffer
	// -offline given for the same isolation reason as the missing-file case
	// above.
	got := run([]string{"-targets", path, "-offline", t.TempDir()}, &stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Errorf("stderr = %q, want usage to be printed", stderr.String())
	}
}

// QA 2026-11-02 (#25): a target name that escapes the capture directory is
// refused when the targets file is loaded, before any scanner runs -- live
// mode, with every live flag set, so the only thing standing between the
// name and writeCapture's filepath.Join is the check. noExec fails the test
// if a scan is attempted at all.
func TestRun_TargetNameEscapingTheCaptureDir_ExitErrorBeforeAnyScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.json")
	if err := os.WriteFile(path, []byte(`[{"name": "../../escape", "ref": "example.com/x@sha256:aaa"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	captureDir := filepath.Join(t.TempDir(), "captures")

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", path, "-assay", "a", "-grype", "g", "-capture", captureDir},
		&stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), `"../../escape"`) || !strings.Contains(stderr.String(), "not a plain file name") {
		t.Errorf("stderr = %q, want it to name the offending entry and why it is refused", stderr.String())
	}
	if _, err := os.Stat(captureDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("capture dir %s exists (err=%v); the targets file is refused before live mode sets anything up", captureDir, err)
	}
}

func TestRun_LiveModeRequiresAssayGrypeCapture_ExitError(t *testing.T) {
	targetsPath := writeTargetsFile(t, []Target{{Name: "x", Ref: "ref-x"}})

	var stdout, stderr bytes.Buffer
	// -grype and -capture omitted, and -offline not given either: this must
	// not silently try to launch an empty-string binary.
	got := run([]string{"-targets", targetsPath, "-assay", "a"}, &stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "live mode requires") {
		t.Errorf("stderr = %q, want it to explain live mode's required flags", stderr.String())
	}
}

func TestRun_MultipleTargets_OneBreaches_StillRunsRestAndTableShowsBoth(t *testing.T) {
	held := Target{Name: "held-target", Ref: "ref-held-target", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	breaching := Target{Name: "breach-target", Ref: "ref-breach-target", MinAgree: 0, MinFindings: 9, MaxFindings: 99}
	targetsPath := writeTargetsFile(t, []Target{held, breaching})

	heldAssay := assayDoc(0, []assayFinding{{Package: assayPackage{Name: "zlib"}, Advisory: assayAdvisory{ID: "OSV-7", Aliases: []string{"CVE-2026-7001"}}}})
	heldGrype := grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: "zlib"}, Vulnerability: grypeVuln{ID: "CVE-2026-7001"}}})
	breachAssay := assayDoc(0, []assayFinding{{Package: assayPackage{Name: "sed"}, Advisory: assayAdvisory{ID: "OSV-8", Aliases: []string{"CVE-2026-7002"}}}})
	breachGrype := grypeDoc(nil)

	exec := newFakeExec(t,
		map[string]stub{"ref-held-target": {out: heldAssay, code: 0}, "ref-breach-target": {out: breachAssay, code: 0}},
		map[string]stub{"ref-held-target": {out: heldGrype, code: 0}, "ref-breach-target": {out: breachGrype, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "held-target") || !strings.Contains(out, "breach-target") {
		t.Fatalf("stdout table = %q, want a row for both targets", out)
	}
	if !strings.Contains(stderr.String(), "target=breach-target") {
		t.Errorf("stderr = %q, want the breach line to name breach-target", stderr.String())
	}
	if strings.Contains(stderr.String(), "target=held-target") {
		t.Errorf("stderr = %q, want no breach line for held-target", stderr.String())
	}
}

func TestRun_MultipleTargets_OneFatal_StillRunsRest(t *testing.T) {
	ok := Target{Name: "ok-target", Ref: "ref-ok-target"}
	fatal := Target{Name: "fatal-target", Ref: "ref-fatal-target"}
	targetsPath := writeTargetsFile(t, []Target{ok, fatal})

	exec := newFakeExec(t,
		map[string]stub{"ref-ok-target": {out: assayDoc(0, nil), code: 0}, "ref-fatal-target": {out: nil, code: 2}},
		map[string]stub{"ref-ok-target": {out: grypeDoc(nil), code: 0}, "ref-fatal-target": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "ok-target") || !strings.Contains(out, "fatal-target") {
		t.Fatalf("stdout table = %q, want a row for both targets", out)
	}
}

func TestRun_PrecedenceErrorBeatsBreachRegardlessOfOrder(t *testing.T) {
	// D11's rule, restated for this tool: an untrustworthy result outranks
	// the content of the result. A breach on the FIRST target processed
	// must not stick as the final exit code once a later target turns out
	// fatal.
	breaching := Target{Name: "breach-first", Ref: "ref-breach-first", MinAgree: 0, MinFindings: 9, MaxFindings: 99}
	fatal := Target{Name: "fatal-second", Ref: "ref-fatal-second"}
	targetsPath := writeTargetsFile(t, []Target{breaching, fatal})

	breachAssay := assayDoc(0, []assayFinding{{Package: assayPackage{Name: "gawk"}, Advisory: assayAdvisory{ID: "OSV-11", Aliases: []string{"CVE-2026-7005"}}}})
	exec := newFakeExec(t,
		map[string]stub{"ref-breach-first": {out: breachAssay, code: 0}, "ref-fatal-second": {out: nil, code: 2}},
		map[string]stub{"ref-breach-first": {out: grypeDoc(nil), code: 0}, "ref-fatal-second": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (a breach earlier must not outrank a fatal target later)", got, exitError)
	}
}

func TestRun_StdoutStaysMachineCleanInLiveMode(t *testing.T) {
	target := Target{Name: "clean", Ref: "ref-clean", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{{Package: assayPackage{Name: "tar"}, Advisory: assayAdvisory{ID: "OSV-9", Aliases: []string{"CVE-2026-7003"}}}})
	grypeBytes := grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: "tar"}, Vulnerability: grypeVuln{ID: "CVE-2026-7003"}}})
	exec := newFakeExec(t,
		map[string]stub{"ref-clean": {out: assayBytes, code: 0}},
		map[string]stub{"ref-clean": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitOK {
		t.Fatalf("exit = %d, want %d", got, exitOK)
	}
	if strings.Contains(stdout.String(), "error") || strings.Contains(stdout.String(), "breach") {
		t.Errorf("stdout = %q, diagnostics must go to stderr only", stdout.String())
	}
}

func TestRun_Offline_AllFloorsHeld_ExitOK(t *testing.T) {
	target := Target{Name: "off-held", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})

	dir := t.TempDir()
	assayBytes := assayDoc(0, []assayFinding{{Package: assayPackage{Name: "bash"}, Advisory: assayAdvisory{ID: "OSV-10", Aliases: []string{"CVE-2026-7004"}}}})
	grypeBytes := grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: "bash"}, Vulnerability: grypeVuln{ID: "CVE-2026-7004"}}})
	if err := os.WriteFile(filepath.Join(dir, "off-held.assay.json"), assayBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "off-held.grype.json"), grypeBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	if !strings.Contains(stdout.String(), "off-held") {
		t.Errorf("stdout = %q, want the target row", stdout.String())
	}
}

func TestRun_Offline_MalformedGrypeJSON_ExitError(t *testing.T) {
	target := Target{Name: "off-garbage", Ref: "unused-in-offline-mode"}
	targetsPath := writeTargetsFile(t, []Target{target})

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "off-garbage.assay.json"), assayDoc(0, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "off-garbage.grype.json"), []byte("{{{not json"), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=off-garbage") || !strings.Contains(stderr.String(), "malformed grype JSON") {
		t.Errorf("stderr = %q, want it to name the target and say malformed grype JSON", stderr.String())
	}
}

func TestRun_Offline_MissingCaptureFile_ExitError(t *testing.T) {
	target := Target{Name: "off-missing", Ref: "unused-in-offline-mode"}
	targetsPath := writeTargetsFile(t, []Target{target})
	dir := t.TempDir() // no capture files written at all

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=off-missing") {
		t.Errorf("stderr = %q, want it to name the target", stderr.String())
	}
}

// TestRun_TableColumnsKeepDirection pins WHICH side each disagreement column
// reports: onlyAssay counts tuples only assay found, onlyGrype the reverse.
// Every other test in this file happened to use fixtures where the two
// columns' values were equal or one side was empty, so swapping compareSets'
// two arguments survived the whole suite (found by an independent mutation
// on 2026-08-26) -- a differential whose columns silently trade places
// reports a grype-side data gap as an assay regression and vice versa,
// which is precisely the judgment this tool exists to automate. The
// asymmetric fixture (1 assay-only vs 2 grype-only) plus a positional
// assertion on the row is what makes the swap visible.
func TestRun_TableColumnsKeepDirection(t *testing.T) {
	target := Target{Name: "direction", Ref: "ref-direction", MinAgree: 1, MinFindings: 1, MaxFindings: 10}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{
		{Package: assayPackage{Name: "libdir"}, Advisory: assayAdvisory{ID: "OSV-DIR-1", Aliases: []string{"CVE-2026-1111"}}},
		{Package: assayPackage{Name: "libdir"}, Advisory: assayAdvisory{ID: "OSV-DIR-2", Aliases: []string{"CVE-2026-2222"}}},
	})
	grypeBytes := grypeDoc([]grypeMatch{
		{Artifact: grypeArtifact{Name: "libdir", Type: "deb"}, Vulnerability: grypeVuln{ID: "CVE-2026-2222"}},
		{Artifact: grypeArtifact{Name: "libdir", Type: "deb"}, Vulnerability: grypeVuln{ID: "CVE-2026-3333"}},
		{Artifact: grypeArtifact{Name: "libdir", Type: "deb"}, Vulnerability: grypeVuln{ID: "CVE-2026-4444"}},
	})
	exec := newFakeExec(t,
		map[string]stub{"ref-direction": {out: assayBytes, code: 0}},
		map[string]stub{"ref-direction": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)
	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	var rowLine string
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.Contains(line, "direction") {
			rowLine = line
		}
	}
	if rowLine == "" {
		t.Fatalf("no table row for target; stdout=%q", stdout.String())
	}
	// Positional, not presence: ASSAY GRYPE A_BRIDGED G_BRIDGED AGREE
	// ONLY_ASSAY ONLY_GRYPE NOTEVAL. Presence alone would pass with the
	// columns traded.
	want := []string{"direction", "2", "3", "0", "0", "1", "1", "2", "0", "ok"}
	if got := strings.Fields(rowLine); !slices.Equal(got, want) {
		t.Errorf("row = %v, want %v", got, want)
	}
}

// TestRun_AssayScanExitsUnexpectedCode_ExitError is the QA-round-5 close for
// runAssay's "unexpected code" guard (D93). Exit 0, 1, and 2 are all handled
// by other tests; a code OUTSIDE {0,1,2} — a scanner that died on a signal
// (137) or returned a wrapper's own error code — must be treated as
// untrustworthy, not silently trusted as a scan whose result can be read.
// Deleting the guard entirely left the suite green.
func TestRun_AssayScanExitsUnexpectedCode_ExitError(t *testing.T) {
	target := Target{Name: "assay-137", Ref: "ref-assay-137"}
	targetsPath := writeTargetsFile(t, []Target{target})

	exec := newFakeExec(t,
		map[string]stub{"ref-assay-137": {out: nil, code: 137}},
		map[string]stub{"ref-assay-137": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=assay-137") || !strings.Contains(stderr.String(), "unexpected code 137") {
		t.Errorf("stderr = %q, want it to name the target and the unexpected exit code", stderr.String())
	}
}

// --- D105: the optional trivy comparison -----------------------------------

// TestRun_TargetWithoutTrivyBlock_NeverInvokesTrivy is the caller-first test
// for D105: a target with no "trivy" key in the floors file must not
// provoke a trivy invocation, and no <name>.trivy.json capture file. It
// uses newFakeExec (not the trivy-aware helper), so a wrongly-added trivy
// call fails loudly via t.Fatalf rather than silently succeeding -- see
// newFakeExecWithTrivy's own doc comment.
func TestRun_TargetWithoutTrivyBlock_NeverInvokesTrivy(t *testing.T) {
	target := Target{Name: "no-trivy", Ref: "ref-no-trivy", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{
		{Package: assayPackage{Name: "openssl"}, Advisory: assayAdvisory{ID: "OSV-100", Aliases: []string{"CVE-2026-8001"}}},
	})
	grypeBytes := grypeDoc([]grypeMatch{
		{Artifact: grypeArtifact{Name: "openssl"}, Vulnerability: grypeVuln{ID: "CVE-2026-8001"}},
	})
	exec := newFakeExec(t,
		map[string]stub{"ref-no-trivy": {out: assayBytes, code: 0}},
		map[string]stub{"ref-no-trivy": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	captureDir := t.TempDir()
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", captureDir}, &stdout, &stderr, exec)

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(captureDir, "no-trivy.trivy.json")); err == nil {
		t.Errorf("no-trivy.trivy.json exists, want no trivy capture for a target with no trivy block")
	}
}

// TestRun_TargetWithTrivyBlock_RunsComparisonAndBreachesOnFloor is the
// caller-first proof that a target WITH a committed (non-informational)
// trivy block DOES run the comparison: trivy reports zero tuples, so
// trivy.minAgree trips, which could not happen if trivyPhase were never
// invoked.
func TestRun_TargetWithTrivyBlock_RunsComparisonAndBreachesOnFloor(t *testing.T) {
	target := Target{
		Name: "with-trivy", Ref: "ref-with-trivy",
		MinAgree: 0, MinFindings: 0, MaxFindings: 5,
		Trivy: &TrivyFloors{MinAgree: 1, MinFindings: 1, MaxFindings: 5},
	}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{
		{Package: assayPackage{Name: "openssl"}, Advisory: assayAdvisory{ID: "OSV-101", Aliases: []string{"CVE-2026-8002"}}},
	})
	grypeBytes := grypeDoc(nil)
	trivyBytes := trivyDocBytes(nil) // clean per trivy: zero tuples

	exec := newFakeExecWithTrivy(t,
		map[string]stub{"ref-with-trivy": {out: assayBytes, code: 0}},
		map[string]stub{"ref-with-trivy": {out: grypeBytes, code: 0}},
		map[string]stub{"ref-with-trivy": {out: trivyBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	captureDir := t.TempDir()
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-trivy", "tv", "-capture", captureDir}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "target=with-trivy floor=trivy.minAgree want=>=1 got=0"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
	if !strings.Contains(stdout.String(), "with-trivy") || !strings.Contains(stdout.String(), "BREACH") {
		t.Errorf("stdout table = %q, want the row for with-trivy marked BREACH", stdout.String())
	}
	if _, err := os.Stat(filepath.Join(captureDir, "with-trivy.trivy.json")); err != nil {
		t.Errorf("expected trivy capture file to exist: %v", err)
	}
}

// TestRun_InformationalTrivyBlock_MeasuresAndNeverBreaches proves D105's
// seeding mode: an empty "trivy" block (every floor zero) must never
// breach, no matter what trivy measures, and the measured numbers must
// appear on stdout in ready-to-paste JSON form.
func TestRun_InformationalTrivyBlock_MeasuresAndNeverBreaches(t *testing.T) {
	target := Target{
		Name: "info-target", Ref: "ref-info-target",
		MinAgree: 0, MinFindings: 0, MaxFindings: 5,
		Trivy: &TrivyFloors{}, // all zero: informational
	}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, []assayFinding{
		{Package: assayPackage{Name: "curl"}, Advisory: assayAdvisory{ID: "OSV-102", Aliases: []string{"CVE-2026-8003"}}},
	})
	grypeBytes := grypeDoc(nil)
	// trivy sees the same CVE (agree=1) plus one extra (findings=2), which
	// would trip a real trivy.maxFindings=1 floor if this were gating --
	// proving the informational block truly never breaches, not just that
	// this fixture happens to hold.
	trivyBytes := trivyDocBytes([]trivyResult{
		{Class: "os-pkgs", Vulnerabilities: []trivyVuln{
			{PkgName: "curl", VulnerabilityID: "CVE-2026-8003"},
			{PkgName: "curl", VulnerabilityID: "CVE-2026-8004"},
		}},
	})

	exec := newFakeExecWithTrivy(t,
		map[string]stub{"ref-info-target": {out: assayBytes, code: 0}},
		map[string]stub{"ref-info-target": {out: grypeBytes, code: 0}},
		map[string]stub{"ref-info-target": {out: trivyBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-trivy", "tv", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (informational must never breach; stderr=%q)", got, exitOK, stderr.String())
	}
	if !strings.Contains(stdout.String(), "info-target") || !strings.Contains(stdout.String(), "ok") {
		t.Errorf("stdout table = %q, want the row for info-target marked ok", stdout.String())
	}
	wantSnippet := `{"minAgree":1,"minFindings":2,"maxFindings":2}`
	if !strings.Contains(stdout.String(), wantSnippet) {
		t.Errorf("stdout = %q, want it to contain the measured, ready-to-paste snippet %q", stdout.String(), wantSnippet)
	}
	if !strings.Contains(stderr.String(), "target=info-target") || !strings.Contains(stderr.String(), "trivy measured") {
		t.Errorf("stderr = %q, want an informational measurement notice naming the target", stderr.String())
	}
}

// TestRun_TrivyHardFailureOnGatingTarget_ExitError proves a trivy failure on
// a target with a COMMITTED (non-zero) floor is a real failure: the target
// becomes untrustworthy (ERROR), same as an assay or grype fatal.
func TestRun_TrivyHardFailureOnGatingTarget_ExitError(t *testing.T) {
	target := Target{
		Name: "trivy-crash", Ref: "ref-trivy-crash",
		MinAgree: 0, MinFindings: 0, MaxFindings: 5,
		Trivy: &TrivyFloors{MinAgree: 1, MinFindings: 1, MaxFindings: 5},
	}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, nil)
	grypeBytes := grypeDoc(nil)
	exec := newFakeExecWithTrivy(t,
		map[string]stub{"ref-trivy-crash": {out: assayBytes, code: 0}},
		map[string]stub{"ref-trivy-crash": {out: grypeBytes, code: 0}},
		map[string]stub{"ref-trivy-crash": {out: nil, code: 1}}, // not JSON, nonzero exit
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-trivy", "tv", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=trivy-crash") || !strings.Contains(stderr.String(), "trivy hard failure (exit 1)") {
		t.Errorf("stderr = %q, want it to name the target and the trivy hard failure", stderr.String())
	}
	if !strings.Contains(stdout.String(), "trivy-crash") || !strings.Contains(stdout.String(), "ERROR") {
		t.Errorf("stdout = %q, want the table to mark trivy-crash ERROR", stdout.String())
	}
}

// TestRun_TrivyFailureOnInformationalTarget_WarnsAndStaysOK proves the
// opposite of the previous test: the identical trivy failure on an
// INFORMATIONAL target must only warn, never touch the exit code.
func TestRun_TrivyFailureOnInformationalTarget_WarnsAndStaysOK(t *testing.T) {
	target := Target{
		Name: "trivy-crash-info", Ref: "ref-trivy-crash-info",
		MinAgree: 0, MinFindings: 0, MaxFindings: 5,
		Trivy: &TrivyFloors{}, // informational
	}
	targetsPath := writeTargetsFile(t, []Target{target})

	assayBytes := assayDoc(0, nil)
	grypeBytes := grypeDoc(nil)
	exec := newFakeExecWithTrivy(t,
		map[string]stub{"ref-trivy-crash-info": {out: assayBytes, code: 0}},
		map[string]stub{"ref-trivy-crash-info": {out: grypeBytes, code: 0}},
		map[string]stub{"ref-trivy-crash-info": {out: []byte("not json"), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-trivy", "tv", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (an informational trivy failure must not affect the exit code; stderr=%q)", got, exitOK, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning: target=trivy-crash-info trivy (informational)") {
		t.Errorf("stderr = %q, want a warning naming the target, not an error", stderr.String())
	}
	if !strings.Contains(stdout.String(), "trivy-crash-info") || !strings.Contains(stdout.String(), "ok") {
		t.Errorf("stdout = %q, want the table to still mark trivy-crash-info ok", stdout.String())
	}
}

// TestRun_Live_NoTrivyBinConfigured_GatingTarget_ExitError proves -trivy can
// be omitted safely when no target needs it (see the other tests above,
// none of which would compile-fail without -trivy either) but is a fatal
// per-target configuration error when a target DOES carry a committed trivy
// floor and -trivy was never given.
func TestRun_Live_NoTrivyBinConfigured_GatingTarget_ExitError(t *testing.T) {
	target := Target{
		Name: "needs-trivy-bin", Ref: "ref-needs-trivy-bin",
		Trivy: &TrivyFloors{MinAgree: 1, MinFindings: 1, MaxFindings: 5},
	}
	targetsPath := writeTargetsFile(t, []Target{target})

	exec := newFakeExec(t, // no trivy stubs at all -- execScan must never be called for trivy
		map[string]stub{"ref-needs-trivy-bin": {out: assayDoc(0, nil), code: 0}},
		map[string]stub{"ref-needs-trivy-bin": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	// -trivy deliberately omitted.
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir()}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=needs-trivy-bin") || !strings.Contains(stderr.String(), "-trivy binary not configured") {
		t.Errorf("stderr = %q, want it to name the target and explain the missing -trivy binary", stderr.String())
	}
}

// TestRun_Offline_TargetWithTrivyBlock_ReadsTrivyCaptureFile proves offline
// mode reads <dir>/<name>.trivy.json for a target with a trivy block. The
// captured trivy document deliberately disagrees with assay's tuple (a
// different CVE, so trivy.minAgree=1 cannot be satisfied) so the exit code
// itself depends on the file having been read: a build that silently
// stopped reading the trivy capture (or stopped calling trivyPhase at all)
// would see no trivy data, judge nothing against trivy.minAgree, and exit
// exitOK instead of exitFindings -- exactly what CLAUDE.md's "helper is
// covered; nothing calls it" rule asks a caller-first test to catch. A
// bare "exit == exitOK" assertion here (the first version of this test)
// would have passed either way and proven nothing.
func TestRun_Offline_TargetWithTrivyBlock_ReadsTrivyCaptureFile(t *testing.T) {
	target := Target{
		Name: "off-trivy", Ref: "unused-in-offline-mode",
		MinAgree: 1, MinFindings: 1, MaxFindings: 5,
		Trivy: &TrivyFloors{MinAgree: 1, MinFindings: 1, MaxFindings: 5},
	}
	targetsPath := writeTargetsFile(t, []Target{target})

	dir := t.TempDir()
	assayBytes := assayDoc(0, []assayFinding{{Package: assayPackage{Name: "libz"}, Advisory: assayAdvisory{ID: "OSV-103", Aliases: []string{"CVE-2026-8005"}}}})
	grypeBytes := grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: "libz"}, Vulnerability: grypeVuln{ID: "CVE-2026-8005"}}})
	// No overlap with assay's tuple at all: trivy.minAgree=1 can only be
	// satisfied if this file gets read AND intersected against assay's set.
	trivyBytes := trivyDocBytes([]trivyResult{{Class: "os-pkgs", Vulnerabilities: []trivyVuln{{PkgName: "unrelated-pkg", VulnerabilityID: "CVE-2026-9999"}}}})
	for name, b := range map[string][]byte{
		"off-trivy.assay.json": assayBytes,
		"off-trivy.grype.json": grypeBytes,
		"off-trivy.trivy.json": trivyBytes,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (a non-agreeing trivy capture must trip trivy.minAgree; stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "target=off-trivy floor=trivy.minAgree want=>=1 got=0"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}

// TestRun_Offline_TargetWithTrivyBlock_MissingCaptureFile_ExitError proves a
// committed-floor target with no <name>.trivy.json is treated as
// untrustworthy, not silently judged as zero trivy findings.
func TestRun_Offline_TargetWithTrivyBlock_MissingCaptureFile_ExitError(t *testing.T) {
	target := Target{
		Name: "off-trivy-missing", Ref: "unused-in-offline-mode",
		Trivy: &TrivyFloors{MinAgree: 1, MinFindings: 1, MaxFindings: 5},
	}
	targetsPath := writeTargetsFile(t, []Target{target})

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "off-trivy-missing.assay.json"), assayDoc(0, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "off-trivy-missing.grype.json"), grypeDoc(nil), 0o644); err != nil {
		t.Fatal(err)
	}
	// off-trivy-missing.trivy.json deliberately not written.

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "target=off-trivy-missing") || !strings.Contains(stderr.String(), "read offline trivy capture") {
		t.Errorf("stderr = %q, want it to name the target and explain the missing trivy capture", stderr.String())
	}
}

// TestRun_Offline_BridgeRecoversABareAdvisoryJoin drives run() itself
// through the bridge: assay falls back bare on FEDORA-2026-dddd (no CVE
// anywhere in its record) while grype names that advisory beside its own
// CVE. Without bridgeBareIDs in run's flow, agree is 0 and the minAgree
// floor breaches -- so deleting the call site turns THIS test red, which
// the direct bridge unit tests cannot do.
func TestRun_Offline_BridgeRecoversABareAdvisoryJoin(t *testing.T) {
	target := Target{Name: "off-bridge", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})

	dir := t.TempDir()
	assayBytes := assayDoc(0, []assayFinding{{Package: assayPackage{Name: "vim-data"}, Advisory: assayAdvisory{ID: "FEDORA-2026-dddd"}}})
	grypeBytes := grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: "vim-data", Type: "rpm"}, Vulnerability: grypeVuln{
		ID: "CVE-2026-77002", Advisories: []grypeAdvisory{{ID: "FEDORA-2026-dddd"}}}}})
	if err := os.WriteFile(filepath.Join(dir, "off-bridge.assay.json"), assayBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "off-bridge.grype.json"), grypeBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))
	if got != exitOK {
		t.Fatalf("exit = %d, want %d -- the bridged advisory join must satisfy minAgree (stderr=%q)", got, exitOK, stderr.String())
	}
}

// --- the bridge split: A_BRIDGED / G_BRIDGED ---------------------------------
//
// Measured 2026-10-13 on wolfi: ASSAY rose 46 -> 74 while assay's own tuples
// fell 45 -> 41, because 33 grype tuples were bridged INTO assay's set as
// grype's database grew. A maxFindings breach on a bridged target can
// therefore be the comparison tool's growth, not assay's, and the Monday
// review had to measure the split by hand. The table now prints it: A_BRIDGED
// is how many tuples the bridge added into assay's set, G_BRIDGED into grype's.
// No floor or ceiling changes meaning -- the columns are read, not judged.

// bridgeSplitHeader is the whole header line, in order. Positional, not
// presence: a header that still names every column but in another order, or
// one that gained the names while the rows did not gain the values, both have
// to fail here.
var bridgeSplitHeader = []string{"TARGET", "ASSAY", "GRYPE", "A_BRIDGED", "G_BRIDGED", "AGREE", "ONLY_ASSAY", "ONLY_GRYPE", "NOTEVAL", "VERDICT"}

// headerFields returns the table's first line split into fields.
func headerFields(t *testing.T, stdout string) []string {
	t.Helper()
	for line := range strings.Lines(stdout) {
		if f := strings.Fields(line); len(f) > 0 {
			return f
		}
	}
	t.Fatalf("no table header; stdout=%q", stdout)
	return nil
}

// TestRun_Offline_BridgeSplit_IntoAssay: grype falls back bare on
// DSA-2026-7001 (no CVE anywhere in its match) while assay's finding names
// that advisory in upstream beside the CVE it extracted. The bridge adds the
// bare tuple into assay's set and nothing into grype's: A_BRIDGED 1,
// G_BRIDGED 0. ASSAY (2) is one larger than assay's own tuple count (1) --
// exactly the wolfi shape, now readable from the row.
func TestRun_Offline_BridgeSplit_IntoAssay(t *testing.T) {
	target := Target{Name: "split-into-assay", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		"split-into-assay.assay.json": assayDoc(0, []assayFinding{
			{Package: assayPackage{Name: "libtiff6"}, Advisory: assayAdvisory{ID: "OSV-TIFF-1", Upstream: []string{"CVE-2026-70010", "DSA-2026-7001"}}},
		}),
		"split-into-assay.grype.json": grypeDoc([]grypeMatch{
			{Artifact: grypeArtifact{Name: "libtiff6", Type: "deb"}, Vulnerability: grypeVuln{ID: "DSA-2026-7001"}},
		}),
	})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))
	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	if h := headerFields(t, stdout.String()); !slices.Equal(h, bridgeSplitHeader) {
		t.Errorf("header = %v, want %v", h, bridgeSplitHeader)
	}
	// TARGET ASSAY GRYPE A_BRIDGED G_BRIDGED AGREE ONLY_ASSAY ONLY_GRYPE NOTEVAL VERDICT
	want := []string{"split-into-assay", "2", "1", "1", "0", "1", "1", "0", "0", "ok"}
	if f := rowFields(t, stdout.String(), "split-into-assay"); !slices.Equal(f, want) {
		t.Errorf("row = %v, want %v", f, want)
	}
}

// TestRun_Offline_BridgeSplit_IntoGrype is the reverse direction: assay falls
// back bare on FEDORA-2026-eeee while grype names it in advisories[] beside
// its CVE. A_BRIDGED 0, G_BRIDGED 1 -- the two counters must not trade places,
// which a fixture bridging one tuple each way could never show.
func TestRun_Offline_BridgeSplit_IntoGrype(t *testing.T) {
	target := Target{Name: "split-into-grype", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		"split-into-grype.assay.json": assayDoc(0, []assayFinding{
			{Package: assayPackage{Name: "vim-data"}, Advisory: assayAdvisory{ID: "FEDORA-2026-eeee"}},
		}),
		"split-into-grype.grype.json": grypeDoc([]grypeMatch{
			{Artifact: grypeArtifact{Name: "vim-data", Type: "rpm"}, Vulnerability: grypeVuln{
				ID: "CVE-2026-70020", Advisories: []grypeAdvisory{{ID: "FEDORA-2026-eeee"}}}},
		}),
	})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))
	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	want := []string{"split-into-grype", "1", "2", "0", "1", "1", "0", "1", "0", "ok"}
	if f := rowFields(t, stdout.String(), "split-into-grype"); !slices.Equal(f, want) {
		t.Errorf("row = %v, want %v", f, want)
	}
}

// TestRun_Offline_BridgeSplit_NoBareIDs: both sides speak CVE for every
// tuple, so the bridge has nothing to add and both columns read 0 -- and an
// ERROR row prints 0 0 like every other counter rather than leaving the
// columns out.
func TestRun_Offline_BridgeSplit_NoBareIDs(t *testing.T) {
	targets := []Target{
		{Name: "split-none", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 5},
		{Name: "split-missing", Ref: "unused-in-offline-mode"},
	}
	targetsPath := writeTargetsFile(t, targets)
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		"split-none.assay.json": assayDoc(0, []assayFinding{
			{Package: assayPackage{Name: "zlib"}, Advisory: assayAdvisory{ID: "OSV-Z-1", Aliases: []string{"CVE-2026-70030"}}},
		}),
		"split-none.grype.json": grypeDoc([]grypeMatch{
			{Artifact: grypeArtifact{Name: "zlib", Type: "apk"}, Vulnerability: grypeVuln{ID: "CVE-2026-70030"}},
		}),
	})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))
	if got != exitError {
		t.Fatalf("exit = %d, want %d for the target with no capture (stderr=%q)", got, exitError, stderr.String())
	}
	want := []string{"split-none", "1", "1", "0", "0", "1", "0", "0", "0", "ok"}
	if f := rowFields(t, stdout.String(), "split-none"); !slices.Equal(f, want) {
		t.Errorf("row = %v, want %v", f, want)
	}
	wantErr := []string{"split-missing", "0", "0", "0", "0", "0", "0", "0", "0", "ERROR"}
	if f := rowFields(t, stdout.String(), "split-missing"); !slices.Equal(f, wantErr) {
		t.Errorf("ERROR row = %v, want %v", f, wantErr)
	}
}

// --- D114: -regressions-only, the nightly publish gate's mode ---------------

// rowFields returns the table row whose FIRST column is exactly name, split
// into fields. Matching the first field rather than Contains keeps one
// target's row from being found through another target whose name happens to
// contain it (CLAUDE.md's substring rule).
func rowFields(t *testing.T, stdout, name string) []string {
	t.Helper()
	for line := range strings.Lines(stdout) {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == name {
			return f
		}
	}
	t.Fatalf("no table row for target %q; stdout=%q", name, stdout)
	return nil
}

// writeOffline writes one target's captures into dir for an offline run.
func writeOffline(t *testing.T, dir string, files map[string][]byte) {
	t.Helper()
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// ceilingOverFixture is ONE target whose only problem is a ceiling: two assay
// findings against maxFindings=1, every regression floor comfortably held
// (minAgree 1 met by the shared CVE, minFindings 1, minComponents 0,
// notEvaluated 0). The flagged and the default-mode tests below read the very
// same bytes, so the only thing that differs between their verdicts is the
// flag.
func ceilingOverFixture(t *testing.T) (targetsPath, dir string) {
	t.Helper()
	target := Target{Name: "ceil-over", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 1}
	targetsPath = writeTargetsFile(t, []Target{target})
	dir = t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		"ceil-over.assay.json": assayDoc(0, []assayFinding{
			{Package: assayPackage{Name: "libgrow"}, Advisory: assayAdvisory{ID: "OSV-G-1", Aliases: []string{"CVE-2026-61001"}}},
			{Package: assayPackage{Name: "libgrow"}, Advisory: assayAdvisory{ID: "OSV-G-2", Aliases: []string{"CVE-2026-61002"}}},
		}),
		"ceil-over.grype.json": grypeDoc([]grypeMatch{
			{Artifact: grypeArtifact{Name: "libgrow"}, Vulnerability: grypeVuln{ID: "CVE-2026-61001"}},
		}),
	})
	return targetsPath, dir
}

func TestRun_RegressionsOnly_CeilingOverIsOKAndPrintedAsInfo(t *testing.T) {
	targetsPath, dir := ceilingOverFixture(t)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir, "-regressions-only"}, &stdout, &stderr, noExec(t))

	if got != exitOK {
		t.Fatalf("exit = %d, want %d -- a ceiling must not block the gate (stderr=%q)", got, exitOK, stderr.String())
	}
	if f := rowFields(t, stdout.String(), "ceil-over"); f[len(f)-1] != "ok" {
		t.Errorf("row = %v, want verdict ok", f)
	}
	wantInfo := "info: target=ceil-over ceiling=maxFindings want=<=1 got=2 (not judged: growth, D177)"
	if !slices.Contains(strings.Split(strings.TrimRight(stderr.String(), "\r\n"), "\n"), wantInfo) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), wantInfo)
	}
	if strings.Contains(stderr.String(), "breach:") {
		t.Errorf("stderr = %q, want no breach: line when only a ceiling was over", stderr.String())
	}
	// stdout is the workflow's report.txt, which the Monday routine parses
	// between sentinels as a table. The stderr check above holds even if the
	// line is ALSO written to stdout, so stdout needs its own assertion.
	assertNoInfoOnStdout(t, stdout.String())
}

// TestRun_DefaultMode_GrowthCeilingIsInfo pins D177 for the weekly mode: a
// maxFindings ceiling is information there too, worded as growth. The
// ceilings that count a disagreement still breach weekly
// (TestRun_GrypeOnlyApp_WeeklyModeBreachesNamingType,
// TestRun_AssayOnlyFixedCountsOnlyUnsharedTuplesWithAFix).
func TestRun_DefaultMode_GrowthCeilingIsInfo(t *testing.T) {
	targetsPath, dir := ceilingOverFixture(t)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	want := "info: target=ceil-over ceiling=maxFindings want=<=1 got=2 (not judged: growth, D177)"
	if !slices.Contains(strings.Split(strings.TrimRight(stderr.String(), "\r\n"), "\n"), want) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), want)
	}
	if strings.Contains(stderr.String(), "breach:") {
		t.Errorf("stderr = %q, want no breach: line", stderr.String())
	}
	if f := rowFields(t, stdout.String(), "ceil-over"); f[len(f)-1] != "ok" {
		t.Errorf("row = %v, want verdict ok", f)
	}
}

func TestRun_RegressionsOnly_FloorUnderStillBreaches(t *testing.T) {
	// Two targets, one regression floor each, both with ceilings far away so
	// nothing here can be explained by the ceiling path.
	short := Target{Name: "short-findings", Ref: "ref-short-findings", MinFindings: 3, MaxFindings: 50}
	split := Target{Name: "split-agree", Ref: "ref-split-agree", MinAgree: 2, MaxFindings: 50}
	targetsPath := writeTargetsFile(t, []Target{short, split})

	exec := newFakeExec(t,
		map[string]stub{
			"ref-short-findings": {out: assayDoc(0, []assayFinding{{Package: assayPackage{Name: "libshort"}, Advisory: assayAdvisory{ID: "OSV-S-1", Aliases: []string{"CVE-2026-62001"}}}}), code: 0},
			"ref-split-agree": {out: assayDoc(0, []assayFinding{
				{Package: assayPackage{Name: "libsplit"}, Advisory: assayAdvisory{ID: "OSV-P-1", Aliases: []string{"CVE-2026-63001"}}},
				{Package: assayPackage{Name: "libsplit"}, Advisory: assayAdvisory{ID: "OSV-P-2", Aliases: []string{"CVE-2026-63002"}}},
			}), code: 1},
		},
		map[string]stub{
			"ref-short-findings": {out: grypeDoc(nil), code: 0},
			"ref-split-agree":    {out: grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: "libother"}, Vulnerability: grypeVuln{ID: "CVE-2026-63009"}}}), code: 0},
		},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir(), "-regressions-only"}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	for _, want := range []string{
		"breach: target=short-findings floor=minFindings want=>=3 got=1",
		"breach: target=split-agree floor=minAgree want=>=2 got=0",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
		}
	}
	for _, name := range []string{"short-findings", "split-agree"} {
		if f := rowFields(t, stdout.String(), name); f[len(f)-1] != "BREACH" {
			t.Errorf("row = %v, want verdict BREACH", f)
		}
	}
}

func TestRun_RegressionsOnly_NotEvaluatedGrowthStillBreaches(t *testing.T) {
	target := Target{Name: "noteval-up", Ref: "unused-in-offline-mode", MaxFindings: 50, MaxNotEvaluated: 1}
	targetsPath := writeTargetsFile(t, []Target{target})
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		"noteval-up.assay.json": assayDoc(2, nil),
		"noteval-up.grype.json": grypeDoc(nil),
	})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir, "-regressions-only"}, &stdout, &stderr, noExec(t))

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d -- maxNotEvaluated is a regression floor, not a ceiling (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "breach: target=noteval-up floor=maxNotEvaluated want=<=1 got=2"
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}

func TestRun_RegressionsOnly_TrivyCeilingOverIsOK_TrivyMinimumStillBreaches(t *testing.T) {
	// tv-growth: trivy reports two tuples against trivy.maxFindings=1, one of
	// which agrees with assay (trivy.minAgree=1 held) -- only the ceiling is
	// over. tv-shrink: trivy agrees with nothing, so trivy.minAgree trips.
	growth := Target{
		Name: "tv-growth", Ref: "ref-tv-growth", MaxFindings: 50,
		Trivy: &TrivyFloors{MinAgree: 1, MinFindings: 1, MaxFindings: 1},
	}
	shrink := Target{
		Name: "tv-shrink", Ref: "ref-tv-shrink", MaxFindings: 50,
		Trivy: &TrivyFloors{MinAgree: 1, MinFindings: 1, MaxFindings: 50},
	}
	targetsPath := writeTargetsFile(t, []Target{growth, shrink})

	exec := newFakeExecWithTrivy(t,
		map[string]stub{
			"ref-tv-growth": {out: assayDoc(0, []assayFinding{{Package: assayPackage{Name: "libtvg"}, Advisory: assayAdvisory{ID: "OSV-T-1", Aliases: []string{"CVE-2026-64001"}}}}), code: 0},
			"ref-tv-shrink": {out: assayDoc(0, []assayFinding{{Package: assayPackage{Name: "libtvs"}, Advisory: assayAdvisory{ID: "OSV-T-2", Aliases: []string{"CVE-2026-65001"}}}}), code: 0},
		},
		map[string]stub{
			"ref-tv-growth": {out: grypeDoc(nil), code: 0},
			"ref-tv-shrink": {out: grypeDoc(nil), code: 0},
		},
		map[string]stub{
			"ref-tv-growth": {out: trivyDocBytes([]trivyResult{{Class: "os-pkgs", Vulnerabilities: []trivyVuln{
				{PkgName: "libtvg", VulnerabilityID: "CVE-2026-64001"},
				{PkgName: "libtvg", VulnerabilityID: "CVE-2026-64002"},
			}}}), code: 0},
			"ref-tv-shrink": {out: trivyDocBytes([]trivyResult{{Class: "os-pkgs", Vulnerabilities: []trivyVuln{
				{PkgName: "libunrelated", VulnerabilityID: "CVE-2026-65009"},
			}}}), code: 0},
		},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-trivy", "tv", "-capture", t.TempDir(), "-regressions-only"}, &stdout, &stderr, exec)

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	if f := rowFields(t, stdout.String(), "tv-growth"); f[len(f)-1] != "ok" {
		t.Errorf("row = %v, want verdict ok -- only trivy's ceiling was over", f)
	}
	if f := rowFields(t, stdout.String(), "tv-shrink"); f[len(f)-1] != "BREACH" {
		t.Errorf("row = %v, want verdict BREACH", f)
	}
	wantInfo := "info: target=tv-growth ceiling=trivy.maxFindings want=<=1 got=2 (not judged: growth, D177)"
	if !slices.Contains(strings.Split(strings.TrimRight(stderr.String(), "\r\n"), "\n"), wantInfo) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), wantInfo)
	}
	if strings.Contains(stderr.String(), "breach: target=tv-growth") {
		t.Errorf("stderr = %q, want no breach line for tv-growth", stderr.String())
	}
	wantBreach := "breach: target=tv-shrink floor=trivy.minAgree want=>=1 got=0"
	if !strings.Contains(stderr.String(), wantBreach) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), wantBreach)
	}
	// The trivy comparison prints its info lines from its own call site, so
	// the grype test's stdout check does not cover this one.
	assertNoInfoOnStdout(t, stdout.String())
}

// assertNoInfoOnStdout holds -regressions-only's info lines to stderr. The
// table is the only thing on stdout (report.txt in both workflows), and a
// line the sentinel-delimited parser does not expect would land in it.
func assertNoInfoOnStdout(t *testing.T, stdout string) {
	t.Helper()
	for _, leak := range []string{"info:", "not judged"} {
		if strings.Contains(stdout, leak) {
			t.Errorf("stdout = %q, want no %q -- info lines belong on stderr", stdout, leak)
		}
	}
}

func TestRun_RegressionsOnly_ErrorStillExitTwo(t *testing.T) {
	target := Target{Name: "gate-fatal", Ref: "ref-gate-fatal", MaxFindings: 50}
	targetsPath := writeTargetsFile(t, []Target{target})

	exec := newFakeExec(t,
		map[string]stub{"ref-gate-fatal": {out: nil, code: 2}},
		map[string]stub{"ref-gate-fatal": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", t.TempDir(), "-regressions-only"}, &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d -- an untrustworthy candidate is never demoted (stderr=%q)", got, exitError, stderr.String())
	}
	if f := rowFields(t, stdout.String(), "gate-fatal"); f[len(f)-1] != "ERROR" {
		t.Errorf("row = %v, want verdict ERROR", f)
	}
}

func TestRun_Usage_MentionsRegressionsOnly(t *testing.T) {
	var stdout, stderr bytes.Buffer
	got := run([]string{"-no-such-flag"}, &stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d", got, exitError)
	}
	// Each form the flag is valid in, and the paragraph naming what it skips.
	// One bare Contains("[-regressions-only]") was satisfied by either form
	// alone, so dropping the flag from the live form survived it (mutation,
	// D114). The parse error above names "-no-such-flag", which can satisfy
	// none of these.
	for _, want := range []string{
		"-capture <dir> [-trivy <bin>] [-regressions-only]",
		"-offline <dir> [-regressions-only]",
		"also skips the ceilings that count a disagreement,", "so no mode judges them: one over prints as",
		"maxGrypeOnlyApp (D117) and maxAssayOnlyFixed (D146)",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr = %q, want the usage to contain %q", stderr.String(), want)
		}
	}
}

// --- D114 revised (2026-10-06): one retry for an assay scan that exits 2 ----

// TestMain stubs retryPause for the whole package. Several tests above drive an
// assay exit 2, which now earns a retry, and the real pause would only add wall
// clock -- the kind that once stood in for an assertion while D27 was built
// (CLAUDE.md). A test that needs to see the pause installs its own via
// observeRetryPause.
func TestMain(m *testing.M) {
	retryPause = func() {}
	os.Exit(m.Run())
}

// execLog records what a seqFakeExec was asked to do: calls counts each
// invocation by its exact (bin, args), and events keeps the order of scanner
// calls and retry pauses, so a test can place the pause BETWEEN two attempts
// rather than merely somewhere in the run.
type execLog struct {
	calls  map[string]int
	events []string
}

func (l *execLog) count(bin string, args ...string) int {
	return l.calls[bin+" "+strings.Join(args, " ")]
}

// newSeqFakeExec is newFakeExec with an assay response SEQUENCE per ref: the
// n-th assay call for a ref gets assaySeq[ref][n]. A call past the end gets the
// last entry again rather than failing the fixture, so an extra attempt shows
// up as a call count the test asserts on -- the thing being tested -- instead
// of as a t.Fatalf from inside the fake.
func newSeqFakeExec(t *testing.T, assaySeq map[string][]stub, grypeStubs map[string]stub) (execFunc, *execLog) {
	t.Helper()
	log := &execLog{calls: map[string]int{}}
	assayN := map[string]int{}
	return func(bin string, args ...string) ([]byte, int, error) {
		log.calls[bin+" "+strings.Join(args, " ")]++
		if len(args) > 0 && args[0] == "scan" {
			ref := args[1]
			seq, ok := assaySeq[ref]
			if !ok || len(seq) == 0 {
				t.Fatalf("no assay stub sequence registered for ref %q (args=%v)", ref, args)
			}
			log.events = append(log.events, "assay "+ref)
			i := min(assayN[ref], len(seq)-1)
			assayN[ref]++
			return seq[i].out, seq[i].code, seq[i].err
		}
		ref := args[0]
		s, ok := grypeStubs[ref]
		if !ok {
			t.Fatalf("no grype stub registered for ref %q (args=%v)", ref, args)
		}
		log.events = append(log.events, "grype "+ref)
		return s.out, s.code, s.err
	}, log
}

// observeRetryPause replaces TestMain's no-op with one that records itself in
// log's event order, and restores the no-op when the test ends.
func observeRetryPause(t *testing.T, log *execLog) {
	t.Helper()
	prev := retryPause
	retryPause = func() { log.events = append(log.events, "pause") }
	t.Cleanup(func() { retryPause = prev })
}

// liveArgs is the live-mode argv every retry test uses: assay is "a", grype is
// "g", so execLog.count can name an exact invocation.
func liveArgs(targetsPath, captureDir string) []string {
	return []string{"-targets", targetsPath, "-assay", "a", "-grype", "g", "-capture", captureDir}
}

// heldPair is one assay finding and the grype match that agrees with it, so a
// target with MinAgree/MinFindings 1 holds on exactly these bytes.
func heldPair(pkg, cve string) (assayBytes, grypeBytes []byte) {
	return assayDoc(0, []assayFinding{{Package: assayPackage{Name: pkg}, Advisory: assayAdvisory{ID: "OSV-" + cve, Aliases: []string{cve}}}}),
		grypeDoc([]grypeMatch{{Artifact: grypeArtifact{Name: pkg}, Vulnerability: grypeVuln{ID: cve}}})
}

// The measured case: the first pull hits a registry transient, assay exits 2,
// the second attempt completes. The target must be judged on the second
// result exactly as if it had been the first.
func TestRun_Live_AssayExitTwoOnce_RetriedAndTrusted(t *testing.T) {
	target := Target{Name: "blob-flake", Ref: "ref-blob-flake", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})
	assayBytes, grypeBytes := heldPair("zlib", "CVE-2026-81001")
	exec, log := newSeqFakeExec(t,
		map[string][]stub{"ref-blob-flake": {{out: nil, code: 2}, {out: assayBytes, code: 0}}},
		map[string]stub{"ref-blob-flake": {out: grypeBytes, code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run(liveArgs(targetsPath, t.TempDir()), &stdout, &stderr, exec)

	if got != exitOK {
		t.Fatalf("exit = %d, want %d -- a transient exit 2 followed by a clean scan is a trusted result (stderr=%q)", got, exitOK, stderr.String())
	}
	if f := rowFields(t, stdout.String(), "blob-flake"); f[len(f)-1] != "ok" || f[5] != "1" {
		t.Errorf("row = %v, want verdict ok with AGREE 1 from the second attempt", f)
	}
	const retryLine = "retry: target=blob-flake assay scan exited 2, retrying once\n"
	if n := strings.Count(stderr.String(), retryLine); n != 1 {
		t.Errorf("stderr = %q, want exactly one %q", stderr.String(), retryLine)
	}
	if n := strings.Count(stderr.String(), "retry:"); n != 1 {
		t.Errorf("stderr has %d retry lines, want 1 (stderr=%q)", n, stderr.String())
	}
	if strings.Contains(stderr.String(), "error:") {
		t.Errorf("stderr = %q, want no error line once the retry produced a result", stderr.String())
	}
	if strings.Contains(stdout.String(), "retry") {
		t.Errorf("stdout = %q, the retry line is a diagnostic and belongs on stderr", stdout.String())
	}
	if n := log.count("a", "scan", "ref-blob-flake", "--output", "json", "--config", "none"); n != 2 {
		t.Errorf("assay invoked %d times, want 2 (one attempt, one retry)", n)
	}
	if n := log.count("g", "ref-blob-flake", "-o", "json"); n != 1 {
		t.Errorf("grype invoked %d times, want 1 -- only assay's exit 2 is retried", n)
	}
}

// A second exit 2 is the same ERROR the target always got: the retry can
// supply a missing result, never excuse one. And exactly one retry -- a third
// attempt would only mean the first two were not transients.
func TestRun_Live_AssayExitTwoTwice_StillError(t *testing.T) {
	target := Target{Name: "blob-dead", Ref: "ref-blob-dead"}
	targetsPath := writeTargetsFile(t, []Target{target})
	exec, log := newSeqFakeExec(t,
		map[string][]stub{"ref-blob-dead": {{out: nil, code: 2}, {out: nil, code: 2}}},
		map[string]stub{"ref-blob-dead": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run(liveArgs(targetsPath, t.TempDir()), &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if f := rowFields(t, stdout.String(), "blob-dead"); f[len(f)-1] != "ERROR" {
		t.Errorf("row = %v, want verdict ERROR", f)
	}
	errOut := stderr.String()
	retryAt := strings.Index(errOut, "retry: target=blob-dead assay scan exited 2, retrying once\n")
	errorAt := strings.Index(errOut, "error: target=blob-dead assay scan exited 2 (untrustworthy result)\n")
	if retryAt < 0 || errorAt < 0 || retryAt > errorAt {
		t.Errorf("stderr = %q, want the retry line and THEN the error line (retry at %d, error at %d)", errOut, retryAt, errorAt)
	}
	if n := strings.Count(errOut, "retry:"); n != 1 {
		t.Errorf("stderr has %d retry lines, want 1 (stderr=%q)", n, errOut)
	}
	if n := log.count("a", "scan", "ref-blob-dead", "--output", "json", "--config", "none"); n != 2 {
		t.Errorf("assay invoked %d times, want exactly 2", n)
	}
}

// A launch failure is not a transient: the binary is missing or not
// executable, and running it again changes nothing. The second entry in the
// sequence is a clean scan so that retrying here would flip the verdict too,
// not only the count.
func TestRun_Live_AssayCouldNotRun_NotRetried(t *testing.T) {
	target := Target{Name: "launch-fail", Ref: "ref-launch-fail"}
	targetsPath := writeTargetsFile(t, []Target{target})
	exec, log := newSeqFakeExec(t,
		map[string][]stub{"ref-launch-fail": {{out: nil, code: -1, err: errors.New("exec: no such file")}, {out: assayDoc(0, nil), code: 0}}},
		map[string]stub{"ref-launch-fail": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run(liveArgs(targetsPath, t.TempDir()), &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "error: target=launch-fail assay: could not run: exec: no such file") {
		t.Errorf("stderr = %q, want the could-not-run reason", stderr.String())
	}
	if strings.Contains(stderr.String(), "retry:") {
		t.Errorf("stderr = %q, want no retry for a launch failure", stderr.String())
	}
	if n := log.count("a", "scan", "ref-launch-fail", "--output", "json", "--config", "none"); n != 1 {
		t.Errorf("assay invoked %d times, want 1", n)
	}
}

// An exit code outside assay's contract is a wrapper or a kill, not "could
// not finish" -- only 2 means that. Same clean second entry as above.
func TestRun_Live_AssayUnexpectedCode_NotRetried(t *testing.T) {
	target := Target{Name: "odd-exit", Ref: "ref-odd-exit"}
	targetsPath := writeTargetsFile(t, []Target{target})
	exec, log := newSeqFakeExec(t,
		map[string][]stub{"ref-odd-exit": {{out: nil, code: 3}, {out: assayDoc(0, nil), code: 0}}},
		map[string]stub{"ref-odd-exit": {out: grypeDoc(nil), code: 0}},
	)

	var stdout, stderr bytes.Buffer
	got := run(liveArgs(targetsPath, t.TempDir()), &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "error: target=odd-exit assay scan exited unexpected code 3") {
		t.Errorf("stderr = %q, want the unexpected-code reason", stderr.String())
	}
	if strings.Contains(stderr.String(), "retry:") {
		t.Errorf("stderr = %q, want no retry for an unexpected exit code", stderr.String())
	}
	if n := log.count("a", "scan", "ref-odd-exit", "--output", "json", "--config", "none"); n != 1 {
		t.Errorf("assay invoked %d times, want 1", n)
	}
}

// The revision retries assay only: the gate's question is about assay's
// candidate, and a comparison-tool transient that blocks a publish is the
// trigger to extend the retry, not a reason to pre-empt it.
func TestRun_Live_GrypeHardFailure_NotRetried(t *testing.T) {
	target := Target{Name: "grype-down", Ref: "ref-grype-down"}
	targetsPath := writeTargetsFile(t, []Target{target})
	exec, log := newSeqFakeExec(t,
		map[string][]stub{"ref-grype-down": {{out: assayDoc(0, nil), code: 0}}},
		map[string]stub{"ref-grype-down": {out: nil, code: 1}},
	)

	var stdout, stderr bytes.Buffer
	got := run(liveArgs(targetsPath, t.TempDir()), &stdout, &stderr, exec)

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	if !strings.Contains(stderr.String(), "grype hard failure (exit 1)") {
		t.Errorf("stderr = %q, want the grype hard-failure reason", stderr.String())
	}
	if strings.Contains(stderr.String(), "retry:") {
		t.Errorf("stderr = %q, want no retry for a grype failure", stderr.String())
	}
	if n := log.count("g", "ref-grype-down", "-o", "json"); n != 1 {
		t.Errorf("grype invoked %d times, want 1", n)
	}
	if n := log.count("a", "scan", "ref-grype-down", "--output", "json", "--config", "none"); n != 1 {
		t.Errorf("assay invoked %d times, want 1", n)
	}
}

// The pause is what gives a registry transient time to clear; it must sit
// between the two attempts, happen once, and never happen for a scan that did
// not need a retry -- a pause on every target would add minutes to every
// nightly for nothing.
func TestRun_Live_RetryPauseIsCalledOnceBetweenAttempts(t *testing.T) {
	t.Run("exit 0 never pauses", func(t *testing.T) {
		target := Target{Name: "steady", Ref: "ref-steady", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
		targetsPath := writeTargetsFile(t, []Target{target})
		assayBytes, grypeBytes := heldPair("bzip2", "CVE-2026-82002")
		exec, log := newSeqFakeExec(t,
			map[string][]stub{"ref-steady": {{out: assayBytes, code: 0}}},
			map[string]stub{"ref-steady": {out: grypeBytes, code: 0}},
		)
		observeRetryPause(t, log)

		var stdout, stderr bytes.Buffer
		if got := run(liveArgs(targetsPath, t.TempDir()), &stdout, &stderr, exec); got != exitOK {
			t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
		}
		want := []string{"assay ref-steady", "grype ref-steady"}
		if !slices.Equal(log.events, want) {
			t.Errorf("events = %v, want %v (no pause)", log.events, want)
		}
	})
	t.Run("exit 2 then 0 pauses once between the attempts", func(t *testing.T) {
		target := Target{Name: "flaky-pull", Ref: "ref-flaky-pull", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
		targetsPath := writeTargetsFile(t, []Target{target})
		assayBytes, grypeBytes := heldPair("xz-utils", "CVE-2026-83003")
		exec, log := newSeqFakeExec(t,
			map[string][]stub{"ref-flaky-pull": {{out: nil, code: 2}, {out: assayBytes, code: 0}}},
			map[string]stub{"ref-flaky-pull": {out: grypeBytes, code: 0}},
		)
		observeRetryPause(t, log)

		var stdout, stderr bytes.Buffer
		if got := run(liveArgs(targetsPath, t.TempDir()), &stdout, &stderr, exec); got != exitOK {
			t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
		}
		want := []string{"assay ref-flaky-pull", "pause", "assay ref-flaky-pull", "grype ref-flaky-pull"}
		if !slices.Equal(log.events, want) {
			t.Errorf("events = %v, want %v", log.events, want)
		}
	})
}

// The capture is what a human re-judges from when the gate fails, so it must
// hold the attempt the verdict was computed from -- the last one -- not the
// output of a pull that never finished.
func TestRun_Live_CaptureHoldsTheRetriedAttempt(t *testing.T) {
	target := Target{Name: "capture-last", Ref: "ref-capture-last", MinAgree: 1, MinFindings: 1, MaxFindings: 5}
	targetsPath := writeTargetsFile(t, []Target{target})
	firstBytes := []byte(`{"attempt":"first-incomplete"}`)
	secondBytes, grypeBytes := heldPair("libpng", "CVE-2026-84004")
	exec, _ := newSeqFakeExec(t,
		map[string][]stub{"ref-capture-last": {{out: firstBytes, code: 2}, {out: secondBytes, code: 0}}},
		map[string]stub{"ref-capture-last": {out: grypeBytes, code: 0}},
	)

	captureDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if got := run(liveArgs(targetsPath, captureDir), &stdout, &stderr, exec); got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	captured, err := os.ReadFile(filepath.Join(captureDir, "capture-last.assay.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(captured, secondBytes) {
		t.Errorf("capture = %q, want the second attempt's bytes %q", captured, secondBytes)
	}
}

// Offline mode replays a capture and launches nothing, so there is nothing to
// retry and retryPause must never run there.
func TestRun_Offline_NeverPauses(t *testing.T) {
	target := Target{Name: "replayed", Ref: "unused-in-offline-mode"}
	targetsPath := writeTargetsFile(t, []Target{target})
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		"replayed.assay.json": assayDoc(0, nil),
		"replayed.grype.json": grypeDoc(nil),
	})
	log := &execLog{calls: map[string]int{}}
	observeRetryPause(t, log)

	var stdout, stderr bytes.Buffer
	if got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t)); got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	if len(log.events) != 0 || strings.Contains(stderr.String(), "retry:") {
		t.Errorf("events = %v, stderr = %q, want no pause and no retry line offline", log.events, stderr.String())
	}
}

// --- D117: the ceiling on grype-only tuples in application packages --------

// stderrLines splits stderr into exact lines, so a test asserts a whole line
// rather than a substring another line could also satisfy.
func stderrLines(s string) []string {
	return strings.Split(strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
}

// appFixture is one target whose ONLY problem can be D117's ceiling: one
// tuple both tools agree on (an rpm, so every regression floor holds) plus
// whatever extra findings and matches the caller supplies, replayed offline.
func appFixture(t *testing.T, name string, ceiling map[string]int, assayExtra []assayFinding, grypeExtra []grypeMatch) (targetsPath, dir string) {
	t.Helper()
	target := Target{Name: name, Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 50, MaxGrypeOnlyApp: ceiling}
	targetsPath = writeTargetsFile(t, []Target{target})
	findings := append([]assayFinding{
		{Package: assayPackage{Name: "basepkg"}, Advisory: assayAdvisory{ID: "OSV-B-1", Aliases: []string{"CVE-2026-71001"}}},
	}, assayExtra...)
	matches := append([]grypeMatch{
		{Artifact: grypeArtifact{Name: "basepkg", Type: "rpm"}, Vulnerability: grypeVuln{ID: "CVE-2026-71001"}},
	}, grypeExtra...)
	dir = t.TempDir()
	writeOffline(t, dir, map[string][]byte{
		name + ".assay.json": assayDoc(0, findings),
		name + ".grype.json": grypeDoc(matches),
	})
	return targetsPath, dir
}

// twoGemOverOne: two grype-only gem tuples against a committed gem ceiling of
// 1. Read by both the weekly-mode and the -regressions-only test, so the flag
// is the only thing that differs between their verdicts.
func twoGemOverOne(t *testing.T) (targetsPath, dir string) {
	return appFixture(t, "app-gem", map[string]int{"dart-pub": 1}, nil, []grypeMatch{
		{Artifact: grypeArtifact{Name: "leftpad", Type: "dart-pub"}, Vulnerability: grypeVuln{ID: "CVE-2026-72001"}},
		{Artifact: grypeArtifact{Name: "leftpad", Type: "dart-pub"}, Vulnerability: grypeVuln{ID: "CVE-2026-72002"}},
	})
}

func TestRun_GrypeOnlyApp_WeeklyModeBreachesNamingType(t *testing.T) {
	targetsPath, dir := twoGemOverOne(t)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "breach: target=app-gem floor=maxGrypeOnlyApp.dart-pub want=<=1 got=2"
	if !slices.Contains(stderrLines(stderr.String()), want) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), want)
	}
	if f := rowFields(t, stdout.String(), "app-gem"); f[len(f)-1] != "BREACH" {
		t.Errorf("row = %v, want verdict BREACH", f)
	}
}

func TestRun_GrypeOnlyApp_RegressionsOnlyPrintsInfo(t *testing.T) {
	targetsPath, dir := twoGemOverOne(t)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir, "-regressions-only"}, &stdout, &stderr, noExec(t))

	if got != exitOK {
		t.Fatalf("exit = %d, want %d -- a ceiling must not block the gate (stderr=%q)", got, exitOK, stderr.String())
	}
	want := "info: target=app-gem ceiling=maxGrypeOnlyApp.dart-pub want=<=1 got=2 (not judged: -regressions-only)"
	if !slices.Contains(stderrLines(stderr.String()), want) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), want)
	}
	if strings.Contains(stderr.String(), "breach:") {
		t.Errorf("stderr = %q, want no breach: line", stderr.String())
	}
	if f := rowFields(t, stdout.String(), "app-gem"); f[len(f)-1] != "ok" {
		t.Errorf("row = %v, want verdict ok", f)
	}
	assertNoInfoOnStdout(t, stdout.String())
}

// A type the map does not name has a ceiling of zero: this target carries an
// gem allowance, and one java-archive tuple must still trip rather than
// borrow its headroom. (gem was the named type until D187 made it an
// inventoried one; python was the example until D180 made it an
// inventoried type.)
func TestRun_GrypeOnlyApp_UnnamedTypeHasCeilingZero(t *testing.T) {
	targetsPath, dir := appFixture(t, "app-unnamed", map[string]int{"dart-pub": 5}, nil, []grypeMatch{
		{Artifact: grypeArtifact{Name: "commons-text", Type: "java-archive"}, Vulnerability: grypeVuln{ID: "CVE-2026-74001"}},
	})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "breach: target=app-unnamed floor=maxGrypeOnlyApp.java-archive want=<=0 got=1"
	if !slices.Contains(stderrLines(stderr.String()), want) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), want)
	}
}

// Grype-only tuples on an inventoried type are a data-source divergence
// (D117, "Why only application types"): any number of them, of every OS type
// and bitnami (D99), with no map at all, never trips.
func TestRun_GrypeOnlyApp_OSTypesNeverTrip(t *testing.T) {
	extra := []grypeMatch{
		{Artifact: grypeArtifact{Name: "ospkg", Type: "rpm"}, Vulnerability: grypeVuln{ID: "CVE-2026-75001"}},
		{Artifact: grypeArtifact{Name: "ospkg", Type: "rpm"}, Vulnerability: grypeVuln{ID: "CVE-2026-75002"}},
		{Artifact: grypeArtifact{Name: "ospkg", Type: "rpm"}, Vulnerability: grypeVuln{ID: "CVE-2026-75003"}},
		{Artifact: grypeArtifact{Name: "ospkg", Type: "deb"}, Vulnerability: grypeVuln{ID: "CVE-2026-75004"}},
		{Artifact: grypeArtifact{Name: "ospkg", Type: "apk"}, Vulnerability: grypeVuln{ID: "CVE-2026-75005"}},
		{Artifact: grypeArtifact{Name: "ospkg", Type: "alpm"}, Vulnerability: grypeVuln{ID: "CVE-2026-75006"}},
		{Artifact: grypeArtifact{Name: "postgresql", Type: "bitnami"}, Vulnerability: grypeVuln{ID: "CVE-2026-75007"}},
		// D160: the image probes inventory the global npm tree and the Go
		// binaries in the bin directories, so these two are divergences too.
		{Artifact: grypeArtifact{Name: "minimatch", Type: "npm"}, Vulnerability: grypeVuln{ID: "CVE-2026-75008"}},
		{Artifact: grypeArtifact{Name: "stdlib", Type: "go-module"}, Vulnerability: grypeVuln{ID: "CVE-2026-75009"}},
	}
	targetsPath, dir := appFixture(t, "app-os", nil, nil, extra)

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	// ONLY_GRYPE is the eighth column: the fixture must really carry nine
	// grype-only inventoried tuples, or "never trips" would hold vacuously.
	if f := rowFields(t, stdout.String(), "app-os"); f[7] != "9" {
		t.Errorf("row = %v, want ONLY_GRYPE 9", f)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

// A tuple assay also reports is not grype-only. Ceiling 0 and two gem matches,
// one of which assay agrees on: got=1 holds that the shared one was not
// counted (it would be got=2 if it were).
func TestRun_GrypeOnlyApp_TupleAssayAlsoReportsIsNotCounted(t *testing.T) {
	targetsPath, dir := appFixture(t, "app-shared", nil,
		[]assayFinding{
			{Package: assayPackage{Name: "leftpad"}, Advisory: assayAdvisory{ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2026-76001"}}},
		},
		[]grypeMatch{
			{Artifact: grypeArtifact{Name: "leftpad", Type: "dart-pub"}, Vulnerability: grypeVuln{ID: "CVE-2026-76001"}},
			{Artifact: grypeArtifact{Name: "leftpad", Type: "dart-pub"}, Vulnerability: grypeVuln{ID: "CVE-2026-76002"}},
		})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	want := "breach: target=app-shared floor=maxGrypeOnlyApp.dart-pub want=<=0 got=1"
	if !slices.Contains(stderrLines(stderr.String()), want) {
		t.Errorf("stderr = %q, want the exact line %q", stderr.String(), want)
	}
}

// One tuple grype matched under two application types counts once under
// each, and the breaches come out in sorted type order.
func TestRun_GrypeOnlyApp_TupleUnderTwoTypesCountsUnderEach(t *testing.T) {
	targetsPath, dir := appFixture(t, "app-dual", nil, nil, []grypeMatch{
		{Artifact: grypeArtifact{Name: "dualpkg", Type: "dart-pub"}, Vulnerability: grypeVuln{ID: "CVE-2026-77001"}},
		{Artifact: grypeArtifact{Name: "dualpkg", Type: "rust-crate"}, Vulnerability: grypeVuln{ID: "CVE-2026-77001"}},
	})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitFindings {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitFindings, stderr.String())
	}
	var breaches []string
	for _, l := range stderrLines(stderr.String()) {
		if strings.HasPrefix(l, "breach:") {
			breaches = append(breaches, l)
		}
	}
	want := []string{
		"breach: target=app-dual floor=maxGrypeOnlyApp.dart-pub want=<=0 got=1",
		"breach: target=app-dual floor=maxGrypeOnlyApp.rust-crate want=<=0 got=1",
	}
	if !slices.Equal(breaches, want) {
		t.Errorf("breach lines = %q, want exactly %q", breaches, want)
	}
}

// The ceiling counts on the BRIDGED sets. Grype names the package only by its
// GHSA (no CVE anywhere), assay carries that GHSA as an alias next to the
// CVE: bridgeBareIDs joins the two, so the tuple is agreed and no
// application tuple is grype-only. Counted on the pre-bridge sets it would
// be one grype-only npm tuple against a ceiling of zero.
func TestRun_GrypeOnlyApp_CountsOnBridgedSets(t *testing.T) {
	targetsPath, dir := appFixture(t, "app-bridged", nil,
		[]assayFinding{
			{Package: assayPackage{Name: "lp"}, Advisory: assayAdvisory{ID: "OSV-LP-1", Aliases: []string{"CVE-2026-78001", "GHSA-qqqq-rrrr-ssss"}}},
		},
		[]grypeMatch{
			{Artifact: grypeArtifact{Name: "lp", Type: "dart-pub"}, Vulnerability: grypeVuln{ID: "GHSA-qqqq-rrrr-ssss"}},
		})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))

	if got != exitOK {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitOK, stderr.String())
	}
	if strings.Contains(stderr.String(), "breach:") {
		t.Errorf("stderr = %q, want no breach: line", stderr.String())
	}
	if f := rowFields(t, stdout.String(), "app-bridged"); f[7] != "0" {
		t.Errorf("row = %v, want ONLY_GRYPE 0", f)
	}
}

// The loader's refusal reaches run's exit code: an OS-type key is a ceiling
// that would never be consulted, so the run refuses to start rather than let
// it read as a guard.
func TestRun_GrypeOnlyApp_OSKeyRefusedAtLoad(t *testing.T) {
	targetsPath := writeTargetsFile(t, []Target{{Name: "os-keyed", Ref: "r", MaxGrypeOnlyApp: map[string]int{"rpm": 3}}})

	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", t.TempDir()}, &stdout, &stderr, noExec(t))

	if got != exitError {
		t.Fatalf("exit = %d, want %d (stderr=%q)", got, exitError, stderr.String())
	}
	want := `target "os-keyed": maxGrypeOnlyApp key "rpm" is a type an image scan inventories`
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
}
