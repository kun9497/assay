package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keepRun runs a live -keep pass over labels with the fake assay and returns
// the directory it left, failing the test unless it exited want.
func keepRun(t *testing.T, labels []Label, scans map[string]fakeScan, want int) string {
	t.Helper()
	exec, _ := fakeAssay(t, scans)
	keep := filepath.Join(t.TempDir(), "keep")
	var out, errOut bytes.Buffer
	if code := run([]string{"-labels", writeLabels(t, labels), "-assay", "fake-assay", "-keep", keep}, &out, &errOut, exec); code != want {
		t.Fatalf("keep: exit %d, want %d\n%s%s", code, want, out.String(), errOut.String())
	}
	return keep
}

// editCapture rewrites one kept scan document through fn.
func editCapture(t *testing.T, dir, name string, fn func(doc map[string]any)) {
	t.Helper()
	p := filepath.Join(dir, name+".scan.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	fn(doc)
	b, _ = json.Marshal(doc)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func offlineRun(t *testing.T, labels []Label, dir string) (int, string, string, []byte) {
	t.Helper()
	report := filepath.Join(t.TempDir(), "report.json")
	var out, errOut bytes.Buffer
	code := run([]string{"-labels", writeLabels(t, labels), "-offline", dir, "-out", report}, &out, &errOut, nil)
	rb, _ := os.ReadFile(report)
	return code, out.String(), errOut.String(), rb
}

// E12 (QA 2026-12-02): a capture of the same SBOM and database made with a
// VEX document applied turned a deliberately wrong clean label from FP into
// TN. A capture whose scan applied a waiver is not the matcher's verdict:
// its labels are not judged.
func TestRun_E12_OfflineCaptureWithAWaiverIsNotJudged(t *testing.T) {
	// A clean label for a CVE the scan reports: the control is FP, exit 1.
	labels := []Label{label("bb", "alpine", busyboxPURL, "busybox", "1.36.1-r20", "CVE-2024-58251", "clean", "")}
	keep := keepRun(t, labels, heldScans(), exitFindings)
	if code, out, _, _ := offlineRun(t, labels, keep); code != exitFindings || !strings.Contains(out, "FP          bb/CVE-2024-58251") {
		t.Fatalf("control: the unwaived capture is not the FP it was live: exit %d\n%s", code, out)
	}
	for _, tc := range []struct {
		name string
		edit func(doc map[string]any)
		want string
	}{
		{"findings moved to suppressed by VEX", func(doc map[string]any) {
			doc["suppressed"] = doc["findings"]
			doc["findings"] = []any{}
			doc["summary"].(map[string]any)["suppressed"] = 1
			doc["provenance"].(map[string]any)["waivers"] = map[string]any{"ignoreFile": map[string]any{"path": "none", "rules": []any{}}, "vex": []any{map[string]any{"id": "x", "applied": 1}}}
		}, "waived 3 finding(s) (suppressed)"},
		{"suppressed count alone", func(doc map[string]any) {
			doc["findings"] = []any{}
			doc["summary"].(map[string]any)["suppressed"] = 2
		}, "waived 2 finding(s)"},
		{"a VEX document read, nothing suppressed", func(doc map[string]any) {
			doc["findings"] = []any{}
			doc["provenance"].(map[string]any)["waivers"] = map[string]any{"vex": []any{map[string]any{"id": "x", "applied": 0}}}
		}, "read 1 VEX document(s)"},
		{"an ignore file with a rule", func(doc map[string]any) {
			doc["findings"] = []any{}
			doc["provenance"].(map[string]any)["waivers"] = map[string]any{"ignoreFile": map[string]any{"path": ".assay.yaml", "rules": []any{map[string]any{"package": "busybox"}}}, "vex": []any{}}
		}, "ignore file with 1 rule(s)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range []string{"bb.scan.json", "bb.exit"} {
				b, _ := os.ReadFile(filepath.Join(keep, f))
				if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			editCapture(t, dir, "bb", tc.edit)
			code, out, errOut, rb := offlineRun(t, labels, dir)
			if code != exitFindings || !strings.Contains(out, "UNEVALUATED bb/CVE-2024-58251") || !strings.Contains(string(rb), `"tn": 0,`) || !strings.Contains(errOut, tc.want) {
				t.Errorf("exit %d, want 1 with the label UNEVALUATED and %q on stderr:\n%s%s", code, tc.want, out, errOut)
			}
		})
	}
	// An empty waiver record, as every truthset scan writes, is no waiver.
	dir := t.TempDir()
	for _, f := range []string{"bb.scan.json", "bb.exit"} {
		b, _ := os.ReadFile(filepath.Join(keep, f))
		os.WriteFile(filepath.Join(dir, f), b, 0o644)
	}
	editCapture(t, dir, "bb", func(doc map[string]any) {
		doc["suppressed"] = []any{}
		doc["provenance"].(map[string]any)["waivers"] = map[string]any{"ignoreFile": map[string]any{"path": "none", "discovered": false, "rules": []any{}}, "vex": []any{}}
	})
	if code, out, _, _ := offlineRun(t, labels, dir); code != exitFindings || !strings.Contains(out, "FP          bb/CVE-2024-58251") {
		t.Errorf("an empty waiver record changed the verdict: exit %d\n%s", code, out)
	}
}

// F10 (QA 2026-12-02): captures from two locally built databases (neither
// records an artifact digest) were combined into one 100% score. The
// database record is the identity: a capture whose record differs from the
// run's first is an error, in either order; one database's captures pass.
func TestRun_F10_CapturesFromTwoLocalDatabasesAreAnError(t *testing.T) {
	labels := []Label{
		label("a-case", "alpine", busyboxPURL, "busybox", "1.36.1-r20", "CVE-2024-58251", "affected", "1.36.1-r21"),
		label("b-case", "alpine", busyboxFixedPURL, "busybox", "1.36.1-r21", "CVE-2024-58251", "clean", ""),
	}
	keep := keepRun(t, labels, heldScans(), exitOK)
	local := func(builtAt string) func(doc map[string]any) {
		return func(doc map[string]any) {
			doc["provenance"].(map[string]any)["database"] = map[string]any{"schema": 9, "builtAt": builtAt, "ratings": []any{}}
		}
	}
	for _, tc := range []struct {
		name   string
		a, b   string // builtAt of each case's local database; "" keeps the published one
		code   int
		want   string
		report string
	}{
		{"two local databases, a older", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", exitError, "database built 2026-12-02T00:00:00Z", ""},
		{"two local databases, b older", "2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z", exitError, "differs from the run's first, built 2026-12-02T00:00:00Z", ""},
		{"one local database", "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z", exitOK, "", `"databaseBuiltAt": "2026-12-01T00:00:00Z"`},
		{"published database", "", "", exitOK, "", `"databaseDigest": "sha256:feed"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, c := range []string{"a-case", "b-case"} {
				for _, f := range []string{c + ".scan.json", c + ".exit"} {
					b, _ := os.ReadFile(filepath.Join(keep, f))
					if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.a != "" {
				editCapture(t, dir, "a-case", local(tc.a))
				editCapture(t, dir, "b-case", local(tc.b))
			}
			code, out, errOut, rb := offlineRun(t, labels, dir)
			if code != tc.code || (tc.want != "" && !strings.Contains(errOut, tc.want)) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s%s", code, tc.code, tc.want, errOut, out)
			}
			if tc.report != "" && !strings.Contains(string(rb), tc.report) {
				t.Errorf("report lacks %s:\n%s", tc.report, rb)
			}
		})
	}
	// A capture naming no database at all cannot be placed in a run.
	dir := t.TempDir()
	for _, c := range []string{"a-case", "b-case"} {
		for _, f := range []string{c + ".scan.json", c + ".exit"} {
			b, _ := os.ReadFile(filepath.Join(keep, f))
			os.WriteFile(filepath.Join(dir, f), b, 0o644)
		}
		editCapture(t, dir, c, func(doc map[string]any) { delete(doc["provenance"].(map[string]any), "database") })
	}
	if code, out, errOut, _ := offlineRun(t, labels, dir); code != exitError || !strings.Contains(errOut, "the scan records no database") {
		t.Errorf("captures without a database record: exit %d, want 2\n%s%s", code, errOut, out)
	}
}

// J4 (QA 2026-12-03): captures from assay v0.18.3 and v0.18.4 were scored as
// one run under whichever sorted first. Captures from two builds are an
// error, in either order; one build's pass and the report names it.
func TestRun_J4_CapturesFromTwoAssayBuildsAreAnError(t *testing.T) {
	labels := []Label{
		label("a-case", "alpine", busyboxPURL, "busybox", "1.36.1-r20", "CVE-2024-58251", "affected", "1.36.1-r21"),
		label("b-case", "alpine", busyboxFixedPURL, "busybox", "1.36.1-r21", "CVE-2024-58251", "clean", ""),
	}
	keep := keepRun(t, labels, heldScans(), exitOK)
	tool := func(version, commit string) func(doc map[string]any) {
		return func(doc map[string]any) {
			doc["provenance"].(map[string]any)["tool"] = map[string]any{"version": version, "commit": commit}
		}
	}
	for _, tc := range []struct {
		name           string
		a, b           [2]string
		code           int
		want, reported string
	}{
		{"older first", [2]string{"0.18.3", "aaa"}, [2]string{"0.18.4", "bbb"}, exitError, "assay 0.18.4 (commit bbb) differs from the run's first, 0.18.3 (commit aaa)", ""},
		{"newer first", [2]string{"0.18.4", "bbb"}, [2]string{"0.18.3", "aaa"}, exitError, "assay 0.18.3 (commit aaa) differs from the run's first, 0.18.4 (commit bbb)", ""},
		{"same version, another commit", [2]string{"dev", "aaa"}, [2]string{"dev", "bbb"}, exitError, "differs from the run's first", ""},
		{"one release", [2]string{"0.18.4", "bbb"}, [2]string{"0.18.4", "bbb"}, exitOK, "", `"toolCommit": "bbb"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, c := range []string{"a-case", "b-case"} {
				for _, f := range []string{c + ".scan.json", c + ".exit"} {
					b, _ := os.ReadFile(filepath.Join(keep, f))
					if err := os.WriteFile(filepath.Join(dir, f), b, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			editCapture(t, dir, "a-case", tool(tc.a[0], tc.a[1]))
			editCapture(t, dir, "b-case", tool(tc.b[0], tc.b[1]))
			code, out, errOut, rb := offlineRun(t, labels, dir)
			if code != tc.code || (tc.want != "" && !strings.Contains(errOut, tc.want)) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s%s", code, tc.code, tc.want, errOut, out)
			}
			if tc.reported != "" && !strings.Contains(string(rb), tc.reported) {
				t.Errorf("report lacks %s:\n%s", tc.reported, rb)
			}
			if tc.code == exitError && !strings.Contains(out, "ERROR       b-case/") {
				t.Errorf("the second build's case is not an ERROR row:\n%s", out)
			}
		})
	}
}

// F11 (QA 2026-12-02): sixteen copies of one label, ids aside, counted as
// sixteen TPs. One purl and CVE is one sample: a repeat is refused, a
// contradicting copy is refused as a contradiction, and different CVEs of one
// purl, or one CVE of different purls, are separate samples.
func TestRun_F11_RepeatedSampleIsRefused(t *testing.T) {
	base := label("a-case", "alpine", busyboxPURL, "busybox", "1.36.1-r20", "CVE-2024-58251", "affected", "1.36.1-r21")
	repeat := base
	repeat.ID = "copy-1"
	otherCase := base
	otherCase.ID, otherCase.Case = "other-case", "z-case"
	reordered := otherCase
	reordered.PURL = "pkg:apk/alpine/busybox@1.36.1-r20?distro=alpine-3.19.9&arch=x86_64"
	conflict := base
	conflict.ID, conflict.Expect = "copy-2", Expect{State: "clean"}
	exec, _ := fakeAssay(t, heldScans())
	for _, tc := range []struct {
		name   string
		labels []Label
		code   int
		want   string
	}{
		{"a copy under another id", []Label{base, repeat}, exitError, `repeats label "a-case/CVE-2024-58251" (same purl and CVE`},
		{"a copy under another case", []Label{base, otherCase}, exitError, "repeats label"},
		{"a copy with the qualifiers reordered", []Label{base, reordered}, exitError, "repeats label"},
		{"a contradicting copy", []Label{base, conflict}, exitError, "contradicts label"},
		{"different CVEs, different purls", heldLabels(), exitOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run([]string{"-labels", writeLabels(t, tc.labels), "-assay", "fake-assay"}, &out, &errOut, exec)
			if code != tc.code || (tc.want != "" && !strings.Contains(errOut.String(), tc.want)) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s%s", code, tc.code, tc.want, errOut.String(), out.String())
			}
			if tc.code == exitError && out.Len() != 0 {
				t.Errorf("a refused labels file still scored:\n%s", out.String())
			}
		})
	}
}

// The committed labels file is one sample per purl and CVE.
func TestLoadLabels_CommittedFileLoads(t *testing.T) {
	if _, err := loadLabels("../../testdata/groundtruth/labels.json"); err != nil {
		t.Fatal(err)
	}
}

// F12 (QA 2026-12-02): a broken tail after a valid labels object was ignored
// and the run scored. The file must be one JSON value; whitespace after it
// is allowed.
func TestRun_F12_ContentAfterTheLabelsObjectIsRefused(t *testing.T) {
	good := writeLabels(t, heldLabels())
	b, _ := os.ReadFile(good)
	exec, _ := fakeAssay(t, heldScans())
	for _, tc := range []struct {
		name string
		body []byte
		code int
		want string
	}{
		{"broken tail", append(append([]byte{}, b...), []byte("\n{invalid JSON")...), exitError, "content after the labels object"},
		{"a second value", append(append([]byte{}, b...), []byte("\n{}\n")...), exitError, "content after the labels object"},
		{"truncated", b[:len(b)-3], exitError, "labels file"},
		{"broken alone", []byte("{invalid JSON"), exitError, "labels file"},
		{"trailing whitespace", append(append([]byte{}, b...), []byte("\n \t\r\n")...), exitOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "labels.json")
			if err := os.WriteFile(p, tc.body, 0o644); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			code := run([]string{"-labels", p, "-assay", "fake-assay"}, &out, &errOut, exec)
			if code != tc.code || (tc.want != "" && !strings.Contains(errOut.String(), tc.want)) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s%s", code, tc.code, tc.want, errOut.String(), out.String())
			}
			if tc.code == exitError && out.Len() != 0 {
				t.Errorf("a refused labels file still scored:\n%s", out.String())
			}
		})
	}
}
