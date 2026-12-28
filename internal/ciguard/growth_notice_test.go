package ciguard

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// D177 made a total over its growth ceiling information in every mode, and
// the line that says so went to stderr of a step whose summary shows stdout.
// The step of each workflow that runs scandiff is run here with a stand-in:
// a growth line becomes a warning on the run's page and a list in its
// summary, scandiff's own exit code is still what the later step reads, and a
// run without one says nothing.
func TestScandiffStepsShowAGrowthCeilingOnTheRunsPage(t *testing.T) {
	bash, err := exec.LookPath(cmp.Or(os.Getenv("ASSAY_TEST_BASH"), "bash"))
	if err != nil || (runtime.GOOS == "windows" && os.Getenv("ASSAY_TEST_BASH") == "") {
		// The bash on a Windows PATH may be WSL's launcher; the runners the
		// workflows use are Linux, and CI runs this there.
		t.Skip("no bash to run a workflow step with (set ASSAY_TEST_BASH)")
	}
	const line = "info: target=kavita ceiling=maxFindings want=<=1500 got=8643 (not judged: growth, D177)"
	for _, file := range []string{"scanner-diff.yml", "db-publish.yml"} {
		src, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", file))
		if err != nil {
			t.Fatal(err)
		}
		var wf ghWorkflow
		if err := yaml.Unmarshal(src, &wf); err != nil {
			t.Fatal(err)
		}
		script := ""
		for _, j := range wf.Jobs {
			for _, s := range j.Steps {
				if strings.Contains(s.Run, "./bin/scandiff") && strings.Contains(s.Run, "-capture") {
					script = s.Run
				}
			}
		}
		if script == "" {
			t.Fatalf("%s: no step runs ./bin/scandiff", file)
		}
		for _, tc := range []struct {
			name, stderr string
			exit         int
		}{{"growth, the floors held", line, 0}, {"growth and a breach", line, 1}, {"no growth", "info: target=x ecosystem=npm packages=3", 0}} {
			t.Run(file+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.Mkdir(filepath.Join(dir, "bin"), 0o755); err != nil {
					t.Fatal(err)
				}
				stand := fmt.Sprintf("#!/bin/sh\necho TABLE\necho '%s' >&2\nexit %d\n", tc.stderr, tc.exit)
				if err := os.WriteFile(filepath.Join(dir, "bin", "scandiff"), []byte(stand), 0o755); err != nil {
					t.Fatal(err)
				}
				// The runner's own invocation: bash -e.
				cmd := exec.Command(bash, "-e", "-c", script)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GITHUB_OUTPUT=output.txt", "GITHUB_STEP_SUMMARY=summary.txt")
				log, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("the step failed: %v\n%s", err, log)
				}
				read := func(name string) string {
					b, err := os.ReadFile(filepath.Join(dir, name))
					if err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
					return string(b)
				}
				if got := read("output.txt"); got != fmt.Sprintf("exit_code=%d\n", tc.exit) {
					t.Errorf("step output %q, want scandiff's exit code %d", got, tc.exit)
				}
				if got := read("scanner-diff-capture/report.txt"); got != "TABLE\n" {
					t.Errorf("report.txt = %q, want stdout alone", got)
				}
				if !strings.Contains(string(log), tc.stderr) {
					t.Errorf("the job log lost scandiff's stderr:\n%s", log)
				}
				grew := tc.stderr == line
				if got := strings.Contains(string(log), "::warning title=finding totals over their growth ceiling::1 total(s)"); got != grew {
					t.Errorf("warning on the run's page = %v, want %v:\n%s", got, grew, log)
				}
				if got := strings.Contains(read("summary.txt"), line); got != grew {
					t.Errorf("line in the summary = %v, want %v", got, grew)
				}
			})
		}
	}
}
