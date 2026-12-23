package ciguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// QA 2026-11-20. Without always() the alert job is skipped exactly when the
// job it watches failed, and no failed nightly ever opens an issue.
func TestAlertJobsRunAlways(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	alerts := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var wf gateWorkflow
		if err := yaml.Unmarshal(b, &wf); err != nil {
			t.Fatal(err)
		}
		for id, j := range wf.Jobs {
			for _, s := range j.Steps {
				if !strings.Contains(s.Run, "scripts/ops-alert.sh") {
					continue
				}
				alerts++
				// scanner-diff is the one workflow dispatched on branches,
				// and its issue speaks for main: a branch run must neither
				// open nor close it (2026-12-23).
				want := "always()"
				if filepath.Base(f) == "scanner-diff.yml" {
					want = "always() && github.ref == 'refs/heads/main'"
				}
				if strings.TrimSpace(j.If) != want || !s.required() {
					t.Errorf("%s: job %s: if %q, step if %q; want %s and an unconditional step", filepath.Base(f), id, j.If, s.If, want)
				}
			}
		}
	}
	if alerts < 5 {
		t.Errorf("%d alert jobs found, want at least five", alerts)
	}
}
