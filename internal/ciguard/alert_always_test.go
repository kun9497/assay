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
//
// And without the ref, a run on another branch speaks for main: since the
// three publishing workflows refuse to start anywhere else, every such
// dispatch would open the pinned issue, and write a failure into
// status.json, about a main that is fine. release.yml runs on a tag, so its
// issue is not held to main.
func TestAlertJobsRunAlways(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	const onMain = " && github.ref == 'refs/heads/main'"
	alerts := 0
	statuses := map[string]string{}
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
				if strings.Contains(s.Run, "scripts/publish-status.sh") {
					statuses[filepath.Base(f)] = strings.TrimSpace(j.If)
				}
				if !strings.Contains(s.Run, "scripts/ops-alert.sh") {
					continue
				}
				alerts++
				want := "always()" + onMain
				if filepath.Base(f) == "release.yml" {
					want = "always()"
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
	for file, watched := range map[string]string{"db-publish.yml": "publish", "db-backfill.yml": "backfill", "db-sign.yml": "sign"} {
		if want := "always() && needs." + watched + ".result != 'skipped'" + onMain; statuses[file] != want {
			t.Errorf("%s: status job: if %q, want %s", file, statuses[file], want)
		}
	}
}
