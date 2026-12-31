package ciguard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// D110 revised 2026-12-28. A nightly that holds a provider's keys from the
// seed succeeds, and its success closes ops-alert.sh's issue. The issue that
// stays open depends on four links between a build switch and a script, none
// of which either script's own harness sees: the build may hold only where
// the alert exists, the status job hands over what the published artifact
// holds, and the alert job runs the script on it whatever came before.

type heldWorkflow struct {
	Env  map[string]string `yaml:"env"`
	Jobs map[string]struct {
		If      string            `yaml:"if"`
		Env     map[string]string `yaml:"env"`
		Needs   needsList         `yaml:"needs"`
		Outputs map[string]string `yaml:"outputs"`
		Steps   []struct {
			ID    string            `yaml:"id"`
			If    string            `yaml:"if"`
			Env   map[string]string `yaml:"env"`
			Run   string            `yaml:"run"`
			Allow any               `yaml:"continue-on-error"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func heldAlertProblems(file string, src []byte) (problems []string, holds bool, err error) {
	var wf heldWorkflow
	if err := yaml.Unmarshal(src, &wf); err != nil {
		return nil, false, fmt.Errorf("%s: %w", file, err)
	}
	say := func(format string, a ...any) { problems = append(problems, file+": "+fmt.Sprintf(format, a...)) }
	alert, status := "", ""
	alertStep := -1
	_, holds = wf.Env["PHOTON_HOLD_MISSING"]
	for name, j := range wf.Jobs {
		if _, ok := j.Env["PHOTON_HOLD_MISSING"]; ok {
			holds = true
		}
		for i, s := range j.Steps {
			if _, ok := s.Env["PHOTON_HOLD_MISSING"]; ok || strings.Contains(s.Run, "PHOTON_HOLD_MISSING=") {
				holds = true
			}
			if strings.Contains(s.Run, "scripts/held-alert.sh") {
				alert, alertStep = name, i
			}
			if strings.Contains(s.Run, "scripts/publish-status.sh") {
				status = name
			}
		}
	}
	if !holds && alert == "" {
		return nil, false, nil
	}
	if alert == "" {
		say("a step sets PHOTON_HOLD_MISSING and no job runs scripts/held-alert.sh")
		return problems, holds, nil
	}
	if status == "" {
		say("job %s runs scripts/held-alert.sh and no job runs scripts/publish-status.sh", alert)
		return problems, holds, nil
	}
	a := wf.Jobs[alert]
	step := a.Steps[alertStep]
	if !strings.HasPrefix(strings.TrimSpace(a.If), "always()") || strings.TrimSpace(step.If) != "always()" || step.Allow != nil {
		say("job %s: if %q, held-alert step if %q; both must run always() and count its failure", alert, a.If, step.If)
	}
	if !slices.Contains(a.Needs, status) || step.Env["HELD"] != "${{ needs."+status+".outputs.held }}" {
		say("job %s: needs %v, HELD %q; want the held output of job %s", alert, []string(a.Needs), step.Env["HELD"], status)
	}
	out := regexp.MustCompile(`^\$\{\{ steps\.([A-Za-z0-9_-]+)\.outputs\.held \}\}$`).FindStringSubmatch(wf.Jobs[status].Outputs["held"])
	wrote := false
	for _, s := range wf.Jobs[status].Steps {
		if out != nil && s.ID == out[1] {
			run := s.Run
			script := strings.Index(run, "scripts/publish-status.sh")
			write := regexp.MustCompile(`(?m)held<<.*cat "\$HELD_OUT".*>>\s*"\$GITHUB_OUTPUT"`).FindStringIndex(run)
			wrote = s.Env["HELD_OUT"] != "" && script >= 0 && write != nil && script < write[0]
		}
	}
	if !wrote {
		say("job %s: its held output must be the HELD_OUT file publish-status.sh wrote, from the step that ran it", status)
	}
	return problems, holds, nil
}

func TestAWorkflowThatHoldsAFeedKeepsAnIssueOpen(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var holding []string
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		problems, holds, err := heldAlertProblems(filepath.Base(f), src)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range problems {
			t.Error(p)
		}
		if holds {
			holding = append(holding, filepath.Base(f))
		}
	}
	// On in the nightly and nowhere else.
	if !slices.Equal(holding, []string{"db-publish.yml"}) {
		t.Errorf("workflows that set PHOTON_HOLD_MISSING: %v, want db-publish.yml alone", holding)
	}
}

func TestHeldAlertGuardRejects(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "db-publish.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"no alert step", `run: sh scripts/held-alert.sh "$RUN_URL"`, `run: true`, "no job runs scripts/held-alert.sh"},
		{"skipped after a failure", "        if: always()\n        env:\n          GH_TOKEN", "        env:\n          GH_TOKEN", "must run always()"},
		{"another output", "HELD: ${{ needs.status.outputs.held }}", "HELD: ${{ needs.status.outputs.hold }}", "want the held output of job status"},
		{"output of no step", "held: ${{ steps.status.outputs.held }}", "held: ${{ steps.stats.outputs.held }}", "its held output must be the HELD_OUT file"},
		{"the script is not told where to write", "          HELD_OUT: ${{ runner.temp }}/held.txt\n", "", "its held output must be the HELD_OUT file"},
	} {
		if n := strings.Count(string(src), tc.old); n != 1 {
			t.Errorf("%s: %d occurrences of %q, want 1", tc.name, n, tc.old)
			continue
		}
		problems, _, err := heldAlertProblems("x.yml", []byte(strings.Replace(string(src), tc.old, tc.new, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
			t.Errorf("%s: %q, want one saying %q", tc.name, problems, tc.want)
		}
	}
}
