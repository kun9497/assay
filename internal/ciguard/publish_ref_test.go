package ciguard

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Review of c68ec056. The three workflows that write the published database
// -- db-publish.yml, db-backfill.yml, db-sign.yml -- accept a
// workflow_dispatch, a dispatch can name any branch, and nothing in them read
// the ref: a branch's own code could build, push and sign the tag every
// client pulls. So a job that can write packages begins with a step that
// stops anywhere but main, before a tool is installed or a secret is read.
//
// Keyed on `packages: write`, not on the three names, so a fourth publishing
// workflow is held on the day it is added. release.yml does not hold that
// permission (it publishes a GitHub release, and runs on a tag); if it is ever
// given it, this test goes red and the exclusion is a decision to make then.

// mainOnlyScript is the guard step's script, compared whole: every part of it
// carries the refusal, and a fragment match would pass a script whose exit
// had become 0.
const mainOnlyScript = `[ "$REF" = refs/heads/main ] && exit 0
echo "::error::this workflow publishes, so it runs from refs/heads/main only, not from '$REF'"; exit 2`

const mainOnlyRef = "${{ github.ref }}"

type refWorkflow struct {
	Permissions yaml.Node `yaml:"permissions"`
	Jobs        map[string]struct {
		Permissions yaml.Node        `yaml:"permissions"`
		Steps       []map[string]any `yaml:"steps"`
	} `yaml:"jobs"`
}

// writesPackages reads a permissions value: a map with `packages: write`, or
// the `write-all` shorthand, which includes it.
func writesPackages(n yaml.Node) bool {
	if n.Kind == yaml.ScalarNode {
		return n.Value == "write-all"
	}
	var m map[string]string
	return n.Decode(&m) == nil && m["packages"] == "write"
}

// publishRefProblems checks one workflow and returns its problems and the
// jobs that can write packages. A job's own permissions replace the
// workflow's, as GitHub applies them.
func publishRefProblems(file string, src []byte) (problems, publishers []string, err error) {
	var wf refWorkflow
	if err := yaml.Unmarshal(src, &wf); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	for _, id := range slices.Sorted(maps.Keys(wf.Jobs)) {
		job := wf.Jobs[id]
		perms := job.Permissions
		if perms.IsZero() {
			perms = wf.Permissions
		}
		if !writesPackages(perms) {
			continue
		}
		publishers = append(publishers, id)
		if why := mainOnlyStepProblem(job.Steps); why != "" {
			problems = append(problems, fmt.Sprintf("%s: job %s can write packages and its first step is not the main-only guard: %s", file, id, why))
		}
	}
	return problems, publishers, nil
}

func mainOnlyStepProblem(steps []map[string]any) string {
	if len(steps) == 0 {
		return "it has no steps"
	}
	first := steps[0]
	// Named keys only: an `if:` can skip the step, `continue-on-error:` can
	// let the job past it, and another shell reads the script differently.
	for _, k := range slices.Sorted(maps.Keys(first)) {
		if k != "name" && k != "env" && k != "run" {
			return "it carries `" + k + ":`"
		}
	}
	if env, _ := first["env"].(map[string]any); env["REF"] != mainOnlyRef {
		return fmt.Sprintf("env REF is %v, want %s", env["REF"], mainOnlyRef)
	}
	if run, _ := first["run"].(string); strings.TrimSpace(run) != mainOnlyScript {
		return "its script is not the guard's"
	}
	return ""
}

// publishRefProblemsUnder checks every workflow in dir, under both of the
// extensions GitHub runs, and returns the publishing jobs per file.
func publishRefProblemsUnder(dir string) (problems []string, publishers map[string][]string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	publishers = map[string][]string{}
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		ps, jobs, err := publishRefProblems(e.Name(), src)
		if err != nil {
			return nil, nil, err
		}
		problems = append(problems, ps...)
		if len(jobs) > 0 {
			publishers[e.Name()] = jobs
		}
	}
	return problems, publishers, nil
}

func TestEveryPublishingWorkflowRunsFromMainOnly(t *testing.T) {
	problems, got, err := publishRefProblemsUnder(filepath.Join(repoRoot, ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	// Named, because a reader that found no publishing job would pass them
	// all. The status and alert jobs of the same files narrow their own
	// permissions and are not publishers.
	want := map[string][]string{
		"db-publish.yml": {"publish"}, "db-backfill.yml": {"backfill"}, "db-sign.yml": {"sign"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("publishing jobs = %v, want %v", got, want)
	}
}

// GitHub runs *.yaml too, and a publishing workflow added under that name was
// held by nothing.
func TestPublishRefGuardReadsBothExtensions(t *testing.T) {
	dir := t.TempDir()
	const src = "permissions:\n  packages: write\njobs:\n  p:\n    steps:\n      - uses: actions/checkout@v4\n"
	for _, name := range []string{"one.yml", "two.yaml", "notes.md"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	problems, publishers, err := publishRefProblemsUnder(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := "map[one.yml:[p] two.yaml:[p]]"; len(problems) != 2 || fmt.Sprint(publishers) != want {
		t.Errorf("publishers %v with problems %q, want %s with one each", publishers, problems, want)
	}
}

func TestPublishRefGuardRejects(t *testing.T) {
	const guard = `
      - name: g
        env:
          REF: ${{ github.ref }}
        run: |
          [ "$REF" = refs/heads/main ] && exit 0
          echo "::error::this workflow publishes, so it runs from refs/heads/main only, not from '$REF'"; exit 2`
	const checkout = "\n      - uses: actions/checkout@v4"
	wf := func(top, job, steps string) string {
		return top + "\njobs:\n  p:\n    runs-on: ubuntu-latest" + job + "\n    steps:" + steps + "\n"
	}
	const write = "permissions:\n  packages: write"
	for _, tc := range []struct {
		name, src, want string // want "" is accepted
	}{
		{"guarded", wf(write, "", guard+checkout), ""},
		{"guarded, permission on the job", wf("", "\n    permissions:\n      packages: write", guard+checkout), ""},
		{"no guard, no packages permission", wf("permissions:\n  contents: write", "", checkout), ""},
		{"no guard, the job narrows the workflow's permission", wf(write, "\n    permissions:\n      contents: read", checkout), ""},
		{"no guard", wf(write, "", checkout), "carries `uses:`"},
		{"no guard, permission on the job", wf("", "\n    permissions:\n      packages: write", checkout), "carries `uses:`"},
		{"no guard, write-all", wf("permissions: write-all", "", checkout), "carries `uses:`"},
		{"guard second", wf(write, "", checkout+guard), "carries `uses:`"},
		{"guard that can be skipped", wf(write, "", strings.Replace(guard, "name: g", "if: github.event_name == 'schedule'", 1)), "carries `if:`"},
		{"guard whose failure is ignored", wf(write, "", strings.Replace(guard, "name: g", "continue-on-error: true", 1)), "carries `continue-on-error:`"},
		{"ref interpolated into the script", wf(write, "", strings.Replace(guard, `"$REF" =`, `"${{ github.ref }}" =`, 1)), "script is not the guard's"},
		{"exit 0 on another ref", wf(write, "", strings.Replace(guard, "exit 2", "exit 0", 1)), "script is not the guard's"},
		{"REF from the dispatcher", wf(write, "", strings.Replace(guard, "github.ref }}", "inputs.ref }}", 1)), "env REF is ${{ inputs.ref }}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems, _, err := publishRefProblems("t.yml", []byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(problems, "\n")
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}
}
