package ciguard

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// QA 2026-12-02 F14/F15 and 2026-12-03 H9. The release must (1) package a
// README pinned to the release commit, (2) stay a draft until the tagged
// installer has verified what was built, and (3) pin main through the script
// that will not roll a newer pin back. Each is one line of YAML, so each is
// held here: deleting the step, making it optional, or reordering it fails.

const (
	verifyReleaseCommand = `sh scripts/verify-release.sh "$GITHUB_REF_NAME" "$GITHUB_SHA" dist`
	pinCommand           = `python3 scripts/release-pins.py pin --sha "$GITHUB_SHA" --tag "$GITHUB_REF_NAME"`
	publishCommand       = `latest=$(python3 scripts/release-pins.py latest --tag "$GITHUB_REF_NAME")` + "\n" +
		`gh release edit "$GITHUB_REF_NAME" --draft=false --latest="$latest"`
	archiveReadmeHook = `python3 scripts/release-pins.py archive-readme --sha {{ .FullCommit }} --out .release/README.md`
)

type releaseStep struct {
	Name string `yaml:"name"`
	Run  string `yaml:"run"`
	Uses string `yaml:"uses"`
	If   string `yaml:"if"`
	Coe  string `yaml:"continue-on-error"`
}

func releaseDocsProblems(release, goreleaser string) []string {
	var wf struct {
		Jobs map[string]struct {
			Steps []releaseStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(release), &wf); err != nil {
		return []string{err.Error()}
	}
	var problems []string
	steps := wf.Jobs["goreleaser"].Steps
	at := func(match func(releaseStep) bool) int {
		for i, s := range steps {
			if match(s) {
				return i
			}
		}
		return -1
	}
	optional := func(s releaseStep) bool { return s.Coe != "" && s.Coe != "false" }
	build := at(func(s releaseStep) bool { return strings.HasPrefix(s.Uses, "goreleaser/goreleaser-action@") })
	verify := at(func(s releaseStep) bool { return strings.TrimSpace(s.Run) == verifyReleaseCommand })
	publish := at(func(s releaseStep) bool { return strings.Contains(s.Run, "gh release edit") })
	pin := at(func(s releaseStep) bool { return strings.Contains(s.Run, "release-pins.py pin") })
	switch {
	case build < 0:
		problems = append(problems, "no GoReleaser step")
	case verify < 0:
		problems = append(problems, "no step runs exactly "+verifyReleaseCommand)
	case steps[verify].If != "" || optional(steps[verify]):
		problems = append(problems, "the verification step is conditional or ignores its failure")
	case verify < build:
		problems = append(problems, "the release is verified before it is built")
	case publish < 0 || !strings.Contains(steps[publish].Run, "--draft=false"):
		problems = append(problems, "no step publishes the draft")
	case publish < verify:
		problems = append(problems, "the draft is published before it is verified")
	case steps[publish].If != "" || optional(steps[publish]):
		problems = append(problems, "the publish step is conditional or ignores its failure")
	case strings.TrimSpace(steps[publish].Run) != publishCommand:
		problems = append(problems, "the publish step must run exactly: "+publishCommand)
	}
	if pin < 0 {
		problems = append(problems, "no step pins main through release-pins.py")
	} else {
		lines := strings.Split(strings.TrimSpace(steps[pin].Run), "\n")
		if strings.TrimSpace(lines[len(lines)-1]) != pinCommand || optional(steps[pin]) {
			problems = append(problems, "the pin step must end in exactly "+pinCommand)
		}
		if strings.Contains(steps[pin].Run, "sed -i") || strings.Contains(steps[pin].Run, "git push") {
			problems = append(problems, "the pin step rewrites or pushes outside release-pins.py")
		}
		if pin < publish {
			problems = append(problems, "main is pinned before the release is public")
		}
	}

	var cfg struct {
		Before struct {
			Hooks []string `yaml:"hooks"`
		} `yaml:"before"`
		Archives []struct {
			Files []yaml.Node `yaml:"files"`
		} `yaml:"archives"`
		Release struct {
			Draft bool `yaml:"draft"`
		} `yaml:"release"`
	}
	if err := yaml.Unmarshal([]byte(goreleaser), &cfg); err != nil {
		return append(problems, err.Error())
	}
	if len(cfg.Before.Hooks) != 1 || cfg.Before.Hooks[0] != archiveReadmeHook {
		problems = append(problems, "the before hook must be exactly "+archiveReadmeHook)
	}
	if !cfg.Release.Draft {
		problems = append(problems, "GoReleaser must create the release as a draft")
	}
	if len(cfg.Archives) == 0 {
		problems = append(problems, "no archives")
	}
	for _, a := range cfg.Archives {
		generated := false
		for _, f := range a.Files {
			var entry struct {
				Src         string `yaml:"src"`
				StripParent bool   `yaml:"strip_parent"`
			}
			if f.Kind == yaml.ScalarNode {
				entry.Src = f.Value
			} else if err := f.Decode(&entry); err != nil {
				return append(problems, err.Error())
			}
			if strings.EqualFold(strings.TrimPrefix(entry.Src, "./"), "README.md") {
				problems = append(problems, "an archive packages the committed README.md")
			}
			if entry.Src == ".release/README.md" && entry.StripParent {
				generated = true
			}
		}
		if !generated {
			problems = append(problems, "an archive does not package .release/README.md at its root")
		}
	}
	return problems
}

func TestRelease_DocsArePinnedAndVerifiedBeforePublishing(t *testing.T) {
	for _, p := range releaseDocsProblems(readRepoFile(t, ".github/workflows/release.yml"), readRepoFile(t, ".goreleaser.yaml")) {
		t.Error(p)
	}
	ci := readRepoFile(t, ".github/workflows/ci.yml")
	for _, command := range []string{"python3 scripts/test_release_pins.py", "sh scripts/verify_release_test.sh"} {
		if _, _, err := requiredStep(ci, command); err != nil {
			t.Errorf("ci.yml: %v", err)
		}
	}
}

func TestRelease_DocsGuardRejectsEachRegression(t *testing.T) {
	release := readRepoFile(t, ".github/workflows/release.yml")
	goreleaser := readRepoFile(t, ".goreleaser.yaml")
	if p := releaseDocsProblems(release, goreleaser); len(p) != 0 {
		t.Fatalf("the committed files already fail: %v", p)
	}
	verifyStep := "      - name: Verify the release with the tagged installer before publishing\n        run: " + verifyReleaseCommand + "\n"
	if !strings.Contains(release, verifyStep) {
		t.Fatal("the fixture's verify step spelling changed; update this test")
	}
	for _, tc := range []struct {
		name                string
		release, goreleaser string
	}{
		{"verify removed", strings.Replace(release, verifyStep, "", 1), goreleaser},
		{"verify optional", strings.Replace(release, verifyStep, verifyStep+"        continue-on-error: true\n", 1), goreleaser},
		{"verify conditional", strings.Replace(release, verifyStep, verifyStep+"        if: false\n", 1), goreleaser},
		{"verify ignores failure", strings.Replace(release, verifyReleaseCommand, verifyReleaseCommand+" || true", 1), goreleaser},
		{"publish not computed", strings.Replace(release, `--latest="$latest"`, `--latest=true`, 1), goreleaser},
		{"sed pin restored", strings.Replace(release, pinCommand, "sed -i -e x README.md && git push origin main", 1), goreleaser},
		{"not a draft", release, strings.Replace(goreleaser, "draft: true", "draft: false", 1)},
		{"committed README", release, strings.Replace(goreleaser, "      - src: .release/README.md\n        strip_parent: true\n", "      - README.md\n", 1)},
		{"hook removed", release, strings.Replace(goreleaser, "    - "+archiveReadmeHook+"\n", "", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.release == release && tc.goreleaser == goreleaser {
				t.Fatal("the mutation did not apply")
			}
			if len(releaseDocsProblems(tc.release, tc.goreleaser)) == 0 {
				t.Error("accepted")
			}
		})
	}
}
