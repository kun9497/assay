package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "targets.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestLoadTargets_ValidFile(t *testing.T) {
	path := writeFile(t, `[
		{"name": "alpine319", "tag": "alpine:3.19", "ref": "mirror.gcr.io/library/alpine@sha256:aaa", "minAgree": 1, "minFindings": 1, "maxFindings": 25},
		{"name": "wolfi", "tag": "wolfi-base:latest", "ref": "cgr.dev/chainguard/wolfi-base@sha256:bbb", "minAgree": 0, "minFindings": 0, "maxFindings": 25}
	]`)

	targets, err := loadTargets(path)
	if err != nil {
		t.Fatalf("loadTargets: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("len(targets) = %d, want 2", len(targets))
	}
	if targets[0].Name != "alpine319" || targets[0].Ref != "mirror.gcr.io/library/alpine@sha256:aaa" {
		t.Errorf("targets[0] = %+v, unexpected", targets[0])
	}
}

func TestLoadTargets_MissingFile(t *testing.T) {
	_, err := loadTargets(filepath.Join(t.TempDir(), "nope.json"))
	if err == nil {
		t.Fatal("loadTargets of a missing file: want an error, got nil")
	}
}

func TestLoadTargets_InvalidJSON(t *testing.T) {
	path := writeFile(t, `not json at all`)
	if _, err := loadTargets(path); err == nil {
		t.Fatal("loadTargets of invalid JSON: want an error, got nil")
	}
}

func TestLoadTargets_EmptyArray(t *testing.T) {
	path := writeFile(t, `[]`)
	if _, err := loadTargets(path); err == nil {
		t.Fatal("loadTargets of an empty array: want an error, got nil")
	}
}

func TestLoadTargets_EntryMissingName(t *testing.T) {
	path := writeFile(t, `[{"ref": "example.com/img@sha256:aaa"}]`)
	if _, err := loadTargets(path); err == nil {
		t.Fatal("loadTargets with a nameless entry: want an error, got nil")
	}
}

func TestLoadTargets_EntryMissingRef(t *testing.T) {
	path := writeFile(t, `[{"name": "no-ref"}]`)
	if _, err := loadTargets(path); err == nil {
		t.Fatal("loadTargets with a refless entry: want an error, got nil")
	}
}

func TestLoadTargets_DuplicateName(t *testing.T) {
	path := writeFile(t, `[
		{"name": "dup", "ref": "example.com/a@sha256:aaa"},
		{"name": "dup", "ref": "example.com/b@sha256:bbb"}
	]`)
	if _, err := loadTargets(path); err == nil {
		t.Fatal("loadTargets with a duplicate name: want an error, got nil")
	}
}

func TestLoadTargets_MaxNotEvaluatedOmittedDefaultsToZero(t *testing.T) {
	path := writeFile(t, `[{"name": "x", "ref": "example.com/x@sha256:aaa"}]`)
	targets, err := loadTargets(path)
	if err != nil {
		t.Fatalf("loadTargets: %v", err)
	}
	if targets[0].MaxNotEvaluated != 0 {
		t.Errorf("MaxNotEvaluated = %d, want 0 when omitted from the file", targets[0].MaxNotEvaluated)
	}
}

// QA 2026-11-02 (#25): run joins Name into the -capture path
// (writeCapture), so a name that is not a plain file name writes outside the
// capture directory. Each refusal names the offending entry, so a CI log
// says which row to fix; each acceptance is a real spelling the committed
// floors file uses or could.
func TestLoadTargets_NameMustBeAPlainFileName(t *testing.T) {
	refused := []struct{ label, name string }{
		{"parent traversal", "../../x"},
		{"parent dir", ".."},
		{"current dir", "."},
		{"forward slash", "a/b"},
		// The row that holds isPlainFileName's separator clause, on Linux:
		// filepath.Base leaves "a\b" whole there, so only the explicit check
		// refuses it. On Windows Base strips both separators and the clause
		// is an equivalent -- a mutation dropping it survives this file on a
		// Windows checkout and is caught on the CI runner.
		{"backslash", `a\b`},
		{"absolute", "/abs"},
		{"windows volume", "c:x"},
		{"trailing slash", "name/"},
	}
	for _, c := range refused {
		t.Run("refuses "+c.label, func(t *testing.T) {
			// strconv.Quote renders the name as a JSON string literal: the
			// backslash row needs its escape doubled, and a hand-written
			// "a\b" would be an invalid escape rather than the name.
			path := writeFile(t, `[{"name": "fine", "ref": "example.com/a@sha256:aaa"},
				{"name": `+strconv.Quote(c.name)+`, "ref": "example.com/x@sha256:aaa"}]`)
			_, err := loadTargets(path)
			if err == nil {
				t.Fatalf("loadTargets accepted the name %q", c.name)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%q", c.name)) || !strings.Contains(err.Error(), "entry 1") {
				t.Errorf("err = %q, want it to name entry 1 and the name %q", err, c.name)
			}
			if !strings.Contains(err.Error(), "not a plain file name") {
				t.Errorf("err = %q, want it to say why the name is refused", err)
			}
		})
	}
	for _, name := range []string{"alpine319", "ubi8-n18", "liberica21.jdk", "a_b"} {
		t.Run("accepts "+name, func(t *testing.T) {
			path := writeFile(t, `[{"name": "`+name+`", "ref": "example.com/x@sha256:aaa"}]`)
			targets, err := loadTargets(path)
			if err != nil {
				t.Fatalf("loadTargets refused %q: %v", name, err)
			}
			if targets[0].Name != name {
				t.Errorf("Name = %q, want %q", targets[0].Name, name)
			}
		})
	}
}

// --- D105: the optional per-target trivy block ------------------------------

func TestLoadTargets_TrivyBlockAbsent_FieldIsNil(t *testing.T) {
	path := writeFile(t, `[{"name": "no-trivy", "ref": "example.com/x@sha256:aaa"}]`)
	targets, err := loadTargets(path)
	if err != nil {
		t.Fatalf("loadTargets: %v", err)
	}
	if targets[0].Trivy != nil {
		t.Errorf("Trivy = %+v, want nil when the \"trivy\" key is absent", targets[0].Trivy)
	}
}

func TestLoadTargets_TrivyBlockEmpty_FieldIsNonNilAllZero(t *testing.T) {
	// An EMPTY block ("trivy": {}) is D105's informational marker -- it must
	// be distinguishable from an ABSENT block (the previous test), which is
	// exactly why Target.Trivy is a pointer and not a plain value: both
	// "absent" and "present but all zero" would otherwise unmarshal to the
	// same TrivyFloors{} zero value.
	path := writeFile(t, `[{"name": "info-trivy", "ref": "example.com/x@sha256:aaa", "trivy": {}}]`)
	targets, err := loadTargets(path)
	if err != nil {
		t.Fatalf("loadTargets: %v", err)
	}
	if targets[0].Trivy == nil {
		t.Fatal("Trivy = nil, want a non-nil (all-zero) block for an empty \"trivy\": {} entry")
	}
	if !targets[0].Trivy.isZero() {
		t.Errorf("Trivy = %+v, want every floor at zero", targets[0].Trivy)
	}
}

func TestLoadTargets_TrivyBlockPopulated_FieldsParse(t *testing.T) {
	path := writeFile(t, `[{
		"name": "gating-trivy", "ref": "example.com/x@sha256:aaa",
		"trivy": {"minAgree": 8, "minFindings": 8, "maxFindings": 25}
	}]`)
	targets, err := loadTargets(path)
	if err != nil {
		t.Fatalf("loadTargets: %v", err)
	}
	if targets[0].Trivy == nil {
		t.Fatal("Trivy = nil, want a populated block")
	}
	want := TrivyFloors{MinAgree: 8, MinFindings: 8, MaxFindings: 25}
	if *targets[0].Trivy != want {
		t.Errorf("Trivy = %+v, want %+v", *targets[0].Trivy, want)
	}
}

func TestLoadTargets_MaxGrypeOnlyAppParses(t *testing.T) {
	path := writeFile(t, `[{"name": "app", "ref": "example.com/x@sha256:aaa", "maxGrypeOnlyApp": {"dart-pub": 82, "rust-crate": 0}}]`)
	targets, err := loadTargets(path)
	if err != nil {
		t.Fatalf("loadTargets: %v", err)
	}
	if got := targets[0].MaxGrypeOnlyApp; len(got) != 2 || got["dart-pub"] != 82 || got["rust-crate"] != 0 {
		t.Errorf("MaxGrypeOnlyApp = %v, want map[dart-pub:82 rust-crate:0]", got)
	}
}

// Each refusal is asserted on the reason AND the target name, not on the
// "targets file <path>" wrapper, which every loader error carries
// (CLAUDE.md, "A wrapper satisfying the assertion").
func TestLoadTargets_MaxGrypeOnlyAppRefusals(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"OS type key", `{"rpm": 3}`, `target "refuse-me": maxGrypeOnlyApp key "rpm" is a type an image scan inventories`},
		{"alpm is an OS type too", `{"dart-pub": 1, "alpm": 1}`, `target "refuse-me": maxGrypeOnlyApp key "alpm" is a type an image scan inventories`},
		{"bitnami is inventoried (D99)", `{"bitnami": 5, "dart-pub": 1}`, `target "refuse-me": maxGrypeOnlyApp key "bitnami" is a type an image scan inventories`},
		// D160: the image probes read the global npm tree and the Go binaries in
		// the bin directories, so a grype-only tuple of either type is a
		// data-source divergence now, and a ceiling on it would never be judged.
		{"npm is inventoried (D160)", `{"npm": 82}`, `target "refuse-me": maxGrypeOnlyApp key "npm" is a type an image scan inventories`},
		{"go-module is inventoried (D160)", `{"go-module": 92}`, `target "refuse-me": maxGrypeOnlyApp key "go-module" is a type an image scan inventories`},
		{"gem is inventoried (D187)", `{"gem": 1}`, `target "refuse-me": maxGrypeOnlyApp key "gem" is a type an image scan inventories`},
		{"php-composer is inventoried (D187)", `{"php-composer": 1}`, `target "refuse-me": maxGrypeOnlyApp key "php-composer" is a type an image scan inventories`},
		{"dotnet is inventoried (D187)", `{"dotnet": 1}`, `target "refuse-me": maxGrypeOnlyApp key "dotnet" is a type an image scan inventories`},
		{"java-archive is inventoried (D193)", `{"java-archive": 1}`, `target "refuse-me": maxGrypeOnlyApp key "java-archive" is a type an image scan inventories`},
		{"negative value", `{"dart-pub": -1}`, `target "refuse-me": maxGrypeOnlyApp.dart-pub is negative (-1)`},
		{"empty key", `{"": 1}`, `target "refuse-me": maxGrypeOnlyApp has an empty type key`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := writeFile(t, `[{"name": "fine", "ref": "example.com/a@sha256:aaa"},
				{"name": "refuse-me", "ref": "example.com/x@sha256:aaa", "maxGrypeOnlyApp": `+c.body+`}]`)
			_, err := loadTargets(path)
			if err == nil {
				t.Fatal("loadTargets: want an error, got nil")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %q, want it to contain %q", err, c.want)
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("err = %q, want it to name the file %s", err, path)
			}
		})
	}
}
