package main

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// QA 2026-12-02 B4. The parse-time refusal compared spellings, so a relative
// target with its own absolute path as --provenance -- or any other path to
// the same file -- scanned, exited 0, and replaced the SBOM with the sidecar.
// Every spelling of the scan's own input is refused before anything is
// written, and the input's bytes survive.
func TestRun_ProvenanceNamingTheTargetByAnotherPathIsRefused(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ASSAY_DB_DIR", dir)
	buildRunSeamFixture(t, dir)
	sbom := provSBOMFile(t)
	want, err := os.ReadFile(sbom)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(sbom))
	hardlink := filepath.Join(filepath.Dir(sbom), "hard.json")
	if err := os.Link(sbom, hardlink); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	vex := filepath.Join(filepath.Dir(sbom), "v.openvex.json")
	if err := os.WriteFile(vex, []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wantVEX, _ := os.ReadFile(vex)
	cases := []struct {
		label string
		args  []string
		file  string
		keep  []byte
	}{
		{"relative target, absolute sidecar", []string{"scan", "s.cdx.json", "--provenance", sbom}, sbom, want},
		{"absolute target, relative sidecar", []string{"scan", sbom, "--provenance", "s.cdx.json"}, sbom, want},
		{"prefixed target", []string{"scan", "sbom:s.cdx.json", "--provenance", sbom}, sbom, want},
		{"hardlink to the target", []string{"scan", "s.cdx.json", "--provenance", "hard.json"}, sbom, want},
		{"a --vex document", []string{"scan", "s.cdx.json", "--vex", vex, "--provenance", "./v.openvex.json"}, vex, wantVEX},
	}
	if link := filepath.Join(filepath.Dir(sbom), "soft.json"); os.Symlink(sbom, link) == nil {
		cases = append(cases, struct {
			label string
			args  []string
			file  string
			keep  []byte
		}{"symlink to the target", []string{"scan", "s.cdx.json", "--provenance", "soft.json"}, sbom, want})
	} else {
		// Windows without Developer Mode cannot create one; the hardlink
		// row above holds the same SameFile comparison there.
		t.Log("symlink row not run: this account cannot create symlinks")
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		code := run(tc.args, &stdout, &stderr)
		got, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		if code != exitError || !strings.Contains(stderr.String(), "is the same file as") {
			t.Errorf("%s: run = %d, want %d with a refusal\nstderr: %s", tc.label, code, exitError, stderr.String())
		}
		if sha256.Sum256(got) != sha256.Sum256(tc.keep) {
			t.Errorf("%s: the input was overwritten:\n%s", tc.label, got)
		}
		if stdout.Len() != 0 {
			t.Errorf("%s: the scan ran before the refusal:\n%s", tc.label, stdout.String())
		}
	}

	// The normal control: a separate sidecar is written, the SBOM is kept.
	side := filepath.Join(filepath.Dir(sbom), "s.prov.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "s.cdx.json", "--output", "json", "--provenance", side}, &stdout, &stderr); code != exitOK {
		t.Fatalf("separate sidecar: run = %d, want %d\nstderr: %s", code, exitOK, stderr.String())
	}
	if got, _ := os.ReadFile(sbom); !bytes.Equal(got, want) {
		t.Error("separate sidecar: the SBOM changed")
	}
	if b, err := os.ReadFile(side); err != nil || !bytes.Contains(b, []byte(`"exitCode": 0`)) {
		t.Errorf("separate sidecar not written: %v\n%s", err, b)
	}
}
