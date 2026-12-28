package scancmd

import (
	"os"
	"path/filepath"
	"testing"
)

// QA 2026-12-02 B4, the branches cmd/assay's run test does not reach: the
// ignore file (named and discovered), --config none, and a sidecar that
// already exists as some other file, which is overwritten as before.
func TestSidecarOverwritesInput_Inputs(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, f := range []string{"s.json", "rules.yaml", ".assay.yaml", "old.prov.json", "none"} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	abs := func(p string) string { return filepath.Join(dir, p) }
	for _, tc := range []struct {
		name   string
		target string
		opts   Options
		want   string
	}{
		{"no sidecar", "s.json", Options{}, ""},
		{"sidecar not yet written", "s.json", Options{ProvenanceFile: abs("new.json")}, ""},
		{"an existing, different sidecar", "s.json", Options{ProvenanceFile: abs("old.prov.json")}, ""},
		{"the target", "s.json", Options{ProvenanceFile: abs("s.json")}, "s.json"},
		{"file: target", "file:s.json", Options{ProvenanceFile: abs("s.json")}, "s.json"},
		{"docker-archive: target", "docker-archive:s.json", Options{ProvenanceFile: abs("s.json")}, "s.json"},
		{"named ignore file", "x", Options{ProvenanceFile: abs("rules.yaml"), IgnoreFile: "rules.yaml"}, "rules.yaml"},
		{"discovered ignore file", "x", Options{ProvenanceFile: abs(".assay.yaml")}, ".assay.yaml"},
		{"--config none reads no ignore file", "x", Options{ProvenanceFile: abs(".assay.yaml"), IgnoreFile: IgnoreNone}, ""},
		{"a sidecar named none under --config none", "x", Options{ProvenanceFile: abs("none"), IgnoreFile: IgnoreNone}, ""},
		{"a --vex document", "x", Options{ProvenanceFile: abs("rules.yaml"), IgnoreFile: IgnoreNone, VEXFiles: []string{"s.json", "rules.yaml"}}, "rules.yaml"},
	} {
		if got := sidecarOverwritesInput("", tc.target, tc.opts); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
