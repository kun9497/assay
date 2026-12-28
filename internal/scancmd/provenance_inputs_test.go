package scancmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
)

const inputsLock = `{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.15"}}}`

func put(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func slurp(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// keepsItsBytes runs a scan whose sidecar path is a file the scan reads and
// wants a refusal that leaves the file as it was.
func keepsItsBytes(t *testing.T, db, target, input, side string, opts Options) {
	t.Helper()
	before := slurp(t, input)
	opts.ProvenanceFile = side
	_, stderr, code := provRun(t, db, target, opts)
	if after := slurp(t, input); after != before {
		t.Errorf("the input was overwritten: %.60q", after)
	}
	if code != 2 || !strings.Contains(stderr, "would overwrite it") {
		t.Errorf("exit %d, want 2 and the reason\n%s", code, stderr)
	}
}

// Crosscheck of 2026-12-28, item 19: --provenance named a lockfile inside a
// scanned directory and the sidecar replaced it, on a finished scan and on
// one that failed at once.
func TestRun_ProvenanceKeepsTheFilesOfADirectory(t *testing.T) {
	tree := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "proj")
		put(t, filepath.Join(dir, "package-lock.json"), inputsLock)
		put(t, filepath.Join(dir, "package.json"), `{"workspaces":["sub"]}`)
		put(t, filepath.Join(dir, "sub", "requirements.txt"), "django==3.2.12\n")
		put(t, filepath.Join(dir, "alone", "package.json"), "{}")
		put(t, filepath.Join(dir, "pom.xml"), "<project/>")
		return dir
	}
	db := provDB(t, t.TempDir())
	for _, in := range []string{"package-lock.json", "package.json", "sub/requirements.txt", "alone/package.json", "pom.xml"} {
		t.Run(in, func(t *testing.T) {
			dir := tree(t)
			p := filepath.Join(dir, filepath.FromSlash(in))
			keepsItsBytes(t, db, "dir:"+dir, p, p, Options{})
			keepsItsBytes(t, db, dir, p, p, Options{})
		})
	}
	t.Run("an early failure", func(t *testing.T) {
		dir := tree(t)
		p := filepath.Join(dir, "package-lock.json")
		keepsItsBytes(t, db, "dir:"+dir, p, p, Options{VEXFiles: []string{filepath.Join(dir, "absent.json")}})
		keepsItsBytes(t, filepath.Join(dir, "no.db"), "dir:"+dir, p, p, Options{})
	})
	// What the walk passes over is the project's all the same.
	for _, in := range []string{"node_modules/x/package-lock.json", "go.sum", "go.work", "pnpm-workspace.yaml",
		".assay.yaml", "src/main.go", "a/b/c/d/e/f/g/h/package-lock.json", "data.json"} {
		t.Run("not read: "+in, func(t *testing.T) {
			dir := tree(t)
			p := put(t, filepath.Join(dir, filepath.FromSlash(in)), `{"schemaVersion":2,"run":{}}`)
			keepsItsBytes(t, db, "dir:"+dir, p, p, Options{})
			keepsItsBytes(t, db, "dir:"+dir, p, p, Options{VEXFiles: []string{filepath.Join(dir, "absent.json")}})
		})
	}
	t.Run("not read: this scan's own report", func(t *testing.T) {
		dir := tree(t)
		out, _, _ := provRun(t, db, "dir:"+dir, Options{Output: "json"})
		p := put(t, filepath.Join(dir, "report.json"), out)
		keepsItsBytes(t, db, "dir:"+dir, p, p, Options{})
	})
	t.Run("not read: another tool's record", func(t *testing.T) {
		dir := tree(t)
		p := put(t, filepath.Join(dir, "build.json"),
			`{"schemaVersion":1,"provenance":{"tool":{"name":"make"}},"run":{"startedAt":"a","finishedAt":"b"}}`)
		keepsItsBytes(t, db, "dir:"+dir, p, p, Options{})
	})
	t.Run("not read: a link to a file elsewhere", func(t *testing.T) {
		dir := tree(t)
		real, link := put(t, filepath.Join(t.TempDir(), "shared.yaml"), "ignore: []\n"), filepath.Join(dir, ".assay.yaml")
		if err := os.Symlink(real, link); err != nil {
			t.Skipf("no symbolic links here: %v", err)
		}
		keepsItsBytes(t, db, "dir:"+dir, real, link, Options{})
	})
	t.Run("not read: a link elsewhere", func(t *testing.T) {
		dir := tree(t)
		p, link := put(t, filepath.Join(dir, "go.sum"), "x"), filepath.Join(t.TempDir(), "out.json")
		if err := os.Symlink(p, link); err != nil {
			t.Skipf("no symbolic links here: %v", err)
		}
		keepsItsBytes(t, db, "dir:"+dir, p, link, Options{})
	})
	t.Run("a relative spelling", func(t *testing.T) {
		dir := tree(t)
		t.Chdir(filepath.Join(dir, "sub"))
		keepsItsBytes(t, db, "dir:..", filepath.Join(dir, "package-lock.json"), filepath.Join("..", "package-lock.json"), Options{})
	})
	t.Run("a directory that does not list", func(t *testing.T) {
		dir := tree(t)
		p := filepath.Join(dir, "sub", "requirements.txt")
		before := slurp(t, p)
		t.Run("scan", func(t *testing.T) {
			makeUnreadable(t, filepath.Join(dir, "sub"))
			// Whether the file can be written there differs by system; that a
			// written one is refused for the right reason is what can be told.
			_, stderr, code := provRun(t, db, "dir:"+dir, Options{ProvenanceFile: p})
			if _, err := os.Stat(p); code != 2 || err == nil && !strings.Contains(stderr, "would overwrite it") {
				t.Errorf("exit %d, want 2 and the reason\n%s", code, stderr)
			}
		})
		if after := slurp(t, p); after != before {
			t.Errorf("the input was overwritten: %.60q", after)
		}
	})
	t.Run("a hardlink elsewhere", func(t *testing.T) {
		dir := tree(t)
		p, other := filepath.Join(dir, "package-lock.json"), filepath.Join(t.TempDir(), "out.json")
		if err := os.Link(p, other); err != nil {
			t.Skipf("no hardlinks here: %v", err)
		}
		keepsItsBytes(t, db, "dir:"+dir, p, other, Options{})
	})
	t.Run("a symbolic link elsewhere", func(t *testing.T) {
		dir := tree(t)
		p, other := filepath.Join(dir, "package-lock.json"), filepath.Join(t.TempDir(), "out.json")
		if err := os.Symlink(p, other); err != nil {
			t.Skipf("no symbolic links here: %v", err)
		}
		keepsItsBytes(t, db, "dir:"+dir, p, other, Options{})
	})
	t.Run("a manifest that is a link out of the tree", func(t *testing.T) {
		dir := tree(t)
		real := put(t, filepath.Join(t.TempDir(), "shared.lock"), "")
		if err := os.Symlink(real, filepath.Join(dir, "poetry.lock")); err != nil {
			t.Skipf("no symbolic links here: %v", err)
		}
		keepsItsBytes(t, db, "dir:"+dir, real, real, Options{})
	})
}

// The same for an OCI layout: its index, its marker and every blob.
func TestRun_ProvenanceKeepsTheFilesOfALayout(t *testing.T) {
	db := provDB(t, t.TempDir())
	target := writeLayout(t, []v1.Image{empty.Image}, []string{"linux/amd64"})
	dir := strings.TrimPrefix(target, "oci-dir:")
	blobs, err := filepath.Glob(filepath.Join(dir, "blobs", "*", "*"))
	if err != nil || len(blobs) == 0 {
		t.Fatalf("no blobs in the layout: %v", err)
	}
	for _, p := range append([]string{filepath.Join(dir, "index.json"), filepath.Join(dir, "oci-layout")}, blobs...) {
		keepsItsBytes(t, db, target, p, p, Options{})
	}
	beside := put(t, filepath.Join(dir, "notes", "manifest.json"), "{}")
	keepsItsBytes(t, db, target, beside, beside, Options{})
	p := filepath.Join(dir, "index.json")
	keepsItsBytes(t, db, target+"@latest", p, p, Options{})
	other := filepath.Join(t.TempDir(), "out.json")
	if err := os.Link(blobs[0], other); err == nil {
		keepsItsBytes(t, db, target, blobs[0], other, Options{})
	}
}

// Every other file a scan reads, the database among them.
func TestRun_ProvenanceKeepsTheOtherInputs(t *testing.T) {
	dir := t.TempDir()
	db := provDB(t, dir)
	sbom := filepath.Join(dir, "s.cdx.json")
	provSBOM(t, sbom, "1.0.0")
	vex := filepath.Join(dir, "vex.json")
	provVEX(t, vex, "https://example.test/vex", false)
	config := put(t, filepath.Join(dir, "config.yaml"), "ignore: []\n")
	for name, tc := range map[string]struct {
		input string
		opts  Options
	}{
		"the target":   {sbom, Options{}},
		"a document":   {vex, Options{VEXFiles: []string{vex}}},
		"the config":   {config, Options{IgnoreFile: config}},
		"the database": {db, Options{}},
	} {
		t.Run(name, func(t *testing.T) { keepsItsBytes(t, db, sbom, tc.input, tc.input, tc.opts) })
	}
}

// Refuse ends a scan that never started, and wrote its record over the
// input all the same.
func TestRefuse_ProvenanceKeepsTheInput(t *testing.T) {
	dir := t.TempDir()
	p := put(t, filepath.Join(dir, "package-lock.json"), inputsLock)
	var errOut bytes.Buffer
	if code := Refuse("dir:"+dir, Options{ProvenanceFile: p}, errors.New("locate database: no home"), &errOut); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if slurp(t, p) != inputsLock {
		t.Error("the input was overwritten")
	}
	if s := errOut.String(); !strings.Contains(s, "no home") || !strings.Contains(s, "would overwrite it") {
		t.Errorf("stderr = %q, want the cause and why no record was written", s)
	}
}

// What is no input is written as before: a new file, inside the scanned tree
// or out of it, an earlier record in either place, and a file elsewhere the
// scan does not read.
func TestRun_ProvenanceStillWritesBesideTheInputs(t *testing.T) {
	db := provDB(t, t.TempDir())
	dir := filepath.Join(t.TempDir(), "proj")
	lock := put(t, filepath.Join(dir, "package-lock.json"), inputsLock)
	layoutTarget := writeLayout(t, []v1.Image{empty.Image}, []string{"linux/amd64"})
	for _, tc := range []struct{ target, side string }{
		{"dir:" + dir, filepath.Join(dir, "report.side.json")},
		{"dir:" + dir, filepath.Join(t.TempDir(), "side.json")},
		{"dir:" + dir, put(t, filepath.Join(t.TempDir(), "notes.txt"), "text")},
		// A record of the first version, which had no reportSchemaVersion.
		{"dir:" + dir, put(t, filepath.Join(dir, "sub", "old.json"),
			`{"schemaVersion":1,"provenance":{"tool":{"name":"assay"}},"run":{"startedAt":"a","finishedAt":"b"}}`)},
		{layoutTarget, filepath.Join(strings.TrimPrefix(layoutTarget, "oci-dir:"), "report.side.json")},
	} {
		_, _, want := provRun(t, db, tc.target, Options{})
		for range 2 { // the second replaces the first one's record
			_, stderr, code := provRun(t, db, tc.target, Options{ProvenanceFile: tc.side})
			if code != want || strings.Contains(stderr, "would overwrite") {
				t.Errorf("%s: exit %d, want %d\n%s", tc.side, code, want, stderr)
			}
			if at(t, readSidecar(t, tc.side), "run", "exitCode") != float64(want) {
				t.Errorf("%s holds no record of the run", tc.side)
			}
		}
	}
	if slurp(t, lock) != inputsLock {
		t.Error("the lockfile changed")
	}
}
