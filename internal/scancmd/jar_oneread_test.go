package scancmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/jar"
)

// The D196 follow-up, a jar target. target.sha256 is the hash jar's one read
// took, not a read of its own before the parse: served a read whose hash is
// not the file's, the sidecar carries the read's.
func TestRun_D196_AJarTargetsHashIsTheParsedReadsOwn(t *testing.T) {
	dir := t.TempDir()
	db := provDB(t, dir)
	jarPath := writeJarFixture(t, "app.jar", "org.example", "app", "1.0.0")
	prev := readJarTarget
	readJarTarget = func(p string, _ ...string) (jar.Archive, error) {
		a, err := prev(p)
		a.SHA256 = strings.Repeat("ab", 32)
		return a, err
	}
	t.Cleanup(func() { readJarTarget = prev })
	side := filepath.Join(dir, "prov.json")
	// The fixture database covers no Maven package, so the run itself ends 2
	// on "none could be evaluated"; what is held is that the jar was read.
	if _, stderr, _ := provRun(t, db, jarPath, Options{ProvenanceFile: side}); !strings.Contains(stderr, "none of the 1 component(s)") {
		t.Fatalf("the jar was not read as one component:\n%s", stderr)
	}
	if got := at(t, readSidecar(t, side), "provenance", "target", "sha256"); got != strings.Repeat("ab", 32) {
		t.Errorf("target.sha256 = %v, want the read's own hash", got)
	}
}

// A jar target that changed while it was read, or whose list is not its
// count, is exit 2 with the cause on stderr. A changed file's sidecar carries
// no hash -- it would name one of two files -- while a refused one still
// carries the file's, as before.
func TestRun_D196_AJarTargetThatChangedOrDisagreesIsExit2(t *testing.T) {
	jarPath := writeJarFixture(t, "app.jar", "org.example", "app", "1.0.0")
	data, err := os.ReadFile(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	for _, tc := range []struct {
		name     string
		read     func(string, ...string) (jar.Archive, error)
		stderr   string
		wantHash any
	}{
		{"changed", func(p string, _ ...string) (jar.Archive, error) { return jar.Archive{}, &jar.ChangedError{Path: p} },
			"changed while it was being read", nil},
		{"list is not the count", func(string, ...string) (jar.Archive, error) {
			return jar.Archive{Stats: cyclonedx.Stats{Components: 1, SkippedNoVersion: 1}, SHA256: "aa"}, nil
		}, jarPath + ": 1 unit(s) counted as unidentified", hex.EncodeToString(sum[:])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			db := provDB(t, dir)
			prev := readJarTarget
			readJarTarget = tc.read
			t.Cleanup(func() { readJarTarget = prev })
			side := filepath.Join(dir, "prov.json")
			_, stderr, code := provRun(t, db, jarPath, Options{ProvenanceFile: side})
			if code != 2 || !strings.Contains(stderr, tc.stderr) {
				t.Fatalf("exit %d, stderr %q; want 2 naming %q", code, stderr, tc.stderr)
			}
			if got := at(t, readSidecar(t, side), "provenance", "target", "sha256"); got != tc.wantHash {
				t.Errorf("target.sha256 = %v, want %v", got, tc.wantHash)
			}
		})
	}
}
