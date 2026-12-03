package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// prefixed writes a zip with entries, behind a shell launch script.
func prefixed(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	writeZip(t, path, entries)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte("#!/bin/bash\nexec java -jar \"$0\"\n"), data...), 0o755); err != nil {
		t.Fatal(err)
	}
}

// QA 2026-12-03 L6: the structural test a prefixed archive takes, branch by
// branch.
func TestClassify_APrefixedJavaArchive(t *testing.T) {
	dir := t.TempDir()
	jarEntries := map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"}

	for _, name := range []string{"app.jar", "app.WAR", "plugin.hpi"} {
		p := filepath.Join(dir, name)
		prefixed(t, p, jarEntries)
		if got, _, err := Classify(p); err != nil || got != TargetJar {
			t.Errorf("Classify(prefixed %s) = %v, %v; want jar", name, got, err)
		}
	}

	notJar := func(t *testing.T, p string) {
		t.Helper()
		if got, _, err := Classify(p); err == nil || !strings.Contains(err.Error(), "and not a jar") {
			t.Errorf("Classify(%s) = %v, %v; want the input error", filepath.Base(p), got, err)
		}
	}
	t.Run("a prefixed zip without META-INF is not a jar", func(t *testing.T) {
		p := filepath.Join(dir, "bundle.jar")
		prefixed(t, p, map[string]string{"readme.txt": "x"})
		notJar(t, p)
	})
	t.Run("a prefixed jar without a Java archive name is not sniffed", func(t *testing.T) {
		p := filepath.Join(dir, "app.bin")
		prefixed(t, p, jarEntries)
		notJar(t, p)
	})
	t.Run("plain text named .jar", func(t *testing.T) {
		p := filepath.Join(dir, "notes.jar")
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho hi\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		notJar(t, p)
	})
	t.Run("past the limit is the limit's error", func(t *testing.T) {
		p := filepath.Join(dir, "big.jar")
		prefixed(t, p, jarEntries)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		lowerLimit(t, &MaxFileBytes, info.Size()-1)
		_, _, err = Classify(p)
		if want := FileLimitError(p).Error(); err == nil || err.Error() != want {
			t.Errorf("err = %v, want %q", err, want)
		}
	})
}
