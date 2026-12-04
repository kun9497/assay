package scancmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// storedJar builds a jar whose last entry is a nested jar written STORED, the
// way Spring Boot packs BOOT-INF/lib: the nested jar's own end-of-central-
// directory record then lies intact inside the outer file. It returns the
// archive and the offset at which the nested jar's bytes end.
func storedJar(t *testing.T) ([]byte, int) {
	t.Helper()
	var inner bytes.Buffer
	iz := zip.NewWriter(&inner)
	w, err := iz.Create("META-INF/maven/com.example.inner/inner-lib/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("groupId=com.example.inner\nartifactId=inner-lib\nversion=1.0.0\n")); err != nil {
		t.Fatal(err)
	}
	if err := iz.Close(); err != nil {
		t.Fatal(err)
	}

	var outer bytes.Buffer
	oz := zip.NewWriter(&outer)
	w, err = oz.Create("META-INF/maven/com.example.outer/outer-app/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("groupId=com.example.outer\nartifactId=outer-app\nversion=1.0.0\n")); err != nil {
		t.Fatal(err)
	}
	w, err = oz.CreateHeader(&zip.FileHeader{Name: "BOOT-INF/lib/inner-lib-1.0.0.jar", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(inner.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := oz.Close(); err != nil {
		t.Fatal(err)
	}
	// Located by content rather than computed from header sizes: a stored
	// entry archive/zip writes is followed by a data descriptor, and the
	// nested jar's own bytes end before it.
	data := outer.Bytes()
	at := bytes.Index(data, inner.Bytes())
	if at < 0 {
		t.Fatal("nested jar bytes not found in the outer archive")
	}
	return data, at + inner.Len()
}

func scanSummary(t *testing.T, stdout []byte) (components int) {
	t.Helper()
	var doc struct {
		Summary struct {
			Components int `json:"components"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(stdout, &doc); err != nil {
		t.Fatalf("decode report: %v\n%s", err, stdout)
	}
	return doc.Summary.Components
}

// QA 2026-12-04 L6: a jar cut short is an input error, exit 2, by bare path
// and by jar:, with or without a launch script in front. Before, archive/zip
// found the stored nested jar's end record in the last 64 KiB and opened the
// file AS that nested jar: one component, the application around it missing,
// exit 0 -- for the plain jar since D70, and for the self-launching one since
// #409 classified it by structure.
func TestRun_ADamagedJarIsAnInputErrorNotItsNestedJar(t *testing.T) {
	const innerName = "com.example.inner:inner-lib"
	db := buildMavenDB(t, innerName)
	whole, nestedEnd := storedJar(t)
	dir := t.TempDir()

	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	prefix := []byte(launchScript)
	withScript := append(append([]byte{}, prefix...), whole...)

	// The controls: whole, both shapes, both spellings -- both components.
	for _, p := range []string{write("plain.jar", whole), write("self.jar", withScript)} {
		for _, target := range []string{p, "jar:" + p} {
			var out, errOut bytes.Buffer
			if code := Run(context.Background(), db, target, Options{Output: "json"}, &out, &errOut); code != 0 {
				t.Fatalf("Run(%s) = %d, want 0; stderr:\n%s", target, code, errOut.String())
			}
			if got := scanSummary(t, out.Bytes()); got != 2 {
				t.Errorf("Run(%s): components = %d, want 2 (outer and nested)", target, got)
			}
		}
	}

	cases := map[string][]byte{
		// The outer end record cut away; the nested one still in the tail.
		"plain-tail.jar": whole[:len(whole)-10],
		"self-tail.jar":  withScript[:len(withScript)-10],
		// Cut exactly where the stored nested jar ends: the file now ENDS in
		// a whole, valid zip -- the outer archive's entries ahead of it.
		"plain-nested-end.jar": whole[:nestedEnd],
		"self-nested-end.jar":  withScript[:len(prefix)+nestedEnd],
	}
	for name, data := range cases {
		p := write(name, data)
		for _, target := range []string{p, "jar:" + p} {
			var out, errOut bytes.Buffer
			if code := Run(context.Background(), db, target, Options{Output: "json"}, &out, &errOut); code != 2 {
				t.Errorf("Run(%s) = %d, want 2; stdout:\n%s", target, code, out.String())
			}
			if !strings.Contains(errOut.String(), "damaged") {
				t.Errorf("Run(%s): stderr does not say the archive is damaged:\n%s", target, errOut.String())
			}
			if strings.Contains(out.String(), innerName) {
				t.Errorf("Run(%s): reported the nested jar as the target:\n%s", target, out.String())
			}
		}
	}
}
