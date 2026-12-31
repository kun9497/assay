package scancmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type unidDoc struct {
	SchemaVersion        int `json:"schemaVersion"`
	UnidentifiedArchives []struct {
		Path        string `json:"path"`
		Entry       string `json:"entry"`
		Reason      string `json:"reason"`
		Detail      string `json:"detail"`
		LayerDigest string `json:"layerDigest"`
	} `json:"unidentifiedArchives"`
	Unread  []struct{ Path string } `json:"unread"`
	Skipped []json.RawMessage       `json:"skipped"`
	Summary struct {
		NotEvaluated     int `json:"notEvaluated"`
		TargetIncomplete int `json:"targetIncomplete"`
		Components       int `json:"components"`
	} `json:"summary"`
	InventoryScope struct {
		ApplicationScope []struct {
			Ecosystem    string `json:"ecosystem"`
			Unidentified *int   `json:"unidentified"`
		} `json:"applicationScope"`
	} `json:"inventoryScope"`
}

func (d unidDoc) keys() []string {
	out := []string{}
	for _, u := range d.UnidentifiedArchives {
		out = append(out, u.Path+" | "+u.Entry+" | "+u.Reason)
	}
	return out
}

// D196, the caller's test for an image. Every archive or entry the scan
// counted as not evaluated for want of a Maven identity is named in
// unidentifiedArchives[], with the archive, the entry inside it, the reason
// and the layer; the count, the summary and the exit codes are what they
// were. An archive that could not be READ is in unread[] and not here, and
// one an OS package owns is in neither.
func TestRun_D196_UnidentifiedArchivesAreNamed(t *testing.T) {
	plain := jarWith(t, "", "", "", map[string][]byte{"a/B.class": []byte("bytecode")})
	half := jarOf(t, map[string][]byte{"META-INF/maven/g/a/pom.properties": []byte("groupId=g\nartifactId=a\n")})
	app := jarWith(t, "com.example", "app", "1.0.0", map[string][]byte{
		"BOOT-INF/lib/plain.jar":  plain,
		"BOOT-INF/lib/broken.jar": []byte("not a zip"),
	})
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	diffs := writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{
		{name: "app/app.jar", body: app},
		{name: "opt/lib/plain.jar", body: plain},
		{name: "opt/lib/half.jar", body: half},
		{name: "opt/lib/script.jar", body: []byte("#!/bin/sh\n")},
	})
	want := []string{
		"app/app.jar | BOOT-INF/lib/broken.jar | nested-archive-unreadable",
		"app/app.jar | BOOT-INF/lib/plain.jar | no-pom-properties",
		"opt/lib/half.jar | META-INF/maven/g/a/pom.properties | pom-properties-incomplete",
		"opt/lib/plain.jar |  | no-pom-properties",
	}
	var base []byte
	for _, opts := range []Options{
		{Output: "json"},
		{Output: "json", ListPackages: true},
		{Output: "json", FailOnIncomplete: true},
		{Output: "json", FailOnIncompleteTarget: true},
	} {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, opts, &out, &errOut)
		wantCode := 0
		if opts.FailOnIncomplete || opts.FailOnIncompleteTarget {
			wantCode = 2
		}
		if code != wantCode {
			t.Errorf("%+v: exit %d, want %d\n%s", opts, code, wantCode, errOut.String())
		}
		var doc unidDoc
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if got := doc.keys(); !reflect.DeepEqual(got, want) {
			t.Errorf("%+v: unidentifiedArchives =\n  %s\nwant\n  %s", opts, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
		for _, u := range doc.UnidentifiedArchives {
			if u.LayerDigest != diffs[1] {
				t.Errorf("%s: layer %q, want the second layer's %q", u.Path, u.LayerDigest, diffs[1])
			}
		}
		// The list is the count, said again by name: nothing is counted
		// twice and nothing it names is a skipped package or an unread file.
		n := -1
		for _, a := range doc.InventoryScope.ApplicationScope {
			if a.Ecosystem == "Maven" && a.Unidentified != nil {
				n = *a.Unidentified
			}
		}
		if n != len(want) || doc.Summary.NotEvaluated != len(want) || len(doc.Skipped) != 0 {
			t.Errorf("%+v: Maven unidentified %d, notEvaluated %d, skipped %d; want %d, %d, 0", opts, n, doc.Summary.NotEvaluated, len(doc.Skipped), len(want), len(want))
		}
		if len(doc.Unread) != 1 || doc.Unread[0].Path != "opt/lib/script.jar" {
			t.Errorf("%+v: unread = %+v, want the archive that could not be read, and only it", opts, doc.Unread)
		}
		// --list-all-pkgs and the gates change nothing of it.
		u, _ := json.Marshal(doc.UnidentifiedArchives)
		if base == nil {
			base = u
		} else if !bytes.Equal(base, u) {
			t.Errorf("%+v: the list differs from the plain scan's", opts)
		}
	}

	// The table names them where it gave the count.
	var out, errOut bytes.Buffer
	Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{}, &out, &errOut)
	for _, line := range []string{
		"Java archives or entries with no Maven identity (4), compared with no advisory:\n",
		"  app/app.jar!BOOT-INF/lib/plain.jar: no pom.properties, so the archive does not say which Maven package it is\n",
		"  app/app.jar!BOOT-INF/lib/broken.jar: a nested archive that could not be read\n",
		"  opt/lib/half.jar!META-INF/maven/g/a/pom.properties: its pom.properties lacks groupId, artifactId or version\n",
		"  opt/lib/plain.jar: no pom.properties, so the archive does not say which Maven package it is\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("table lacks %q:\n%s", line, out.String())
		}
	}
	// And SARIF, in the result that carried the count.
	out.Reset()
	Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{Output: "sarif"}, &out, &errOut)
	if !strings.Contains(out.String(), `opt/lib/plain.jar: no pom.properties`) || !strings.Contains(out.String(), `app/app.jar!BOOT-INF/lib/plain.jar: no pom.properties`) {
		t.Errorf("SARIF does not name the archives:\n%s", out.String())
	}
}

// A directory and a single jar name theirs the same way: the list is not the
// image scan's alone. A directory's paths are relative to it.
func TestRun_D196_ADirectoryAndAJarNameTheirsToo(t *testing.T) {
	plain := jarWith(t, "", "", "", map[string][]byte{"a/B.class": []byte("bytecode")})
	app := jarWith(t, "com.example", "app", "1.0.0", map[string][]byte{"BOOT-INF/lib/plain.jar": plain})
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "service", "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"service/app.jar": app, "service/lib/plain.jar": plain} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	jarPath := filepath.Join(dir, "service", "app.jar")
	for target, want := range map[string][]string{
		"dir:" + dir: {
			"service/app.jar | BOOT-INF/lib/plain.jar | no-pom-properties",
			"service/lib/plain.jar |  | no-pom-properties",
		},
		jarPath: {jarPath + " | BOOT-INF/lib/plain.jar | no-pom-properties"},
	} {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), d193DB(t), target, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut)
		var doc unidDoc
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: %v\n%s", target, err, errOut.String())
		}
		if got := doc.keys(); code != 2 || !reflect.DeepEqual(got, want) || doc.Summary.NotEvaluated != len(want) {
			t.Errorf("%s: exit %d, notEvaluated %d, unidentifiedArchives %v; want 2, %d, %v", target, code, doc.Summary.NotEvaluated, got, len(want), want)
		}
		for _, u := range doc.UnidentifiedArchives {
			if u.LayerDigest != "" {
				t.Errorf("%s: a layer digest outside an image scan: %q", target, u.LayerDigest)
			}
		}
	}
	// A target with nothing unidentified carries the key, empty.
	var out, errOut bytes.Buffer
	clean := filepath.Join(t.TempDir(), "clean.jar")
	if err := os.WriteFile(clean, jarWith(t, "com.example", "app", "1.0.0", nil), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := Run(context.Background(), d193DB(t), clean, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 0 {
		t.Errorf("a named archive: exit %d\n%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"unidentifiedArchives": []`) {
		t.Errorf("the empty list is not in the document:\n%s", out.String())
	}
}

// What the list leaves out and how it is ordered (branch review). An archive
// an OS package installed is the OS inventory's, counted in osOwned and
// named nowhere else. And the entries of one archive are listed in the
// report's order, not in the order the archive's writer stored them.
func TestRun_D196_OSOwnedIsLeftOutAndEntriesAreSorted(t *testing.T) {
	plain := jarWith(t, "", "", "", map[string][]byte{"a/B.class": []byte("bytecode")})
	// z before a, as a build tool may write them.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"lib/z.jar", "lib/a.jar"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(plain)
	}
	w, _ := zw.Create("META-INF/maven/g/app/pom.properties")
	w.Write([]byte("groupId=g\nartifactId=app\nversion=1\n"))
	zw.Close()

	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:java-common\nV:1-r0\nA:x86_64\no:java-common\nF:usr/share/java\nR:owned.jar\n\n"
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: "usr/share/java/owned.jar", body: plain},
		{name: "app/app.jar", body: buf.Bytes()},
	})
	var out, errOut bytes.Buffer
	Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut)
	var doc unidDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	want := []string{"app/app.jar | lib/a.jar | no-pom-properties", "app/app.jar | lib/z.jar | no-pom-properties"}
	if got := doc.keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("unidentifiedArchives = %v, want %v: sorted, and without the archive java-common owns\n%s", got, want, errOut.String())
	}
}
