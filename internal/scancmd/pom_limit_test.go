package scancmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source"
)

// Crosscheck of 2026-12-28, B9. A pom.properties is a few lines, and was
// held to the 512 MiB any file is: 48 MiB of one took 0.9 GB to parse. The
// limit is 1 MiB for each and 64 MiB for a scan's together, spelled out here
// and not taken from the code, so that a change of either is seen.
const (
	pomLimit     = 1 << 20
	pomScanLimit = 64 << 20

	overOne = "it holds more than 1048576 bytes, the limit on one pom.properties"
	overAll = "it would take the pom.properties this scan reads past 67108864 bytes, the limit on all of them together"
)

// pomOf is an identity padded to n bytes by a comment line, which changes
// nothing of what it states.
func pomOf(artifact, version string, n int) (string, []byte) {
	name, b := pomProps("org.example", artifact, version)
	b = append(b, "\n#"...)
	return name, append(b, bytes.Repeat([]byte("x"), n-len(b))...)
}

// sizedJar is a jar whose entries state their sizes in front of them, as
// most build tools write them; jarOf's state them behind.
func sizedJar(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, n := range sortedNames(entries) {
		b := entries[n]
		e, err := w.CreateRaw(&zip.FileHeader{Name: n, Method: zip.Store, CRC32: crc32.ChecksumIEEE(b),
			CompressedSize64: uint64(len(b)), UncompressedSize64: uint64(len(b))})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func scanPoms(t *testing.T, target string, opts Options) (int, unpackedDoc, string, uint64) {
	t.Helper()
	opts.Output, opts.ListPackages = "json", true
	var out, errOut bytes.Buffer
	var before, after runtime.MemStats
	db := d193DB(t)
	runtime.ReadMemStats(&before)
	code := Run(context.Background(), db, target, opts, &out, &errOut)
	runtime.ReadMemStats(&after)
	var doc unpackedDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d, %v\n%s", code, err, errOut.String())
	}
	return code, doc, errOut.String(), after.TotalAlloc - before.TotalAlloc
}

// One byte under the limit and at it a pom.properties is read, and one byte
// past it is counted and named, wherever it stands: the application alone is
// not evaluated, and everything beside it is, the operating system's
// packages among it.
func TestRun_APomPropertiesPastItsLimitIsNotEvaluated(t *testing.T) {
	sizes := []struct {
		artifact string
		size     int
	}{{"under", pomLimit - 1}, {"at", pomLimit}, {"over", pomLimit + 1}}
	entries := map[string][]byte{}
	for _, s := range sizes {
		n, b := pomOf(s.artifact, "1", s.size)
		entries[n] = b
	}
	overAt, over := pomOf("over", "1", pomLimit+1)

	check := func(t *testing.T, target string, components int, wantPkgs, wantUnnamed []string) {
		t.Helper()
		code, doc, note, _ := scanPoms(t, target, Options{FailOnIncomplete: true})
		if got := doc.maven(); !reflect.DeepEqual(got, wantPkgs) {
			t.Errorf("packages = %v, want %v", got, wantPkgs)
		}
		if got := doc.keys(); !reflect.DeepEqual(got, wantUnnamed) {
			t.Errorf("unidentified = %v, want %v", got, wantUnnamed)
		}
		if code != 2 || doc.Summary.Components != components || doc.Summary.NotEvaluated != len(wantUnnamed) || len(doc.Unread) != 0 {
			t.Errorf("exit %d, summary %+v, unread %+v; want 2, %d components, %d not evaluated, none\n%s",
				code, doc.Summary, doc.Unread, components, len(wantUnnamed), note)
		}
		for _, u := range doc.UnidentifiedArchives {
			if u.Reason == "pom-properties-unreadable" && u.Detail != overOne {
				t.Errorf("%s: detail %q, want %q", u.Path, u.Detail, overOne)
			}
		}
		// The renderers for people say which limit, and what it is.
		for _, output := range []string{"", "sarif"} {
			if out, _, _ := provRun(t, d193DB(t), target, Options{Output: output}); !strings.Contains(out, "its pom.properties was not read: "+overOne) {
				t.Errorf("output %q does not say which limit is why:\n%s", output, out)
			}
		}
	}

	t.Run("plain files in an image", func(t *testing.T) {
		layer := []probeLayerEntry{{name: "store/blob", body: over}, {name: "linked/" + overAt, link: "store/blob", hard: true}}
		var pkgs []string
		for _, n := range sortedNames(entries) {
			layer = append(layer, probeLayerEntry{name: "srv/" + n, body: entries[n]})
			if n != overAt {
				pkgs = append(pkgs, "org.example/"+strings.Split(n, "/")[3]+"@1 @ srv/"+n)
			}
		}
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), layer)
		// busybox, the three and the hardlink.
		check(t, "docker-archive:"+tarPath, 5, pkgs, []string{
			"linked/" + overAt + " |  | pom-properties-unreadable", "srv/" + overAt + " |  | pom-properties-unreadable"})
	})
	for form, body := range map[string][]byte{"sizes behind": jarOf(t, entries), "sizes in front": sizedJar(t, entries)} {
		want := func(at string) ([]string, []string) {
			return []string{"org.example/at@1 @ " + at, "org.example/under@1 @ " + at}, []string{at + " | " + overAt + " | pom-properties-unreadable"}
		}
		t.Run("an archive in an image, "+form, func(t *testing.T) {
			tarPath := filepath.Join(t.TempDir(), "image.tar")
			writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: "srv/app.jar", body: body}})
			pkgs, unnamed := want("srv/app.jar")
			check(t, "docker-archive:"+tarPath, 4, pkgs, unnamed)
		})
		t.Run("a directory, "+form, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "app.jar"), body, 0o600); err != nil {
				t.Fatal(err)
			}
			pkgs, unnamed := want("app.jar")
			check(t, "dir:"+dir, 3, pkgs, unnamed)
			alone := filepath.Join(dir, "app.jar")
			pkgs, unnamed = want(alone)
			check(t, "jar:"+alone, 3, pkgs, unnamed)
		})
	}
	t.Run("an archive in an archive", func(t *testing.T) {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		outer := jarOf(t, map[string][]byte{"BOOT-INF/lib/inner.jar": sizedJar(t, entries)})
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: "srv/app.jar", body: outer}})
		const at = "srv/app.jar!BOOT-INF/lib/inner.jar"
		// The outer archive names nothing itself.
		check(t, "docker-archive:"+tarPath, 5, []string{"org.example/at@1 @ " + at, "org.example/under@1 @ " + at}, []string{
			"srv/app.jar |  | no-pom-properties", "srv/app.jar | BOOT-INF/lib/inner.jar!" + overAt + " | pom-properties-unreadable"})
	})
}

// One that is damaged, and not over a limit, says that and no limit.
func TestRun_ADamagedPomPropertiesSaysNoLimit(t *testing.T) {
	at, body := pomOf("bad", "1", 200)
	data := sizedJar(t, map[string][]byte{at: body})
	i := bytes.Index(data, []byte("artifactId=bad"))
	data[i+len("artifactId=")] ^= 1 // no longer what the checksum was taken of
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.jar"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: "srv/app.jar", body: data}})
	for _, target := range []string{"dir:" + dir, "jar:" + filepath.Join(dir, "app.jar"), "docker-archive:" + tarPath} {
		_, doc, _, _ := scanPoms(t, target, Options{})
		if us := doc.UnidentifiedArchives; len(us) != 1 || us[0].Reason != "pom-properties-unreadable" || us[0].Detail != "" {
			t.Errorf("%s: %+v, want one unreadable, with no limit", target, us)
		}
		if out, _, _ := provRun(t, d193DB(t), target, Options{}); !strings.Contains(out, "its pom.properties could not be read: it is damaged") || strings.Contains(out, "limit on") {
			t.Errorf("%s: the table does not say it is damaged:\n%s", target, out)
		}
	}
}

// The limit is applied before the read: a large one costs no memory, as a
// plain file, behind a hardlink, and in an archive whichever side its size is
// stated on.
func TestRun_ALargePomPropertiesIsNotReadIntoMemory(t *testing.T) {
	at, huge := pomOf("huge", "1", 48<<20)
	for name, layer := range map[string][]probeLayerEntry{
		"a plain file":     {{name: "srv/" + at, body: huge}},
		"a hardlink":       {{name: "store/blob", body: huge}, {name: "srv/" + at, link: "store/blob", hard: true}},
		"an archive":       {{name: "srv/app.jar", body: jarOf(t, map[string][]byte{at: huge})}},
		"an archive sized": {{name: "srv/app.jar", body: sizedJar(t, map[string][]byte{at: huge})}},
	} {
		t.Run(name, func(t *testing.T) {
			tarPath := filepath.Join(t.TempDir(), "image.tar")
			writeLayeredProbeImage(t, tarPath, alpineLayer(), layer)
			code, doc, note, spent := scanPoms(t, "docker-archive:"+tarPath, Options{FailOnIncomplete: true})
			if code != 2 || doc.Summary.Components != 2 || doc.Summary.NotEvaluated != 1 || len(doc.maven()) != 0 {
				t.Errorf("exit %d, summary %+v, packages %v; want 2, busybox evaluated, one not\n%s", code, doc.Summary, doc.maven(), note)
			}
			if spent > 32<<20 {
				t.Errorf("the scan allocated %d MiB for a file it does not read", spent>>20)
			}
		})
	}
}

// Many files each within the limit are held to one budget, across plain
// files, hardlinks and archives. Those past it are counted and named, and the
// operating system's packages keep their verdict.
func TestRun_PomPropertiesShareOneBudget(t *testing.T) {
	const files = pomScanLimit/pomLimit + 4
	var plain, linked []probeLayerEntry
	jars := []probeLayerEntry{}
	for i := range files {
		n, b := pomOf(fmt.Sprintf("a%02d", i), "1", pomLimit)
		plain = append(plain, probeLayerEntry{name: "srv/" + n, body: b})
		linked = append(linked, probeLayerEntry{name: fmt.Sprintf("store/%02d", i), body: b},
			probeLayerEntry{name: "srv/" + n, link: fmt.Sprintf("store/%02d", i), hard: true})
		jars = append(jars, probeLayerEntry{name: fmt.Sprintf("srv/a%02d.jar", i), body: jarOf(t, map[string][]byte{n: b})})
	}
	for name, layer := range map[string][]probeLayerEntry{
		"plain files": plain,
		"hardlinks":   linked,
		"archives":    jars,
		"both":        slices.Concat(plain[:files/2], jars[files/2:]),
	} {
		t.Run(name, func(t *testing.T) {
			tarPath := filepath.Join(t.TempDir(), "image.tar")
			writeLayeredProbeImage(t, tarPath, alpineLayer(), layer)
			code, doc, note, _ := scanPoms(t, "docker-archive:"+tarPath, Options{FailOnIncomplete: true})
			if code != 2 || len(doc.maven()) != files-4 || doc.Summary.NotEvaluated != 4 || doc.Summary.Components != files+1 {
				t.Errorf("exit %d, %d packages, summary %+v; want 2, %d, 4 not evaluated of %d\n%.400s",
					code, len(doc.maven()), doc.Summary, files-4, files+1, note)
			}
			for _, k := range doc.keys() {
				if !strings.HasSuffix(k, "| pom-properties-unreadable") {
					t.Errorf("unidentified %s, want pom-properties-unreadable", k)
				}
			}
			for _, u := range doc.UnidentifiedArchives {
				if u.Detail != overAll {
					t.Errorf("%s: detail %q, want %q", u.Path, u.Detail, overAll)
				}
			}
		})
	}
	// The files behind hardlinks come back together, before any is parsed,
	// and are held to the budget there too: 90 of them are more than this
	// scan may hold, which would fail it with the system's verdict.
	t.Run("more hardlinks than a scan may hold", func(t *testing.T) {
		lowerLimit(t, &source.MaxScanBytes, 80<<20)
		var layer []probeLayerEntry
		for i := range 90 {
			n, b := pomOf(fmt.Sprintf("c%02d", i), "1", pomLimit)
			layer = append(layer, probeLayerEntry{name: fmt.Sprintf("store/%02d", i), body: b},
				probeLayerEntry{name: "srv/" + n, link: fmt.Sprintf("store/%02d", i), hard: true})
		}
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), layer)
		_, doc, _, _ := scanPoms(t, "docker-archive:"+tarPath, Options{})
		if len(doc.maven()) != 64 || doc.Summary.NotEvaluated != 26 || doc.Summary.Components != 91 {
			t.Errorf("%d packages, summary %+v; want 64, 26 not evaluated of 91", len(doc.maven()), doc.Summary)
		}
	})
	// A file past the limit on one takes nothing from the others.
	t.Run("refused files are not charged", func(t *testing.T) {
		lastAt, last := pomOf("last", "1", 200)
		var srv []probeLayerEntry
		entries := map[string][]byte{}
		for i := range files {
			n, b := pomOf(fmt.Sprintf("big%02d", i), "1", pomLimit+1)
			srv = append(srv, probeLayerEntry{name: "srv/" + n, body: b})
			entries[n] = b
		}
		entries[lastAt] = last
		targets := map[string]string{}
		for name, layer := range map[string][]probeLayerEntry{
			"plain files":    append(srv, probeLayerEntry{name: "srv/" + lastAt, body: last}),
			"sizes behind":   {{name: "srv/app.jar", body: jarOf(t, entries)}},
			"sizes in front": {{name: "srv/app.jar", body: sizedJar(t, entries)}},
		} {
			tarPath := filepath.Join(t.TempDir(), "image.tar")
			writeLayeredProbeImage(t, tarPath, alpineLayer(), layer)
			targets[name] = "docker-archive:" + tarPath
		}
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "app.jar"), sizedJar(t, entries), 0o600); err != nil {
			t.Fatal(err)
		}
		targets["a directory"] = "dir:" + dir
		for name, target := range targets {
			_, doc, _, spent := scanPoms(t, target, Options{})
			if len(doc.maven()) != 1 || doc.Summary.NotEvaluated != files {
				t.Errorf("%s: packages %v, summary %+v; want the last file's, %d not evaluated", name, doc.maven(), doc.Summary, files)
			}
			// Nor read, where a header in front says what they hold: as far
			// as the limit, each would cost some megabytes.
			if name != "sizes behind" && spent > files<<20 {
				t.Errorf("%s: allocated %d MiB for files it had only to pass over", name, spent>>20)
			}
		}
	})
	t.Run("a directory", func(t *testing.T) {
		dir := t.TempDir()
		for _, j := range jars {
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(j.name)), j.body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		code, doc, _, _ := scanPoms(t, "dir:"+dir, Options{FailOnIncomplete: true})
		if code != 2 || len(doc.maven()) != files-4 || doc.Summary.NotEvaluated != 4 {
			t.Errorf("exit %d, %d packages, summary %+v; want 2, %d, 4 not evaluated", code, len(doc.maven()), doc.Summary, files-4)
		}
	})
	t.Run("ordinary files", func(t *testing.T) {
		// Five thousand of a real size are nowhere near it.
		entries := map[string][]byte{}
		for i := range 5000 {
			n, b := pomOf(fmt.Sprintf("b%04d", i), "1", 200)
			entries[n] = b
		}
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: "srv/app.jar", body: jarOf(t, entries)}})
		code, doc, _, _ := scanPoms(t, "docker-archive:"+tarPath, Options{FailOnIncomplete: true})
		if code != 0 || len(doc.maven()) != 5000 || doc.Summary.NotEvaluated != 0 {
			t.Errorf("exit %d, %d packages, summary %+v; want 0, 5000, none", code, len(doc.maven()), doc.Summary)
		}
	})
}
