package scancmd

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"hash/crc32"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
)

// D193: an image scan reads the Maven packages a Java archive's
// pom.properties name, from the layer stream.

// jarOf builds a jar: each entry deflated, a nested archive stored with its
// size in its header, which is how a Spring Boot jar carries its libraries.
func jarOf(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var names []string
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		body := entries[n]
		if source.IsJavaArchiveName(n) {
			w, err := zw.CreateRaw(&zip.FileHeader{Name: n, Method: zip.Store, CRC32: crc32.ChecksumIEEE(body),
				CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(body))})
			if err != nil {
				t.Fatal(err)
			}
			w.Write(body)
			continue
		}
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func pomProps(group, artifact, version string) (string, []byte) {
	return "META-INF/maven/" + group + "/" + artifact + "/pom.properties",
		[]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n")
}

func jarWith(t *testing.T, group, artifact, version string, more map[string][]byte) []byte {
	t.Helper()
	entries := map[string][]byte{"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n")}
	if group != "" {
		n, b := pomProps(group, artifact, version)
		entries[n] = b
	}
	for n, b := range more {
		entries[n] = b
	}
	return jarOf(t, entries)
}

// d193DB holds one Maven advisory above the gate.
func d193DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-d193-0000-0001", Kind: advisory.KindVulnerability, Database: "GHSA",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core",
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.15.0"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19", "Maven"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// The caller's test: through the scan, a library inside a Spring Boot jar in
// the image is in the inventory, located at the archive and the entry, is
// matched, and reaches the gate. An archive with no Maven identity is one
// thing not evaluated, and the strict gate sees it.
func TestRun_D193_JavaArchivesInAnImageAreRead(t *testing.T) {
	log4j := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	plain := jarWith(t, "", "", "", map[string][]byte{"a/B.class": []byte("bytecode")})
	app := jarWith(t, "com.example", "app", "1.0.0", map[string][]byte{
		"BOOT-INF/lib/log4j-core-2.14.1.jar": log4j,
		"BOOT-INF/lib/plain.jar":             plain,
	})
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{
		{name: "app/app.jar", body: app},
		{name: "opt/lib/standalone.WAR", body: jarWith(t, "org.example", "web", "3.1", nil)},
		{name: "opt/lib/gone.jar", body: log4j},
		{name: "opt/lib/notes.jar.txt", body: []byte("x")},
	}, []probeLayerEntry{{name: "opt/lib/.wh.gone.jar"}})

	high := severity.High
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOn: &high}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1\n%s", code, errOut.String())
	}
	var doc struct {
		Summary struct {
			Components   int `json:"components"`
			NotEvaluated int `json:"notEvaluated"`
		} `json:"summary"`
		Findings []struct {
			Package struct {
				Name, Version, PURL string
				Locations           []struct{ Path, LayerDigest string }
			} `json:"package"`
		} `json:"findings"`
		InventoryScope struct {
			ApplicationScope []struct {
				Ecosystem    string `json:"ecosystem"`
				State        string `json:"state"`
				Reach        string `json:"reach"`
				OSOwned      *int   `json:"osOwned"`
				Archives     *int   `json:"archives"`
				Unidentified *int   `json:"unidentified"`
			} `json:"applicationScope"`
		} `json:"inventoryScope"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].Package.PURL != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" ||
		len(doc.Findings[0].Package.Locations) != 1 ||
		doc.Findings[0].Package.Locations[0].Path != "app/app.jar!BOOT-INF/lib/log4j-core-2.14.1.jar" ||
		doc.Findings[0].Package.Locations[0].LayerDigest == "" {
		t.Errorf("findings = %+v, want log4j-core at the archive and the entry, with its layer", doc.Findings)
	}
	// busybox; app, log4j-core and web; and the one archive with no identity.
	if doc.Summary.Components != 5 || doc.Summary.NotEvaluated != 1 {
		t.Errorf("summary = %+v, want 5 components, 1 not evaluated", doc.Summary)
	}
	found := false
	for _, a := range doc.InventoryScope.ApplicationScope {
		if a.Ecosystem != "Maven" {
			continue
		}
		found = true
		// app.jar and standalone.WAR: gone.jar is whited out, the .txt is
		// no archive, and a nested archive is not one the image holds.
		if a.State != "read" || a.Reach != "image" || a.OSOwned == nil || *a.OSOwned != 0 ||
			a.Archives == nil || *a.Archives != 2 || a.Unidentified == nil || *a.Unidentified != 1 {
			t.Errorf("Maven record = %+v (archives %v, unidentified %v)", a, a.Archives, a.Unidentified)
		}
	}
	if !found {
		t.Error("no Maven record")
	}
	if want := "Java packages named by the pom.properties of any Java archive or unpacked application in the image (1 archive(s) or entries with no Maven identity are not evaluated)"; !strings.Contains(errOut.String(), want) {
		t.Errorf("stderr note lacks %q:\n%s", want, errOut.String())
	}

	// The archive nobody can name is what the strict gate is for.
	out.Reset()
	if code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 2 {
		t.Errorf("strict exit = %d, want 2 for the archive with no identity", code)
	}
	// =target too: the archive is the target's own, for its owner to name.
	out.Reset()
	if code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncompleteTarget: true}, &out, &errOut); code != 2 {
		t.Errorf("=target exit = %d, want 2 for the archive with no identity", code)
	}
	// And the table says what the count is about.
	out.Reset()
	Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{}, &out, &errOut)
	if want := "not evaluated: 1 Java archive(s) or entries in the image carry no Maven identity (pom.properties), and were compared with no advisory\n"; !strings.Contains(out.String(), want) {
		t.Errorf("stdout lacks %q:\n%s", want, out.String())
	}
}

// What is and is not read, through the probes.
func TestProbes_D193_Archives(t *testing.T) {
	lib := jarWith(t, "org.example", "lib", "1.0", nil)
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		{name: "app/a.jar", body: lib},
		// Every suffix a Java archive goes by, in any case.
		{name: "app/plugin.HPI", body: jarWith(t, "org.example", "plugin", "2.0", nil)},
		{name: "app/b.ear", body: jarWith(t, "org.example", "ear", "3.0", nil)},
		// Not readable front to back: listed unread, never "no identity".
		{name: "app/script.jar", body: append([]byte("#!/bin/sh\nexec java -jar \"$0\"\n"), lib...)},
		{name: "app/cut.jar", body: lib[:len(lib)-9]},
		{name: "app/empty.jar"},
		// A hardlink entry is seen and not read at that name.
		{name: "app/link.jar", link: "app/a.jar", hard: true},
		// In a bin directory too, with an execute bit or without: the
		// reader is chosen from the file's first bytes, not from its mode.
		{name: "usr/bin/tool.jar", mode: 0o755, body: lib},
		{name: "usr/bin/data.jar", body: jarWith(t, "org.example", "data", "4.0", nil)},
	})}}
	pkgs, stats, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pkgs {
		if p.Ecosystem != "Maven" {
			t.Errorf("a %s package %s", p.Ecosystem, p.Name)
			continue
		}
		got = append(got, p.Name+"@"+p.Version+" @ "+p.Locations[0].Path+" "+p.Locations[0].LayerDigest)
		// The archive's own hash crosses the pass with its packages, so a
		// VEX statement scoped to one build's bytes reaches it here as it
		// does in a dir: scan.
		if len(p.Digests["sha256"]) != 64 {
			t.Errorf("%s at %s carries hash %q", p.Name, p.Locations[0].Path, p.Digests["sha256"])
		}
	}
	sort.Strings(got)
	want := []string{
		"org.example:data@4.0 @ usr/bin/data.jar sha256:one",
		"org.example:ear@3.0 @ app/b.ear sha256:one",
		"org.example:lib@1.0 @ app/a.jar sha256:one",
		"org.example:lib@1.0 @ usr/bin/tool.jar sha256:one",
		"org.example:plugin@2.0 @ app/plugin.HPI sha256:one",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("packages =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	if stats.SkippedNoVersion != 0 {
		t.Errorf("counted skips = %d, want 0: an unreadable archive is unread, not unidentified", stats.SkippedNoVersion)
	}
	var unread []string
	for _, u := range img.Unresolved() {
		unread = append(unread, u.Path+": "+u.Reason)
	}
	sort.Strings(unread)
	wantUnread := []string{
		"app/cut.jar: Java archive could not be read: it ends inside its end record (truncated)",
		"app/empty.jar: Java archive could not be read: it is empty",
		"app/link.jar: Java archive is a hardlink entry and was not read at this name",
		"app/script.jar: Java archive could not be read: it does not begin with a zip entry (a launch script or other data in front of the archive)",
	}
	if !reflect.DeepEqual(unread, wantUnread) {
		t.Errorf("unread =\n  %s\nwant\n  %s", strings.Join(unread, "\n  "), strings.Join(wantUnread, "\n  "))
	}
	for _, s := range scope {
		// Every archive the image holds: the three read, the four unread,
		// and the two in usr/bin, with and without an execute bit.
		if s.Ecosystem == "Maven" && (s.State != "partial" || s.Archives == nil || *s.Archives != 9) {
			t.Errorf("Maven record = %+v (archives %d), want partial with 9 archives", s, *s.Archives)
		}
	}
}

// One archive that could not be read is enough to make the record partial:
// with nothing else found it must not read as an image with no Java.
func TestProbes_D193_OneUnreadableArchiveIsPartial(t *testing.T) {
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		{name: "app/script.jar", body: []byte("#!/bin/sh")},
	})}}
	_, _, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scope {
		if s.Ecosystem == "Maven" && s.State != "partial" {
			t.Errorf("Maven state = %q, want partial", s.State)
		}
	}
	if len(img.Unresolved()) != 1 {
		t.Errorf("unread = %+v, want the one archive", img.Unresolved())
	}
}

// An archive an OS package installed is left to the OS inventory (rule 2),
// and jars that together are larger than the scan's budget, each larger
// than the per-file limit, are read without being held or charged.
func TestRun_D193_OSOwnedAndLargeArchives(t *testing.T) {
	lowerLimit(t, &source.MaxScanBytes, 1<<20)
	lowerLimit(t, &source.MaxFileBytes, 64<<10)
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:java-common\nV:1.0-r0\nA:noarch\no:java-common\nF:usr/share/java\nR:owned.jar\nR:alias.jar\n\n"
	// 600 KiB of class data that does not compress beside each identity:
	// three such jars are 1.8 MiB of files against a 1 MiB scan budget.
	big := make([]byte, 0, 600<<10)
	for sum := sha256.Sum256([]byte("d193")); len(big) < 600<<10; sum = sha256.Sum256(sum[:]) {
		big = append(big, sum[:]...)
	}
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: "usr/share/java/owned.jar", body: jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)},
		// The same archive at a second name, by a hardlink entry: the OS
		// package's too, and not an unread path.
		{name: "usr/share/java/alias.jar", link: "usr/share/java/owned.jar", hard: true},
		{name: "app/big1.jar", body: jarWith(t, "org.example", "big1", "1.0", map[string][]byte{"a/Big.class": big})},
		{name: "app/big2.jar", body: jarWith(t, "org.example", "big2", "1.0", map[string][]byte{"a/Big.class": big})},
		{name: "app/big3.jar", body: jarWith(t, "org.example", "big3", "1.0", map[string][]byte{"a/Big.class": big})},
	})
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0: nothing unread, nothing unidentified, the owned archive left to the OS\n%s", code, errOut.String())
	}
	d := decodeProbe(t, out.String())
	// The two OS packages and the three big jars' own packages; log4j-core
	// is the OS package's, and its finding is not this probe's to report.
	if d.Summary.Components != 5 || d.Summary.Findings != 0 {
		t.Errorf("summary = %+v, want 5 components and no finding", d.Summary)
	}
	if !strings.Contains(errOut.String(), "(2 installed by OS packages are left to the OS inventory)") {
		t.Errorf("the note does not say what was left to the OS inventory:\n%s", errOut.String())
	}
}
