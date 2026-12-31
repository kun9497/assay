package scancmd

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/jar"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
)

// An application unpacked in an image keeps its META-INF/maven/<groupId>/
// <artifactId>/pom.properties as a plain file. It was read only inside an
// archive, so the libraries beside it were in the inventory and the
// application was in no list (review of 2026-12-24).

type unpackedDoc struct {
	unidDoc
	Findings []struct {
		Package struct{ PURL string } `json:"package"`
	} `json:"findings"`
	Packages []struct {
		PURL      string
		Digests   map[string]string
		Locations []struct{ Path, LayerDigest string }
	} `json:"packages"`
	Unread []struct{ Path, Reason string } `json:"unread"`
	Scope  struct {
		Apps []struct {
			Ecosystem              string
			State                  string
			OSOwned                *int `json:"osOwned"`
			Archives, Unidentified *int
		} `json:"applicationScope"`
	} `json:"inventoryScope"`
}

// maven is the document's Maven packages, "purl @ path", in order.
func (d unpackedDoc) maven() []string {
	out := []string{}
	for _, p := range d.Packages {
		if strings.HasPrefix(p.PURL, "pkg:maven/") {
			for _, l := range p.Locations {
				out = append(out, strings.TrimPrefix(p.PURL, "pkg:maven/")+" @ "+l.Path)
			}
		}
	}
	sort.Strings(out)
	return out
}

func scanUnpacked(t *testing.T, opts Options, layers ...[]probeLayerEntry) (int, unpackedDoc, []string, string) {
	t.Helper()
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	diffs := writeLayeredProbeImage(t, tarPath, layers...)
	opts.Output, opts.ListPackages = "json", true
	var out, errOut bytes.Buffer
	code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, opts, &out, &errOut)
	var doc unpackedDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d, %v\n%s", code, err, errOut.String())
	}
	return code, doc, diffs, errOut.String()
}

// The caller's test: one web application, once unpacked under a servlet
// container and once as the WAR it was unpacked from, gives the same
// packages, the same finding and the same exit code. The unpacked one is
// located at the file, in the file's own layer.
func TestRun_AnUnpackedJavaApplicationIsReadLikeItsArchive(t *testing.T) {
	const root = "opt/tomcat/webapps/shop/"
	pomAt, pom := pomProps("org.apache.logging.log4j", "log4j-core", "2.14.1")
	lib := jarWith(t, "org.example", "helper", "3.1", nil)
	high := severity.High
	purls := func(d unpackedDoc) (out []string) {
		for _, m := range d.maven() {
			p, _, _ := strings.Cut(m, " @ ")
			out = append(out, p)
		}
		return out
	}

	code, plain, diffs, note := scanUnpacked(t, Options{FailOn: &high}, alpineLayer(), []probeLayerEntry{
		{name: root + "WEB-INF/lib/helper-3.1.jar", body: lib}, {name: root + pomAt, body: pom}})
	warCode, war, _, _ := scanUnpacked(t, Options{FailOn: &high}, alpineLayer(), []probeLayerEntry{
		{name: "opt/tomcat/webapps/shop.war", body: jarOf(t, map[string][]byte{"WEB-INF/lib/helper-3.1.jar": lib, pomAt: pom})}})
	if warCode != 1 || len(war.Findings) != 1 {
		t.Fatalf("control, the WAR: exit %d, %d findings; want 1, 1", warCode, len(war.Findings))
	}
	if code != 1 || len(plain.Findings) != 1 || plain.Findings[0].Package.PURL != war.Findings[0].Package.PURL {
		t.Errorf("unpacked: exit %d, findings %+v; want the WAR's: 1, %+v", code, plain.Findings, war.Findings)
	}
	if got, want := purls(plain), purls(war); !reflect.DeepEqual(got, want) {
		t.Errorf("unpacked packages %v, want the WAR's %v", got, want)
	}
	found := false
	for _, p := range plain.Packages {
		if p.PURL == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
			found = true
			if len(p.Locations) != 1 || p.Locations[0].Path != root+pomAt || p.Locations[0].LayerDigest != diffs[1] {
				t.Errorf("located at %+v, want %s in layer %s", p.Locations, root+pomAt, diffs[1])
			}
		}
	}
	if !found {
		t.Errorf("the application is not among the packages: %v", plain.maven())
	}
	if plain.Summary.NotEvaluated != 0 || len(plain.UnidentifiedArchives) != 0 {
		t.Errorf("not evaluated %d, unidentified %v; want none", plain.Summary.NotEvaluated, plain.keys())
	}
	// The file is no archive: the library is the one the record counts.
	for _, a := range plain.Scope.Apps {
		if a.Ecosystem == "Maven" && (a.State != "read" || *a.Archives != 1 || *a.Unidentified != 0 || *a.OSOwned != 0) {
			t.Errorf("Maven record: %s, %d archives, %d unidentified, %d left to the OS; want read, 1, 0, 0", a.State, *a.Archives, *a.Unidentified, *a.OSOwned)
		}
	}
	if want := "Java packages named by the pom.properties of any Java archive or unpacked application in the image"; !strings.Contains(note, want) {
		t.Errorf("the scope note lacks %q:\n%s", want, note)
	}
}

// Every rule of the file, through the scan: which paths are read, what the
// content decides, what is counted and by what name.
func TestRun_WhatAnUnpackedPomPropertiesGives(t *testing.T) {
	lowerLimit(t, &source.MaxFileBytes, 4096)
	props := func(g, a, v string) []byte { _, b := pomProps(g, a, v); return b }
	at := func(root, g, a string) string { n, _ := pomProps(g, a, ""); return root + n }
	lower := []probeLayerEntry{
		{name: at("old/", "org.example", "gone"), body: props("org.example", "gone", "1")},
		{name: at("srv/", "org.example", "upgraded"), body: props("org.example", "upgraded", "1")},
	}
	upper := []probeLayerEntry{
		{name: ".wh.old"},
		{name: at("srv/", "org.example", "upgraded"), body: props("org.example", "upgraded", "2")},
		// At the image's root, and beneath a directory a jar would keep its
		// classes in.
		{name: at("", "org.example", "root"), body: props("org.example", "root", "1")},
		{name: at("app/WEB-INF/classes/", "org.example", "classes"), body: props("org.example", "classes", "1")},
		// One shaded application: a package per file, as in its archive.
		{name: at("shaded/", "org.example", "outer"), body: props("org.example", "outer", "1")},
		{name: at("shaded/", "org.bundled", "inner"), body: props("org.bundled", "inner", "5")},
		// The content names the package, whatever the directories say.
		{name: at("renamed/", "org.path", "path"), body: props("org.content", "content", "1")},
		// Under the prefixes of the other probes, with an execute bit and
		// long enough to be taken for a program.
		{name: at("usr/lib/node_modules/x/", "org.example", "npmroot"), body: props("org.example", "npmroot", "1")},
		{name: at("usr/lib/x/", "org.example", "exec"), mode: 0o755, body: append(props("org.example", "exec", "1"), bytes.Repeat([]byte("#\n"), 600)...)},
		// As large as the limit allows, and not a byte larger.
		{name: at("limit/", "org.example", "atlimit"), body: append(props("org.example", "atlimit", "1"), bytes.Repeat([]byte("#"), 4096-len(props("org.example", "atlimit", "1")))...)},
		// Not an identity: each counted and named by the file.
		{name: at("bad/", "org.example", "noversion"), body: []byte("groupId=org.example\nartifactId=noversion\n")},
		{name: at("bad/", "org.example", "expression"), body: props("org.example", "expression", "${revision}")},
		{name: at("bad/", "org.example", "escape"), body: append(props("org.example", "escape", "1"), []byte("x="+string(rune(92))+"uzzzz\n")...)},
		{name: at("bad/", "org.example", "empty")},
		{name: at("bad/", "org.example", "huge"), body: append(props("org.example", "huge", "1"), bytes.Repeat([]byte("#"), 4096)...)},
		// Not the layout Maven writes, or not the file.
		{name: "target/maven-archiver/pom.properties", body: props("org.example", "archiver", "1")},
		{name: "x/META-INF/maven/pom.properties", body: props("org.example", "nodirs", "1")},
		{name: "x/META-INF/maven/org.example/pom.properties", body: props("org.example", "onedir", "1")},
		{name: "x/META-INF/maven/a/b/c/pom.properties", body: props("org.example", "threedirs", "1")},
		{name: "x/NOT-META-INF/maven/org.example/a/pom.properties", body: props("org.example", "prefix", "1")},
		{name: "x/META-INF/maven/org.example/a/pom.properties.bak", body: props("org.example", "suffix", "1")},
		{name: "x/META-INF/maven/org.example/a/my-pom.properties", body: props("org.example", "basename", "1")},
		{name: "x/META-INF/plugin/org.example/a/pom.properties", body: props("org.example", "directory", "1")},
		{name: "x/META-INF/maven/org.example/file", body: props("org.example", "file", "1")},
		{name: "x/META-INF/maven/org.example/a/pom.xml", body: []byte("<project/>")},
		// The layout is Maven's in Maven's case, as inside an archive.
		{name: "x/meta-inf/maven/org.example/a/pom.properties", body: props("org.example", "lowermeta", "1")},
		{name: "x/META-INF/Maven/org.example/a/pom.properties", body: props("org.example", "uppermaven", "1")},
		{name: "x/META-INF/maven/org.example/a/POM.properties", body: props("org.example", "upperfile", "1")},
	}
	code, doc, diffs, note := scanUnpacked(t, Options{FailOnIncomplete: true}, alpineLayer(), lower, upper)
	want := []string{
		"org.bundled/inner@5 @ shaded/META-INF/maven/org.bundled/inner/pom.properties",
		"org.content/content@1 @ renamed/META-INF/maven/org.path/path/pom.properties",
		"org.example/atlimit@1 @ limit/META-INF/maven/org.example/atlimit/pom.properties",
		"org.example/classes@1 @ app/WEB-INF/classes/META-INF/maven/org.example/classes/pom.properties",
		"org.example/exec@1 @ usr/lib/x/META-INF/maven/org.example/exec/pom.properties",
		"org.example/npmroot@1 @ usr/lib/node_modules/x/META-INF/maven/org.example/npmroot/pom.properties",
		"org.example/outer@1 @ shaded/META-INF/maven/org.example/outer/pom.properties",
		"org.example/root@1 @ META-INF/maven/org.example/root/pom.properties",
		"org.example/upgraded@2 @ srv/META-INF/maven/org.example/upgraded/pom.properties",
	}
	if got := doc.maven(); !reflect.DeepEqual(got, want) {
		t.Errorf("packages =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	wantUnnamed := []string{
		"bad/META-INF/maven/org.example/empty/pom.properties |  | pom-properties-incomplete",
		"bad/META-INF/maven/org.example/escape/pom.properties |  | pom-properties-invalid",
		"bad/META-INF/maven/org.example/expression/pom.properties |  | pom-properties-incomplete",
		"bad/META-INF/maven/org.example/huge/pom.properties |  | pom-properties-unreadable",
		"bad/META-INF/maven/org.example/noversion/pom.properties |  | pom-properties-incomplete",
	}
	if got := doc.keys(); !reflect.DeepEqual(got, wantUnnamed) {
		t.Errorf("unidentified =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(wantUnnamed, "\n  "))
	}
	for _, u := range doc.UnidentifiedArchives {
		if u.LayerDigest != diffs[2] {
			t.Errorf("%s: layer %q, want %q", u.Path, u.LayerDigest, diffs[2])
		}
	}
	// busybox, the nine, the five: the strict gate sees the five.
	if code != 2 || doc.Summary.NotEvaluated != 5 || doc.Summary.TargetIncomplete != 5 || doc.Summary.Components != 15 {
		t.Errorf("exit %d, summary %+v; want 2, 5 not evaluated, 15 components\n%s", code, doc.Summary, note)
	}
	// No archive in the image, and still the image's Java was read.
	for _, a := range doc.Scope.Apps {
		if a.Ecosystem == "Maven" && (a.State != "read" || *a.Archives != 0 || *a.Unidentified != 5) {
			t.Errorf("Maven record: %s, %d archives, %d unidentified; want read, 0, 5", a.State, *a.Archives, *a.Unidentified)
		}
	}
	if len(doc.Unread) != 0 {
		t.Errorf("unread = %+v, want none", doc.Unread)
	}
}

// D180 rule 4, for this manifest: a hardlink entry at the name is read at
// the name, one whose target is not there is listed unread, and a symbolic
// link is not followed.
func TestRun_AnUnpackedPomPropertiesThatIsALink(t *testing.T) {
	name, pom := pomProps("org.example", "linked", "1")
	code, doc, _, note := scanUnpacked(t, Options{FailOnIncomplete: true}, alpineLayer(), []probeLayerEntry{
		{name: "store/0a1b2c", body: pom},
		{name: "hard/" + name, link: "store/0a1b2c", hard: true},
		{name: "soft/" + name, link: "/store/0a1b2c"},
		// Under an npm root the npm rules read no hardlink but a
		// package.json, and what they do not read has to be read by this.
		{name: "usr/lib/node_modules/x/" + name, link: "store/0a1b2c", hard: true},
	})
	want := []string{
		"org.example/linked@1 @ hard/" + name,
		"org.example/linked@1 @ usr/lib/node_modules/x/" + name,
	}
	if got := doc.maven(); code != 0 || !reflect.DeepEqual(got, want) || len(doc.Unread) != 0 {
		t.Errorf("exit %d, packages %v, unread %+v; want 0, %v, none\n%s", code, got, doc.Unread, want, note)
	}
	for _, a := range doc.Scope.Apps {
		if a.Ecosystem == "Maven" && a.State != "read" {
			t.Errorf("Maven state %q, want read", a.State)
		}
	}

	// The same in the directory an npm root is moved to.
	_, doc, _, _ = scanUnpacked(t, Options{}, alpineLayer(), []probeLayerEntry{
		{name: "store/0a1b2c", body: pom},
		{name: "usr/local/lib/node_modules", link: "/srv/modules"},
		{name: "srv/modules/z/package.json", body: pj("z", "1.0.0")},
		{name: "srv/modules/y/" + name, link: "store/0a1b2c", hard: true},
	})
	if got, want := doc.maven(), []string{"org.example/linked@1 @ srv/modules/y/" + name}; !reflect.DeepEqual(got, want) || len(doc.Unread) != 0 {
		t.Errorf("moved npm root: packages %v, unread %+v; want %v, none", got, doc.Unread, want)
	}

	code, doc, _, _ = scanUnpacked(t, Options{FailOnIncomplete: true}, alpineLayer(), []probeLayerEntry{
		{name: "hard/" + name, link: "store/absent", hard: true},
	})
	if code != 2 || len(doc.maven()) != 0 || len(doc.Unread) != 1 || doc.Unread[0].Path != "hard/"+name {
		t.Errorf("no target: exit %d, packages %v, unread %+v; want 2, none, the link", code, doc.maven(), doc.Unread)
	}
	for _, a := range doc.Scope.Apps {
		// The Python record took every link of no other kind.
		if want := map[string]string{"Maven": "partial", "PyPI": "none"}[a.Ecosystem]; want != "" && a.State != want {
			t.Errorf("%s state %q, want %s", a.Ecosystem, a.State, want)
		}
	}
}

// A pom.properties past the per-file limit is one counted and named skip,
// as a regular file and as a hardlink, and the rest of the scan stands: the
// hardlink failed the whole scan, for an image main scanned. Neither is
// read, because its header states the size: a layer of a few kilobytes had
// a gigabyte allocated for each such file. An OS package's is left to it.
func TestRun_AnUnpackedPomPropertiesPastThePerFileLimit(t *testing.T) {
	lowerLimit(t, &source.MaxFileBytes, 64<<20)
	const huge = 1 << 40
	regularAt, pom := pomProps("org.example", "regular", "1")
	linkAt, _ := pomProps("org.example", "linked", "1")
	ownedAt, _ := pomProps("org.example", "packaged", "1")
	ownedAt = "usr/share/app/" + ownedAt
	top := append(sparseEntry("srv/"+regularAt, huge, pom), sparseEntry("store/blob", huge, pom)...)
	top = append(top, p4Tar(t, p4Entry{name: "srv/" + linkAt, link: "store/blob", hard: true},
		// Python metadata of that size is declined uncounted, as before.
		p4Entry{name: "srv/lib/python3.11/site-packages/x-1.dist-info/METADATA", link: "store/blob", hard: true})...)
	base := append(sparseEntry("store/packaged", huge, pom), p4Tar(t,
		p4Entry{name: ownedAt, link: "store/packaged", hard: true},
		p4Entry{name: osReleasePath, body: osReleaseAlpine319},
		p4Entry{name: apkDBPath, body: apkFileRecord(ownedAt, "", "")})...)

	var before, after runtime.MemStats
	var out, errOut bytes.Buffer
	db, target := d193DB(t), targetOfLayers(t, "archive", base, top)
	runtime.ReadMemStats(&before)
	code := Run(context.Background(), db, target, Options{Output: "json", ListPackages: true, FailOnIncomplete: true}, &out, &errOut)
	runtime.ReadMemStats(&after)
	var doc unpackedDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d, %v\n%s", code, err, errOut.String())
	}
	want := []string{"srv/" + linkAt + " |  | pom-properties-unreadable", "srv/" + regularAt + " |  | pom-properties-unreadable"}
	if got := doc.keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("unidentified =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	layer := fmt.Sprintf("sha256:%x", sha256.Sum256(top))
	for _, u := range doc.UnidentifiedArchives {
		if u.LayerDigest != layer {
			t.Errorf("%s: layer %q, want %q", u.Path, u.LayerDigest, layer)
		}
	}
	// The OS package and the two.
	if code != 2 || doc.Summary.Components != 3 || doc.Summary.NotEvaluated != 2 || doc.Summary.TargetIncomplete != 2 || len(doc.Unread) != 0 {
		t.Errorf("exit %d, summary %+v, unread %+v; want 2, 3 components, 2 not evaluated, none", code, doc.Summary, doc.Unread)
	}
	for _, a := range doc.Scope.Apps {
		if a.Ecosystem == "Maven" && (a.State != "read" || *a.Archives != 0 || *a.Unidentified != 2 || *a.OSOwned != 1) {
			t.Errorf("Maven record: %s, %d archives, %d unidentified, %d left to the OS; want read, 0, 2, 1", a.State, *a.Archives, *a.Unidentified, *a.OSOwned)
		}
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > uint64(source.MaxFileBytes) {
		t.Errorf("the scan allocated %d MiB: a file past the limit was read", n>>20)
	}

	// The link is enough for the record to say the image has Java.
	target = targetOfLayers(t, "archive", p4Tar(t, p4Entry{name: osReleasePath, body: osReleaseAlpine319}, p4Entry{name: apkDBPath, body: apkOneRecord}),
		append(sparseEntry("store/blob", huge, pom), p4Tar(t, p4Entry{name: "srv/" + linkAt, link: "store/blob", hard: true})...))
	out.Reset()
	doc = unpackedDoc{}
	code = Run(context.Background(), db, target, Options{Output: "json"}, &out, &errOut)
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("the link alone: exit %d, %v\n%s", code, err, errOut.String())
	}
	for _, a := range doc.Scope.Apps {
		if a.Ecosystem == "Maven" && (a.State != "read" || *a.Unidentified != 1) {
			t.Errorf("the link alone: Maven record %s, %d unidentified; want read, 1", a.State, *a.Unidentified)
		}
	}
}

// The file of a pom.properties is not the application's bytes, so its
// package carries no hash a VEX statement could be scoped to.
func TestProbes_AnUnpackedApplicationCarriesNoHash(t *testing.T) {
	name, pom := pomProps("org.example", "app", "1")
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{{name: "a/" + name, body: pom}})}}
	pkgs, _, _, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil || len(pkgs) != 1 || len(pkgs[0].Digests) != 0 {
		t.Errorf("packages %+v, err %v; want one with no digest", pkgs, err)
	}
	// A file the reader is offered by name alone, as the pass offers it.
	if f := probeDigest(jar.NewScan(), nil)("a/"+name, &tar.Header{Typeflag: tar.TypeReg}); f == nil {
		t.Error("the pass would hold the file whole")
	}
}
