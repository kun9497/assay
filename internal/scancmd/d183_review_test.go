package scancmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/gobinary"
	"github.com/kun9497/assay/internal/source"
)

// npmApp is an application package with a version, so an image holding it
// and nothing else has no counted skip of its own: what a test then sees as
// incomplete is the OS half alone.
var npmApp = probeLayerEntry{name: "srv/node_modules/foo/package.json", body: []byte(`{"name":"foo","version":"1.0.0"}`)}

func (d d183Doc) missingOSDatabase() string {
	for _, u := range d.Unread {
		if u.Path == missingOSDatabasePath {
			return u.Reason
		}
	}
	return ""
}

// D183 review. "none" is for an image with no sign of an OS at all. Each of
// these shows packages exist that the scan could not list; each was reported
// "none" with nothing incomplete and exit 0 under --fail-on-incomplete, where
// before D183 the image was exit 2. Every row carries a versioned npm package
// and nothing else, so the incompleteness asserted is the OS half's.
func TestRun_D183_SignsOfAnOSMakeTheMissingDatabaseIncomplete(t *testing.T) {
	for _, c := range []struct {
		name   string
		layer  []probeLayerEntry
		reason string
	}{
		{"a keyed distribution", []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseDebian12)}},
			"the image reports itself as debian but no package database was found, so its OS packages were not checked"},
		{"Debian with no VERSION_ID (sid)", []probeLayerEntry{{name: osReleasePath, body: []byte("ID=debian\nPRETTY_NAME=\"Debian GNU/Linux forky/sid\"\n")}},
			"the image reports itself as debian but no package database was found, so its OS packages were not checked"},
		{"Alpine with no VERSION_ID", []probeLayerEntry{{name: osReleasePath, body: []byte("ID=alpine\n")}},
			"the image reports itself as alpine but no package database was found, so its OS packages were not checked"},
		{"a distribution this build does not key", []probeLayerEntry{{name: osReleasePath, body: []byte("ID=kali\nVERSION_ID=\"2026.1\"\n")}},
			"the image reports itself as kali but no package database was found, so its OS packages were not checked"},
		{"a status.d database made of links", []probeLayerEntry{
			{name: dpkgStatusDir + "/base-files", link: "/x/base-files"}, {name: dpkgStatusDir + "/libc6", link: "/x/libc6"}},
			"its package database is made of links that were not followed, so its OS packages were not checked"},
		{"a pacman database made of links", []probeLayerEntry{{name: pacmanLocalDir + "/glibc-2.40-1/desc", link: "/x/desc"}},
			"its package database is made of links that were not followed, so its OS packages were not checked"},
		{"an apk database that is a link out of the image", []probeLayerEntry{{name: apkDBPath, link: "/mnt/installed"}},
			apkDBPath + " is a link whose target is not in the image, so its OS packages were not checked"},
		{"a dpkg database that is a link out of the image", []probeLayerEntry{{name: dpkgDBPath, link: "/data/status"}},
			dpkgDBPath + " is a link whose target is not in the image, so its OS packages were not checked"},
	} {
		layer := append(append([]probeLayerEntry{}, c.layer...), npmApp)
		code, doc, stderr := scanD183(t, Options{}, layer)
		if code != 0 || doc.InventoryScope.OSPackages != "not-read" || doc.missingOSDatabase() != c.reason {
			t.Errorf("%s: exit %d, osPackages %q, unread reason %q\n  want 0, not-read, %q\nstderr: %s",
				c.name, code, doc.InventoryScope.OSPackages, doc.missingOSDatabase(), c.reason, stderr)
			continue
		}
		if doc.Summary.TargetIncomplete == 0 {
			t.Errorf("%s: targetIncomplete = 0, want the missing database counted", c.name)
		}
		for name, opts := range map[string]Options{
			"--fail-on-incomplete":        {FailOnIncomplete: true},
			"--fail-on-incomplete=target": {FailOnIncomplete: true, FailOnIncompleteTarget: true},
		} {
			if code, _, _ := scanD183(t, opts, layer); code != 2 {
				t.Errorf("%s, %s: exit = %d, want 2", c.name, name, code)
			}
		}
	}
	// The control: no os-release, no database of any shape, the same npm
	// package. Nothing is incomplete, under either flag.
	for name, opts := range map[string]Options{"": {}, "--fail-on-incomplete": {FailOnIncomplete: true}} {
		code, doc, stderr := scanD183(t, opts, []probeLayerEntry{npmApp})
		if code != 0 || doc.InventoryScope.OSPackages != "none" || doc.missingOSDatabase() != "" || doc.Summary.TargetIncomplete != 0 {
			t.Errorf("no sign of an OS %s: exit %d, osPackages %q, summary %+v\nstderr: %s", name, code, doc.InventoryScope.OSPackages, doc.Summary, stderr)
		}
	}
}

// An RPM distribution without its database is refused as it always was,
// whatever else the image holds: /var/lib/rpm is a link on current RHEL and
// Fedora, and a probe that missed the real directory would find nothing.
func TestRun_D183_AnRPMDistributionWithoutItsDatabaseIsStillRefused(t *testing.T) {
	code, _, stderr := scanD183(t, Options{}, []probeLayerEntry{
		{name: osReleasePath, body: []byte("ID=rhel\nVERSION_ID=\"9.4\"\n")},
		{name: "bin/app", body: bboltBinary(t), mode: 0o755}, npmApp})
	if code != 2 || !strings.Contains(stderr, `reports itself as "rhel", an RPM distribution, but none of`) {
		t.Errorf("exit = %d, want 2 with the RPM sentence\nstderr: %s", code, stderr)
	}
	// This image does hold application packages: the sentence for an image
	// with nothing to read would be false here.
	if strings.Contains(stderr, "none of the application packages") {
		t.Errorf("the RPM refusal claims no application package was found:\n%s", stderr)
	}
}

// A counted skip is something read, so the missing database is not what
// stops the scan; the rule that a scan which evaluated nothing cannot be
// trusted does, with its own sentence.
func TestRun_D183_ACountedSkipAloneIsNotACleanResult(t *testing.T) {
	code, _, stderr := scanD183(t, Options{}, []probeLayerEntry{
		{name: "srv/node_modules/foo/package.json", body: []byte(`{"name":"foo"}`)}})
	if code != 2 || !strings.Contains(stderr, "none of the 1 component(s) could be evaluated") ||
		strings.Contains(stderr, "no supported package database found") {
		t.Errorf("exit = %d, want 2 for a scan that evaluated nothing, not for the database\nstderr: %s", code, stderr)
	}
}

// The notes come in the order they are read: that there is no OS half, then
// what was read, then the binaries whose own module has no version.
func TestRun_D183_TheNotesAreInOrder(t *testing.T) {
	_, _, stderr := scanD183(t, Options{}, []probeLayerEntry{{name: "bin/app", body: bboltBinary(t), mode: 0o755}})
	a := strings.Index(stderr, "note: no OS package database was found")
	b := strings.Index(stderr, "note: an image scan read no OS package plus ")
	c := strings.Index(stderr, "  scan the application's lockfile")
	d := strings.Index(stderr, "note: 1 Go binary(ies) state no version")
	if a < 0 || !(a < b && b < c && c < d) {
		t.Errorf("notes out of order (%d, %d, %d, %d):\n%s", a, b, c, d, stderr)
	}
}

// A binary read whole, directly in a bin directory, with no owner: named as
// a streamed one is.
func TestRun_D183_AnUnownedBinaryInABinDirectoryIsNamed(t *testing.T) {
	code, doc, stderr := scanD183(t, Options{}, alpineLayer(), []probeLayerEntry{{name: "usr/local/bin/tool", body: bboltBinary(t), mode: 0o755}})
	if code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", code, stderr)
	}
	if got := doc.goUnversioned(); len(got) != 1 || got[0] != "usr/local/bin/tool (example.test/probed)" || doc.Summary.NotEvaluated != 1 {
		t.Errorf("unversioned = %v, summary %+v; want the binary named and counted once", got, doc.Summary)
	}
}

// An OS package's binary in a bin directory that is over the per-file limit
// is read as a stream, and is still the OS package's: not counted, not named.
func TestRun_D183_AnOwnedBinaryReadAsAStreamIsNotCounted(t *testing.T) {
	bin := bboltBinary(t)
	lowerLimit(t, &source.MaxFileBytes, int64(len(bin)-1))
	const owned = "P:tool\nV:1.0-r0\nA:x86_64\no:tool\nF:usr/bin\nR:tool\n\n"
	code, doc, stderr := scanD183(t, Options{}, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)}, {name: apkDBPath, body: []byte(apkOneRecord + owned)},
		{name: "usr/bin/tool", body: bin, mode: 0o755}})
	if code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", code, stderr)
	}
	if doc.Summary.NotEvaluated != 0 || len(doc.goUnversioned()) != 0 {
		t.Errorf("summary %+v, unversioned %v; want neither counted nor named", doc.Summary, doc.goUnversioned())
	}
	found := false
	for _, f := range doc.Findings {
		found = found || f.Package.Name == "go.etcd.io/bbolt"
	}
	if !found {
		t.Errorf("the streamed binary's dependencies are still read; findings = %+v", doc.Findings)
	}
}

// A binary's path is the image's own text: a newline or an escape in it does
// not reach the terminal as one.
func TestRun_D183_TheNoteEscapesTheImagesText(t *testing.T) {
	esc, nl := string(rune(27)), string(rune(10))
	name := "app/x" + nl + "error: forged" + esc + "[2Jtool"
	_, doc, stderr := scanD183(t, Options{}, alpineLayer(), []probeLayerEntry{{name: name, body: bboltBinary(t), mode: 0o755}})
	if len(doc.goUnversioned()) != 1 {
		t.Fatalf("unversioned = %v, want the binary", doc.goUnversioned())
	}
	if strings.Contains(stderr, esc) || strings.Contains(stderr, nl+"error: forged") {
		t.Errorf("raw control bytes from the image reached stderr:\n%q", stderr)
	}
}

// The record carries no "unversioned" key when there is none to list.
func TestRun_D183_UnversionedIsOmittedWhenEmpty(t *testing.T) {
	tarPath := t.TempDir() + "/image.tar"
	writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{npmApp})
	var out, errOut bytes.Buffer
	if code := Run(t.Context(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", code, errOut.String())
	}
	if strings.Contains(out.String(), `"unversioned"`) {
		t.Errorf("the document carries an empty unversioned key:\n%s", out.String())
	}
}

// A link in a status.d or pacman database is a package whose record the scan
// did not read, counted as one is when the database has regular files too
// (D54); before, with no regular file beside them, the count was dropped.
func TestRun_D183_LinkOnlyDatabaseRecordsAreCounted(t *testing.T) {
	_, doc, _ := scanD183(t, Options{}, []probeLayerEntry{
		{name: dpkgStatusDir + "/base-files", link: "/x/base-files"}, {name: dpkgStatusDir + "/libc6", link: "/x/libc6"}, npmApp})
	if doc.Summary.NotEvaluated != 2 {
		t.Errorf("notEvaluated = %d, want 2: one per link in status.d", doc.Summary.NotEvaluated)
	}
}

// buildPathlessBinary builds a linux Go binary outside any module: its build
// info names no main module at all, the shape a GOPATH-mode or Bazel build
// leaves.
func buildPathlessBinary(t *testing.T) []byte {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH; this test needs a toolchain to build its fixture")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "tool")
	cmd := exec.Command("go", "build", "-o", bin, "main.go")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GO111MODULE=on", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if gobinary.UnversionedMainOf(data) != "" {
		t.Fatal("the fixture names a main module; it must not, or this test shows nothing")
	}
	return data
}

// A binary that records no main module has nothing to name, and is not
// counted: its toolchain is still read. Both ways a binary is read.
func TestRun_D183_ABinaryWithNoMainModuleIsNeitherCountedNorNamed(t *testing.T) {
	bin := buildPathlessBinary(t)
	for name, path := range map[string]string{"streamed": "app/tool", "whole": "usr/local/bin/tool"} {
		code, doc, stderr := scanD183(t, Options{FailOnIncomplete: true}, alpineLayer(), []probeLayerEntry{{name: path, body: bin, mode: 0o755}})
		if code != 0 || doc.Summary.NotEvaluated != 0 || len(doc.goUnversioned()) != 0 {
			t.Errorf("%s: exit %d, summary %+v, unversioned %v; want 0 and neither counted nor named\nstderr: %s",
				name, code, doc.Summary, doc.goUnversioned(), stderr)
		}
		for _, a := range doc.InventoryScope.ApplicationScope {
			if a.Ecosystem == "Go" && a.State != "read" {
				t.Errorf("%s: Go scope %q, want read: the binary's toolchain was cataloged", name, a.State)
			}
		}
	}
}
