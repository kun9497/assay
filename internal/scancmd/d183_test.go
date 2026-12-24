package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

type d183Doc struct {
	Findings []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
	} `json:"findings"`
	Unread []struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	} `json:"unread"`
	Summary struct {
		NotEvaluated     int `json:"notEvaluated"`
		TargetIncomplete int `json:"targetIncomplete"`
	} `json:"summary"`
	InventoryScope struct {
		OSPackages       string `json:"osPackages"`
		ApplicationScope []struct {
			Ecosystem   string   `json:"ecosystem"`
			State       string   `json:"state"`
			Unversioned []string `json:"unversioned"`
		} `json:"applicationScope"`
	} `json:"inventoryScope"`
}

func scanD183(t *testing.T, opts Options, layers ...[]probeLayerEntry) (int, d183Doc, string) {
	t.Helper()
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, layers...)
	opts.Output = "json"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, opts, &out, &errOut)
	var doc d183Doc
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode: %v\n%s", err, out.String())
		}
	}
	return code, doc, errOut.String()
}

func (d d183Doc) goUnversioned() []string {
	for _, a := range d.InventoryScope.ApplicationScope {
		if a.Ecosystem == "Go" {
			return a.Unversioned
		}
	}
	return nil
}

// D183, the caller first. An image that is a Go binary and nothing else --
// no os-release, no package database, the shape prometheus and node-exporter
// ship in -- is scanned: the binary's modules are judged, and the report
// says no OS package was. Before, it was refused with exit 2.
func TestRun_D183_AnImageWithNoOSDatabaseIsScanned(t *testing.T) {
	code, doc, stderr := scanD183(t, Options{}, []probeLayerEntry{{name: "bin/app", body: bboltBinary(t), mode: 0o755}})
	if code != 0 {
		t.Fatalf("exit = %d, want 0\nstderr: %s", code, stderr)
	}
	found := false
	for _, f := range doc.Findings {
		found = found || f.Package.Name == "go.etcd.io/bbolt"
	}
	if !found {
		t.Errorf("the binary's bbolt is not a finding: %+v", doc.Findings)
	}
	if doc.InventoryScope.OSPackages != "none" {
		t.Errorf("osPackages = %q, want none", doc.InventoryScope.OSPackages)
	}
	for _, u := range doc.Unread {
		if u.Path == missingOSDatabasePath {
			t.Errorf("an image naming no distribution has no OS packages to have missed: %+v", u)
		}
	}
	if !strings.Contains(stderr, "note: no OS package database was found in the image, so no OS package was checked\n") ||
		!strings.Contains(stderr, "note: an image scan read no OS package plus ") {
		t.Errorf("stderr does not say the OS half is absent:\n%s", stderr)
	}
}

// Nothing read at all is still refused: an empty inventory is never a clean
// result (D43), with or without a package database.
func TestRun_D183_AnImageWithNothingToReadIsStillRefused(t *testing.T) {
	for name, layer := range map[string][]probeLayerEntry{
		"nothing":              {{name: "etc/motd", body: []byte("hello\n")}},
		"a C program":          {{name: "bin/app", body: append([]byte("\x7fELF"), bytes.Repeat([]byte{0}, 4096)...), mode: 0o755}},
		"an Alpine os-release": {{name: osReleasePath, body: []byte(osReleaseAlpine319)}},
	} {
		code, _, stderr := scanD183(t, Options{}, layer)
		if code != 2 || !strings.Contains(stderr, "no supported package database found") {
			t.Errorf("%s: exit = %d, want 2 naming the missing database\nstderr: %s", name, code, stderr)
		}
		// The database is half of what was looked for. The sentence says
		// the other half found nothing either, and what to scan instead,
		// in one error line.
		const rest = "; and none of the application packages an image scan reads " +
			"(npm, Python, Go binaries with build info, Ruby gems, Composer, NuGet, Java archives and the pom.properties of an unpacked application, Bitnami markers), " +
			"so there is nothing to check: scan the application's lockfile, directory or binary, or an SBOM of the image\n"
		if !strings.HasSuffix(stderr, rest) || strings.Count(stderr, "error: ") != 1 {
			t.Errorf("%s: the refusal does not say what else was looked for:\n%s", name, stderr)
		}
	}
}

// An image that names a distribution this build keys advisories for, and
// carries no database: its OS packages exist and were not listed. The scan
// goes on for the binary, says the OS half was not read, lists it unread,
// and --fail-on-incomplete turns it into exit 2.
func TestRun_D183_ADistributionWithoutItsDatabaseIsIncomplete(t *testing.T) {
	layer := []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: "bin/app", body: bboltBinary(t), mode: 0o755},
	}
	code, doc, stderr := scanD183(t, Options{}, layer)
	if code != 0 || doc.InventoryScope.OSPackages != "not-read" {
		t.Fatalf("exit %d, osPackages %q; want 0 and not-read\nstderr: %s", code, doc.InventoryScope.OSPackages, stderr)
	}
	listed := false
	for _, u := range doc.Unread {
		if u.Path == missingOSDatabasePath && strings.Contains(u.Reason, "reports itself as alpine") {
			listed = true
		}
	}
	if !listed {
		t.Errorf("unread = %+v, want the missing OS database", doc.Unread)
	}
	if !strings.Contains(stderr, "note: the image names an OS distribution but its package database was not found, so its OS packages were not checked\n") {
		t.Errorf("stderr:\n%s", stderr)
	}
	if code, _, _ := scanD183(t, Options{FailOnIncomplete: true}, layer); code != 2 {
		t.Errorf("--fail-on-incomplete: exit = %d, want 2", code)
	}
}

// D183: a Go binary no OS package installed is the application, and a main
// module with no version is the one module nothing was compared for. It is
// a counted skip and is named; the same binary installed by an OS package
// is the OS inventory's, and is neither.
func TestRun_D183_AnUnversionedMainModuleIsCountedAndNamed(t *testing.T) {
	bin := bboltBinary(t)
	code, doc, stderr := scanD183(t, Options{}, alpineLayer(), []probeLayerEntry{{name: "app/tool", body: bin, mode: 0o755}})
	if code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", code, stderr)
	}
	if doc.Summary.NotEvaluated != 1 || doc.Summary.TargetIncomplete != 1 {
		t.Errorf("summary = %+v, want the main module counted once", doc.Summary)
	}
	if got := doc.goUnversioned(); len(got) != 1 || got[0] != "app/tool (example.test/probed)" {
		t.Errorf("unversioned = %v, want the binary and its module", got)
	}
	const line = "note: 1 Go binary(ies) state no version for their own module (app/tool (example.test/probed)): advisories for the program itself were not checked, its dependencies and toolchain were\n"
	if !strings.Contains(stderr, line) {
		t.Errorf("stderr lacks the line:\n%s", stderr)
	}

	// Owned by an OS package, in a bin directory: read for its
	// dependencies as before (D162), and its main module is not counted.
	const owned = "P:tool\nV:1.0-r0\nA:x86_64\no:tool\nF:usr/bin\nR:tool\n\n"
	code, doc, stderr = scanD183(t, Options{},
		[]probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseAlpine319)}, {name: apkDBPath, body: []byte(apkOneRecord + owned)},
			{name: "usr/bin/tool", body: bin, mode: 0o755}})
	if code != 0 {
		t.Fatalf("owned: exit = %d\nstderr: %s", code, stderr)
	}
	if doc.Summary.NotEvaluated != 0 || len(doc.goUnversioned()) != 0 || strings.Contains(stderr, "state no version for their own module") {
		t.Errorf("owned: summary %+v, unversioned %v; want neither counted nor named\nstderr: %s", doc.Summary, doc.goUnversioned(), stderr)
	}
	found := false
	for _, f := range doc.Findings {
		found = found || f.Package.Name == "go.etcd.io/bbolt"
	}
	if !found {
		t.Errorf("owned: the binary's dependencies are still read; findings = %+v", doc.Findings)
	}
}
