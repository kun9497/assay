package gobinary

import (
	"bytes"
	"runtime"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// D181: every package read from a Go binary carries the platform its build
// info states, whichever reader read it, so the matcher can hold a
// platform-limited advisory against the right binaries.
func TestInventory_PackagesCarryTheBuildPlatform(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		data := buildFor(t, arch)
		whole, _, err := ParseBytes(data, "app", false)
		if err != nil {
			t.Fatal(err)
		}
		vers, mod, err := ReadStream(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		streamed, _, err := ParseInfo(vers, mod, "app", false)
		if err != nil {
			t.Fatal(err)
		}
		for name, pkgs := range map[string][]pkgmeta.Package{"whole": whole.Packages, "streamed": streamed.Packages} {
			if len(pkgs) == 0 {
				t.Fatalf("%s %s: no packages", arch, name)
			}
			sawStdlib := false
			for _, p := range pkgs {
				if p.GoOS != "linux" || p.GoArch != arch {
					t.Errorf("%s %s: %s built for %q/%q, want linux/%s", arch, name, p.Name, p.GoOS, p.GoArch, arch)
				}
				sawStdlib = sawStdlib || p.Name == stdlibName
			}
			if !sawStdlib {
				t.Errorf("%s %s: no stdlib package to carry the platform", arch, name)
			}
		}
	}
}

// A linked module carries the platform as the standard library does: an
// advisory limited to a platform is as often a module's.
func TestParse_ALinkedModuleCarriesTheBuildPlatform(t *testing.T) {
	bin := buildFixtureNoVCS(t,
		"module example.test/app\n\ngo 1.26\n\nrequire go.etcd.io/bbolt v1.5.0\n",
		"package main\n\nimport _ \"go.etcd.io/bbolt\"\n\nfunc main() {}\n")
	tgt, _, _, err := Parse(bin)
	if err != nil {
		t.Fatal(err)
	}
	dep := find(t, tgt, "go.etcd.io/bbolt")
	if dep.GoOS != runtime.GOOS || dep.GoArch != runtime.GOARCH {
		t.Errorf("bbolt built for %q/%q, want the host's %s/%s", dep.GoOS, dep.GoArch, runtime.GOOS, runtime.GOARCH)
	}
}

// A universal binary: a package in both slices is on no single
// architecture, so it carries none and an advisory limited to one still
// reaches it; a package in one slice alone keeps that slice's. Both are
// darwin.
func TestParse_UniversalBinaryPlatform(t *testing.T) {
	amd, arm := darwinSlices(t)
	for name, order := range map[string][]fatSlice{
		"amd64 first": {{cpuAmd64, amd}, {cpuArm64, arm}},
		"arm64 first": {{cpuArm64, arm}, {cpuAmd64, amd}},
	} {
		tgt, _, _, err := Parse(writeFile(t, fatBytes(order)))
		if err != nil {
			t.Fatal(err)
		}
		if std := find(t, tgt, stdlibName); std.GoOS != "darwin" || std.GoArch != "" {
			t.Errorf("%s: stdlib built for %q/%q, want darwin and no single architecture", name, std.GoOS, std.GoArch)
		}
		if dep := find(t, tgt, "go.etcd.io/bbolt"); dep.GoOS != "darwin" || dep.GoArch != "arm64" {
			t.Errorf("%s: bbolt built for %q/%q, want darwin/arm64, the one slice it is in", name, dep.GoOS, dep.GoArch)
		}
	}
}
