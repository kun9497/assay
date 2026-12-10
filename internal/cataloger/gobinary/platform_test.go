package gobinary

import (
	"bytes"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// D181: every package read from a Go binary carries the platform its build
// info states, whichever reader read it, so the matcher can hold a
// platform-limited advisory against the right binaries.
func TestInventory_PackagesCarryTheBuildPlatform(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		data := buildFor(t, arch)
		whole, _, err := ParseBytes(data, "app")
		if err != nil {
			t.Fatal(err)
		}
		vers, mod, err := ReadStream(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		streamed, _, err := ParseInfo(vers, mod, "app")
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
