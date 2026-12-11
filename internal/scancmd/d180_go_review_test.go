package scancmd

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/source"
)

// oldFormat is a Go binary with the pre-1.18 build-info header, which the
// stream reader cannot finish.
func oldFormat(t *testing.T, bin []byte) []byte {
	t.Helper()
	at := bytes.Index(bin, []byte("\xff Go buildinf:"))
	if at < 0 {
		t.Fatal("no build info in the fixture")
	}
	old := append([]byte(nil), bin...)
	old[at+15] &^= 0x2
	return old
}

func apkOwning(t *testing.T, files string, names ...string) func(*source.Image) *fileOwners {
	return func(img *source.Image) *fileOwners {
		o := newFileOwners(img)
		var pkgs []pkgmeta.Package
		for _, n := range names {
			pkgs = append(pkgs, pkgmeta.Package{Name: n, Version: "1.0-r0", Ecosystem: "Alpine:v3.19"})
		}
		if err := o.fromAPK([]byte(files), pkgs, "sha256:layera"); err != nil {
			t.Fatal(err)
		}
		return o
	}
}

// D180 review: rule 5 comes before the question of whether the build info
// could be read. An OS package's own binary outside the bin directories is
// the OS inventory's; one the stream could not finish was listed unread and
// made the Go record partial, for a file that is not the application's.
func TestProbes_D180_AnOwnedBinaryThatCannotBeReadIsLeftToTheOS(t *testing.T) {
	bin := bboltBinary(t)
	const files = "P:tool\nV:1.0-r0\nA:x86_64\no:tool\nF:usr/lib/tool\nR:tool-helper\n\n"
	got, state, owned, img := goInventory(t, apkOwning(t, files, "tool"), []probeLayerEntry{
		{name: "usr/lib/tool/tool-helper", body: oldFormat(t, bin), mode: 0o755},
	})
	if len(got) != 0 || state != "read" || owned == nil || *owned != 1 {
		t.Errorf("bbolt at %v, Go %q, osOwned %v; want nothing reported, read, 1 left to the OS", got, state, owned)
	}
	if un := img.Unresolved(); len(un) != 0 {
		t.Errorf("unread = %+v, want none: the file is the OS package's", un)
	}
	// The same file with no owner is listed.
	_, state, _, img = goInventory(t, nil, []probeLayerEntry{
		{name: "usr/lib/tool/tool-helper", body: oldFormat(t, bin), mode: 0o755},
	})
	if un := img.Unresolved(); len(un) != 1 || state != "partial" {
		t.Errorf("unowned control: unread %+v, Go %q; want one unread and partial", un, state)
	}
}

// An image whose only Go binary is an OS package's, outside the bin
// directories: the probe found Go content there and left it to the OS, so
// the record is read, not none.
func TestProbes_D180_AnOwnedBinaryAloneIsReadNotNone(t *testing.T) {
	bin := bboltBinary(t)
	const files = "P:tool\nV:1.0-r0\nA:x86_64\no:tool\nF:usr/lib/tool\nR:tool-helper\n\n"
	got, state, owned, _ := goInventory(t, apkOwning(t, files, "tool"), []probeLayerEntry{
		{name: "usr/lib/tool/tool-helper", body: bin, mode: 0o755},
	})
	if len(got) != 0 || state != "read" || owned == nil || *owned != 1 {
		t.Errorf("bbolt at %v, Go %q, osOwned %v; want nothing reported, read, 1", got, state, owned)
	}
}

// D180 review: a manifest with an execute bit is still a manifest. The
// stream reader is for executables that are nothing else; handed a 0755
// package.json or METADATA of a kilobyte or more it kept nothing, and the
// package was gone.
func TestProbes_D180_ExecutableManifestsAreStillManifests(t *testing.T) {
	pad := bytes.Repeat([]byte(" "), 2048)
	npm := append([]byte(`{"name":"lodash","version":"4.17.20"}`), pad...)
	py := append(pyMeta("requests", "2.31.0"), pad...)
	app := append([]byte(`{"name":"theapp","version":"1.0.0"}`), pad...)
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		{name: "app/node_modules/lodash/package.json", body: npm, mode: 0o755},
		{name: "app/package.json", body: app, mode: 0o755},
		{name: "opt/venv/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA", body: py, mode: 0o755},
		{name: "usr/lib/node_modules/npm/package.json", body: append([]byte(`{"name":"npm","version":"10.0.0"}`), pad...), mode: 0o755},
	})}}
	pkgs, _, _, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range pkgs {
		got[p.Name+"@"+p.Version] = true
	}
	for _, want := range []string{"lodash@4.17.20", "theapp@1.0.0", "requests@2.31.0", "npm@10.0.0"} {
		if !got[want] {
			t.Errorf("%s was not cataloged: %v", want, got)
		}
	}
}

// D180 review: an ownership list over the per-file limit is declined at its
// header, as it always was, with or without an execute bit. Taken for an
// executable to look into, it was read whole and failed the scan.
func TestRun_D180_AnOversizeExecutableOwnershipListDoesNotFailTheScan(t *testing.T) {
	lowerLimit(t, &source.MaxFileBytes, 4<<10)
	big := bytes.Repeat([]byte("/usr/bin/x\n"), 1024)
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(),
		probeLayerEntry{name: "var/lib/dpkg/info/foo.list", body: big, mode: 0o755},
		probeLayerEntry{name: "var/lib/pacman/local/foo-1.0-1/files", body: big, mode: 0o755}))
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0: the lists are declined, not read\nstderr: %s", code, errOut.String())
	}
}
