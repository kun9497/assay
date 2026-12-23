package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/source"
)

// goInventory runs the application probes over layers (lowest first) and
// returns the paths go.etcd.io/bbolt was found at, sorted, with the Go
// scope record and the image for its unread list.
func goInventory(t *testing.T, owned func(*source.Image) *fileOwners, layers ...[]probeLayerEntry) ([]string, string, *int, *source.Image) {
	t.Helper()
	img := &source.Image{}
	for i, es := range layers {
		img.Layers = append(img.Layers, layerWithModes(t, "sha256:layer"+string(rune('a'+i)), es))
	}
	o := newFileOwners(img)
	if owned != nil {
		o = owned(img)
	}
	pkgs, _, scope, _, err := catalogApplicationProbes(context.Background(), img, o, nil)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, p := range pkgs {
		if p.Name == "go.etcd.io/bbolt" {
			for _, l := range p.Locations {
				paths = append(paths, l.Path+" "+l.LayerDigest)
			}
		}
	}
	sort.Strings(paths)
	state, ownedCount := "", (*int)(nil)
	for _, s := range scope {
		if s.Ecosystem == "Go" {
			state, ownedCount = s.State, s.OSOwned
		}
	}
	return paths, state, ownedCount, img
}

func bboltBinary(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// D180 stage 2: a Go binary is read wherever it is, located at its path in
// its own layer, and what a later layer took away is not installed.
func TestProbes_D180_GoBinariesAnywhere(t *testing.T) {
	bin := bboltBinary(t)
	c := append([]byte("\x7fELF\x02\x01\x01"), bytes.Repeat([]byte{0}, 4096)...)
	lower := []probeLayerEntry{
		{name: "app/server", body: bin, mode: 0o755},
		{name: "usr/share/tool/bin/tool", body: bin, mode: 0o775},
		{name: "kube-state-metrics", body: bin, mode: 0o755},
		// Not Go binaries, not read as ones: an ELF that is not Go, a
		// script, the same bytes without an execute bit, a file too small
		// to be a program.
		{name: "app/c-program", body: c, mode: 0o755},
		{name: "app/run.sh", body: []byte("#!/bin/sh\n" + strings.Repeat("echo x\n", 200)), mode: 0o755},
		{name: "app/server.bak", body: bin, mode: 0o644},
		{name: "app/tiny", body: bin[:512], mode: 0o755},
	}
	all := []string{"app/server sha256:layera", "kube-state-metrics sha256:layera", "usr/share/tool/bin/tool sha256:layera"}
	for _, tc := range []struct {
		name  string
		upper []probeLayerEntry
		want  []string
	}{
		{"one layer", nil, all},
		{"an unrelated layer above", []probeLayerEntry{{name: "etc/hostname", body: []byte("h"), mode: 0o644}}, all},
		{"whited out above", []probeLayerEntry{{name: "app/.wh.server"}, {name: ".wh.kube-state-metrics"}},
			[]string{"usr/share/tool/bin/tool sha256:layera"}},
		{"its directory replaced by a symlink above", []probeLayerEntry{{name: "app", link: "/srv"}},
			[]string{"kube-state-metrics sha256:layera", "usr/share/tool/bin/tool sha256:layera"}},
		{"replaced by a script above", []probeLayerEntry{{name: "app/server", body: []byte("#!/bin/sh\n" + strings.Repeat("echo x\n", 200)), mode: 0o755}},
			[]string{"kube-state-metrics sha256:layera", "usr/share/tool/bin/tool sha256:layera"}},
		{"replaced by a copy without the execute bit above", []probeLayerEntry{{name: "app/server", body: bin, mode: 0o644}},
			[]string{"kube-state-metrics sha256:layera", "usr/share/tool/bin/tool sha256:layera"}},
		{"rebuilt above", []probeLayerEntry{{name: "app/server", body: bin, mode: 0o755}},
			[]string{"app/server sha256:layerb", "kube-state-metrics sha256:layera", "usr/share/tool/bin/tool sha256:layera"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			layers := [][]probeLayerEntry{lower}
			if tc.upper != nil {
				layers = append(layers, tc.upper)
			}
			got, state, owned, img := goInventory(t, nil, layers...)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("bbolt at %v, want %v", got, tc.want)
			}
			if state != "read" || owned == nil || *owned != 0 {
				t.Errorf("Go record: state %q osOwned %v, want read and 0", state, owned)
			}
			if un := img.Unresolved(); len(un) != 0 {
				t.Errorf("unread = %+v, want none", un)
			}
		})
	}
}

// A Go binary is read as a stream: neither the per-file limit nor the
// scan's budget is spent on its bytes. In a bin directory a binary under
// the limit is still read whole, as before; over it, it was not read at
// all (hashicorp/vault's /bin/vault), and is now.
func TestProbes_D180_GoBinariesOverTheLimitsAreRead(t *testing.T) {
	bin := bboltBinary(t)
	lowerLimit(t, &source.MaxFileBytes, int64(len(bin)/2))
	lowerLimit(t, &source.MaxScanBytes, int64(len(bin)/2))
	got, state, _, _ := goInventory(t, nil, []probeLayerEntry{
		{name: "bin/vault", body: bin, mode: 0o755},
		{name: "app/server", body: bin, mode: 0o755},
	})
	want := []string{"app/server sha256:layera", "bin/vault sha256:layera"}
	if !reflect.DeepEqual(got, want) || state != "read" {
		t.Errorf("bbolt at %v (Go %q), want %v read", got, state, want)
	}
}

// A Go binary the stream cannot finish is said, never passed over: listed
// unread with its reason, the Go record partial, and the strict gate on
// the target sees it. Built before Go 1.18 is the case there is.
func TestRun_D180_AGoBinaryThatCannotBeReadIsListed(t *testing.T) {
	bin := bboltBinary(t)
	at := bytes.Index(bin, []byte("\xff Go buildinf:"))
	if at < 0 {
		t.Fatal("no build info in the fixture")
	}
	old := append([]byte(nil), bin...)
	old[at+15] &^= 0x2 // the pre-1.18 header: pointers, not inline strings
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(),
		probeLayerEntry{name: "app/old-server", body: old, mode: 0o755}))

	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0 without a gate\nstderr: %s", code, errOut.String())
	}
	var doc struct {
		Unread []struct {
			Path   string `json:"path"`
			Reason string `json:"reason"`
		} `json:"unread"`
		InventoryScope struct {
			ApplicationScope []struct {
				Ecosystem string `json:"ecosystem"`
				State     string `json:"state"`
			} `json:"applicationScope"`
		} `json:"inventoryScope"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Unread) != 1 || doc.Unread[0].Path != "app/old-server" || !strings.Contains(doc.Unread[0].Reason, "before Go 1.18") {
		t.Errorf("unread = %+v, want app/old-server with the Go 1.18 reason", doc.Unread)
	}
	for _, a := range doc.InventoryScope.ApplicationScope {
		if a.Ecosystem == "Go" && a.State != "partial" {
			t.Errorf("Go state = %q, want partial", a.State)
		}
	}
	if !strings.Contains(errOut.String(), "Go binaries anywhere in the image (some could not be read, listed unread)") {
		t.Errorf("the note does not say a Go binary was not read:\n%s", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 2 {
		t.Errorf("exit under --fail-on-incomplete = %d, want 2\nstderr: %s", code, errOut.String())
	}

	// The same binary directly in a bin directory is read whole, as it
	// always was: debug/buildinfo follows the pointers.
	tar2 := filepath.Join(t.TempDir(), "image2.tar")
	writeLayeredProbeImage(t, tar2, append(alpineLayer(),
		probeLayerEntry{name: "usr/bin/old-server", body: pointerHeaderBinary(t, bin), mode: 0o755}))
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tar2, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code == 2 {
		t.Errorf("a pre-1.18 header in a bin directory is listed unread; it is read whole there\nstderr: %s", errOut.String())
	}
}

// Rule 5 for Go: outside the bin directories a binary an OS package
// installed is left to the OS inventory and counted; directly in a bin
// directory D162 stands and it is reported with its owner.
func TestRun_D180_OSOwnedGoBinariesOutsideTheBinDirectories(t *testing.T) {
	bin := bboltBinary(t)
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:tool\nV:1.0-r0\nA:x86_64\no:tool\n" +
		"F:usr/lib/tool\nR:tool-helper\n" +
		"F:usr/bin\nR:tool\n\n"
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: "usr/lib/tool/tool-helper", body: bin, mode: 0o755},
		{name: "usr/bin/tool", body: bin, mode: 0o755},
		{name: "app/server", body: bin, mode: 0o755},
	})
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", code, errOut.String())
	}
	var paths []string
	for _, f := range decodeProbe(t, out.String()).Findings {
		if f.Package.Name == "go.etcd.io/bbolt" {
			for _, l := range f.Package.Locations {
				paths = append(paths, l.Path)
			}
		}
	}
	sort.Strings(paths)
	if want := []string{"app/server", "usr/bin/tool"}; !reflect.DeepEqual(paths, want) {
		t.Errorf("bbolt at %v, want %v (the apk-owned helper outside the bin directories left to the OS inventory)", paths, want)
	}
	var doc struct {
		InventoryScope struct {
			ApplicationScope []struct {
				Ecosystem string `json:"ecosystem"`
				OSOwned   *int   `json:"osOwned"`
			} `json:"applicationScope"`
		} `json:"inventoryScope"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, a := range doc.InventoryScope.ApplicationScope {
		if a.Ecosystem == "Go" && (a.OSOwned == nil || *a.OSOwned != 1) {
			t.Errorf("Go osOwned = %v, want 1", a.OSOwned)
		}
	}
}

// The application's Go findings reach the gate: an image whose only
// vulnerable code is a Go binary under /app exited 0.
func TestRun_D180_GoFindingsOutsideTheBinDirectoriesReachTheGate(t *testing.T) {
	bin := bboltBinary(t)
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(), probeLayerEntry{name: "app/server", body: bin, mode: 0o755}))
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d\nstderr: %s", code, errOut.String())
	}
	found := false
	for _, f := range decodeProbe(t, out.String()).Findings {
		if f.Package.Name == "go.etcd.io/bbolt" && len(f.Package.Locations) == 1 && f.Package.Locations[0].Path == "app/server" && f.Package.Locations[0].LayerDigest != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("no bbolt finding at app/server with its layer:\n%s", out.String())
	}
}

// A binary over the per-file limit directly in a bin directory is read as
// a stream, and is still the bin directories' to report: an OS package
// that owns it does not take it out (D162), as it does not for a binary
// under the limit there.
func TestProbes_D180_AnOwnedOversizeBinaryInABinDirectoryIsStillReported(t *testing.T) {
	bin := bboltBinary(t)
	lowerLimit(t, &source.MaxFileBytes, int64(len(bin)/2))
	const apkFiles = "P:vault\nV:1.0-r0\nA:x86_64\no:vault\nF:bin\nR:vault\nF:opt/vault\nR:helper\n\n"
	got, state, owned, _ := goInventory(t, func(img *source.Image) *fileOwners {
		o := newFileOwners(img)
		vault := []pkgmeta.Package{{Name: "vault", Version: "1.0-r0", Ecosystem: "Alpine:v3.19"}}
		if err := o.fromAPK([]byte(apkFiles), vault, "sha256:layera"); err != nil {
			t.Fatal(err)
		}
		return o
	}, []probeLayerEntry{
		{name: "bin/vault", body: bin, mode: 0o755},
		{name: "opt/vault/helper", body: bin, mode: 0o755},
	})
	if want := []string{"bin/vault sha256:layera"}; !reflect.DeepEqual(got, want) || state != "read" || owned == nil || *owned != 1 {
		t.Errorf("bbolt at %v, Go %q, osOwned %v; want %v read, and the owned helper outside the bin directories counted once", got, state, owned, want)
	}
}
