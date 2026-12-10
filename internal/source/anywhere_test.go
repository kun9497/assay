package source

import (
	"archive/tar"
	"context"
	"io"
	"path"
	"reflect"
	"strings"
	"testing"
)

// The wide match of these tests: a regular or hardlinked manifest.json
// anywhere. Symlinks are declined, as the image probes decline them.
func wideManifest(name string, h *tar.Header) bool {
	if path.Base(name) != "manifest.json" {
		return false
	}
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeLink:
		return true
	}
	return false
}

func rootedManifest(name string, h *tar.Header) bool {
	return path.Base(name) == "manifest.json" && h.Typeflag == tar.TypeReg
}

func acceptAll(string, []byte) bool { return true }

func anywhere(t *testing.T, img *Image, roots, exact []string) (map[string]FileFromLayer, map[string]Link) {
	t.Helper()
	files, links, err := img.FilesProbedAnywhere(context.Background(), roots, exact, rootedManifest, acceptAll, wideManifest, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return files, links
}

// The rooted pass is unchanged: a manifest outside its roots is not its
// business, whatever FilesProbedAnywhere would make of it.
func TestFilesProbedLinks_StillReadsNothingOutsideItsRoots(t *testing.T) {
	img := imageOf(layerOfOrdered(t, "sha256:one",
		entry{name: "usr/lib/r/manifest.json", body: "in"},
		entry{name: "app/manifest.json", body: "out"},
		hard("srv/manifest.json", "app/manifest.json"),
	))
	files, links, err := img.FilesProbedLinks(context.Background(), []string{"usr/lib/r"}, nil, rootedManifest, acceptAll)
	if err != nil {
		t.Fatal(err)
	}
	if got := namesOf(files); !reflect.DeepEqual(got, []string{"usr/lib/r/manifest.json"}) || len(links) != 0 {
		t.Errorf("rooted pass = %v, links %v; want the root's file alone", got, links)
	}
}

func TestFilesProbedAnywhere_ReadsOutsideTheRoots(t *testing.T) {
	img := imageOf(layerOfOrdered(t, "sha256:one",
		entry{name: "usr/lib/r/manifest.json", body: "in"},
		entry{name: "app/deep/manifest.json", body: "out"},
		entry{name: "app/deep/other.json", body: "no"},
	))
	files, _ := anywhere(t, img, []string{"usr/lib/r"}, nil)
	if got := bodiesOf(t, files); !reflect.DeepEqual(got, map[string]string{"usr/lib/r/manifest.json": "in", "app/deep/manifest.json": "out"}) {
		t.Errorf("files = %v", got)
	}
	if _, _, err := img.FilesProbedAnywhere(context.Background(), []string{"usr/lib/r"}, nil, rootedManifest, acceptAll, nil, nil, nil); err == nil {
		t.Error("a nil wide match was accepted")
	}
}

// The layer rules hold outside the roots as they do under them. Each row is
// a tree a lower layer installed and an upper layer took away in a way that
// leaves no entry at the manifest's own name.
func TestFilesProbedAnywhere_LayerRulesHoldOutsideTheRoots(t *testing.T) {
	lower := layerOfOrdered(t, "sha256:lower", entry{name: "app/pkg/manifest.json", body: "stale"})
	for _, tc := range []struct {
		name  string
		upper []entry
		want  map[string]string
	}{
		{"an ancestor replaced by a symlink, no whiteout",
			[]entry{sym("app", "/srv/app"), {name: "srv/app/pkg/manifest.json", body: "live"}},
			map[string]string{"srv/app/pkg/manifest.json": "live"}},
		{"an ancestor replaced by a regular file", []entry{{name: "app/pkg", body: "a file now"}}, map[string]string{}},
		{"a plain whiteout of an ancestor", []entry{{name: "app/.wh.pkg"}}, map[string]string{}},
		{"an opaque marker on an ancestor", []entry{{name: "app/.wh..wh..opq"}}, map[string]string{}},
		{"an opaque marker on the image root", []entry{{name: ".wh..wh..opq"}}, map[string]string{}},
		{"the manifest's name made a directory by an entry beneath it",
			[]entry{{name: "app/pkg/manifest.json/inner", body: "x"}}, map[string]string{}},
		{"a symlink at the manifest's own name", []entry{sym("app/pkg/manifest.json", "/etc/hostname")}, map[string]string{}},
		{"a newer copy", []entry{{name: "app/pkg/manifest.json", body: "newer"}}, map[string]string{"app/pkg/manifest.json": "newer"}},
		{"an unrelated upper layer", []entry{{name: "etc/hostname", body: "h"}}, map[string]string{"app/pkg/manifest.json": "stale"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := imageOf(lower, layerOfOrdered(t, "sha256:upper", tc.upper...))
			files, _ := anywhere(t, img, []string{"usr/lib/r"}, nil)
			if got := bodiesOf(t, files); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("files = %v, want %v", got, tc.want)
			}
		})
	}
}

// An exact name keeps its link when an upper layer writes beneath the name
// without an entry for it: the image-wide implied-directory rule would
// otherwise erase the lower layer's `lib -> usr/lib`, and with it how the
// image lays out /usr (D162).
func TestFilesProbedAnywhere_AnExactNameIsNotShadowedByWhatIsWrittenBeneathIt(t *testing.T) {
	img := imageOf(
		layerOfOrdered(t, "sha256:lower", sym("lib", "usr/lib"), sym("usr/local/lib", "/opt/lib")),
		layerOfOrdered(t, "sha256:upper",
			entry{name: "lib/foo/bar", body: "x"},
			entry{name: "usr/local/lib/foo/bar", body: "x"}),
	)
	_, links := anywhere(t, img, []string{"usr/lib/r"}, []string{"lib", "usr/local/lib"})
	want := map[string]Link{
		"lib":           {Target: "usr/lib", DiffID: "sha256:lower"},
		"usr/local/lib": {Target: "/opt/lib", DiffID: "sha256:lower"},
	}
	if !reflect.DeepEqual(links, want) {
		t.Errorf("links = %v, want %v", links, want)
	}
}

// A hardlink entry the wide match accepts is returned as a link with its
// target and layer, for the caller to read at its own name.
func TestFilesProbedAnywhere_ReturnsAMatchedHardlinkAsALink(t *testing.T) {
	img := imageOf(layerOfOrdered(t, "sha256:one",
		entry{name: "root/store/ab/cdef", body: "bytes"},
		hard("srv/app/pkg/manifest.json", "root/store/ab/cdef"),
		sym("srv/app/alias/manifest.json", "../pkg/manifest.json"),
	))
	files, links := anywhere(t, img, []string{"usr/lib/r"}, nil)
	if len(files) != 0 {
		t.Errorf("files = %v, want none: the store's name is no manifest", namesOf(files))
	}
	want := map[string]Link{"srv/app/pkg/manifest.json": {Target: "root/store/ab/cdef", Hard: true, DiffID: "sha256:one"}}
	if !reflect.DeepEqual(links, want) {
		t.Errorf("links = %v, want %v (the symlink is declined, not recorded)", links, want)
	}
}

// EntryPath is the name a read ends at: moved by a symlink at the name or
// at an ancestor, not by a hardlink.
func TestFiles_EntryPath(t *testing.T) {
	img := imageOf(layerOfOrdered(t, "sha256:one",
		entry{name: "b/c", body: "one"},
		sym("a", "b/c"),
		entry{name: "store/x", body: "two"},
		hard("h", "store/x"),
		sym("s", "h"),
		sym("dir", "real"),
		entry{name: "real/f", body: "three"},
		entry{name: "plain", body: "four"},
		sym("up", "real/../b/c"),
	))
	got, err := img.Files(context.Background(), []string{"a", "h", "s", "dir/f", "plain", "up"})
	if err != nil {
		t.Fatal(err)
	}
	for want, entryPath := range map[string]string{
		"a":     "b/c",
		"h":     "h",
		"s":     "h",
		"dir/f": "real/f",
		"plain": "plain",
		"up":    "b/c",
	} {
		f, ok := got[want]
		if !ok {
			t.Errorf("%s: not read", want)
			continue
		}
		if f.EntryPath != entryPath {
			t.Errorf("%s: EntryPath = %q, want %q", want, f.EntryPath, entryPath)
		}
	}
}

// A digested entry is read as a stream and kept as what the caller made of
// it: the per-file limit does not apply to the file, what is kept is
// charged to the scan, and an entry the digest does not keep still shadows
// a lower layer's file at its name.
func TestFilesProbedAnywhere_Digest(t *testing.T) {
	oldFile, oldScan := MaxFileBytes, MaxScanBytes
	MaxFileBytes, MaxScanBytes = 8, 64
	defer func() { MaxFileBytes, MaxScanBytes = oldFile, oldScan }()

	wide := func(name string, h *tar.Header) bool { return path.Ext(name) == ".bin" && h.Typeflag == tar.TypeReg }
	first := func(name string, h *tar.Header) func(io.Reader) ([]byte, bool) {
		if path.Ext(name) != ".bin" {
			return nil
		}
		return func(r io.Reader) ([]byte, bool) {
			b := make([]byte, 4)
			if _, err := io.ReadFull(r, b); err != nil || string(b) == "skip" {
				return nil, false
			}
			return b, true
		}
	}
	big := "keep" + string(make([]byte, 4096))
	img := imageOf(
		layerOfOrdered(t, "sha256:l0", entry{name: "app/a.bin", body: big}, entry{name: "app/b.bin", body: big}),
		layerOfOrdered(t, "sha256:l1", entry{name: "app/b.bin", body: "skip" + big}, entry{name: "app/c.bin", body: big}),
	)
	files, _, err := img.FilesProbedAnywhere(context.Background(), []string{"usr/lib/r"}, nil, rootedManifest, acceptAll, wide, nil, first)
	if err != nil {
		t.Fatalf("a 4 KiB file digested to four bytes failed under an 8-byte per-file limit: %v", err)
	}
	if got := bodiesOf(t, files); !reflect.DeepEqual(got, map[string]string{"app/a.bin": "keep", "app/c.bin": "keep"}) {
		t.Errorf("files = %v, want a and c digested and b shadowed by the one not kept", got)
	}
	if img.read != 8 {
		t.Errorf("charged %d bytes, want the 8 that were kept", img.read)
	}

	// What is kept counts against the scan's budget.
	MaxScanBytes = 7
	img2 := imageOf(layerOfOrdered(t, "sha256:l0", entry{name: "app/a.bin", body: big}, entry{name: "app/c.bin", body: big}))
	if _, _, err := img2.FilesProbedAnywhere(context.Background(), []string{"usr/lib/r"}, nil, rootedManifest, acceptAll, wide, nil, first); err == nil || !strings.Contains(err.Error(), "per-scan limit") {
		t.Errorf("err = %v, want the per-scan limit", err)
	}
}
