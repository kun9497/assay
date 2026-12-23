package source

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"maps"
	"testing"
)

// A directory collected by name is gone once an upper layer put something
// that is not a directory at it or at an ancestor of it: the changeset rules
// keep an existing path under a new entry only when both are directories. The
// collection still returned what lower layers held there, so a status.d the
// image does not have was reported as its second dpkg database (review of
// 2026-12-23, inv-F1), and pacman's database, dpkg's journal and Bitnami's
// markers were read from the replaced copy (inv-F2).
func TestCollect_ANonDirectoryAtTheRootOrAboveItHidesTheLayersBelow(t *testing.T) {
	const root = "a/b/c/db"
	ctx := context.Background()
	walkers := []struct {
		name string
		// one and two are two names under root the walker takes.
		one, two string
		call     func(*Image) (map[string]FileFromLayer, int, error)
	}{
		{"FilesUnder", root + "/one", root + "/two", func(img *Image) (map[string]FileFromLayer, int, error) {
			return img.FilesUnder(ctx, root)
		}},
		{"FilesNamed", root + "/one/desc", root + "/two/desc", func(img *Image) (map[string]FileFromLayer, int, error) {
			return img.FilesNamed(ctx, root, "desc")
		}},
		{"FilesMatching", root + "/x/.spdx-one.spdx", root + "/x/y/.spdx-two.spdx", func(img *Image) (map[string]FileFromLayer, int, error) {
			return img.FilesMatching(ctx, root, ".spdx-", ".spdx")
		}},
		{"FilesProbed", root + "/one", root + "/two", func(img *Image) (map[string]FileFromLayer, int, error) {
			return img.FilesProbed(ctx, []string{root}, func(string, *tar.Header) bool { return true }, func(string, []byte) bool { return true })
		}},
	}
	for _, w := range walkers {
		old := []entry{{name: w.one, body: "OLD"}, {name: w.two, body: "OLD"}}
		fresh := entry{name: w.one, body: "NEW"}
		both := map[string]string{w.one: "OLD", w.two: "OLD"}
		onlyNew := map[string]string{w.one: "NEW"}
		newOverOld := map[string]string{w.one: "NEW", w.two: "OLD"}
		dir := func(name string) entry { return node(name+"/", tar.TypeDir) }

		for _, tc := range []struct {
			name   string
			layers [][]entry // above the lower layer that holds old
			want   map[string]string
		}{
			{"a symlink at the directory", [][]entry{{sym(root, "/moved")}}, nil},
			{"a symlink at its parent", [][]entry{{sym("a/b/c", "/moved")}}, nil},
			{"a symlink at its grandparent", [][]entry{{sym("a/b", "../moved")}}, nil},
			{"a symlink at the first component", [][]entry{{sym("a", "moved")}}, nil},
			{"a regular file at the directory", [][]entry{{{name: root, body: "x"}}}, nil},
			{"a regular file at the parent", [][]entry{{{name: "a/b/c", body: "x"}}}, nil},
			{"a hardlink at the parent", [][]entry{{{name: "f", body: "x"}, hard("a/b/c", "f")}}, nil},
			{"a FIFO at the parent", [][]entry{{node("a/b/c", tar.TypeFifo)}}, nil},
			{"a device at the directory", [][]entry{{node(root, tar.TypeChar)}}, nil},

			// The layer's own entries stand on either side of the link, as they
			// do beside a whiteout; what lower layers hold does not.
			{"the link before the layer's own entry", [][]entry{{sym("a/b/c", "/moved"), fresh}}, onlyNew},
			{"the link after the layer's own entry", [][]entry{{fresh, sym("a/b/c", "/moved")}}, onlyNew},

			// A directory put back holds what is written from there up, and
			// never what the link replaced.
			{"a directory above the link", [][]entry{{sym("a/b/c", "/moved")}, {dir("a/b/c")}}, nil},
			{"a directory above the link, with an entry", [][]entry{{sym("a/b/c", "/moved")}, {dir("a/b/c"), fresh}}, onlyNew},
			{"a directory above a link at the directory itself", [][]entry{{sym(root, "/moved")}, {dir(root), fresh}}, onlyNew},
			{"a directory above the link, the entry a layer higher", [][]entry{{sym("a/b/c", "/moved")}, {dir("a/b/c")}, {fresh}}, onlyNew},

			// The last entry for one name in one layer is the layer's word.
			{"the link, then a directory at its name in one layer", [][]entry{{sym("a/b/c", "/moved"), dir("a/b/c")}}, both},
			{"a directory, then the link at its name in one layer", [][]entry{{dir("a/b/c"), sym("a/b/c", "/moved")}}, nil},

			{"control: a whiteout of the parent", [][]entry{{{name: "a/b/.wh.c"}}}, nil},
			{"control: a whiteout and the layer's own entry", [][]entry{{fresh, {name: "a/b/.wh.c"}}}, onlyNew},
			{"control: directories at the directory and above it", [][]entry{{dir("a"), dir("a/b"), dir("a/b/c"), dir(root), fresh}}, newOverOld},
			{"control: links at sibling names", [][]entry{{sym("a/b/c/d", "/moved"), sym("a/b/c/db2", "/moved"), sym("a/b/cc", "/moved"), sym("a/bb", "/moved"), sym("b", "/moved"), sym("c", "/moved"), sym("db", "/moved")}}, both},
		} {
			ls := []Layer{layerOfOrdered(t, "sha256:base", old...)}
			for i, es := range tc.layers {
				ls = append(ls, layerOfOrdered(t, fmt.Sprintf("sha256:l%d", i+1), es...))
			}
			opens := 0
			for i := range ls {
				open := ls[i].Open
				ls[i].Open = func() (io.ReadCloser, error) { opens++; return open() }
			}
			files, links, err := w.call(imageOf(ls...))
			if err != nil {
				t.Fatalf("%s, %s: %v", w.name, tc.name, err)
			}
			got := map[string]string{}
			for name, f := range files {
				got[name] = string(f.Data)
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("%s, %s: got %v, want %v", w.name, tc.name, got, tc.want)
			}
			// What is behind the link is not collected, and the link is no
			// file under the directory, so it is not counted as one.
			if links != 0 {
				t.Errorf("%s, %s: %d links counted, want 0", w.name, tc.name, links)
			}
			if opens != len(ls) {
				t.Errorf("%s, %s: %d layer opens for %d layers, want one each", w.name, tc.name, opens, len(ls))
			}
		}

		// The replacement below the files: what an upper layer writes at the
		// name is the image's.
		files, _, err := w.call(imageOf(layerOfOrdered(t, "sha256:l0", sym("a/b/c", "/moved")), layerOfOrdered(t, "sha256:l1", fresh)))
		if err != nil {
			t.Fatal(err)
		}
		if string(files[w.one].Data) != "NEW" || len(files) != 1 {
			t.Errorf("%s, entries in a layer above the link: got %v, want the upper layer's one", w.name, namesOf(files))
		}
	}
}
