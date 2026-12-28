package source

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// hardlinked runs HardlinkedFiles over img for the given link name ->
// (target, layer) and returns name -> body, with the declined names.
func hardlinked(t *testing.T, img *Image, links map[string]Link, decline func(string, int64) bool) (map[string]string, []string) {
	t.Helper()
	files, declined, err := img.HardlinkedFiles(context.Background(), links, decline)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name, f := range files {
		out[name] = string(f.Data)
		if f.DiffID != links[name].DiffID || f.EntryPath != name {
			t.Errorf("%s: layer %q entry %q, want the link's own layer %q and name", name, f.DiffID, f.EntryPath, links[name].DiffID)
		}
	}
	var dn []string
	for name := range declined {
		dn = append(dn, name)
	}
	return out, dn
}

// A hardlink is the file as the link's layer and the layers beneath it left
// it. Each row is one link, made in the layer named, to store/x.
func TestHardlinkedFiles_ReadsTheTargetAsTheLinksLayerLeftIt(t *testing.T) {
	const name = "app/m.json"
	for _, tc := range []struct {
		name   string
		layers [][]entry // lowest first
		made   string    // the link's layer
		want   string    // "" = no file
	}{
		{"target in the link's own layer",
			[][]entry{{{name: "store/x", body: "v1"}, hard(name, "store/x")}}, "sha256:l0", "v1"},
		{"target in a lower layer",
			[][]entry{{{name: "store/x", body: "v1"}}, {hard(name, "store/x")}}, "sha256:l1", "v1"},
		{"the store removed in a later layer does not reach the link",
			[][]entry{{{name: "store/x", body: "v1"}, hard(name, "store/x")}, {{name: ".wh.store"}}}, "sha256:l0", "v1"},
		{"the target rewritten in a later layer does not reach the link",
			[][]entry{{{name: "store/x", body: "v1"}, hard(name, "store/x")}, {{name: "store/x", body: "v2"}}}, "sha256:l0", "v1"},
		{"the newest layer at or below the link wins",
			[][]entry{{{name: "store/x", body: "v1"}}, {{name: "store/x", body: "v2"}}, {hard(name, "store/x")}}, "sha256:l2", "v2"},
		{"the last entry in a layer wins",
			[][]entry{{{name: "store/x", body: "v1"}, {name: "store/x", body: "v2"}, hard(name, "store/x")}}, "sha256:l0", "v2"},
		{"a deletion below the link ends the search",
			[][]entry{{{name: "store/x", body: "v1"}}, {{name: "store/.wh.x"}}, {hard(name, "store/x")}}, "sha256:l2", ""},
		{"a deleted ancestor below the link ends the search",
			[][]entry{{{name: "store/x", body: "v1"}}, {{name: ".wh.store"}}, {hard(name, "store/x")}}, "sha256:l2", ""},
		{"an opaque ancestor below the link ends the search",
			[][]entry{{{name: "store/x", body: "v1"}}, {{name: "store/.wh..wh..opq"}}, {hard(name, "store/x")}}, "sha256:l2", ""},
		{"a deletion in the link's own layer hides the layers beneath, not its own entry",
			[][]entry{{{name: "store/x", body: "v1"}}, {{name: "store/.wh.x"}, {name: "store/x", body: "v2"}, hard(name, "store/x")}}, "sha256:l1", "v2"},
		{"a target that is a directory is no file",
			[][]entry{{{name: "store/x", body: "v1"}}, {node("store/x", '5')}, {hard(name, "store/x")}}, "sha256:l2", ""},
		{"a target that is a symlink is not followed",
			[][]entry{{{name: "real", body: "v1"}, sym("store/x", "/real"), hard(name, "store/x")}}, "sha256:l0", ""},
		{"a target that is not in the image",
			[][]entry{{hard(name, "store/x")}}, "sha256:l0", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ls []Layer
			for i, es := range tc.layers {
				ls = append(ls, layerOfOrdered(t, "sha256:l"+string(rune('0'+i)), es...))
			}
			got, _ := hardlinked(t, imageOf(ls...), map[string]Link{name: {Target: "store/x", Hard: true, DiffID: tc.made}}, nil)
			want := map[string]string{}
			if tc.want != "" {
				want[name] = tc.want
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("files = %v, want %v", got, want)
			}
		})
	}
}

// Many links, one pass, and each is answered from its own layer: two links
// to one target made in different layers see different files.
func TestHardlinkedFiles_EachLinkFromItsOwnLayer(t *testing.T) {
	img := imageOf(
		layerOfOrdered(t, "sha256:l0", entry{name: "store/x", body: "v1"}, hard("a/m.json", "store/x"), entry{name: "store/y", body: "y1"}, hard("c/m.json", "./store/y")),
		layerOfOrdered(t, "sha256:l1", entry{name: "store/x", body: "v2"}, hard("b/m.json", "store/x")),
	)
	got, _ := hardlinked(t, img, map[string]Link{
		"a/m.json": {Target: "store/x", Hard: true, DiffID: "sha256:l0"},
		"b/m.json": {Target: "store/x", Hard: true, DiffID: "sha256:l1"},
		"c/m.json": {Target: "./store/y", Hard: true, DiffID: "sha256:l0"},
		// A symlink is not this function's to read.
		"d/m.json": {Target: "store/x", DiffID: "sha256:l1"},
	}, nil)
	want := map[string]string{"a/m.json": "v1", "b/m.json": "v2", "c/m.json": "y1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("files = %v, want %v", got, want)
	}
}

// The bounds are D112's: a target over the per-file limit is an error,
// unless the caller declines it for that link, and every byte read is
// charged to the scan.
func TestHardlinkedFiles_Bounds(t *testing.T) {
	old := MaxFileBytes
	MaxFileBytes = 64
	defer func() { MaxFileBytes = old }()
	big := strings.Repeat("x", 100)
	img := func() *Image {
		return imageOf(layerOfOrdered(t, "sha256:l0",
			entry{name: "store/big", body: big}, hard("a/METADATA", "store/big"),
			entry{name: "store/ok", body: "ok"}, hard("b/METADATA", "store/ok")))
	}
	links := map[string]Link{
		"a/METADATA": {Target: "store/big", Hard: true, DiffID: "sha256:l0"},
		"b/METADATA": {Target: "store/ok", Hard: true, DiffID: "sha256:l0"},
	}
	if _, _, err := img().HardlinkedFiles(context.Background(), links, nil); err == nil || !strings.Contains(err.Error(), "store/big exceeds") {
		t.Errorf("err = %v, want the per-file limit naming store/big", err)
	}
	got, declined := hardlinked(t, img(), links, func(_ string, n int64) bool { return n > MaxFileBytes })
	if !reflect.DeepEqual(got, map[string]string{"b/METADATA": "ok"}) || !reflect.DeepEqual(declined, []string{"a/METADATA"}) {
		t.Errorf("files = %v declined = %v, want b alone and a declined", got, declined)
	}
	// Declined for one link and not for another that shares the target: read,
	// and so an error.
	shared := map[string]Link{
		"a/METADATA":     {Target: "store/big", Hard: true, DiffID: "sha256:l0"},
		"a/package.json": {Target: "store/big", Hard: true, DiffID: "sha256:l0"},
	}
	if _, _, err := img().HardlinkedFiles(context.Background(), shared, func(n string, _ int64) bool { return n == "a/METADATA" }); err == nil {
		t.Error("an over-limit target one of its links does not decline was not an error")
	}

	// What a layer above the link did to the target's name is not read at
	// all: it cannot be the link's file, and reading it would be charged.
	above := imageOf(
		layerOfOrdered(t, "sha256:l0", entry{name: "store/ok", body: "ok"}, hard("b/METADATA", "store/ok")),
		layerOfOrdered(t, "sha256:l1", entry{name: "store/ok", body: big}))
	if got, _ := hardlinked(t, above, map[string]Link{"b/METADATA": {Target: "store/ok", Hard: true, DiffID: "sha256:l0"}}, nil); !reflect.DeepEqual(got, map[string]string{"b/METADATA": "ok"}) {
		t.Errorf("files = %v, want the link's layer's copy", got)
	}

	oldScan := MaxScanBytes
	MaxScanBytes = 3
	defer func() { MaxScanBytes = oldScan }()
	small := imageOf(layerOfOrdered(t, "sha256:l0", entry{name: "store/ok", body: "four"}, hard("b/METADATA", "store/ok")))
	if _, _, err := small.HardlinkedFiles(context.Background(), map[string]Link{"b/METADATA": {Target: "store/ok", Hard: true, DiffID: "sha256:l0"}}, nil); err == nil || !strings.Contains(err.Error(), "per-scan limit") {
		t.Errorf("err = %v, want the per-scan limit", err)
	}
}
