package report

import (
	"encoding/json"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// D194: the order of packages[] depends on the records and on nothing else.
// Every permutation of an inventory whose entries tie on each key in turn
// gives the same list.
func TestPackageList_OrderIsTheRecords(t *testing.T) {
	loc := func(path, install string) []pkgmeta.Location {
		return []pkgmeta.Location{{Path: path, Install: install}}
	}
	inv := []pkgmeta.Package{
		{Ecosystem: "npm", Name: "b", Version: "1.0.0", PURL: "pkg:npm/b@1.0.0", Locations: loc("l", "")},
		{Ecosystem: "Maven", Name: "z", Version: "1", PURL: "pkg:maven/z/z@1", Locations: loc("z.jar", "")},
		{Ecosystem: "npm", Name: "a", Version: "2.0.0", PURL: "pkg:npm/a@2.0.0", Locations: loc("l", "")},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0?x=2", Locations: loc("l", "")},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", Locations: loc("m", "")},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", Locations: loc("l", "node_modules/x")},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", Locations: loc("l", "")},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", Locations: loc("l", ""), Source: &pkgmeta.SourcePackage{Name: "s"}},
	}
	want := []string{
		"Maven z 1 pkg:maven/z/z@1 z.jar  ",
		// Past the purl the order is the rest of the record's, as one
		// string: fixed, and not otherwise meaningful.
		"npm a 1.0.0 pkg:npm/a@1.0.0 l node_modules/x ",
		"npm a 1.0.0 pkg:npm/a@1.0.0 l  ",
		"npm a 1.0.0 pkg:npm/a@1.0.0 m  ",
		"npm a 1.0.0 pkg:npm/a@1.0.0 l  s",
		"npm a 1.0.0 pkg:npm/a@1.0.0?x=2 l  ",
		"npm a 2.0.0 pkg:npm/a@2.0.0 l  ",
		"npm b 1.0.0 pkg:npm/b@1.0.0 l  ",
	}
	show := func(pkgs []pkgmeta.Package) []string {
		var out []string
		for _, r := range *packageList(pkgs) {
			src := ""
			if r.Source != nil {
				src = r.Source.Name
			}
			out = append(out, r.Ecosystem+" "+r.Name+" "+r.Version+" "+r.PURL+" "+r.Locations[0].Path+" "+r.Locations[0].Install+" "+src)
		}
		return out
	}
	// Rotations and the reverse: enough that every pair meets in both
	// orders.
	for shift := 0; shift <= len(inv); shift++ {
		in := append(append([]pkgmeta.Package(nil), inv[shift:]...), inv[:shift]...)
		if shift == len(inv) {
			for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
				in[i], in[j] = in[j], in[i]
			}
		}
		got, _ := json.Marshal(show(in))
		exp, _ := json.Marshal(want)
		if string(got) != string(exp) {
			t.Fatalf("shift %d:\n got %s\nwant %s", shift, got, exp)
		}
	}
	if l := packageList(nil); l == nil || *l == nil || len(*l) != 0 {
		t.Error("an empty inventory is not an empty, present list")
	}
}
