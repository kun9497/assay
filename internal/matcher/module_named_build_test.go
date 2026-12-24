package matcher

import (
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// The build a record names as fixed (D80 revised) is named by the entries
// the record has for THIS package, in ITS stream, for ITS architecture. The
// callers' tests are in internal/scancmd (module_rebuild_suffix_test.go);
// these rows are the entries that must name nothing.
func TestMatch_ANamedBuildIsNamedForThePackageItself(t *testing.T) {
	const (
		eco    = "AlmaLinux:8"
		named  = "1.0-1.module_el8.6.0+100+aaaaaaaa.1"   // the installed build
		higher = "0:1.0-1.module_el8.6.0+200+bbbbbbbb.2" // another architecture's rebuild
	)
	entry := func(name, stream, fixed string, arches ...string) advisory.Affected {
		return advisory.Affected{Ecosystem: eco, Name: name, ModuleStream: stream, Arches: arches,
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}
	}
	for _, tc := range []struct {
		name     string
		entries  []advisory.Affected
		affected bool
	}{
		{"named by the package's own entry",
			[]advisory.Affected{entry("gadget", "gadget:1", "0:"+named), entry("gadget", "gadget:1", higher)}, false},
		{"named by two ranges of one entry",
			[]advisory.Affected{{Ecosystem: eco, Name: "gadget", ModuleStream: "gadget:1", Ranges: []advisory.Range{
				{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: higher}}},
				{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:" + named}}}}}}, false},
		{"another stream's entry names nothing here",
			[]advisory.Affected{entry("gadget", "gadget:2", "0:"+named), entry("gadget", "gadget:1", higher)}, true},
		{"another package's entry names nothing here",
			[]advisory.Affected{entry("gadget-tools", "gadget:1", "0:"+named), entry("gadget", "gadget:1", higher)}, true},
		{"another architecture's entry names nothing here",
			[]advisory.Affected{entry("gadget", "gadget:1", "0:"+named, "aarch64"), entry("gadget", "gadget:1", higher, "x86_64")}, true},
	} {
		adv := advisory.Advisory{ID: "ALSA-NAMED", Kind: advisory.KindVulnerability, Affected: tc.entries}
		s := fakeStore{byKey: map[string][]advisory.Advisory{eco + "\x00gadget": {adv}}}
		p := pkg("gadget", named, eco)
		p.ModuleStream, p.Arch = "gadget:1", "x86_64"
		res, err := New(s).Match(pkgmeta.Target{Packages: []pkgmeta.Package{p}})
		if err != nil {
			t.Fatalf("%s: Match: %v", tc.name, err)
		}
		if got := len(res.Findings) == 1; got != tc.affected || len(res.Skipped) != 0 {
			t.Errorf("%s: %d finding(s), skipped %+v; want affected=%v", tc.name, len(res.Findings), res.Skipped, tc.affected)
		}
	}
}

// Reading a record at the build one package is must not change the record
// for the next package: a store may hand out one record to every lookup. The
// second package here is another build at the lower rebuild, which the
// record does not name, and is held to the higher one.
func TestMatch_ReadingANamedBuildLeavesTheRecordAsItWas(t *testing.T) {
	const (
		eco    = "AlmaLinux:8"
		named  = "1.0-1.module_el8.6.0+100+aaaaaaaa.1"
		other  = "1.0-1.module_el8.6.0+300+cccccccc.1"
		higher = "0:1.0-1.module_el8.6.0+200+bbbbbbbb.2"
	)
	for _, shape := range []string{"two entries", "two ranges of one entry"} {
		ranges := []advisory.Range{
			{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: higher}}},
			{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:" + named}}}}
		entries := []advisory.Affected{{Ecosystem: eco, Name: "gadget", ModuleStream: "gadget:1", Ranges: ranges}}
		if shape == "two entries" {
			entries = []advisory.Affected{
				{Ecosystem: eco, Name: "gadget", ModuleStream: "gadget:1", Ranges: ranges[:1]},
				{Ecosystem: eco, Name: "gadget", ModuleStream: "gadget:1", Ranges: ranges[1:]}}
		}
		adv := advisory.Advisory{ID: "ALSA-NAMED", Kind: advisory.KindVulnerability, Affected: entries}
		s := fakeStore{byKey: map[string][]advisory.Advisory{eco + "\x00gadget": {adv}}}
		first, second := pkg("gadget", named, eco), pkg("gadget", other, eco)
		first.ModuleStream, second.ModuleStream = "gadget:1", "gadget:1"
		res, err := New(s).Match(pkgmeta.Target{Packages: []pkgmeta.Package{first, second}})
		if err != nil {
			t.Fatalf("%s: Match: %v", shape, err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Package.Version)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != other {
			t.Errorf("%s: findings on %v, want on %s alone: the first package is the build the record names, the second is not", shape, got, other)
		}
		if ranges[0].Events[1].Fixed != higher || ranges[1].Events[1].Fixed != "0:"+named {
			t.Errorf("%s: the record's bounds are now %q and %q", shape, ranges[0].Events[1].Fixed, ranges[1].Events[1].Fixed)
		}
	}
}
