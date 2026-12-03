package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// QA 2026-12-03 L4 at the matcher: an entry scoped to x86_64 judges a
// package on an x86_64 system -- its own architecture, or, for a noarch or
// multilib one, the system's the inventory names -- and nothing else.
func TestMatch_AnArchScopedEntryJudgesItsArchitectureOnly(t *testing.T) {
	adv := advisory.Advisory{ID: "ELSA-2026-13284", Kind: advisory.KindVulnerability, Database: "ELSA",
		Affected: []advisory.Affected{{Ecosystem: "Oracle Linux:8", Name: "LibRaw", Arches: []string{"x86_64"},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:0.19.5-6.el8_10"}}}}}}}
	st := fakeStore{byKey: map[string][]advisory.Advisory{"Oracle Linux:8\x00LibRaw": {adv}}}
	libraw := func(arch, purl string) pkgmeta.Package {
		return pkgmeta.Package{Name: "LibRaw", Version: "0.19.5-3.el8", Type: "rpm", Ecosystem: "Oracle Linux:8", Arch: arch, PURL: purl}
	}
	other := func(arch string) pkgmeta.Package {
		return pkgmeta.Package{Name: "bash", Version: "1", Type: "rpm", Ecosystem: "Oracle Linux:8", Arch: arch}
	}
	for name, tc := range map[string]struct {
		pkgs []pkgmeta.Package
		want int
	}{
		"x86_64 package":                    {[]pkgmeta.Package{libraw("x86_64", "")}, 1},
		"aarch64 package":                   {[]pkgmeta.Package{libraw("aarch64", "")}, 0},
		"aarch64 from the purl":             {[]pkgmeta.Package{libraw("", "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=aarch64&distro=ol-8")}, 0},
		"X86_64 spelled upper case":         {[]pkgmeta.Package{libraw("X86_64", "")}, 1},
		"noarch on an aarch64 system":       {[]pkgmeta.Package{libraw("noarch", ""), other("aarch64")}, 0},
		"noarch on an x86_64 system":        {[]pkgmeta.Package{libraw("noarch", ""), other("x86_64")}, 1},
		"i686 multilib on an x86_64 system": {[]pkgmeta.Package{libraw("i686", ""), other("x86_64")}, 1},
		"i686 with no system named":         {[]pkgmeta.Package{libraw("i686", "")}, 1},
		"noarch, system unknown":            {[]pkgmeta.Package{libraw("noarch", "")}, 1},
		// The aarch64 one last: a fold that kept the last word it saw would
		// call this an aarch64 system and drop the entry.
		"noarch, two systems named": {[]pkgmeta.Package{libraw("noarch", ""), other("x86_64"), other("aarch64")}, 1},
	} {
		res, err := New(st).Match(pkgmeta.Target{Packages: tc.pkgs})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != tc.want {
			t.Errorf("%s: %d findings, want %d", name, len(res.Findings), tc.want)
		}
	}
}

// Entries of different architecture scopes are not coalesced into one.
func TestCoalesceAffected_KeepsArchitecturesApart(t *testing.T) {
	in := []advisory.Affected{
		{Ecosystem: "Oracle Linux:8", Name: "p", Arches: []string{"x86_64"}},
		{Ecosystem: "Oracle Linux:8", Name: "p", Arches: []string{"aarch64"}},
		{Ecosystem: "Oracle Linux:8", Name: "p", Arches: []string{"x86_64"}},
	}
	if got := coalesceAffected(in); len(got) != 2 {
		t.Errorf("coalesced to %d entries, want 2", len(got))
	}
}
