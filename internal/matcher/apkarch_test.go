package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// cga is one Chainguard record for libexpat1 as the feed now writes them:
// one per architecture, with that architecture's own fix.
func cga(id, arch, fixed string) advisory.Advisory {
	return advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "CGA", Upstream: []string{"CVE-2026-137951"},
		Affected: []advisory.Affected{{Ecosystem: "Chainguard", Name: "libexpat1", Arches: []string{arch},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
}

// D184, the caller first: a package is judged by its own architecture's
// record. An amd64 image was judged by the aarch64 record as well, which
// doubled its rows and could advise the other architecture's fix.
func TestMatch_D184_AChainguardRecordJudgesItsOwnArchitecture(t *testing.T) {
	st := fakeStore{covers: []string{"Chainguard"}, byKey: map[string][]advisory.Advisory{
		"Chainguard\x00libexpat1": {cga("CGA-aaaa-x86", "x86_64", "2.11.1-r0"), cga("CGA-bbbb-arm", "aarch64", "2.12.0-r0")}}}
	pkg := func(arch, purl string) pkgmeta.Package {
		return pkgmeta.Package{Name: "libexpat1", Version: "2.11.0-r0", Type: "apk", Ecosystem: "Chainguard", Arch: arch, PURL: purl}
	}
	for name, tc := range map[string]struct {
		p     pkgmeta.Package
		ids   []string
		fixed string
	}{
		"x86_64":  {pkg("x86_64", ""), []string{"CGA-aaaa-x86"}, "2.11.1-r0"},
		"aarch64": {pkg("aarch64", ""), []string{"CGA-bbbb-arm"}, "2.12.0-r0"},
		// An SBOM writing Docker's word names the same system: left as
		// written it equals neither record's, and both would be skipped.
		"amd64 as a container tool spells it": {pkg("amd64", ""), []string{"CGA-aaaa-x86"}, "2.11.1-r0"},
		"arm64 in the purl":                   {pkg("", "pkg:apk/chainguard/libexpat1@2.11.0-r0?arch=arm64"), []string{"CGA-bbbb-arm"}, "2.12.0-r0"},
	} {
		res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{tc.p}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 1 {
			t.Errorf("%s: %d findings, want 1", name, len(res.Findings))
			continue
		}
		f := res.Findings[0]
		var got []string
		for _, r := range f.Ratings {
			got = append(got, r.AdvisoryID)
		}
		if len(got) != 1 || got[0] != tc.ids[0] || f.Evidence.Fixed != tc.fixed {
			t.Errorf("%s: judged by %v, fixed %q; want %v, %q", name, got, f.Evidence.Fixed, tc.ids, tc.fixed)
		}
	}
	// Where the scan cannot tell the architecture both records apply, as
	// before: a record dropped on a guess is a silent miss.
	res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{pkg("", "")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 {
		t.Errorf("architecture unknown: %d findings; want both records' (the records share no alias, so two)", len(res.Findings))
	}
}

// Docker's words are read on the advisory's side as well: a record that
// says amd64 applies to an x86_64 package.
func TestMatch_D184_ARecordSpelledInDockersWordsApplies(t *testing.T) {
	st := fakeStore{covers: []string{"Chainguard"}, byKey: map[string][]advisory.Advisory{
		"Chainguard\x00libexpat1": {cga("CGA-aaaa-x86", "amd64", "2.11.1-r0"), cga("CGA-bbbb-arm", "arm64", "2.12.0-r0")}}}
	res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{
		{Name: "libexpat1", Version: "2.11.0-r0", Type: "apk", Ecosystem: "Chainguard", Arch: "x86_64"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Advisory.ID != "CGA-aaaa-x86" {
		t.Errorf("findings %v; want the amd64 record alone on an x86_64 package", findingIDs(res.Findings))
	}
}
