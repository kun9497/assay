package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
)

// QA 2026-12-03 C9, at the matcher: an entry's own rating is the finding's,
// the record's other packages' are not, and two entries for one package
// pool their ratings (D25's highest-wins) when coalesced.
func TestMatch_AnEntrysOwnSeverityRatesTheFinding(t *testing.T) {
	const (
		crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		low  = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	)
	rng := func(fixed string) []advisory.Range {
		return []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}
	}
	adv := advisory.Advisory{ID: "GHSA-entr-y000-0001", Kind: advisory.KindVulnerability, Database: "GHSA",
		Affected: []advisory.Affected{
			{Ecosystem: "PyPI", Name: "product-a", Ranges: rng("2.0.0"), Severity: []advisory.Severity{{Type: "CVSS_V3", Score: low}}},
			{Ecosystem: "PyPI", Name: "product-b", Ranges: rng("2.0.0"), Severity: []advisory.Severity{{Type: "CVSS_V3", Score: crit}}},
			// A second entry for product-c, rated higher, under a later range.
			{Ecosystem: "PyPI", Name: "product-c", Ranges: rng("2.0.0"), Severity: []advisory.Severity{{Type: "CVSS_V3", Score: low}}},
			{Ecosystem: "PyPI", Name: "product-c", Ranges: rng("3.0.0"), Severity: []advisory.Severity{{Type: "CVSS_V3", Score: crit}}},
		}}
	st := fakeStore{byKey: map[string][]advisory.Advisory{
		"PyPI\x00product-a": {adv}, "PyPI\x00product-b": {adv}, "PyPI\x00product-c": {adv},
	}}
	for name, want := range map[string]severity.Band{"product-a": severity.Low, "product-b": severity.Critical, "product-c": severity.Critical} {
		res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: name, Version: "1.0.0", Ecosystem: "PyPI", Type: "pypi"}}})
		if err != nil || len(res.Findings) != 1 {
			t.Fatalf("%s: %d findings, err %v", name, len(res.Findings), err)
		}
		f := res.Findings[0]
		if f.Severity != want || f.Ratings[0].Severity != want {
			t.Errorf("%s: finding %v, rating %v, want %v", name, f.Severity, f.Ratings[0].Severity, want)
		}
	}
}
