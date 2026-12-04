package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// QA 2026-12-02 A6, through Match: an Azure Linux range whose lower bound the
// vendor wrote as "greater than" does not hold a build at exactly that bound.
func TestMatch_AzureStrictLowerBound(t *testing.T) {
	const eco = "Azure Linux:3"
	store := &fakeStore{
		covers: []string{eco},
		byKey: map[string][]advisory.Advisory{
			eco + "\x00demo": {{
				ID: "AZURELINUX-3-1", Database: "Azure Linux", Aliases: []string{"CVE-2026-1000"},
				Affected: []advisory.Affected{{
					Ecosystem: eco, Name: "demo",
					Ranges: []advisory.Range{{
						Type:             advisory.RangeEcosystem,
						Events:           []advisory.Event{{Introduced: "0:1.0-1.azl3"}, {Fixed: "0:2.0-1.azl3"}},
						DatabaseSpecific: &advisory.RangeSpecific{IntroducedOperation: advisory.IntroducedOperationGreater},
					}},
				}},
			}},
		},
	}
	var pkgs []pkgmeta.Package
	for _, v := range []string{"0:0.9-1.azl3", "0:1.0-1.azl3", "0:1.1-1.azl3", "0:2.0-1.azl3"} {
		pkgs = append(pkgs, pkgmeta.Package{Name: "demo", Version: v, Ecosystem: eco, Source: &pkgmeta.SourcePackage{Name: "demo"}})
	}
	res, err := New(store).Match(pkgmeta.Target{Distro: &pkgmeta.Distro{ID: "azurelinux", VersionID: "3.0"}, Packages: pkgs})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Package.Version != "0:1.1-1.azl3" {
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Package.Version)
		}
		t.Fatalf("findings for %v, want only 0:1.1-1.azl3", got)
	}
	if !res.Findings[0].Evidence.IntroducedExclusive {
		t.Error("evidence does not record the exclusive bound")
	}
}
