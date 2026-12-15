package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// Two installs of one package that differ only in where the lockfile put
// them -- lodash under node_modules/lodash and the same version under an
// alias directory -- are two findings, and their order must not depend on
// input order surviving. Location.Install is part of the key for the same
// reason LayerDigest is.
func TestLocationKey_DistinguishesInstallPaths(t *testing.T) {
	a := pkgmeta.Package{Locations: []pkgmeta.Location{{Path: "package-lock.json"}}}
	b := pkgmeta.Package{Locations: []pkgmeta.Location{{Path: "package-lock.json", Install: "node_modules/utility-alias"}}}
	if locationKey(a) == locationKey(b) {
		t.Fatalf("locationKey ignores Install: %q", locationKey(a))
	}
}

// A package in an entry named "a.jar!b.jar" and one in b.jar inside a.jar
// share Path (D201, revised 2026-12-15): the levels are in the key, and a
// location without levels keeps the key it had before they were added.
func TestLocationKey_DistinguishesNestingLevels(t *testing.T) {
	loc := func(levels ...string) pkgmeta.Package {
		return pkgmeta.Package{Locations: []pkgmeta.Location{{Path: "app.jar!a.jar!b.jar", LayerDigest: "sha256:1", EntryPath: levels}}}
	}
	if a, b := locationKey(loc("a.jar!b.jar")), locationKey(loc("a.jar", "b.jar")); a == b {
		t.Fatalf("locationKey ignores EntryPath: %q", a)
	}
	if got, want := locationKey(loc()), "app.jar!a.jar!b.jar\x00sha256:1\x00"; got != want {
		t.Errorf("a location without levels keys as %q, want %q as before", got, want)
	}
}
