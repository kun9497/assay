package matcher

import (
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// Architecture scope (QA 2026-12-03 L4). An advisory entry may name the
// system architectures it applies to (advisory.Affected.Arches, Oracle's
// "Oracle Linux arch is x86_64" gate). The gate is on the SYSTEM, not on the
// package: Oracle's test reads the release package's architecture, so a
// noarch or an i686 multilib package on an x86_64 system is under the x86_64
// branch. What the scan knows is each package's own architecture, so the
// system's is read from it where the package's own says it, and from the
// rest of the inventory where it does not.

// packageArch is the architecture the package database or the SBOM purl
// records for p, lower-cased; "" when neither does.
func packageArch(p pkgmeta.Package) string {
	if p.Arch != "" {
		return canonArch(strings.ToLower(p.Arch))
	}
	if p.PURL == "" {
		return ""
	}
	u, err := pkgmeta.ParsePURL(p.PURL)
	if err != nil {
		return ""
	}
	return canonArch(strings.ToLower(u.Qualifiers["arch"]))
}

// canonArch reads the two architecture words a container tool writes in
// Docker's spelling as the package managers' own (D184). An SBOM that says
// amd64 names an x86_64 system; left as written it is a decisive word that
// equals no advisory's, and every entry scoped to an architecture would be
// skipped for it without a word.
func canonArch(a string) string {
	switch a {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return a
}

// decisiveArch reports whether a package architecture names its system's:
// every word except the ones a package of another system's architecture
// also carries -- noarch, the source architectures, and the 32-bit x86
// words an x86_64 system installs as multilib.
func decisiveArch(a string) bool {
	switch a {
	case "", "noarch", "src", "nosrc", "i386", "i486", "i586", "i686", "athlon":
		return false
	}
	return true
}

func x86_32(a string) bool {
	switch a {
	case "i386", "i486", "i586", "i686", "athlon":
		return true
	}
	return false
}

// inventoryArch is the one system architecture the inventory's packages
// name decisively, or "" when they name none or more than one.
func inventoryArch(pkgs []pkgmeta.Package) string {
	var found string
	for _, p := range pkgs {
		a := packageArch(p)
		if !decisiveArch(a) {
			continue
		}
		if found != "" && found != a {
			return ""
		}
		found = a
	}
	return found
}

// archApplies reports whether an entry scoped to arches applies to a package
// of architecture a (packageArch) on a system whose inventory names sys. An
// unscoped entry applies everywhere, and so does every entry when the system's architecture cannot
// be told: a fix dropped for an architecture the scan only guessed at is a
// silent miss, the failure this project is built against, while one kept
// costs at worst a finding the vendor's own advisory states.
func archApplies(arches []string, a, sys string) bool {
	if len(arches) == 0 {
		return true
	}
	holds := func(want string) bool {
		return slices.ContainsFunc(arches, func(s string) bool { return canonArch(s) == want })
	}
	switch {
	case decisiveArch(a):
		return holds(a)
	case sys != "":
		return holds(sys)
	case x86_32(a):
		// A 32-bit x86 package is on a 32-bit x86 system or an x86_64 one.
		return slices.ContainsFunc(arches, func(s string) bool { return x86_32(s) || s == "x86_64" })
	}
	return true
}
