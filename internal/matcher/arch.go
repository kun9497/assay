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
	if err != nil || slices.Contains(u.Conflicting, "arch") {
		// A purl that states arch twice with different values states
		// none: which one Qualifiers holds is the order they came in.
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
	case "ppc64el":
		return "ppc64le"
	case "loong64":
		return "loongarch64"
	}
	return a
}

// decisiveArch reports whether a package architecture names its system's.
// Only a word known to name one CPU architecture does (D195): the test was
// once "every word except noarch, the source words and 32-bit x86", which
// read Debian's `all`, a purl's `any` and any string a generator invented as
// the name of a CPU. One such package in an inventory then named the system,
// and every entry scoped to a real architecture was skipped for every
// package that did not state its own -- a Wolfi zlib lost all ten findings
// to an unrelated `arch=all` component, with nothing reported as skipped.
//
// The 32-bit x86 words are left out on purpose: an x86_64 system installs
// them as multilib, so they do not say which of the two the system is.
func decisiveArch(a string) bool {
	return cpuArch[a]
}

// cpuArch is the architecture words the package managers assay reads write
// for one CPU family each: rpm's, dpkg's, apk's and pacman's spellings.
// A word missing here costs at worst a finding the vendor states for another
// architecture; a word wrongly here is the defect above.
var cpuArch = map[string]bool{
	"x86_64": true, "aarch64": true, // canonArch folds amd64 and arm64 into these
	"armv5tel": true, "armv6l": true, "armv6hl": true, "armv7": true, "armv7l": true,
	"armv7hl": true, "armv7hnl": true, "armv8l": true, "armhf": true, "armel": true, "armhfp": true,
	"ppc": true, "ppc64": true, "ppc64le": true, "powerpc": true, // ppc64el and loong64 fold in canonArch
	"s390": true, "s390x": true, "riscv64": true, "loongarch64": true,
	"mips": true, "mipsel": true, "mips64": true, "mips64el": true, "mips64le": true,
	"sparc": true, "sparc64": true, "ia64": true, "alpha": true,
}

func x86_32(a string) bool {
	switch a {
	case "i386", "i486", "i586", "i686", "athlon":
		return true
	}
	return false
}

// inventoryArches is, per ecosystem key, the one system architecture that
// key's packages name decisively; a key whose packages name none, or more
// than one, is absent.
//
// Per key, because a system is what one key describes (D195): an SBOM may
// carry two distributions, or an OS and an application built elsewhere, and
// the CPU one of them states says nothing about the other. Read across the
// whole inventory, a Debian package decided a Wolfi package's architecture.
func inventoryArches(pkgs []pkgmeta.Package) map[string]string {
	found := map[string]string{}
	mixed := map[string]bool{}
	for _, p := range pkgs {
		// A package the scan will not judge names no system either: one
		// whose purl is contradictory, or whose OS evidence is (branch
		// review: such a package's first-written arch halved a
		// neighbour's findings, and the other half on the other order).
		if p.Unevaluable != "" || p.OSConflict != "" || p.System == pkgmeta.SystemUnknown {
			continue
		}
		a := packageArch(p)
		k := systemKey(p)
		if !decisiveArch(a) || mixed[k] {
			continue
		}
		if prev, ok := found[k]; ok && prev != a {
			delete(found, k)
			mixed[k] = true
			continue
		}
		found[k] = a
	}
	return found
}

// systemKey names the system a package is on, for the one thing packages of
// a system share here, its CPU: the ecosystem key and the system the
// document lists the package under (pkgmeta.Package.System). The ecosystem
// key alone was the first form of D195, and it made two Oracle Linux 9
// systems in one SBOM one system: an aarch64 package under one operating
// -system component named the CPU of a noarch package under another, and
// its 105 x86_64-scoped findings were gone with exit 0 (Codex review
// 2026-12-14). A package listed under more than one system has no key any
// other package shares.
func systemKey(p pkgmeta.Package) string {
	return p.Ecosystem + "\x00" + p.System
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
