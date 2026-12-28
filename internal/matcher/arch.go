package matcher

import (
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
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

// perArchFeed reports whether records under key come from a feed that writes
// its records per package and architecture, each made from what a scanner saw
// in that architecture's build: Chainguard's, under its two keys (D184). No
// other key is read this way. Oracle states each architecture's fix as a
// test of its own, and an architecture it does not name is one the fix is
// not for.
func perArchFeed(key string) bool {
	return key == "Chainguard" || key == "Wolfi"
}

// vulnerabilityNames is the names a record gives its vulnerability that
// another record can share: its aliases and its upstream (D3). Not its own
// id, which no other record has, and not `related`, which names other
// vulnerabilities.
func vulnerabilityNames(a advisory.Advisory) []string {
	out := make([]string, 0, len(a.Aliases)+len(a.Upstream))
	for _, id := range append(append(out, a.Aliases...), a.Upstream...) {
		if id = strings.ToUpper(strings.TrimSpace(id)); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// archCovered adds to covered the vulnerabilities a record among cands
// states for this package where the package is: through an entry written
// for its architecture, or for none.
func archCovered(covered map[string]bool, cands []advisory.Advisory, key, wantName, pkgArch, sysArch string) {
	for _, a := range cands {
		for _, aff := range a.Affected {
			if aff.Ecosystem != key || pkgmeta.NormalizeName(aff.Ecosystem, aff.Name) != wantName ||
				!archApplies(aff.Arches, pkgArch, sysArch) {
				continue
			}
			for _, id := range vulnerabilityNames(a) {
				covered[id] = true
			}
		}
	}
}

// withdrawnArchesOf is every provider's withdrawn per-architecture statements,
// by ecosystem key and normalized package name.
func withdrawnArchesOf(meta store.Meta) map[string][]store.WithdrawnArch {
	out := map[string][]store.WithdrawnArch{}
	for _, p := range meta.Providers {
		for _, w := range p.WithdrawnArches {
			k := w.Ecosystem + "\x00" + pkgmeta.NormalizeName(w.Ecosystem, w.Name)
			out[k] = append(out[k], w)
		}
	}
	return out
}

// loneArchRecord reports whether a record written for another architecture
// than the package's is the only statement there is about its vulnerability
// (D184, revised 2026-12-24). covered is archCovered's set, nil outside a
// per-architecture feed.
//
// D184 held every Chainguard record to the architecture in its purl, which
// is right where both architectures have one: 13,942 groups state different
// fixes, and an amd64 package judged by the aarch64 record as well was the
// doubled rows D184 removed. But some records have no counterpart (3.3% of
// Wolfi's archive, 5.4% of Chainguard's): in the Wolfi archive of
// 2026-12-24, 6,141 written for aarch64 alone and 6,076 for x86_64 alone,
// over 919 and 980 packages. Held to their architecture,
// the other one was never asked, and nothing was counted: conftest, k9s,
// delve and runc lost 21 CVEs on x86_64 whose x86_64 binaries carry the
// vulnerable modules (review of 2026-12-24, fourth round). The records are
// made from a scan of each architecture's build, both built from one source
// at one version, so a record for one of them with none for the other is
// most often a gap in the feed and no statement about the other.
// Chainguard's own security.json states its fixes for the package with no
// architecture.
//
// A record that names no vulnerability cannot be shown to have no
// counterpart and stays with its architecture. Nor is one alone whose
// counterpart the vendor withdrew: the withdrawn record is not stored (D16),
// but that there was one is (store.Provenance.WithdrawnArches, since
// 2026-12-28), and covered holds its names too. A database built before that
// says nothing of it. The caller reads only a record that states where its
// vulnerability ends (statesAnEnd).
func loneArchRecord(a advisory.Advisory, covered map[string]bool) bool {
	if covered == nil {
		return false
	}
	names := vulnerabilityNames(a)
	for _, id := range names {
		if covered[id] {
			return false
		}
	}
	return len(names) > 0
}

// archWords is an entry's architectures as a reader is told them.
func archWords(arches []string) string {
	out := make([]string, 0, len(arches))
	for _, a := range arches {
		if a = canonArch(strings.ToLower(a)); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return strings.Join(out, ", ")
}

// systemArchOf is the architecture archApplies judged a package under, as a
// reader is told it: the inventory's where it names one, and the package's
// own word otherwise (two architectures in one inventory name no single
// system, and a 32-bit x86 package alone is judged by its own word). A
// package whose own word names a system has the inventory's, or none.
func systemArchOf(pkgArch, sysArch string) string {
	if sysArch != "" {
		return sysArch
	}
	return pkgArch
}

// statesAnEnd reports whether an entry says where its vulnerability ends: a
// fix, a last affected version, or a limit. A record written for another
// architecture is read for the package only then (D184 revised).
//
// A record with no end, wrongly read, is a finding no upgrade clears, and
// that no counterpart exists is not evidence enough for one: the feed says
// nothing of the other architecture, where a fix is at least a version of
// the source both are built from. A record that states a fix and is wrongly
// read ends at that fix. So an open-ended range stays with its architecture
// whether its counterpart was withdrawn (kubectl-1.27-default and
// kubectl-1.28-default on aarch64) or never written, and an unfixed
// vulnerability recorded for one architecture alone is not reported on the
// other.
func statesAnEnd(aff advisory.Affected) bool {
	for _, r := range aff.Ranges {
		for _, e := range r.Events {
			if e.Fixed != "" || e.LastAffected != "" || (e.Limit != "" && e.Limit != "*") {
				return true
			}
		}
	}
	return false
}
