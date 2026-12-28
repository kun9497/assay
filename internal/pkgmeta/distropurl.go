package pkgmeta

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/version"
)

// DistroPURLResult is the outcome of mapping an apk, rpm or deb purl onto a
// Package's distro-flavoured fields (D6/D7/D8, extended D83 for rpm/deb and
// D84 for apk and for Red Hat's own vendor qualifiers). It is the shared
// core CycloneDX and SPDX both call — Name, Type and PURL stay each format's
// own job (SPDX has no per-component version fallback or namespace/property
// story the way CycloneDX does), but the ecosystem-key resolution, the
// epoch, the source package and the module stream must never be judged two
// different ways for the same installed package.
type DistroPURLResult struct {
	Ecosystem string
	// Version is p.Version with the epoch prefixed when the purl carries a
	// non-zero "epoch" qualifier (rpm/deb only), falling back to
	// componentVersion when the purl carries no @version at all. Empty means
	// there was nothing to place inside a comparer's range.
	Version string
	// Source is the source package the purl names (D8), with the source
	// version the qualifier states: deb's "name@version" half, rpm's SRPM
	// version-release (QA 2026-11-02 #1 -- both readers had kept the name
	// and dropped the version, so the matcher's D41 source-version
	// comparison never ran on SBOM input). Version is "" when the qualifier
	// names no version, which the matcher reads as "the same as the
	// binary's" (D8).
	Source *SourcePackage
	// Upstream is an rpm purl's upstream qualifier as spelled, the SRPM file
	// name, for Package.Upstream: rpmdb.ResolveSourceVersions needs it to
	// place the source's epoch (D153), which the file name does not carry.
	Upstream     string
	ModuleStream string
	// ModuleConflict is set when an rpm purl states two different module
	// labels, in its rpmmod and its modularitylabel qualifier. ModuleStream
	// is then "" and the caller reports the package not evaluated.
	ModuleConflict string
	// FormatConflict is why the purl is keyed to nothing although a release
	// was named for it (D198): the release is one whose advisories are
	// written for another package format, an apk under a Debian operating
	// system or a deb whose qualifier says alpine-3.19. Ecosystem is ""
	// when it is set. The caller reports the package not evaluated with
	// this as the reason; it is never keyed to either side's guess.
	FormatConflict string
	// VendorConflict is why the purl is keyed to nothing although the
	// document's operating-system declaration resolved to a key of its own
	// format (D202): the purl's own distro qualifier names another
	// distribution whose key is built, and the two are not in
	// vendorCompatible. Ecosystem is "" when it is set, and the caller
	// reports the package not evaluated with this as the reason, the same
	// path FormatConflict takes. Never set without a declaration (SPDX, or a
	// CycloneDX document with no operating-system component): there the
	// qualifier is the only statement and keys the package (D83/D84).
	VendorConflict string
	// UnreadableSource is the purl's upstream qualifier where it states a
	// source this build cannot read: an rpm's that ParseRPMSource refuses, a
	// deb's or an apk's whose name part can be no package's (IsSourceName). Source is then nil and the caller reports the package
	// not evaluated (UnreadableSourceReason).
	UnreadableSource string
	// EpochConflict is set when two of the places an rpm's, deb's or alpm
	// package's epoch is written state two: inside the purl's version ("1:3.5.10-1.el9"), in
	// its epoch qualifier, and inside componentVersion. Also when the
	// qualifier is no number. The caller reports the package not evaluated;
	// neither is picked.
	EpochConflict string
	// OtherEpochs is every epoch the purl's qualifier, its version and
	// componentVersion state besides Version's own, for Package.OtherEpochs
	// (rpm only).
	OtherEpochs []string
	// Skip is true for a purl that must never become a package at all:
	// gpg-pubkey, a keyring entry rather than an installed package (mirrors
	// rpmdb's isPubkey, header.go), or an arch=src SRPM riding alongside its
	// binaries in a Red Hat SBOM (D84) — cataloging either would double
	// count, or compare a source RPM's EVR against advisories written for
	// binary packages.
	Skip bool
}

// ResolveDistroPURL builds a Package's distro-flavoured fields from an apk,
// rpm or deb purl. Callers must only invoke this for those three purl types;
// every other ecosystem resolves through EcosystemForPURLType instead, which
// carries no release and needs none of what this function does.
//
// componentVersion is the caller's own fallback for a purl with no @version
// — CycloneDX's component.Version field. With one it is read for its epoch
// alone, which must not contradict the purl's (epochConflict). SPDX has no such fallback (D84:
// versionInfo is deliberately never read, because it lies three ways — RH
// container SBOMs omit the release, RH product SBOMs write ""/"UNKNOWN",
// syft includes the epoch the purl omits), so an SPDX caller always passes
// "".
//
// docEcosystem is the document-level distro's already-resolved ecosystem
// key, and hasDocDistro says whether the document carried a distro entity AT
// ALL — a CycloneDX operating-system component. SPDX never has one (D84: the
// format has no such entity), so an SPDX caller always passes hasDocDistro
// false and every package keys via its own purl qualifiers instead.
func ResolveDistroPURL(p PURL, componentVersion, docEcosystem string, hasDocDistro bool) DistroPURLResult {
	var res DistroPURLResult

	switch p.Type {
	case "rpm":
		if isPubkeyPURL(p) {
			res.Skip = true
			return res
		}
		if IsSourceRPMArch(p.Qualifiers["arch"]) {
			res.Skip = true
			return res
		}
		res.Ecosystem = ecosystemForRPM(p, docEcosystem, hasDocDistro)
		// D8/D83. The "upstream" qualifier is a source-RPM filename
		// ("audit-3.0.7-104.el9.src.rpm"), split into the bare name and the
		// version-release by the same core rpmdb's own cataloger uses. The
		// version-release is the source's, not the binary's -- mod_ssl
		// 1:2.4.62 is built from httpd 2.4.62 -- and it carries no epoch,
		// which rpmdb.ResolveSourceVersions supplies from the document's
		// other packages once the whole document is read (D153), as the
		// image path does for an rpmdb. Upstream keeps the file name for
		// that pass, which recomputes Source.Version from it -- so through
		// a scan, setting the version here is equivalent to leaving it
		// empty (mutation-tested 2026-11-02). It is set anyway: Parse's
		// other callers do not run the pass, and a cataloger that returns
		// a Source with no version would be stating D8's "the same as the
		// binary's", which for an rpm subpackage is false.
		if upstream := p.Qualifiers["upstream"]; upstream != "" {
			if src, srpm, ok := ParseRPMSource(upstream); !ok {
				res.UnreadableSource = upstream
			} else if src.Name != "" {
				res.Source, res.Upstream = &src, srpm
			}
		}
		// D84. Red Hat's own SPDX SBOMs write the module label directly as a
		// purl qualifier, in the identical colon-separated shape
		// RPMTAG_MODULARITYLABEL carries — CycloneDX instead reads the same
		// shape off a syft property (cyclonedx.go's own modularityLabel
		// handling), so this is a genuine alternate source for the one
		// caller that has it, not a duplicate of that path.
		//
		// Trivy writes the same label as the modularitylabel qualifier
		// (measured 2026-12-23, Trivy 0.74.0: all 8 modular rpms of
		// ubi8/nodejs-18), in CycloneDX and in SPDX. It is read where there
		// is no rpmmod.
		if label, conflict := SoleModuleLabel(p.Qualifiers["rpmmod"], p.Qualifiers["modularitylabel"]); conflict != "" {
			res.ModuleConflict = fmt.Sprintf("the purl states %s, for %s %s; it is not judged on either", conflict, p.Name, p.Version)
		} else {
			res.ModuleStream = ModuleStreamFromLabel(label)
		}
	case "deb":
		res.Ecosystem = ecosystemForQualifiedDistro(p, docEcosystem, hasDocDistro)
		// D8/D83. syft's "upstream" qualifier is "name" or "name@version"
		// (percent-encoded '@'): the name half identifies the source package
		// and the version half is the source version dpkg recorded in
		// "Source: util-linux (2.38.1-5+deb12u2)", written only when it
		// differs from the binary's (OSPackagePURL does the same). The
		// matcher compares a lookup under the source name against that
		// version (D41): a binNMU or an epoch on the binary side sorts the
		// binary above a source-keyed fix the source is still short of, and
		// with the version half dropped the finding vanished -- exit 0, no
		// skips (QA 2026-11-02 #1). ParsePURL has percent-decoded the value,
		// so an epoch's colon arrives intact.
		if upstream := p.Qualifiers["upstream"]; upstream != "" {
			srcName, srcVersion, _ := strings.Cut(upstream, "@")
			if IsSourceName(srcName) {
				res.Source = &SourcePackage{Name: srcName, Version: srcVersion}
			} else if strings.TrimSpace(upstream) != "" {
				res.UnreadableSource = upstream
			}
		}
	case "apk":
		// D84: apk now gets the same per-purl qualifier fallback rpm and deb
		// already had (D83). Before this, the apk branch keyed ONLY from the
		// document-level distro, so a document with no operating-system
		// component — every SPDX document, and any CycloneDX one from a tool
		// that does not emit syft's extension — left every apk package
		// unkeyed even when the purl itself carried a usable "distro"
		// qualifier.
		res.Ecosystem = ecosystemForQualifiedDistro(p, docEcosystem, hasDocDistro)
		// D8/D84. apk's "upstream" qualifier is the bare origin (source)
		// package name — measured on real syft purls:
		// pkg:apk/alpine/alpine-baselayout-data@...?upstream=alpine-baselayout.
		// Alpine advisories are keyed on SOURCE names (its OSV purls carry
		// ?arch=source), so a document that loses this loses the libssl3 →
		// openssl join: the D8 false negative, silent. CycloneDX states it
		// again in syft:metadata:originPackage, and the two must agree
		// (MergeSources).
		if upstream := p.Qualifiers["upstream"]; upstream != "" {
			srcName, _, _ := strings.Cut(upstream, "@")
			if IsSourceName(srcName) {
				res.Source = &SourcePackage{Name: srcName}
			} else if strings.TrimSpace(upstream) != "" {
				res.UnreadableSource = upstream
			}
		}
	case "alpm":
		// D97. Arch Linux's pacman purl type. Ecosystem resolves the same
		// document-then-qualifier chain apk and deb use — an alpm purl's
		// "distro" qualifier is ALWAYS present when syft emits a purl at all
		// (its own packageURL bails to an empty purl string otherwise, so
		// there is no alpm purl with a document distro but no qualifier one
		// the way an apk purl can occasionally lack it), and it is always
		// "arch-rolling" (Distro.Ecosystem's "arch" case ignores VersionID
		// entirely, so distroFromQualifier's split VersionID half is never
		// even read).
		res.Ecosystem = ecosystemForQualifiedDistro(p, docEcosystem, hasDocDistro)
		// D8/D97. syft's alpm purl carries an "upstream" qualifier for
		// EVERY package, not only split ones (arch_package.go's own
		// packageURL sets it whenever BasePackage != "", and BASE is
		// present on every real record, even non-split ones where it
		// simply repeats NAME — measured against a real image, D97). Set
		// ONLY when it differs from the bare name, unlike apk's and deb's
		// unconditional read above: storing a self-referential Source
		// would make --explain's D8 wording ("matched via source package")
		// print for a package whose "source" is itself, the same
		// reasoning pacmandb.ParseDesc's own doc comment gives for the
		// image-scan path.
		if upstream := p.Qualifiers["upstream"]; strings.TrimSpace(upstream) != "" && upstream != p.Name {
			if IsSourceName(upstream) {
				res.Source = &SourcePackage{Name: upstream}
			} else {
				res.UnreadableSource = upstream
			}
		}
	}

	res.Ecosystem, res.FormatConflict = heldToItsFormat(p, res.Ecosystem, hasDocDistro)
	if res.FormatConflict == "" {
		res.Ecosystem, res.VendorConflict = heldToItsVendor(p, res.Ecosystem, hasDocDistro)
	}

	version := p.Version
	if version == "" {
		version = componentVersion
		if p.Type == "rpm" || p.Type == "deb" {
			version = withEpochQualifier(p, version)
		}
	} else if p.Type == "rpm" || p.Type == "deb" {
		version = EVROf(p)
	}
	switch p.Type {
	case "rpm":
		res.EpochConflict = epochConflict(p, componentVersion)
		res.OtherEpochs = otherEpochs(p, componentVersion, version)
	case "deb":
		res.EpochConflict = epochConflict(p, componentVersion)
	case "alpm":
		// Arch writes the epoch in the version alone. A purl's epoch
		// qualifier is not read for one, so it contradicts nothing either.
		res.EpochConflict = epochConflict(PURL{Name: p.Name, Version: p.Version}, componentVersion)
	}
	res.Version = version
	return res
}

// epochConflict is why a package whose epoch is written in more than one
// place is not judged, "" when they agree. The version as written, in the
// purl or failing that the component, may carry an epoch the qualifier then
// contradicts; and a purl that has a version of its own may still be
// contradicted by the component's (policy B, 2026-12-28): an openssl-libs at
// component.version 1:1.1.1k-1.el8 whose purl said epoch=2 was judged at
// epoch 2, above every fix, 12 findings gone and exit 0, while the same two
// values in a purl with no version were already refused.
//
// A place that states no epoch contradicts nothing: an rpm purl without the
// qualifier leaves the epoch out, whatever the component writes. 1 and 01
// are one epoch.
func epochConflict(p PURL, componentVersion string) string {
	q := epochQualifier(p)
	if q != "" && !allDigits(q) {
		return fmt.Sprintf("%s states epoch %q in its purl's epoch qualifier, which is no number; it was compared with no advisory", p.Name, q)
	}
	componentVersion = strings.TrimSpace(componentVersion)
	written := cmp.Or(p.Version, componentVersion)
	if q != "" && hasEpoch(written) && !SameEpoch(epochOf(written), q) {
		return fmt.Sprintf("%s states epoch %s in its version %s and epoch %s in its purl's epoch qualifier; it is not judged on either",
			p.Name, epochOf(written), written, q)
	}
	stated := q
	if hasEpoch(p.Version) {
		stated = epochOf(p.Version)
	}
	if stated != "" && hasEpoch(componentVersion) && !SameEpoch(epochOf(componentVersion), stated) {
		return fmt.Sprintf("%s states epoch %s in its component version %s and epoch %s in its purl; it is not judged on either",
			p.Name, epochOf(componentVersion), componentVersion, stated)
	}
	return ""
}

// otherEpochs is every epoch p and componentVersion state besides that of
// version, the one the package is given.
func otherEpochs(p PURL, componentVersion, version string) []string {
	stated := append([]string{epochQualifier(p)}, p.epochs...)
	for _, v := range []string{p.Version, componentVersion} {
		if hasEpoch(v) {
			stated = append(stated, epochOf(v))
		}
	}
	var out []string
	for _, e := range stated {
		if e = strings.TrimSpace(e); e != "" && !strings.HasPrefix(version, e+":") && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// SourceRPMEVR is the version of the source rpm p, an arch=src package,
// names, with the epoch where p states one, a 0 included: beside a second
// statement of the same source an epoch left out and an epoch of 0 differ
// (AgreeEVR). conflict is why p states no one version.
func SourceRPMEVR(p PURL) (evr, conflict string) {
	if slices.Contains(p.Conflicting, "epoch") {
		return "", p.ConflictReason(p.Name, p.Version)
	}
	if conflict := epochConflict(p, ""); conflict != "" {
		return "", conflict
	}
	if e := epochQualifier(p); e != "" && p.Version != "" && !hasEpoch(p.Version) {
		return e + ":" + p.Version, ""
	}
	return p.Version, ""
}

// epochQualifier is the purl's epoch qualifier, "" when it has none or a
// blank one, which states nothing.
func epochQualifier(p PURL) string { return strings.TrimSpace(p.Qualifiers["epoch"]) }

// epochOf is the epoch of a version hasEpoch reports one in.
func epochOf(v string) string { return v[:strings.IndexByte(v, ':')] }

// withoutEpoch is a version less the epoch it begins with, if any.
func withoutEpoch(v string) string {
	if hasEpoch(v) {
		return v[strings.IndexByte(v, ':')+1:]
	}
	return v
}

// SameEpoch reports whether two epoch spellings are one number: "01" and "1"
// are, and so are "0" and "00".
func SameEpoch(a, b string) bool {
	trim := func(s string) string {
		if t := strings.TrimLeft(s, "0"); t != "" {
			return t
		}
		return "0"
	}
	return trim(a) == trim(b)
}

// formatOfEcosystem is the package format the advisories under an ecosystem
// key are written for, as a purl type, or "" for a key that is no
// distribution's. It is read from the comparer the key is given
// (version.For): the comparer is what a key's ranges are evaluated with,
// so a format taken from anywhere else could disagree with it.
func formatOfEcosystem(eco string) string {
	c, ok := version.For(eco)
	if !ok {
		return ""
	}
	switch c.(type) {
	case version.APK:
		return "apk"
	case version.Deb:
		return "deb"
	case version.RPM:
		return "rpm"
	case version.Pacman:
		return "alpm"
	}
	return ""
}

// heldToItsFormat refuses a key the purl's own package format cannot be
// judged under (D198). D83 let the document's operating system, and failing
// one the purl's distro qualifier, name the release for any distro purl:
// that a release was named was taken for the package being that
// distribution's. A Debian libc6 under an Alpine declaration was keyed
// Alpine:v3.19, compared with the apk comparer against Alpine's records,
// found in none of them, and counted evaluated: 20 findings became none,
// exit 0 under the strict gate (Codex review 2026-12-14, N-INF-1).
//
// That a system can install another package manager is not that its
// distribution's advisories describe that manager's packages. The two
// statements contradict each other, and neither is picked: the package is
// keyed to nothing and the reason says which release, from where, and why.
func heldToItsFormat(p PURL, eco string, hasDocDistro bool) (string, string) {
	want := formatOfEcosystem(eco)
	if eco == "" || want == "" || want == p.Type {
		return eco, ""
	}
	from := "the SBOM's operating-system declaration"
	if !hasDocDistro {
		from = "its own distro qualifier " + p.Qualifiers["distro"]
		if _, ok := distroFromQualifier(CanonicalDistroQualifier(p.Qualifiers["distro"])); !ok {
			from = "its repository_id " + p.Qualifiers["repository_id"]
		}
	}
	article := "a"
	if p.Type != "deb" {
		article = "an" // an apk, an rpm, an alpm
	}
	return "", fmt.Sprintf("%s is %s %s package, and %s places it under %s, whose advisories are written for %s packages: "+
		"the two contradict each other, so it is keyed to neither and was compared with no advisory",
		p.Name, article, p.Type, from, eco, want)
}

// distroFamily is an ecosystem key without its release: "Red Hat:9" is
// "Red Hat", "Ubuntu:22.04:LTS" is "Ubuntu", "Wolfi" is "Wolfi". Two releases
// of one distribution are one family, and so are CBL-Mariner and Azure Linux,
// which Ecosystem already keys as one ("Azure Linux:N").
func distroFamily(eco string) string {
	family, _, _ := strings.Cut(eco, ":")
	return family
}

// vendorCompatible is D202's relation: a package whose own distro qualifier
// names the family on the right, beside an operating-system declaration of
// the family on the left, is keyed to the declaration as D83 keys it. Any other pair of two different families, each
// a key Ecosystem builds, is a contradiction and the package is not
// evaluated (heldToItsVendor). Directional: the declaration's advisories
// describing the qualifier's builds is not the converse, and the reverse of
// every entry but SLES/Leap measured far outside the bar below.
//
// Measured 2026-12-15 against the published database built 2026-12-14
// (ghcr.io/kun9497/assay-db:v9, sha256:4f6cea0a...): 150 of one key's real
// builds (each package at the lowest fixed version its own key records, so
// later advisories still apply) scanned keyed by their own qualifier and
// again under the other declaration. "Lost" is a (package, CVE) finding the
// package's own key reports and the declaration's does not; a "silent"
// package had findings under its own key and none under the declaration,
// counted evaluated and clean. An entry is here when at most 7 of the 150
// packages went silent and at most 10% of the findings were lost -- about
// what another release of the same family already loses under D83 (Alpine
// 3.20 builds under 3.19: 8 of 150 silent, 8.6% lost) -- AND the real
// installed set of a public base image, measured 2026-12-16, stays inside
// the same bar. The nearest pair left out by the first measure: Alpine
// builds under a CleanStart declaration, 2 silent and 10.5% lost, with 672
// fixed-state findings gained on 707.
//
// Red Hat <- Oracle Linux, D83's own case, is NOT here. It passed the
// first measure (6 of 150 silent, 230 of 3,218 lost, 7.1%) and failed the
// second: of an Oracle Linux 9 image's 409 (package, CVE) findings, 43 are
// lost under a Red Hat declaration (10.5%), all on builds Oracle modified.
// The cause is in how the two spell a release: Oracle's modified build of
// krb5 is 1.21.1-10.0.1.el9_8 and Red Hat's fix is 1.21.1-10.el9_9.2, and
// rpm sorts "10.0.1" above "10.el9", so the vulnerable Oracle build reads
// as past Red Hat's fix. That is every package Oracle rebuilds with a
// ".0.1" release, not a sample's accident.
var vendorCompatible = map[[2]string]string{
	// D71's rebuild. 0 of 150 silent, 14 of 2,247 lost (0.6%). Gained
	// 42,944, of which 42,489 are Red Hat's no-fix statements: Rocky's own
	// archive records fixes only.
	{"Red Hat", "Rocky Linux"}: "rebuild of Red Hat's sources (D71)",
	// D72's rebuild. 1 of 150 silent, 78 of 4,442 lost (1.8%); gained
	// 35,047, 33,233 of them no-fix statements. D50's recorded hazard (the
	// .alma release suffix and module_el spelling against Red Hat's
	// versions) did not show at this size; it is why this entry is the one
	// to re-measure first.
	{"Red Hat", "AlmaLinux"}: "rebuild of Red Hat's sources (D72)",
	// D88: one OSV feed under two keys; the Chainguard key is a superset.
	// Wolfi builds: 0 of 150 silent, 0 of 3,354 lost.
	{"Chainguard", "Wolfi"}: "one feed, Chainguard's key a superset of Wolfi's (D88)",
	// D95: BellSoft Hardened Containers' records are a byte-identical
	// subset of Alpaquita's. Its builds: 0 of 79 silent, 0 of 2,021 lost.
	{"Alpaquita", "BellSoft Hardened Containers"}: "subset of Alpaquita's records (D95)",
	// D108 already mirrors SLE's advisories onto Leap. Leap builds under
	// SLES: 7 of 150 silent, 49 of 848 lost (5.8%), 0 gained. SLES builds
	// under Leap: 0 silent, 3 of 11,695 lost, 46 gained.
	{"SLES", "openSUSE Leap"}: "Leap is built from SLE's sources (D108)",
	{"openSUSE Leap", "SLES"}: "Leap's key carries SLE's advisories (D108)",
}

// heldToItsVendor refuses a key a package's own distro qualifier contradicts
// (D202, the owner's decision of 2026-12-16). D83 let the document's
// operating-system declaration decide the key over the purl's qualifier, so
// a Wolfi zlib beside an Alpine declaration was keyed Alpine:v3.19, found in
// no record of Alpine's and counted evaluated: 5 findings became none, exit
// 0 under the strict gate (second Codex review, 2026-12-14).
//
// Only explicit evidence is read: the qualifier must name a distribution
// whose key Ecosystem builds, of another family than the declaration's. A
// purl with no qualifier, a qualifier with no release, one naming a
// distribution this build does not key (centos) or a release it builds no
// key from (alpine-edge), or another release of the declared family keeps
// D83's key. The namespace is never read: it is not stable across producers
// (syft 0.84.1 writes rhel, 1.51.0 redhat).
func heldToItsVendor(p PURL, eco string, hasDocDistro bool) (string, string) {
	// eco == "" is held by TestRun_D202_AnUnkeyedDeclarationIsNotContradicted.
	// !hasDocDistro is an equivalent kept for the reader (mutation-tested
	// 2026-12-15): with no declaration the key IS the qualifier's, or the
	// qualifier keys nothing, so the families below cannot differ. The
	// caller's FormatConflict guard is the same kind: a format conflict
	// leaves eco "".
	if !hasDocDistro || eco == "" {
		return eco, ""
	}
	q := CanonicalDistroQualifier(p.Qualifiers["distro"])
	own, ok := EcosystemForDistroQualifier(q)
	if !ok {
		return eco, ""
	}
	declared, stated := distroFamily(eco), distroFamily(own)
	if declared == stated {
		return eco, ""
	}
	if _, ok := vendorCompatible[[2]string{declared, stated}]; ok {
		return eco, ""
	}
	return "", fmt.Sprintf("%s states its own distribution, %s (its distro qualifier %s), and the SBOM's operating-system declaration places it under %s: "+
		"%s's advisories are not known to describe %s's builds, so it is keyed to neither and was compared with no advisory",
		p.Name, own, p.Qualifiers["distro"], eco, declared, stated)
}

// withEpochQualifier places a purl's epoch qualifier on the component's own
// version when the purl gave no @version of its own (QA 2026-12-02, B7).
// The qualifier states the epoch whichever field carries the
// version-release: mod_ssl?epoch=1 with component.version 2.4.62-1.el9 is
// 1:2.4.62-1.el9, and read without it the patched build sorted below its own
// 1:2.4.62-1.el9 fix and was reported vulnerable. A component version that
// already names an epoch (syft writes component.version with it) is left as
// written rather than given a second one.
func withEpochQualifier(p PURL, version string) string {
	if version == "" || hasEpoch(version) {
		return version
	}
	if epoch := epochQualifier(p); epoch != "" && epoch != "0" {
		return epoch + ":" + version
	}
	return version
}

// hasEpoch reports whether an rpm or deb version string begins with an
// epoch, "digits:".
func hasEpoch(v string) bool {
	i := strings.IndexByte(v, ':')
	return i > 0 && allDigits(v[:i])
}

// EVROf is an rpm or deb purl's version with its epoch: the purl's own
// @version is version-release WITHOUT the epoch -- evr()'s shape
// (rpmdb/header.go) omits it the same way when zero -- and
// Qualifiers["epoch"] carries it separately, written only when present and
// non-zero. Prepending it in that same condition is what makes the two
// sides comparable. A purl that names no epoch gets none: an epoch is never
// borrowed from another package. "" when the purl has no version.
func EVROf(p PURL) string {
	if p.Version == "" {
		return ""
	}
	// A version that already names its epoch is not given a second one.
	// The purl specification keeps the epoch out of the version, and cdxgen
	// 13.x writes it in both places (pkg:rpm/redhat/dbus@1:1.12.20-10.el9_9.1
	// ?epoch=1, measured 2026-12-18): prefixed again that read
	// 1:1:1.12.20-10.el9_9.1, which no comparer orders. Two different
	// epochs are a contradiction ResolveDistroPURL reports (EpochConflict).
	if hasEpoch(p.Version) {
		return p.Version
	}
	if epoch := epochQualifier(p); epoch != "" && epoch != "0" {
		return epoch + ":" + p.Version
	}
	return p.Version
}

// isPubkeyPURL mirrors rpmdb's isPubkey (header.go): a gpg-pubkey row is a
// keyring entry, not an installed package, and the "arch" qualifier is what
// tells it apart from a hypothetical real package of that name — a real one
// always carries an architecture, syft's own gpg-pubkey purls never do.
func isPubkeyPURL(p PURL) bool {
	if p.Name != "gpg-pubkey" {
		return false
	}
	_, hasArch := p.Qualifiers["arch"]
	return !hasArch
}

// ecosystemForQualifiedDistro resolves the ecosystem key for an apk or deb
// purl: the document-level distro wins whenever the document carried one AT
// ALL — even one whose own Ecosystem() resolution failed, so one document
// cannot disagree with itself — falling back to the purl's own "distro"
// qualifier only when there was no document-level distro to consult. rpm
// layers a further, Red Hat-specific fallback on top (see ecosystemForRPM).
func ecosystemForQualifiedDistro(p PURL, docEcosystem string, hasDocDistro bool) string {
	if hasDocDistro {
		return docEcosystem
	}
	// A codename names its release here too (CanonicalDistroQualifier), so
	// an OS-less document whose purls say distro=bookworm is keyed to
	// Debian 12 rather than left unkeyed (PR #316 review).
	d, ok := distroFromQualifier(CanonicalDistroQualifier(p.Qualifiers["distro"]))
	if !ok {
		return ""
	}
	eco, err := d.Ecosystem()
	if err != nil {
		return ""
	}
	return eco
}

// ecosystemForRPM resolves an rpm purl's ecosystem key: the same
// document-distro-then-"distro"-qualifier chain every distro type gets, and
// then — only when neither of those produced a key — Red Hat's own
// repository_id qualifier (D84). Red Hat's SPDX SBOMs carry no "distro"
// qualifier at all, only repository_id, so this is the sole way those
// documents' rpm packages ever key.
//
// The repository_id fallback is tried only when the document carried no
// distro entity: the same "a document must not disagree with itself" rule
// ecosystemForQualifiedDistro applies to its own qualifier fallback.
func ecosystemForRPM(p PURL, docEcosystem string, hasDocDistro bool) string {
	if eco := ecosystemForQualifiedDistro(p, docEcosystem, hasDocDistro); eco != "" {
		return eco
	}
	if hasDocDistro {
		return ""
	}
	major, ok := rhelMajorFromRepositoryID(p.Qualifiers["repository_id"])
	if !ok {
		return ""
	}
	eco, err := Distro{ID: "rhel", VersionID: major}.Ecosystem()
	if err != nil {
		return ""
	}
	return eco
}

// rhelMajorFromRepositoryID reports the RHEL major version encoded in a
// repository_id purl qualifier value shaped "rhel-<major>-..." — Red Hat's
// own naming for its RPM repositories ("rhel-9-for-x86_64-baseos-rpms",
// "rhel-8-for-x86_64-appstream-source-rpms"). Only that exact shape is
// recognized (D84); a repository_id from a different vendor (or CentOS
// Stream, or one missing the "-<major>-" entirely) reports !ok rather than
// guessing — the same discipline distroFromQualifier already applies to the
// "distro" qualifier.
func rhelMajorFromRepositoryID(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "rhel-")
	if !ok {
		return "", false
	}
	major, _, ok := strings.Cut(rest, "-")
	if !ok || major == "" || !allDigits(major) {
		return "", false
	}
	return major, true
}

// distroFromQualifier builds a Distro from a purl's "distro" qualifier. syft
// writes it "id-versionID" — "rhel-9.8", "amzn-2023", and "opensuse-leap-15.6"
// where the id itself is hyphenated — so it is split on the LAST hyphen
// rather than the first: everything before is the id, everything after is
// the release. A value with no hyphen (or one ending in a hyphen) has no
// release to split off and fails rather than building a Distro with an empty
// half. An empty qualifier (the common case: most purls carry no "distro" at
// all) fails the same way.
// EcosystemForDistroQualifier is the ecosystem key a purl's `distro=`
// qualifier names on its own (`alpine-3.19` is Alpine:v3.19), or false when
// the value does not parse or keys to nothing. A VEX statement scoped by
// such a qualifier is held to the release the package was EVALUATED under,
// not to the spelling on its purl (release check of main 60c512c: a listing
// carrying `distro=alpine-3.20` under a document whose OS is Alpine 3.19 is
// judged on 3.19's data, and a statement written for 3.20 must not exonerate
// it).
func EcosystemForDistroQualifier(q string) (string, bool) {
	d, ok := distroFromQualifier(q)
	if !ok {
		return "", false
	}
	eco, err := d.Ecosystem()
	if err != nil || eco == "" {
		return "", false
	}
	return eco, true
}

func distroFromQualifier(s string) (Distro, bool) {
	i := strings.LastIndexByte(s, '-')
	if i <= 0 || i == len(s)-1 {
		return Distro{}, false
	}
	return Distro{ID: s[:i], VersionID: s[i+1:]}, true
}

// SoleModuleLabel is the one module label among those a package's listing
// states in different places, "" when none states one (a blank states
// nothing), and a conflict naming two that differ. The whole label is compared, not the stream it names: two
// builds' labels on one package are two statements about it.
func SoleModuleLabel(labels ...string) (label, conflict string) {
	for _, l := range labels {
		l = strings.TrimSpace(l)
		switch {
		case l == "" || l == label:
		case label == "":
			label = l
		default:
			a, b := min(label, l), max(label, l)
			return "", fmt.Sprintf("two different module labels, %s and %s", a, b)
		}
	}
	return label, ""
}

// ModuleStreamFromLabel keeps only NAME:STREAM from a colon-separated RPM
// module label (D80) — RPMTAG_MODULARITYLABEL's own shape
// ("name:stream:version:context"), and Red Hat's SPDX "rpmmod" purl
// qualifier writes the identical shape (D84). Fewer than four fields, or an
// empty name or stream, returns "" rather than a guessed stream: the VERSION
// and CONTEXT fields differ between builds of ONE installed stream, so
// keying on them would split a stream into phantom streams (see
// Package.ModuleStream's own doc).
func ModuleStreamFromLabel(label string) string {
	parts := strings.SplitN(label, ":", 4)
	if len(parts) == 4 && parts[0] != "" && parts[1] != "" {
		return parts[0] + ":" + parts[1]
	}
	return ""
}
