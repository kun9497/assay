// Package pkgmeta holds the normalized package inventory: what a scan found,
// independent of where it came from.
package pkgmeta

import (
	"slices"
	"strconv"
	"strings"
)

type Target struct {
	// Distro belongs to the target, not to each package (D7): an image is
	// Alpine 3.19, its packages are not. nil for language-only targets.
	Distro   *Distro
	Packages []Package
	// Components is the SBOM's own containment and dependency graph (QA
	// 2026-12-03 K2): nil for every target that is not an SBOM, and for an
	// SBOM that states no relationship at all. Read only by the VEX stage,
	// to hold a product-scoped statement to the product it names.
	Components *ComponentGraph `json:"-"`
}

type Package struct {
	Name      string
	Version   string
	Type      string // purl type: golang | npm | pypi | apk | deb
	Ecosystem string // OSV ecosystem key, resolved at catalog time
	// Digests are hashes of the package's own bytes, as this scan computed
	// them (filedigest.Content): algorithm (lowercase, no dash: "sha256") to
	// lowercase hex. Shared between packages, never written to. Set
	// only where the scan read the artifact itself -- a jar's packages read
	// from the jar file -- so a VEX product scoped to one build's hash
	// applies to that build alone (QA 2026-12-03 L3). Never an SBOM's or a
	// container's own hash.
	Digests map[string]string `json:"-"`
	// PURL is the package's purl: an SBOM's own, verbatim, or a Bitnami
	// marker's, or — for an image's OS packages, which carry none of their
	// own — the one OSPackagePURL spells in syft's form (D121), so a VEX
	// statement written against a syft SBOM of the image matches its scan.
	PURL string
	// DistroContext retains the local OS evidence separately from the (often
	// coarser) advisory key. Only CycloneDX has nested OS declarations.
	DistroContext DistroScope `json:"-"`
	// System names the one system this package was listed under, where a
	// document holds several: the operating-system component it sits
	// beneath in a CycloneDX SBOM (D195 revised). Two packages share what
	// one system has in common, its CPU architecture above all, only when
	// System is equal; the value itself is the reader's own and means
	// nothing else. "" is the target's one system: an image, a directory,
	// a flat document. SystemUnknown is a package listed under more than
	// one, which shares with nobody.
	System string `json:"-"`
	// OSConflict records why ambiguous or contradictory local OS evidence supplied
	// no advisory key. Refreshing the database cannot resolve it.
	OSConflict string `json:"-"`
	// AmbiguousOS means this listing is beside several valid OS releases.
	// Unlike a self-contradiction, a unique qualified twin can resolve it.
	AmbiguousOS bool `json:"-"`
	// UncoveredRelease identifies a known installation for which no advisory
	// key exists. It cannot be a second listing of another, covered release.
	UncoveredRelease string `json:"-"`
	// MixedDebVendors marks a merged CycloneDX package whose listings name
	// different Debian PURL namespaces. No single vendor PURL identifies it.
	MixedDebVendors bool `json:"-"`
	// VEXDebSource overrides Source for VEX after a Debian listing with
	// an explicit vendor was merged with one that stated none. An empty
	// override means the named vendor gave no source.
	VEXDebSource *SourcePackage `json:"-"`
	// GoOS and GoArch are the platform a Go binary's build info says it was
	// built for (its "build GOOS=" and "build GOARCH=" settings), in Go's
	// own spelling, or "" where the scan does not know: an SBOM, a go.mod,
	// a binary whose build info carries no settings. Read by the matcher to
	// hold a Go advisory to the platforms it names (D181); never part of a
	// lookup key. Separate from Arch, which is the distro's word.
	GoOS   string `json:"-"`
	GoArch string `json:"-"`
	// Arch is the architecture the package database records (apk A:, dpkg
	// Architecture:, rpm ARCH, pacman %ARCH%). Read to spell the purl's
	// "arch" qualifier (D121) and to tell the system's architecture for an
	// advisory entry scoped to some (QA 2026-12-03 L4); never part of a
	// lookup key.
	Arch string
	// Upstream is the source identity exactly as the package database spells
	// it, where Source cannot reproduce it: rpm's SOURCERPM file name
	// ("openssl-3.5.5-2.el9_8.src.rpm") -- read off the rpmdb header, or
	// off an SBOM purl's upstream qualifier, which syft writes in the same
	// shape -- and pacman's %BASE%, which syft writes even when it equals
	// the name. Empty for apk and deb, whose Source already carries what
	// their purl needs. Read by OSPackagePURL (D121), by
	// rpmdb.ResolveSourceVersions to place the source's epoch (D153), and
	// by vex's source comparison.
	Upstream string
	// Source is the source package an advisory may be keyed on (D8). Distro
	// advisories target source packages while installed packages are binary
	// packages; without this the miss is a false negative, which is silent.
	Source *SourcePackage
	// SourceEpoch is the epoch the document's own entry for an rpm's source
	// package states ("0" included), "" where none does: SPDX's arch=src
	// package at the other end of a GENERATES edge. An SRPM file name has
	// none, and Source.Version of an image's package is the binary's until
	// rpmdb.ResolveSourceVersions, its one reader, has run, so neither says
	// whether an epoch was stated.
	SourceEpoch string `json:"-"`
	Locations   []Location
	// Provides is the bare package names this package's apk `p:` (provides)
	// clause declares (D95) — e.g. a BellSoft Alpaquita "liberica26-lite" apk
	// package provides "openjdk26-lite", the name BellSoft's own Alpaquita
	// advisories are written against. Measured against a real Liberica JDK
	// image and the live Alpaquita OSV feed, 2026-08-26: every Liberica CVE
	// names a package (e.g. "openjdk26-lite") that is never an installed
	// package's own Name, and the apk `o:` origin (D8's Source field, below)
	// does not bridge it either — the installed "liberica26-lite-jdk"
	// package's own origin is "liberica26-lite", not "openjdk26-lite". The
	// advisory's name is reachable ONLY through a sibling package's provides
	// clause, accounting for 10.74% of the measured corpus.
	//
	// cmd:/so:/pc:-prefixed entries are command, shared-library-soname and
	// pkg-config capabilities, not package names, and are dropped by the apk
	// cataloger before this field is populated — no advisory is ever authored
	// against a soname, and joining on one would be a different, unsound
	// mechanism from the name join this field exists for.
	//
	// Populated ONLY by the apk cataloger (internal/cataloger/apkdb). dpkg's
	// and rpm's own "Provides" concepts are virtual-package capabilities
	// resolved at install time, a different mechanism entirely, and are out
	// of scope for this field.
	Provides []string
	// ProvidesVersion carries the version a Provides entry named, keyed by
	// entry (D95). An apk `p:` clause may write a provide bare
	// ("java-jdk") or version-qualified ("openjdk26-lite=26.0.2.1_p1-r0"),
	// and both shapes appear side by side in one real package's own provides
	// clause (measured on a Liberica JDK image's "liberica26-lite-jdk"
	// package). A name absent from this map carried no version at all; the
	// matcher falls back to this package's own Version for those, the same
	// way an empty Source.Version means "same as the binary version" (D8).
	ProvidesVersion map[string]string
	// ModuleStream is the RPM module stream this package was installed from,
	// as "name:stream" — the first two fields of RPMTAG_MODULARITYLABEL
	// (tag 5096) — or "" for a non-modular package (D80). Only those two
	// fields are kept: the label's VERSION and CONTEXT vary between builds
	// of ONE installed stream (measured on real ubi8/ubi9 AppStream images),
	// so keying on them would split a stream into phantom streams. The
	// module name is not derivable from the package name or SOURCERPM
	// (perl-Mozilla-CA carries label perl-libwww-perl:6.34:...) — the tag is
	// the only signal. A label that is present but unparseable is mapped to
	// "" by the cataloger; the matcher catches that case anyway, because a
	// module-tagged VERSION with no stream is reported not evaluated rather
	// than judged (the release marker and the tag agreed 13/13 and 0/1,049
	// on real images, so their disagreement is the anomaly).
	ModuleStream string
	// Unevaluable is why this package cannot be judged at all, set by a
	// cataloger that found contradictory evidence about it -- two listings
	// in one SBOM stating different source versions (QA 2026-11-10). The
	// matcher reports it as one target-cause skip with this reason and
	// judges nothing for it, rather than picking a side (D25: never by
	// arrival order). Empty for every ordinary package.
	Unevaluable string
	// OtherEpochs is every epoch an SBOM states for an rpm besides the one in
	// Version. A listing that states two is Unevaluable; the package built
	// from the same source is judged only if none of them, nor Version's, is
	// lower than the epoch its source is read at (rpmdb.ResolveSourceVersions).
	OtherEpochs []string `json:"-"`
}

// UnionOf is a and what b has besides, sharing neither's array.
func UnionOf(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// VEXSource returns the source whose identity and version can be attributed
// to the vendor on the package's PURL.
func (p *Package) VEXSource() *SourcePackage {
	if p.VEXDebSource != nil {
		return p.VEXDebSource
	}
	return p.Source
}

type SourcePackage struct {
	Name    string
	Version string
}

// SBOMLocation is the Path an SBOM cataloger gives a component its document
// names no file for: the location is the SBOM itself, not a file in the
// target. The JSON report writes it as is (locations[].path "sbom"); --explain
// prints no location line for it, because it is not a file anyone can open.
const SBOMLocation = "sbom"

type Location struct {
	Path string
	// EntryPath is where the package is inside the archive at Path's outer
	// file, one element per nesting level, each the entry's name exactly as
	// the archive at that level spells it: ["BOOT-INF/lib/x.jar"] for a
	// library one level down. Nil for a package read from the file itself,
	// and for anything that is not a nested archive. Path keeps the levels
	// joined with "!" as it always has, and that string cannot be split back:
	// "!" is a legal character in a zip entry's name, so a package in an
	// entry named "a.jar!b.jar" and one in b.jar inside a.jar have one Path
	// and two EntryPaths (D201, revised 2026-12-15). Everything that tells two
	// installs apart by location reads it.
	EntryPath   []string
	LayerDigest string // empty outside image scans
	// Install is where the package lives relative to Path when the two
	// differ -- an npm alias's "node_modules/utility-alias" under the
	// package-lock.json that recorded it. The package's Name is its registry
	// identity (what advisories are written against); this is the one place
	// the install name survives. The JSON report carries it as
	// locations[].install and the matcher's location key orders on it;
	// --explain prints it on the package's location line, and the table and
	// SARIF print none of it. Empty when
	// the file at Path is the package itself.
	Install string
	// OwnedBy is the OS package whose file list names Path (D162): the RPM,
	// deb, apk or pacman package that installed the file this location is.
	// Set on an image's probed application packages only (D160) -- an npm
	// tree or a Go binary the distro shipped -- so a reader can tell the
	// distro's bundled copy, whose advisory is the OS package's, from one
	// the image author installed. Exact-file ownership: an owned parent
	// directory says nothing about the files under it. Nil when no OS
	// package lists the file, or outside an image scan.
	OwnedBy *Owner
}

// EntrySpelling is EntryPath as one string no two EntryPaths share: each
// level quoted as a Go string literal, the levels joined by "!", so
// ["a.jar", "b.jar"] is `"a.jar"!"b.jar"` and ["a.jar!b.jar"] is
// `"a.jar!b.jar"`. A quoted level holds no unescaped quote, which is what
// makes the joined form readable back into its levels, and its escapes keep
// a control character in an entry's name off a terminal. "" when EntryPath
// is empty. The report's text renderers and SARIF print this spelling, and
// the matcher's location key is built from it.
func (l Location) EntrySpelling() string {
	if len(l.EntryPath) == 0 {
		return ""
	}
	parts := make([]string, len(l.EntryPath))
	for i, e := range l.EntryPath {
		parts[i] = strconv.Quote(e)
	}
	return strings.Join(parts, "!")
}

// Owner is an OS package named as a location's owner, by its database name
// and version (the version string the package's own record carries, epoch
// included where the database stores one).
type Owner struct {
	Name    string
	Version string
}

// SourceRPMName strips a SOURCERPM-shaped filename back to the bare source
// package name: "audit-3.0.7-104.el9.src.rpm" -> "audit". This is the one
// core both rpm readers share (D83) — the rpmdb cataloger reads it off an
// installed header's SOURCERPM tag, and the cyclonedx cataloger reads the
// same string off a purl's "upstream" qualifier, which syft writes in the
// identical shape. A single function here is what keeps the two readings
// from drifting apart; it used to live only in rpmdb, taking a parsed header,
// before the cyclonedx cataloger needed the same stripping logic on a plain
// string with no header to read it from.
//
// The last TWO hyphen-separated fields are the version and release, so they
// are what comes off — not everything after the first hyphen, which would
// turn "python3-perf-3.10.0-1.el9.src.rpm" into "python3". Roughly a third of
// the names in a real image carry an interior hyphen, so that is the common
// case rather than the edge one.
//
// Returns "" for anything that is not that shape, including gpg-pubkey's
// literal "(none)".
//
// A source rpm built with NoSource/NoPatch is named `.nosrc.rpm` rather than
// `.src.rpm` (rpm's spec manual, "NoSource"), and a binary built from one
// records that name in SOURCERPM. Read as not-a-source-rpm, its binary lost
// its source, every source-keyed advisory missed, and a Rocky 8 image whose
// openssl came from openssl-1.1.1k-1.el8.nosrc.rpm scanned clean where the
// .src.rpm spelling had 12 findings (QA 2026-12-02, F2).
func SourceRPMName(s string) string {
	s, ok := cutSourceRPMSuffix(s)
	if !ok {
		return ""
	}
	i := strings.LastIndexByte(s, '-')
	if i < 0 {
		return ""
	}
	j := strings.LastIndexByte(s[:i], '-')
	if j <= 0 {
		return ""
	}
	return s[:j]
}

// SourceRPMVersion is SourceRPMName's other half: the version-release a
// SOURCERPM file name carries ("lvm2-2.03.14-15.el8_10.src.rpm" gives
// "2.03.14-15.el8_10"), with no epoch, because the file name has none. It is
// the source version a binary was built at, which is not the binary's own
// when the two are versioned apart — device-mapper-libs 1.02.181 is built
// from lvm2 2.03.14. Returns "" for anything SourceRPMName refuses.
func SourceRPMVersion(s string) string {
	name := SourceRPMName(s)
	if name == "" {
		return ""
	}
	vr, _ := cutSourceRPMSuffix(s[len(name)+1:])
	return vr
}

// NoSourceRPM reports whether a field meant for a source rpm's file name
// states that there is none: blank, or the "(none)" rpm itself prints for an
// absent SOURCERPM.
func NoSourceRPM(s string) bool {
	s = strings.TrimSpace(s)
	return s == "" || s == "(none)"
}

// ParseRPMSource reads what an SBOM states an rpm was built from: a source
// rpm's file name (srpm is then that name), or the bare name of the source
// package, which leaves its version out as a deb's upstream=openssl does.
// Nothing stated (NoSourceRPM) is a source with no name.
//
// ok is false for anything else: words that can be no package's name, and a
// file name of another kind or one cut short, "openssl-1.1.1k-1.el8". Read as
// a name, no advisory is filed under it, and the package was counted clean.
func ParseRPMSource(raw string) (src SourcePackage, srpm string, ok bool) {
	if NoSourceRPM(raw) {
		return SourcePackage{}, "", true
	}
	// SourceRPMName only cuts: what it leaves of " openssl-1.1.1k-1.el8.src.rpm"
	// or "x/openssl-..." is no name, and the file name is then refused below.
	if name := SourceRPMName(raw); IsSourceName(name) {
		return SourcePackage{Name: name, Version: SourceRPMVersion(raw)}, raw, true
	}
	if !IsSourceName(raw) || strings.HasSuffix(raw, ".rpm") || endsInVersionRelease(raw) {
		return SourcePackage{}, "", false
	}
	return SourcePackage{Name: raw}, "", true
}

// endsInVersionRelease reports whether s's last two hyphenated fields both
// begin with a digit, as a version and a release do and the end of a
// source's name does not: java-1.8.0-openjdk and compat-libstdc++-33 are
// names.
func endsInVersionRelease(s string) bool {
	f := strings.Split(s, "-")
	digit := func(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }
	return len(f) > 2 && digit(f[len(f)-1]) && digit(f[len(f)-2])
}

// SourceRPMFile is the file name of the source rpm name at version-release
// vr, for a producer that states the two apart (Trivy). Returns "" where the
// name would not read back as those two: a vr with no release would give
// "my-lib-1.0.src.rpm", which is "my" at lib-1.0.
func SourceRPMFile(name, vr string) string {
	file := name + "-" + vr + ".src.rpm"
	if SourceRPMName(file) != name {
		return ""
	}
	return file
}

// cutSourceRPMSuffix removes a source rpm file name's suffix, either of the
// two rpm writes: `.src.rpm`, or `.nosrc.rpm` for a package whose sources
// are not shipped.
func cutSourceRPMSuffix(s string) (string, bool) {
	if rest, ok := strings.CutSuffix(s, ".nosrc.rpm"); ok {
		return rest, true
	}
	return strings.CutSuffix(s, ".src.rpm")
}

// IsSourceRPMArch reports whether an rpm architecture names a source
// package: `src`, or `nosrc` for one built without its sources (F2). Neither
// is an installed binary, and a source package judged as one gave the SRPM
// the binary's advisories a second time.
func IsSourceRPMArch(arch string) bool {
	return arch == "src" || arch == "nosrc"
}

// EpochlessRPMFeed reports whether an ecosystem key's advisories write no
// usable epoch: Azure Linux's OVAL (CBL-Mariner's "Azure Linux:2" too)
// always writes 0:, Photon's feed none (deferred-decisions, known hazards).
// rpmdb.ResolveSourceVersions leaves the epoch out of such a key's source
// version, so a source version there says nothing about the SRPM's epoch.
func EpochlessRPMFeed(eco string) bool {
	return strings.HasPrefix(eco, "Azure Linux:") || strings.HasPrefix(eco, "Photon OS:")
}

// SystemUnknown is Package.System for a package the document lists under
// more than one system: it is on none of them for certain.
const SystemUnknown = "\x00more than one system"
