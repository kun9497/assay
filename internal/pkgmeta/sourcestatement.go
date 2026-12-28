package pkgmeta

import (
	"fmt"
	"strings"

	"github.com/kun9497/assay/internal/version"
)

// SourceStatement is what one field of an SBOM says about the source an OS
// package was built from. A document may say it in several: the purl's
// upstream qualifier, a property of the producer's own, an SPDX relationship.
type SourceStatement struct {
	// From names the field, for the reason a contradiction is reported with.
	From string
	// Source is the source stated. A statement with no Name gives the
	// version alone (syft:metadata:sourceVersion beside a purl's bare
	// upstream=openssl), and one with no Version the name alone.
	Source SourcePackage
	// SRPM is the source rpm's file name where the field gives one, for
	// Package.Upstream.
	SRPM string
}

// MergeSources is the one source the statements about a package describe,
// nil when none names one, with the SRPM file name if any gives it; or, when
// two of them contradict each other or a name or a version is none, no source and why
// the package is not judged (policy A, 2026-12-28).
//
// Until then the purl's qualifier won and the rest went unread, so a libssl3
// whose purl said upstream=wrong beside a cdx:deb:source of openssl was
// judged on neither's advisories and counted clean, 0 findings where the
// property alone gave 59. A field that is silent, or gives the name without
// a version, contradicts nothing: what one leaves out another supplies.
// Versions are compared as the package format orders them, so 0:3.0.9-1 is
// 3.0.9-1. The answer turns on the statements' order only in which of two
// equal spellings is kept; a caller gives them in a fixed order of fields.
//
// A version its format's comparer cannot read is refused here: handed on, the
// package counted as evaluated with every one of its checks failing.
func MergeSources(purlType, pkgName, pkgVersion string, stated []SourceStatement) (src *SourcePackage, srpm, why string) {
	var name, ver SourceStatement
	for _, s := range stated {
		if s.Source.Name == "" {
			continue
		}
		// Here for every field a caller takes a name from without a check of
		// its own: Trivy's sourceInfo had none where its SrcName had.
		if !IsSourceName(s.Source.Name) {
			return nil, "", UnreadableSourceReason(s.Source.Name, s.From, pkgName, pkgVersion)
		}
		if name.Source.Name == "" {
			name = s
		} else if s.Source.Name != name.Source.Name {
			return nil, "", SourceConflictReason(twoStatements("sources", name.Source.Name, name.From, s.Source.Name, s.From), pkgName, pkgVersion)
		}
		if srpm == "" {
			srpm = s.SRPM
		}
	}
	if name.Source.Name == "" {
		// A version of nothing named says nothing.
		return nil, "", ""
	}
	src = &SourcePackage{Name: name.Source.Name}
	for _, s := range stated {
		v := s.Source.Version
		if v == "" {
			continue
		}
		if !ReadableVersion(purlType, v) {
			return nil, "", fmt.Sprintf("the version of %s, the source package of %s %s, is stated as %q in %s, which is no version this build can read; it was compared with no advisory",
				src.Name, pkgName, pkgVersion, v, s.From)
		}
		if src.Version == "" {
			src.Version, ver = v, s
			continue
		}
		agreed, ok := v, false
		if purlType == "rpm" {
			agreed, ok = AgreeEVR(src.Version, v)
		} else if SameVersion(purlType, src.Version, v) {
			agreed, ok = src.Version, true
		}
		if !ok {
			return nil, "", SourceConflictReason(twoStatements("versions of its source "+src.Name, src.Version, ver.From, v, s.From), pkgName, pkgVersion)
		}
		if agreed != src.Version {
			src.Version, ver = agreed, s
		}
	}
	return src, srpm, ""
}

// AgreeEVR is the one version two statements of a source rpm's give, the one
// that states an epoch, or a version at all, where the other leaves it out: a source rpm's file
// name carries none, which is not an epoch of 0. The fuller of the two is
// kept, so that a third statement is held against the epoch.
func AgreeEVR(a, b string) (evr string, ok bool) {
	if a == "" || b == "" {
		return a + b, true
	}
	if hasEpoch(a) != hasEpoch(b) {
		if hasEpoch(b) {
			a, b = b, a
		}
		return a, SameVersion("rpm", withoutEpoch(a), withoutEpoch(b))
	}
	return a, SameVersion("rpm", a, b)
}

// twoStatements spells a contradiction the same way whichever value came
// first.
func twoStatements(what, a, fromA, b, fromB string) string {
	if b < a {
		a, fromA, b, fromB = b, fromB, a, fromA
	}
	if fromA == fromB {
		return fmt.Sprintf("two %s in %s, %s and %s", what, fromA, a, b)
	}
	return fmt.Sprintf("two %s, %s in %s and %s in %s", what, a, fromA, b, fromB)
}

// SameVersion reports whether two spellings are one version under a purl
// type's own ordering (D9). Two that do not parse are the same only when
// they are the same string.
func SameVersion(purlType, a, b string) bool {
	if a == b {
		return true
	}
	c := comparerOf(purlType)
	if c == nil {
		return false
	}
	r, err := c.Compare(a, b)
	return err == nil && r == 0
}

// ReadableVersion reports whether a purl type's own ordering can place v.
func ReadableVersion(purlType, v string) bool {
	c := comparerOf(purlType)
	if c == nil {
		return false
	}
	_, err := c.Compare(v, v)
	return err == nil
}

func comparerOf(purlType string) version.Comparer {
	switch purlType {
	case "deb":
		return version.Deb{}
	case "rpm":
		return version.RPM{}
	case "apk":
		return version.APK{}
	case "alpm":
		return version.Pacman{}
	}
	return nil
}

// ParseDebSource reads dpkg's Source field, "openssl" or "util-linux
// (2.38.1-5+deb12u3)", as the image's status file and cdxgen's cdx:deb:source
// both carry it: blanks and tabs, any number of either, separate the name
// from the version. Version is "" for the bare form, which dpkg writes when
// the source's version is the binary's.
//
// ok is false for anything else. Split at the first blank alone, a tab went
// into the name: no advisory names "openssl\t(3.0.22-1~deb12u2)", and 7
// findings became none, evaluated, exit 0 (QA 2026-12-21, item 2). And a
// field that is neither form is not half read: "openssl (" was openssl at
// the binary's version in an image, and no source at all in an SBOM. The
// caller reports the package not evaluated.
func ParseDebSource(raw string) (src SourcePackage, ok bool) {
	const separators = " \t"
	raw = strings.Trim(raw, separators)
	name, rest := raw, ""
	if i := strings.IndexAny(raw, separators); i >= 0 {
		name, rest = raw[:i], strings.Trim(raw[i:], separators)
	}
	if !IsSourceName(name) {
		return SourcePackage{}, false
	}
	if rest == "" {
		return SourcePackage{Name: name}, true
	}
	v, opened := strings.CutPrefix(rest, "(")
	v, closed := strings.CutSuffix(v, ")")
	v = strings.Trim(v, separators)
	// "openssl (abc)" is as damaged as "openssl (": its package counted as
	// evaluated, with every check of it failing on the version.
	if !opened || !closed || !ReadableVersion("deb", v) {
		return SourcePackage{}, false
	}
	return SourcePackage{Name: name, Version: v}, true
}

// IsSourceName reports whether s can be a source package's name at all: one
// word of the letters, digits and marks deb, rpm, apk and pacman names are
// written in between them. It is looser than any one distribution's own rule,
// which third-party packages do not all follow; it refuses what no advisory
// can be filed under because it is a field read wrong, "openssl/3.0.9-1".
func IsSourceName(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("+-._~^%@", r))
	})
}

// SourceConflictReason is why a package two of whose statements name two
// sources (MergeSources's conflict) is not judged.
func SourceConflictReason(conflict, name, version string) string {
	return fmt.Sprintf("the SBOM states %s, for %s %s; it is not judged on either", conflict, name, version)
}

// UnreadableSourceReason is why a package whose source is stated in a form
// that names none is not judged: read past, it was looked up under its own
// name alone and counted clean.
func UnreadableSourceReason(value, from, name, version string) string {
	return fmt.Sprintf("the source package of %s %s is stated as %q in %s, which names none this build can read; it was compared with no advisory",
		name, version, value, from)
}
