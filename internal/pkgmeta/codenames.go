package pkgmeta

import (
	"regexp"
	"strings"
)

// DebianReleases maps Debian codenames to the release number the store keys
// them on (Distro.Ecosystem's Debian rule): the bare major from wheezy on,
// OSV's two-part number before it. For the purl `distro=` qualifier (a
// codename, the shape of the purl spec's own deb example `distro=jessie`)
// and os-release's VERSION_CODENAME. A codename not listed is not a release
// and is compared as written.
func DebianReleases() map[string]string {
	return map[string]string{
		"woody":    "3.0",
		"sarge":    "3.1",
		"etch":     "4.0",
		"lenny":    "5.0",
		"squeeze":  "6.0",
		"wheezy":   "7",
		"jessie":   "8",
		"stretch":  "9",
		"buster":   "10",
		"bullseye": "11",
		"bookworm": "12",
		"trixie":   "13",
		"forky":    "14",
		"duke":     "15",
	}
}

// UbuntuCodename is the Ubuntu codename a purl distro qualifier spells --
// bare or behind the family, in any case (`jammy`, `JAMMY`, `ubuntu-jammy`)
// -- or "" when the qualifier is not one. The VEX matcher asks it for the
// statement's and the purl's spelling alike, so the evidence rule for a
// codename (the scan must have seen it in os-release or in the purl) holds
// for every spelling: the main QA of ef0bc1a (2026-11-13) had `jammy`
// refused for want of evidence while `JAMMY` and `ubuntu-jammy` slipped past
// the rule and were normalised to the release further on, suppressing two
// advisories and turning exit 1 into 0 on the same document.
func UbuntuCodename(q string) string {
	name := strings.ToLower(q)
	if i := strings.IndexByte(name, '-'); i > 0 {
		if name[:i] != "ubuntu" {
			return ""
		}
		name = name[i+1:]
	}
	if UbuntuReleases()[name] == "" {
		return ""
	}
	return name
}

// CanonicalDistroQualifier spells a purl distro qualifier the way the scope
// rules compare releases: a Debian or Ubuntu codename, bare (`bookworm`,
// `jammy`) or behind its family (`debian-bookworm`, `ubuntu-jammy`), as the
// release it names (`debian-12`, `ubuntu-22.04`). Any other qualifier is
// returned as given, except that a numbered release of a family this build
// routes is folded to lower case (`Debian-12` compares as `debian-12`), as
// the codenames are. A codename names the major only -- bookworm is every
// 12.N -- so it refines nothing finer than the major and contradicts
// nothing within it (main QA of 672fe7a, 2026-11-13: an OS of Debian 12.15
// beside `distro=bookworm` had been read as two releases, and a 12.15
// statement v0.18.1 applied was refused).
func CanonicalDistroQualifier(q string) string {
	name := strings.ToLower(q)
	family := ""
	if i := strings.IndexByte(name, '-'); i > 0 {
		family, name = name[:i], name[i+1:]
	}
	if (family == "" || family == "debian") && DebianReleases()[name] != "" {
		return "debian-" + DebianReleases()[name]
	}
	if (family == "" || family == "ubuntu") && UbuntuReleases()[name] != "" {
		return "ubuntu-" + UbuntuReleases()[name]
	}
	// The archive's "r" spelling of a point release before lenny
	// (debian-4.0r9) compares as the point it is (debian-4.0.9), so the one
	// inclusion rule serves both spellings: debian-4.0 includes it, and a
	// statement for it is a point statement, not the whole key.
	if family == "debian" {
		if point := debianRevisionPoint(name); point != "" {
			return "debian-" + point
		}
	}
	// A producer's own word for a family (producerFamilies). Asked of the
	// whole qualifier: one of them holds a hyphen.
	for word := range producerFamilies {
		if release, ok := strings.CutPrefix(strings.ToLower(q), word+"-"); ok && release != "" {
			id, versionID := OSReleaseSpelling(word, release)
			return id + "-" + versionID
		}
	}
	if KnownDistroID(family) {
		return strings.ToLower(q)
	}
	return q
}

// producerFamilies maps the word an SBOM producer writes for a distribution
// to its os-release ID, for the words measured to differ from it. Trivy names
// the operating-system component and the vendor half of the purl's distro
// qualifier by its own family word; measured 2026-12-23 on Trivy 0.74.0
// documents of almalinux:9, oraclelinux:9, amazonlinux:2023 and :2,
// cbl-mariner/base/core:2.0 and ubi8/nodejs-18. Read as no distribution, the
// first four left every OS package without a key: 629 packages of the five
// images, 0 findings.
//
// The same measurement found the os-release ID itself for Azure Linux 3
// (azurelinux), Rocky Linux, Photon OS, SLES, openSUSE Leap and Wolfi. A word
// not measured is not listed.
//
// "redhat" is also the purl namespace Red Hat's rpms are written under, and
// cdxgen 13.x writes it as the qualifier's vendor (distro=redhat-9.9 on every
// rpm of a RHEL 9 UBI container, measured 2026-12-18). It names the one
// distribution: no os-release says ID=redhat, and Hummingbird, the other
// distribution under that namespace, is qualified hummingbird-<n>
// (OSPackagePURL).
var producerFamilies = map[string]string{
	"alma":        "almalinux",
	"oracle":      "ol",
	"amazon":      "amzn",
	"cbl-mariner": "mariner",
	"redhat":      "rhel",
}

// amazonRelease is the release text Trivy writes for Amazon Linux, taken from
// /etc/system-release and not from os-release: "2023.12.20261217 (Amazon
// Linux)" where VERSION_ID is "2023", and "2 (Karoo)" where it is "2" (the
// two images above); "2023 (Amazon Linux)" on the images before 2023.4
// (measured 2026-12-23 on 2023.0.20230315.0 and 2023.3.20240108.0). The
// shapes measured and no other: any other text is left as written and names
// no release.
var amazonRelease = regexp.MustCompile(`(?i)^(?:(2023)(?:\.[0-9]+\.[0-9]{8})? \(Amazon Linux\)|(2) \(Karoo\))$`)

// OSReleaseSpelling is a producer's family word and release as os-release
// spells them, ID and VERSION_ID (producerFamilies). Any other name, an
// os-release ID among them, comes back with its release as given.
func OSReleaseSpelling(family, release string) (id, versionID string) {
	id, ok := producerFamilies[strings.ToLower(family)]
	if !ok {
		return family, release
	}
	if id == "amzn" {
		if m := amazonRelease.FindStringSubmatch(release); m != nil {
			release = m[1] + m[2]
		}
	}
	return id, release
}
