package osv

import (
	"strings"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// apkEntryArches is the architecture a Chainguard or Wolfi entry is written
// for, from its purl's arch qualifier, or nil (D184).
//
// The feed changed shape after D88 measured it: it now publishes one record
// per (package, architecture), and 13,942 Chainguard (package, CVE) groups
// state different ranges per architecture. Read without the qualifier, an
// amd64 package was judged by the aarch64 record too: twice the rows, and the
// other architecture's fixed version among them. Stored on Affected.Arches,
// the gate Oracle's entries already pass through (QA L4) holds each record to
// its own architecture, and applies it where the scan cannot tell one. (Since
// 2026-12-24 the matcher also reads a record for the other architecture when
// that one has no record of the vulnerability and this one states a fix:
// loneArchRecord.)
//
// Only these two keys: no other apk feed was measured to scope its records
// this way, and an arch read off a purl that merely names where a package
// was built would drop real findings.
func apkEntryArches(ecosystem, purl string) []string {
	if purl == "" || (ecosystem != "Chainguard" && ecosystem != "Wolfi") {
		return nil
	}
	u, err := pkgmeta.ParsePURL(purl)
	if err != nil {
		return nil
	}
	arch := strings.ToLower(u.Qualifiers["arch"])
	if arch == "" {
		return nil
	}
	return []string{arch}
}
