package matcher

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Go platform scope (D181). The Go vulnerability database limits some
// records to the platforms the flaw exists on: GO-2026-6604 is in code that
// is compiled only for windows. A Go binary's build info says what it was
// built for, so such an entry is held against a binary of another platform
// no longer -- and is not dropped either: the match is returned in
// Result.NotApplicable with the two platforms, because a scanner that says
// nothing about a CVE another one reports cannot be checked.

// goPlatformApplies reports whether an entry limited to platforms applies to
// a binary built for goos/goarch. No condition applies everywhere. A side the
// scan does not know ("") satisfies any condition on that axis: an entry
// dropped for a platform the scan only guessed at is a silent miss, while
// one kept costs at worst a finding the record itself states. This is
// govulncheck's rule (an import matches when each of its lists is empty or
// holds the binary's value, and the entry stands when any import matches).
func goPlatformApplies(platforms []advisory.GoPlatform, goos, goarch string) bool {
	if len(platforms) == 0 {
		return true
	}
	for _, pl := range platforms {
		osOK := len(pl.GOOS) == 0 || goos == "" || slices.Contains(pl.GOOS, goos) ||
			(impliedGOOS(goos) != "" && slices.Contains(pl.GOOS, impliedGOOS(goos)))
		archOK := len(pl.GOARCH) == 0 || goarch == "" || slices.Contains(pl.GOARCH, goarch)
		if osOK && archOK {
			return true
		}
	}
	return false
}

// splitByGoPlatform divides a record's entries for a binary built for
// goos/goarch: applies is every entry but the ones for the module name that
// are limited to other platforms, in the record's order, and off is those.
func splitByGoPlatform(entries []advisory.Affected, name, goos, goarch string) (applies, off []advisory.Affected) {
	for i, e := range entries {
		if e.Ecosystem != goEcosystem || pkgmeta.NormalizeName(e.Ecosystem, e.Name) != name ||
			goPlatformApplies(e.GoPlatforms, goos, goarch) {
			if applies != nil {
				applies = append(applies, e)
			}
			continue
		}
		if applies == nil {
			// Copied only now, so the common record costs nothing.
			applies = append(make([]advisory.Affected, 0, len(entries)), entries[:i]...)
		}
		off = append(off, e)
	}
	if applies == nil {
		return entries, nil
	}
	return applies, off
}

// impliedGOOS is the other GOOS whose files the toolchain also compiles into
// a build for goos: an android binary holds every linux-tagged file, ios
// darwin's, illumos solaris's (go help buildconstraint). govulncheck compares
// the names alone; here a record limited to linux reaches an android binary,
// because the flawed file is in it.
func impliedGOOS(goos string) string {
	switch goos {
	case "android":
		return "linux"
	case "ios":
		return "darwin"
	case "illumos":
		return "solaris"
	}
	return ""
}

// goPlatformWords names the platforms an entry is limited to, as the Go
// database states them: "GOOS windows", "GOOS js with GOARCH wasm",
// "GOARCH amd64 or arm64".
func goPlatformWords(platforms []advisory.GoPlatform) string {
	parts := make([]string, 0, len(platforms))
	for _, pl := range platforms {
		var w []string
		if len(pl.GOOS) > 0 {
			w = append(w, "GOOS "+strings.Join(pl.GOOS, " or "))
		}
		if len(pl.GOARCH) > 0 {
			w = append(w, "GOARCH "+strings.Join(pl.GOARCH, " or "))
		}
		if s := strings.Join(w, " with "); !slices.Contains(parts, s) {
			parts = append(parts, s)
		}
	}
	// Sorted, so the sentence does not follow the order of the record's
	// entries.
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// goPlatformReason is the sentence a not-applicable record carries: what the
// record is limited to, and what the binary's build info says it is.
func goPlatformReason(id string, platforms []advisory.GoPlatform, goos, goarch string) string {
	built := goos
	switch {
	case goos != "" && goarch != "":
		built = goos + "/" + goarch
	case goos == "":
		built = "GOARCH " + goarch
	}
	return fmt.Sprintf("%s is limited to %s by the Go vulnerability database; this binary's build info says it was built for %s",
		id, goPlatformWords(platforms), built)
}
