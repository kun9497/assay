package matcher

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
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
		osOK := len(pl.GOOS) == 0 || goos == "" || slices.Contains(pl.GOOS, goos)
		archOK := len(pl.GOARCH) == 0 || goarch == "" || slices.Contains(pl.GOARCH, goarch)
		if osOK && archOK {
			return true
		}
	}
	return false
}

// goPlatformKey spells an entry's conditions for coalesceAffected: entries
// limited to different platforms are different statements and are judged
// apart.
func goPlatformKey(platforms []advisory.GoPlatform) string {
	if len(platforms) == 0 {
		return ""
	}
	parts := make([]string, 0, len(platforms))
	for _, pl := range platforms {
		parts = append(parts, strings.Join(pl.GOOS, ",")+"/"+strings.Join(pl.GOARCH, ","))
	}
	return strings.Join(parts, ";")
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
