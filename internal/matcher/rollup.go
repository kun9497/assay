package matcher

import (
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/version"
)

// isRollup reports whether id is a distributor's notice that announces an
// update rather than describing one vulnerability: a USN, a DSA or a DLA. OSV
// links it to the per-CVE records of the same distributor through `upstream`,
// which is not identity, so the two never group by identifier.
func isRollup(id string) bool {
	return strings.HasPrefix(id, "USN-") || strings.HasPrefix(id, "DSA-") || strings.HasPrefix(id, "DLA-")
}

// cveOf is the CVE an id is, reading the distributors' own per-CVE ids as the
// CVE they name; "" for anything else.
func cveOf(id string) string {
	u := strings.ToUpper(id)
	u = strings.TrimPrefix(u, "UBUNTU-")
	u = strings.TrimPrefix(u, "DEBIAN-")
	if strings.HasPrefix(u, "CVE-") {
		return u
	}
	return ""
}

// foldRollups removes a finding that is only a notice (isRollup) whose every
// CVE is already reported for the same package, and names the notice on the
// findings it announced (Notices). One vulnerability was reported twice with
// one fix, the second time with no severity of its own, so --fail-on-unknown
// failed on a set in which every vulnerability was rated (D172).
//
// Nothing may be lost by it, so the notice stays whenever any part of it is
// not said elsewhere: it names no CVE, or an upstream id that is not one; a
// CVE it names is not reported for this package, which includes one whose
// record could not be evaluated; or it states a fix and one of its CVEs'
// findings states none.
//
// Nor a band or a fix of its own (QA 2026-12-03 F4): a High notice fixed in
// 3.0 had folded into its CVE's Low finding fixed in 2.0, the scan said
// Low and 2.0, and 2.0 was still vulnerable to the notice. The notice
// stays when it is rated above a CVE finding it would fold into, or states
// a fix above that finding's (by the package's comparer; a pair it cannot
// order keeps the notice). An unrated notice that says nothing else folds
// as before.
func foldRollups(fs []Finding) []Finding {
	type key struct {
		pkg int
		cve string
	}
	// Which findings report a CVE for a package, and whether with a fix.
	reports := map[key][]int{}
	fixed := map[key]bool{}
	for i, f := range fs {
		for _, r := range f.Ratings {
			if c := cveOf(r.AdvisoryID); c != "" {
				k := key{f.pkg, c}
				reports[k] = append(reports[k], i)
				fixed[k] = fixed[k] || r.Fixed != ""
			}
		}
	}
	// says reports whether the notice n carries a band or a fix that the
	// finding m it would fold into does not.
	says := func(n Rating, m Finding) bool {
		if n.Severity != severity.Unknown && (m.Severity == severity.Unknown || n.Severity > m.Severity) {
			return true
		}
		if n.Fixed == "" {
			return false
		}
		cmp, ok := version.For(m.Package.Ecosystem)
		if !ok {
			return true
		}
		for _, r := range m.Ratings {
			if r.Fixed == "" || cveOf(r.AdvisoryID) == "" {
				continue
			}
			c, err := cmp.Compare(n.Fixed, r.Fixed)
			if err != nil || c > 0 {
				return true
			}
		}
		return false
	}
	drop := make([]bool, len(fs))
	for i, f := range fs {
		if len(f.Ratings) != 1 || !isRollup(f.Ratings[0].AdvisoryID) || len(f.Advisory.Upstream) == 0 {
			continue
		}
		covered := true
		var members []int
		for _, id := range f.Advisory.Upstream {
			c := cveOf(id)
			k := key{f.pkg, c}
			if c == "" || len(reports[k]) == 0 || (f.Ratings[0].Fixed != "" && !fixed[k]) {
				covered = false
				break
			}
			members = append(members, reports[k]...)
		}
		for _, m := range members {
			if covered && says(f.Ratings[0], fs[m]) {
				covered = false
			}
		}
		if !covered {
			continue
		}
		drop[i] = true
		for _, m := range members {
			fs[m].Notices = append(fs[m].Notices, f.Ratings[0].AdvisoryID)
		}
	}
	live := fs[:0]
	for i, f := range fs {
		if drop[i] {
			continue
		}
		f.Notices = dedupSorted(f.Notices)
		live = append(live, f)
	}
	return live
}

// selfOf and relatedOf are the two halves of a record's names as a waiver
// reads them (D171). A notice IS its own id and stands for the CVEs in its
// upstream; read as names of its own, one CVE's waiver suppressed the notice
// and the CVEs beside it.
//
// A record that is no CVE itself and aliases more than one CVE stands for
// several vulnerabilities as well (QA 2026-12-03 K1): Arch's AVG lists every
// CVE of its group as an alias, and one Medium CVE's waiver had suppressed
// the group, its High sibling included. Its CVE aliases are read as the CVEs
// it bundles; one CVE aliased alone is still the record's own name.
func selfOf(a advisory.Advisory) []string {
	if isRollup(a.ID) {
		return append([]string{a.ID}, a.Aliases...)
	}
	if bundlesAliases(a) {
		out := []string{a.ID}
		for _, id := range a.Aliases {
			if cveOf(id) == "" {
				out = append(out, id)
			}
		}
		return append(out, a.Upstream...)
	}
	return selfIDs(a)
}

func relatedOf(a advisory.Advisory) []string {
	if isRollup(a.ID) {
		return append(a.Related[:len(a.Related):len(a.Related)], a.Upstream...)
	}
	if bundlesAliases(a) {
		out := a.Related[:len(a.Related):len(a.Related)]
		for _, id := range a.Aliases {
			if cveOf(id) != "" {
				out = append(out, id)
			}
		}
		return out
	}
	return a.Related
}

// bundlesAliases reports whether a is a record that is not a CVE and aliases
// more than one distinct CVE.
func bundlesAliases(a advisory.Advisory) bool {
	if cveOf(a.ID) != "" {
		return false
	}
	seen := map[string]bool{}
	for _, id := range a.Aliases {
		if c := cveOf(id); c != "" {
			seen[c] = true
		}
	}
	return len(seen) > 1
}

// scopedToNotice returns a, a notice record, naming only the CVEs its
// matched entry states for the package's release (D172 revised): upstream
// and related keep the identifiers whose CVE is in cves, and any identifier
// that names no CVE. The slices are new ones; the record a lookup returned
// is shared with every other package it was returned for.
func scopedToNotice(a advisory.Advisory, cves []string) advisory.Advisory {
	keep := func(ids []string) []string {
		out := make([]string, 0, len(ids))
		for _, id := range ids {
			if c := cveOf(id); c == "" || slices.Contains(cves, c) {
				out = append(out, id)
			}
		}
		return out
	}
	a.Upstream = keep(a.Upstream)
	a.Related = keep(a.Related)
	return a
}
