package matcher

import (
	"slices"
	"sort"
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
//
// The same holds where the CVEs are in `upstream`, which is where OSV writes
// the CVEs of an AlmaLinux or Rocky Linux errata (D3). Counted as the
// record's own names, they left the errata bundling nothing: a rule for
// CVE-2022-4203 suppressed ALSA-2023:0946 and the seven other CVEs it fixes
// (review of 2026-12-23, third round; 3,232 ALSA and 2,870 RLSA records of
// the published database name two CVEs or more). The CVEs of a record that
// names more than one, in its aliases and its upstream together, are the
// CVEs it bundles.
func selfOf(a advisory.Advisory) []string {
	if isRollup(a.ID) {
		return append([]string{a.ID}, a.Aliases...)
	}
	if bundlesCVEs(a) {
		// Its CVEs are its bundle (relatedOf), and what is left of its names
		// is no CVE, so nothing here is taken out of that bundle: the id
		// stands for the rest.
		return []string{a.ID}
	}
	return selfIDs(a)
}

func relatedOf(a advisory.Advisory) []string {
	if isRollup(a.ID) {
		return append(a.Related[:len(a.Related):len(a.Related)], a.Upstream...)
	}
	if bundlesCVEs(a) {
		out := a.Related[:len(a.Related):len(a.Related)]
		for _, id := range ownNames(a) {
			if cveOf(id) != "" {
				out = append(out, id)
			}
		}
		return out
	}
	return a.Related
}

// ownNames is a record's aliases and its upstream: the two fields in which a
// record names what it is.
func ownNames(a advisory.Advisory) []string {
	return append(a.Aliases[:len(a.Aliases):len(a.Aliases)], a.Upstream...)
}

// bundleOf is the CVEs one record stands for without being any one of them:
// bundledCVEs over that record's own two halves.
//
// Cut per record. Until 2026-12-23 the finding's whole name set was taken
// from the finding's whole related set, and that undid K1 as soon as a
// second record joined: findings group on any shared identifier, so a record
// that IS one CVE and the record that bundles that CVE with others are one
// finding. The first made the CVE a name of the finding, the bundle lost
// it, and a waiver of that one CVE was then read against the finding's own
// names and suppressed all of it -- on Arch's openssl, a rule for
// CVE-2016-7055 (AVG-67) took AVG-154's two other CVEs out of the verdict.
// What one record says of itself is all that is subtracted now: a record
// that carries a CVE as its own alias and lists it again in related.
func bundleOf(a advisory.Advisory) []string {
	return bundledCVEs(selfOf(a), relatedOf(a))
}

// soleCVE is the one CVE a record IS, and the record's other names for it:
// a record that is no notice and no alias bundle and whose own names hold
// exactly one distinct CVE. A record naming none, or two, gives nothing.
func soleCVE(a advisory.Advisory) (cve string, names []string) {
	if isRollup(a.ID) || bundlesCVEs(a) {
		return "", nil
	}
	for _, id := range selfIDs(a) {
		switch c := cveOf(id); {
		case c == "":
			names = append(names, id)
		case cve == "" || cve == c:
			cve = c
		default:
			return "", nil
		}
	}
	if cve == "" {
		return "", nil
	}
	return cve, names
}

// noteAliases appends a's other names for the one CVE it is (soleCVE) to
// pairs as name, CVE, name, CVE, the name upper-cased. Appended to a slice
// of its own so two findings never share a backing array.
func noteAliases(pairs []string, a advisory.Advisory) []string {
	cve, names := soleCVE(a)
	for _, n := range names {
		pairs = append(pairs[:len(pairs):len(pairs)], strings.ToUpper(n), cve)
	}
	return pairs
}

// noteMember appends a's database and id to pairs, and whether a is a record
// that names more than one CVE as what it is: the shape two advisories of
// one database take once an export has closed their aliases over each
// other.
func noteMember(pairs []string, a advisory.Advisory) []string {
	if isRollup(a.ID) {
		return pairs
	}
	closed := ""
	if bundlesCVEs(a) {
		closed = "closed"
	}
	return append(pairs[:len(pairs):len(pairs)], a.Database, a.ID, closed)
}

// siblingsOf is every id in noteMember's triples whose database gave the
// finding two or more distinct records of that closed shape, sorted: those
// records, and any other record of that database beside them, which is one
// more advisory of it (a third advisory that is a single CVE was otherwise a
// name of the whole finding, and naming it waived the other two; review of
// 2026-12-28). A database with one such record, or with none, speaks once
// and its ids stay names of the finding.
func siblingsOf(pairs []string) []string {
	if len(pairs) < 6 {
		return nil
	}
	byDB, closed := map[string][]string{}, map[string]int{}
	for i := 0; i+2 < len(pairs); i += 3 {
		db, id := pairs[i], pairs[i+1]
		if slices.ContainsFunc(byDB[db], func(x string) bool { return strings.EqualFold(x, id) }) {
			continue
		}
		byDB[db] = append(byDB[db], id)
		if pairs[i+2] != "" {
			closed[db]++
		}
	}
	var out []string
	for db, ids := range byDB {
		if closed[db] > 1 {
			out = append(out, ids...)
		}
	}
	sort.Strings(out)
	return out
}

// aliasMap turns noteAliases' pairs into name -> CVE. A name the pairs give
// two different CVEs maps to "", whichever pair came first: it names
// neither, and no arrival order decides between them.
func aliasMap(pairs []string) map[string]string {
	if len(pairs) == 0 {
		return nil
	}
	m := make(map[string]string, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		name, cve := pairs[i], pairs[i+1]
		if had, ok := m[name]; ok && had != cve {
			m[name] = ""
			continue
		}
		m[name] = cve
	}
	return m
}

// bundlesCVEs reports whether a is a record that is not a CVE and names more
// than one distinct CVE as what it is, in its aliases and its upstream
// together.
func bundlesCVEs(a advisory.Advisory) bool {
	if cveOf(a.ID) != "" {
		return false
	}
	seen := map[string]bool{}
	for _, id := range ownNames(a) {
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

// relatedNoticesOf appends to notices the distributor notices (isRollup) the
// record a lists in `related`, upper-cased. Canonical's record for one CVE
// lists there every USN that ever mentioned the CVE, for whatever package
// and release: USN-5573-1, the rsync notice, on zlib's UBUNTU-CVE-2022-37434.
// Appended to a slice of its own, as noteAliases does.
func relatedNoticesOf(notices []string, a advisory.Advisory) []string {
	for _, id := range a.Related {
		if u := strings.ToUpper(id); isRollup(u) {
			notices = append(notices[:len(notices):len(notices)], u)
		}
	}
	return notices
}

// ownNoticesOf appends the notices a IS or names as its own: its id, its
// aliases and its upstream (selfIDs), upper-cased.
func ownNoticesOf(notices []string, a advisory.Advisory) []string {
	for _, id := range selfIDs(a) {
		if u := strings.ToUpper(id); isRollup(u) {
			notices = append(notices[:len(notices):len(notices)], u)
		}
	}
	return notices
}

// onlyRelated is related less own, deduplicated and sorted; nil when nothing
// is left, which is every finding outside Ubuntu's per-CVE records.
func onlyRelated(related, own []string) []string {
	if len(related) == 0 {
		return nil
	}
	var out []string
	for _, id := range related {
		if !slices.Contains(own, id) {
			out = append(out, id)
		}
	}
	return dedupSorted(out)
}

// RelatedNotice reports whether id is a distributor notice (a USN, DSA or
// DLA) that the finding only relates to: one of its records lists the notice
// in `related`, and none of them is that notice or names it as its own.
//
// Such an id is among Identifiers, so the report and --explain show it, and
// it is no name a waiver may use (D172): a notice announces fixes for the
// packages and releases it covers, and the record that relates to it is one
// CVE on one package. Read as a name, the rsync notice waived zlib's
// critical (review of 2026-12-24).
func (f Finding) RelatedNotice(id string) bool {
	return len(f.relatedNotices) > 0 && slices.Contains(f.relatedNotices, strings.ToUpper(id))
}
