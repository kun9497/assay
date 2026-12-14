package matcher

import (
	"slices"
	"sort"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/version"
)

// fixCheck is one entry the matcher judged for a package: the entry as it
// was judged (after the per-version transforms), the comparer it was judged
// with, the version it was judged at, and the identifiers of its record.
type fixCheck struct {
	ids       []string
	cmp       version.Comparer
	aff       advisory.Affected
	installed string
	// lineFix is, for a Go record, the fix of the installed version's own
	// release line where that is what the record advises (C8). The union
	// the check holds still covers that version: the advice is kept to
	// the line, and said to be unverified (settleAdvice).
	lineFix string
}

// checksByFinding sorts a package's checks under each finding whose records
// they share an identifier with: the grouped records' entries, and those of
// records that did not hold the installed version and so are in no finding.
// One pass over the checks: asked per finding, a package with ten thousand
// advisories (a kernel) paid for every pair, and its scan took six times as
// long for the same answer (branch review).
func checksByFinding(checks []fixCheck, group map[string]int) map[int][]fixCheck {
	out := map[int][]fixCheck{}
	for _, c := range checks {
		for _, idx := range groupsOf(group, c.ids) {
			out[idx] = append(out[idx], c)
		}
	}
	return out
}

// settleAdvice decides what a finding advises (D185, revised by D197). The
// rule is the matcher's own range test: a version is advised only if no
// entry of any record sharing an identifier with the finding holds it.
//
// headline is the displayed record's fix. A finding with none keeps none:
// its displayed record says there is nothing to upgrade to, and a fix is
// never invented beside that. Otherwise the candidates are the headline and
// every fixed bound the checked entries state (which holds each grouped
// record's own fix), taken in the comparer's order, lowest first, above the
// installed version. The first one every check clears is the answer: "" when that is
// the headline, the version when it is another. When none clears, the fix
// shown is not known to end the finding, and unverified says so; no version
// is named in its place.
//
// Before D197 the rule compared the records' fix strings alone. A record
// with a later window, a list of versions, or one that had not held the
// installed version at all was never asked: for fleet v4.75.0 the row named
// 4.78.3-0.20260112221730-5c030e32a3a9 and a scan at that version still
// reported the CVE, through the Go record's window ending at 4.78.3.
func settleAdvice(c version.Comparer, headline string, checks []fixCheck) (advised string, unverified bool) {
	if headline == "" || c == nil {
		return "", false
	}
	// C8: a Go record's advice is the fix on the installed version's own
	// release line, and no other line's fix is put over it. But the record
	// still holds that version, through the entry of another line, and a
	// scan at it reports the same vulnerability again: cometbft 0.38.16
	// was shown 0.38.17 with nothing beside it, and at 0.38.17 the finding
	// was still there (second Codex review, 2026-12-14). The line's fix
	// stays the advice and is said to be unverified. (lineFix is set only
	// where the line's fix is not the record's own, which is where the
	// record holds it: there is no case of it clearing to test for.)
	for _, k := range checks {
		if k.lineFix != "" {
			return "", true
		}
	}
	cands := []string{headline}
	add := func(v string) {
		if v != "" && !slices.Contains(cands, v) {
			cands = append(cands, v)
		}
	}
	for _, k := range checks {
		for _, r := range k.aff.Ranges {
			for _, e := range r.Events {
				add(e.Fixed)
			}
		}
	}
	// A candidate the comparer cannot place is not one to advise, and is
	// left out so the order below is an order. (clearsAll would refuse it
	// too, by its comparison with the installed version, so a mutation
	// keeping it survives; it is not left to that.)
	usable := cands[:0:0]
	for _, v := range cands {
		if _, err := c.Compare(v, headline); err == nil {
			usable = append(usable, v)
		}
	}
	sort.SliceStable(usable, func(i, j int) bool {
		n, _ := c.Compare(usable[i], usable[j])
		return n < 0
	})
	for _, v := range usable {
		if clearsAll(v, checks) {
			if v == headline {
				return "", false
			}
			return v, false
		}
	}
	return "", true
}

// clearsAll reports whether v is above the installed version and held by no
// checked entry. A comparison that fails is not a clearance.
func clearsAll(v string, checks []fixCheck) bool {
	for _, k := range checks {
		if n, err := k.cmp.Compare(v, k.installed); err != nil || n <= 0 {
			return false
		}
		if hit, _, _, err := version.AffectsVersion(k.cmp, v, k.aff); err != nil || hit {
			return false
		}
	}
	return true
}

// FixToUpgradeTo is the fix a report names for the finding as a whole: the
// one that clears every grouped record where that is higher than the
// displayed record's (AdvisedFix), and the displayed record's otherwise.
func (f Finding) FixToUpgradeTo() string {
	if f.AdvisedFix != "" {
		return f.AdvisedFix
	}
	return f.Evidence.Fixed
}

// groupIndexes is the distinct finding indexes a package's group map points
// at, in order.
func groupIndexes(group map[string]int) []int {
	seen := map[int]bool{}
	var out []int
	for _, idx := range group {
		if !seen[idx] {
			seen[idx] = true
			out = append(out, idx)
		}
	}
	sort.Ints(out)
	return out
}
