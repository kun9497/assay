package matcher

import (
	"slices"
	"sort"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/version"
)

// fixAdvice is what one grouped record advises: the fix it names for the
// installed version, and the last version it says is affected.
type fixAdvice struct {
	fixed, lastAffected string
}

// fixCheck is one entry the matcher judged for a package: the entry as it
// was judged (after the per-version transforms), the comparer it was judged
// with, the version it was judged at, and the identifiers of its record.
type fixCheck struct {
	ids       []string
	cmp       version.Comparer
	aff       advisory.Affected
	installed string
}

// checksFor is the checks of the records that share an identifier with the
// finding at idx: the grouped ones, and the ones that did not hold the
// installed version and so are in no finding.
func checksFor(checks []fixCheck, group map[string]int, idx int) []fixCheck {
	var out []fixCheck
	for _, c := range checks {
		if slices.Contains(groupsOf(group, c.ids), idx) {
			out = append(out, c)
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
// never invented beside that. Otherwise the candidates are the headline, the
// fix each grouped record named, and every fixed bound the checked entries
// state, taken in the comparer's order, lowest first, above the installed
// version. The first one every check clears is the answer: "" when that is
// the headline, the version when it is another. When none clears, the fix
// shown is not known to end the finding, and unverified says so; no version
// is named in its place.
//
// Before D197 the rule compared the records' fix strings alone. A record
// with a later window, a list of versions, or one that had not held the
// installed version at all was never asked: for fleet v4.75.0 the row named
// 4.78.3-0.20260112221730-5c030e32a3a9 and a scan at that version still
// reported the CVE, through the Go record's window ending at 4.78.3.
func settleAdvice(c version.Comparer, headline string, advice []fixAdvice, checks []fixCheck) (advised string, unverified bool) {
	if headline == "" || c == nil {
		return "", false
	}
	cands := []string{headline}
	add := func(v string) {
		if v != "" && !slices.Contains(cands, v) {
			cands = append(cands, v)
		}
	}
	for _, a := range advice {
		add(a.fixed)
	}
	for _, k := range checks {
		for _, r := range k.aff.Ranges {
			for _, e := range r.Events {
				add(e.Fixed)
			}
		}
	}
	// A candidate the comparer cannot place is not one to advise; the
	// headline stays in whatever happens.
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
