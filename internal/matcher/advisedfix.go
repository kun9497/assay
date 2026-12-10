package matcher

import (
	"sort"

	"github.com/kun9497/assay/internal/version"
)

// fixAdvice is what one grouped record advises: the fix it names for the
// installed version, and the last version it says is affected.
type fixAdvice struct {
	fixed, lastAffected string
}

// raisedFix returns the fix that clears every record of a group when it is
// higher than headline, the displayed record's own fix, and "" when it is
// not, or cannot be told (D185).
//
// It only ever raises a fix the finding already names. A finding with no
// headline fix keeps none: its displayed record says there is nothing to
// upgrade to, and whether another record's fix also clears it is that
// record's statement alone. And the higher fix is named only if every
// grouped record is cleared by it: it is past each record's last affected
// version, and no grouped record is one that names neither a fix nor a last
// affected version. Such a record holds the installed version through an
// open range or a list of versions and says nothing of where it stops, so
// no version can be said to clear it (branch review: the row advised 0.1.13
// beside a record that listed 0.1.13 as affected). A version the comparer
// cannot read leaves the headline as it was: a fix is never dropped, and
// never invented, over a string that would not parse.
func raisedFix(c version.Comparer, headline string, advice []fixAdvice) string {
	if headline == "" || c == nil {
		return ""
	}
	best := headline
	for _, a := range advice {
		if a.fixed == "" {
			continue
		}
		n, err := c.Compare(a.fixed, best)
		if err != nil {
			return ""
		}
		if n > 0 {
			best = a.fixed
		}
	}
	if best == headline {
		return ""
	}
	for _, a := range advice {
		if a.lastAffected == "" {
			if a.fixed == "" {
				return ""
			}
			continue
		}
		if n, err := c.Compare(best, a.lastAffected); err != nil || n <= 0 {
			return ""
		}
	}
	return best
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
