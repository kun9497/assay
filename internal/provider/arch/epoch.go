package arch

import (
	"strconv"
	"strings"

	"github.com/kun9497/assay/internal/version"
)

// packageEpochs gives a fix the tracker writes without an epoch the one an
// earlier group states for the package.
//
// People fill these fields in by hand, and some groups write no epoch: go has
// had epoch 2 since before AVG-433, and AVG-2896 says it is fixed in
// 1.24.4-1. libalpm compares the epoch first, so every installed go was above
// that fix, clean, with nothing counted.
//
// 'affected' is a build that was installed when the group was opened, groups
// are numbered as they are opened, and an epoch never goes down. So a group
// opened earlier whose affected build had epoch E, at or below this fix by
// version, puts the fix at E or above. The version is asked too because a
// group can be opened late for an old build (AVG-2533, ffmpeg 1:4.2.3 after
// groups on 2:4.4).
//
// 'fixed' is not used: it is filled in when the fix ships, which can be long
// after a later group was opened. AVG-1742 has avahi's fix at epoch 1, two
// years after AVG-2341's at none, and read as the earlier statement it moves
// a right fix.
//
// Held to the file names of every build the Arch Linux Archive keeps, on
// 2026-12-24: of 2,123 fixes with no epoch, 5 are given one (go three times,
// rust, lib32-openssl), all five right. At least two more had one that no
// earlier group states (samba AVG-2892, gnome-keyring AVG-932); they stay as
// published. Those of a package some group gives an epoch, in either field,
// are counted (EpochsLeft); samba's no group states, and it cannot be told
// from a package that has none.
type packageEpochs struct {
	// affected holds, per package, the epochs numbered groups state in
	// 'affected': the evidence.
	affected map[string][]statedEpoch
	// stated holds the packages any group gives an epoch in either field. It
	// decides what is counted, never what is stored.
	stated map[string]bool
}

type statedEpoch struct {
	group   int
	epoch   int
	version string // without the epoch
}

func newPackageEpochs(rows []row) packageEpochs {
	out := packageEpochs{map[string][]statedEpoch{}, map[string]bool{}}
	for _, r := range rows {
		epoch, v := cutEpoch(r.Affected)
		inFixed := 0
		if r.Fixed != nil {
			inFixed, _ = cutEpoch(*r.Fixed)
		}
		group, numbered := groupNumber(r.Name)
		for _, p := range r.Packages {
			// A 0 would raise nothing; it is only not kept.
			if epoch > 0 && numbered {
				out.affected[p] = append(out.affected[p], statedEpoch{group, epoch, v})
			}
			if epoch > 0 || inFixed > 0 {
				out.stated[p] = true
			}
		}
	}
	return out
}

// restore returns fixed, the version group r says pkg is fixed in, with the
// epoch earlier groups give it when it states none.
func (e packageEpochs) restore(r row, pkg, fixed string, st *stats) string {
	if strings.Contains(fixed, ":") || !e.stated[pkg] {
		return fixed
	}
	// 0 for a name without a number: no group is before it.
	group, _ := groupNumber(r.Name)
	epoch := 0
	for _, s := range e.affected[pkg] {
		if s.group >= group {
			continue
		}
		// A version that cannot be ordered proves nothing.
		if c, err := (version.Pacman{}).Compare(s.version, fixed); err != nil || c > 0 {
			continue
		}
		epoch = max(epoch, s.epoch)
	}
	if epoch == 0 {
		st.EpochsLeft++
		return fixed
	}
	st.EpochsRestored++
	return strconv.Itoa(epoch) + ":" + fixed
}

// cutEpoch splits a version into the epoch it states and the rest. The epoch
// is 0 when it states none, or none that is a number.
func cutEpoch(v string) (int, string) {
	e, rest, ok := strings.Cut(v, ":")
	if !ok {
		return 0, v
	}
	n, err := strconv.Atoi(e)
	if err != nil {
		return 0, rest
	}
	return n, rest
}

// groupNumber is the number in "AVG-2896".
func groupNumber(name string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "AVG-"))
	return n, err == nil
}
