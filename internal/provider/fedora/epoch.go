package fedora

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// restoreEpochs gives a fix Bodhi states at epoch 0 the epoch its package's
// other updates state, where they settle it.
//
// Bodhi answers epoch 0 for some builds that have one, all of them in updates
// it made from a build side tag: nginx-1.30.4-1.fc45 is 2:1.30.4-1.fc45 in
// Koji. rpm compares the epoch first, so every installed nginx was above that
// fix, clean, with nothing counted. The answer is an explicit 0, the same one
// a package without an epoch gets, so one update alone cannot be told from
// the other.
//
// Two things can. An epoch never goes down: a build that reached stable in
// this release or an older one no later than this update did, and had epoch
// E, puts this build at E or above. And the same version and release in two
// Fedora releases is one packaging built twice (kstars-3.8.0-6), so their
// epochs are equal. The highest epoch these state is taken.
//
// A version order is deliberately not among them. A package is most often
// given an epoch because its version was lowered, so a lower version with an
// epoch says nothing of a higher one before it.
//
// Only an epoch Bodhi stated is evidence. One restored here settles nothing
// for another update.
//
// Compared with Koji for every fix Bodhi served on 2026-12-24: of 7,990 fixes
// 27 were wrong; 8 are restored, all to Koji's epoch, and no right one is
// touched. The other 19 (the Rails gems, s390utils, one vlc) have no such
// build in the security feed. Koji itself is asked first since 2026-12-28
// (crossCheck), so this rule is left with the fixes Koji did not answer for:
// one in answered is not changed here, and is evidence only where answered
// says so. Those left at 0 whose package has an epoch elsewhere in the feed
// are counted apart (EpochsContradicted); the rest cannot be told from the
// packages that have none.
func restoreEpochs(advs []advisory.Advisory, answered map[*string]bool, st *stats) {
	type build struct {
		epoch   int
		release int
		stable  time.Time
		number  string
	}
	fixes := func(yield func(name string, b build, fixed *string)) {
		for i := range advs {
			for _, aff := range advs[i].Affected {
				// A key without a number is before no other release and after
				// none; its fixes still meet the same build elsewhere.
				release, err := strconv.Atoi(strings.TrimPrefix(aff.Ecosystem, "Fedora:"))
				if err != nil {
					release = -1
				}
				for _, r := range aff.Ranges {
					for j := range r.Events {
						fixed := &r.Events[j].Fixed
						if *fixed == "" {
							continue
						}
						epoch, vr := cutEpoch(*fixed)
						yield(aff.Name, build{epoch, release, advs[i].Modified, distTag.ReplaceAllString(vr, "")}, fixed)
					}
				}
			}
		}
	}

	stated := map[string][]build{}
	fixes(func(name string, b build, fixed *string) {
		if evidence, ok := answered[fixed]; b.epoch > 0 && (evidence || !ok) {
			stated[name] = append(stated[name], b)
		}
	})
	fixes(func(name string, b build, fixed *string) {
		if _, ok := answered[fixed]; ok || b.epoch > 0 {
			return
		}
		epoch := 0
		for _, s := range stated[name] {
			earlier := s.release >= 0 && s.release <= b.release && !s.stable.IsZero() && !s.stable.After(b.stable)
			if earlier || s.number == b.number {
				epoch = max(epoch, s.epoch)
			}
		}
		switch {
		case epoch > 0:
			*fixed = fmt.Sprintf("%d:%s", epoch, *fixed)
			st.EpochsRestored++
		case len(stated[name]) > 0:
			st.EpochsContradicted++
		}
	})
}

// distTag is the part of an rpm release that names the Fedora release it was
// built for. A rebuild's number can follow it (5.0-1.fc44.1).
var distTag = regexp.MustCompile(`\.fc[0-9]+`)
