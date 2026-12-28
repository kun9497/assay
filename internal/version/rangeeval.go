package version

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
)

// introducedSentinel is OSV's "sorts before any other version" marker. It is
// NOT a version: coercing it to 0.0.0 (semver) or 0 (PEP 440) puts it ABOVE
// real prerelease builds such as 0.0.0-experimental-abc and Go pseudo-versions,
// which then fall outside the range and are silently missed.
const introducedSentinel = "0"

// Evidence records why a comparison decided what it decided (D10). It exists on
// the type rather than in a log line because explainability is goal #1, and
// anything left to logging effectively does not exist.
type Evidence struct {
	RangeType    advisory.RangeType
	Introduced   string
	Fixed        string
	LastAffected string
	// IntroducedExclusive says Introduced is a strict lower bound (the
	// range's provider wrote "greater than", QA A6): v is above it, not at it.
	IntroducedExclusive bool
	Reason              string
	// FixState is the matched range's own statement about why no fix exists,
	// carried through UNRESOLVED (D13). A range whose upper bound this walk
	// actually reached is fixed regardless of what it stores, and only the
	// caller — which can see whether Fixed came back populated — is in a
	// position to say so. Resolving it here would bake a derivation into the
	// evidence and leave no way to tell a stored state from an inferred one.
	FixState advisory.FixState
}

// AffectsVersion reports whether v falls within any range of a, falling back to
// the enumerated Versions list. The returned slice names the listed versions
// that could not be read; it is empty on the ranges path and on a clean list.
//
// Versions is not redundant with Ranges even when both are present, which the
// earlier comment here asserted and the data denies: measured over the v7
// database, 1,390 enumerated entries across 19,939 affected entries are not
// covered by that entry's own ranges. Some of those are upstream over-breadth
// and some correct a range this walk cannot follow — PYSEC-2009-17 carries one
// `introduced` and five `last_affected` events, so the window closes at the
// first of them and only the enumerated list still names plone 3.2 and 3.3.
// Dropping the list to dodge the parse problem would buy false negatives.
//
// Every range is walked, not only up to the first that holds v. Ranges are a
// union, so v stays affected until it clears every range that holds it, and
// the evidence names the range whose bound does that (moreClearing). Taking
// the first hit made the advised fix depend on the producer's order: the Red
// Hat and SUSE CSAF providers write one [0, fix) range per fixed build in
// lexical order, and an open range listed first hid the fix entirely (audit
// P4, re-verified 2026-11-02). For the same reason a range that cannot be
// evaluated no longer aborts the entry when another range holds v: it cannot
// take away what a readable range says. Its error is returned only when no
// range holds v, which is the case it describes.
func AffectsVersion(c Comparer, v string, a advisory.Affected) (bool, Evidence, []string, error) {
	// The installed version is checked once, before any range is walked (QA
	// 2026-11-02). An open-ended range resolves the "0" sentinel without a
	// Compare, so an unreadable v walked straight through to "affected" with
	// Evidence naming a comparison nobody made -- and that hit then hid the
	// readable sibling range's refusal. D9's rule is skipped with a count, and
	// dpkgdb emits Version "" for a stanza with no Version on exactly that
	// promise. Only when there is something to evaluate: an entry with neither
	// ranges nor versions has no comparison to refuse. Compared with itself,
	// not with the sentinel, because SemVer and Bitnami refuse "0" as a
	// version. This is also D30's left-operand check, moved up from the
	// enumerated list so both paths share it. An entry whose only ranges are
	// GIT-typed would be refused here although InRange never compares them;
	// that shape cannot reach a scan, because the OSV converter drops GIT
	// ranges at ingestion (record.go), so the two are equivalent in practice.
	if len(a.Ranges) > 0 || len(a.Versions) > 0 {
		if _, err := c.Compare(v, v); err != nil {
			return false, Evidence{}, nil, withCause(CauseTargetVersion,
				fmt.Errorf("this package's own version %q could not be read: %w", v, err))
		}
	}
	var (
		found    bool
		best     Evidence
		rangeErr error
	)
	for _, r := range a.Ranges {
		hit, ev, err := InRange(rangeComparer(c, r.Type), v, r)
		if err != nil {
			if rangeErr == nil {
				rangeErr = err
			}
			continue
		}
		if hit && (!found || moreClearing(c, ev, best)) {
			found, best = true, ev
		}
	}
	if found {
		// D163: the "released, still affected" shape a CSAF provider writes
		// -- one [0, fix) window per build it shipped, and beside them an
		// open [0, inf) window because the product's bare package id is
		// still under known_affected (SUSE's SLES 15 SP6-LTSS and SAP 15 SP6
		// libopenssl3 for CVE-2026-34182, mirrored to Leap 15.6 by D108).
		// The verdict and the open window's fix state (D52) stand; the
		// reason names the shipped build the installed one has, so the
		// reader is not told no fix exists about a fix they can see they
		// already have. Only that shape: an open window that opens above 0
		// is another release line's (a multi-branch OSV record), and its
		// own lower bound is the honest sentence.
		if best.Fixed == "" && best.LastAffected == "" && best.Introduced == introducedSentinel {
			if released := releasedFixBelow(c, v, a.Ranges); released != "" {
				best.Reason = describeReleased(v, released)
			}
		}
		if best.Fixed != "" {
			best = settleFix(c, best, a)
		}
		return true, best, nil, nil
	}
	// Before a.Versions is consulted, deliberately (D30, reaffirmed
	// 2026-11-23): the list is enumerated from the same bound that would not
	// read, so a hit in it is not independent evidence. Falling through was
	// measured on PyPI: five more hits and about 300 false positives. The
	// skip is reported.
	if rangeErr != nil {
		return false, Evidence{}, nil, rangeErr
	}
	if len(a.Versions) == 0 {
		return false, Evidence{}, nil, nil
	}

	// D30. Two operands can fail here and they mean opposite things, which the
	// earlier version of this function conflated: it blamed the left one in a
	// comment and then failed the whole advisory whichever one was at fault.
	//
	// The left operand is the installed version, constant across the loop, so
	// an unreadable one really does fail every entry — skipping on that would
	// turn a total failure into a silent clean verdict. It was checked once at
	// the top of this function, so by here it is readable.
	//
	// The right operand is upstream data, and 0.184% of it does not parse
	// (2,411 of 1,309,665 entries measured). One such entry aborted the whole
	// advisory, so a package whose own version is perfectly readable was
	// reported unevaluable because some *other* release in the list was not.
	// A listed version we cannot parse cannot be shown equal to a v we can, so
	// nothing is concluded either way by skipping it — but it may denote the
	// same release, so it is returned rather than discarded and the caller
	// records it. Dropping that record silently is what turns this from a loud
	// miss into a quiet one.
	//
	// The whole list is read even after a match (QA 2026-12-03 C10): D30
	// counts a verdict reached over an unread entry as incomplete, and
	// stopping at the match counted only the unreadable entries listed
	// before it, so the incomplete count, and --fail-on-incomplete, followed
	// the order the list was written in.
	var (
		unreadable []string
		listed     bool
	)
	for _, known := range a.Versions {
		cmp, err := c.Compare(inclusiveOperand(c, v, known), known)
		if err != nil {
			unreadable = append(unreadable, known)
			continue
		}
		if cmp == 0 {
			listed = true
		}
	}
	if listed {
		return true, Evidence{
			Reason: fmt.Sprintf("version %s is listed as affected", v),
		}, unreadable, nil
	}
	return false, Evidence{}, unreadable, nil
}

// releasedFixBelow is the highest fix among the entry's single [0, fix)
// windows that v is at or above -- the build the advisory shipped that the
// installed version already carries -- or "" when there is none. Only that
// window shape counts, because it is the one a CSAF provider writes per
// shipped build: a window opening above 0 belongs to another release line,
// a last_affected bound says where a window ends rather than what fixed it,
// a fix of "0" is a never-affected sentinel (D88) rather than a release, and
// a range with any other shape is one the walk may have refused as
// malformed. A bound the comparer cannot order against v is passed over.
func releasedFixBelow(c Comparer, v string, ranges []advisory.Range) string {
	var released string
	for _, r := range ranges {
		if len(r.Events) != 2 || r.Events[0].Introduced != introducedSentinel {
			continue
		}
		fix := r.Events[1].Fixed
		if fix == "" || fix == introducedSentinel || r.Events[1].Introduced != "" || r.Events[1].LastAffected != "" {
			continue
		}
		cmp, err := c.Compare(v, fix)
		if err != nil || cmp < 0 {
			continue
		}
		if released == "" {
			released = fix
			continue
		}
		if higher, err := c.Compare(fix, released); err == nil && higher > 0 {
			released = fix
		}
	}
	return released
}

// describeReleased is describe's sentence for D163's shape, beside it so
// the two wordings are read together. "No fix recorded for that" is about
// the open window that holds v, not a claim about every entry the
// advisory carries.
func describeReleased(v, released string) string {
	return fmt.Sprintf("%s is at or above the released fix %s; the advisory also lists the package as affected at every version, with no fix recorded for that", v, released)
}

// moreClearing reports whether evidence a names a bound that clears more of
// the hitting ranges than b does. A fixed bound beats a last_affected one,
// which beats an open window (no upgrade clears that); between two of the
// same kind the higher bound wins, because v must reach it to clear both.
// A tie, or a pair the comparer cannot order, keeps b, the earlier range, so
// the choice stays deterministic. Every bound reaching here already parsed
// in its own walk; a pair that still fails to order is left as it was rather
// than guessed at.
func moreClearing(c Comparer, a, b Evidence) bool {
	rank := func(e Evidence) int {
		switch {
		case e.Fixed != "":
			return 2
		case e.LastAffected != "":
			return 1
		}
		return 0
	}
	ra, rb := rank(a), rank(b)
	if ra != rb {
		return ra > rb
	}
	var x, y string
	switch ra {
	case 2:
		x, y = a.Fixed, b.Fixed
	case 1:
		x, y = a.LastAffected, b.LastAffected
	default:
		return false
	}
	cmp, err := c.Compare(x, y)
	return err == nil && cmp > 0
}

// InRange walks an OSV range's events in ascending version order, tracking
// whether v is currently inside an open window. Windows are half-open
// [introduced, fixed), with the exception of last_affected, which is inclusive.
func InRange(c Comparer, v string, r advisory.Range) (bool, Evidence, error) {
	// GIT ranges carry commit SHAs, not versions. Skipping is correct; parsing
	// would error on data that was never meant for a Comparer.
	if r.Type == advisory.RangeGit {
		return false, Evidence{}, nil
	}

	// A range with no introduced event cannot be evaluated. Walking it opens
	// no window and returns "not affected" — indistinguishable from a real
	// miss, so the caller has no signal that anything went wrong. Malformed
	// input must surface. The OSV schema requires an introduced event in every
	// range, so a range of only closing bounds (QA 2026-11-02) is as malformed
	// as one with no bound at all; before this the guard fired only on the
	// latter and the former walked to a silent clean verdict.
	var opens bool
	for _, e := range r.Events {
		if e.Introduced != "" {
			opens = true
			break
		}
	}
	if !opens {
		return false, Evidence{}, fmt.Errorf(
			"range of type %q carries no introduced event, so no window opens: %w",
			r.Type, ErrInvalid)
	}

	// Two bounds that do not order against each other refuse the range.
	// Asked of the range as written, before a limit can answer and before
	// splitDegenerate takes anything out of it (boundsOrder says why).
	if err := boundsOrder(c, r.Events); err != nil {
		return false, Evidence{}, err
	}

	// OSV only *recommends* that events arrive sorted, and its reference
	// algorithm sorts before walking. An advisory that lists a later window
	// first is well-formed, and walking it in file order returns "not
	// vulnerable" with no error — a silent miss on valid input.
	//
	// A window that closes at the version it opens at is taken out first and
	// judged on its own (A7, D154): the sort orders a close before an open at
	// the same version, which is what two windows meeting at a version need,
	// and would turn [X,X) and [X,X] into windows that never close.
	// QA 2026-12-03 G8: a finite `limit` bounds the range from above,
	// exclusively, as OSV's evaluation reads it -- a version is inside only
	// when it is below some limit ("*" is no bound). Parked at the end of
	// the sort and never acted on, a limit of 2.0.0 had left 2.0.0 and 2.0.1
	// affected. A limit is no fix, so it never becomes Evidence.Fixed; the
	// sentence of a hit that nothing else closes names it (describe).
	below, limit, err := beforeLimits(c, v, r.Events)
	if err != nil {
		return false, Evidence{}, err
	}
	if !below {
		return false, Evidence{}, nil
	}

	walked, taken := splitDegenerate(c, r.Events)
	events, err := sortEvents(c, walked)
	if err != nil {
		return false, Evidence{}, err
	}

	var (
		inside bool
		ev     Evidence
	)
	ev.RangeType = r.Type
	ev.FixState = r.FixState
	// QA 2026-12-02 A6: a strict lower bound (Azure Linux OVAL's "greater
	// than") opens its window ABOVE the bound, not at it. Applied only to a
	// range whose provider recorded that operator; every other introduced
	// keeps OSV's inclusive meaning.
	strict := r.ExclusiveIntroduced()
	// D30 revised (2026-12-24): a version a LATER last_affected names is
	// affected. Some records name each affected release that way after one
	// introduced -- PYSEC-2025-128 is introduced 0, last_affected 3.0.0,
	// last_affected 3.1.0, with no list of versions. The window closes at
	// the first of them, as OSV's evaluation is written, so 3.1.0 was judged
	// not affected with nothing counted, while osv.dev returns the record
	// for it. Only the version named: over the 21 ranges of this shape in
	// the database of 2026-12-13, osv.dev returned each of the 99 versions
	// such an event names and none of 12 releases lying between two of them
	// (measured 2026-12-24). Held to the highest of them instead, 28 of
	// 3,226 verdicts on those packages' releases would be wrong.
	//
	// closes counts the closes the walk has met, in the sorted order it runs
	// in. The first close of a range is its window's own and is judged by
	// the window, as before; so is every close of a window taken out above.
	// It is not counted anew for a second window: that window's own close is
	// at or above its open, so a version it names is inside the window, and
	// the walk has it before this rule is asked. named is set when the hit
	// is a version named this way. No window opens at that version after it:
	// an open sorts before an inclusive close at its own version.
	closes, named := 0, false

	for _, e := range events {
		switch {
		case e.Introduced != "":
			ge, err := opensAt(c, v, e.Introduced, strict)
			if err != nil {
				return false, Evidence{}, err
			}
			if ge {
				inside = true
				ev.Introduced = e.Introduced
				ev.IntroducedExclusive = strict && e.Introduced != introducedSentinel
				ev.Fixed, ev.LastAffected = "", ""
			}

		case e.Fixed != "":
			// D88: Chainguard/Wolfi pair introduced:"0" with fixed:"0" on 20.2%
			// of affected entries — the OSV shape their build uses to assert a
			// package was NEVER affected, rather than omitting the affected
			// entry outright (verified 99.5% against Wolfi's own secdb
			// secfixes["0"], measured 2026-08-22). "0" is not treated as a
			// sentinel here the way it is in atLeast below: it is compared as
			// an ordinary version, and it works out safe for an unrelated
			// reason rather than by a special case. "0" parses as a real,
			// minimal version under every comparer currently registered for an
			// ecosystem OSV publishes it in (APK's leading apkInitialDigit
			// token, zero), so cmp is always >= 0 against any real installed
			// version and the branch below always fires: the window opened by
			// introduced:"0" closes again on the very same version, [0, 0) is
			// empty, and InRange reports no hit — never a false positive, and
			// ev.Fixed is never set to "0" either, since that only happens in
			// the untaken branch. TestMatch_ChainguardFixedZeroSentinelNever-
			// YieldsAFinding (matcher package) pins this end to end; if a
			// future ecosystem's comparer ever fails to parse "0" the failure
			// mode is still safe (an advisory-data skip, D30), never a match.
			cmp, err := c.Compare(v, e.Fixed)
			if err != nil {
				return false, Evidence{}, unreadablePackageVersion(c, v, "fixed", e.Fixed, err)
			}
			if inside && cmp >= 0 {
				inside = false // exclusive upper bound
			} else if inside && ev.Fixed == "" && ev.LastAffected == "" {
				// Only the bound closing the window v actually sits in. A
				// later window's bound would name the wrong fix version, and
				// wrong remediation advice is worse than none.
				ev.Fixed = e.Fixed
			}
			closes++

		case e.LastAffected != "":
			cmp, err := c.Compare(inclusiveOperand(c, v, e.LastAffected), e.LastAffected)
			if err != nil {
				return false, Evidence{}, unreadablePackageVersion(c, v, "last_affected", e.LastAffected, err)
			}
			switch {
			case inside && cmp > 0:
				inside = false // inclusive upper bound: equal is still affected
			case inside && ev.Fixed == "" && ev.LastAffected == "":
				ev.LastAffected = e.LastAffected
			case !inside && closes > 0 && cmp == 0:
				// The version this later close names (above).
				inside, named = true, true
				ev.Introduced, ev.IntroducedExclusive, ev.Fixed, ev.LastAffected = "", false, "", e.LastAffected
			}
			closes++
		}
	}

	// The windows taken out above, each judged on both of its own bounds.
	// Bounds that compare equal usually make [X,X) empty and [X,X] one
	// version, but not under every comparer: Bitnami's bare "1.0.0" equals
	// every revision of it while "1.0.0-1" sorts below "1.0.0-3", so
	// [1.0.0, 1.0.0-3) holds 1.0.0-1 (branch review wf_6ce5dff7-2de).
	// Consulted only when the walk found nothing, so a version inside an
	// ordinary window keeps that window's evidence; and when every window was
	// taken out, this is what still compares v, so an unreadable installed
	// version is an error here as it was in the walk.
	for _, w := range taken {
		if inside {
			break
		}
		ge, err := opensAt(c, v, w.open, strict)
		if err != nil {
			return false, Evidence{}, err
		}
		if !ge {
			continue
		}
		// For the reader: taking the label off for an exclusive close as
		// well changes nothing -- a window taken out here opens and closes
		// at one version, v is already at or above the open, and with or
		// without its label it is not below the close. A mutation doing so
		// survives; the condition says which bound the rule is about.
		closeOperand := v
		if w.inclusive {
			closeOperand = inclusiveOperand(c, v, w.close)
		}
		cmp, err := c.Compare(closeOperand, w.close)
		if err != nil {
			bound := "fixed"
			if w.inclusive {
				bound = "last_affected"
			}
			return false, Evidence{}, unreadablePackageVersion(c, v, bound, w.close, err)
		}
		if cmp < 0 || (w.inclusive && cmp == 0) {
			inside = true
			ev.Introduced, ev.Fixed, ev.LastAffected = w.open, "", ""
			ev.IntroducedExclusive = strict && w.open != introducedSentinel
			if w.inclusive {
				ev.LastAffected = w.close
			} else {
				ev.Fixed = w.close
			}
		}
	}

	if inside {
		ev.Reason = describe(v, ev, limit)
		if named {
			ev.Reason = fmt.Sprintf("%s is a version the advisory names as last affected", v)
		}
	}
	return inside, ev, nil
}

// takenWindow is one window splitDegenerate took out of the walk, with the
// advisory's own spelling of both bounds.
type takenWindow struct {
	open, close string
	inclusive   bool // closed by last_affected rather than fixed
}

// splitDegenerate takes out every window whose close compares equal to its
// open -- an empty [X,X) or a single-version [X,X] under a comparer whose
// equality is transitive -- and returns the events left to walk and the
// windows taken out, which InRange judges on their own bounds.
//
// A window is the run of events from one introduced to the next, in file
// order, and its close is the first fixed or last_affected in that run --
// file order is the only thing that says which close belongs to which open.
// By this rule the published database held 888 such windows on 2026-10-27:
// 244 empty (Bitnami 239, fifteen of them spelled differently, such as
// golang's 1.24.0-0 / 1.24.0; crates.io 5) and 644 single-version (Bitnami
// 624, Packagist 20). Taking them out is what lets sortEvents put a close
// before an open at the same version without reopening them.
//
// A pair that cannot be compared is left in the walk rather than guessed
// at, and sortEvents then refuses the range with the advisory named as the
// cause; a pair taken out was readable by construction.
//
// Only a window with one close, at or above its open, is well-formed. On
// anything else -- two closes before the next introduced, or a close below
// its open -- which close pairs with the open is a guess. The published
// database held both on 2026-10-27 (392 closes below their open, 380 of them
// Alpine; 123 windows with two or more closes, Alpine 100 and PyPI 23), and
// no judgment at any bound of a tied range changed against the walk before
// A7.
func splitDegenerate(c Comparer, in []advisory.Event) (walk []advisory.Event, taken []takenWindow) {
	drop := make([]bool, len(in))
	closeOf := func(e advisory.Event) string {
		if e.Introduced != "" {
			return ""
		}
		if e.Fixed != "" {
			return e.Fixed
		}
		return e.LastAffected
	}
	take := func(i, j int) bool {
		if drop[j] {
			return false
		}
		closeAt := closeOf(in[j])
		if closeAt == "" {
			return false
		}
		if cmp, err := c.Compare(in[i].Introduced, closeAt); err != nil || cmp != 0 {
			return false
		}
		drop[i], drop[j] = true, true
		taken = append(taken, takenWindow{open: in[i].Introduced, close: closeAt, inclusive: in[j].Fixed == ""})
		return true
	}
	// First the window as file order writes it: the first close after an
	// open, before the next introduced.
	//
	// A window the sentinel opens may be taken out too (PEP 440 compares
	// "0" equal to "0.0"): it is judged with atLeast like any other, and
	// atLeast reads the sentinel as negative infinity.
	for i, e := range in {
		if e.Introduced == "" {
			continue
		}
		for j := i + 1; j < len(in); j++ {
			if in[j].Introduced != "" {
				break
			}
			if closeOf(in[j]) != "" {
				take(i, j)
				break
			}
		}
	}
	pairByVersion(c, in, drop, take)
	for i, e := range in {
		if !drop[i] {
			walk = append(walk, e)
		}
	}
	return walk, taken
}

// pairByVersion takes out, in version order, the windows file order did not
// pair (QA 2026-10-30). OSV only recommends sorted events, and pairing by file
// order alone left [introduced 1, introduced 3, last_affected 1,
// last_affected 3] in the walk, which the sort read as [1, 3]: 2.0.0 was
// affected, and 4.0.0 in another order.
//
// At each version X, with the opens and closes still in the walk there, a
// close has to end something. If no window is open just below X, a close at X
// can end only an open at X, so each such open takes one: the empty [X,X) or
// the one version [X,X]. If a window is open below X, one close is left in the
// walk to end it -- which is D154's tie rule for two windows that meet at X,
// unchanged, evidence and all -- and only the closes beyond it take opens.
// Without that reservation the outer window would close at X in one order of
// the events and run on in another.
//
// Ties are grouped by comparing neighbours in sorted order, so under
// Bitnami's equality, which is not transitive, a group can chain two
// versions that do not compare equal; take still compares each pair it takes
// out. A range with an unreadable bound is left alone: sortEvents refuses it
// with the advisory named.
func pairByVersion(c Comparer, in []advisory.Event, drop []bool, take func(i, j int) bool) {
	var idx []int
	for i, e := range in {
		v := eventVersion(e)
		if v == "" || drop[i] {
			continue
		}
		if v != introducedSentinel {
			if _, err := c.Compare(v, v); err != nil {
				return
			}
		}
		idx = append(idx, i)
	}
	sort.SliceStable(idx, func(a, b int) bool { return eventLess(c, in[idx[a]], in[idx[b]]) })

	sameVersion := func(a, b advisory.Event) bool {
		va, vb := eventVersion(a), eventVersion(b)
		if va == introducedSentinel || vb == introducedSentinel {
			return va == vb
		}
		cmp, _ := c.Compare(va, vb) // both validated above
		return cmp == 0
	}

	inside := false // whether a window is open just below the current group
	for start := 0; start < len(idx); {
		end := start + 1
		for end < len(idx) && sameVersion(in[idx[end-1]], in[idx[end]]) {
			end++
		}
		group := idx[start:end]
		var closes []int
		for _, i := range group {
			if closesWindow(in[i]) {
				closes = append(closes, i)
			}
		}
		reserve := 0
		if inside {
			reserve = 1
		}
		for _, i := range group {
			if in[i].Introduced == "" || drop[i] {
				continue
			}
			for k := reserve; k < len(closes); k++ {
				if take(i, closes[k]) {
					break
				}
			}
		}
		// The state just above X: sorted, a group's closes come before its
		// opens, so the last event still in the walk decides it.
		for _, i := range group {
			if !drop[i] {
				inside = in[i].Introduced != ""
			}
		}
		start = end
	}
}

// eventVersion returns whichever bound an event carries, or "" for an event
// this slice does not act on (a bare `limit`, or a malformed empty event).
func eventVersion(e advisory.Event) string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	case e.LastAffected != "":
		return e.LastAffected
	}
	return ""
}

// sortEvents orders events by the version each carries, with the introduced
// sentinel first and, at the same version, a close before an open.
//
// Every bound is validated before sorting so the comparator cannot fail. A
// comparator that swallowed errors would silently produce an arbitrary order,
// and an arbitrary order here is a wrong verdict with no error attached —
// strictly worse than refusing to evaluate the range.
func sortEvents(c Comparer, in []advisory.Event) ([]advisory.Event, error) {
	out := append([]advisory.Event(nil), in...)
	for _, e := range out {
		ver := eventVersion(e)
		if ver == "" || ver == introducedSentinel {
			continue
		}
		if _, err := c.Compare(ver, ver); err != nil {
			// D35: say whose data is at fault. This is the advisory's own
			// bound, and nothing the person running the scan can act on —
			// the opposite of the walk's failures below, which are always the
			// installed version. Both used to render as "not evaluated" with
			// the cause left to be worked out from which operand the wrapped
			// error happened to name.
			return nil, withCause(CauseAdvisoryData,
				fmt.Errorf("the advisory's range bound %q could not be read: %w", ver, err))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return eventLess(c, out[i], out[j]) })
	return out, nil
}

// boundsOrder refuses a range two of whose bounds the comparer reads one at
// a time and will not order against each other. Bitnami's does that since
// D99's revision of 2026-12-24: two builds of one release whose tails differ
// in count (21.0.13-11-0 and 21.0.13-36). Validated one at a time, such a
// pair reached the sort, eventLess dropped the error and called the two
// equal, and its tie rule put the close first: [21.0.13-11-0, 21.0.13-36)
// opened and never closed, and every later release was reported with no fix,
// where the comparer before the revision read it clean (the final review,
// 2026-12-25). The installed version says nothing here: one of another
// release orders against both bounds.
//
// Every pair is asked, not only those the sort would compare: the sort
// compares the pairs it needs, so its own errors would refuse one order of a
// range's events and walk another. And of the range as it is written, by
// InRange before anything else reads it: asked of the events splitDegenerate
// left, a bare bound of the pair's release (which equals every build of it)
// let that pass take the pair's open out with it in some orders, and the same
// four events were refused in one order and judged in another (the review of
// the corrections, 2026-12-25).
//
// The whole range is refused, whatever is installed: a build of an earlier
// release, whose answer the pair could not change, is counted as not
// compared too. Telling which answers a pair can change is a rule about the
// walk that this does not try to state.
//
// Bitnami alone, where ranges are a few events long: no other comparer
// refuses two versions it reads, but for Composer's dev- branch, whose bound
// the walk refuses as before (unreadablePackageVersion), and a quadratic pass
// over every range of every ecosystem is a cost this defect does not justify.
// A bound that cannot be read at all is left to sortEvents, which says so.
func boundsOrder(c Comparer, events []advisory.Event) error {
	if _, ok := c.(Bitnami); !ok {
		return nil
	}
	readable := func(v string) bool {
		if v == "" || v == introducedSentinel {
			return false
		}
		_, err := c.Compare(v, v)
		return err == nil
	}
	for i, a := range events {
		va := eventVersion(a)
		if !readable(va) {
			continue
		}
		for _, b := range events[i+1:] {
			vb := eventVersion(b)
			if !readable(vb) {
				continue
			}
			if _, err := c.Compare(va, vb); err != nil {
				return withCause(CauseAdvisoryData,
					fmt.Errorf("the advisory's range bounds %q and %q do not order against each other: %w", va, vb, err))
			}
		}
	}
	return nil
}

// eventLess is sortEvents' order. Every non-empty, non-sentinel bound must
// already have been validated, alone (sortEvents) and for Bitnami against
// every other (boundsOrder, in InRange): it cannot report a comparison error.
func eventLess(c Comparer, a, b advisory.Event) bool {
	vi, vj := eventVersion(a), eventVersion(b)
	// Events carrying no bound at all — a bare `limit`, or a malformed
	// empty event — are parked at the end. They must not reach Compare:
	// it would error, the error would be discarded, and every such event
	// would report as equal to everything. That is a violated strict weak
	// ordering, which can leave the whole slice unsorted and silently
	// undo the sort this function exists to perform.
	if vi == "" || vj == "" {
		return vi != "" && vj == ""
	}
	// The sentinel is negative infinity, so it sorts before everything.
	// Decided by string identity rather than by Compare, because PEP 440
	// parses "0" as a real version that would otherwise sort above 0.dev0
	// and 0a1 — reintroducing the bug the sentinel exists to prevent.
	if vi == introducedSentinel {
		return vj != introducedSentinel
	}
	if vj == introducedSentinel {
		return false
	}
	// Cannot fail: the caller validated every non-empty, non-sentinel bound.
	cmp, _ := c.Compare(vi, vj)
	if cmp != 0 {
		return cmp < 0
	}
	// A7 (D154): at the same version a close goes before an open. Two
	// windows meeting at X -- one fixed or last_affected at X, the next
	// introduced at X -- were ordered by file order, so a range listing
	// the later window first opened it and shut it again at X, and every
	// version inside it was clean. A window that opens and closes at the
	// same X never gets here: splitDegenerate took it out. Ranking by kind
	// keeps this a strict weak ordering whenever the comparer's equality
	// is transitive, which a rule that looked at which window each event
	// belongs to would not be. Bitnami's equality is not (a bare core
	// equals every revision of it), and no tie rule restores an order
	// that the comparer itself does not have; that was so before A7.
	return closesWindow(a) && !closesWindow(b)
}

// closesWindow reports whether an event is a fixed or last_affected bound.
func closesWindow(e advisory.Event) bool {
	return e.Introduced == "" && (e.Fixed != "" || e.LastAffected != "")
}

// unreadablePackageVersion names the operand at fault in a walk comparison
// that failed.
//
// sortEvents validates every bound before the walk begins, and it selects the
// field to validate with the same introduced/fixed/last_affected precedence the
// walk uses to select the field to compare (eventVersion mirrors InRange's
// switch). **Those two orderings have to stay identical**: give eventVersion a
// different precedence and an unvalidated bound reaches the walk.
//
// A bound that passed that check can still fail here, so v is not
// automatically the suspect, which this function used to assume (audit P4,
// re-verified 2026-11-02). A bound can parse on its own and not order against
// a number (Composer's "dev-master"), and "0" is exempt from the check
// whatever its role, while SemVer and Bitnami cannot read it as a fixed or
// last_affected bound. Both blamed the package, so --fail-on-incomplete=target
// failed over upstream data the user cannot fix -- the confusion D35 exists to
// remove, and the opposite of what D88's comment promises a fixed "0". So v is
// checked alone: if it reads against itself, the bound is the advisory's
// defect. The bound is named either way.
func unreadablePackageVersion(c Comparer, v, role, bound string, err error) error {
	if _, own := c.Compare(v, v); own == nil && !unorderable(c, v) {
		return withCause(CauseAdvisoryData,
			fmt.Errorf("the advisory's %s bound %q does not order against this package's version %q: %w",
				role, bound, v, err))
	}
	return withCause(CauseTargetVersion,
		fmt.Errorf("this package's own version %q could not be read, comparing it against the advisory's %s bound %q: %w",
			v, role, bound, err))
}

// unorderable reports whether v equals itself and orders against nothing: a
// Composer dev- branch, which refuses every number. Reading against itself
// cleared it, so a package installed from a branch blamed the advisory's
// well-formed bound and --fail-on-incomplete=target did not fire over the
// target's own version (QA 2026-11-20). Composer only: no other comparer has a
// version that is valid and has no position.
func unorderable(c Comparer, v string) bool {
	if _, ok := c.(Composer); !ok {
		return false
	}
	_, err := c.Compare(v, "1.0.0")
	return err != nil
}

// atLeast reports whether v >= bound, resolving the OSV sentinel first.
func atLeast(c Comparer, v, bound string) (bool, error) {
	if bound == introducedSentinel {
		return true, nil // negative infinity: everything is at or above it
	}
	cmp, err := c.Compare(v, bound)
	if err != nil {
		return false, unreadablePackageVersion(c, v, "introduced", bound, err)
	}
	return cmp >= 0, nil
}

// opensAt is atLeast for a range's lower bound, strict when the range's
// provider said so (QA A6): v must then be above the bound, not at it. The
// sentinel stays negative infinity either way.
func opensAt(c Comparer, v, bound string, strict bool) (bool, error) {
	if !strict || bound == introducedSentinel {
		return atLeast(c, v, bound)
	}
	cmp, err := c.Compare(v, bound)
	if err != nil {
		return false, unreadablePackageVersion(c, v, "introduced", bound, err)
	}
	return cmp > 0, nil
}

// describe is the sentence of a hit. limit is the finite limit the version
// was found below, "" when the range has none: it is named only where no fix
// and no last affected version closes the window, because there it is the
// one upper bound that was compared, and a reader told "no fixed version
// recorded" beside a range that ends has been told half of it (D10).
func describe(v string, ev Evidence, limit string) string {
	lower := ev.Introduced
	if lower == introducedSentinel {
		lower = "any earlier version"
	}
	at := "at or above"
	if ev.IntroducedExclusive {
		at = "above"
	}
	switch {
	case ev.Fixed != "":
		return fmt.Sprintf("%s is %s %s and below the fix %s", v, at, lower, ev.Fixed)
	case ev.LastAffected != "":
		return fmt.Sprintf("%s is %s %s and at or below %s", v, at, lower, ev.LastAffected)
	case limit != "" && ev.FixState == advisory.FixStateUndetermined:
		// Not "the range the advisory states as affected": for this range
		// nothing is stated, which is what the state says (review of
		// 2026-12-28; the bounds are the ones the build was compared with).
		return fmt.Sprintf("%s is %s %s and below %s, the builds for which it is not determined whether the package is affected", v, at, lower, limit)
	case limit != "":
		return fmt.Sprintf("%s is %s %s and below %s, where the range the advisory states as affected ends, with no fixed version recorded", v, at, lower, limit)
	default:
		return fmt.Sprintf("%s is %s %s, with no fixed version recorded", v, at, lower)
	}
}

// beforeLimits reports whether v is below the range's limits: true when the
// range carries no finite limit, or when v is below at least one of them
// (OSV evaluation: limit events, "*" meaning unbounded). An unreadable limit
// is the advisory's data at fault, as unreadablePackageVersion tells it.
// The second result is the finite limit v was found below, "" when none was
// compared.
func beforeLimits(c Comparer, v string, events []advisory.Event) (bool, string, error) {
	var limits []string
	for _, e := range events {
		if e.Limit == "" {
			continue
		}
		if e.Limit == "*" {
			return true, "", nil
		}
		limits = append(limits, e.Limit)
	}
	if len(limits) == 0 {
		return true, "", nil
	}
	for _, l := range limits {
		cmp, err := c.Compare(v, l)
		if err != nil {
			return false, "", unreadablePackageVersion(c, v, "limit", l, err)
		}
		if cmp < 0 {
			return true, l, nil
		}
	}
	return false, "", nil
}

// rangeComparer is the order a range is evaluated in: the ecosystem's own,
// except that a range typed SEMVER in a language ecosystem whose versions
// are not SemVer is compared as SemVer, as OSV defines the type (QA
// 2026-12-03 G9). A PyPI record's SEMVER fixed=1.0.0 holds 1.0.0-1, a
// SemVer prerelease, where PEP 440 reads 1.0.0-1 as a post-release above
// it. An installed version SemVer cannot read is then the package's own
// version unreadable for that range, reported as a skip, not a clean
// verdict. Bitnami (whose SEMVER ranges carry a revision rule of their own)
// and the distribution comparers keep their order.
func rangeComparer(c Comparer, t advisory.RangeType) Comparer {
	return RangeComparer(c, t)
}

// RangeComparer is rangeComparer for a caller outside this package: the OSV
// provider checks a bound it is about to write in the order the scan will
// read it in.
func RangeComparer(c Comparer, t advisory.RangeType) Comparer {
	if t != advisory.RangeSemver {
		return c
	}
	switch c.(type) {
	case PEP440, Gem, Maven, NuGet, Composer:
		return SemVer{}
	}
	return c
}

// settleFix checks the fix the walk advises against the entry it came from
// (QA 2026-12-03 G2). An advisory may write one release line as windows that
// meet -- Drupal's persistent_login 2.x is [2.0.0, 2.1.0), [2.1.0, 2.2.0),
// [2.2.0, 2.2.2) -- so the bound that closes the installed version's window
// is itself inside the next one: 2.0.0 was told to upgrade to 2.1.0, then to
// 2.2.0, and only 2.2.2 clears the advisory. The candidate is walked
// forward through every bounded range that still holds it, to the first
// version none holds. Two kinds of range do not move it, for the reasons
// the walk itself gives: one it cannot order the candidate against (it
// cannot take away what a readable range says), and an open window with no
// bound at all (moreClearing advises the fix beside such a window, D163's
// CSAF shape). When the walk cannot show a version -- the candidate is held
// at a last_affected bound, by the enumerated list, or the walk stops going
// up -- no fix is advised and the reason says why, rather than naming a
// version that is still affected.
func settleFix(c Comparer, best Evidence, a advisory.Affected) Evidence {
	cand := best.Fixed
	var passed []string
	for step := 0; step <= len(a.Ranges); step++ {
		var (
			held bool
			next Evidence
		)
		for _, r := range a.Ranges {
			hit, ev, err := InRange(rangeComparer(c, r.Type), cand, r)
			if err != nil || !hit || (ev.Fixed == "" && ev.LastAffected == "") {
				continue
			}
			if !held || moreClearing(c, ev, next) {
				held, next = true, ev
			}
		}
		if !held {
			for _, known := range a.Versions {
				if cmp, err := c.Compare(cand, known); err == nil && cmp == 0 {
					return unsettled(best, cand, "the advisory also lists it as affected")
				}
			}
			if len(passed) > 0 {
				best.Fixed = cand
				best.Reason += fmt.Sprintf("; the advisory's own ranges still hold %s, so the first version clear of all of them is %s", strings.Join(passed, " and "), cand)
			}
			return best
		}
		if next.Fixed == "" {
			return unsettled(best, cand, "a range of the advisory holds it up to "+next.LastAffected+" with no fix recorded")
		}
		if up, err := c.Compare(next.Fixed, cand); err != nil || up <= 0 {
			return unsettled(best, cand, "the advisory's ranges do not show a later version that clears it")
		}
		passed = append(passed, cand)
		cand = next.Fixed
	}
	return unsettled(best, cand, "the advisory's ranges do not show a later version that clears it")
}

// unsettled is settleFix's answer when no version can be shown to clear the
// advisory: the verdict stands, no fix is named, and the reason says the one
// the range gave is itself affected.
func unsettled(best Evidence, cand, why string) Evidence {
	best.Reason += fmt.Sprintf("; the advised fix %s does not clear the advisory: %s, so no fixed version can be named", cand, why)
	best.Fixed = ""
	return best
}

// inclusiveOperand is v as it is held against a bound that INCLUDES the
// bound itself: a listed version, a last_affected, the close of a
// one-version window.
//
// PEP 440 orders 2.0.0+cu118 above 2.0.0, and that order is right for
// sorting and for an exclusive `fixed` bound (a locally labelled build of
// the fixed release is fixed). Used as an equality or as "at most", it put
// every locally labelled build of an affected release outside the record:
// torch 2.0.0+cu118 was not "2.0.0" in a version list and was above
// last_affected 2.0.0, so it was judged not affected with nothing counted
// (review of 2026-12-23). PEP 440's own rule for these two comparisons is
// that a candidate's local label is ignored when the specifier is a public
// version ("Version matching"; `packaging` strips it for `<=` as well). A
// bound that states a local label of its own is compared as written.
//
// Compare itself is not changed: the order is what `fixed` and the event
// sort rest on.
func inclusiveOperand(c Comparer, v, bound string) string {
	if _, ok := c.(PEP440); !ok || strings.Contains(bound, "+") {
		return v
	}
	if i := strings.IndexByte(v, '+'); i >= 0 {
		return v[:i]
	}
	return v
}
