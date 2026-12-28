package main

import (
	"fmt"
	"sort"
)

// breach is one floor a target failed to hold. Kept as a struct rather than
// a preformatted string so a test can assert on the fields (target, floor,
// want, got) instead of parsing prose back out of a message -- the same
// reasoning D10's Evidence type gives for Finding.
type breach struct {
	Target string
	Floor  string
	Want   string
	Got    int
	// Ceiling marks an upper bound on a finding count (maxFindings,
	// trivy.maxFindings) as opposed to a regression floor. judge sets it
	// rather than leaving the caller to recognise floor names, so the one
	// place that decides which floors a mode may skip (demoteCeilings) cannot
	// drift from the place that produces them.
	Ceiling bool
	// Growth marks a ceiling on a total finding count (maxFindings,
	// trivy.maxFindings), which no mode judges since D177: it trips when an
	// upstream publishes fixes for a pinned image, which is what feeds do.
	// Of the ceilings only those two count every finding; maxAssayOnlyFixed
	// and maxGrypeOnlyApp count a disagreement, and the weekly run still
	// judges them.
	Growth bool
}

// String is the one stderr line a breach prints (D93's contract: "every
// breach prints one line to stderr naming target, floor, want, got").
func (b breach) String() string {
	return fmt.Sprintf("breach: target=%s floor=%s want=%s got=%d", b.Target, b.Floor, b.Want, b.Got)
}

// infoString is the stderr line for a ceiling that was not judged: a growth
// ceiling, which no mode judges (D177), or a disagreement ceiling under
// -regressions-only, whose number the weekly run will judge. It names the
// same target/want/got a breach would, and never says "breach:" -- a grep
// for breaches must find only what failed the run. Both workflows turn the
// growth lines into a warning on the run's page.
func (b breach) infoString() string {
	why := "-regressions-only"
	if b.Growth {
		why = "growth, D177"
	}
	return fmt.Sprintf("info: target=%s ceiling=%s want=%s got=%d (not judged: %s)", b.Target, b.Floor, b.Want, b.Got, why)
}

// demoteCeilings splits a target's breaches into those that are judged and
// those only reported as information. There are three kinds:
//
//   - A growth ceiling (maxFindings, trivy.maxFindings) counts every finding
//     and is information in every mode, the weekly run included (D177). It
//     trips when upstreams publish fixes for a pinned image, which is what
//     feeds do, so no run fails on it and nothing here stops an explosion of
//     false positives by total count.
//   - A disagreement ceiling (maxGrypeOnlyApp D117, maxAssayOnlyFixed D146)
//     counts findings one scanner has and the other does not. The weekly run
//     judges it. maxAssayOnlyFixed sees false positives in bulk only where
//     they state a fix: an explosion of findings with none is in neither
//     count, and leaves the growth ceiling's information line alone.
//     Under regressionsOnly (D114's publish gate) it is information: it moves
//     with an upstream's timing, and blocking the nightly on it would stop
//     the database updating until someone edited a JSON file.
//   - Everything else is a regression floor -- a minimum, or a maximum on
//     what could not be evaluated -- and is judged in both modes: it trips
//     when the CANDIDATE lost something, which is what the gate exists to
//     stop before a push.
func demoteCeilings(bs []breach, regressionsOnly bool) (judged, info []breach) {
	for _, b := range bs {
		if b.Growth || (regressionsOnly && b.Ceiling) {
			info = append(info, b)
		} else {
			judged = append(judged, b)
		}
	}
	return judged, info
}

// judge compares one target's measured numbers against its committed
// floors. It never looks at the previous run and never looks at any other
// target -- purely a function of (Target, measured numbers) so it is
// testable without a scan, a capture, or a file on disk.
//
// It reports every floor that tripped, ceilings included, whatever mode the
// tool runs in: which of them a mode judges is demoteCeilings' decision, so
// judge stays one pure function both the weekly run and the gate share.
func judge(t Target, agree, findings, notEvaluated, components int) []breach {
	var out []breach
	if components < t.MinComponents {
		out = append(out, breach{t.Name, "minComponents", fmt.Sprintf(">=%d", t.MinComponents), components, false, false})
	}
	if agree < t.MinAgree {
		out = append(out, breach{t.Name, "minAgree", fmt.Sprintf(">=%d", t.MinAgree), agree, false, false})
	}
	if findings < t.MinFindings {
		out = append(out, breach{t.Name, "minFindings", fmt.Sprintf(">=%d", t.MinFindings), findings, false, false})
	}
	if findings > t.MaxFindings {
		out = append(out, breach{t.Name, "maxFindings", fmt.Sprintf("<=%d", t.MaxFindings), findings, true, true})
	}
	if notEvaluated > t.MaxNotEvaluated {
		out = append(out, breach{t.Name, "maxNotEvaluated", fmt.Sprintf("<=%d", t.MaxNotEvaluated), notEvaluated, false, false})
	}
	return out
}

// judgeIncomplete is A17's pair of floors on assay's own incompleteness
// counters, which judge never saw: it is handed notEvaluated alone, and a
// candidate whose advisory bounds stopped parsing moves incompleteChecks
// instead -- every affected check reported incomplete, no finding, nothing
// in notEvaluated. Both are regression floors (Ceiling false) for
// maxNotEvaluated's reason: the candidate database is what makes a bound
// unreadable, so -regressions-only must still judge them.
func judgeIncomplete(t Target, s assaySummary) []breach {
	var out []breach
	if s.IncompleteChecks > t.MaxIncompleteChecks {
		out = append(out, breach{t.Name, "maxIncompleteChecks", fmt.Sprintf("<=%d", t.MaxIncompleteChecks), s.IncompleteChecks, false, false})
	}
	if s.TargetIncomplete > t.MaxTargetIncomplete {
		out = append(out, breach{t.Name, "maxTargetIncomplete", fmt.Sprintf("<=%d", t.MaxTargetIncomplete), s.TargetIncomplete, false, false})
	}
	return out
}

// judgeAssayOnlyFixed is D146's ceiling on assayOnlyFixed's count. A
// disagreement ceiling (Ceiling true, Growth false): the count grows when an
// upstream publishes advisories grype has not picked up yet (alpaquita and
// liberica21's BELL batch, az2023's ALAS batch, 2026-10), which the candidate
// database cannot cause, so -regressions-only demotes it and the weekly run
// judges it.
func judgeAssayOnlyFixed(t Target, n int) []breach {
	if n > t.MaxAssayOnlyFixed {
		return []breach{{t.Name, "maxAssayOnlyFixed", fmt.Sprintf("<=%d", t.MaxAssayOnlyFixed), n, true, false}}
	}
	return nil
}

// judgeApplicationPackages is D167's floor: for each ecosystem the target
// names, the candidate's coverage[].packages under that key must be at least
// the floor, an absent key counting 0 -- a probe that stopped producing
// packages removes the row rather than zeroing it. Not a ceiling: losing
// application packages is what a broken candidate does, so -regressions-only
// judges it. Ecosystems are judged in sorted order for byte-stable stderr.
func judgeApplicationPackages(t Target, coverage []assayCoverage) []breach {
	ecos := make([]string, 0, len(t.MinApplicationPackages))
	for e := range t.MinApplicationPackages {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	var out []breach
	for _, e := range ecos {
		got := 0
		for _, c := range coverage {
			if c.Ecosystem == e {
				got += c.Packages
			}
		}
		if floor := t.MinApplicationPackages[e]; got < floor {
			out = append(out, breach{t.Name, "minApplicationPackages." + e, fmt.Sprintf(">=%d", floor), got, false, false})
		}
	}
	return out
}

// unflooredApplicationPackages names, as info lines, the probed ecosystems
// whose packages a target's capture holds and whose count no
// minApplicationPackages key of that target floors (R8, 2026-12-14). D167's
// floor guards only the keys a target names, so a capture that starts
// carrying another ecosystem -- the probe reading something new, or an image
// that gained a tree -- was silent until a human read coverage[] by hand.
// Information, never a breach, in every mode: a count nothing floors cannot
// regress against anything, and seeding a floor stays a human's decision,
// made from the number this line prints. Ecosystems are sorted for
// byte-stable stderr, rows of one key are summed as the floor sums them, and
// a key whose rows sum to 0 says nothing.
func unflooredApplicationPackages(t Target, coverage []assayCoverage) []string {
	counts := map[string]int{}
	for _, c := range coverage {
		if !probedEcosystems[c.Ecosystem] {
			continue
		}
		if _, floored := t.MinApplicationPackages[c.Ecosystem]; floored {
			continue
		}
		counts[c.Ecosystem] += c.Packages
	}
	ecos := make([]string, 0, len(counts))
	for e, n := range counts {
		if n > 0 {
			ecos = append(ecos, e)
		}
	}
	sort.Strings(ecos)
	out := make([]string, 0, len(ecos))
	for _, e := range ecos {
		out = append(out, fmt.Sprintf("info: target=%s ecosystem=%s packages=%d (not judged: no minApplicationPackages floor names it)", t.Name, e, counts[e]))
	}
	return out
}

// driftedFloors names, as info lines, the regression floors of a target that
// have fallen under half of what this capture measured (D145 revised
// 2026-12-23). A floor is a number someone seeded once; the counts under it
// grow every week, and since D177 stopped judging maxFindings nothing made
// anyone look at a target again. On 2026-12-22 photon5 held minFindings 5
// against 162 findings, hummingbird 2 against 190, alpaquita and liberica21
// 1 against 132 and 164: a candidate that lost 95% of photon5's matches was
// judged ok by the nightly gate, the D90 collapse the gate exists to stop.
//
// Information, never a breach, in every mode: re-seeding is a human's
// decision, made per floor from which scanner moves the number (D145). An
// unset floor (0) says nothing -- the committed file's floors are held to
// breach on an empty document by their own test -- and neither does a target
// that states in lowFloors why its floors are low. Exactly half is not under
// half. minAgree before minFindings, for byte-stable stderr.
func driftedFloors(t Target, agree, findings int) []string {
	if t.LowFloors != "" {
		return nil
	}
	var out []string
	say := func(key string, floor, got int) {
		if floor > 0 && floor*2 < got {
			out = append(out, fmt.Sprintf("info: target=%s floor=%s %d is under half of the %d measured (not judged: re-seed it, D145)", t.Name, key, floor, got))
		}
	}
	say("minAgree", t.MinAgree, agree)
	say("minFindings", t.MinFindings, findings)
	return out
}

// judgeTrivy is judge's D105 counterpart for the optional trivy comparison.
// It is a separate function rather than a parameterized call into judge:
// there is no notEvaluated counterpart (trivy carries no such concept), and
// an all-zero TrivyFloors block is INFORMATIONAL rather than a committed
// floor -- see TrivyFloors.isZero -- which judge itself has no notion of. A
// nil t.Trivy (the block is absent from the file) and an informational
// block both produce no breaches; the caller is expected not to call this
// at all when t.Trivy is nil, since there is nothing to have measured, but
// it is nil-safe regardless so a caller cannot forget the check and panic.
//
// agree and findings are the caller's to compute (run.go: agree =
// |assay tuples ∩ trivy tuples|, findings = len(trivy tuples) -- see
// TrivyFloors' own doc comment for why findings is trivy's own count and
// not assay's).
func judgeTrivy(t Target, agree, findings int) []breach {
	if t.Trivy == nil || t.Trivy.isZero() {
		return nil
	}
	f := *t.Trivy
	var out []breach
	if agree < f.MinAgree {
		out = append(out, breach{t.Name, "trivy.minAgree", fmt.Sprintf(">=%d", f.MinAgree), agree, false, false})
	}
	if findings < f.MinFindings {
		out = append(out, breach{t.Name, "trivy.minFindings", fmt.Sprintf(">=%d", f.MinFindings), findings, false, false})
	}
	if findings > f.MaxFindings {
		out = append(out, breach{t.Name, "trivy.maxFindings", fmt.Sprintf("<=%d", f.MaxFindings), findings, true, true})
	}
	return out
}

// judgeGrypeOnlyApp is D117's ceiling: per application artifact type, the
// grype-only tuples counted by grypeOnlyAppCounts must not exceed the
// target's maxGrypeOnlyApp value for that type, and a type the map does not
// name has a ceiling of zero -- what D70's revisit trigger waits for is
// application packages appearing where none were, so an unmeasured type must
// trip on its first tuple rather than borrow another type's headroom. A
// ceiling, not a floor: the count grows when grype's database learns an
// advisory for a package assay does not inventory, which the candidate
// database cannot move, so -regressions-only demotes it, as it does
// maxAssayOnlyFixed. The weekly run judges it.
//
// Types are judged in sorted order so the stderr lines are byte-stable
// across runs of the same capture. The empty type (see grypeOnlyAppCounts)
// is named "(untyped)" in the floor, because "maxGrypeOnlyApp." with nothing
// after the dot reads as a truncated line.
func judgeGrypeOnlyApp(t Target, counts map[string]int) []breach {
	typs := make([]string, 0, len(counts))
	for typ := range counts {
		typs = append(typs, typ)
	}
	sort.Strings(typs)
	var out []breach
	for _, typ := range typs {
		got, ceiling := counts[typ], t.MaxGrypeOnlyApp[typ]
		if got <= ceiling {
			continue
		}
		label := typ
		if label == "" {
			label = "(untyped)"
		}
		out = append(out, breach{t.Name, "maxGrypeOnlyApp." + label, fmt.Sprintf("<=%d", ceiling), got, true, false})
	}
	return out
}
