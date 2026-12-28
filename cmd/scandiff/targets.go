package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Target is one row of the committed floors file
// (.github/scanner-diff-targets.json). Floors, not snapshots (D93): a floor is
// a one-way ratchet against regression, so a database update that finds one
// MORE real vulnerability than last week does not itself fail the build the
// way an exact-match comparison would have.
type Target struct {
	Name string `json:"name"`
	// Tag is the human-readable form (e.g. "alpine:3.19"), carried alongside
	// Ref purely for a reader -- the tool itself never resolves or scans it.
	Tag string `json:"tag"`
	// Ref is what actually gets scanned, pinned by digest (image@sha256:...)
	// so a weekly run compares against the same bytes the floors were
	// measured against, and a moving tag cannot silently widen or narrow
	// what "this target" means out from under the floors file.
	Ref string `json:"ref"`
	// MinAgree is the floor on |assay tuples ∩ grype tuples|: the two tools
	// must still agree on at least this many (package, CVE) pairs. This is
	// the D90 guard -- that regression was findings still present but agree
	// collapsing toward the other tool, which minFindings alone would not
	// have caught (assay's own count could stay flat while it silently
	// stopped matching what grype also sees).
	MinAgree int `json:"minAgree"`
	// MinFindings floors assay's own tuple count, independent of agreement --
	// a source dropping out of the database can shrink this while agree
	// stays in range (the pairs that remain still agree).
	MinFindings int `json:"minFindings"`
	// MaxFindings is the count above which the total is printed as
	// information (D177): it grows as feeds publish, so no mode judges it. A
	// regression that makes assay report everything as vulnerable passes
	// minAgree and minFindings both. MaxAssayOnlyFixed catches the part of it
	// that states a fix; findings with none leave this line and no breach.
	MaxFindings int `json:"maxFindings"`
	// MaxNotEvaluated floors assay's summary.notEvaluated count. Omitted
	// (zero value) means "must be exactly 0" for most targets; a nonzero
	// floor is set only where a target's current run genuinely reports
	// not-evaluated packages on purpose (e.g. Oracle's Ksplice/FIPS lineage
	// skip, D79) -- an exact number rather than a boolean "allowed" flag, so
	// growth past what was measured still trips (see Target's own doc
	// comment history: a boolean here would let the count grow without
	// limit once any not-evaluated packages were expected at all).
	MaxNotEvaluated int `json:"maxNotEvaluated,omitempty"`
	// MaxIncompleteChecks and MaxTargetIncomplete are A17's ceilings on the
	// two incompleteness counters of assay's summary (2026-10-22 audit), exact
	// like MaxNotEvaluated and for its reason: omitted means "must be 0", and
	// a nonzero value is the count a target's current run reports on purpose.
	// Before them the gate read notEvaluated alone, so a candidate whose
	// advisory bounds stopped parsing -- every check incomplete, no finding --
	// was judged only by the finding floors, which a target with a low or zero
	// minFindings does not hold. Regression floors, not ceilings: the
	// candidate database is what makes a bound unreadable.
	MaxIncompleteChecks int `json:"maxIncompleteChecks,omitempty"`
	MaxTargetIncomplete int `json:"maxTargetIncomplete,omitempty"`
	// MinComponents floors assay's summary.components -- how much of the
	// image the scan actually cataloged. It exists for targets whose
	// EXPECTED finding count is zero (cleanstart): there, minFindings 0 and
	// minAgree 0 enforce nothing, so a cataloger that silently saw an empty
	// inventory would still report "ok". Findings can honestly be zero;
	// an inventory of a real image cannot. Omitted means 0, which keeps
	// every pre-existing target's judgement byte-identical.
	MinComponents int `json:"minComponents,omitempty"`
	// Trivy is D105's second comparison, OPTIONAL per target: nil means the
	// key is absent from the file, and trivy is simply not run for this
	// target at all -- not run-and-ignored, not run-and-zero-floored. Trivy
	// does not cover every distro assay does (see scanner-diff-targets.json's
	// own comment for the list), so absence has to be distinguishable from a
	// committed all-zero floor, which is why this is a pointer and not a
	// plain TrivyFloors value.
	Trivy *TrivyFloors `json:"trivy,omitempty"`
	// MaxGrypeOnlyApp is D117's per-type ceiling on grype-only tuples in
	// APPLICATION packages (grype's artifact.type outside the
	// inventoried types: apk/deb/rpm/alpm and bitnami, see inventoriedTypes).
	// An image scan does not inventory the language packages inside an image
	// (D70), and these tuples are the one place the differential can see that
	// gap: without a ceiling it judged ubi8n18's npm tree, a Critical among
	// it, "ok". Keyed per type so a new kind of in-image inventory cannot hide
	// in an old one's headroom; a type the map does not name has a ceiling of
	// zero (see judgeGrypeOnlyApp). Absent on most targets, which is exactly
	// "no application-type grype-only tuple is expected here".
	MaxGrypeOnlyApp map[string]int `json:"maxGrypeOnlyApp,omitempty"`
	// GrypeOnlyAdjudicated are grype-only application tuples traced to the
	// OS package that owns them and found fixed there, each with its
	// evidence; the ceiling does not count them (GrypeOnlyAdjudication).
	GrypeOnlyAdjudicated []GrypeOnlyAdjudication `json:"grypeOnlyAdjudicated,omitempty"`
	// MaxAssayOnlyFixed is D146's ceiling on assay-only tuples that carry a
	// fix: a tuple grype does not report, produced by a finding whose
	// fixState is "fixed" (see assayOnlyFixed; not-fixed and wont-fix are the
	// states grype never reports, so a tuple in them is policy, not a
	// candidate false positive). It is the 2026-10-22 audit's gap-5 ceiling, measured before
	// it was chosen: on twelve captures (2026-10-12 to 10-26) a ceiling of
	// max(2x, x+25) over this count raised no alarm on any target in any
	// week, while tripping on about 26 injected tuples where maxFindings
	// needs 100 to 400. Omitted means 0; every committed target names it.
	MaxAssayOnlyFixed int `json:"maxAssayOnlyFixed,omitempty"`
	// LowFloors is the reason this target's minAgree and minFindings sit
	// far under what it measures, where that is deliberate (wolfi: the
	// bare-ID bridge moves the count with grype's own coverage, D145;
	// cleanstart-postgres: its honest finding count is near zero and
	// minComponents is its floor). A target that states one is left out of
	// driftedFloors' info lines, which would otherwise repeat every run and
	// teach a reader to skip them. It changes no judgement.
	LowFloors string `json:"lowFloors,omitempty"`
	// MinApplicationPackages is D167's per-ecosystem floor on the
	// application packages an image scan's probes inventoried (D160): the
	// candidate's coverage[].packages for that ecosystem key ("npm", "Go" --
	// Go counts the package entries the probed binaries yield, each binary's
	// stdlib included, not the binaries), a key absent from coverage counting
	// 0. QA 2026-11-10 removed every npm and Go package from four captures
	// and the gate still said ok in both modes: the finding floors are
	// dominated by OS packages (ubi8n18 lost 236 of 525 components and 53 of
	// 7,025 findings), and minComponents is set on one target. A regression
	// floor, judged in -regressions-only too: the candidate binary or
	// database is what loses a probe. Omitted means no floor -- most targets
	// hold no application package, and 0 there is the honest count.
	MinApplicationPackages map[string]int `json:"minApplicationPackages,omitempty"`
}

// TrivyFloors is the trivy counterpart to Target's own MinAgree/MinFindings/
// MaxFindings, kept as a separate type (rather than three more fields
// directly on Target) so a target with no `"trivy"` key round-trips through
// Trivy == nil instead of a Target that merely happens to have every trivy
// floor at its zero value -- see Target.Trivy's own comment.
//
// MinAgree floors |assay tuples ∩ trivy tuples|, the same role grype's
// MinAgree plays in the primary comparison. MinFindings and MaxFindings,
// though, floor TRIVY's OWN tuple count, not assay's -- assay's own count is
// already floored by Target's MinFindings/MaxFindings regardless of which
// second scanner is configured, so re-checking it here a second time would
// only duplicate that guard with a second, independently-drifting number.
// Bounding trivy's own count instead catches trivy itself degrading: a
// stale or empty cached vulnerability DB reporting suspiciously few (or a
// broken one reporting suspiciously many) findings, the same failure mode
// the DB-dir cache in scanner-diff.yml exists to make LESS likely but not
// impossible.
//
// All three floors at zero (an EMPTY `"trivy": {}` block) is INFORMATIONAL,
// not a committed floor: measure and print the numbers, never breach. This
// is what lets a `workflow_dispatch` run seed real floors for a target
// before anyone commits them -- see judgeTrivy.
type TrivyFloors struct {
	MinAgree    int `json:"minAgree"`
	MinFindings int `json:"minFindings"`
	MaxFindings int `json:"maxFindings"`
}

// isZero reports whether every floor in f is at its zero value -- D105's
// definition of "informational" (see TrivyFloors' own doc comment). A block
// this evaluates true for never produces a breach, no matter what gets
// measured.
func (f TrivyFloors) isZero() bool {
	return f.MinAgree == 0 && f.MinFindings == 0 && f.MaxFindings == 0
}

// loadTargets reads and validates the floors file. Every failure here is
// reported with the path so a CI log names the file, not just "json: ...".
func loadTargets(path string) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read targets file %s: %w", path, err)
	}
	// Unknown keys are refused, nested trivy blocks included: a floor's name
	// missing one letter ("minApplicationPackage") decoded to no floor at all,
	// and the gate passed the npm inventory it was written to hold (QA
	// 2026-12-02, B9). The error names the key. A second value after the
	// array is refused too, so a pasted fragment is not silently ignored.
	var targets []Target
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&targets); err != nil {
		return nil, fmt.Errorf("parse targets file %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("parse targets file %s: content after the targets array", path)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("targets file %s: no targets", path)
	}
	seen := make(map[string]bool, len(targets))
	for i, t := range targets {
		if t.Name == "" {
			return nil, fmt.Errorf("targets file %s: entry %d has no name", path, i)
		}
		if !isPlainFileName(t.Name) {
			return nil, fmt.Errorf("targets file %s: entry %d has the name %q, which is not a plain file name", path, i, t.Name)
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("targets file %s: duplicate target name %q", path, t.Name)
		}
		seen[t.Name] = true
		if t.Ref == "" {
			return nil, fmt.Errorf("targets file %s: target %q has no ref", path, t.Name)
		}
		if t.MaxAssayOnlyFixed < 0 {
			return nil, fmt.Errorf("targets file %s: target %q: maxAssayOnlyFixed is negative (%d)", path, t.Name, t.MaxAssayOnlyFixed)
		}
		if err := validateGrypeOnlyApp(t.MaxGrypeOnlyApp); err != nil {
			return nil, fmt.Errorf("targets file %s: target %q: %w", path, t.Name, err)
		}
		if err := validateAdjudications(t.GrypeOnlyAdjudicated); err != nil {
			return nil, fmt.Errorf("targets file %s: target %q: %w", path, t.Name, err)
		}
		if err := validateApplicationPackages(t.MinApplicationPackages); err != nil {
			return nil, fmt.Errorf("targets file %s: target %q: %w", path, t.Name, err)
		}
	}
	return targets, nil
}

// isPlainFileName reports whether name can stand as one path element: not
// "." or "..", no separator of either kind, and nothing filepath.Base would
// strip. run joins a target's name into the -capture path (writeCapture), so
// a name of "../../x" wrote outside the capture directory (QA 2026-11-02).
// Both separators and the Windows volume colon are refused on every
// platform, not only the host's, so the committed floors file is judged the
// same on the Linux runner and on a Windows checkout; Base alone would let
// "a\b" through on Linux, and strips "c:" on Windows only.
func isPlainFileName(name string) bool {
	if name == "." || name == ".." || strings.ContainsAny(name, `/\:`) {
		return false
	}
	return filepath.Base(name) == name
}

// probedEcosystems are the coverage keys an image scan's probes produce
// (D160). A minApplicationPackages key outside them names a count no image
// scan reports -- a typo ("go") would hold a floor no capture can meet, or,
// at 0, one that is never a guard -- so it is refused at load.
var probedEcosystems = map[string]bool{"npm": true, "Go": true, "PyPI": true, "RubyGems": true, "Packagist": true, "NuGet": true, "Maven": true}

// validateApplicationPackages refuses a minApplicationPackages map the judge
// could not honour as written (D167): a key that is not a probed ecosystem,
// and a negative or zero floor -- 0 holds nothing, and writing it down reads
// as a guard. Keys are checked in sorted order so the error is stable.
func validateApplicationPackages(m map[string]int) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch {
		case !probedEcosystems[k]:
			return fmt.Errorf("minApplicationPackages key %q is not an ecosystem an image scan probes (npm, PyPI, Go, RubyGems, Packagist, NuGet, Maven)", k)
		case m[k] <= 0:
			return fmt.Errorf("minApplicationPackages.%s must be at least 1 (got %d); omit the key for no floor", k, m[k])
		}
	}
	return nil
}

// validateGrypeOnlyApp refuses a maxGrypeOnlyApp map the judge could not
// honour as written (D117). A key naming a type an image scan inventories
// (an OS package type, or bitnami -- see inventoriedTypes) is refused rather
// than ignored: judgeGrypeOnlyApp never consults one, and a ceiling that
// is written down and never consulted reads as a guard. A negative value is
// a ceiling no count can meet, and an empty key names no type -- the untyped
// case is held at zero on purpose (see grypeOnlyAppCounts). Keys are checked
// in sorted order so the error names the same key on every run.
func validateGrypeOnlyApp(m map[string]int) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch {
		case k == "":
			return fmt.Errorf("maxGrypeOnlyApp has an empty type key")
		case isInventoriedType(k):
			return fmt.Errorf("maxGrypeOnlyApp key %q is a type an image scan inventories, which this ceiling never judges", k)
		case m[k] < 0:
			return fmt.Errorf("maxGrypeOnlyApp.%s is negative (%d)", k, m[k])
		}
	}
	return nil
}
