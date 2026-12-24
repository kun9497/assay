package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/dirscan"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/severity"
)

// SARIF renders findings as SARIF 2.1.0 (D55).
//
// The format exists to be uploaded, and in practice that means GitHub code
// scanning, which is stricter and narrower than the spec. Two of its rules
// shape everything below: `partialFingerprints` is REQUIRED for a result to be
// tracked across commits, and `security-severity` is the only severity channel
// it reads — a string above 0.0 and at most 10.0, on the RULE rather than the
// result.
//
// What is not negotiable is the obligation every renderer in this project
// carries: a scan that could not evaluate part of its input must not read as a
// clean one. SARIF has a spec-native place for that — invocations[] carrying
// toolExecutionNotifications[] — and GitHub does not support it. So the skips
// go BOTH places (D55): the notification for a consumer that honours the spec,
// and a note-level result so the one consumer that matters actually shows them.
func SARIF(w io.Writer, res matcher.Result, cat cyclonedx.Stats, unread []dirscan.Unread, target, localPath, version string, eol EOLStatus, cov Coverage) (Summary, error) {
	sum := Summarize(res, cat, unread, cov)
	// Where the run-level results point: the target, as a URI (QA 2026-12-08).
	targetURI := targetLocationURI(target, localPath)
	// Where a finding, a skip or an unread path points.
	resultURI := func(p string) string {
		return resultFileURI(p, cov.TargetFile, targetURI, runtime.GOOS == "windows")
	}
	// A target the caller found no safe file URI for gets no location at
	// all. The first version wrote a placeholder (`target`, `sbom`, `image`,
	// the ecosystem key), which is a relative path like any other: scanned
	// beside a file of that name, the result's link opened that file. The
	// statement itself is kept, as a result and as a notification, and one
	// more notification says why it points nowhere.
	unlocated := 0
	targetLocations := func(fallback string) []sarifLocation {
		if localPath == NoFileLocation {
			unlocated++
			return nil
		}
		uri := targetURI
		if uri == "" {
			uri = fallback
		}
		return []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: uri}}}}
	}

	rules := make([]sarifRule, 0, len(res.Findings)+1)
	results := make([]sarifResult, 0, len(res.Findings)+len(res.Suppressed)+len(res.Skipped))
	// One rule per id, built from every finding that shares it: GitHub reads a
	// finding's severity from its rule, so a rule built from the first seen
	// showed a critical install under the high one's band (QA 2026-11-20).
	groups := map[string][]matcher.Finding{}
	for _, f := range res.Findings {
		groups[ruleID(f)] = append(groups[ruleID(f)], f)
	}
	for _, s := range res.Suppressed {
		groups[ruleID(s.Finding)] = append(groups[ruleID(s.Finding)], s.Finding)
	}
	seen := map[string]bool{}
	// instances[i] is result i's install identity (installIdentity) when it
	// is a finding or a suppressed one, and "" for every other result; see
	// separateInstalls.
	var instances []string
	// entries[i] is result i's nesting levels (entrySpelling), "" for a
	// result whose package is not in a nested archive; arches[i] and purls[i]
	// are its package's architecture and purl. See separateStillShared.
	var entries, arches, purls []string

	for _, f := range res.Findings {
		id := ruleID(f)
		if !seen[id] {
			seen[id] = true
			rules = append(rules, groupRule(id, groups[id]))
		}
		results = append(results, sarifResult{
			RuleID:  id,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: findingMessage(f, target)},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: locationURI(f, resultURI)},
					Region:           &sarifRegion{StartLine: 1},
				},
				LogicalLocations: nestedLogicalLocations(f),
			}},
			// Required by GitHub, and derived from what a finding IS rather
			// than from where it sits: a fingerprint keyed on a file offset
			// would make every alert new again the moment a package moved.
			PartialFingerprints: map[string]string{fingerprintKey: fingerprint(f)},
		})
		instances = append(instances, installIdentity(f))
		entries = append(entries, entrySpelling(f))
		arches = append(arches, f.Package.Arch)
		purls = append(purls, f.Package.PURL)
	}

	// Suppressed findings become results too, marked with SARIF suppressions
	// so the file keeps them, with their justification, rather than losing
	// them. Whether a consumer then closes the alert is its own decision:
	// GitHub code scanning does not document honouring the property, and
	// QA 2026-12-03 L8 found the waived result shown as an open alert. They
	// reuse the same rule the finding would have had, so the Security tab
	// links them the same way.
	for _, s := range res.Suppressed {
		f := s.Finding
		id := ruleID(f)
		if !seen[id] {
			seen[id] = true
			rules = append(rules, groupRule(id, groups[id]))
		}
		results = append(results, sarifResult{
			RuleID:       id,
			Level:        sarifLevel(f.Severity),
			Message:      sarifText{Text: suppressedMessage(s, target)},
			Suppressions: &[]sarifSuppression{{Kind: "external", Justification: s.Reason}},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: locationURI(f, resultURI)},
					Region:           &sarifRegion{StartLine: 1},
				},
				LogicalLocations: nestedLogicalLocations(f),
			}},
			PartialFingerprints: map[string]string{fingerprintKey: fingerprint(f)},
		})
		instances = append(instances, installIdentity(f))
		entries = append(entries, entrySpelling(f))
		arches = append(arches, f.Package.Arch)
		purls = append(purls, f.Package.PURL)
	}

	var notes []sarifNotification
	// D181: a match set aside by platform is a notification and not a
	// result. A result is an alert in code scanning, and this is the record's
	// own statement that there is nothing to act on; the file still says it.
	for _, na := range res.NotApplicable {
		notes = append(notes, sarifNotification{
			Level: "note",
			Message: sarifText{Text: fmt.Sprintf("%s %s: %s is not applicable (%s: %s)",
				na.Finding.Package.Name, na.Finding.Package.Version, na.Finding.Advisory.ID, na.Cause, na.Reason)},
		})
	}
	if len(res.Skipped) > 0 {
		rules = append(rules, notEvaluatedRule())
		for _, s := range res.Skipped {
			msg := skipMessage(s)
			results = append(results, sarifResult{
				RuleID: notEvaluatedRuleID,
				// note, not warning: this is not a claim about the package's
				// security, it is a statement that no claim could be made.
				Level:   "note",
				Message: sarifText{Text: msg},
				Locations: []sarifLocation{{
					PhysicalLocation: sarifPhysical{
						ArtifactLocation: sarifArtifact{URI: skipURI(s, resultURI)},
						Region:           &sarifRegion{StartLine: 1},
					},
				}},
				PartialFingerprints: map[string]string{
					fingerprintKey: hash(notEvaluatedRuleID, s.Package.Ecosystem, s.Package.Name, s.AdvisoryID),
				},
			})
			notes = append(notes, sarifNotification{
				Level:   "warning",
				Message: sarifText{Text: msg},
			})
		}
	}

	// D158 (audit A16): what the cataloger could not turn into packages at
	// all -- no purl, no version, an ecosystem assay does not cover. The table
	// counts these as not evaluated; SARIF had no result for them, so code
	// scanning showed a clean scan. One aggregate result per nonzero counter,
	// with its count, on the not-evaluated rule (declared here if the
	// matcher's skips above did not already), and a notification each.
	// Per-component results need the catalogers to keep the skipped
	// components' names; deferred (deferred-decisions).
	//
	// warning for what the target can fix (no purl, no version: both count
	// toward targetIncomplete, D36), note for assay's own coverage.
	if skips := catalogSkips(cat, cov); len(skips) > 0 {
		if len(res.Skipped) == 0 {
			rules = append(rules, notEvaluatedRule())
		}
		for _, k := range skips {
			results = append(results, sarifResult{
				RuleID:    notEvaluatedRuleID,
				Level:     k.level,
				Message:   sarifText{Text: k.text},
				Locations: targetLocations("sbom"),
				// Keyed on the kind alone, not the count: the alert is "this
				// target has components without a version", and should stay
				// one alert while the number moves.
				PartialFingerprints: map[string]string{
					fingerprintKey: hash(notEvaluatedRuleID, "catalog", k.kind),
				},
			})
			notes = append(notes, sarifNotification{
				Level:   k.level,
				Message: sarifText{Text: k.text},
			})
		}
	}

	// D109: one result per manifest the scan found and could not read, on the
	// not-evaluated block's own shape just above - a result AND a
	// notification, for the same reason (GitHub reads only the first).
	// The rule is appended in the same branch that emits its results, so
	// neither can exist without the other: a result naming an undeclared
	// rule is invalid SARIF, which is the D55 lesson.
	//
	// warning, not note: unlike a not-evaluated package, which the scan did
	// see and could not judge, nothing inside an unread file was seen at all,
	// and the caller can fix it (D109 counts it toward targetIncomplete).
	if recs := unreadRecords(unread); len(recs) > 0 {
		rules = append(rules, notReadRule())
		for _, u := range recs {
			msg := fmt.Sprintf("%s could not be read: %s", u.Path, u.Reason)
			results = append(results, sarifResult{
				RuleID:  notReadRuleID,
				Level:   "warning",
				Message: sarifText{Text: msg},
				// No region: the path may be a directory the walk could not
				// enter, where a line number would be a claim about a file
				// that is not there.
				Locations: []sarifLocation{{
					PhysicalLocation: sarifPhysical{
						ArtifactLocation: sarifArtifact{URI: resultURI(u.Path)},
					},
				}},
				// Keyed on the path alone, not the reason: the OS or parser
				// wording can change between runs while the file stays the
				// same unread file, and the alert should stay the same alert.
				PartialFingerprints: map[string]string{
					fingerprintKey: hash(notReadRuleID, u.Path),
				},
			})
			notes = append(notes, sarifNotification{
				Level:   "warning",
				Message: sarifText{Text: msg},
			})
		}
	}

	// D111: one result per frozen ecosystem key, whether or not a finding
	// sits under it — the case the finding messages' own D110 sentence cannot
	// reach, because a clean frozen key has no finding to carry it. A result
	// AND a notification, the not-read block's shape just above, and the rule
	// declared in this same branch so neither can exist without the other
	// (D55).
	//
	// note, not warning: the packages under the key WERE evaluated, so this is
	// not a gap in the scan the way an unread manifest is; it says how
	// current the data that judged them is. summaryLevel is unchanged for the
	// same reason — the run is no less trustworthy than a live one.
	if frozen := frozenCoverage(cov); len(frozen) > 0 {
		rules = append(rules, frozenDataRule())
		for _, k := range frozen {
			msg := frozenSentence(k.Ecosystem, k.FrozenSince)
			// The scanned target as the location, with no region. There is no
			// file to point at — the fact is the database's, about a key — but
			// SARIF's schema allows a result without locations and GitHub code
			// scanning does not display one (locationURI's own comment), and
			// D111 emits this result precisely because GitHub shows only
			// results. The target is the artifact the invocation scanned, which
			// is what the frozen key is a fact about.
			locations := targetLocations(k.Ecosystem)
			results = append(results, sarifResult{
				RuleID:    frozenDataRuleID,
				Level:     "note",
				Message:   sarifText{Text: msg},
				Locations: locations,
				// Keyed on the key alone: the date is fixed once a key freezes
				// (Provenance.Frozen's own contract), but if a rebuild ever moved
				// it the alert should stay the same alert.
				PartialFingerprints: map[string]string{
					fingerprintKey: hash(frozenDataRuleID, k.Ecosystem),
				},
			})
			notes = append(notes, sarifNotification{
				Level:   "note",
				Message: sarifText{Text: msg},
			})
		}
	}

	// D141: an image scan's scope, as a note-level result and a
	// notification, the frozen-data block's shape just above — GitHub code
	// scanning displays results only, and this is the sentence a reader of
	// the security tab most needs before believing an empty one. Emitted
	// only when the scan reports application packages as not read, which is
	// every image scan today and no other target kind; the rule is declared
	// in this same branch (D55).
	if s := cov.InventoryScope; inventoryScopeResult(cov) {
		rules = append(rules, inventoryScopeRule())
		msg := "This image scan read OS packages, not the application packages installed in the " +
			"image (npm, Python, Ruby, PHP, .NET, Java, Go binaries); vulnerabilities in those were not checked."
		if read, notRead := ApplicationScopeSentence(s); read != "" {
			// D160: the probes' half, in the record's own words, so the
			// security tab says what WAS read and what still was not.
			msg = "This image scan read OS packages and these application packages: " + read + "; " + notRead + " were not checked."
			if missing := OSPackagesSentence(s); missing != "" {
				// D183: the scan went on without an OS inventory.
				msg = "This image scan read no OS package (" + missing + ") and these application packages: " + read + "; " + notRead + " were not checked."
			}
			if line := UnversionedGoLine(s); line != "" {
				msg += " Also: " + line + "."
			}
			if line := UnpackagedRuntimesLine(s); line != "" {
				msg += " Also: " + line + "."
			}
		}
		locations := targetLocations("image")
		results = append(results, sarifResult{
			RuleID:    inventoryScopeRuleID,
			Level:     "note",
			Message:   sarifText{Text: msg},
			Locations: locations,
			// Keyed on the rule alone, not the target: CI scans a per-commit
			// tag or a per-run archive path, and a fingerprint on that string
			// would close the alert and open a new one on every upload,
			// undoing a dismissal each time. One upload category is one image
			// pipeline, so one stable alert per category is the right count.
			PartialFingerprints: map[string]string{fingerprintKey: hash(inventoryScopeRuleID)},
		})
		notes = append(notes, sarifNotification{Level: "note", Message: sarifText{Text: msg}})
	}

	// D179: the same shape for the limit of a distribution's data. Keyed on
	// the rule alone for the reason above; the keys are in the message.
	for _, s := range cov.AssessmentScope() {
		rules = append(rules, assessmentScopeRule())
		msg := assessmentScopeMessage(s)
		locations := targetLocations("target")
		results = append(results, sarifResult{
			RuleID:              assessmentScopeRuleID,
			Level:               "note",
			Message:             sarifText{Text: msg},
			Locations:           locations,
			PartialFingerprints: map[string]string{fingerprintKey: hash(assessmentScopeRuleID)},
		})
		notes = append(notes, sarifNotification{Level: "note", Message: sarifText{Text: msg}})
	}

	if unlocated > 0 {
		notes = append(notes, sarifNotification{Level: "warning", Message: sarifText{Text: noTargetLocationNote}})
	}

	separateInstalls(results, instances)
	separateStillShared(results, instances, entries)
	separateStillShared(results, instances, arches)
	separateStillShared(results, instances, purls)
	addPrimaryLocationLineHash(results)
	markUnsuppressed(results)

	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:            "assay",
			Version:         version,
			SemanticVersion: SemanticVersion(version),
			InformationURI:  "https://github.com/kun9497/assay",
			Rules:           rules,
		}},
		Results: results,
	}
	// D120. The same deterministic object the JSON carries, in the run's own
	// property bag; no timestamp, so the document stays byte-stable too.
	if cov.Provenance != nil {
		run.Properties = map[string]any{"provenance": cov.Provenance}
	}
	// Emitted even when nothing was skipped, carrying the counts. A consumer
	// that reads invocations gets the same summary the table prints, and the
	// exitSignalling one below is what says whether the run is worth trusting.
	run.Invocations = []sarifInvocation{{
		ExecutionSuccessful: sum.Trustworthy() && !cov.NothingRead,
		// D87: nil when there is no EOL answer (Properties' own doc
		// comment), which Go's json package then drops entirely under
		// sarifInvocation.Properties' own "properties,omitempty" tag — the
		// SARIF-native way to say nothing rather than assert "not EOL".
		// D111's coverage sits beside it (invocationProperties).
		Properties: invocationProperties(eol, cov),
		ToolExecutionNotifications: append([]sarifNotification{{
			Level: summaryLevelOf(sum, cov),
			Message: sarifText{Text: fmt.Sprintf(
				"%d component(s) seen, %d evaluated, %d finding(s), %d not evaluated, "+
					"%d unknown severity, %d with no fix available (%d will not be fixed%s)",
				sum.Components, sum.Evaluated, sum.Findings, sum.NotEvaluated,
				sum.UnknownSeverity, sum.Unfixable, sum.WontFix, undeterminedClause(sum))},
		}}, notes...),
	}}

	doc := sarifDocument{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return Summary{}, fmt.Errorf("write sarif: %w", err)
	}
	return sum, nil
}

const (
	notEvaluatedRuleID   = "assay/not-evaluated"
	notReadRuleID        = "assay/not-read"
	frozenDataRuleID     = "assay/frozen-data"
	inventoryScopeRuleID = "assay/inventory-scope"
	// fingerprintKey names the scheme, so a later change to what a fingerprint
	// is made of can ship as a new key rather than silently re-identifying
	// every existing alert.
	fingerprintKey = "assay/pkg-advisory/v1"
	// primaryLocationLineHashKey is GitHub code scanning's own key, the only
	// one it matches alerts by (addPrimaryLocationLineHash).
	primaryLocationLineHashKey = "primaryLocationLineHash"
)

func ruleID(f matcher.Finding) string {
	return f.Advisory.ID + "-" + f.Package.Name
}

// findingRule carries everything GitHub reads about severity, plus the fields
// this project has that grype's SARIF drops on the floor.
func findingRule(id string, f matcher.Finding) sarifRule {
	props := map[string]any{
		"tags": []string{"security", "vulnerability"},
		// D52's distinction, which neither grype nor trivy puts in SARIF at
		// all: grype's help text prints an empty "Fix Version:" for every
		// unfixed finding and says nothing about whether one is ever coming.
		"fixState":  f.FixState().String(),
		"unfixable": f.Unfixable(),
	}
	if f.Package.PURL != "" {
		props["purls"] = []string{f.Package.PURL}
	}
	// Omitted, not zeroed, when nothing rated it (D17). GitHub's scale starts
	// above 0.0 and has no room for "unknown"; writing 0.1 would band an
	// unrated finding as low, which is the coercion D17 exists to forbid.
	if f.Severity != severity.Unknown {
		props["security-severity"] = fmt.Sprintf("%.1f", securitySeverity(f.Severity, f.Score))
	}
	// D86, on this bag's own reasoning: neither grype nor trivy puts KEV
	// membership or an EPSS score in SARIF at all, and both change what a
	// finding is worth reviewing first, which is exactly what this
	// properties bag exists to carry past the four fixed SARIF levels.
	// Omitted rather than false/zero when absent, same as security-severity
	// above -- a finding no source scored must not render as EPSS 0.0, which
	// reads as "scored safest possible" rather than "not scored at all".
	if kr, ok := f.KnownExploited(); ok {
		props["kev"] = true
		props["kevDateAdded"] = kr.KEVDateAdded
		props["kevRansomware"] = kr.KEVRansomware
	}
	if v, ok := f.MaxEPSS(); ok {
		props["epss"] = v
	}
	// helpText builds a multi-line string per rule; computing it once and
	// wrapping the markdown fence around the same value halves the SARIF
	// renderer's largest per-rule allocation (measured 2026-09-01: -7.7%
	// render time, -20% allocation on a 12,742-finding document) and cannot
	// change a byte, because helpMarkdown was always helpText in a fence.
	help := helpText(f)
	r := sarifRule{
		ID:               id,
		Name:             "Vulnerability",
		ShortDescription: sarifText{Text: fmt.Sprintf("%s in %s", f.Advisory.ID, f.Package.Name)},
		FullDescription:  sarifText{Text: descriptionOf(f)},
		Help:             &sarifHelp{Text: help, Markdown: "```\n" + help + "```\n"},
		Properties:       props,
	}
	return r
}

func notEvaluatedRule() sarifRule {
	return sarifRule{
		ID:               notEvaluatedRuleID,
		Name:             "NotEvaluated",
		ShortDescription: sarifText{Text: "a package this scan could not evaluate"},
		FullDescription: sarifText{Text: "The scan could not decide whether this package is " +
			"affected. It is neither a finding nor a clean result, and treating it as either " +
			"would be wrong: a partial scan must not read as a complete one."},
		Help: &sarifHelp{
			Text: "This package was catalogued but not evaluated. The reason is on the " +
				"result itself. Run `assay scan` without --output sarif to see the full " +
				"Not evaluated section, and use --fail-on-incomplete to make this fail a build.",
		},
		// No security-severity: this is not a security claim.
		Properties: map[string]any{"tags": []string{"security", "not-evaluated"}},
	}
}

// notReadRule is D109's rule, mirroring notEvaluatedRule: declared whenever at
// least one assay/not-read result is emitted, and never otherwise.
func notReadRule() sarifRule {
	return sarifRule{
		ID:               notReadRuleID,
		Name:             "NotRead",
		ShortDescription: sarifText{Text: "A path the scan could not read"},
		FullDescription: sarifText{Text: "The scan found this manifest, a directory that " +
			"may hold manifests, or a path inside an image, and could not read it. Nothing " +
			"inside it was evaluated, so it may hold findings this run did not see: a partial " +
			"scan must not read as a complete one."},
		Help: &sarifHelp{
			Text: "The reason is on the result itself. Regenerate a lockfile that would not " +
				"parse, grant the scanning user access to a directory it could not enter, or " +
				"rebuild an image whose symbolic links the kernel itself would refuse to follow. " +
				"Use --fail-on-incomplete=target to make this fail a build.",
		},
		// No security-severity: this is not a security claim.
		Properties: map[string]any{"tags": []string{"security", "not-read"}},
	}
}

// inventoryScopeRule is D141's rule: declared whenever the assay/inventory-scope
// result is emitted (an image scan whose application packages were not read),
// and never otherwise.
func inventoryScopeRule() sarifRule {
	return sarifRule{
		ID:               inventoryScopeRuleID,
		Name:             "InventoryScope",
		ShortDescription: sarifText{Text: "Application packages inside the image were not, or only partly, checked"},
		FullDescription: sarifText{Text: "An image scan inventories the operating system's packages " +
			"(apk, dpkg, rpm, pacman), Bitnami's component markers, and application packages: npm " +
			"packages, Python distributions and Go binaries anywhere in the image (D180), and Ruby " +
			"gems, Composer packages and NuGet packages by the image's own records of what is " +
			"installed (D187), and Java packages by the pom.properties inside each archive and of each " +
			"application unpacked in the image (D193); " +
			"a Java archive with no pom.properties is read, counted not evaluated and named in the JSON report's " +
			"unidentifiedArchives[] (D196). " +
			"Rust crates, npm packages reached only through a symbolic link outside the global " +
			"node_modules roots and the packages of a Yarn Plug'n'Play install are not read, so an " +
			"empty result says nothing about them (D70)."},
		Help: &sarifHelp{
			Text: "Scan the application's own lockfile or source directory (`assay scan dir:.`), its " +
				"built binary or jar, or an SBOM of the image, to cover those packages.",
		},
		// No security-severity: this is a statement of scope, not a finding.
		Properties: map[string]any{"tags": []string{"security", "inventory-scope"}},
	}
}

// frozenDataRule is D111's rule, mirroring notReadRule: declared whenever at
// least one assay/frozen-data result is emitted, and never otherwise.
func frozenDataRule() sarifRule {
	return sarifRule{
		ID:               frozenDataRuleID,
		Name:             "FrozenData",
		ShortDescription: sarifText{Text: "Advisory data for this ecosystem is frozen"},
		FullDescription: sarifText{Text: "The database holds data for this ecosystem key that " +
			"was carried forward from an earlier build, because the upstream stopped publishing " +
			"some or all of it. Packages under the key were evaluated, against data that will not " +
			"be refreshed: a clean result there is clean as of the date on this result, not as of " +
			"today."},
		Help: &sarifHelp{
			Text: "The date on the result is when the carried-forward data was last current. " +
				"Run `assay scan` without --output sarif for the coverage block, or read the " +
				"coverage array of --output json. Current data for these packages needs a release " +
				"the upstream still publishes.",
		},
		// No security-severity: this is not a security claim.
		Properties: map[string]any{"tags": []string{"security", "frozen-data"}},
	}
}

// frozenCoverage is the frozen records among cov's keys, in key order.
func frozenCoverage(cov Coverage) []CoverageRecord {
	var out []CoverageRecord
	for _, k := range cov.Keys {
		if k.State == CoverageFrozen {
			out = append(out, k)
		}
	}
	return out
}

// invocationProperties is the invocation's property bag: D87's eol entry and
// D111's coverage entry beside it, under their own keys for the reason
// EOLStatus.Properties gives (the bag is shared ground). nil when neither has
// anything to say, so the bag is omitted rather than empty — an empty
// inventory has no key to report, the same as an unanswered EOL lookup.
func invocationProperties(eol EOLStatus, cov Coverage) map[string]any {
	props := eol.Properties()
	if len(cov.Keys) == 0 {
		return props
	}
	if props == nil {
		props = map[string]any{}
	}
	props["coverage"] = cov.Keys
	return props
}

// sarifLevel maps a band onto SARIF's four levels.
//
// Unknown lands on "warning" rather than "none". A finding nobody rated is
// still a finding, and "none" reads in most consumers as informational — the
// same flattening D17 refuses when it keeps unknown outside the ordering
// instead of below it.
func sarifLevel(b severity.Band) string {
	switch b {
	case severity.Critical, severity.High:
		return "error"
	case severity.Medium:
		return "warning"
	case severity.Low, severity.None:
		return "note"
	default:
		return "warning"
	}
}

// summaryLevel says how much to trust the run, in the one field a spec-honouring
// consumer reads before the results.
func summaryLevel(s Summary) string {
	switch {
	case !s.Trustworthy():
		return "error"
	case s.NotEvaluated > 0 || s.IncompleteChecks > 0 || s.UnreadManifests > 0:
		return "warning"
	default:
		return "note"
	}
}

func findingMessage(f matcher.Finding, target string) string {
	var b strings.Builder
	// The verb is the fix state's. An undetermined finding (D188) is one
	// the distribution has not judged: "affects" in front of "has not
	// determined whether the package is affected" was the message saying
	// two things (Codex review 2026-12-14, R5).
	fmt.Fprintf(&b, "%s %s %s %s", f.Advisory.ID, findingVerb(f), f.Package.Name, f.Package.Version)
	if f.MatchedName != "" && f.MatchedName != f.Package.Name {
		// D8 (or D95's apk provides bridge — see MatchedViaProvides). Without
		// this the reader looks up an advisory that never mentions the
		// installed package and cannot tell a real finding from a bug.
		if f.MatchedViaProvides {
			fmt.Fprintf(&b, " (matched through apk provides %s)", f.MatchedName)
		} else {
			fmt.Fprintf(&b, " (matched through source package %s)", f.MatchedName)
		}
	}
	if target != "" {
		fmt.Fprintf(&b, " in %s", target)
	}
	if f.CrossMappedFrom != "" {
		// D108: this Leap finding was mirrored from the SLE codestream the
		// release is built from, so the fixed version below is the SLE (often
		// LTSS-channel) build a free openSUSE Leap user may not pull directly.
		fmt.Fprintf(&b, " (cross-mapped from %s: the fixed version is the SLE codestream build)", f.CrossMappedFrom)
	}
	if !f.FrozenSince.IsZero() {
		// D110: the data behind this result will not be refreshed; a
		// Security-tab reader sees only this message, so it says so here.
		fmt.Fprintf(&b, " (%s)", frozenSentence(f.Package.Ecosystem, frozenDate(f)))
	}
	b.WriteString(waivedClause(f))
	switch f.FixState() {
	case advisory.FixStateFixed:
		if fix := f.FixToUpgradeTo(); fix != "" && f.FixUnverified {
			// D197: one record's fix, and not known to end the finding.
			fmt.Fprintf(&b, ". %s names %s as the fix; another record of the same vulnerability, or another range of this one, still reports that version.", f.Advisory.ID, fix)
		} else if fix != "" {
			fmt.Fprintf(&b, ". Fixed in %s.", fix)
		}
	case advisory.FixStateWontFix:
		b.WriteString(". The vendor has said this will not be fixed; " +
			"mitigating or removing the package is the only remedy.")
	case advisory.FixStateNotFixed:
		b.WriteString(". Affected, with no fix published yet.")
	case advisory.FixStateUndetermined:
		b.WriteString(". The distribution has not determined whether the package is affected.")
	default:
		b.WriteString(". No source records a version that fixes this.")
	}
	return b.String()
}

// waivedClause is D171's parenthesis: which of the CVEs a result bundles a
// waiver has exonerated, and whether it stands for the rest. A
// Security-tab reader sees only the message, so it says so there. Empty
// when nothing was waived by CVE.
func waivedClause(f matcher.Finding) string {
	if len(f.Waived) == 0 {
		return ""
	}
	cves := make([]string, 0, len(f.Waived))
	for _, wv := range f.Waived {
		cves = append(cves, wv.CVE)
	}
	// QA 2026-12-03 I6: "the rest" only when there is one. A result whose
	// every CVE was waived one by one is a suppressed result, and its
	// message had told the reader it still stood for others.
	if f.FullyWaived() {
		return fmt.Sprintf(" (waived: %s; every CVE it bundles is waived)", strings.Join(cves, ", "))
	}
	return fmt.Sprintf(" (waived: %s; reported for the other CVEs it bundles)", strings.Join(cves, ", "))
}

// suppressedMessage is a suppressed result's message: the advisory, the
// package and the target, then that it is suppressed, by which mechanism
// and why. findingMessage's verb and fix sentence are left out: a VEX
// not_affected statement says the package is NOT affected, and the message
// had opened "<id> affects <pkg>" and closed "Fixed in X." against the
// justification beside it (Codex review of 78af9b56, N-OUT-5). An ignore
// rule's waiver says nothing about the package either way, and the rule's
// help text, which the result shares with the unsuppressed one, still
// carries the fix.
func suppressedMessage(s matcher.Suppressed, target string) string {
	f := s.Finding
	var b strings.Builder
	fmt.Fprintf(&b, "%s for %s %s", f.Advisory.ID, f.Package.Name, f.Package.Version)
	if f.MatchedName != "" && f.MatchedName != f.Package.Name {
		if f.MatchedViaProvides {
			fmt.Fprintf(&b, " (matched through apk provides %s)", f.MatchedName)
		} else {
			fmt.Fprintf(&b, " (matched through source package %s)", f.MatchedName)
		}
	}
	if target != "" {
		fmt.Fprintf(&b, " in %s", target)
	}
	b.WriteString(waivedClause(f))
	fmt.Fprintf(&b, " is suppressed by %s and not counted toward the verdict: %s", suppressionSource(s), s.Reason)
	if !strings.HasSuffix(s.Reason, ".") {
		b.WriteString(".")
	}
	return b.String()
}

func skipMessage(s matcher.Skipped) string {
	who := s.Package.Name
	if s.Package.Version != "" {
		who += " " + s.Package.Version
	}
	if s.AdvisoryID != "" {
		return fmt.Sprintf("%s could not be evaluated against %s: %s (cause: %s)",
			who, s.AdvisoryID, s.Reason, s.Cause)
	}
	return fmt.Sprintf("%s could not be evaluated: %s (cause: %s)", who, s.Reason, s.Cause)
}

// findingVerb is how a message joins an advisory to a package: "affects",
// except where the finding's own state does not say so.
func findingVerb(f matcher.Finding) string {
	if f.FixState() == advisory.FixStateUndetermined {
		return "is recorded for"
	}
	return "affects"
}

func descriptionOf(f matcher.Finding) string {
	if f.Advisory.Summary != "" {
		return f.Advisory.Summary
	}
	return fmt.Sprintf("%s %s %s.", f.Advisory.ID, findingVerb(f), f.Package.Name)
}

func helpText(f matcher.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Vulnerability: %s\n", f.Advisory.ID)
	fmt.Fprintf(&b, "Severity: %s\n", formatSeverity(f.Severity, f.Score))
	fmt.Fprintf(&b, "Package: %s\n", f.Package.Name)
	fmt.Fprintf(&b, "Version: %s\n", f.Package.Version)
	fmt.Fprintf(&b, "Ecosystem: %s\n", f.Package.Ecosystem)
	if f.MatchedName != "" && f.MatchedName != f.Package.Name {
		if f.MatchedViaProvides {
			fmt.Fprintf(&b, "Matched through apk provides: %s\n", f.MatchedName)
		} else {
			fmt.Fprintf(&b, "Matched through source package: %s\n", f.MatchedName)
		}
	}
	// Spelled out rather than left as an empty "Fix Version:", which is what
	// grype's SARIF prints for every unfixed finding.
	fmt.Fprintf(&b, "Fix: %s\n", fixSentence(f))
	// One rating with its own scorers to name is a breakdown too (D192
	// review: a labelled Ubuntu record alone showed no label at all).
	if len(f.Ratings) > 1 || (len(f.Ratings) == 1 && len(f.Ratings[0].Assessments) > 0) {
		b.WriteString("Sources:\n")
		for _, r := range f.Ratings {
			fixed := r.Fixed
			if fixed == "" {
				fixed = "no fixed version"
			}
			fmt.Fprintf(&b, "  %s %s: %s, %s\n", r.Database, r.AdvisoryID, r.Severity, fixed)
			// QA 2026-12-04 H5: who scored each of an NVD rating's vectors.
			// D192: the same lines --explain prints, the unattributed NVD
			// rating's included.
			if len(r.Assessments) == 0 {
				for _, line := range assessmentLines(r) {
					b.WriteString(line + "\n")
				}
			}
			for _, a := range r.Assessments {
				b.WriteString(assessmentLine(a, false) + "\n")
			}
		}
	}
	if other := otherIDs(f); len(other) > 0 {
		fmt.Fprintf(&b, "Also known as: %s\n", strings.Join(other, ", "))
	}
	return b.String()
}

// undeterminedClause is the summary's D188 count, shown only when there is
// one, as the table's summary line shows it.
func undeterminedClause(sum Summary) string {
	if sum.Undetermined == 0 {
		return ""
	}
	return fmt.Sprintf(", %d undetermined", sum.Undetermined)
}

func fixSentence(f matcher.Finding) string {
	switch f.FixState() {
	case advisory.FixStateFixed:
		if fix := f.FixToUpgradeTo(); fix != "" && f.FixUnverified {
			return "upgrade to " + fix + " (another record of the same vulnerability, or another range of this one, still reports that version)"
		} else if fix != "" {
			return "upgrade to " + fix
		}
		return "a fix exists"
	case advisory.FixStateWontFix:
		return "the vendor has said this will not be fixed"
	case advisory.FixStateNotFixed:
		return "affected, with no fix published yet"
	case advisory.FixStateUndetermined:
		return "the distribution has not determined whether the package is affected"
	default:
		return "no source records a version that fixes this"
	}
}

func locationURI(f matcher.Finding, fileURI func(string) string) string {
	if len(f.Package.Locations) > 0 && f.Package.Locations[0].Path != "" {
		return fileURI(f.Package.Locations[0].Path)
	}
	// Every result needs a location or GitHub drops it, and a package with no
	// recorded path still has an identity worth pointing at.
	return f.Package.Ecosystem + "/" + f.Package.Name
}

func skipURI(s matcher.Skipped, fileURI func(string) string) string {
	if len(s.Package.Locations) > 0 && s.Package.Locations[0].Path != "" {
		return fileURI(s.Package.Locations[0].Path)
	}
	if s.Package.Ecosystem != "" {
		return s.Package.Ecosystem + "/" + s.Package.Name
	}
	return s.Package.Name
}

// fingerprint identifies a finding by what it IS. Package identity plus the
// vulnerability, never a file offset or a version — a fingerprint that moved
// when the package was upgraded would close every alert and open a new one on
// the same unfixed problem.
func fingerprint(f matcher.Finding) string {
	return hash(f.Advisory.ID, f.Package.Ecosystem, f.Package.Name, f.MatchedName)
}

func hash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// pathURI is a file path as a URI reference (QA 2026-12-02 C12): each path
// segment percent-encoded, the "/" between them kept. Written raw, a
// directory named "#legacy" made `services/#legacy/package-lock.json` parse
// as the path `services/` and a fragment, so the result pointed at a
// directory; "?", "%" and a space break the same way. A relative path whose
// first segment holds a colon would parse as a scheme (RFC 3986 section 4.2),
// so the colon is encoded there too; an ecosystem fallback such as
// "Debian:12/curl" is one. Only paths go through here: the run-level results
// that name the scanned target go through targetLocationURI, which keeps a
// registry reference as the caller typed it, and so, on Windows, do the
// results located at a scanned file (resultFileURI).
func pathURI(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		e := url.PathEscape(s)
		if i == 0 {
			e = strings.ReplaceAll(e, ":", "%3A")
		}
		segs[i] = e
	}
	return strings.Join(segs, "/")
}

// installIdentity is what tells two installs of one package apart when the
// same advisory affects both: the installed version and where it was found.
func installIdentity(f matcher.Finding) string {
	path := ""
	if len(f.Package.Locations) > 0 {
		path = f.Package.Locations[0].Path
	}
	return f.Package.Version + "\x00" + path
}

// separateInstalls gives each install its own fingerprint where two results
// of one rule would otherwise share one (QA 2026-12-02 E13). The fingerprint
// leaves the version out on purpose (D55: an upgrade must not close the alert
// and open an identical one), which made requests 2.19.0 and 2.20.0 in one
// SBOM the same alert -- and with only one of them waived, an active result
// and a suppressed one carried the same rule, location and fingerprint, so a
// consumer that merges by fingerprint could show the waived state for the
// install that is still affected. Only such a collision changes anything: the
// colliding results' fingerprints are rehashed with their install identity,
// and a package installed once keeps the fingerprint D55 describes.
//
// instances is parallel to results; "" marks a result that is not a finding,
// which keeps the fingerprint it was given.
func separateInstalls(results []sarifResult, instances []string) {
	type key struct{ rule, fp string }
	installs := map[key]map[string]bool{}
	for i, inst := range instances {
		if inst == "" {
			continue
		}
		k := key{results[i].RuleID, results[i].PartialFingerprints[fingerprintKey]}
		if installs[k] == nil {
			installs[k] = map[string]bool{}
		}
		installs[k][inst] = true
	}
	for i, inst := range instances {
		if inst == "" {
			continue
		}
		base := results[i].PartialFingerprints[fingerprintKey]
		if len(installs[key{results[i].RuleID, base}]) > 1 {
			results[i].PartialFingerprints[fingerprintKey] = hash(base, inst)
		}
	}
}

// entrySpelling is the nesting levels of the archive entry a finding's
// package was read from (pkgmeta.Location.EntrySpelling), "" when it was not
// read from a nested archive.
func entrySpelling(f matcher.Finding) string {
	if len(f.Package.Locations) == 0 {
		return ""
	}
	return f.Package.Locations[0].EntrySpelling()
}

// nestedLogicalLocations names the archive entry a finding's package was read
// from when it is a nested archive (D201, revised 2026-12-15): the artifact
// URI is the outer file's path with the levels joined by "!", and an entry
// named "a.jar!b.jar" and b.jar inside a.jar join alike. name is the innermost
// level as the archive spells it; fullyQualifiedName is every level, quoted
// (pkgmeta.Location.EntrySpelling), which no two different nestings share.
// Nil -- and the key absent -- for every other result, so their locations
// are the bytes they were.
func nestedLogicalLocations(f matcher.Finding) []sarifLogicalLocation {
	if len(f.Package.Locations) == 0 || len(f.Package.Locations[0].EntryPath) == 0 {
		return nil
	}
	l := f.Package.Locations[0]
	return []sarifLogicalLocation{{Name: l.EntryPath[len(l.EntryPath)-1], FullyQualifiedName: l.EntrySpelling()}}
}

// separateStillShared is separateInstalls for one further property of an
// install, values. Two results that still share a rule and a fingerprint
// after the steps before it, and so one version and one location path, are
// two installs when that property differs. Each of those that has the
// property is rehashed with it; a result without it keeps the fingerprint it
// had, and so does every result whose fingerprint no result with another
// value shares. It is called for three properties, in this order:
//
//   - the nesting levels (D201, revised 2026-12-15): an entry named
//     "a.jar!b.jar" and b.jar inside a nested a.jar.
//   - the architecture (review 2026-12-23): libssl3 3.0.1 for amd64 and for
//     i386, both read from var/lib/dpkg/status. With one of them waived, an
//     active result and a suppressed one shared a fingerprint, E13's defect
//     with the architecture in the version's place.
//   - the purl, for what the architecture does not tell apart.
//
// None is part of installIdentity: that would change the fingerprint of every
// result separateInstalls rehashes, two versions of one library in two nested
// jars among them, where nothing collided.
//
// instances and values are parallel to results, as separateInstalls reads them.
func separateStillShared(results []sarifResult, instances, values []string) {
	type key struct{ rule, fp string }
	distinct := map[key]map[string]bool{}
	for i, inst := range instances {
		if inst == "" {
			continue
		}
		k := key{results[i].RuleID, results[i].PartialFingerprints[fingerprintKey]}
		if distinct[k] == nil {
			distinct[k] = map[string]bool{}
		}
		distinct[k][values[i]] = true
	}
	for i, inst := range instances {
		if inst == "" || values[i] == "" {
			continue
		}
		base := results[i].PartialFingerprints[fingerprintKey]
		if len(distinct[key{results[i].RuleID, base}]) > 1 {
			results[i].PartialFingerprints[fingerprintKey] = hash(base, values[i])
		}
	}
}

// addPrimaryLocationLineHash carries assay's fingerprint under the one key
// GitHub code scanning matches alerts by (QA 2026-12-03 J3). GitHub ignores
// every other partialFingerprints key; its upload action computes
// primaryLocationLineHash itself only for a location it can open in the
// checkout, and an image's /var/lib/dpkg/status, an SBOM's components and a
// directory scanned below the checkout root are none of those, so those
// alerts had no identity GitHub reads. The action keeps a value that is
// already present (it logs a warning when its own hash of a checkout file
// differs), so the value is the same for a result wherever it was scanned.
func addPrimaryLocationLineHash(results []sarifResult) {
	for i := range results {
		results[i].PartialFingerprints[primaryLocationLineHashKey] = results[i].PartialFingerprints[fingerprintKey]
	}
}

// markUnsuppressed gives every unsuppressed result an empty suppressions
// array in a run where any result carries one (QA 2026-12-03 L7). SARIF 2.1.0
// section 3.27.23 has the property null on every result of a run or an array
// on every one; a run with one waived finding had it on that result alone.
func markUnsuppressed(results []sarifResult) {
	recorded := false
	for _, r := range results {
		if r.Suppressions != nil {
			recorded = true
			break
		}
	}
	if !recorded {
		return
	}
	for i := range results {
		if results[i].Suppressions == nil {
			results[i].Suppressions = &[]sarifSuppression{}
		}
	}
}

// The SARIF subset this renderer writes. A hand-rolled struct rather than a
// dependency: the format is large, this uses a corner of it, and D-whatever's
// two-direct-dependency rule is not worth spending on a JSON shape.
type sarifDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version,omitempty"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             *sarifHelp     `json:"help,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID  string    `json:"ruleId"`
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
	// Suppressions is SARIF's own mechanism for a finding a user has waived
	// (the VEX/ignore feature), so a suppressed finding stays in the SARIF --
	// visible, with its justification -- instead of vanishing. It does not
	// make GitHub dismiss the alert: code scanning does not document reading
	// it, and a waived result shows as an open alert (QA 2026-12-03 L8;
	// docs/integrations.md says how to upload only the active results).
	//
	// A pointer, so that "absent" and "an empty array" are two values: SARIF
	// 2.1.0 section 3.27.23 has every result of a run carry the property or
	// none of them, and an empty array is how a result says "not
	// suppressed" in a run that records suppressions (markUnsuppressed).
	// Absent on every result of a run with no suppressed finding, as before.
	Suppressions *[]sarifSuppression `json:"suppressions,omitempty"`
	// Omitted for a result about a target that has no safe file URI
	// (NoFileLocation): a location that names nothing is left out, not
	// written as an empty list.
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

// sarifSuppression is one entry of a result's suppressions array. Kind
// "external" is SARIF's value for "suppressed outside the tool" — a user's
// .assay.yaml, not the scanner's own judgment; the justification is the
// reason the ignore rule gave.
type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
	// LogicalLocations names the archive entry inside the artifact for a
	// package read from a nested archive (nestedLogicalLocations); absent on
	// every other location.
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

// sarifLogicalLocation is SARIF 2.1.0's logicalLocation object (section
// 3.33), with the two properties this renderer sets.
type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
	// Properties is the natural SARIF-native home for a run-level fact that
	// is not itself a result or a rule (D87): the spec's own propertyBag,
	// already used at the rule level by findingRule/notEvaluatedRule above,
	// applies equally at invocation level. nil (omitted) when there is
	// nothing to say — see EOLStatus.Properties' own doc comment.
	Properties                 map[string]any      `json:"properties,omitempty"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

// securitySeverity is the score GitHub code scanning bands a finding by, held
// inside the finding's own band. GitHub reads above 8.9 as critical, and a
// CVSS v2 High reaches 10.0 (D156): written as it stands, a finding assay
// bands high showed as critical there. Only High can exceed its band's top
// today -- v2's Medium and Low end at 6.9 and 3.9 like every other scorer's
// -- so High is the one ceiling applied.
func securitySeverity(band severity.Band, score float64) float64 {
	if band == severity.High && score > 8.9 {
		return 8.9
	}
	return score
}

type catalogSkip struct {
	kind, level, text string
}

// catalogSkips is D158's one entry per nonzero cataloger counter, worded as
// the table words them.
func catalogSkips(cat cyclonedx.Stats, cov Coverage) []catalogSkip {
	var out []catalogSkip
	if cat.SkippedNoVersion > 0 {
		text := fmt.Sprintf("%d package(s) with no version to compare were not evaluated", cat.SkippedNoVersion)
		// D196: the archives among them are named, as the table names them.
		if lines := UnidentifiedArchiveLines(sortedUnidentified(cov.UnidentifiedArchives)); len(lines) > 0 {
			text += ". " + strings.Join(lines, "\n")
		}
		out = append(out, catalogSkip{"no-version", "warning", text})
	}
	if cat.SkippedNoPURL > 0 {
		out = append(out, catalogSkip{"no-purl", "warning",
			fmt.Sprintf("%d component(s) without a usable purl were not evaluated", cat.SkippedNoPURL)})
	}
	if cat.SkippedUnsupportedEcosystem > 0 {
		out = append(out, catalogSkip{"unsupported-ecosystem", "note",
			fmt.Sprintf("%d package(s) in an unsupported ecosystem were not evaluated", cat.SkippedUnsupportedEcosystem)})
	}
	return out
}

// summaryLevelOf is summaryLevel, and "error" for the directory scan Summary
// takes for an empty one (Coverage.NothingRead).
func summaryLevelOf(sum Summary, cov Coverage) string {
	if cov.NothingRead {
		return "error"
	}
	return summaryLevel(sum)
}

// groupRule is findingRule for the findings sharing a rule id: the worst one's
// rule, with what the others add to it.
func groupRule(id string, fs []matcher.Finding) sarifRule {
	worst := fs[0]
	for _, f := range fs[1:] {
		// An unrated finding replaces nothing but another one.
		if worst.Severity == severity.Unknown || f.Severity != severity.Unknown &&
			securitySeverity(f.Severity, f.Score) > securitySeverity(worst.Severity, worst.Score) {
			worst = f
		}
	}
	r := findingRule(id, worst)
	if len(fs) == 1 {
		return r
	}
	var purls, helps []string
	for _, f := range fs {
		if p := f.Package.PURL; p != "" && !slices.Contains(purls, p) {
			purls = append(purls, p)
		}
		if h := helpText(f); !slices.Contains(helps, h) {
			helps = append(helps, h)
		}
		if f.Unfixable() {
			r.Properties["unfixable"] = true
			r.Properties["fixState"] = f.FixState().String()
		}
		one := findingRule(id, f).Properties
		for _, k := range []string{"kev", "kevDateAdded", "kevRansomware"} {
			if v, ok := one[k]; ok {
				r.Properties[k] = v
			}
		}
		if v, ok := f.MaxEPSS(); ok {
			if have, ok := r.Properties["epss"].(float64); !ok || v > have {
				r.Properties["epss"] = v
			}
		}
	}
	if len(purls) > 0 {
		sort.Strings(purls)
		r.Properties["purls"] = purls
	}
	sort.Strings(helps)
	help := strings.Join(helps, "\n")
	r.Help = &sarifHelp{Text: help, Markdown: "```\n" + help + "```\n"}
	return r
}

// noTargetLocationNote is the notification a run carries when its results
// about the whole target have no location (QA 2026-12-08). A reader of the
// SARIF file alone sees results that point nowhere; this says it is on
// purpose, and why. scancmd prints the same on stderr.
//
// It names no one cause: a name ending in a dot or a space, an alternate data
// stream and a volume with no drive letter all end here, and the renderer is
// not told which. It makes no claim about what a consumer does with a result
// that has no location either. GitHub documents `locations[]` as required and
// nobody has uploaded such a file to find out.
const noTargetLocationNote = "The results about the scanned target as a whole carry no location: no file URI for the target " +
	"opens, in every reader, the file that was scanned, and a location that could open another file is not written. " +
	"This happens on Windows, for a path that readers resolve differently (a name ending in a dot or a space, " +
	"an alternate data stream, a volume with no drive letter). " +
	"A consumer that requires a location may not show these results; the same statements are in this run's notifications."

// SARIFHasTargetResults reports whether a SARIF run for this scan carries a
// result about the scanned target as a whole: a catalog skip, a frozen key,
// the inventory scope or the assessment scope. scancmd asks before it warns
// that such results have no location; a run with none of them has nothing to
// warn about.
func SARIFHasTargetResults(cat cyclonedx.Stats, cov Coverage) bool {
	return len(catalogSkips(cat, cov)) > 0 || len(frozenCoverage(cov)) > 0 || inventoryScopeResult(cov) || len(cov.AssessmentScope()) > 0
}

// inventoryScopeResult reports whether the run carries the D141 result.
func inventoryScopeResult(cov Coverage) bool {
	return cov.InventoryScope != nil && cov.InventoryScope.ApplicationPackages != ScopeRead
}
