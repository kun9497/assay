// Package report renders findings. Output is deterministic and diffable, which
// is design goal #3 — a scanner whose output churns cannot be used in CI.
package report

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/dirscan"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/severity"
)

// Summary is what the report concluded. It is returned rather than kept private
// because the renderer is the only place that knows how much of the scan
// actually ran, and the exit code is the part CI reads — a verdict printed in
// prose that the process contradicts with a 0 is not a verdict.
type Summary struct {
	Components       int `json:"components"`
	Evaluated        int `json:"evaluated"`
	NotEvaluated     int `json:"notEvaluated"`
	IncompleteChecks int `json:"incompleteChecks"`
	// TargetIncomplete is how much of the incompleteness above belongs to the
	// scanned artifact rather than to the vulnerability data (D36) — an
	// installed version that will not parse, not an advisory whose bound will
	// not. Counted across BOTH kinds above, so it is a subtotal of neither.
	// Since D109 it also counts every UnreadManifests entry, which is in
	// neither of the two above either: an unread manifest yields no package to
	// count as not evaluated.
	//
	// Populated whether or not it is zero, for the reason UnknownSeverity is:
	// `--fail-on-incomplete=target` reads it directly, and a count that only
	// appears when non-zero is not one a caller can rely on.
	TargetIncomplete int `json:"targetIncomplete"`
	// UnreadManifests is how many manifests a directory scan found and could
	// not read (D109) - the length of the JSON document's unread[] array, and
	// already included in TargetIncomplete above. Populated whether or not it
	// is zero, like TargetIncomplete, and counted apart from NotEvaluated: an
	// unread file produced no component to be evaluated or not.
	UnreadManifests int `json:"unreadManifests"`
	Findings        int `json:"findings"`
	// Suppressed is the number of findings a user ignore rule waived
	// (matcher.Result.Suppressed). Populated whether or not it is zero, like
	// the counts around it, and NEVER folded into Findings: a waived finding
	// is counted apart and shown with its reason, never hidden — a suppressed
	// count of zero and an absent one must not look alike.
	Suppressed int `json:"suppressed"`
	// NotApplicable (schema 30, D181) is the number of matches set aside
	// because the record does not apply to the package's platform
	// (matcher.Result.NotApplicable). Always present, like Suppressed.
	NotApplicable int `json:"notApplicable"`
	// UnknownSeverity is the number of findings whose severity could not be
	// rated — no vector scored (D17). It is populated whether or not it is
	// zero, because a --fail-on-unknown gate reads it directly and a count
	// that only appears when non-zero is not one a caller can rely on.
	UnknownSeverity int `json:"unknownSeverity"`
	// Unfixable is the number of findings no source named a version to upgrade
	// to (D48). Populated whether or not it is zero, for the same reason
	// UnknownSeverity is: `--fail-on-unfixable` reads it directly.
	//
	// It is a subtotal of Findings and overlaps every other count on this
	// struct freely -- an unfixable finding can also be unrated. Red Hat's
	// CSAF VEX feed is where most of these come from: 1,278,384 of the
	// affected entries it publishes say a package is affected at every version
	// and there is nothing to move to.
	Unfixable int `json:"unfixable"`
	// WontFix is the subset of Unfixable whose vendor has said it will stay
	// that way (D52) — findings where waiting is not a strategy. Populated
	// whether or not it is zero, for the same reason Unfixable is:
	// `--fail-on-unfixable=wont-fix` reads it directly.
	//
	// Only Red Hat's CSAF VEX feed distinguishes these today, so this is zero
	// on a target with no RHEL packages. It runs 3-12% of Unfixable on the RHEL
	// images measured: 11 of 416 on ubi9:9.3, 59 of 505 on ubi8:8.9.
	WontFix int `json:"wontFix"`
	// Undetermined is the subset of Unfixable in the state Debian's tracker
	// calls undetermined (D188, schema 34): the distribution has recorded
	// the package against the CVE and not said whether it is affected. Such
	// a finding is reported and does not trip `--fail-on <band>`.
	Undetermined int `json:"undetermined"`
	// KnownExploited is the number of findings CISA's Known Exploited
	// Vulnerabilities catalog lists (D86) — a fact independent of severity
	// band and independent of Unfixable/WontFix above, so it overlaps both
	// freely rather than subtracting from either. Populated whether or not
	// it is zero, for the same reason Unfixable is: `--fail-on-kev` reads it
	// directly, and a count that only appears when non-zero is not one a
	// caller can rely on.
	KnownExploited int `json:"knownExploited"`
	// FrozenKeys is how many of the inventory's ecosystem keys the database
	// holds only as data carried forward (D111) — the coverage records whose
	// state is frozen. A count of keys, not of findings: the case D111 exists
	// for is a frozen key with no finding under it. Populated whether or not
	// it is zero, so a policy can read `.summary.frozenKeys > 0` without first
	// asking whether the key exists.
	FrozenKeys int `json:"frozenKeys"`
}

// Trustworthy reports whether the run produced a result worth acting on. A scan
// that evaluated nothing carries no information about the target, and D11
// reserves exit 2 for exactly that — a result that cannot be trusted, as
// distinct from a clean one. An empty document is vacuously fine.
func (s Summary) Trustworthy() bool {
	return s.Components == 0 || s.Evaluated > 0
}

// colorize, when true, turns on D107's ANSI severity colors. Default false
// (every pre-existing caller and test in this package passes false, or wrote
// no argument at all before this parameter existed and has since been
// updated to say so explicitly) reproduces today's byte-identical output —
// the policy decision of WHEN true is allowed to reach here (a real
// terminal, and NO_COLOR unset) lives in cmd/assay, the layer that owns the
// real stdout (D107's own split of "would the terminal take colors" from
// "does policy allow them"). This renderer only ever asks "should I", never
// "am I allowed to".
//
// unread is the directory scan's Manifests.Unread, nil for any other target
// (D109); its Failed entries are listed beneath everything else as
// "not read: <path> (<reason>)" - the same words stderr prints, so a reader
// grepping either stream finds the same line.
//
// cov is D111's per-key coverage: a block under the summary line, and the
// '@' footnote for every frozen key whether or not a row carries the marker.
func Table(w io.Writer, res matcher.Result, cat cyclonedx.Stats, unread []dirscan.Unread, eol EOLStatus, cov Coverage, colorize bool) (Summary, error) {
	return TableGated(w, res, cat, unread, eol, cov, colorize, nil)
}

// TableGated is Table for a run that has --fail-on options: gates reports
// whether one of them counts a finding, and such a finding always has a row
// of its own (tableRows). nil says none does.
func TableGated(w io.Writer, res matcher.Result, cat cyclonedx.Stats, unread []dirscan.Unread, eol EOLStatus, cov Coverage, colorize bool, gates func(matcher.Finding) bool) (Summary, error) {
	// Every write below goes through one writer that remembers the first
	// failure, and the function returns it at the end. The headline, the
	// summary line, the footnotes and the Suppressed and Not-evaluated blocks
	// are written with fmt.Fprint*, whose return value nobody reads; only the
	// findings table itself checked its write. So with stdout closed, full or
	// read-only, a table WITH findings exited 2 and said "write report", while
	// a clean scan, an empty document or an all-waived scan wrote nothing,
	// returned nil, and exited 0 -- a report that never reached the pipe or
	// the file, with no reportSha256 to prove it, read as a pass (QA
	// 2026-11-02, reproduced on main 2026-11-04). The json and sarif
	// renderers already failed loudly; the table was the one renderer whose
	// missing output was silent, and it is the default one.
	sw := &stickyWriter{w: w}
	w = sw
	// Everything printed below is the target's own text -- names, versions,
	// paths, a waiver's reason -- so it is printed from a copy with terminal
	// control characters spelled out (Text). The Summary returned at the
	// end is computed from that copy too: it holds counts, not strings.
	res, unread, eol = terminalSafe(res), terminalSafe(unread), terminalSafe(eol)
	// D87: one line, only when the target's distro release is actually EOL
	// — Line() itself returns ok=false for both "nothing to say" (Known is
	// false) and "current release" (Known but not EOL), so this is the only
	// gate this renderer needs.
	if line, ok := eol.Line(); ok {
		fmt.Fprintln(w, line)
		fmt.Fprintln(w)
	}

	sum := Summarize(res, cat, unread, cov)
	evaluated := sum.Evaluated
	notEvaluated := sum.NotEvaluated
	incompleteChecks := sum.IncompleteChecks
	unknownSeverity := sum.UnknownSeverity

	switch {
	case len(res.Findings) > 0:
		// tabwriter writes into an intermediate buffer, not w directly, so
		// colorizeSeverityColumn below can inject ANSI codes AFTER every
		// column's width is already fixed. tabwriter counts characters to decide
		// padding (the same reason a Korean title cannot sit in the ADVISORY
		// cell, per enrichmentMarker's own comment below) — an escape
		// sequence written into a cell BEFORE Flush would inflate that cell's
		// counted width by invisible characters and misalign every column after
		// it, differently per row depending on which band's code is longer.
		// Coloring only the fully-padded text sidesteps that: the bytes we
		// add are appended within a row's own line, after the tab stops for
		// every column on that line have already been decided, so they
		// cannot move where any column starts.
		var tbl bytes.Buffer
		tw := tabwriter.NewWriter(&tbl, 0, 0, 2, ' ', 0)
		// FIXED IN sits beside VERSION: the two are read as a pair, what is
		// installed and what to move to. It was the last column until
		// 2026-12-09, after ALIASES, whose width is the longest alias list
		// in the scan: one finding with many aliases pushed every fix off
		// the right edge of the terminal, away from the version it answers.
		// ALIASES is last for the same reason, so the one column with no
		// bound on its width has nothing to its right to push.
		fmt.Fprintln(tw, "PACKAGE\tVERSION\tFIXED IN\tECOSYSTEM\tADVISORY\tSEVERITY\tALIASES")
		rows := tableRows(res.Findings, gates)
		// bands is one entry per row, in the same order rows is ranged
		// over below, so colorizeSeverityColumn can pair line i+1
		// (line 0 is the header) with bands[i] without re-parsing the
		// SEVERITY cell's text back into a band.
		bands := make([]severity.Band, 0, len(rows))
		// disagreement tracks whether any row got the marker, so the footnote
		// that explains it is printed at most once and only when it applies —
		// a footnote nobody's row earned is worse than no footnote.
		disagreement := false
		// enrichedBy is the same idea for the enrichment marker, except the
		// footnote has to NAME the authority rather than just explain a glyph:
		// unattributed Korean prose in the report is prose a reader cannot
		// weigh. A slice, not a set keyed by map — a map's iteration order
		// would reach the stream, and design goal #3 is output that does not
		// churn between runs.
		var enrichedBy []string
		// noFix is the same idea again, one entry per FIXED IN cell a row
		// earned, so the three no-fix footnotes each appear at most once and
		// only when something on the table needs them (D52).
		//
		// The D108 '~' and D110 '@' footnotes are not collected here: a
		// suppressed row can earn either marker too, and the '@' footnote is
		// owed to every frozen key in the coverage whether or not any row
		// earned it (D111), so both are printed after this switch.
		noFix := map[advisory.FixState]bool{}
		// repeats counts rows identical to one already written: one package
		// and advisory at two locations is two findings, and the table,
		// which prints no locations (D162), showed them as two rows nothing
		// told apart (Codex review of 78af9b56, N-OUT-3). The columns stay;
		// a line below says so and where the locations are.
		written := map[string]bool{}
		repeats := 0
		// folded and foldedLines count the findings printed as one line per
		// source package (tableRows) and those lines.
		folded, foldedLines := 0, 0
		for _, fs := range rows {
			if len(fs) > 1 {
				row, band := foldedRow(fs)
				for _, f := range fs {
					disagreement = disagreement || sourcesDisagree(f.Ratings)
					enrichedBy = addEnrichers(enrichedBy, f)
				}
				noFix[fs[0].FixState()] = true
				folded += len(fs)
				foldedLines++
				io.WriteString(tw, row)
				bands = append(bands, band)
				continue
			}
			f := fs[0]
			fixed := f.FixToUpgradeTo()
			if fixed == "" {
				// D48. "-" and "none" are different facts and the column has
				// to keep them apart. "-" means the record that set this
				// finding's severity carried no fix while another source may
				// have; "none" means NO source did, so there is nothing to
				// upgrade to and the reader's only options are mitigation or
				// removal. Printing "-" for both is what made Red Hat's
				// will-not-fix records indistinguishable from a gap in the
				// data.
				fixed = "-"
				if f.Unfixable() {
					// D52 splits this cell three ways. "no fix yet" and
					// "won't fix" are different instructions, not different
					// wordings: one is a reason to watch the advisory, the
					// other says watching will never pay off.
					state := f.FixState()
					fixed = noFixCells[state]
					noFix[state] = true
				}
			}
			// Other identifiers are printed because dedup keeps only one record
			// per vulnerability, and the one that wins is whichever the index
			// returned first. Without this, a CVE that assay matched correctly
			// is absent from the output whenever the GHSA record won, and
			// `assay scan … | grep CVE-…` finds nothing.
			aliases := strings.Join(otherIDs(f), ",")
			if aliases == "" {
				aliases = "-"
			}
			// When the advisory was written against a different package than
			// the one installed — the source package (D8) — the report has to
			// say so. "libssl3 is vulnerable to CVE-x" is unverifiable when the
			// advisory that says so names openssl; the reader looks it up, sees
			// no mention of libssl3, and cannot tell a real finding from a bug.
			name := f.Package.Name
			if f.MatchedName != "" && f.MatchedName != f.Package.Name {
				name = f.Package.Name + " (" + f.MatchedName + ")"
			}
			sev := formatSeverity(f.Severity, f.Score)
			// One row, one SEVERITY cell (D25): the table is the scannable
			// view and a row that grows with source count stops being
			// scannable. When the sources behind it do not all agree, the
			// cell earns a marker rather than silently presenting the
			// highest band as if it were the only opinion; --explain carries
			// the full breakdown (D10).
			if sourcesDisagree(f.Ratings) {
				sev += " " + disagreementMarker
				disagreement = true
			}
			// Enrichment is marked on the ADVISORY cell, never on SEVERITY:
			// the prose says nothing about how bad this is (D3 — it carries no
			// band at all, and D17 forbids inventing one), and a second glyph
			// in the severity cell would read as a second opinion about the
			// band. The advisory ID is also what a reader hands to --explain,
			// which is where the text itself lives.
			//
			// A marker and a footnote, not the title: Korean is double-width in
			// a fixed-width terminal and tabwriter counts characters, so a title in
			// a cell misaligns every column after it — and the misalignment is
			// invisible to the code that produced it.
			advisoryID := f.Advisory.ID
			if len(f.Enrichment) > 0 {
				advisoryID += " " + enrichmentMarker
				enrichedBy = addEnrichers(enrichedBy, f)
			}
			row := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				name, f.Package.Version, fixed, ecosystemCell(f),
				advisoryID, sev, aliases)
			if written[row] {
				repeats++
			}
			written[row] = true
			io.WriteString(tw, row)
			bands = append(bands, f.Severity)
		}
		if err := tw.Flush(); err != nil {
			return Summary{}, err
		}
		out := tbl.String()
		if colorize {
			out = colorizeSeverityColumn(out, bands)
		}
		if _, err := io.WriteString(w, out); err != nil {
			return Summary{}, err
		}
		// Ranged over a fixed slice rather than the map, so two runs over one
		// result print the footnotes in the same order (design goal #3).
		for _, s := range noFixOrder {
			if noFix[s] {
				fmt.Fprintf(w, "%s = %s\n", noFixCells[s], noFixFootnotes[s])
			}
		}
		if slices.ContainsFunc(res.Findings, proFixUnsaid) {
			fmt.Fprintln(w, "For an Ubuntu package, FIXED IN speaks of the release without Ubuntu Pro: "+proFixStatement)
		}
		if foldedLines > 0 {
			fmt.Fprintln(w, foldFootnote(folded, foldedLines))
		}
		if disagreement {
			fmt.Fprintf(w, "%s sources disagree on severity; see --explain <id> for the detail\n", disagreementMarker)
		}
		if repeats > 0 {
			verb := "row repeats"
			if repeats != 1 {
				verb = "rows repeat"
			}
			// Worded as what is true of every repeat: the table prints the
			// rows alike. "The same package at more than one location" was
			// false for one deb listed at two architectures in an SBOM, and
			// "findings that differ only in what the table does not print"
			// was false for one package an SBOM lists twice, which differ
			// in nothing (final verification, 2026-12-14).
			fmt.Fprintf(w, "%d %s another row exactly: findings the table prints alike, which may differ in what it does not print, "+
				"such as location or architecture, or be one package listed twice; --explain <id> or --output json shows each\n", repeats, verb)
		}
		if len(enrichedBy) > 0 {
			// Sorted, so two runs over one result agree even though the order
			// findings contributed their sources in is incidental.
			sort.Strings(enrichedBy)
			fmt.Fprintf(w, "%s also described by %s; see --explain <id> for the text\n",
				enrichmentMarker, strings.Join(enrichedBy, ", "))
		}

	case cat.Components == 0:
		// Distinct from "nothing could be evaluated": there was nothing to
		// evaluate. Trustworthy() treats this as vacuously fine, and the
		// wording has to agree with the exit code.
		fmt.Fprintln(w, "The document contained no components.")

	case evaluated == 0:
		// Nothing was actually judged. "No known vulnerabilities found" would be
		// true and useless here — the same sentence a genuinely clean scan
		// prints, from a run that checked nothing. A reader who greps the first
		// line, or whose output is truncated, must not read this as safety.
		fmt.Fprintln(w, "No packages could be evaluated - this is NOT a clean result.")

	case incompleteChecks > 0 || notEvaluated > 0 || sum.UnreadManifests > 0:
		// Nothing found, but not every check ran. Saying "no known
		// vulnerabilities" would claim a completeness the run did not have.
		//
		// Both counts gate this, not incompleteChecks alone. Keyed on that
		// one, a scan where a single advisory could not be judged warned
		// loudly, while a scan where 15 of 17 packages were never checked
		// at all printed the clean sentence — the louder warning for the
		// smaller gap.
		//
		// notEvaluated, not the matcher's skip count: a component the
		// CATALOGER dropped never reaches the matcher, so keying on matcher
		// skips alone left the same hole open through the other door.
		//
		// This branch sits above the all-waived one below on purpose: an
		// incomplete scan is never "clean", waivers or not. But its opening
		// words then have to tell the truth about the waivers too -- "No
		// vulnerabilities found" over a Suppressed block that lists one was
		// the headline contradicting its own report (QA 2026-11-02 P3 #11).
		found := fmt.Sprintf("No vulnerabilities found in %d package(s)", evaluated)
		if len(res.Suppressed) > 0 {
			found = fmt.Sprintf("No unwaived vulnerabilities found in %d package(s) (%d suppressed)", evaluated, len(res.Suppressed))
		}
		switch {
		case incompleteChecks == 0 && notEvaluated == 0:
			// A path that could not be read holds packages nobody counted.
			fmt.Fprintf(w, "%s, but %d path(s) could not be read - this is NOT a clean result.\n", found, sum.UnreadManifests)
		case incompleteChecks > 0 && notEvaluated > 0:
			fmt.Fprintf(w,
				"%s, but %d package(s) were not checked and %d check(s) could not be completed - this is NOT a clean result.\n",
				found, notEvaluated, incompleteChecks)
		case notEvaluated > 0:
			fmt.Fprintf(w,
				"%s, but %d package(s) were not checked at all - this is NOT a clean result.\n",
				found, notEvaluated)
		default:
			fmt.Fprintf(w,
				"%s, but %d check(s) could not be completed - this is NOT a clean result.\n",
				found, incompleteChecks)
		}

	case len(res.Suppressed) > 0:
		// Every finding was waived and every check ran. The clean sentence
		// below is the one a scan that found nothing prints, and a reader who
		// reads only the headline must not take the one for the other (audit
		// P4).
		fmt.Fprintf(w, "No unwaived vulnerabilities found in %d package(s): %d finding(s) suppressed, listed below.\n",
			evaluated, len(res.Suppressed))

	default:
		fmt.Fprintf(w, "No known vulnerabilities found in %d package(s).\n", evaluated)
	}

	// The two ecosystem-cell footnotes, printed after the switch rather than
	// inside the findings branch: right under the table when there is one,
	// which is where they always were, and under the headline when there is
	// not. That second case is D111's. A frozen key with no finding under it
	// used to print "No known vulnerabilities found" and nothing else — a
	// clean scan on current data, as far as any reader could tell.
	if keys := crossMappedKeys(res); len(keys) > 0 {
		// Names the SLE key(s) so the reader knows the fixed version is the
		// SLE (often LTSS-channel) build that openSUSE Leap shares the
		// codestream with (D108), not one necessarily in the free Leap repos.
		fmt.Fprintf(w, "%s matched via the SLE codestream it is built from (%s); the fixed version is the SLE (LTSS-channel) build — see --explain <id>\n",
			crossMapMarker, strings.Join(keys, ", "))
	}
	// One line per frozen key, because each carries its own date: one line
	// listing several keys would have to pick a date or drop them, and the
	// date is the disclosure (D12). Sorted, so the order never depends on map
	// iteration (design goal #3).
	frozen := frozenFootnotes(res, cov)
	for _, key := range slices.Sorted(maps.Keys(frozen)) {
		fmt.Fprintf(w, "%s %s\n", frozenMarker, frozenSentence(key, frozen[key]))
	}

	// D171. A finding that bundles several CVEs stays in the table when a
	// waiver exonerates some of them, and its row cannot say which: one line
	// per waived CVE, so the reader sees what the waiver did and that the
	// finding is reported for what is left. In finding order, which is
	// already deterministic.
	for _, f := range res.Findings {
		for _, wv := range f.Waived {
			fmt.Fprintf(w, "waived: %s on %s (%s), by %s: %s; still reported for the other CVEs it bundles\n",
				wv.CVE, f.Advisory.ID, f.Package.Name, wv.Source, wv.Reason)
		}
	}

	// The summary keeps a partial scan from reading as a clean one, so its
	// parts must add up: every component the document contained is either
	// evaluated or not, and no package is counted in both.
	//
	// The unknown-severity count is appended unconditionally (D17): printed
	// even at zero, because a count that only shows up when non-zero is one
	// readers learn to stop checking for.
	// The no-fix count is appended unconditionally for the same reason the
	// unknown-severity one is (D17, D48): a count that only shows up when
	// non-zero is one readers learn to stop checking for, and this one gates
	// an exit code.
	//
	// knownExploited rides inside the same parens as WontFix, but — unlike
	// every other count on this line — only when it is non-zero (D86). Most
	// scans have zero KEV hits, and the other counts earn their permanent
	// place because each one gates an exit code on its own (--fail-on-unknown,
	// --fail-on-unfixable); --fail-on-kev is that same kind of gate, but
	// printing "0 known-exploited" on every clean scan is exactly the noise
	// D48's WontFix column avoided by living inside Unfixable's parenthetical
	// rather than getting one of its own -- this goes a step further because,
	// unlike WontFix, it is usually true on every finding-free line as well.
	noFixParen := fmt.Sprintf("%d will not be fixed", sum.WontFix)
	if sum.Undetermined > 0 {
		// D188, shown only when there is one, as known-exploited is: only a
		// Debian target can have any.
		noFixParen += fmt.Sprintf(", %d undetermined", sum.Undetermined)
	}
	if sum.KnownExploited > 0 {
		noFixParen += fmt.Sprintf(", %d known-exploited", sum.KnownExploited)
	}
	suppressedParen := ""
	if len(res.Suppressed) > 0 {
		suppressedParen = fmt.Sprintf(", %d suppressed", len(res.Suppressed))
	}
	// D109, on the suppressed count's own pattern: shown only when non-zero,
	// because only a directory scan can have one at all and "0 manifest(s)
	// not read" on every image scan would name a thing that cannot happen
	// there. The JSON's summary.unreadManifests is the always-present form.
	unreadParen := ""
	if sum.UnreadManifests > 0 {
		// "path(s)", not "manifest(s)": since the 2026-11-02 P4 fixes an
		// image path the walk could not resolve is counted here too.
		unreadParen = fmt.Sprintf(", %d path(s) not read", sum.UnreadManifests)
	}
	// D107: the one number on this line a reader's eye should land on first.
	// Bold only, not banded by severity — this count mixes every band
	// together, so no single band's color would be honest here — and only
	// when non-zero: a bold "0 finding(s)" on a clean scan would draw the eye
	// to the one line that most needs to read as unremarkable.
	findingsText := fmt.Sprintf("%d finding(s)", len(res.Findings))
	if len(res.Findings) > 0 {
		findingsText = wrapSGR(ansiBold, findingsText, colorize)
	}
	fmt.Fprintf(w, "\n%d component(s) seen, %d evaluated, %s, %d not evaluated, "+
		"%d unknown severity, %d with no fix available (%s)%s%s\n",
		cat.Components, evaluated, findingsText, notEvaluated, unknownSeverity,
		sum.Unfixable, noFixParen, suppressedParen, unreadParen)
	// The finding count just printed, split by band. Its own line, because
	// the summary line is already long and no exit code reads this split.
	if line := severityBreakdown(res.Findings, colorize); line != "" {
		fmt.Fprintln(w, line)
	}
	// D111, under the counts it qualifies. Never colored: the
	// lines are the same bytes on a terminal and in a pipe, so a CI log and a
	// grep agree on them.
	for _, line := range coverageLines(cov.Keys) {
		fmt.Fprintln(w, line)
	}
	// D180 rule 5. The summary above ends "0 not evaluated" on an image
	// whose application is a set of jars, because nothing reads a jar and
	// so nothing was there to fail to evaluate. The scope note says so on
	// stderr; a log that keeps only stdout had no line for it. Printed when
	// the image holds one, never colored, and no counter or exit code
	// reads it.
	// D197: a fix the table shows that is not known to end its finding.
	// One line with the count, never colored; --explain says which record.
	if n := countFixUnverified(res.Findings); n > 0 {
		fmt.Fprintf(w, "%d finding(s) name a fix that another record of the same vulnerability, or another range of the same record, still reports at that version: "+
			"upgrading to it may not clear them (JSON `fixUnverified` marks each)\n", n)
	}
	if line := unreadArchivesLine(cov.InventoryScope); line != "" {
		fmt.Fprintln(w, line)
	}
	// D196: which ones, for an image, a directory or a jar alike.
	for _, line := range UnidentifiedArchiveLines(sortedUnidentified(cov.UnidentifiedArchives)) {
		fmt.Fprintln(w, line)
	}
	// D191, for the same reason: a runtime nothing judged is not a clean
	// result. The path and version are the image's own text.
	if line := UnpackagedRuntimesLine(cov.InventoryScope); line != "" {
		fmt.Fprintln(w, "not checked: "+Text(line))
	}

	// Suppressed findings are shown, never dropped (matcher.Result.Suppressed's
	// own reasoning): a distinct block naming each waived finding and the
	// reason its rule gave, so a reader sees exactly what was waived and why.
	//
	// D104: the header used to read "waived by .assay.yaml" — true when
	// .assay.yaml was the only waiver mechanism, wrong once an OpenVEX
	// document (--vex) can suppress a finding too. Rather than guess at a
	// file to name (a scan can carry one ignore file AND several --vex
	// documents at once), the header stays generic and each line names its
	// own source — the honest form, since provenance is a per-suppression
	// fact, not a per-scan one.
	if len(res.Suppressed) > 0 {
		// D107: the header is dimmed, the per-finding lines under it are not
		// — a suppression's reason is exactly the thing a reader is meant to
		// read carefully, and dimming it alongside the header would work
		// against that.
		header := fmt.Sprintf("Suppressed (%d), not counted toward the verdict:", len(res.Suppressed))
		fmt.Fprintf(w, "\n%s\n", wrapSGR(ansiDim, header, colorize))
		for _, s := range res.Suppressed {
			src := suppressionSource(s)
			// The ecosystem cell the active row would have had, markers and
			// all: a waived finding still matched under a frozen or
			// cross-mapped key, and the waiver was granted against that data.
			fmt.Fprintf(w, "  %s  %s  %s  (%s: %s)\n",
				s.Finding.Package.Name, ecosystemCell(s.Finding), s.Finding.Advisory.ID, src, s.Reason)
		}
	}

	// D181: matches the record's own author limits to another platform.
	// Shown for the reason a suppression is: a CVE another scanner reports
	// and this one says nothing about cannot be checked. The reason names
	// both platforms, so the line is left plain under a dimmed header.
	if len(res.NotApplicable) > 0 {
		header := fmt.Sprintf("Not applicable (%d), not counted toward the verdict:", len(res.NotApplicable))
		fmt.Fprintf(w, "\n%s\n", wrapSGR(ansiDim, header, colorize))
		for _, na := range res.NotApplicable {
			fmt.Fprintf(w, "  %s  %s  %s  (%s: %s)\n",
				na.Finding.Package.Name, na.Finding.Package.Version, na.Finding.Advisory.ID, na.Cause, na.Reason)
		}
	}

	// Gated on both counts. Keying only on notEvaluated hid every
	// advisory-scoped skip whenever the rest of the document was fully
	// evaluated — reintroducing, one advisory at a time, the silence this
	// block exists to break.
	if notEvaluated > 0 || incompleteChecks > 0 {
		// D107: the header and the three aggregate counts below are dimmed —
		// they are a caveat about coverage, not a finding. The per-package
		// lines under res.Skipped are left plain, on the Suppressed block's
		// own reasoning just above: each one names a reason a reader has to
		// actually read, and dimming it alongside the header would work
		// against that.
		fmt.Fprintln(w, "\n"+wrapSGR(ansiDim, "Not evaluated:", colorize))
		if cat.SkippedUnsupportedEcosystem > 0 {
			fmt.Fprintln(w, wrapSGR(ansiDim, fmt.Sprintf(
				"  %d package(s) in an unsupported ecosystem", cat.SkippedUnsupportedEcosystem), colorize))
		}
		if cat.SkippedNoPURL > 0 {
			fmt.Fprintln(w, wrapSGR(ansiDim, fmt.Sprintf(
				"  %d component(s) without a usable purl", cat.SkippedNoPURL), colorize))
		}
		if cat.SkippedNoVersion > 0 {
			fmt.Fprintln(w, wrapSGR(ansiDim, fmt.Sprintf(
				"  %d package(s) with no version to compare", cat.SkippedNoVersion), colorize))
		}
		for _, s := range res.Skipped {
			if s.AdvisoryID != "" {
				fmt.Fprintf(w, "  %s %s (%s): %s\n",
					s.Package.Name, s.Package.Version, s.AdvisoryID, s.Reason)
				continue
			}
			fmt.Fprintf(w, "  %s %s: %s\n", s.Package.Name, s.Package.Version, s.Reason)
		}
	}

	// D109: every manifest the scan found and could not read, named with its
	// reason, beneath everything else. Stderr already printed these lines, but
	// a reader of stdout alone - a CI log that captured only it, a file the
	// report was redirected into - would otherwise see a scan that could not
	// read half its manifests exactly as it sees a clean one. Plain, never
	// colored: each line is an action the reader has to take.
	if recs := unreadRecords(unread); len(recs) > 0 {
		fmt.Fprintln(w)
		for _, u := range recs {
			fmt.Fprintf(w, "not read: %s (%s)\n", u.Path, u.Reason)
		}
	}
	// Summary{} rather than sum, on the explicit checks' own pattern above: a
	// summary of a report nobody received must not drive a verdict.
	if sw.err != nil {
		return Summary{}, sw.err
	}
	return sum, nil
}

// addEnrichers adds to by the authorities that wrote about f, each once.
func addEnrichers(by []string, f matcher.Finding) []string {
	for _, e := range f.Enrichment {
		if e.Source != "" && !slices.Contains(by, e.Source) {
			by = append(by, e.Source)
		}
	}
	return by
}

// stickyWriter forwards writes to w until one fails, then keeps that error
// and refuses the rest. Table writes its lines with fmt.Fprint*, which
// discards the writer's error, so this is how the function learns that the
// report did not arrive -- and once a write has failed there is nothing to
// gain from pushing the remaining lines at a stream that is closed or full.
type stickyWriter struct {
	w   io.Writer
	err error
}

func (s *stickyWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

// Summarize computes exactly the counts Table's own summary line prints,
// pulled out so a second renderer (JSON) — and scancmd's exit-code verdict
// under --explain, which runs neither Table nor JSON — derive them the same
// way Table does rather than re-deriving them and risking the two silently
// disagreeing. That is the identical two-computations-of-one-fact hazard
// verdict() already avoids by reading Summary.UnknownSeverity directly
// instead of re-deriving it from res.Findings; this is the same fix one
// level up, so Table, JSON, and --explain's own exit code cannot drift apart
// on what "evaluated" or "unknown severity" means.
//
// Table's own printed wording, counts, and headline selection are UNCHANGED
// by this: this function is the exact code that used to sit inline at the
// top of Table, moved verbatim, and the existing table_test.go suite (which
// asserts on Table's output, never on this function directly) passes
// unmodified after the move — the proof that nothing observable shifted.
//
// unread is the directory scan's Manifests.Unread (nil for every other target
// kind). Only its Failed entries count, and unreadRecords is where that line
// is drawn. cov is D111's coverage, read only for FrozenKeys.
func Summarize(res matcher.Result, cat cyclonedx.Stats, unread []dirscan.Unread, cov Coverage) Summary {
	// A package counts as evaluated only if it was cataloged AND the matcher
	// could judge it. A whole-package matcher skip (empty AdvisoryID) was
	// cataloged but never checked, so counting it as scanned would inflate the
	// number a reader trusts most.
	// Two different kinds of "could not tell" live in res.Skipped. A
	// whole-package skip means the package was never checked at all; an
	// advisory-scoped one means the package was checked but one advisory could
	// not be judged. They must be counted apart, because only the first one
	// changes how many packages were evaluated — and only the second one used
	// to disappear from the report entirely.
	//
	// D36 adds a third axis, cutting across both: WHOSE data made it
	// incomplete. targetIncomplete counts only what the person running the
	// scan could act on, so a gate can exist that does not fire forever on
	// upstream advisory defects nobody can fix.
	// D38: the cataloger's own skips are the target's data by construction --
	// a component with no usable version or no purl is something the scanned
	// artifact said, not something an advisory said. They were missing from
	// this count when D36 introduced it, which left `--fail-on-incomplete=
	// target` silent on the case it most obviously exists for: an unpinned
	// requirements.txt, where "pin it or give us a lockfile" is exactly the
	// action the caller can take. SkippedUnsupportedEcosystem is deliberately
	// NOT here: that one is assay's coverage, not their file.
	targetIncomplete := cat.SkippedNoVersion + cat.SkippedNoPURL
	// D109: a manifest the scan found and could not read is the target's
	// incompleteness too. D36's test is whether the caller can act, and here
	// they can - regenerate the truncated lockfile, or grant the permission on
	// the directory the walk could not enter. Counted here, the one place
	// every renderer and --explain's verdict derive the summary from, so
	// --fail-on-incomplete=target reaches exit 2 on it exactly as the broad
	// flag's own AnyFailed gate in scancmd already did; counting it anywhere
	// later would leave the JSON's summary disagreeing with the exit code.
	unreadManifests := len(unreadRecords(unread))
	targetIncomplete += unreadManifests
	var unevaluated, incompleteChecks int
	for _, s := range res.Skipped {
		if s.Cause == matcher.SkipTarget {
			targetIncomplete++
		}
		if wholePackage(s) {
			unevaluated++
			continue
		}
		incompleteChecks++
	}
	evaluated := cat.Cataloged - unevaluated
	// Every component the document held that was not evaluated, whether the
	// matcher skipped it or the cataloger never produced a package for it.
	notEvaluated := cat.Components - evaluated

	// Counted unconditionally (D17): a threshold that hides how much it could
	// not judge is not a threshold.
	var unknownSeverity, unfixable, wontFix, undetermined, knownExploited int
	for _, f := range res.Findings {
		if f.Severity == severity.Unknown {
			unknownSeverity++
		}
		// D48. Counted here rather than derived by a renderer, so the table,
		// the JSON and the gate cannot drift apart about what "unfixable"
		// means.
		if f.Unfixable() {
			unfixable++
			// D52, counted alongside for the same reason: the gate reads this
			// number, so a renderer must not be the one deciding what it means.
			switch f.FixState() {
			case advisory.FixStateWontFix:
				wontFix++
			case advisory.FixStateUndetermined:
				undetermined++
			}
		}
		// D86, same reasoning: the table's marker, the JSON and
		// --fail-on-kev must all read one count rather than each deriving
		// their own.
		if _, ok := f.KnownExploited(); ok {
			knownExploited++
		}
	}

	return Summary{
		Components:       cat.Components,
		Evaluated:        evaluated,
		NotEvaluated:     notEvaluated,
		IncompleteChecks: incompleteChecks,
		TargetIncomplete: targetIncomplete,
		UnreadManifests:  unreadManifests,
		Findings:         len(res.Findings),
		Suppressed:       len(res.Suppressed),
		NotApplicable:    len(res.NotApplicable),
		UnknownSeverity:  unknownSeverity,
		Unfixable:        unfixable,
		WontFix:          wontFix,
		Undetermined:     undetermined,
		KnownExploited:   knownExploited,
		FrozenKeys:       cov.frozenCount(),
	}
}

// disagreementMarker flags a SEVERITY cell whose sources did not all agree.
//
// `*` over `⚠`: this table is read in CI logs and terminals with unreliable
// Unicode width handling, and the rest of the table (tabwriter's own output)
// is plain ASCII already — a two-column-wide glyph that some terminals
// render as one throws off every column after it, which is exactly the
// misalignment cellAt's own doc comment warns a reader cannot see happen.
// noFixCells is what the FIXED IN column shows when no source named a version
// to upgrade to (D48), split by the reason (D52). Words rather than glyphs:
// this cell is what a reader acts on, and "there is no fix" is worth spelling
// out where "sources disagree about severity" is worth a marker and a footnote.
//
// "none" keeps the meaning it had before the split — no source named a version
// and none said why — so a source that publishes no fix state reads exactly as
// it did. Only Red Hat's feed populates the other two today.
//
// Unlike grype, which renders not-fixed and unknown as the same empty cell,
// these are three visibly different strings. The distinction is the reason the
// data is carried at all; collapsing two thirds of it back at the last step
// would leave the reader where they started.
var noFixCells = map[advisory.FixState]string{
	advisory.FixStateUnknown:  "none",
	advisory.FixStateNotFixed: "no fix yet",
	advisory.FixStateWontFix:  "won't fix",
	// D188.
	advisory.FixStateUndetermined: "undetermined",
}

var noFixFootnotes = map[advisory.FixState]string{
	advisory.FixStateUnknown: "no source records a version that fixes this; " +
		"mitigate or remove the package",
	advisory.FixStateNotFixed: "affected, with no fix published yet; " +
		"watch the advisory",
	advisory.FixStateWontFix: "the vendor has said this will not be fixed; " +
		"mitigating or removing the package is the only remedy",
	advisory.FixStateUndetermined: "the distribution has not determined whether the package is affected; " +
		"reported, and not counted by --fail-on",
}

// noFixOrder fixes the footnote order, worst first.
var noFixOrder = []advisory.FixState{
	advisory.FixStateWontFix, advisory.FixStateNotFixed, advisory.FixStateUndetermined, advisory.FixStateUnknown,
}

const disagreementMarker = "*"

// enrichmentMarker flags an ADVISORY cell some other authority has also
// written about (D3) — today KISA, in Korean.
//
// ASCII, and a different glyph from disagreementMarker, for the two reasons
// that constant gives: the table is read in CI logs whose Unicode width
// handling is unreliable, and a marker that could be confused with the
// severity one would have a reader looking for a disagreement that is not
// there. `+` reads as "there is more here", which is exactly what it means —
// the text itself is in --explain, because Korean is double-width and a table
// cannot carry it without misaligning every column after it.
//
// It lands inside the ADVISORY cell, which is also --explain's own input, so
// explain.go trims it back off (trimCellMarker) — otherwise the footnote below
// the table instructs a reader to run a command that fails on the cell the
// footnote is pointing at.
const enrichmentMarker = "+"

// crossMapMarker flags a row whose finding was mirrored from the SLE codestream
// the openSUSE Leap release is built from (D108). ASCII and single-column like
// the two markers above, so appending it before Flush cannot misalign the row.
const crossMapMarker = "~"

// frozenMarker flags a row whose ecosystem key is frozen (D110): its data was
// carried forward from an earlier database because the upstream stopped
// publishing for that release. Not "*", which is disagreementMarker, and not
// "~" or "+": four glyphs, four meanings. "@" reads as "as of", which is what
// the footnote's date says. ASCII and single-column like the others.
const frozenMarker = "@"

// frozenSentence is the one wording every renderer uses for D110, so the
// table, SARIF and --explain cannot drift apart on what "frozen" means. since
// is a full-date (dateOnly).
//
// "includes entries carried forward", not "frozen since": D110 freezes a key
// in two shapes — the whole key, when the upstream stops serving the release,
// and individual entries the upstream dropped from records it still publishes
// under a past-EOL key. The earlier wording ("the upstream stopped publishing
// for this release") was true only of the first, and on the second it told a
// reader the whole key was dead while most of it was still being refreshed.
//
// The second clause says what frozen COSTS, not only when it began (QA
// 2026-11-04, P-6): Debian LTS kept shipping bullseye DLAs until 2026-08-31
// and Freexian's ELTS has shipped every bullseye fix since, and a reader of
// "carried forward since" alone took the frozen key for a complete one -- the
// EOL line's "still under ELTS until 2031" beside it read as coverage. "May
// be missing", not "are not here": since is the FREEZE date, which can trail
// the data's own date (Debian:11's 2026-08-19 was its provider's stalest
// archive, the seed's Debian archive up to eleven days fresher), and an
// entry-level freeze sits on a key the upstream still publishes for.
func frozenSentence(key, since string) string {
	return fmt.Sprintf("advisory data for %s includes entries carried forward since %s: "+
		"the upstream stopped publishing some or all of it, and fixes it has published since may be missing here", key, since)
}

// ecosystemCell is the ECOSYSTEM text for one finding, with the markers the
// key earned: '~' when the finding was mirrored from an SLE codestream (D108),
// '@' when its key is frozen (D110). The findings table and the suppressed
// block both use it, so a waived finding wears exactly the markers its active
// row would have.
//
// ASCII markers appended before tabwriter's Flush, like disagreementMarker, so
// each counts as one column rather than misaligning the row the way a
// multi-byte glyph would. Both land in this cell because the ecosystem key is
// exactly what is cross-mapped or frozen; the glyphs differ so they cannot be
// confused.
func ecosystemCell(f matcher.Finding) string {
	eco := f.Package.Ecosystem
	if f.CrossMappedFrom != "" {
		eco += " " + crossMapMarker
	}
	if !f.FrozenSince.IsZero() {
		eco += " " + frozenMarker
	}
	return eco
}

// crossMappedKeys is the distinct SLE keys any active or suppressed row was
// mirrored from (D108), sorted so two runs over one result print the same
// footnote (design goal #3).
func crossMappedKeys(res matcher.Result) []string {
	var keys []string
	add := func(f matcher.Finding) {
		if f.CrossMappedFrom != "" && !slices.Contains(keys, f.CrossMappedFrom) {
			keys = append(keys, f.CrossMappedFrom)
		}
	}
	for _, f := range res.Findings {
		add(f)
	}
	for _, s := range res.Suppressed {
		add(s.Finding)
	}
	sort.Strings(keys)
	return keys
}

// sourcesDisagree reports whether a finding's sources gave different
// severity bands for the same vulnerability — the disagreement the table's
// marker exists to surface.
//
// A difference in score or fixed version alone is NOT disagreement here:
// two sources that both say "high" have not disagreed even if their CVSS
// scores differ by a point or they name different fixed releases. Only the
// band is what the table's aggregate SEVERITY cell — and any --fail-on gate
// reading it — actually acts on, so that is the one field this checks.
//
// A finding with fewer than two ratings can never disagree with itself:
// len(ratings) < 2 covers both the zero-rating case (a hand-built Finding in
// a test that predates D25) and the single-source case the brief calls out
// explicitly.
//
// An UNRATED source currently counts as disagreeing, and that is worth
// revisiting rather than assuming: Unknown sits outside the ordering (D17),
// so a source with no opinion has arguably not disagreed with one that has.
// It was rare enough not to matter before D27; now NVD rates ~93% of CVEs
// while about half of OSV's records carry no severity, so most annotated
// findings get the marker. Left as-is deliberately — it over-marks rather
// than under-marks, and narrowing what the marker means is a decision about
// the report's contract, not a bug fix. See docs/deferred-decisions.md.
func sourcesDisagree(ratings []matcher.Rating) bool {
	if len(ratings) < 2 {
		return false
	}
	// Opinionless annotations (D86: EPSS/KEV rows carry no severity vectors)
	// are not disagreements — an exploit probability neither agrees nor
	// disagrees with a CVSS band, and without this filter every annotated
	// finding would wear the marker.
	first, haveFirst := severity.Unknown, false
	for _, r := range ratings {
		if r.NoSeverityOpinion {
			continue
		}
		if !haveFirst {
			first, haveFirst = r.Severity, true
			continue
		}
		if r.Severity != first {
			return true
		}
	}
	return false
}

// formatSeverity renders a finding's band together with the score behind it.
// Unknown gets no parenthetical score: a finding that could not be rated has
// no number to show, and printing "unknown (0.0)" would read as a real score
// of zero — the exact coercion D17 forbids, back in through formatting.
func formatSeverity(b severity.Band, score float64) string {
	if b == severity.Unknown {
		return b.String()
	}
	return fmt.Sprintf("%s (%.1f)", b.String(), score)
}

// otherIDs returns the identifiers a reader might grep for besides the one the
// finding is filed under, drawn from BOTH aliases and upstream (D3).
//
// Which field carries the CVE depends entirely on the ecosystem, and the two
// measured cases are exact mirror images: on the live Go dump all 8,510 records
// have an empty upstream and carry the CVE in aliases, while on the live Alpine
// dump all 4,405 records have an empty aliases and carry it in upstream. Reading
// either field alone makes `assay scan … | grep CVE-…` silently find nothing for
// half the ecosystems — which is the failure this column exists to prevent.
//
// This is display, not identity. The matcher deliberately does NOT treat
// upstream as an identifier when deduplicating, because OSV defines it as
// "derived from" rather than "the same as", and collapsing on it would suppress
// a genuinely distinct advisory. Showing a reader one extra identifier is noise;
// hiding a finding is a false negative.
// Read off the FINDING, not off its displayed advisory. Once two records
// become one finding (D25), the names the losing record answered to are no
// longer reachable through Advisory — and a reader handed a PYSEC ID by our
// own JSON must still find the row it belongs to.
func otherIDs(f matcher.Finding) []string {
	out := make([]string, 0, len(f.Identifiers))
	seen := map[string]bool{f.Advisory.ID: true}
	for _, id := range f.Identifiers {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// suppressionSource is the waiver mechanism a suppression names. The zero
// value only reaches here from a Suppressed built outside
// applyIgnoreRules/applyVEX (a hand-built test fixture, or a future caller
// that forgets to set it) — a label rather than a blank keeps the line
// honest about not knowing, instead of implying a source that was checked.
func suppressionSource(s matcher.Suppressed) string {
	if s.Source == "" {
		return "unspecified source"
	}
	return s.Source
}

// countFixUnverified is how many findings carry matcher.Finding.FixUnverified.
func countFixUnverified(fs []matcher.Finding) int {
	n := 0
	for _, f := range fs {
		if f.FixUnverified {
			n++
		}
	}
	return n
}
