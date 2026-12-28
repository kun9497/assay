package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/severity"
)

// The table prints Ubuntu findings that have no fix as one line per source
// package (D53 revised 2026-12-28).
//
// Canonical states most CVEs of a release past standard support under its
// Ubuntu Pro key alone, and since D53's revision the mainline package is
// reported for them. Each is backed by Canonical's list, and there are a
// great many: kavita 0.8.0 on 20.04 prints 8,640 rows, 6,488 of them one
// package, linux-libc-dev, with no fix to tell them apart. The JSON, the
// SARIF and the exit code keep every one. The table says what a reader can act on, which for a finding
// with no fix is the source package and its state.
//
// The record does not say which findings came from a Pro entry, so the rule
// is on what they share: the key is Ubuntu's, and no source names a fix. A
// finding with a fix keeps its row, because the fix is the row's content.
//
// Two more keep theirs whatever their number: a finding some --fail-on
// option of the run counts, so that the table shows what the exit code is
// about, and one with no severity rating, which stands outside the order a
// "highest" is taken in (D17).

// foldKey is what the findings of one line have in common. The ecosystem is
// the cell's text, so that rows with a marker (D108, D110) and rows without
// one stay apart.
type foldKey struct {
	ecosystem, source, version string
	state                      advisory.FixState
}

// foldKeyOf is f's line, or false for a finding that has a row of its own.
func foldKeyOf(f matcher.Finding, gates func(matcher.Finding) bool) (foldKey, bool) {
	if !strings.HasPrefix(f.Package.Ecosystem, "Ubuntu:") || !f.Unfixable() || f.Severity == severity.Unknown {
		return foldKey{}, false
	}
	if gates != nil && gates(f) {
		return foldKey{}, false
	}
	k := foldKey{ecosystem: ecosystemCell(f), source: f.Package.Name, version: f.Package.Version, state: f.FixState()}
	if s := f.Package.Source; s != nil && s.Name != "" {
		k.source = s.Name
		if s.Version != "" {
			k.version = s.Version
		}
	}
	return k, true
}

// tableRows groups findings into the table's lines, each at the place of its
// first finding. A line of one finding is the row it always was.
func tableRows(findings []matcher.Finding, gates func(matcher.Finding) bool) [][]matcher.Finding {
	rows := make([][]matcher.Finding, 0, len(findings))
	at := map[foldKey]int{}
	for _, f := range findings {
		k, ok := foldKeyOf(f, gates)
		if i, seen := at[k]; ok && seen {
			rows[i] = append(rows[i], f)
			continue
		}
		if ok {
			at[k] = len(rows)
		}
		rows = append(rows, []matcher.Finding{f})
	}
	return rows
}

// foldListed is how many advisories a folded line names. Every folded line
// of ubuntu:22.04 (2026-12-28, at most 7 advisories) names all of its own;
// linux-libc-dev on 20.04 has 6,488.
const foldListed = 10

// foldedRow is one line for a group of two findings or more, and the band
// its SEVERITY cell is colored with.
func foldedRow(fs []matcher.Finding) (string, severity.Band) {
	key, _ := foldKeyOf(fs[0], nil)

	var names, versions []string
	enriched, disagree := false, false
	for _, f := range fs {
		if !slices.Contains(names, f.Package.Name) {
			names = append(names, f.Package.Name)
		}
		if !slices.Contains(versions, f.Package.Version) {
			versions = append(versions, f.Package.Version)
		}
		enriched = enriched || len(f.Enrichment) > 0
		disagree = disagree || sourcesDisagree(f.Ratings)
	}
	slices.Sort(names)
	name := names[0]
	if len(names) > 1 {
		name += fmt.Sprintf(" and %d more", len(names)-1)
	}
	if name != key.source {
		name += " (" + key.source + ")"
	}
	version := key.version
	if len(versions) == 1 {
		version = versions[0]
	}

	// The worst first, so the advisories the line has room to name are the
	// ones to read; by ID within a band and score, for one order in every
	// run.
	worst := slices.Clone(fs)
	slices.SortStableFunc(worst, func(a, b matcher.Finding) int {
		switch {
		case a.Severity != b.Severity:
			return int(b.Severity) - int(a.Severity)
		case a.Score > b.Score:
			return -1
		case a.Score < b.Score:
			return 1
		}
		return strings.Compare(a.Advisory.ID, b.Advisory.ID)
	})
	sev := "up to " + formatSeverity(worst[0].Severity, worst[0].Score)
	if disagree {
		sev += " " + disagreementMarker
	}
	var ids []string
	seen := map[string]bool{}
	for _, f := range worst {
		if seen[f.Advisory.ID] {
			continue
		}
		seen[f.Advisory.ID] = true
		if len(ids) < foldListed {
			ids = append(ids, f.Advisory.ID)
		}
	}
	listed := strings.Join(ids, ",")
	if n := len(seen) - len(ids); n > 0 {
		listed += fmt.Sprintf(" and %d more", n)
	}
	count := fmt.Sprintf("%d findings", len(fs))
	if enriched {
		count += " " + enrichmentMarker
	}
	return fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
		name, version, noFixCells[key.state], key.ecosystem, count, sev, listed), worst[0].Severity
}

// foldFootnote says what the folded lines are and where each finding is.
// The last sentence is for a source named linux: the package is on disk, and
// nothing here looked at what runs.
func foldFootnote(findings, lines int) string {
	noun := "lines, one"
	if lines == 1 {
		noun = "line, one"
	}
	return fmt.Sprintf("%d findings with no fix are shown as %d %s per Ubuntu source package and fix state, with the highest severity among them; "+
		"--output json lists each, --explain <id> shows one. "+
		"A line names one installed package and at most %d advisories: to look for a package or a CVE, search --output json and not this table. "+
		"The name in parentheses is the source the installed package was built from: it does not say that a kernel or service of that name runs here",
		findings, lines, noun, foldListed)
}

// proFixStatement qualifies the no-fix states for Ubuntu. The database holds
// no fix that is published in Ubuntu Pro alone (D53), and a range has no
// place to say that one was left out, so nothing tells the findings that
// have one from the rest: "none" and "won't fix" are true of the mainline
// release and would send a Pro customer to remove a package that has a fix.
const proFixStatement = "a fix published in Ubuntu Pro alone is not named, " +
	"so look the CVE up at ubuntu.com/security before removing a package"

// proFixUnsaid reports whether f is a finding proFixStatement is about.
func proFixUnsaid(f matcher.Finding) bool {
	return strings.HasPrefix(f.Package.Ecosystem, "Ubuntu:") && f.Unfixable()
}
