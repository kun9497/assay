package report

import (
	"fmt"
	"strings"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/severity"
)

// ANSI SGR codes for D107's table colors. Assembled as named constants
// rather than typed inline at each call site — CLAUDE.md's escape-sequence
// rule, which is as much about a reviewer being able to find every color
// decision in one place as it is about avoiding a literal escape byte lost
// in transit through a shell.
//
// The palette matches docs/assets/demo.svg loosely, per D107: critical bold
// red, high red, medium yellow, low cyan, unknown dim. Low and unknown were
// both dim until 2026-12-09; a finding nobody could rate then read as a low
// one, which is the coercion D17 forbids, done in color. This package never decides
// WHETHER these are allowed to reach a real terminal — that policy (a TTY,
// and NO_COLOR unset) lives in cmd/assay, the layer that owns the real
// stdout; this package only ever asks "should this text be colored, given
// that colorize is already true".
const (
	ansiReset   = "\x1b[0m"
	ansiBoldRed = "\x1b[1;31m" // critical
	ansiRed     = "\x1b[31m"   // high
	ansiYellow  = "\x1b[33m"   // medium
	ansiCyan    = "\x1b[36m"   // low
	ansiDim     = "\x1b[2m"    // unknown, none, and informational lines
	ansiBold    = "\x1b[1m"    // the summary's own finding count
)

// wrapSGR brackets s in code and ansiReset, or returns s unchanged when
// colorize is false. The single place a reset is appended, so "no color
// bleeds across a line" is a property of this function rather than
// something every call site has to remember to do for itself.
//
// A no-op on an empty s: wrapping "" in a code and a reset would still emit
// four invisible bytes into the stream, which is pointless when there is no
// text for them to color and, worse, is a color span with nothing visible
// inside it for a byte-count assertion (like the ones in scancmd's
// colorize-off tests) to reason about.
func wrapSGR(code, s string, colorize bool) string {
	if !colorize || s == "" {
		return s
	}
	return code + s + ansiReset
}

// severityColor maps a band to the SGR code the table colors it with.
//
// None falls into the same default as Unknown rather than getting its own
// case: it is not one of the bands D107's brief named, and a finding rated
// none is as unremarkable as a line gets.
func severityColor(b severity.Band) string {
	switch b {
	case severity.Critical:
		return ansiBoldRed
	case severity.High:
		return ansiRed
	case severity.Medium:
		return ansiYellow
	case severity.Low:
		return ansiCyan
	default: // severity.Unknown, severity.None
		return ansiDim
	}
}

// severityBreakdown splits the summary's finding count by band: "by
// severity: 1 critical, 2 high, 0 medium, 4 low, 0 unknown". Empty when
// there is no finding to split.
//
// The five bands are printed whether or not they are zero, so the line has
// one shape and a missing band never has to be read as a zero. None is the
// exception, added only when a finding carries it: it is rare, and without
// it the line would not add up to the count above it.
//
// A non-zero count takes its band's color; a zero stays plain, for the
// reason the summary's own "0 finding(s)" is not bold.
func severityBreakdown(findings []matcher.Finding, colorize bool) string {
	if len(findings) == 0 {
		return ""
	}
	counts := map[severity.Band]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	bands := []severity.Band{severity.Critical, severity.High, severity.Medium, severity.Low, severity.Unknown}
	if counts[severity.None] > 0 {
		bands = append(bands, severity.None)
	}
	parts := make([]string, 0, len(bands))
	for _, b := range bands {
		part := fmt.Sprintf("%d %s", counts[b], b)
		if counts[b] > 0 {
			part = wrapSGR(severityColor(b), part, colorize)
		}
		parts = append(parts, part)
	}
	return "by severity: " + strings.Join(parts, ", ")
}

// colorizeSeverityColumn takes tbl — the tabwriter-rendered findings table,
// already flushed and therefore already fully padded — and brackets each
// row's SEVERITY cell in its band's color, leaving every other byte
// (including the padding spaces around that cell) untouched.
//
// This runs AFTER Flush deliberately (Table's own call site comment
// explains why): tabwriter decides column widths from the character count of
// each cell's content, so injecting an escape sequence before Flush would
// make that cell look wider than it renders, and by a different amount per
// row depending on which band's code is in it — exactly the misalignment
// enrichmentMarker's own comment describes for a double-width Korean title,
// caused here by invisible characters instead of double-width ones.
// Coloring only after every column's width is fixed sidesteps that: the
// extra bytes land inside one row's own line, after that line's tab stops
// have already been decided, so they cannot move where any column starts —
// on this row or, since each line is independent, on any other.
//
// bands is one entry per data row (line 0 is the header), in the same order
// Table's own loop appended to it — so pairing line i+1 with bands[i] never
// has to re-parse the rendered SEVERITY text back into a band, which would
// have to duplicate formatSeverity's own "unknown has no score" special
// case to even locate the cell's boundary reliably.
//
// The header's own literal cell text ("SEVERITY", "ALIASES") is used to
// find where the column starts and ends rather than a generic column-splitting
// helper: both words are fixed constants a few lines above this file, they
// cannot collide with any other header word, and this table's shape is not
// something a caller can reconfigure at runtime — so locating them directly
// is exact, not an approximation the way splitting on whitespace runs would
// be (columnStarts, in table_test.go, exists because A TEST has no access to
// the strings that built each row and has to recover column boundaries from
// nothing but the rendered text; this function has that access already,
// through the header's own two constant words).
//
// Those two positions are columns, not byte offsets into a row: tabwriter pads
// every cell to a width in characters (utf8.RuneCount), so a row whose earlier
// cells hold a character of more than one byte reaches the same column at a
// later byte. The header is ASCII, where the two are one number, and its
// offsets used to be applied to every row as bytes: a package named with three
// Hangul syllables had "-x    critical (" coloured (review 2026-12-23).
func colorizeSeverityColumn(tbl string, bands []severity.Band) string {
	lines := strings.Split(tbl, "\n")
	if len(lines) == 0 {
		return tbl
	}
	sevStart := strings.Index(lines[0], "SEVERITY")
	aliasesStart := strings.Index(lines[0], "ALIASES")
	if sevStart < 0 || aliasesStart < 0 || aliasesStart <= sevStart {
		// Defensive only: PACKAGE...FIXED IN is a literal a few lines above
		// this file, not runtime input, so this never fires in practice.
		// Left uncolored rather than panicking — a header this function
		// cannot parse is a reason to fall back to plain output, not to
		// crash a scan over a cosmetic feature.
		return tbl
	}
	for i, band := range bands {
		li := i + 1 // line 0 is the header
		if li >= len(lines) {
			break
		}
		line := lines[li]
		sevAt, aliasesAt := columnByte(line, sevStart), columnByte(line, aliasesStart)
		if aliasesAt < 0 {
			continue
		}
		cell := line[sevAt:aliasesAt]
		trimmed := strings.TrimRight(cell, " ")
		pad := cell[len(trimmed):]
		lines[li] = line[:sevAt] + severityColor(band) + trimmed + ansiReset + pad + line[aliasesAt:]
	}
	return strings.Join(lines, "\n")
}

// columnByte is the byte offset at which column col of line starts, counting
// one column per character as tabwriter does, or -1 when line has fewer.
func columnByte(line string, col int) int {
	n := 0
	for i := range line {
		if n == col {
			return i
		}
		n++
	}
	if n == col {
		return len(line)
	}
	return -1
}
