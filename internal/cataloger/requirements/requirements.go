// Package requirements reads pip's requirements file format.
//
// It is deliberately the most conservative of the catalogers, because the file
// it reads is the weakest input any of them take. D26 kept it unread for that
// reason: `Django>=3.2` is a constraint, not a version, and placing a range
// inside an advisory range would quietly answer "not vulnerable" for anything
// unpinned. D38 reverses the omission without reversing the reasoning — the
// lines that name exactly one installable version become packages, and every
// other line is counted and named rather than guessed at.
//
// **A requirements file is a list of pip install arguments, not a manifest.**
// That is pip's own framing, and it is why a parser built on PEP 508 alone is
// already wrong: the grammar is argparse *around* PEP 508. Options, includes,
// editable installs and bare paths all share the file with requirement
// specifiers, and each has to be recognized to be refused honestly.
//
// **What other scanners do, and why this does not.** syft's guessVersion
// rewrites `*` to `0` and takes the maximum of a `>=` bound, inventing a
// version the file never stated; trivy gates on the operator; pip-audit — from
// PyPA itself — refuses an unpinned requirement and reports it as a skipped
// dependency. This follows pip-audit. A fabricated version is a confident wrong
// answer in either direction: too low and the package reads as vulnerable when
// it is not, too high and a real vulnerability reads as fixed.
package requirements

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Unusable is a requirement line this parser refused to turn into a package,
// with the reason. It exists so the report can name what it could not use
// rather than only counting it: "3 package(s) with no version to compare" does
// not tell a reader which three, and pinning them is the action being asked
// for.
type Unusable struct {
	// Line is the requirement as written, after comment stripping and
	// continuation joining — what the reader will find if they open the file.
	Line   string
	Reason string
}

// commentRE is pip's own COMMENT_RE, copied deliberately rather than
// approximated with strings.Index.
//
// A '#' starts a comment only at the start of a line or after whitespace. Cut
// on the first '#' anywhere and `#egg=`, `#subdirectory=` and `#sha256=`
// fragments are destroyed mid-URL — which turns a line this parser would have
// refused honestly into a mangled one it refuses for the wrong reason, and in
// a parser that read versions off URLs would turn it into a wrong version.
var commentRE = regexp.MustCompile(`(^|\s)#.*$`)

// commentLineRE is COMMENT_RE as pip's join_lines applies it - re.match, so
// anchored at the start: a line that is nothing but a comment.
var commentLineRE = regexp.MustCompile(`^\s*#`)

// envVarRE is pip's ENV_VAR_RE. pip substitutes these from its own process
// environment at install time; this parser does not, and refuses the line
// instead — see the Reason it produces.
var envVarRE = regexp.MustCompile(`\$\{[A-Z0-9_]+\}`)

// specifierRE splits a requirement into name, extras and specifier set. The
// marker (everything after ';') is removed before this runs.
var specifierRE = regexp.MustCompile(`^([A-Za-z0-9._-]+)\s*(\[[^\]]*\])?\s*(.*)$`)

// pinnedRE matches a specifier set that names exactly one version: a single
// clause whose operator is '==' or '===', with no trailing '.*'.
//
// Deliberately narrower than the format allows. `Django==3.2,!=3.2.1` does name
// one version, and admitting it means admitting multi-clause sets, where
// `foo==1.4.*,!=1.4.1` slips through any rule that checks "exactly one =="
// without also excluding the wildcard. That hole survived a first review of the
// research this decision rests on; a rule with no multi-clause case cannot have
// it. The cost is a shape that is rare in the corpus and loudly reported when
// it appears.
// The character class excludes '*' as well as ',' and whitespace. A PEP 440
// version contains no asterisk, so a specifier that has one is a prefix match
// — a range. Without that exclusion this regex classified `Django==3.2.*` as a
// pin at version "3.2.*", which the comparer would then refuse, turning a
// range into an unreadable version instead of an honest "not pinned".
var pinnedRE = regexp.MustCompile(`^(===|==)\s*([^,\s*]+)$`)

// Parse reads path and returns the packages it names, catalog statistics, and
// every line it could not use.
//
// Stats.Components counts every requirement line — pinned or not — because a
// requirement this parser refused is still a component the scan saw and did not
// evaluate, and the summary's "not evaluated" count is derived from the
// difference. Lines that are not requirements at all (options, blank lines,
// comments) are not components and are not counted.
func Parse(path string) (pkgmeta.Target, cyclonedx.Stats, []Unusable, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	return ParseBytes(path, data)
}

// ParseBytes is Parse over bytes the caller has already read. A directory
// scan reads each manifest once and records the hash of the bytes it parsed,
// rather than parsing one read and hashing another (the D196 follow-up).
func ParseBytes(path string, data []byte) (pkgmeta.Target, cyclonedx.Stats, []Unusable, error) {
	text, err := decode(data)
	if err != nil {
		// A file pip would not read as written either. Reported unread rather
		// than split into lines: read as bytes, a UTF-16 file is a garbled
		// requirement per line, which was counted as unpinned components and
		// hid that nothing in the file had been read (QA H11).
		return pkgmeta.Target{}, cyclonedx.Stats{}, nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}

	var (
		target   pkgmeta.Target
		stats    cyclonedx.Stats
		unusable []Unusable
	)

	for _, line := range logicalLines(text) {
		kind, detail := classify(line)
		switch kind {
		case kindIgnorable:
			// A global option or an empty line. Not a component: counting it
			// would inflate "not evaluated" with things that were never
			// packages, which makes the count mean less rather than more.
			continue
		case kindPinned:
			stats.Components++
			stats.Cataloged++
			// Type, PURL and Location as every other Python reader sets them
			// (pipfilelock): without the purl a VEX statement naming
			// pkg:pypi/... never reached a requirements.txt package, and the
			// report could not say which file a finding came from (audit P4,
			// re-verified 2026-11-02). dirscan rewrites the path to the
			// manifest's repo-relative one.
			target.Packages = append(target.Packages, pkgmeta.Package{
				Name:      detail.name,
				Version:   detail.version,
				Type:      "pypi",
				Ecosystem: "PyPI",
				PURL:      "pkg:pypi/" + detail.name + "@" + detail.version,
				Locations: []pkgmeta.Location{{Path: path}},
			})
		default:
			stats.Components++
			stats.SkippedNoVersion++
			unusable = append(unusable, Unusable{Line: line, Reason: detail.reason})
		}
	}
	return target, stats, unusable, nil
}

// decode turns the file into text as pip's auto_decode does: a byte order mark
// names the encoding and is not part of the text. Without one the bytes are
// read as they are, as before - pip then falls back to the locale's encoding,
// which this process cannot know for the machine that installs.
//
// UTF-16 is decoded because pip decodes it (QA H11: a UTF-16LE file pip read
// as requests==2.20.0 was two unpinned components here). UTF-32 is refused:
// pip tests the UTF-16 BOM first, so it reads a UTF-32LE file as UTF-16 and
// fails on the result. A UTF-16 file of odd length is truncated, which pip
// refuses too.
func decode(data []byte) (string, error) {
	switch {
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE, 0, 0}), bytes.HasPrefix(data, []byte{0, 0, 0xFE, 0xFF}):
		return "", errors.New("UTF-32 encoded, which pip does not read")
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return string(data[3:]), nil
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		return decodeUTF16(data[2:], binary.LittleEndian)
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return decodeUTF16(data[2:], binary.BigEndian)
	}
	return string(data), nil
}

func decodeUTF16(data []byte, order binary.ByteOrder) (string, error) {
	if len(data)%2 != 0 {
		return "", errors.New("UTF-16 encoded with an odd number of bytes; the file is truncated")
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[2*i:])
	}
	return string(utf16.Decode(units)), nil
}

// logicalLines applies pip's preprocessing in pip's order: join continuations,
// then strip comments, then drop what is left empty.
//
// The order is load-bearing and is pip's, not a convenience. Stripping comments
// first would let a trailing '#' comment swallow the backslash that continues
// the line, silently gluing two requirements into one.
//
// One exception is pip's too (join_lines): a line that IS a comment - '#'
// after nothing but whitespace - never continues, whatever it ends with. A
// Windows path in a note ending in a backslash used to join the next line into
// the comment and delete the requirement on it: a clean scan of a file pip
// installs requests==2.20.0 from (QA H2). When such a line ends a
// continuation pip prefixes it with a space, so the comment is stripped
// rather than glued onto the text before it; the same is done here.
func logicalLines(text string) []string {
	var out []string
	// Split in memory rather than through bufio.Scanner. This comment used to
	// say the Scanner's 64 KiB token would make a pathological file fail
	// loudly; it did the opposite, because nothing read Err(), and every
	// requirement after the long line was dropped while Parse reported
	// success (the QA 2026-10-30 defect in gemlock and tomlblock).
	var joined strings.Builder
	continuing := false
	flush := func() {
		if line := strings.TrimSpace(commentRE.ReplaceAllString(joined.String(), "")); line != "" {
			out = append(out, line)
		}
		joined.Reset()
		continuing = false
	}
	for raw := range physicalLines(text) {
		if commentLineRE.MatchString(raw) {
			if continuing {
				joined.WriteString(" ")
			}
			joined.WriteString(raw)
			flush()
			continue
		}
		if strings.HasSuffix(raw, `\`) {
			// pip's line.strip("\\"): every backslash at either end goes.
			joined.WriteString(strings.Trim(raw, `\`))
			continuing = true
			continue
		}
		joined.WriteString(raw)
		flush()
	}
	// A file whose last line ends in a backslash has nothing to continue into.
	// pip treats the accumulated text as a line rather than discarding it.
	flush()
	return out
}

// physicalLines yields text's lines without their endings, divided where
// Python's str.splitlines() divides them, which is how pip reads the file: at
// LF, CR and CR LF, and at VT, FF, FS, GS, RS, NEL, LS and PS. Divided at LF
// alone, a file with CR endings was one line, and a comment on its first line
// took every requirement below it: no package, no skip, a clean scan of a
// file pip installs requests==2.20.0 from.
//
// The text is walked by rune: NEL, LS and PS are characters, and a byte 0x85
// that is part of another character, or of no valid one, ends nothing.
func physicalLines(text string) iter.Seq[string] {
	return func(yield func(string) bool) {
		start := 0
		for i, r := range text {
			if !endsLine(r) || i < start {
				// i < start: the LF of a CR LF already taken as one ending.
				continue
			}
			if !yield(text[start:i]) {
				return
			}
			start = i + utf8.RuneLen(r)
			if r == '\r' && strings.HasPrefix(text[start:], "\n") {
				start++
			}
		}
		if start < len(text) {
			yield(text[start:])
		}
	}
}

// endsLine is str.splitlines()'s set of line boundaries.
func endsLine(r rune) bool {
	switch {
	case r >= 0x0A && r <= 0x0D: // LF, VT, FF, CR
		return true
	case r >= 0x1C && r <= 0x1E: // FS, GS, RS
		return true
	case r == 0x85, r == 0x2028, r == 0x2029: // NEL, LS, PS
		return true
	}
	return false
}

type lineKind int

const (
	kindIgnorable lineKind = iota // not a component at all
	kindPinned                    // names exactly one version
	kindUnusable                  // a component with no version this parser may state
)

type detail struct {
	name, version, reason string
}

// classify decides what one logical line is.
func classify(line string) (lineKind, detail) {
	// pip expands ${VAR} from its own environment. Doing that here would read
	// the scanning machine's environment, which is not the environment the file
	// describes, so the value would be an invention. Refused by name.
	if envVarRE.MatchString(line) {
		return kindUnusable, detail{reason: "contains an environment variable, which pip expands at install time"}
	}

	// break_args_options: everything before the first token starting with '-'
	// is the requirement, the rest is options. A line that STARTS with an
	// option has no requirement in it.
	fields := strings.Fields(line)
	if len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
		switch {
		case isOpt(fields[0], "-r", "--requirement"):
			return kindUnusable, detail{reason: "includes another requirements file, which this scan does not follow"}
		case isOpt(fields[0], "-c", "--constraint"):
			return kindUnusable, detail{reason: "a constraints file, which pins nothing on its own"}
		case isOpt(fields[0], "-e", "--editable"):
			return kindUnusable, detail{reason: "an editable install, which names no released version"}
		default:
			// --index-url, --find-links, --no-binary and friends configure pip;
			// they are not packages and must not be counted as ones.
			return kindIgnorable, detail{}
		}
	}
	req := fields[0]
	for _, f := range fields[1:] {
		if strings.HasPrefix(f, "-") {
			break
		}
		req += " " + f
	}

	// A direct reference (`name @ https://…`), a VCS URL, a path, or an archive
	// filename. Each of these can carry a version, and reading it off means
	// stripping URL fragments and query strings and percent-decoding first —
	// three places to be wrong, for shapes the corpus shows are rare. Refused
	// honestly instead.
	switch {
	case strings.Contains(req, "@"):
		return kindUnusable, detail{reason: "a direct reference to a URL or path, not a released version"}
	case strings.Contains(req, "://"):
		return kindUnusable, detail{reason: "a URL, not a released version"}
	case strings.HasPrefix(req, ".") || strings.HasPrefix(req, "/") || strings.HasPrefix(req, `\`):
		return kindUnusable, detail{reason: "a local path, not a released version"}
	case hasArchiveSuffix(req):
		return kindUnusable, detail{reason: "an archive filename, not a released version"}
	}

	// The environment marker is dropped, not evaluated (D38). Evaluating it
	// would need the environment the code will RUN in, and all this process has
	// is its own — so a marker that is false there says nothing about the
	// deployment. Reporting a package that a marker excludes is a false
	// positive, which is loud; refusing every marked line is a silent gap in a
	// shape the corpus shows is common.
	if i := strings.Index(req, ";"); i >= 0 {
		req = strings.TrimSpace(req[:i])
	}

	m := specifierRE.FindStringSubmatch(req)
	if m == nil {
		return kindUnusable, detail{reason: "not a requirement this parser recognizes"}
	}
	name, specs := m[1], strings.TrimSpace(m[3])
	// PEP 508 lets the specifier set sit in parentheses - `requests
	// (==2.20.0)` - and pip reads it as the bare set. Refused as unpinned
	// before (QA H7). Only the one pair around the whole set is removed; what
	// is inside is judged by the same single-clause rule, so a parenthesized
	// range or compound set stays unpinned.
	if inner, ok := strings.CutPrefix(specs, "("); ok {
		if inner, ok = strings.CutSuffix(inner, ")"); ok {
			specs = strings.TrimSpace(inner)
		}
	}
	if specs == "" {
		return kindUnusable, detail{reason: "no version specified"}
	}
	p := pinnedRE.FindStringSubmatch(specs)
	if p == nil {
		return kindUnusable, detail{reason: "not pinned to one version: " + specs}
	}
	// The version is stored as written. `===` may carry a string PEP 440 cannot
	// parse at all, and that must reach the comparer as an unreadable version
	// (loud, counted) rather than be filtered out here (silent).
	return kindPinned, detail{name: name, version: p[2]}
}

// isOpt reports whether the token got is the option whose short and long
// spellings are given, read the way pip's optparse reads a requirements line.
//
// optparse takes a short option's value attached to it: `-rdeps.in` is
// `-r deps.in`, and pip follows it. Matching only `-r` and `-r=` passed it
// over as a configuration option, so a file whose one line was `-rdeps.in`
// cataloged nothing and scanned clean while pip installed requests==2.20.0
// from it (QA C6). No option pip accepts in a requirements file has a short
// spelling that takes no value, so a token starting `-r` (and not `--`) can
// only be this option. A long option may be abbreviated to any prefix that
// names one option alone (`--requirem`); optparse expands it, and so does
// longOption.
func isOpt(got, short, long string) bool {
	if !strings.HasPrefix(got, "--") {
		return strings.HasPrefix(got, short)
	}
	name, _, _ := strings.Cut(got, "=")
	return longOption(name) == long
}

// pipLongOptions is every long option pip's requirements-file parser declares
// (req_file.SUPPORTED_OPTIONS and SUPPORTED_OPTIONS_REQ, pip 22.3 to 25.x),
// the set an abbreviation is resolved against.
var pipLongOptions = []string{
	"--index-url", "--extra-index-url", "--no-index", "--constraint", "--requirement",
	"--editable", "--find-links", "--no-binary", "--only-binary", "--prefer-binary",
	"--require-hashes", "--pre", "--trusted-host", "--use-feature",
	"--global-option", "--install-option", "--hash", "--config-settings",
}

// longOption returns the option name names exactly or abbreviates uniquely,
// or "" when it is neither - an unknown or ambiguous option, which pip refuses.
func longOption(name string) string {
	var match string
	for _, o := range pipLongOptions {
		if o == name {
			return o
		}
		if strings.HasPrefix(o, name) {
			if match != "" {
				return ""
			}
			match = o
		}
	}
	return match
}

func hasArchiveSuffix(s string) bool {
	for _, ext := range []string{".whl", ".tar.gz", ".zip", ".tar.bz2"} {
		if strings.HasSuffix(s, ext) {
			return true
		}
	}
	return false
}
