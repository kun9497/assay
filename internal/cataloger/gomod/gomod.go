// Package gomod turns a go.mod file into the normalized package inventory,
// using nothing but the standard library (D23). It is a directory cataloger,
// not a build-list cataloger: it reports what the module requires, not what a
// build would actually link, and it never invokes the go tool or reads
// go.sum, so - unlike `go list -m all` - it makes no network call and needs
// no module cache.
package gomod

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// requirement is one `require` entry: a module path and the version go.mod
// asked for. Either field may be empty - path when a quoted path could not be
// resolved, version when the line was missing it - and an empty version is
// what routes the entry to a counted skip rather than a fabricated package.
type requirement struct {
	path    string
	version string
}

// replacement is the right-hand side of a `replace` directive.
type replacement struct {
	path    string
	version string
	// filesystem is true when the right-hand side names a directory rather
	// than a module - `replace A => ../local` - which carries no version to
	// compare against any advisory range.
	filesystem bool
}

// Parse reads <dir>/go.mod and returns the modules it requires, after
// applying replace directives. Distro stays nil - a Go module is not a distro
// (D7); Package.Source stays nil - D8's source/binary split is a distro
// concern and Go has none.
func Parse(dir string) (pkgmeta.Target, cyclonedx.Stats, error) {
	path := filepath.Join(dir, "go.mod")
	data, err := os.ReadFile(path)
	if err != nil {
		// No extra path text added here: os.ReadFile's own error already
		// names the full path - both dir and "go.mod" - so wrapping it again
		// would only double it up. TestParse_NoGoModIsAnError still fails if
		// a future Go version ever stops naming the path in its own error.
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf("read go.mod: %w", err)
	}
	return ParseBytes(path, data)
}

// ParseBytes is Parse over the go.mod at path, whose bytes the caller has
// already read. A directory scan reads each manifest once and records the
// hash of the bytes it parsed, rather than parsing one read and hashing
// another (the D196 follow-up).
func ParseBytes(path string, data []byte) (pkgmeta.Target, cyclonedx.Stats, error) {
	requires, replaceAny, replaceExact, err := directives(data)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf("parse %s: %w", path, err)
	}

	var (
		pkgs  []pkgmeta.Package
		stats cyclonedx.Stats
	)
	for _, r := range requires {
		stats.Components++

		name, version := r.path, r.version
		if rep, ok := lookupReplace(r, replaceAny, replaceExact); ok {
			if rep.filesystem {
				name, version = "", ""
			} else {
				name, version = rep.path, rep.version
			}
		}

		if strings.TrimSpace(version) == "" {
			// Not a version any comparer can place inside a range - a
			// filesystem replace's right-hand side, a require line missing
			// its version field, or a module path this scan could not
			// resolve (a quoted path split apart by an internal space, most
			// likely). Counting it as cataloged would claim it was
			// evaluated when it was not; dropping it silently would remove
			// it from the inventory without removing it from the count of
			// what was seen.
			stats.SkippedNoVersion++
			continue
		}

		stats.Cataloged++
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      name,
			Version:   version,
			Type:      "golang",
			Ecosystem: "Go",
			PURL:      "pkg:golang/" + name + "@" + version,
			Locations: []pkgmeta.Location{{Path: path}},
		})
	}

	return pkgmeta.Target{Packages: pkgs}, stats, nil
}

// lookupReplace resolves the replace directive that applies to r, if any.
// A version-qualified replace (`replace A v1.0.0 => ...`) is checked first
// because it is the more specific directive; an unqualified one
// (`replace A => ...`) applies to whatever version A was required at.
func lookupReplace(r requirement, replaceAny, replaceExact map[string]replacement) (replacement, bool) {
	if rep, ok := replaceExact[r.path+"@"+r.version]; ok {
		return rep, true
	}
	rep, ok := replaceAny[r.path]
	return rep, ok
}

// isBlockDirective reports whether keyword is one of the four directives
// that accept a `keyword ( ... )` block form.
func isBlockDirective(keyword string) bool {
	switch keyword {
	case "require", "replace", "exclude", "retract":
		return true
	default:
		return false
	}
}

// directives scans go.mod line by line and collects every require and
// replace directive. go.mod is line-oriented: require, replace, exclude and
// retract each have a single-line form and a `keyword ( ... )` block form, so
// blockKind tracks which directive - if any - the current line is inside.
//
// A malformed replace directive, an unterminated block, or a block opened
// while another is already open are all reported as an error rather than
// guessed at: each would otherwise either fabricate a package (a directive
// keyword misread as a module path) or silently redirect nothing while the
// replaced-away module keeps reporting as itself - a false positive on code
// that is not there, paired with a silent false negative on the code that is.
func directives(data []byte) (requires []requirement, replaceAny, replaceExact map[string]replacement, err error) {
	replaceAny = map[string]replacement{}
	replaceExact = map[string]replacement{}

	blockKind := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(stripComment(scanner.Text()))
		if line == "" {
			continue
		}

		if blockKind != "" {
			if line == ")" {
				blockKind = ""
				continue
			}
			// Blocks do not nest in go.mod. A line that itself looks like it
			// is opening another directive block would otherwise be parsed
			// as an ordinary body line - fabricating a package named after
			// the keyword (e.g. "exclude"@"(") - and then close the OUTER
			// block early on the next ")". Neither degradation is safe, so
			// this is reported rather than guessed at.
			if k, r := splitKeyword(line); isBlockDirective(k) && strings.TrimSpace(r) == "(" {
				return nil, nil, nil, fmt.Errorf("go.mod: %q opens a block while a %s block is still open", line, blockKind)
			}
			if aerr := apply(blockKind, line, &requires, replaceAny, replaceExact); aerr != nil {
				return nil, nil, nil, aerr
			}
			continue
		}

		keyword, rest := splitKeyword(line)
		switch keyword {
		case "require", "replace", "exclude", "retract":
			rest = strings.TrimSpace(rest)
			if rest == "(" {
				blockKind = keyword
				continue
			}
			if strings.HasPrefix(rest, "(") {
				// A block's opening line is always the keyword alone
				// followed by "(" and nothing else (a trailing comment
				// aside, already stripped by now). Content crammed onto
				// the same line - `require(path version)` - is not valid
				// go.mod; go itself rejects it. Falling through to
				// ordinary single-line parsing would fabricate a package
				// from the mangled remainder (a leading "(" stuck to the
				// path, a trailing ")" stuck to the version) instead of
				// refusing it.
				return nil, nil, nil, fmt.Errorf("go.mod: malformed %s directive: %q", keyword, line)
			}
			if aerr := apply(keyword, rest, &requires, replaceAny, replaceExact); aerr != nil {
				return nil, nil, nil, aerr
			}
		default:
			// module, go, toolchain, and anything else this parser does not
			// recognize (godebug, tool, ...) name no package. In particular
			// `go 1.26` and `toolchain go1.26.4` are a language floor and a
			// build request, not a fact about any artifact (D24) - reporting
			// either as a package would claim a version nothing was ever
			// built with.
		}
	}
	if serr := scanner.Err(); serr != nil {
		return nil, nil, nil, serr
	}
	if blockKind != "" {
		// EOF with a block still open - a truncated or conflict-mangled
		// go.mod. Left unchecked, every directive that follows (a module
		// line, `go`, `toolchain`, another require) would be swallowed as a
		// body line of the still-open block and parsed as a `path version`
		// pair - reproducing the D24 mistake (`go` reported as a package)
		// from a broken file rather than a code bug.
		return nil, nil, nil, fmt.Errorf("go.mod: unterminated %s ( ... ) block", blockKind)
	}
	return requires, replaceAny, replaceExact, nil
}

// apply processes one directive body: either the remainder of a single-line
// directive, or one line inside a `keyword ( ... )` block. A block line
// carries no keyword of its own, so both forms share this parsing.
func apply(keyword, body string, requires *[]requirement, replaceAny, replaceExact map[string]replacement) error {
	switch keyword {
	case "require":
		fields := tokenize(body)
		var path, version string
		if len(fields) >= 1 {
			p, ok := fields[0].modulePath()
			if !ok {
				// Not a module path at all. Two shapes reach here and they
				// want opposite answers.
				//
				// A quoted path this whitespace-based scan split apart is a
				// path we cannot READ - the file is fine, the parser is not -
				// so it falls through as a counted skip below.
				//
				// A first field that could never be a module path means the
				// FILE is broken: conflict markers, or a directive keyword
				// indented inside a block. `go mod edit -json` rejects both
				// ("require <<<<<<<: version "HEAD" invalid"), and so does
				// this. Counting them as skips instead would inflate
				// Components with phantom packages and make a merge-broken
				// go.mod look like a scan with three things it could not
				// evaluate, which is a different and less actionable claim
				// than "this file is not valid".
				if !fields[0].quoted {
					return fmt.Errorf("require %s: not a module path", fields[0].raw)
				}
			} else {
				path = p
				if len(fields) >= 2 {
					// The version is a go.mod string too: `"v0.1.0"` is
					// v0.1.0 to `go mod edit -json`, and handing the
					// quotes to the comparer made every advisory
					// unorderable (QA 2026-12-02 E1). One that cannot be
					// unquoted is no version, a counted skip.
					version = fields[1].value()
				}
			}
		}
		*requires = append(*requires, requirement{path: path, version: version})

	case "replace":
		oldPath, oldVersion, rep, outcome := parseReplace(body)
		switch outcome {
		case replaceMalformed:
			// A replace directive whose shape cannot be recognized (no
			// "=>", or a right-hand side that is neither one field nor two,
			// and not a quoted value split apart by whitespace) is not a
			// case this scan can degrade safely from: the require entry it
			// was meant to redirect would otherwise keep reporting as
			// itself, unreplaced - a false positive on code that is not
			// there, paired with a silent miss of the code that is.
			return fmt.Errorf("go.mod: malformed replace directive: %q", body)
		case replaceUnkeyed:
			// The left-hand module path itself could not be resolved, so
			// there is no key to register a replacement under. Not an
			// error - the real go tool accepts a quoted path containing a
			// space - and not a false positive either: the require line
			// (if any) for that same malformed path already degrades to
			// its own counted skip independently, the same way F4 handles
			// an unresolvable require path.
		case replaceOK:
			if oldVersion == "" {
				replaceAny[oldPath] = rep
			} else {
				replaceExact[oldPath+"@"+oldVersion] = rep
			}
		}

	case "exclude", "retract":
		// Neither changes what is linked into a build: exclude removes one
		// version from consideration during resolution, retract is a
		// module author's advisory against its own past release. Nothing to
		// report from either.
	}
	return nil
}

// replaceOutcome classifies what parseReplace determined about one replace
// directive body.
type replaceOutcome int

const (
	// replaceMalformed: the directive's shape could not be recognized at
	// all - no "=>", or a right-hand side that is neither one field nor
	// two, with no quoted value split by whitespace to blame it on. Not
	// safe to fall through: the require entry it was meant to redirect
	// would otherwise keep reporting as itself, unreplaced.
	replaceMalformed replaceOutcome = iota
	// replaceUnkeyed: the left-hand module path itself is not one this scan
	// can key on - a quoted path containing a space, or one that cannot be
	// unquoted. There is no key to register a replacement under, so this
	// directive contributes nothing; the require line for that same path
	// degrades to its own counted skip.
	replaceUnkeyed
	// replaceOK: oldPath/oldVersion/rep are valid and should be registered.
	replaceOK
)

// parseReplace splits a replace directive body on its "=>" token, as go.mod's
// own grammar does. The right-hand side's token count decides its shape: two
// tokens is a module and a version, one is a filesystem path with no
// version. oldVersion is empty when the left-hand side named no version (an
// unqualified replace).
//
// A quoted value containing a space - most often a filesystem path like
// "../my dir" or "C:\Users\John Doe" - is one token (see tokenize), so a
// local replace into such a path is a filesystem replacement, as the real
// go tool reads it.
func parseReplace(body string) (oldPath, oldVersion string, rep replacement, outcome replaceOutcome) {
	tokens := tokenize(body)
	arrow := -1
	for i, t := range tokens {
		// raw keeps a quoted token's quotes, so `"=>"` is never the arrow.
		if t.raw == "=>" {
			arrow = i
			break
		}
	}
	if arrow < 0 {
		return "", "", replacement{}, replaceMalformed
	}

	left, right := tokens[:arrow], tokens[arrow+1:]
	if len(left) == 0 {
		return "", "", replacement{}, replaceMalformed
	}
	oldPath, pathOK := left[0].modulePath()
	if !pathOK {
		return "", "", replacement{}, replaceUnkeyed
	}
	if len(left) >= 2 {
		// Unquoted like every other go.mod string. Kept verbatim, the
		// quoted `"v0.58.0"` keyed the replacement under a version no
		// require carries, so the module scanned as itself instead of
		// what replaced it (QA 2026-12-02 E1); a version that really
		// differs still matches nothing, as it must.
		oldVersion = left[1].value()
	}

	if len(right) == 0 {
		return "", "", replacement{}, replaceMalformed
	}
	switch len(right) {
	case 1:
		// Also an unterminated quote, which tokenize returns as one last
		// token: go rejects that file, and the value could only be a
		// filesystem path Parse discards anyway.
		return oldPath, oldVersion, replacement{filesystem: true}, replaceOK
	case 2:
		newPath, newPathOK := right[0].modulePath()
		if !newPathOK {
			return "", "", replacement{}, replaceMalformed
		}
		return oldPath, oldVersion, replacement{path: newPath, version: right[1].value()}, replaceOK
	default:
		return "", "", replacement{}, replaceMalformed
	}
}

// token is one go.mod argument. go.mod's lexer (golang.org/x/mod/modfile)
// reads an interpreted "..." or raw `...` string as ONE token, spaces and
// all, and every argument of require and replace -- paths and versions
// alike -- is unquoted before use. Splitting on whitespace instead cut a
// quoted path with a space in two and kept the quotes on a quoted version.
type token struct {
	raw    string // as written
	val    string // unquoted when quoted and ok, raw otherwise
	quoted bool   // opened with " or `
	ok     bool   // false for a quote that never closes or cannot be unquoted
}

// value is the token's string value, or "" when it was quoted and could not
// be read: no value at all, rather than one with stray quotes in it.
func (t token) value() string {
	if t.quoted && !t.ok {
		return ""
	}
	return t.val
}

// modulePath resolves a module-path token: the unquoted value, which must
// also look like a module path. A quote that never closes, or an invalid
// escape inside one, is not a path: reporting it with a stray quote would
// catalog unusable data as though it were real.
func (t token) modulePath() (string, bool) {
	if t.quoted && !t.ok {
		return "", false
	}
	return t.val, looksLikeModulePath(t.val)
}

// tokenize splits a directive body into go.mod tokens.
func tokenize(s string) []token {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		switch c {
		case '"':
			j := i + 1
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				out = append(out, token{raw: s[i:], val: s[i:], quoted: true})
				return out
			}
			raw := s[i : j+1]
			u, err := strconv.Unquote(raw)
			out = append(out, token{raw: raw, val: u, quoted: true, ok: err == nil})
			i = j + 1
		case '`':
			j := strings.IndexByte(s[i+1:], '`')
			if j < 0 {
				out = append(out, token{raw: s[i:], val: s[i:], quoted: true})
				return out
			}
			raw := s[i : i+j+2]
			out = append(out, token{raw: raw, val: raw[1 : len(raw)-1], quoted: true, ok: true})
			i += j + 2
		default:
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' && s[j] != '\n' {
				j++
			}
			out = append(out, token{raw: s[i:j], val: s[i:j], ok: true})
			i = j
		}
	}
	return out
}

// splitKeyword returns the first token of line and everything after it,
// unsplit. line has already had comments stripped and been trimmed, so the
// first token is the directive keyword. A token ends at whitespace OR at an
// unspaced "(" - `require(` opens a block exactly as `require (` does, and
// splitting on whitespace alone would read "require(" as one unrecognized
// keyword and silently ignore the entire block.
func splitKeyword(line string) (keyword, rest string) {
	i := strings.IndexAny(line, " \t(")
	if i < 0 {
		return line, ""
	}
	if line[i] == '(' {
		return line[:i], line[i:]
	}
	return line[:i], line[i+1:]
}

// stripComment removes a trailing "//" comment, but only outside a quoted
// string: a module path may itself be a quoted string, and "//" inside one is
// not a comment.
func stripComment(line string) string {
	var out strings.Builder
	inString := false
	escaped := false
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if inString {
			out.WriteRune(c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out.WriteRune(c)
			continue
		}
		if c == '/' && i+1 < len(runes) && runes[i+1] == '/' {
			break
		}
		out.WriteRune(c)
	}
	return out.String()
}

// looksLikeModulePath reports whether a field could be a module path at all.
//
// It exists because a block body carries no keyword of its own, so ANY line
// shaped like `word word` inside `require ( ... )` becomes a path/version
// pair. A merge-conflicted go.mod is the case that matters:
//
//	require (
//	<<<<<<< HEAD
//	        github.com/a/b v1.0.0
//	=======
//	        github.com/a/b v2.0.0
//	>>>>>>> other
//	)
//
// Without this, "<<<<<<<"@"HEAD" and ">>>>>>>"@"other" are cataloged and
// counted as EVALUATED — two fabricated packages reported as cleanly checked,
// on a file the merge left broken. The real requires are still evaluated, so
// it is not a false negative; it is a scan claiming to have checked things
// that do not exist.
//
// The rule is the module-path grammar's character set: ASCII letters, digits,
// and -._~+/ (golang.org/x/mod/module). Conflict markers fail on < > =, and a
// bare directive keyword accidentally reaching here is rejected separately
// below, since "replace" is spelled with perfectly legal characters.
func looksLikeModulePath(s string) bool {
	if s == "" {
		return false
	}
	switch s {
	case "require", "replace", "exclude", "retract", "module", "go", "toolchain", "godebug", "tool":
		// `replace A => B v2.0.0` indented inside a require block would
		// otherwise catalog "replace"@"A".
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '~' || c == '+' || c == '/':
		default:
			return false
		}
	}
	return true
}
