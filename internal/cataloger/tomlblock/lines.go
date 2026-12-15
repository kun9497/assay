package tomlblock

import (
	"bytes"
	"fmt"
	"strings"
)

// Lines returns the lines of a TOML file that a line reader may act on: each
// with its comment removed and its whitespace trimmed, and none of the lines
// that lie inside a multi-line string or inside a value - an array or inline
// table - that an earlier line opened. Empty lines are dropped.
//
// Telling a comment from a '#' inside a string is what this is for. TOML lets
// a comment follow a table header (`[[package]] # locked`), and a reader that
// compared the raw line with "[[package]]" took it for some other table: the
// block closed, its name and version were read as nobody's, and requests
// 2.20.0 left uv.lock, poetry.lock and Cargo.lock inventories alike with
// nothing marked incomplete (QA E3). Cutting at the first '#' instead would
// truncate a URL fragment inside a quoted value.
//
// A file this cannot follow is an error, not a shorter list: a string that
// does not close on its line, a multi-line string or a bracket that does not
// close before the end of the file, or a bracket that closes more than was
// opened. Each is invalid TOML, and each would otherwise leave the lines
// after it read as something they are not - or not read at all, and the
// packages on them gone without a count.
//
// A line at table level that is neither a header nor a `key = value` pair
// is an error too (checkAssignment): every reader skipped one, so a stray
// line made an empty or shorter lock of a file that is not TOML.
func Lines(data []byte) ([]string, error) {
	var (
		out []string
		lx  lexer
	)
	n := 0
	for raw := range bytes.Lines(data) {
		n++
		line := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		top := lx.multi == "" && lx.depth == 0
		code, err := lx.line(line, top && strings.HasPrefix(strings.TrimSpace(line), "["))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if !top {
			// Inside a multi-line string or an open array or inline table:
			// content of a value, never a header or an assignment.
			continue
		}
		code = strings.TrimSpace(code)
		if code == "" {
			continue
		}
		if !strings.HasPrefix(code, "[") {
			if err := checkAssignment(code); err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
		}
		out = append(out, code)
	}
	switch {
	case lx.multi != "":
		return nil, fmt.Errorf("a multi-line string opened with %s is never closed", lx.multi)
	case lx.depth != 0:
		return nil, fmt.Errorf("an array or inline table is never closed")
	}
	return out, nil
}

// checkAssignment refuses a line that TOML cannot hold at table level: it is
// a table header or a `key = value` pair, nothing else. Every reader here
// skipped such a line as one it did not read, so `package = []` followed by
// `invalid input` was an empty poetry.lock, exit 0, and a stray line inside
// a Cargo.lock or uv.lock block went unremarked (review after db37d0c3).
// What it refuses is the key side only: no '=' outside a quoted key, a key
// part that is empty, a bare part holding whitespace, a quote, a bracket, a
// brace, '#' or '=', and an empty value. A malformed VALUE after a
// well-formed key (`x = not toml`) is not refused here -- telling it apart
// is a TOML value parser this package does not try to be -- and no reader
// takes a field from one: each reads only quoted scalars (stringField,
// parseQuotedAssignment), so such a line yields no field rather than a
// wrong one.
func checkAssignment(code string) error {
	eq, quote := -1, byte(0)
	for i := 0; i < len(code) && eq < 0; i++ {
		c := code[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '=':
			eq = i
		}
	}
	if eq < 0 {
		return fmt.Errorf("%q is neither a table header nor a key = value assignment", code)
	}
	for _, part := range splitDotted(code[:eq]) {
		part = strings.TrimFunc(part, isTOMLSpace)
		quoted := len(part) >= 2 && (part[0] == '"' || part[0] == '\'') && part[len(part)-1] == part[0]
		if !quoted && (part == "" || strings.ContainsAny(part, " \t\"'[]{}#=")) {
			return fmt.Errorf("%q does not begin with a key TOML accepts", code)
		}
	}
	if strings.TrimFunc(code[eq+1:], isTOMLSpace) == "" {
		return fmt.Errorf("%q assigns no value", code)
	}
	return nil
}

// isTOMLSpace is TOML's whitespace: space and tab, nothing else.
func isTOMLSpace(r rune) bool { return r == ' ' || r == '\t' }

// lexer carries the state one line leaves for the next: an open multi-line
// string's delimiter, and how many value brackets are open.
type lexer struct {
	multi string
	depth int
}

// line consumes one physical line and returns it with its comment removed.
// header is set for a table header line, whose brackets are the header's own
// and are not counted as a value's. Counting them anyway changes nothing a
// test can see - a header Header accepts balances its own brackets, and one
// that does not is refused either way - so mutating the flag survives; it
// is kept so that the depth means what its name says.
func (lx *lexer) line(s string, header bool) (string, error) {
	var code strings.Builder
	for i := 0; i < len(s); {
		if lx.multi != "" {
			end := closeMulti(s[i:], lx.multi)
			if end < 0 {
				return code.String(), nil
			}
			i += end
			lx.multi = ""
			continue
		}
		c := s[i]
		switch {
		case c == '#':
			return code.String(), nil
		case strings.HasPrefix(s[i:], `"""`), strings.HasPrefix(s[i:], `'''`):
			lx.multi = s[i : i+3]
			code.WriteString(lx.multi)
			i += 3
			continue
		case c == '"' || c == '\'':
			end := closeQuote(s[i+1:], c)
			if end < 0 {
				return "", fmt.Errorf("a string opened with %c is not closed on its line", c)
			}
			code.WriteString(s[i : i+2+end])
			i += 2 + end
			continue
		case !header && (c == '[' || c == '{'):
			lx.depth++
		case !header && (c == ']' || c == '}'):
			lx.depth--
			if lx.depth < 0 {
				return "", fmt.Errorf("%c closes a bracket that was never opened", c)
			}
		}
		code.WriteByte(c)
		i++
	}
	return code.String(), nil
}

// closeQuote returns the index in s of the quote q that ends a single-line
// string, or -1. A basic string ("...") honours backslash escapes; a literal
// one ('...') has none.
func closeQuote(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if q == '"' {
				i++
			}
		case q:
			return i
		}
	}
	return -1
}

// closeMulti returns the index in s just past the delimiter that ends an open
// multi-line string, or -1. Up to two quotes may directly precede the closing
// three and are content (`""""` ends a string with one quote in it).
func closeMulti(s, delim string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && delim == `"""` {
			i++
			continue
		}
		if strings.HasPrefix(s[i:], delim) {
			end := i + 3
			for k := 0; k < 2 && end < len(s) && s[end] == delim[0]; k++ {
				end++
			}
			return end
		}
	}
	return -1
}

// Header parses a table header line as Lines returns it: `[[package]]` gives
// ("package", true), `[ package . "source" ]` gives ("package.source",
// false). ok is false for a line that is not a header TOML accepts in this
// subset - an empty key part, or anything after the closing bracket.
//
// The key is normalized the way TOML defines it, not the way it is spelled:
// whitespace around a bracket or a dot is not part of it, and a quoted part
// names the same key as the bare one. Comparing the line's text with
// "[[package]]" refused every spelling but one.
func Header(line string) (key string, array bool, ok bool) {
	inner, isArray := strings.CutPrefix(line, "[[")
	if isArray {
		inner, ok = strings.CutSuffix(inner, "]]")
	} else {
		inner, ok = strings.CutPrefix(line, "[")
		if ok {
			inner, ok = strings.CutSuffix(inner, "]")
		}
	}
	if !ok {
		return "", false, false
	}
	var parts []string
	for _, part := range splitDotted(inner) {
		part = strings.TrimSpace(part)
		if len(part) >= 2 && (part[0] == '"' || part[0] == '\'') && part[len(part)-1] == part[0] {
			if part[0] == '"' && strings.ContainsRune(part, '\\') {
				// An escape this reader does not decode: refused rather than
				// compared undecoded.
				return "", false, false
			}
			part = part[1 : len(part)-1]
		} else if part == "" || strings.ContainsAny(part, "\"'[] \t") {
			return "", false, false
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "."), isArray, true
}

// splitDotted splits a dotted key on the dots outside quotes.
func splitDotted(s string) []string {
	var (
		parts []string
		start int
		quote byte
	)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '.':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}
