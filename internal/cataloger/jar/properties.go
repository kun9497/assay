package jar

import (
	"errors"
	"strings"
)

// errMalformedUnicode is java.util.Properties.load's one refusal: a \u not
// followed by four hex digits. The JVM throws on it and loads nothing, so the
// file names no identity anyone could act on.
var errMalformedUnicode = errors.New(`malformed \uxxxx escape`)

// parseProperties reads pom.properties the way java.util.Properties.load
// (InputStream) does, because that is what Maven, the JVM and every tool
// that reads the archive's identity see (QA 2026-12-03 E2). It read only
// "key=value" lines before, so a continuation line or a \u escape -- both
// plain Properties syntax -- gave the JVM org.apache.logging.log4j:log4j-core
// and this cataloger "log4j-\" or "log4j-core", a name no advisory is
// written against: 8 findings became 0 with nothing counted.
//
// The rules, from the Properties.load contract:
//   - the bytes are ISO 8859-1, one byte one character;
//   - a natural line ends at \n, \r or \r\n; a logical line continues past a
//     natural line ending in an odd number of backslashes, and the next line's
//     leading white space (space, \t, \f) is dropped;
//   - a logical line whose first non-white character is # or ! is a comment
//     (a continued line's later natural lines never are);
//   - the key ends at the first unescaped =, : or white space; white space
//     after it, then one = or :, then more white space, are skipped;
//   - escapes: \t \n \r \f, \uXXXX (exactly four hex digits, anything else is
//     the load's IllegalArgumentException, here errMalformedUnicode), and a
//     backslash before any other character is that character;
//   - a later key replaces an earlier one (Properties is a Hashtable).
//
// One deliberate difference: a value's trailing white space is dropped, as it
// was before this parser. The JVM keeps it, but a version of "2.14.1 " is not
// a version any repository serves, and trimming reads it as the build meant.
func parseProperties(data []byte) (map[string]string, error) {
	props := make(map[string]string)
	lines := naturalLines(data)
	for i := 0; i < len(lines); i++ {
		line := trimLeadingPropertySpace(lines[i])
		if line == "" {
			continue
		}
		if line[0] == '#' || line[0] == '!' {
			continue
		}
		var logical strings.Builder
		for {
			if trailingBackslashes(line)%2 == 0 {
				logical.WriteString(line)
				break
			}
			logical.WriteString(line[:len(line)-1])
			i++
			if i >= len(lines) {
				// A continuation at the end of the input: the JVM drops the
				// backslash and ends the line.
				break
			}
			line = trimLeadingPropertySpace(lines[i])
		}
		key, value, err := splitProperty(logical.String())
		if err != nil {
			return nil, err
		}
		props[key] = value
	}
	return props, nil
}

// naturalLines splits data at \n, \r and \r\n, decoding each byte as the
// ISO 8859-1 character of the same value.
func naturalLines(data []byte) []string {
	var (
		lines []string
		cur   []rune
	)
	for i := 0; i < len(data); i++ {
		switch c := data[i]; c {
		case '\n':
			lines = append(lines, string(cur))
			cur = cur[:0]
		case '\r':
			lines = append(lines, string(cur))
			cur = cur[:0]
			if i+1 < len(data) && data[i+1] == '\n' {
				i++
			}
		default:
			cur = append(cur, rune(c))
		}
	}
	if len(cur) > 0 {
		lines = append(lines, string(cur))
	}
	return lines
}

func isPropertySpace(c rune) bool { return c == ' ' || c == '\t' || c == '\f' }

func trimLeadingPropertySpace(s string) string {
	return strings.TrimLeftFunc(s, isPropertySpace)
}

func trailingBackslashes(s string) int {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n
}

// splitProperty separates one logical line into its unescaped key and value.
func splitProperty(line string) (string, string, error) {
	r := []rune(line)
	keyEnd, valueStart := len(r), len(r)
	hasSep, escaped := false, false
	for i, c := range r {
		if !escaped && (c == '=' || c == ':') {
			keyEnd, valueStart, hasSep = i, i+1, true
			break
		}
		if !escaped && isPropertySpace(c) {
			keyEnd, valueStart = i, i+1
			break
		}
		escaped = c == '\\' && !escaped
	}
	for valueStart < len(r) {
		c := r[valueStart]
		if !isPropertySpace(c) {
			if !hasSep && (c == '=' || c == ':') {
				hasSep = true
			} else {
				break
			}
		}
		valueStart++
	}
	key, err := unescapeProperty(r[:keyEnd])
	if err != nil {
		return "", "", err
	}
	value, err := unescapeProperty(r[valueStart:])
	if err != nil {
		return "", "", err
	}
	return key, strings.TrimRightFunc(value, isPropertySpace), nil
}

// unescapeProperty is Properties.loadConvert.
func unescapeProperty(r []rune) (string, error) {
	var b strings.Builder
	for i := 0; i < len(r); i++ {
		c := r[i]
		if c != '\\' {
			b.WriteRune(c)
			continue
		}
		i++
		if i >= len(r) {
			// A lone backslash at the very end: LineReader has already
			// dropped it on the JVM's side, so it says nothing here either.
			break
		}
		switch c = r[i]; c {
		case 'u':
			if i+4 >= len(r) {
				return "", errMalformedUnicode
			}
			var v rune
			for _, h := range r[i+1 : i+5] {
				d, ok := hexDigit(h)
				if !ok {
					return "", errMalformedUnicode
				}
				v = v<<4 | d
			}
			b.WriteRune(v)
			i += 4
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'f':
			b.WriteByte('\f')
		default:
			b.WriteRune(c)
		}
	}
	return b.String(), nil
}

func hexDigit(c rune) (rune, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
