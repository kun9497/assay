package tomlblock

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Table is a TOML table: [name], one element of [[name]], an inline table,
// or the document itself. A value in it is a string, an int64, a float64, a
// bool, a Datetime, an []any or a *Table.
type Table struct {
	vals map[string]any
	kind tableKind
}

// Datetime is a TOML date, time or both, kept as written: nothing here
// compares one, and a reader only has to know it is not a string.
type Datetime string

// tableKind is how a table came to be, which is what decides whether a later
// line may add to it.
type tableKind int

const (
	implicit tableKind = iota // a parent a header names in passing; may still get its own header
	explicit                  // has had its header
	dotted                    // made by a dotted key
	inline                    // {...}, complete where it is written
)

// tableArray is an array [[name]] headers are building, told apart from a
// value array while parsing because only the former may be appended to.
type tableArray struct{ tables []*Table }

func newTable(k tableKind) *Table { return &Table{vals: map[string]any{}, kind: k} }

// Len is how many keys the table holds.
func (t *Table) Len() int { return len(t.vals) }

// Get returns the value of key, and whether the table has it.
func (t *Table) Get(key string) (any, bool) {
	v, ok := t.vals[key]
	if a, isArray := v.(*tableArray); isArray {
		out := make([]any, len(a.tables))
		for i, e := range a.tables {
			out[i] = e
		}
		return out, true
	}
	return v, ok
}

// maxDepth bounds how deep arrays and inline tables nest. The parser
// recurses, and Go ends the whole program when a stack outgrows its limit.
const maxDepth = 256

// Parse reads a whole TOML document, or fails naming the line. It is TOML
// 1.0, with what TOML 1.1 adds: a line break and a trailing comma in an
// inline table, \e and \xHH, and a time without seconds.
//
// It reads all of TOML because reading part of it went wrong four times. The
// line scanner before it matched the text of a header, then of a key, then
// of a value, and each TOML spelling it had not met was another project's
// package, a git fork judged as a release, or a damaged lock read as an
// empty one. Here a document means what TOML says it means, or is an error.
func Parse(data []byte) (*Table, error) {
	// Cargo's and uv's own reader drops a byte order mark.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	p := &parser{s: string(data)}
	if !utf8.ValidString(p.s) {
		return nil, errors.New("the document is not UTF-8")
	}
	root := newTable(explicit)
	if err := p.document(root); err != nil {
		return nil, fmt.Errorf("line %d: %w", 1+strings.Count(p.s[:min(p.i, len(p.s))], "\n"), err)
	}
	return root, nil
}

type parser struct {
	s     string
	i     int
	depth int
}

func (p *parser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *parser) has(prefix string) bool { return strings.HasPrefix(p.s[p.i:], prefix) }

func (p *parser) take(prefix string) bool {
	if p.has(prefix) {
		p.i += len(prefix)
		return true
	}
	return false
}

// blanks skips TOML's whitespace: space and tab, nothing else.
func (p *parser) blanks() {
	for p.peek() == ' ' || p.peek() == '\t' {
		p.i++
	}
}

// newline takes one line break, LF or CRLF.
func (p *parser) newline() bool { return p.take("\n") || p.take("\r\n") }

// comment skips a comment, if one starts here, up to its line break.
func (p *parser) comment() error {
	if p.peek() != '#' {
		return nil
	}
	for p.i < len(p.s) && !p.has("\n") && !p.has("\r\n") {
		if isControl(p.s[p.i]) {
			return fmt.Errorf("a comment holds the control character %#02x", p.s[p.i])
		}
		p.i++
	}
	return nil
}

// isControl reports a byte TOML allows in no string and no comment.
func isControl(c byte) bool { return (c < 0x20 && c != '\t') || c == 0x7f }

// gaps skips blanks, comments and line breaks: what may stand between the
// elements of an array or an inline table.
func (p *parser) gaps() error {
	for {
		p.blanks()
		if err := p.comment(); err != nil {
			return err
		}
		if !p.newline() {
			return nil
		}
	}
}

// endOfLine requires that nothing but a comment is left on the line. The
// line break itself is taken only after the check, so an error names the
// line it is on.
func (p *parser) endOfLine() error {
	p.blanks()
	if err := p.comment(); err != nil {
		return err
	}
	if p.i < len(p.s) && !p.newline() {
		return fmt.Errorf("%s follows a complete header or value", p.rest())
	}
	return nil
}

// rest quotes the start of what is left of the line, for an error. It is cut
// short, and stops at a quote: a value may hold a credential.
func (p *parser) rest() string {
	s := p.s[p.i:]
	if j := strings.IndexAny(s, "\r\n\"'"); j >= 0 {
		s = s[:j]
	}
	if r := []rune(s); len(r) > 20 {
		s = string(r[:20]) + "..."
	}
	return strconv.Quote(s)
}

func (p *parser) document(root *Table) error {
	cur := root
	for p.i < len(p.s) {
		p.blanks()
		switch {
		case p.peek() == '#' || p.has("\n") || p.has("\r\n") || p.i == len(p.s):
			if err := p.endOfLine(); err != nil {
				return err
			}
			continue
		case p.peek() == '[':
			t, err := p.header(root)
			if err != nil {
				return err
			}
			cur = t
		default:
			if err := p.assignment(cur); err != nil {
				return err
			}
		}
		if err := p.endOfLine(); err != nil {
			return err
		}
	}
	return nil
}

// header reads [a.b] or [[a.b]] and returns the table the lines under it
// belong to.
func (p *parser) header(root *Table) (*Table, error) {
	open, closing := "[", "]"
	if p.has("[[") {
		open, closing = "[[", "]]"
	}
	p.take(open)
	key, err := p.key()
	if err != nil {
		return nil, fmt.Errorf("table header: %w", err)
	}
	if !p.take(closing) {
		return nil, fmt.Errorf("a table header opened with %s is not closed with %s", open, closing)
	}
	t := root
	for _, part := range key[:len(key)-1] {
		switch v := t.vals[part].(type) {
		case nil:
			next := newTable(implicit)
			t.vals[part] = next
			t = next
		case *Table:
			if v.kind == inline {
				return nil, fmt.Errorf("a table header adds to the inline table %q", part)
			}
			t = v
		case *tableArray:
			t = v.tables[len(v.tables)-1]
		default:
			return nil, fmt.Errorf("a table header names %q, which is a value", part)
		}
	}
	last := key[len(key)-1]
	have := t.vals[last]
	next := newTable(explicit)
	if open == "[[" {
		switch v := have.(type) {
		case nil:
			t.vals[last] = &tableArray{tables: []*Table{next}}
		case *tableArray:
			v.tables = append(v.tables, next)
		default:
			return nil, fmt.Errorf("%q is already something other than an array of tables", last)
		}
		return next, nil
	}
	switch v := have.(type) {
	case nil:
		t.vals[last] = next
		return next, nil
	case *Table:
		if v.kind == implicit {
			v.kind = explicit
			return v, nil
		}
	}
	return nil, fmt.Errorf("%q is defined twice", last)
}

// key reads a possibly dotted key and the blanks around it.
func (p *parser) key() ([]string, error) {
	var parts []string
	for {
		p.blanks()
		var part string
		switch c := p.peek(); {
		case c == '"' || c == '\'':
			if p.has(`"""`) || p.has(`'''`) {
				return nil, errors.New("a multi-line string is not a key")
			}
			s, err := p.str()
			if err != nil {
				return nil, err
			}
			part = s
		default:
			start := p.i
			for isBare(p.peek()) {
				p.i++
			}
			if part = p.s[start:p.i]; part == "" {
				return nil, fmt.Errorf("%s is not a key TOML accepts", p.rest())
			}
		}
		parts = append(parts, part)
		if len(parts) > maxDepth {
			return nil, errors.New("a key has too many parts")
		}
		p.blanks()
		if !p.take(".") {
			return parts, nil
		}
	}
}

func isBare(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// assignment reads one `key = value` into t.
func (p *parser) assignment(t *Table) error {
	key, err := p.key()
	if err != nil {
		return err
	}
	if !p.take("=") {
		return fmt.Errorf("a line beginning with the key %q is neither a table header nor a key = value assignment", strings.Join(key, "."))
	}
	p.blanks()
	v, err := p.value()
	if err != nil {
		return err
	}
	for _, part := range key[:len(key)-1] {
		switch have := t.vals[part].(type) {
		case nil:
			next := newTable(dotted)
			t.vals[part] = next
			t = next
		case *Table:
			if have.kind != dotted && have.kind != implicit {
				return fmt.Errorf("a dotted key adds to the table %q, which is defined elsewhere", part)
			}
			have.kind = dotted
			t = have
		default:
			return fmt.Errorf("a dotted key goes through %q, which is not a table", part)
		}
	}
	last := key[len(key)-1]
	if _, dup := t.vals[last]; dup {
		return fmt.Errorf("%q is defined twice", last)
	}
	t.vals[last] = v
	return nil
}

func (p *parser) value() (any, error) {
	switch c := p.peek(); c {
	case '"', '\'':
		return p.str()
	case '[', '{':
		if p.depth++; p.depth > maxDepth {
			return nil, errors.New("arrays and inline tables nest too deep")
		}
		defer func() { p.depth-- }()
		p.i++
		if c == '[' {
			return p.array()
		}
		return p.inlineTable()
	}
	return p.scalar()
}

func (p *parser) array() ([]any, error) {
	out := []any{}
	for {
		if err := p.gaps(); err != nil {
			return nil, err
		}
		if p.take("]") {
			return out, nil
		}
		if p.i == len(p.s) {
			return nil, errors.New("an array is never closed")
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		if err := p.gaps(); err != nil {
			return nil, err
		}
		if !p.take(",") && p.peek() != ']' {
			if p.i == len(p.s) {
				return nil, errors.New("an array is never closed")
			}
			return nil, fmt.Errorf("%s follows an array element", p.rest())
		}
	}
}

func (p *parser) inlineTable() (*Table, error) {
	t := newTable(inline)
	for {
		if err := p.gaps(); err != nil {
			return nil, err
		}
		if p.take("}") {
			seal(t)
			return t, nil
		}
		if p.i == len(p.s) {
			return nil, errors.New("an inline table is never closed")
		}
		if err := p.assignment(t); err != nil {
			return nil, err
		}
		if err := p.gaps(); err != nil {
			return nil, err
		}
		if !p.take(",") && p.peek() != '}' {
			if p.i == len(p.s) {
				return nil, errors.New("an inline table is never closed")
			}
			return nil, fmt.Errorf("%s follows a value in an inline table", p.rest())
		}
	}
}

// seal closes the tables dotted keys made inside an inline table: they are
// as complete as it is.
func seal(t *Table) {
	t.kind = inline
	for _, v := range t.vals {
		if sub, ok := v.(*Table); ok && sub.kind == dotted {
			seal(sub)
		}
	}
}

// str reads a string of any of the four forms.
func (p *parser) str() (string, error) {
	quote := p.s[p.i : p.i+1]
	multi := p.has(strings.Repeat(quote, 3))
	delim := quote
	if multi {
		delim = strings.Repeat(quote, 3)
	}
	p.i += len(delim)
	if multi {
		p.newline() // one straight after the opening is not content
	}
	var b strings.Builder
	for {
		if p.i == len(p.s) || !multi && (p.has("\n") || p.has("\r\n")) {
			if multi {
				return "", errors.New("a multi-line string is never closed")
			}
			return "", errors.New("a string is not closed on its line")
		}
		if p.take(delim) {
			// Up to two quotes straight before the closing three are content.
			for k := 0; multi && k < 2 && p.take(quote); k++ {
				b.WriteString(quote)
			}
			return b.String(), nil
		}
		c := p.s[p.i]
		switch {
		case multi && p.newline():
			b.WriteByte('\n')
		case isControl(c):
			return "", fmt.Errorf("a string holds the control character %#02x", c)
		case c == '\\' && quote == `"`:
			p.i++
			if err := p.escape(&b, multi); err != nil {
				return "", err
			}
		default:
			b.WriteByte(c)
			p.i++
		}
	}
}

var simpleEscapes = map[byte]byte{'b': '\b', 't': '\t', 'n': '\n', 'f': '\f', 'r': '\r', 'e': 0x1b, '"': '"', '\\': '\\'}

// escape reads what follows a backslash in a basic string.
func (p *parser) escape(b *strings.Builder, multi bool) error {
	c := p.peek()
	if r, ok := simpleEscapes[c]; ok {
		p.i++
		b.WriteByte(r)
		return nil
	}
	if digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[c]; digits > 0 {
		p.i++
		if p.i+digits > len(p.s) {
			return errors.New("an escape is cut short")
		}
		n, err := strconv.ParseUint(p.s[p.i:p.i+digits], 16, 32)
		if err != nil || !utf8.ValidRune(rune(n)) || n > utf8.MaxRune {
			return errors.New("an escape does not name a character")
		}
		p.i += digits
		b.WriteRune(rune(n))
		return nil
	}
	if multi {
		// A backslash that ends its line drops the break and all the
		// whitespace after it.
		p.blanks()
		if p.newline() {
			for p.peek() == ' ' || p.peek() == '\t' || p.has("\n") || p.has("\r\n") {
				p.i++
			}
			return nil
		}
	}
	return errors.New("a string holds an escape TOML does not define")
}

var (
	reInt   = regexp.MustCompile(`^([+-]?(0|[1-9](_?[0-9])*)|0x[0-9A-Fa-f](_?[0-9A-Fa-f])*|0o[0-7](_?[0-7])*|0b[01](_?[01])*)$`)
	reFloat = regexp.MustCompile(`^[+-]?(0|[1-9](_?[0-9])*)(\.[0-9](_?[0-9])*)?([eE][+-]?[0-9](_?[0-9])*)?$`)
	reDate  = regexp.MustCompile(`^([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$`)
	reTime  = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9](:([0-5][0-9]|60)(\.[0-9]+)?)?$`)
	reZone  = regexp.MustCompile(`([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

// scalar reads an unquoted value: a boolean, a number or a date.
func (p *parser) scalar() (any, error) {
	start := p.i
	word := func() {
		for c := p.peek(); isBare(c) || c == '+' || c == '.' || c == ':'; c = p.peek() {
			p.i++
		}
	}
	word()
	if reDate.MatchString(p.s[start:p.i]) && p.peek() == ' ' && p.i+1 < len(p.s) && p.s[p.i+1] >= '0' && p.s[p.i+1] <= '9' {
		// A space may stand for the T between a date and a time.
		p.i++
		word()
	}
	w := p.s[start:p.i]
	plain := strings.ReplaceAll(w, "_", "")
	switch {
	case w == "":
		p.i = start
		if r := p.rest(); r != `""` {
			return nil, fmt.Errorf("%s is not a value", r)
		}
		return nil, errors.New("a key is assigned no value")
	case w == "true" || w == "false":
		return w == "true", nil
	case w == "inf" || w == "+inf" || w == "-inf" || w == "nan" || w == "+nan" || w == "-nan":
		if strings.HasSuffix(w, "nan") {
			return math.NaN(), nil
		}
		return math.Inf(1 - 2*strings.Count(w, "-")), nil
	case reInt.MatchString(w):
		base, digits := 10, plain
		if len(plain) > 2 && plain[0] == '0' {
			base, digits = map[byte]int{'x': 16, 'o': 8, 'b': 2}[plain[1]], plain[2:]
		}
		n, err := strconv.ParseInt(digits, base, 64)
		if err != nil {
			return nil, errors.New("an integer is out of range")
		}
		return n, nil
	case reFloat.MatchString(w):
		f, _ := strconv.ParseFloat(plain, 64) // out of range is an infinity, as TOML's readers give
		return f, nil
	case isDatetime(w):
		return Datetime(w), nil
	}
	p.i = start
	return nil, fmt.Errorf("%s is not a value TOML accepts", p.rest())
}

func isDatetime(w string) bool {
	if reDate.MatchString(w) || reTime.MatchString(w) {
		return true
	}
	if len(w) < 12 || !strings.ContainsRune("Tt ", rune(w[10])) {
		return false
	}
	return reDate.MatchString(w[:10]) && reTime.MatchString(reZone.ReplaceAllString(w[11:], ""))
}
