package gomod

import (
	"strings"
	"testing"
)

// tokenize follows go.mod's lexer: interpreted and raw strings are one
// token each, spaces inside included, and are unquoted; a quote that never
// closes, or an invalid escape, is a token that is not ok.
func TestTokenize(t *testing.T) {
	bq := "`"
	render := func(ts []token) string {
		var parts []string
		for _, tk := range ts {
			s := "[" + tk.value() + "]"
			if tk.quoted {
				s = "q" + s
			}
			if !tk.ok {
				s = "!" + s
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, " ")
	}
	for _, tt := range []struct{ in, want string }{
		{"a v1", "[a] [v1]"},
		{"  a\t v1  ", "[a] [v1]"},
		{`a "v1"`, "[a] q[v1]"},
		{`"a b" => "../my dir"`, "q[a b] [=>] q[../my dir]"},
		{bq + "a b" + bq + " v1", "q[a b] [v1]"},
		{`"a\"b" v1`, `q[a"b] [v1]`},
		{`"a\qb" v1`, "!q[] [v1]"},
		{`a "v1`, "[a] !q[]"},
		{"a " + bq + "v1", "[a] !q[]"},
		{"", ""},
	} {
		if got := render(tokenize(tt.in)); got != tt.want {
			t.Errorf("tokenize(%q) = %s, want %s", tt.in, got, tt.want)
		}
	}
}
