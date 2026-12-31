package tomlblock

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

// plain turns a parsed value into what encoding/json prints with its keys
// sorted, so a whole document can be compared as text. A date is marked, so
// one is never mistaken for the string it looks like.
func plain(v any) any {
	switch v := v.(type) {
	case *Table:
		out := map[string]any{}
		for k := range v.vals {
			e, _ := v.Get(k)
			out[k] = plain(e)
		}
		return out
	case []any:
		out := []any{}
		for _, e := range v {
			out = append(out, plain(e))
		}
		return out
	case Datetime:
		return "date:" + string(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Sprint(v)
		}
		return fmt.Sprintf("float:%g", v)
	}
	return v
}

func parsed(t *testing.T, in string) string {
	t.Helper()
	doc, err := Parse([]byte(in))
	if err != nil {
		t.Fatalf("Parse(%q): %v", in, err)
	}
	b, err := json.Marshal(plain(doc))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// bs is a backslash, assembled so that no escape has to survive an editor
// (CLAUDE.md).
var bs = string(rune(92))

func TestParse_Values(t *testing.T) {
	for in, want := range map[string]string{
		"":                       `{}`,
		"# only a comment":       `{}`,
		"a = 1 # c\r\n\tb = '#'": `{"a":1,"b":"#"}`,
		"a = \"x" + bs + "\"#y" + bs + "u0061" + bs + "U00000062" + bs + "x63\"": `{"a":"x\"#yabc"}`,
		"a = 'C:" + bs + "dir" + bs + "'":                                        `{"a":"C:\\dir\\"}`,
		"a = \"\"\"\nx\r\n\"y\"\"\"\"\"":                                         `{"a":"x\n\"y\"\""}`,
		"a = '''\n''x'''''":                                                      `{"a":"''x''"}`,
		"a = \"\"\"x " + bs + "  \n\n   y\"\"\"":                                 `{"a":"x y"}`,
		"a = \"\"":                                                               `{"a":""}`,
		"a = [ 1, # c\n [\"b\",], {c = 2} ,\n]":                                  `{"a":[1,["b"],{"c":2}]}`,
		"a = {}\nb = {x.y = 1, \"x\".z = 2, 'w' = { v = [] }}":                   `{"a":{},"b":{"w":{"v":[]},"x":{"y":1,"z":2}}}`,
		"a = {\n b = 1, # c\n}":                                                  `{"a":{"b":1}}`,
		"a = [0x1F, 0o17, 0b11, 1_000, -0, +7]":                                  `{"a":[31,15,3,1000,0,7]}`,
		"a = [1.5, 1e3, -0.0, 6.0_1, inf, -inf, nan]":                            `{"a":["float:1.5","float:1000","float:-0","float:6.01","+Inf","-Inf","NaN"]}`,
		"a = [true, false]":                                                      `{"a":[true,false]}`,
		"a = [1979-05-27, 07:32:00.5, 07:32, 1979-05-27 07:32:00Z, 1979-05-27T07:32:00-07:00]": `{"a":["date:1979-05-27","date:07:32:00.5","date:07:32","date:1979-05-27 07:32:00Z","date:1979-05-27T07:32:00-07:00"]}`,
		"[a.b]\nx = 1\n[a]\ny = 2\n[a.c.d]":                                                    `{"a":{"b":{"x":1},"c":{"d":{}},"y":2}}`,
		"[[p]]\nn = 1\n[p.s]\nt = 2\n[[p]]\nn = 3\n[[p.q]]\n[[p.q]]\nz = 1":                    `{"p":[{"n":1,"s":{"t":2}},{"n":3,"q":[{},{"z":1}]}]}`,
		"[ \"p" + bs + "u0061\" . 'b.c' ]\n1.2 = 3\n\"\" = 4":                                  `{"pa":{"b.c":{"":4,"1":{"2":3}}}}`,
		"[a]\nb.c = 1\n[a.b.d]\nx = 1":                                                         `{"a":{"b":{"c":1,"d":{"x":1}}}}`,
		string([]byte{0xEF, 0xBB, 0xBF}) + "a = 1":                                             `{"a":1}`,
	} {
		if got := parsed(t, in); got != want {
			t.Errorf("Parse(%q)\n = %s\nwant %s", in, got, want)
		}
	}
}

// What TOML does not hold is an error naming its line, never a document with
// something left out.
func TestParse_Refuses(t *testing.T) {
	for name, in := range map[string]string{
		"a bare line":                    "x y",
		"a word":                         "x",
		"no key":                         "= 1",
		"a blank in a key":               "a b = 1",
		"an empty key part":              "a. = 1",
		"no value":                       "a =",
		"a comment for a value":          "a = # c",
		"a bare word":                    "a = garbage",
		"two values":                     "a = 1 2",
		"two assignments":                "a = 1 b = 2",
		"a leading zero":                 "a = 01",
		"a bare dot":                     "a = 1.",
		"a capital boolean":              "a = True",
		"a doubled underscore":           "a = 1__0",
		"an integer too large":           "a = 9223372036854775808",
		"a month 13":                     "a = 1979-13-01",
		"an hour 25":                     "a = 1979-05-27T25:00:00",
		"an open string":                 "a = \"x",
		"an open literal":                "a = 'x",
		"an open multi-line string":      "a = \"\"\"x\n",
		"an open multi-line literal":     "a = '''x\n",
		"an open array":                  "a = [1,\n",
		"an open inline table":           "a = {b = 1",
		"an array with no comma":         "a = [1 2]",
		"an inline table with no comma":  "a = {b = 1 c = 2}",
		"a lone comma":                   "a = [,]",
		"a closing bracket":              "a = ]",
		"an unknown escape":              "a = \"" + bs + "q\"",
		"a surrogate":                    "a = \"" + bs + "ud800\"",
		"a code point too large":         "a = \"" + bs + "U00110000\"",
		"a cut escape":                   "a = \"" + bs + "u00",
		"a control character":            "a = \"" + string(rune(1)) + "\"",
		"a control character, commented": "# " + string(rune(1)),
		"a lone carriage return":         "a = 1\rb = 2",
		"a multi-line key":               "\"\"\"a\"\"\" = 1",
		"an unclosed header":             "[a",
		"a half-closed array header":     "[[a]",
		"text after a header":            "[a] x",
		"an empty header":                "[]",
		"a blank in a header":            "[a b]",
		"a header twice":                 "[a]\n[a]",
		"a key twice":                    "a = 1\na = 2",
		"a key twice, two spellings":     "a = 1\n\"" + bs + "u0061\" = 2",
		"a table over a value":           "a = 1\n[a]",
		"a table through a value":        "a = 1\n[a.b]",
		"a table over a dotted one":      "[a]\nb.c = 1\n[a.b]",
		"a dotted key into a table":      "[a.b.c]\nz = 1\n[a]\nb.c.d = 1",
		"a dotted key through a value":   "a = 1\na.b = 2",
		"an array header over an array":  "a = []\n[[a]]",
		"an array header over a table":   "[a]\n[[a]]",
		"a table over an array":          "[[a]]\n[a]",
		"adding to an inline table":      "a = {}\na.b = 1",
		"a header in an inline table":    "a = {b.c = 1}\n[a.b]",
		"a dotted key in an inline one":  "a = {b.c = 1, b = 2}",
		"too deep":                       "a = " + strings.Repeat("[", 100000),
		"a key too deep":                 "a" + strings.Repeat(".a", 100000) + " = 1",
		"not UTF-8":                      "a = \"" + string([]byte{0xff}) + "\"",
	} {
		doc, err := Parse([]byte("ok = 1\n" + in))
		if err == nil {
			t.Errorf("%s: Parse = %v, nil; want an error", name, plain(doc))
		} else if name != "not UTF-8" && !strings.Contains(err.Error(), "line ") {
			t.Errorf("%s: %v names no line", name, err)
		}
	}
}

// An error reaches stderr and the report. It must not carry a value: a
// source URL can hold a credential.
func TestParse_AnErrorQuotesNoValue(t *testing.T) {
	for _, in := range []string{
		"url = \"https://user:s3cret@x.invalid\" \"s3cret\"",
		"url = \"https://user:s3cret@x.invalid",
		"url = [\"s3cret\" \"s3cret\"]",
	} {
		if _, err := Parse([]byte(in)); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("Parse(%q) = %v; want an error without the value", in, err)
		}
	}
}

func TestParse_NamesTheLine(t *testing.T) {
	for in, line := range map[string]string{
		"a = 1\n\nb =\nc = 1\n":          "line 3:",
		"a = 1\nx y\n":                   "line 2:",
		"a = [\n1,\n2 3]\n":              "line 3:",
		"a = 1 x\n":                      "line 1:",
		"a = \"\"\"\nx\n\"\"\"\nstray\n": "line 4:",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), line) {
			t.Errorf("Parse(%q) = %v; want %s", in, err, line)
		}
	}
}

func TestScan(t *testing.T) {
	doc, err := Scan([]byte(`version = 4
[[package]]
name = "first"
version = "1.0.0"
source = "registry+https://x#frag" # c
dependencies = [ { name = "dep", version = "9", source = { git = "y" } } ]
[package.metadata]
name = "not-the-package"

[[package]]
name = "no-version"
version = 3

[[package.files]]
version = "7"

[[package]]
name = "third"
version = "3.0.0"
[package.source]
git = "z"

[metadata]
version = "9.9.9"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Blocks) != 3 || !doc.Listed {
		t.Fatalf("Scan = %+v, want three blocks", doc.Blocks)
	}
	if b := doc.Blocks[0]; b != (Block{Name: "first", Version: "1.0.0", Source: "registry+https://x#frag"}) {
		t.Errorf("first = %+v", b)
	}
	if b := doc.Blocks[1]; b != (Block{Name: "no-version"}) {
		t.Errorf("second = %+v, want the incomplete block kept in its place, with no version", b)
	}
	b := doc.Blocks[2]
	src, ok := b.Source.(*Table)
	if b.Name != "third" || b.Version != "3.0.0" || !ok || src.Str("git") != "z" {
		t.Errorf("third = %+v", b)
	}
	for _, in := range []string{"package = 1", "package = [1]", "[package]", "package = {}", "[[package]", "package = [{}, []]"} {
		if doc, err := Scan([]byte(in)); err == nil {
			t.Errorf("Scan(%q) = %+v, nil; want an error", in, doc.Blocks)
		}
	}
	if doc, err := Scan([]byte("package = []")); err != nil || !doc.Listed || len(doc.Blocks) != 0 {
		t.Errorf("an empty array: %+v, %v", doc, err)
	}
	if doc, err := Scan([]byte("x = 1")); err != nil || doc.Listed {
		t.Errorf("no array: %+v, %v", doc, err)
	}
}

func TestVersions(t *testing.T) {
	const pkg = "\n[[package]]\nname = \"a\"\n"
	for in, want := range map[string]struct{ ok, refused bool }{
		"x = 1":             {false, false},
		"version = 1":       {true, false},
		"version = 4":       {true, false},
		"version = 5":       {false, true}, // unknown, and nothing listed
		"version = 5" + pkg: {true, false}, // unknown, and its packages are here
		"version = 0" + pkg: {false, true},
		"version = '1'":     {false, true},
		"version = 1.0":     {false, true},
	} {
		doc, err := Scan([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := doc.Versions(4); ok != want.ok || (err != nil) != want.refused {
			t.Errorf("Versions(%q) = %v, %v; want %+v", in, ok, err, want)
		}
	}
}
