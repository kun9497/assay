package tomlblock

import (
	"slices"
	"strings"
	"testing"
)

func mustScan(t *testing.T, data []byte) []Block {
	t.Helper()
	blocks, err := Scan(data)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return blocks
}

// QA E3: a comment after a table header closed the block, and the package
// under it was nobody's. Every spelling TOML gives the same header must open
// a block, and a '#' inside a string must not be taken for a comment.
func TestScan_HeaderSpellingsTOMLTreatsAsOne(t *testing.T) {
	for _, header := range []string{
		"[[package]]",
		"[[package]] # locked dependency",
		"[[package]]# no space",
		"  [[package]]  ",
		"[[ package ]]",
		`[["package"]]`,
		"[['package']] # literal key",
	} {
		t.Run(header, func(t *testing.T) {
			blocks := mustScan(t, []byte("version = 1\n\n"+header+"\nname = \"requests\" # its name\nversion = '2.20.0'\nsource = \"registry+https://x#frag\" # not part of it\n"))
			if len(blocks) != 1 || blocks[0] != (Block{Name: "requests", Version: "2.20.0", Source: "registry+https://x#frag"}) {
				t.Errorf("blocks = %+v, want requests 2.20.0 with its source whole", blocks)
			}
		})
	}
}

// Lines inside a multi-line string or a multi-line array are a value's
// content. Read as lines, one starting with '[' closed the block and one
// reading `name = "..."` renamed it.
func TestLines_ValuesSpanningLinesAreNotStructure(t *testing.T) {
	got, err := Lines([]byte(`[[package]]
name = "first"
description = """
[[package]]
name = "inside-a-string" # still the string
"""
version = "1.0.0"
extras = [
    "a#b", # an element comment
    ["nested"],
]
files = [ { file = "x.whl", hash = "sha256:#" } ]
literal = '''
name = "inside-a-literal"
'''
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`[[package]]`,
		`name = "first"`,
		`description = """`,
		`version = "1.0.0"`,
		`extras = [`,
		`files = [ { file = "x.whl", hash = "sha256:#" } ]`,
		`literal = '''`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("Lines =\n%q\nwant\n%q", got, want)
	}
}

// A file Lines cannot follow is an error, never a shorter list: each of
// these would otherwise leave every line after it unread or misread.
func TestLines_RefusesWhatItCannotFollow(t *testing.T) {
	for name, in := range map[string]string{
		"unterminated multi-line basic":   "[[package]]\nname = \"a\"\nd = \"\"\"open\n\n[[package]]\nname = \"b\"\n",
		"unterminated multi-line literal": "d = '''open\n",
		"unterminated basic string":       "name = \"open\n",
		"unterminated literal string":     "name = 'open\n",
		"unclosed array":                  "deps = [\n  \"a\",\n",
		"unclosed inline table":           "source = { registry = \"x\"\n",
		"closing more than was opened":    "deps = ]\n",
		// Balanced by the end of the file, so only the check at the close
		// itself refuses it.
		"closing before opening": "deps = ]\nmore = [\n",
	} {
		if got, err := Lines([]byte(in)); err == nil {
			t.Errorf("%s: Lines = %q, nil; want an error", name, got)
		}
	}
}

// An escaped quote does not end a basic string; a literal string has no
// escapes, so its backslash is content and its next quote ends it.
func TestLines_StringEscapes(t *testing.T) {
	got, err := Lines([]byte("a = \"x\\\"#y\" # c\nb = 'C:\\dir\\' # c\nc = \"\"\"x\\\"\"\"\"\" # c\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`a = "x\"#y"`, `b = 'C:\dir\'`, `c = """`}
	if !slices.Equal(got, want) {
		t.Errorf("Lines = %q, want %q", got, want)
	}
}

func TestHeader(t *testing.T) {
	for _, tc := range []struct {
		line  string
		key   string
		array bool
		ok    bool
	}{
		{"[[package]]", "package", true, true},
		{"[[ package ]]", "package", true, true},
		{"[package.source]", "package.source", false, true},
		{`[ package . "source" ]`, "package.source", false, true},
		{"[package.dependencies]", "package.dependencies", false, true},
		{"[[package.files]]", "package.files", true, true},
		{"[metadata]", "metadata", false, true},
		{`["a.b"]`, "a.b", false, true},
		{"[[package]", "", false, false},
		{"[package]x", "", false, false},
		{"[]", "", false, false},
		{"[a..b]", "", false, false},
		{"[a b]", "", false, false},
		{`["pack\u0061ge"]`, "", false, false},
	} {
		key, array, ok := Header(tc.line)
		if key != tc.key || array != tc.array || ok != tc.ok {
			t.Errorf("Header(%q) = %q, %v, %v; want %q, %v, %v", tc.line, key, array, ok, tc.key, tc.array, tc.ok)
		}
	}
}

// A basic string holding an escape is not decoded, so it yields no field -
// the block is then counted incomplete - rather than an undecoded name that
// matches nothing. A literal string has no escapes and is read as written.
func TestScan_EscapedValueYieldsNoField(t *testing.T) {
	blocks := mustScan(t, []byte("[[package]]\nname = \"req\\u0075ests\"\nversion = '2.20.0'\n"))
	if len(blocks) != 1 || blocks[0].Name != "" || blocks[0].Version != "2.20.0" {
		t.Errorf("blocks = %+v, want no name and version 2.20.0", blocks)
	}
}

// A header this subset cannot name is an error from Scan: which blocks the
// file holds is then not known.
func TestScan_UnnamedHeaderIsAnError(t *testing.T) {
	if blocks, err := Scan([]byte("[[package]]\nname = \"a\"\nversion = \"1\"\n[[package]] x\nname = \"b\"\n")); err == nil {
		t.Errorf("Scan = %+v, nil; want an error", blocks)
	}
}

// checkAssignment's line: what TOML cannot hold at table level is refused
// with its line number; a well-formed key over a value this package does not
// parse is not, and is documented as not.
func TestLines_ALineThatIsNoAssignmentIsRefused(t *testing.T) {
	for in, refused := range map[string]bool{
		"invalid input\n":             true,
		"= 1\n":                       true,
		"a b = 1\n":                   true,
		"a. = 1\n":                    true,
		"a =\n":                       true,
		"a = \t\n":                    true,
		"a#b\n":                       true,
		"a = 1\n":                     false,
		"a\t=\t[\t]\n":                false,
		"\"a b\" . 'c=d' = 1\n":       false,
		"\"\" = 1\n":                  false,
		"a-b_C9 = { x = 1 } # c\n":    false,
		"a = not a TOML value\n":      false, // the value side is not parsed
		"x = [\n  invalid input\n]\n": false, // inside a value, not a line
	} {
		_, err := Lines([]byte("version = 1\n" + in))
		if (err != nil) != refused {
			t.Errorf("Lines(%q) = %v; want refused %v", in, err, refused)
		}
		if refused && (err == nil || !strings.Contains(err.Error(), "line 2:")) {
			t.Errorf("Lines(%q) = %v; want the error to name line 2", in, err)
		}
	}
}
