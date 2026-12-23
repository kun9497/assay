package requirements

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// pip divides the file with str.splitlines(). Every one of its boundaries
// ends a line here, and a comment before one does not take the requirement
// after it. Divided at LF alone, a file with CR endings that opened with a
// comment was no package and no skip.
func TestParse_LinesEndWherePythonEndsThem(t *testing.T) {
	ch := func(r ...rune) string { return string(r) }
	for _, tc := range []struct{ name, end string }{
		{"LF", ch(0x0A)},
		{"CR", ch(0x0D)},
		{"CR LF", ch(0x0D, 0x0A)},
		{"VT", ch(0x0B)},
		{"FF", ch(0x0C)},
		{"FS", ch(0x1C)},
		{"GS", ch(0x1D)},
		{"RS", ch(0x1E)},
		{"NEL", ch(0x85)},
		{"LS", ch(0x2028)},
		{"PS", ch(0x2029)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "requirements.txt")
			body := "# pinned" + tc.end + "requests==2.20.0" + tc.end + "flask==1.0"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			target, stats, unusable, err := Parse(path)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, p := range target.Packages {
				got = append(got, p.Name+"@"+p.Version)
			}
			if !reflect.DeepEqual(got, []string{"requests@2.20.0", "flask@1.0"}) || stats.Components != 2 || len(unusable) != 0 {
				t.Errorf("packages = %v, stats = %+v, unusable = %+v; want requests 2.20.0 and flask 1.0 alone", got, stats, unusable)
			}
		})
	}
}

func TestPhysicalLines(t *testing.T) {
	const cr, lf = 0x0D, 0x0A
	ch := func(r ...rune) string { return string(r) }
	for _, tc := range []struct {
		name, text string
		want       []string
	}{
		{"nothing", "", nil},
		{"one ending is no second line", "a" + ch(lf), []string{"a"}},
		{"no ending at all", "a", []string{"a"}},
		{"CR LF is one boundary", "a" + ch(cr, lf) + "b", []string{"a", "b"}},
		{"LF CR is two", "a" + ch(lf, cr) + "b", []string{"a", "", "b"}},
		{"CR CR LF is two", "a" + ch(cr, cr, lf) + "b", []string{"a", "", "b"}},
		{"a CR LF at the end", "a" + ch(cr, lf), []string{"a"}},
		// Neighbours of the set in the code table, which end nothing.
		{"TAB, SO, US and ZWNJ end nothing", "a" + ch(0x09, 0x0E, 0x1B, 0x1F, 0x84, 0x86, 0x2027, 0x202A) + "b",
			[]string{"a" + ch(0x09, 0x0E, 0x1B, 0x1F, 0x84, 0x86, 0x2027, 0x202A) + "b"}},
		// The byte 0x85 alone is no character, and inside another it is part
		// of that one (U+0145 is C5 85).
		{"a stray byte 0x85", "a" + string([]byte{0x85}) + "b", []string{"a" + string([]byte{0x85}) + "b"}},
		{"0x85 inside a character", "a" + ch(0x0145) + "b", []string{"a" + ch(0x0145) + "b"}},
	} {
		if got := slices.Collect(physicalLines(tc.text)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Continuations and comments are read as before, whatever ends the line.
func TestParse_ContinuationAcrossACR(t *testing.T) {
	const cr = 0x0D
	body := "requests==\\" + string(rune(cr)) + "2.20.0 # why" + string(rune(cr)) + "# C:\\" + string(rune(cr)) + "flask==1.0"
	target, stats, _, err := ParseBytes("requirements.txt", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(target.Packages) != 2 || target.Packages[0].Version != "2.20.0" || target.Packages[1].Name != "flask" || stats.Components != 2 {
		t.Errorf("packages = %+v, stats = %+v; want requests 2.20.0 and flask 1.0", target.Packages, stats)
	}
}
