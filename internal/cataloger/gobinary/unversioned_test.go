package gobinary

import (
	"strings"
	"testing"
)

func modinfo(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

// D183: the name given to the one module a scan could not compare. Only a
// main module that states a path and no version has one.
func TestUnversionedMain(t *testing.T) {
	const tab = "\t"
	for _, c := range []struct{ name, info, want string }{
		{"no version", modinfo("path"+tab+"example.com/app/cmd", "mod"+tab+"example.com/app"+tab+"(devel)"+tab), "example.com/app"},
		{"a released version", modinfo("path"+tab+"example.com/app/cmd", "mod"+tab+"example.com/app"+tab+"v1.2.3"+tab+"h1:abc="), ""},
		{"a pseudo-version", modinfo("path"+tab+"example.com/app", "mod"+tab+"example.com/app"+tab+"v0.0.0-20260101000000-abcdefabcdef"+tab), ""},
		{"no main module recorded", modinfo("path" + tab + "command-line-arguments"), ""},
		{"not build info", "garbage", ""},
		{"empty", "", ""},
	} {
		if got := UnversionedMain(c.info); got != c.want {
			t.Errorf("%s: UnversionedMain = %q, want %q", c.name, got, c.want)
		}
	}
}

// The same answer for a binary held whole: a fixture built here has an
// unstamped main module, and bytes that are no Go binary have none.
func TestUnversionedMainOf(t *testing.T) {
	data := buildFor(t, "amd64")
	if got := UnversionedMainOf(data); got == "" {
		t.Errorf("a locally built binary has an unversioned main module; got none")
	}
	vers, mod, err := ReadStream(strings.NewReader(string(data)))
	if err != nil || vers == "" {
		t.Fatal(err)
	}
	if a, b := UnversionedMainOf(data), UnversionedMain(mod); a != b {
		t.Errorf("whole %q, streamed %q: the two readers name different modules", a, b)
	}
	if got := UnversionedMainOf([]byte("not a binary")); got != "" {
		t.Errorf("not a binary: %q", got)
	}
}
