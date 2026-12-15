package pkgmeta

import "testing"

// EntrySpelling is read back into levels by nothing, but no two different
// EntryPaths may share it: that is what the matcher's key, --explain and
// SARIF's logical location rest on.
func TestLocation_EntrySpelling(t *testing.T) {
	for _, tc := range []struct {
		levels []string
		want   string
	}{
		{nil, ""},
		{[]string{}, ""},
		{[]string{"BOOT-INF/lib/x.jar"}, `"BOOT-INF/lib/x.jar"`},
		{[]string{"a.jar", "b.jar"}, `"a.jar"!"b.jar"`},
		{[]string{"a.jar!b.jar"}, `"a.jar!b.jar"`},
		// A quote in a name is escaped, so `"a"!"b"` as one name is not the
		// two levels a and b.
		{[]string{`a"!"b`}, `"a\"!\"b"`},
		{[]string{"a", "b"}, `"a"!"b"`},
		// A control character is escaped, not written to a terminal.
		{[]string{"x" + string(rune(0x1b)) + "[31m.jar"}, `"x\x1b[31m.jar"`},
	} {
		if got := (Location{EntryPath: tc.levels}).EntrySpelling(); got != tc.want {
			t.Errorf("%q: %s, want %s", tc.levels, got, tc.want)
		}
	}
}
