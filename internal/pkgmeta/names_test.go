package pkgmeta

import "testing"

func TestValidNames(t *testing.T) {
	zwsp := string(rune(0x200b))
	for _, tc := range []struct {
		fn   string
		f    func(string) bool
		good []string
		bad  []string
	}{
		{"npm", ValidNPMName,
			[]string{"lodash", "@babel/core", "JSONStream", "left-pad", "a.b_c", "_old", "@_x/y", "x"},
			[]string{"", " ", " lodash", "lodash ", "lo dash", "lodash\t", "lodash" + zwsp, "@babel", "@/x", "@a/", "@a/b/c", "a/b", "a:b", "@a/ b", ".x", "a%20b", "@@a/b"}},
		{"PyPI", ValidPyPIName,
			[]string{"requests", "PyYAML", "ruamel.yaml", "zope.interface", "a", "A_b-c.d", "3to2"},
			[]string{"", " ", " requests", "requests ", "req uests", "requests" + zwsp, "-a", "a-", "requests\n", "a/b", "a[b]"}},
		{"crate", ValidCrateName,
			[]string{"serde", "serde_json", "libgit2-sys", "Inflector", "3d", string([]rune{0xe9, 't', 0xe9})},
			[]string{"", " ", " serde", "serde ", "ser de", "serde" + zwsp, "a.b", "a/b"}},
	} {
		for _, n := range tc.good {
			if !tc.f(n) {
				t.Errorf("%s: %q refused", tc.fn, n)
			}
		}
		for _, n := range tc.bad {
			if tc.f(n) {
				t.Errorf("%s: %q accepted", tc.fn, n)
			}
		}
	}
}
