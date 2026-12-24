package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/version"
)

// The split a stream-matched comparison rests on (D80 revised). The callers'
// tests are in internal/scancmd (module_rebuild_suffix_test.go); these rows
// are the shapes a scan cannot reach one by one.
func TestModuleTailSplit(t *testing.T) {
	for _, tc := range []struct {
		v, prefix, rebuild string
	}{
		// Red Hat, Rocky and Oracle write '+', AlmaLinux '_'.
		{"2.4.37-51.module+el8.7.0+16050+02173b8e", "2.4.37-51", ""},
		{"2.4.37-51.module+el8.7.0+18499+2e106f0b.5", "2.4.37-51", ".5"},
		{"0:2.4.37-65.module_el8.10.0+3872+9b8ab21e.1", "0:2.4.37-65", ".1"},
		{"1:1.24.0-1.module_el9.5.0+110+aaaaaaaa.1.alma.2", "1:1.24.0-1", ".1.alma.2"},
		{"8.0.36-1.module+el8.9.0+1234+0123abcd.14", "8.0.36-1", ".14"},
		// The platform is whatever stands before the last build number and
		// hash: Red Hat's el8.0.0.z, Oracle's el8.3.0+el8, a bare el9.
		{"0:2.4.37-51.module+el8.0.0.z+3075+09be6b65.1", "0:2.4.37-51", ".1"},
		{"0:2.4.37-51.module+el8.0.0.z+3075+09be6b65", "0:2.4.37-51", ""},
		{"1.0-1.module+el8.3.0+el8+9692+a35cea4e.2", "1.0-1", ".2"},
		{"1.0-1.module+el8.3.0+el8+9692+a35cea4e", "1.0-1", ""},
		{"1.0-1.module+el9+77+deadbeef.2", "1.0-1", ".2"},
		// Made up, to hold the word "last": were a tail to carry two build
		// numbers and hashes, the rebuild is what follows the second.
		{"1.0-1.module+el8.1.0+11+aaaaaaaa+22+bbbbbbbb.3", "1.0-1", ".3"},
		// No marker: unchanged, and nothing after it.
		{"2.4.37-51.el8_7.5", "2.4.37-51.el8_7.5", ""},
		{"", "", ""},
		// A tail that does not end in a build number and an eight-digit
		// hash, or one followed by anything but a dot, is cut whole, as
		// every tail was before: what follows is not known to be a rebuild.
		{"1.0-1.module+el8.4.0+2542.5", "1.0-1", ""},
		{"1.0-1.module+el8.4.0.5", "1.0-1", ""},
		{"1.0-1.module+el8.4.0+2542+0123abc.5", "1.0-1", ""},
		{"1.0-1.module+el8.4.0+2542+0123abcd9.5", "1.0-1", ""},
		{"1.0-1.module+el8.4.0+2542+0123ABCD.5", "1.0-1", ""},
		{"1.0-1.module+el8.4.0+2542+0123abcd5", "1.0-1", ""},
		{"1.0-1.module+el8.4.0+2542+0123abcd~5", "1.0-1", ""},
		{"1.0-1.module+elx.3", "1.0-1", ""},
		{"1.0-1.module+el", "1.0-1", ""},
		// A vendor's label written twice is that label once; two equal
		// numbers are two numbers, and a label once is as written.
		{"0:0.0.99.5-2.module+el8.10.0+1815+5fe7415e.rocky.0.2.rocky.0.2", "0:0.0.99.5-2", ".rocky.0.2"},
		{"1:1.44.0-9.module+el8.10.0+1835+43f01cbb.rocky.rocky", "1:1.44.0-9", ".rocky"},
		{"1.0-1.module+el8.4.0+2542+0123abcd.1.1", "1.0-1", ".1.1"},
		{"0:2.7.18-13.module+el8.8.0+1314+be03569e.1.rocky.0.2", "0:2.7.18-13", ".1.rocky.0.2"},
		{"1.0-1.module+el8.4.0+2542+0123abcd.rocky.0.2.rocky.0.3", "1.0-1", ".rocky.0.2.rocky.0.3"},
	} {
		if prefix, rebuild := moduleTailSplit(tc.v); prefix != tc.prefix || rebuild != tc.rebuild {
			t.Errorf("moduleTailSplit(%q) = %q, %q; want %q, %q", tc.v, prefix, rebuild, tc.prefix, tc.rebuild)
		}
	}
}

func TestModuleTailComparer(t *testing.T) {
	c := moduleTailComparer{inner: version.RPM{}}
	for _, tc := range []struct {
		a, b string
		want int
	}{
		// Platform, build number and hash order nothing.
		{"2.4.37-51.module+el8.7.0+16050+02173b8e", "2.4.37-51.module+el8.7.0+99999+ffffffff", 0},
		{"2.4.37-51.module+el8.7.0+16050+02173b8e", "2.4.37-51.module+el8.8.0+1+00000000", 0},
		{"2.4.37-51.module+el8.7.0+2+aaaaaaaa.5", "2.4.37-51.module+el8.7.0+1+bbbbbbbb.5", 0},
		// The rebuild does, as a number.
		{"2.4.37-51.module+el8.7.0+16050+02173b8e", "2.4.37-51.module+el8.7.0+18499+2e106f0b.5", -1},
		{"2.4.37-51.module+el8.7.0+18499+2e106f0b.5", "2.4.37-51.module+el8.7.0+16050+02173b8e", 1},
		{"2.4.37-51.module+el8.7.0+1+aaaaaaaa.14", "2.4.37-51.module+el8.7.0+2+bbbbbbbb.5", 1},
		{"2.4.37-51.module+el8.7.0+1+aaaaaaaa.5", "2.4.37-51.module+el8.7.0+2+bbbbbbbb.5.1", -1},
		// The release before the marker decides first, whatever follows.
		{"2.4.37-50.module+el8.7.0+1+aaaaaaaa.9", "2.4.37-51.module+el8.7.0+2+bbbbbbbb", -1},
		{"2.4.37-51.2.module+el8.7.0+1+aaaaaaaa", "2.4.37-51.module+el8.7.0+2+bbbbbbbb.5", 1},
		// A vendor's label and its own number order too: AlmaLinux fixed
		// nginx:1.24 at .6.alma.2 and a week later at .6.alma.3.
		{"1:1.24.0-3.module_el8.10.0+4360+5035a360.6.alma.2", "1:1.24.0-3.module_el8.10.0+4367+1e93d4ff.6.alma.3", -1},
		{"2.4.37-47.module_el8.6.0+2872+fe0ff7aa.1.alma", "2.4.37-47.module_el8.6.0+2935+fb177b09.2", -1},
		{"10.11.18-1.module_el9.8.0+275+ff40c56f", "10.11.18-1.module_el9.8.0+315+b08bed7e.alma.1", -1},
		// Rocky's label written twice is the same rebuild as written once.
		{"0:0.0.99.5-2.module+el8.10.0+1815+5fe7415e.rocky.0.2.rocky.0.2", "0:0.0.99.5-2.module+el8.10.0+1825+623b0c20.rocky.0.2", 0},
		// An epoch written on one side only is the inner comparer's to read,
		// as it was.
		{"0:2.4.37-51.module+el8.7.0+1+aaaaaaaa.5", "2.4.37-51.module+el8.7.0+2+bbbbbbbb.5", 0},
		// A mixed pair: the side with no marker is compared whole.
		{"2.4.37-51.module+el8.7.0+1+aaaaaaaa.5", "2.4.37-52.el8", -1},
	} {
		got, err := c.Compare(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tc.a, tc.b, got, err, tc.want)
		}
	}
	// A prefix the inner comparer refuses is still refused.
	if _, err := c.Compare(".module+el8.7.0+1+aaaaaaaa.5", "1.0-1.module+el8.7.0+2+bbbbbbbb"); err == nil {
		t.Error("an empty prefix compared without an error")
	}
}
