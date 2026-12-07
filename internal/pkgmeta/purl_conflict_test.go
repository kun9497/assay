package pkgmeta

import (
	"slices"
	"testing"
)

// QA 2026-12-07: a key repeated with different values is recorded, the
// same value repeated is not, and the lenient reader still keeps the first.
func TestParsePURL_RecordsConflictingQualifiers(t *testing.T) {
	for _, tc := range []struct {
		in    string
		want  []string
		first string
	}{
		{"pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=aarch64&arch=x86_64", []string{"arch"}, "aarch64"},
		{"pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=x86_64&arch=x86_64", nil, "x86_64"},
		{"pkg:rpm/ol/LibRaw@0.19.5-3.el8?ARCH=x86_64&arch=x86%5F64", nil, "x86_64"},
		{"pkg:rpm/ol/LibRaw@1?distro=ol-9&arch=x86_64&distro=ol-8&arch=aarch64&arch=s390x", []string{"arch", "distro"}, "x86_64"},
		{"pkg:rpm/ol/LibRaw@1?arch=x86_64", nil, "x86_64"},
	} {
		p, err := ParsePURL(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if !slices.Equal(p.Conflicting, tc.want) || p.Qualifiers["arch"] != tc.first {
			t.Errorf("%s: Conflicting=%v arch=%q; want %v, %q", tc.in, p.Conflicting, p.Qualifiers["arch"], tc.want, tc.first)
		}
		if (p.ConflictReason("LibRaw", "1") == "") != (len(tc.want) == 0) {
			t.Errorf("%s: ConflictReason=%q", tc.in, p.ConflictReason("LibRaw", "1"))
		}
	}
}
