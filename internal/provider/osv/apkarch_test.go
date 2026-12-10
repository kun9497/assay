package osv

import (
	"reflect"
	"testing"
)

func apkRecord(eco, purl string) string {
	return `{"id":"CGA-xxxx-yyyy-zzzz","modified":"2026-12-01T00:00:00Z","upstream":["CVE-2026-137951"],
"affected":[{"package":{"name":"libexpat1","ecosystem":"` + eco + `","purl":"` + purl + `"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.11.1-r0"}]}]}]}`
}

// D184: a Chainguard or Wolfi entry keeps the architecture its purl states,
// so the matcher holds the record to that architecture.
func TestConvert_ChainguardEntriesKeepTheirArchitecture(t *testing.T) {
	for _, tc := range []struct {
		name, eco, purl string
		want            []string
	}{
		{"Chainguard x86_64", "Chainguard", "pkg:apk/chainguard/libexpat1?arch=x86_64", []string{"x86_64"}},
		{"Wolfi aarch64", "Wolfi", "pkg:apk/wolfi/libexpat1?arch=aarch64", []string{"aarch64"}},
		{"upper case", "Chainguard", "pkg:apk/chainguard/libexpat1?arch=X86_64", []string{"x86_64"}},
		{"no qualifier", "Chainguard", "pkg:apk/chainguard/libexpat1", nil},
		{"no purl", "Chainguard", "", nil},
		{"a purl that does not parse", "Chainguard", "not a purl?arch=x86_64", nil},
		// No other apk feed was measured to scope its records by purl.
		{"Alpine is not scoped", "Alpine:v3.21", "pkg:apk/alpine/libexpat1?arch=x86_64", nil},
	} {
		got, ok, err := convert([]byte(apkRecord(tc.eco, tc.purl)), tc.eco, &stats{}, nil)
		if err != nil || !ok || len(got.Affected) != 1 {
			t.Fatalf("%s: convert ok=%v err=%v affected=%d", tc.name, ok, err, len(got.Affected))
		}
		if !reflect.DeepEqual(got.Affected[0].Arches, tc.want) {
			t.Errorf("%s: Arches = %v, want %v", tc.name, got.Affected[0].Arches, tc.want)
		}
	}
}
