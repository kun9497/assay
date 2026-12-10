package osv

import (
	"reflect"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

func goPlatformRecord(imports string) string {
	return `{"id":"GO-2026-6604","modified":"2026-10-16T09:55:42Z","aliases":["CVE-2026-56857"],
"affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.26.9"}]}],
"ecosystem_specific":{"imports":` + imports + `}}]}`
}

// D181: a Go entry keeps the platforms its imports are limited to, so the
// matcher can hold a windows-only record to windows binaries. GO-2026-6604
// as vuln.go.dev serves it, trimmed to the fields read here.
func TestConvert_GoEntriesKeepTheirPlatformConditions(t *testing.T) {
	for _, tc := range []struct {
		name, imports string
		want          []advisory.GoPlatform
	}{
		{"both imports limited to windows, kept once",
			`[{"path":"os","goos":["windows"],"symbols":["Root.Mkdir"]},{"path":"internal/syscall/windows","goos":["windows"],"symbols":["Mkdirat"]}]`,
			[]advisory.GoPlatform{{GOOS: []string{"windows"}}}},
		{"an operating system with an architecture",
			`[{"path":"syscall/js","goos":["js"],"goarch":["wasm"]}]`,
			[]advisory.GoPlatform{{GOOS: []string{"js"}, GOARCH: []string{"wasm"}}}},
		{"architectures alone",
			`[{"path":"crypto/elliptic","goarch":["amd64","arm64"]}]`,
			[]advisory.GoPlatform{{GOARCH: []string{"amd64", "arm64"}}}},
		{"two imports, two conditions",
			`[{"path":"a","goos":["windows"]},{"path":"b","goos":["darwin"]}]`,
			[]advisory.GoPlatform{{GOOS: []string{"windows"}}, {GOOS: []string{"darwin"}}}},
		// The entry applies everywhere through the import that states no
		// condition, so nothing is kept.
		{"one import states no condition", `[{"path":"os","goos":["windows"]},{"path":"io"}]`, nil},
		{"no import states one", `[{"path":"os"}]`, nil},
		{"no imports", `[]`, nil},
		{"a block of another shape", `"os"`, nil},
	} {
		got, ok, err := convert([]byte(goPlatformRecord(tc.imports)), "Go", &stats{}, nil)
		if err != nil || !ok || len(got.Affected) != 1 {
			t.Fatalf("%s: convert ok=%v err=%v affected=%d", tc.name, ok, err, len(got.Affected))
		}
		if !reflect.DeepEqual(got.Affected[0].GoPlatforms, tc.want) {
			t.Errorf("%s: GoPlatforms = %+v, want %+v", tc.name, got.Affected[0].GoPlatforms, tc.want)
		}
	}
	// Another ecosystem's block of the same shape is not a Go condition.
	rec := `{"id":"X-1","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"m","ecosystem":"npm"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}],"ecosystem_specific":{"imports":[{"path":"x","goos":["windows"]}]}}]}`
	got, ok, err := convert([]byte(rec), "npm", &stats{}, nil)
	if err != nil || !ok || len(got.Affected) != 1 || got.Affected[0].GoPlatforms != nil {
		t.Errorf("npm: ok=%v err=%v %+v", ok, err, got.Affected)
	}
}
