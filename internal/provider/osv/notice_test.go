package osv

import (
	"reflect"
	"testing"
)

func usnRecord(entryExtra string) string {
	return `{"id":"USN-7980-1","modified":"2026-01-01T00:00:00Z",
"upstream":["CVE-2025-11187","CVE-2025-15467","CVE-2024-26720","UBUNTU-CVE-2025-11187","UBUNTU-CVE-2025-15467","UBUNTU-CVE-2024-26720"],
"affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:22.04:LTS"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2-0ubuntu1.21"}]}]` + entryExtra + `}]}`
}

// D172 revised: a USN entry keeps the CVEs Canonical states for its release,
// and says whether it stated any list at all.
func TestConvert_AUSNEntryKeepsItsReleasesCVEs(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		want        []string
		scoped      bool
	}{
		{"a list", `,"database_specific":{"cves_map":{"ecosystem":"Ubuntu:22.04:LTS","cves":[{"id":"CVE-2025-15467","severity":[]},{"id":"CVE-2025-15467"}]}}`,
			[]string{"CVE-2025-15467"}, true},
		{"an empty list is still a list", `,"database_specific":{"cves_map":{"cves":[]}}`, nil, true},
		{"no map", `,"database_specific":{"binaries":[]}`, nil, false},
		{"no database_specific", ``, nil, false},
		{"a map of another shape", `,"database_specific":{"cves_map":"CVE-2025-15467"}`, nil, false},
	} {
		got, ok, err := convert([]byte(usnRecord(tc.extra)), "Ubuntu:22.04:LTS", &stats{}, nil)
		if err != nil || !ok || len(got.Affected) != 1 {
			t.Fatalf("%s: convert ok=%v err=%v affected=%d", tc.name, ok, err, len(got.Affected))
		}
		aff := got.Affected[0]
		if !reflect.DeepEqual(aff.NoticeCVEs, tc.want) || aff.NoticeScoped != tc.scoped {
			t.Errorf("%s: NoticeCVEs %v scoped %v, want %v %v", tc.name, aff.NoticeCVEs, aff.NoticeScoped, tc.want, tc.scoped)
		}
		// The record's own upstream is kept whole (D13): the scoping is the
		// entry's, and another release's entry has another list.
		if len(got.Upstream) != 6 {
			t.Errorf("%s: upstream %v, want all six kept", tc.name, got.Upstream)
		}
	}
}

// A CVE the map leaves out stays on the entry when Canonical's tracker
// still calls the source affected in that release: the notice is then the
// one place the CVE shows for the package. A CVE the tracker clears, or does
// not know, is left out as the map says.
func TestConvert_AUSNEntryKeepsACVETheTrackerStillCallsAffected(t *testing.T) {
	const withMap = `,"database_specific":{"cves_map":{"cves":[{"id":"CVE-2025-15467"}]}}`
	tracker := newUbuntuTracker()
	tracker.entries[ubuntuTrackerKey{cve: "CVE-2024-26720", pkg: "openssl", release: "22.04"}] = ubuntuTrackerEntry{state: "ignored"}
	tracker.entries[ubuntuTrackerKey{cve: "CVE-2025-11187", pkg: "openssl", release: "22.04"}] = ubuntuTrackerEntry{state: "not-affected"}
	got, ok, err := convert([]byte(usnRecord(withMap)), "Ubuntu:22.04:LTS", &stats{}, tracker)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if want := []string{"CVE-2024-26720", "CVE-2025-15467"}; !reflect.DeepEqual(got.Affected[0].NoticeCVEs, want) {
		t.Errorf("NoticeCVEs %v, want %v", got.Affected[0].NoticeCVEs, want)
	}
	// Another package's or another release's tracker line is not this
	// entry's.
	other := newUbuntuTracker()
	other.entries[ubuntuTrackerKey{cve: "CVE-2024-26720", pkg: "linux", release: "22.04"}] = ubuntuTrackerEntry{state: "ignored"}
	other.entries[ubuntuTrackerKey{cve: "CVE-2025-11187", pkg: "openssl", release: "20.04"}] = ubuntuTrackerEntry{state: "needed"}
	got, _, _ = convert([]byte(usnRecord(withMap)), "Ubuntu:22.04:LTS", &stats{}, other)
	if want := []string{"CVE-2025-15467"}; !reflect.DeepEqual(got.Affected[0].NoticeCVEs, want) {
		t.Errorf("another package's and release's lines: NoticeCVEs %v, want %v", got.Affected[0].NoticeCVEs, want)
	}
	// A record that is not a USN, or a key that is not a mainline Ubuntu
	// release, is not scoped.
	notUSN := []byte(`{"id":"UBUNTU-CVE-2025-15467","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:22.04:LTS"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1"}]}],"database_specific":{"cves_map":{"cves":[{"id":"CVE-2025-15467"}]}}}]}`)
	got, ok, err = convert(notUSN, "Ubuntu:22.04:LTS", &stats{}, nil)
	if err != nil || !ok || got.Affected[0].NoticeScoped {
		t.Errorf("a record that is not a USN was scoped: %+v (ok=%v err=%v)", got.Affected, ok, err)
	}
}
