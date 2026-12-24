package osv

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// proOnlyRecord is a CVE stated for one package under the focal Pro key
// alone, listing a mainline build and ending at an ESM one.
func proOnlyRecord(t *testing.T, cve, pkg string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"id": "UBUNTU-" + cve, "upstream": []string{cve},
		"affected": []any{proEntry("Ubuntu:Pro:20.04:LTS", pkg, "7.1-2+esm3")}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Where the tracker has no mainline line for the release, its ESM lines are
// all Canonical says, and "not-affected" on every one of them is no mainline
// finding: CVE-2026-155025 has "esm-infra/focal_sudo: not-affected" and no
// "focal_sudo" line, and OSV listed the package all the same.
func TestFetch_UbuntuProOnlyReadsTheESMLine(t *testing.T) {
	for _, tc := range []struct {
		name, lines string
		want        string // the state of the entry made, "" for none
		refused     string
	}{
		{"not-affected", "esm-infra/focal_pkg: not-affected\n", "", "not-affected on the ESM line 1"},
		{"esm-apps", "esm-apps/focal_pkg: not-affected (code not present)\n", "", "not-affected on the ESM line 1"},
		{"legacy", "esm-infra-legacy/focal_pkg: not-affected\n", "", "not-affected on the ESM line 1"},
		{"the older spelling", "focal/esm_pkg: not-affected\n", "", "not-affected on the ESM line 1"},
		{"irregular spacing", "esm-infra/focal_pkg:  not-affected \n", "", "not-affected on the ESM line 1"},
		{"every line", "focal/esm_pkg: not-affected\nesm-infra-legacy/focal_pkg: not-affected\n", "", "not-affected on the ESM line 1"},
		{"closed after not-affected", "esm-infra/focal_pkg: ignored (ESM criteria, was not-affected)\n", "", "not-affected on the ESM line 1"},

		// tinyproxy on 14.04, CVE-2023-49606: a fix was published for it.
		{"one line released, first", "focal/esm_pkg: released (7.1-2+esm3)\nesm-infra-legacy/focal_pkg: not-affected\n", "unknown", "none"},
		{"one line released, last", "focal/esm_pkg: not-affected\nesm-infra-legacy/focal_pkg: released (7.1-2+esm3)\n", "unknown", "none"},
		{"affected", "esm-infra/focal_pkg: needed\n", "unknown", "none"},
		{"DNE", "esm-infra/focal_pkg: DNE\n", "unknown", "none"},
		{"the mainline line decides", "focal_pkg: needed\nesm-infra/focal_pkg: not-affected\n", "not-fixed", "none"},
		{"an irregular mainline line decides", "focal_pkg:  needed\nesm-infra/focal_pkg: not-affected\n", "not-fixed", "none"},
		{"another lineage", "fips-updates/focal_pkg: not-affected\nbluefield/focal_pkg: not-affected\nfocal/ubuntu-core_pkg: not-affected\n", "unknown", "none"},
		{"another release", "esm-infra/bionic_pkg: not-affected\n", "unknown", "none"},
		{"another package", "esm-infra/focal_pkg2: not-affected\n", "unknown", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkProOnlyFocal(t, tc.lines, tc.want, tc.refused)
		})
	}
}

// checkProOnlyFocal fetches one Pro-only record for focal's pkg, with the
// given tracker lines, and checks what became of it.
func checkProOnlyFocal(t *testing.T, lines, state, refused string) {
	t.Helper()
	got, _, progress := fetchUbuntuPro(t,
		map[string]string{
			"a.json": proOnlyRecord(t, "CVE-2026-9340", "pkg"),
			// Stored whatever becomes of the first: an archive that yields no
			// record fails the build.
			"b.json": proOnlyRecord(t, "CVE-2026-9343", "keeper"),
		},
		// The jammy line keeps the tracker from being empty, which fails the
		// build (D157).
		map[string]string{"active/CVE-2026-9340": "Candidate: CVE-2026-9340\njammy_neighbour: needed\n" + lines})
	var want []string
	if state != "" {
		want = []string{"Ubuntu:20.04:LTS pkg [0] " + state}
	}
	if g := entriesOf(got["UBUNTU-CVE-2026-9340"]); !slices.Equal(g, want) {
		t.Errorf("entries = %q, want %q", g, want)
	}
	if want := "refused, by reason: " + refused + "\n"; !strings.Contains(progress, want) {
		t.Errorf("progress lacks %q:\n%s", want, progress)
	}
}

// A mainline line spaced otherwise than the rest is still the tracker's
// word: 145 of 36.7 million were on 2026-12-24, "trusty_nginx:  ignored"
// among them.
func TestFetch_UbuntuProOnlyReadsIrregularSpacing(t *testing.T) {
	for _, tc := range []struct{ name, lines, want, refused string }{
		{"two spaces", "focal_pkg:  not-affected\n", "", "not-affected 1"},
		{"no space", "focal_pkg:not-affected (7.1-1)\n", "", "not-affected 1"},
		{"a trailing space", "focal_pkg: not-affected \n", "", "not-affected 1"},
		{"a trailing space after the reason", "focal_pkg: not-affected (code not present) \n", "", "not-affected 1"},
		{"two spaces before the reason", "focal_pkg: released  (7.1-3)\n", "", "released 1"},
		{"ignored", "focal_pkg:  ignored\n", "wont-fix", "none"},
		{"the reason is read", "focal_pkg:  ignored (end of standard support, was not-affected)\n", "", "not affected before support ended 1"},
		{"a regular line decides", "focal_pkg:  not-affected\nfocal_pkg: needed\n", "not-fixed", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkProOnlyFocal(t, tc.lines, tc.want, tc.refused)
		})
	}
}

// The irregular line is read for the Pro-only rule alone: the fix state of an
// entry the record states itself is what it was.
func TestFetch_UbuntuIrregularSpacingLeavesMainlineStates(t *testing.T) {
	b, err := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-9341", "upstream": []string{"CVE-2026-9341"},
		"affected": []any{proEntry("Ubuntu:22.04:LTS", "pkg", ""), proEntry("Ubuntu:24.04:LTS", "pkg", "")}})
	if err != nil {
		t.Fatal(err)
	}
	got, _, _ := fetchUbuntuPro(t, map[string]string{"a.json": string(b)},
		map[string]string{"active/CVE-2026-9341": "Candidate: CVE-2026-9341\nnoble_pkg: needed\njammy_pkg: deferred (14/4/2025) \n"})
	if g := entriesOf(got["UBUNTU-CVE-2026-9341"]); !slices.Equal(g, []string{
		"Ubuntu:22.04:LTS pkg [0] unknown", "Ubuntu:24.04:LTS pkg [0] not-fixed"}) {
		t.Errorf("entries = %q, want jammy's state left unknown", g)
	}
}

// One record's Pro entry with many openings costs what its size does. Held
// against each other the openings of this one took over a minute; as a set
// they take under a second.
func TestConvert_UbuntuProOnlyOpeningsAreLinear(t *testing.T) {
	const n = 150_000
	events := make([]any, 0, n+1)
	for i := range n {
		events = append(events, map[string]any{"introduced": fmt.Sprintf("7.%d-1", i)})
	}
	events = append(events, events[0]) // told once
	data, err := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-9342", "upstream": []string{"CVE-2026-9342"},
		"affected": []any{proRange("ECOSYSTEM", events...)}})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	a, ok, err := convert(data, "Ubuntu", nil, newUbuntuTracker())
	spent := time.Since(start)
	if err != nil || !ok || len(a.Affected) != 1 {
		t.Fatalf("convert: ok %v, err %v, %d entries", ok, err, len(a.Affected))
	}
	if got := len(a.Affected[0].Ranges); got != n {
		t.Errorf("%d ranges, want %d", got, n)
	}
	if spent > 20*time.Second {
		t.Errorf("convert took %s for %d openings", spent, n)
	}
}
