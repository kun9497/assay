package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// fetchUbuntuPro runs Provider.Fetch, as `assay db build` does, over an
// Ubuntu archive of the given records with the given tracker files.
func fetchUbuntuPro(t *testing.T, records, files map[string]string) (map[string]advisory.Advisory, store.Provenance, string) {
	t.Helper()
	requireGit(t)
	body := zipWith(t, records)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/Ubuntu/all.zip" {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	var progress strings.Builder
	p := New([]string{"Ubuntu"}, srv.URL).WithProgress(&progress).WithUbuntuTracker(true)
	p.ubuntuTrackerURL = trackerRepo(t, files)
	p.ubuntuSpoolDir = filepath.Join(t.TempDir(), "spool")
	got := map[string]advisory.Advisory{}
	prov, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		got[a.ID] = a
		return nil
	})
	if err != nil {
		t.Fatalf("Fetch: %v\n%s", err, progress.String())
	}
	return got, prov, progress.String()
}

// entriesOf renders the entries of one record as "key name [events] state",
// so a test can compare all of them at once. One with no range is rendered as
// "key name listed [versions]".
func entriesOf(a advisory.Advisory) []string {
	var out []string
	for _, af := range a.Affected {
		if len(af.Ranges) == 0 {
			out = append(out, fmt.Sprintf("%s %s listed %v", af.Ecosystem, af.Name, af.Versions))
			continue
		}
		var evs []string
		state := ""
		for _, r := range af.Ranges {
			state = r.FixState.String()
			for _, e := range r.Events {
				evs = append(evs, strings.TrimSpace(fmt.Sprintf("%s %s", e.Introduced, e.Fixed)))
			}
		}
		out = append(out, fmt.Sprintf("%s %s %v %s", af.Ecosystem, af.Name, evs, state))
	}
	return out
}

func realUbuntuRecord(t *testing.T, id string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ubuntu", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The two records of the finding, as Canonical published them on
// 2026-12-24, and the tracker's own mainline lines for them. The mainline
// entries they state come out first and as before; each bare Pro entry
// follows under its release's mainline key, open and without a fix; nothing
// comes of the FIPS entries.
func TestFetch_UbuntuProOnlyBecomesAMainlineEntry(t *testing.T) {
	got, _, progress := fetchUbuntuPro(t,
		map[string]string{
			"UBUNTU-CVE-2026-45447.json": realUbuntuRecord(t, "UBUNTU-CVE-2026-45447"),
			"UBUNTU-CVE-2026-53613.json": realUbuntuRecord(t, "UBUNTU-CVE-2026-53613"),
		},
		map[string]string{
			"active/CVE-2026-45447": "Candidate: CVE-2026-45447\n\n" +
				"esm-infra/focal_openssl: released (1.1.1f-1ubuntu2.24+esm4)\n" +
				"jammy_openssl: released (3.0.2-0ubuntu1.25)\n" +
				"jammy_nodejs: needed\nesm-apps/jammy_nodejs: needed\njammy_edk2: needs-triage\n",
			"active/CVE-2026-53613": "Candidate: CVE-2026-53613\n\n" +
				"esm-infra/focal_util-linux: needed\njammy_util-linux: released (2.37.2-4ubuntu3.6)\n",
		})
	want := []string{
		"Ubuntu:22.04:LTS edk2 [0] not-fixed",
		"Ubuntu:22.04:LTS openssl [0 3.0.2-0ubuntu1.25] unknown",
		"Ubuntu:24.04:LTS edk2 [0] unknown",
		"Ubuntu:24.04:LTS openssl [0 3.0.13-0ubuntu3.11] unknown",
		"Ubuntu:25.10 edk2 [0] unknown",
		"Ubuntu:25.10 openssl [0 3.5.3-1ubuntu3.4] unknown",
		"Ubuntu:26.10 edk2 [0] unknown",
		"Ubuntu:26.10 edk2-hwe [0] unknown",
		"Ubuntu:26.04:LTS edk2 [0] unknown",
		"Ubuntu:26.04:LTS edk2-hwe [0] unknown",
		"Ubuntu:26.04:LTS openssl [0 3.5.5-1ubuntu3.2] unknown",
		// From the Pro entries, in the record's order.
		"Ubuntu:14.04:LTS openssl [0] unknown",
		"Ubuntu:16.04:LTS openssl [0] unknown",
		"Ubuntu:16.04:LTS edk2 [0] unknown",
		"Ubuntu:16.04:LTS nodejs [0] unknown",
		"Ubuntu:18.04:LTS openssl [0] unknown",
		"Ubuntu:18.04:LTS openssl1.0 [0] unknown",
		"Ubuntu:18.04:LTS edk2 [0] unknown",
		"Ubuntu:18.04:LTS nodejs [0] unknown",
		"Ubuntu:20.04:LTS edk2 [0] unknown",
		"Ubuntu:20.04:LTS openssl [0] unknown",
		"Ubuntu:22.04:LTS nodejs [0] not-fixed",
	}
	if g := entriesOf(got["UBUNTU-CVE-2026-45447"]); !reflect.DeepEqual(g, want) {
		t.Errorf("UBUNTU-CVE-2026-45447:\n%s\nwant\n%s", strings.Join(g, "\n"), strings.Join(want, "\n"))
	}
	g := entriesOf(got["UBUNTU-CVE-2026-53613"])
	if n := len(g); n != 8 || !slices.Equal(g[6:], []string{
		"Ubuntu:16.04:LTS util-linux [0] unknown", "Ubuntu:20.04:LTS util-linux [0] unknown"}) {
		t.Errorf("UBUNTU-CVE-2026-53613:\n%s", strings.Join(g, "\n"))
	}
	if want := "ubuntu pro-only CVEs (D53 revised): 13 mainline entr(y/ies) made with no fixed version, " +
		"by fix state: unknown 12, not-fixed 1; 0 pair(s) of release and package refused, by reason: none"; !strings.Contains(progress, want) {
		t.Errorf("progress lacks %q:\n%s", want, progress)
	}
}

// What the mainline entries store is what it was: the record converted with
// its Pro entries and without them differs only in what was appended.
func TestConvert_UbuntuProOnlyLeavesMainlineEntriesAlone(t *testing.T) {
	tr := newUbuntuTracker()
	data := []byte(realUbuntuRecord(t, "UBUNTU-CVE-2026-45447"))
	with, ok, err := convert(data, "Ubuntu", nil, tr)
	if err != nil || !ok {
		t.Fatalf("convert: ok %v, err %v", ok, err)
	}
	var rec map[string]any
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	rec["affected"] = slices.DeleteFunc(rec["affected"].([]any), func(e any) bool {
		return strings.HasPrefix(e.(map[string]any)["package"].(map[string]any)["ecosystem"].(string), "Ubuntu:Pro:")
	})
	data, err = json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	without, _, err := convert(data, "Ubuntu", nil, tr)
	if err != nil {
		t.Fatal(err)
	}
	n := len(without.Affected)
	if n == 0 || len(with.Affected) <= n || !reflect.DeepEqual(with.Affected[:n], without.Affected) {
		t.Errorf("with the Pro entries the record's first %d entries differ from the record without them", n)
	}
}

// proEntry is one affected entry. Its versions list names a mainline build
// and an ESM one unless versions says otherwise.
func proEntry(eco, name, fixed string, versions ...string) map[string]any {
	e := affectedJSON(eco, name, fixed)
	if fixed == "" {
		e["ranges"] = []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}}}}
	}
	if versions == nil {
		versions = []string{"7.1-2", "7.1-2+esm1"}
	}
	e["versions"] = versions
	return e
}

// proRange is a jammy Pro entry for pkg with one range of the given events.
func proRange(typ string, events ...any) map[string]any {
	e := proEntry("Ubuntu:Pro:22.04:LTS", "pkg", "")
	e["ranges"] = []any{map[string]any{"type": typ, "events": append([]any{}, events...)}}
	return e
}

// Which pairs become an entry, through convert with a loaded tracker. pkg is
// the pair under test on jammy; the record also states a mainline entry for
// another package, so it is stored either way.
func TestConvert_UbuntuProOnlyRule(t *testing.T) {
	const pro = "Ubuntu:Pro:22.04:LTS"
	open := func(state string) []string { return []string{"Ubuntu:22.04:LTS pkg [0] " + state} }
	listed := func(builds string) []string { return []string{"Ubuntu:22.04:LTS pkg listed [" + builds + "]"} }
	for _, tc := range []struct {
		name    string
		line    string // the tracker's jammy line for pkg, "" for none
		entries []any
		want    []string
		refused string
	}{
		{name: "needed", line: "needed", entries: []any{proEntry(pro, "pkg", "7.1-2+esm3")}, want: open("not-fixed")},
		{name: "needs-triage", line: "needs-triage", entries: []any{proEntry(pro, "pkg", "")}, want: open("not-fixed")},
		{name: "deferred", line: "deferred (2026-01-08)", entries: []any{proEntry(pro, "pkg", "")}, want: open("not-fixed")},
		{name: "pending", line: "pending (7.1-3)", entries: []any{proEntry(pro, "pkg", "")}, want: open("not-fixed")},
		{name: "ignored", line: "ignored (end of standard support, was needed)",
			entries: []any{proEntry(pro, "pkg", "7.1-2+esm3")}, want: open("wont-fix")},
		{name: "no line", entries: []any{proEntry(pro, "pkg", "7.1-2+esm3")}, want: open("unknown")},

		{name: "not-affected", line: "not-affected (code not present)",
			entries: []any{proEntry(pro, "pkg", "7.1-2+esm3")}, refused: "not-affected 1"},
		{name: "DNE", line: "DNE", entries: []any{proEntry(pro, "pkg", "")}, refused: "DNE 1"},
		{name: "released", line: "released (7.1-2ubuntu1)", entries: []any{proEntry(pro, "pkg", "7.1-2+esm3")}, refused: "released 1"},
		{name: "closed after not-affected", line: "ignored (end of standard support, was not-affected)",
			entries: []any{proEntry(pro, "pkg", "")}, refused: "not affected before support ended 1"},
		{name: "closed after DNE", line: "ignored (end of standard support, was DNE)",
			entries: []any{proEntry(pro, "pkg", "")}, refused: "not affected before support ended 1"},
		{name: "a word this build does not know", line: "in-review",
			entries: []any{proEntry(pro, "pkg", "7.1-2+esm3")}, refused: "in-review 1"},

		// An ESM build versioned as a mainline one is: at the fix it is
		// judged on this key, and an open range would report it. Only the
		// builds the record lists are named, whichever state the line has.
		{name: "unmarked fix", line: "needed", entries: []any{proEntry(pro, "pkg", "7.1-2.216")}, want: listed("7.1-2")},
		{name: "unmarked fix, line closed", line: "ignored (end of standard support)",
			entries: []any{proEntry(pro, "pkg", "7.1-2.216", "7.1-2.9", "7.1-2.11", "7.1-2.9")}, want: listed("7.1-2.9 7.1-2.11")},
		{name: "unmarked fix, not-affected", line: "not-affected (code not present)",
			entries: []any{proEntry(pro, "pkg", "7.1-2.216")}, refused: "not-affected 1"},
		{name: "unmarked fix, no mainline build listed", line: "needed",
			entries: []any{proEntry(pro, "pkg", "7.1-2.216", "7.1-2+esm1")}, refused: "no mainline build named as affected 1"},
		{name: "unmarked fix, nothing listed", line: "needed",
			entries: []any{proEntry(pro, "pkg", "7.1-2.216", []string{}...)}, refused: "no mainline build named as affected 1"},
		// The marker's spelling with no separator, which the scan reads as
		// an ESM build too (python-apt on 20.04).
		{name: "a fix marked with no separator", line: "needed", entries: []any{proEntry(pro, "pkg", "7.1-2.2esm2")},
			want: open("not-fixed")},
		{name: "one of two fixes unmarked", line: "needed",
			entries: []any{proEntry(pro, "pkg", "7.1-2+esm3", "7.1-1"), proEntry(pro, "pkg", "7.1-2.216", "7.1-1", "7.1-2")},
			want:    listed("7.1-1 7.1-2")},
		{name: "ESM builds only", line: "needed", entries: []any{proEntry(pro, "pkg", "7.1-2+esm3", "7.1-2+esm1", "7.1-2~esm2")},
			refused: "no mainline build named as affected 1"},
		{name: "two ESM fixes, one entry", line: "needed",
			entries: []any{proEntry(pro, "pkg", "7.1-2+esm3"), proEntry(pro, "pkg", "7.1-2+esm5")}, want: open("not-fixed")},

		{name: "an end that is the last affected build, unmarked", line: "needed",
			entries: []any{proRange("ECOSYSTEM", map[string]any{"introduced": "0"}, map[string]any{"last_affected": "7.1-2"})},
			want:    listed("7.1-2")},
		{name: "a list and no range", line: "needed", entries: []any{proRange("ECOSYSTEM")},
			refused: "no mainline build named as affected 1"},
		{name: "opens where the Pro entry opens", line: "needed",
			entries: []any{proRange("ecosystem", map[string]any{"introduced": "7.0-1"}, map[string]any{"fixed": "7.1-2+esm3"})},
			want:    []string{"Ubuntu:22.04:LTS pkg [7.0-1] not-fixed"}},
		{name: "a nameless entry", line: "needed", entries: []any{proEntry(pro, "", "7.1-2+esm3")}},

		{name: "a mainline twin", line: "needed",
			entries: []any{proEntry(pro, "pkg", "7.1-2+esm3"), proEntry("Ubuntu:22.04:LTS", "pkg", "7.1-2ubuntu1")},
			want:    []string{"Ubuntu:22.04:LTS pkg [0 7.1-2ubuntu1] unknown"}},
		{name: "other lineages", line: "needed", entries: []any{
			proEntry("Ubuntu:Pro:FIPS-updates:22.04:LTS", "pkg", "7.1-2+Fips1"),
			proEntry("Ubuntu:Pro:Realtime:22.04:LTS", "pkg", ""),
			proEntry("Ubuntu:Pro:22.04:LTS:Realtime:Kernel", "pkg", ""),
			proEntry("Ubuntu:Nvidia-BlueField:22.04:LTS", "pkg", "")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newUbuntuTracker()
			if tc.line != "" {
				s, ok := parseUbuntuTrackerLine("jammy_pkg: " + tc.line)
				if !ok {
					t.Fatalf("the tracker line %q does not parse", tc.line)
				}
				tr.entries[ubuntuTrackerKey{"CVE-2026-9300", "pkg", "22.04"}] = ubuntuTrackerEntry{s.state, s.reason}
			}
			data, err := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-9300", "upstream": []string{"CVE-2026-9300"},
				"affected": append([]any{proEntry("Ubuntu:24.04:LTS", "neighbour", "9-1")}, tc.entries...)})
			if err != nil {
				t.Fatal(err)
			}
			var st stats
			a, ok, err := convert(data, "Ubuntu", &st, tr)
			if err != nil || !ok {
				t.Fatalf("convert: ok %v, err %v", ok, err)
			}
			for _, af := range a.Affected {
				if len(af.Ranges) == 0 && len(af.Versions) > 0 {
					continue // the exact builds, checked below
				}
				if len(af.Ranges) != 1 || af.Ranges[0].Type != advisory.RangeEcosystem {
					t.Errorf("ranges of %s %s = %+v, want one of type ECOSYSTEM", af.Ecosystem, af.Name, af.Ranges)
				}
			}
			if got := entriesOf(a)[1:]; !slices.Equal(got, tc.want) {
				t.Errorf("entries = %q, want %q", got, tc.want)
			}
			refused := tc.refused
			if refused == "" {
				refused = "none"
			}
			if got := countSummary(st.UbuntuProRefused); got != refused {
				t.Errorf("refused = %q, want %q", got, refused)
			}
		})
	}
}

// A package rated on its own keeps that rating on the entry made for it.
func TestConvert_UbuntuProOnlyKeepsTheEntrysRating(t *testing.T) {
	e := proEntry("Ubuntu:Pro:22.04:LTS", "pkg", "7.1-2+esm3")
	e["severity"] = []any{map[string]any{"type": "Ubuntu", "score": "high"}}
	data, err := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-9301", "upstream": []string{"CVE-2026-9301"},
		"affected": []any{e, proEntry("Ubuntu:24.04:LTS", "neighbour", "9-1")}})
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := convert(data, "Ubuntu", nil, newUbuntuTracker())
	if err != nil {
		t.Fatal(err)
	}
	// Another archive's pass does not keep a record for the made entry.
	if _, ok, err := convert(data, "Debian", nil, newUbuntuTracker()); ok || err != nil {
		t.Errorf("a Debian pass: ok %v, err %v; want the record dropped", ok, err)
	}
	if n := len(a.Affected); n != 2 || len(a.Affected[1].Severity) != 1 || a.Affected[1].Severity[0].Score != "high" {
		t.Errorf("affected = %+v, want the made entry rated high", a.Affected)
	}
}

// A record whose every entry is a Pro one was dropped whole. It is stored
// now and its key is covered. A USN of the same shape is still nothing: a
// notice is told through its CVEs (D172). Withdrawn, the record is a
// withdrawal of the key it would fill, or carry-forward could restore it.
func TestFetch_UbuntuProOnlyRecord(t *testing.T) {
	rec := func(id, extra string) string {
		e, err := json.Marshal([]any{proEntry("Ubuntu:Pro:20.04:LTS", "pkg", "7.1-2+esm3")})
		if err != nil {
			t.Fatal(err)
		}
		return `{"id":"` + id + `","upstream":["CVE-2026-9310"],` + extra + `"affected":` + string(e) + `}`
	}
	got, prov, _ := fetchUbuntuPro(t,
		map[string]string{
			"UBUNTU-CVE-2026-9310.json": rec("UBUNTU-CVE-2026-9310", ""),
			"UBUNTU-CVE-2026-9311.json": rec("UBUNTU-CVE-2026-9311", `"withdrawn":"2026-11-14T08:00:00Z",`),
			"USN-9310-1.json":           rec("USN-9310-1", ""),
		},
		map[string]string{"active/CVE-2026-9310": "Candidate: CVE-2026-9310\nfocal_pkg: ignored (end of standard support, was needed)\n"})
	if len(got) != 1 {
		t.Errorf("emitted %d records, want the CVE's alone: %v", len(got), got)
	}
	if g := entriesOf(got["UBUNTU-CVE-2026-9310"]); !slices.Equal(g, []string{"Ubuntu:20.04:LTS pkg [0] wont-fix"}) {
		t.Errorf("entries = %q", g)
	}
	if !slices.Equal(prov.Ecosystems, []string{"Ubuntu:20.04:LTS"}) {
		t.Errorf("covered = %v, want Ubuntu:20.04:LTS", prov.Ecosystems)
	}
	if len(prov.Withdrawals) != 1 || prov.Withdrawals[0].ID != "UBUNTU-CVE-2026-9311" || !slices.Equal(prov.Withdrawals[0].Keys, []string{"Ubuntu:20.04:LTS"}) {
		t.Errorf("withdrawals = %+v, want UBUNTU-CVE-2026-9311 under Ubuntu:20.04:LTS", prov.Withdrawals)
	}
}

// A record that names no CVE cannot be looked up, so nothing is known of its
// mainline line, and a withdrawn record is converted with no stats at all.
func TestConvert_UbuntuProOnlyNeedsACVE(t *testing.T) {
	data, err := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-9330",
		"affected": []any{proEntry("Ubuntu:Pro:22.04:LTS", "pkg", "")}})
	if err != nil {
		t.Fatal(err)
	}
	if a, ok, err := convert(data, "Ubuntu", nil, newUbuntuTracker()); ok || err != nil {
		t.Errorf("convert: %+v, ok %v, err %v; want nothing", a, ok, err)
	}
	tr := newUbuntuTracker()
	tr.entries[ubuntuTrackerKey{"CVE-2026-9331", "pkg", "22.04"}] = ubuntuTrackerEntry{state: "DNE"}
	data, err = json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-9331", "upstream": []string{"CVE-2026-9331"},
		"affected": []any{proEntry("Ubuntu:Pro:22.04:LTS", "pkg", "")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := convert(data, "Ubuntu", nil, tr); ok || err != nil {
		t.Errorf("a refused pair with no stats: ok %v, err %v", ok, err)
	}
}

// Such a pair is counted as refused, by that reason: the build's line accounts
// for every Pro pair with no mainline entry, and this one was left out of
// both of its counts (the final review, 2026-12-25). A pair that has a
// mainline entry is not a Pro-only pair and is not counted.
func TestConvert_UbuntuProOnlyCountsAPairWhoseRecordNamesNoCVE(t *testing.T) {
	data, err := json.Marshal(map[string]any{"id": "UBUNTU-CVE-2026-9332", "upstream": []string{"USN-9332-1"},
		"affected": []any{
			proEntry("Ubuntu:Pro:22.04:LTS", "pkg", "1.0-1ubuntu0.1+esm1", "1.0-1"),
			proEntry("Ubuntu:Pro:20.04:LTS", "pkg", "1.0-1ubuntu0.1+esm1", "1.0-1"),
			proEntry("Ubuntu:Pro:20.04:LTS", "other", "1.0-1ubuntu0.1+esm1", "1.0-1"),
			proEntry("Ubuntu:20.04:LTS", "other", "1.0-1ubuntu0.2", "1.0-1"),
		}})
	if err != nil {
		t.Fatal(err)
	}
	var st stats
	a, ok, err := convert(data, "Ubuntu", &st, newUbuntuTracker())
	if err != nil || !ok {
		t.Fatalf("convert: ok %v, err %v; want the record kept for its mainline entry", ok, err)
	}
	if g := entriesOf(a); len(g) != 1 || !strings.HasPrefix(g[0], "Ubuntu:20.04:LTS other ") {
		t.Errorf("entries = %q, want the record's own mainline entry and nothing made", g)
	}
	if got, want := countSummary(st.UbuntuProRefused), "no CVE named in upstream 2"; got != want {
		t.Errorf("refused = %q, want %q", got, want)
	}
	if len(st.UbuntuProMade) != 0 {
		t.Errorf("made = %v, want none", st.UbuntuProMade)
	}
}

// Without the tracker nothing can say whether the mainline line is affected
// (12,131 pairs are not, 2026-12-24), so nothing is made.
func TestConvert_UbuntuProOnlyNeedsTheTracker(t *testing.T) {
	a, ok, err := Convert([]byte(realUbuntuRecord(t, "UBUNTU-CVE-2026-45447")), "Ubuntu")
	if err != nil || !ok {
		t.Fatalf("Convert: ok %v, err %v", ok, err)
	}
	if len(a.Affected) != 11 {
		t.Errorf("kept %d entries, want the record's own 11 mainline ones", len(a.Affected))
	}
	if !strings.Contains(ubuntuTrackerDisabledDisclosure, "only under Ubuntu Pro") {
		t.Error("the disabled-tracker disclosure does not name what is not reported")
	}
}
