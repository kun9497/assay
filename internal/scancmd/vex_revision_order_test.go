package scancmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/severity"
)

// revision writes one revision of one document about the package provDB holds
// a finding for. version is raw JSON, "" to leave the field out.
func revision(t *testing.T, dir, name, version, updated, status string) string {
	t.Helper()
	p := filepath.Join(dir, name+".json")
	provVEX(t, p, "https://example.test/one-document", status == "not_affected")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["author"] = "QA"
	delete(m, "version")
	delete(m, "last_updated")
	if version != "" {
		m["version"] = json.RawMessage(version)
	}
	if updated != "" {
		m["last_updated"] = json.RawMessage(updated)
	}
	for _, s := range m["statements"].([]any) {
		s.(map[string]any)["status"] = status
	}
	if b, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func permutations(in []string) [][]string {
	if len(in) < 2 {
		return [][]string{append([]string(nil), in...)}
	}
	var out [][]string
	for i := range in {
		rest := append(append([]string(nil), in[:i]...), in[i+1:]...)
		for _, p := range permutations(rest) {
			out = append(out, append([]string{in[i]}, p...))
		}
	}
	return out
}

// Items 16 and 17. Which revision of a document counts is a fact about the
// revisions, not about the order --vex was given in. Compared pair by pair a
// revision with no number made a ring -- 2 is newer than 1 by number, 1 than
// the unnumbered by date, the unnumbered than 2 by date -- and whichever pair
// was met first decided: ABC reported the Critical and BCA waived it, naming
// version 2 superseded by version 1.
func TestRun_VEXTheRevisionChosenDoesNotDependOnTheOrderGiven(t *testing.T) {
	root := t.TempDir()
	db := provDB(t, root)
	sbom := filepath.Join(root, "s.cdx.json")
	provSBOM(t, sbom, "1.0.0")
	day := func(n int) string { return fmt.Sprintf(`"2026-12-%02dT12:00:00Z"`, n) }
	type rev struct{ name, version, updated, status string }
	a := rev{"A", "1", day(20), "not_affected"}
	b := rev{"B", "2", day(16), "affected"}
	c := rev{"C", "", day(18), "affected"}
	for _, tc := range []struct {
		name   string
		revs   []rev
		waived bool
		says   string
	}{
		{"a ring", []rev{a, b, c}, false, "which revision is the newest cannot be told"},
		{"a ring whose number is junk", []rev{a, b, {"M", `"junk"`, day(18), "affected"}}, false, "which revision is the newest cannot be told"},
		{"a ring whose number is null", []rev{a, b, {"N", "null", day(18), "affected"}}, false, "which revision is the newest cannot be told"},
		{"a ring under a revision newer than all of it", []rev{a, b, c, {"G", "3", day(21), "not_affected"}}, true, "superseded by"},
		{"a ring above an older one", []rev{a, b, c, {"O", "0", day(10), "not_affected"}}, false, "which revision is the newest cannot be told"},
		{"one date, one of three unnumbered", []rev{{"P", "1", "", "affected"}, {"Q", "2", "", "not_affected"}, {"R", "", "", "affected"}}, false, "which revision is the newest cannot be told"},
		{"every one numbered", []rev{{"P", "1", "", "affected"}, {"Q", "2", "", "not_affected"}, {"U", "3", "", "affected"}}, false, "superseded by"},
		{"every one numbered, the newest a waiver", []rev{{"P", "1", day(22), "affected"}, {"Q", "3", day(16), "not_affected"}, {"U", "2", day(18), "affected"}}, true, "superseded by"},
		{"none numbered", []rev{{"P", "", day(16), "affected"}, {"Q", "", day(18), "not_affected"}, {"U", "", day(17), "affected"}}, true, "superseded by"},
		// Item 17. null is no number: the date decides, and the retraction is
		// the later.
		{"no number, later", []rev{a, {"D", "", day(21), "affected"}}, false, "superseded by"},
		{"null, later", []rev{a, {"E", "null", day(21), "affected"}}, false, "superseded by"},
		{"zero is a number", []rev{a, {"Z", "0", day(21), "affected"}}, true, "superseded by"},
		{"an update date that is no date", []rev{{"A", "", day(20), "not_affected"}, {"X", "", `"soon"`, "affected"}}, false, "which revision is the newest cannot be told"},
	} {
		dir := t.TempDir()
		var files []string
		for _, r := range tc.revs {
			files = append(files, revision(t, dir, r.name, r.version, r.updated, r.status))
		}
		first := ""
		for _, order := range permutations(files) {
			got, stderr, code := runVEX(t, db, sbom, Options{FailOn: band(severity.Low), VEXFiles: order})
			want := 1
			if tc.waived {
				want = 0
			}
			if code != want || (len(got.Suppressed) == 1) != tc.waived || (len(got.Findings) == 1) == tc.waived {
				t.Errorf("%s, %v: exit %d, %d active, %d suppressed; want waived %v\nstderr: %s", tc.name, order, code, len(got.Findings), len(got.Suppressed), tc.waived, stderr)
			}
			// The grounds too, line by line whatever their order.
			var lines []string
			for _, l := range strings.Split(stderr, "\n") {
				if strings.HasPrefix(l, "warning: vex document") {
					lines = append(lines, l)
				}
			}
			sort.Strings(lines)
			all := strings.Join(lines, "\n")
			if !strings.Contains(all, tc.says) {
				t.Errorf("%s, %v: want %q\nstderr: %s", tc.name, order, tc.says, stderr)
			}
			if first == "" {
				first = all
			} else if all != first {
				t.Errorf("%s, %v: other grounds than the first order gave\n%s\nfirst:\n%s", tc.name, order, all, first)
			}
		}
	}
}
