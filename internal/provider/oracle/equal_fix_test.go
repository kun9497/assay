package oracle

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// fixesOf is one definition per EVR, ELSA-2026-7001 onwards, each fixing foo
// for the same CVE on Oracle Linux 9. An EVR with a space in it is a
// definition that names two.
func fixesOf(evrs ...string) string {
	o := &ovalBuilder{}
	var defs []string
	for i, evr := range evrs {
		crit := o.platformCriterion(9)
		for _, one := range strings.Fields(evr) {
			crit += o.fixCriterion("foo", one)
		}
		defs = append(defs, definitionXML(fmt.Sprintf("ELSA-2026-%d", 7001+i), "elsa", "foo security update",
			[]cveFixture{{"CVE-2026-0001", ""}}, "IMPORTANT", crit))
	}
	return o.doc(defs...)
}

// rpm reads 5.el9_4 and 5.el9.4 as one release. Which of the two was its
// train's lowest fix hung on Go's map order, taken anew for each definition,
// and the other was dropped as superseded: over 2,000 conversions of the
// first row one ELSA alone was emitted 1,559 times, both 240 times and
// neither 201 times.
//
// Every row is converted 300 times, because one conversion gave the right
// result one time in eight.
func TestNormalize_EqualFixesAreOneFixOnEveryRun(t *testing.T) {
	for _, tc := range []struct {
		name string
		evrs []string
		want string // each record's windows, then the superseded count
	}{
		{"two spellings of one release", []string{"0:1.0-5.el9_4", "0:1.0-5.el9.4"},
			"7001[0,0:1.0-5.el9_4) 7002[0,0:1.0-5.el9.4) superseded=0"},
		{"in the other order", []string{"0:1.0-5.el9.4", "0:1.0-5.el9_4"},
			"7001[0,0:1.0-5.el9.4) 7002[0,0:1.0-5.el9_4) superseded=0"},
		{"in the upper of two trains", []string{"0:1.0-5.el9", "0:2.0-1.el9_4", "0:2.0-1.el9.4"},
			"7001[0,0:1.0-5.el9) 7002[0:2.0,0:2.0-1.el9_4) 7003[0:2.0,0:2.0-1.el9.4) superseded=0"},
		// Equal, and cut into two trains by the text of the version.
		{"two spellings of one version", []string{"0:1.0-5.el9_4", "0:1.00-5.el9_4"},
			"7001[0,0:1.0-5.el9_4) 7002[0,0:1.00-5.el9_4) superseded=0"},
		{"one advisory with both spellings", []string{"0:1.0-5.el9_4 0:1.0-5.el9.4"},
			"7001[0,0:1.0-5.el9.4) superseded=0"},
		// D144 as it was: a fix above its train's lowest is superseded, by
		// an equal pair as by one, and two trains are two windows.
		{"a higher fix of the pair's train", []string{"0:1.0-5.el9_4", "0:1.0-5.el9.4", "0:1.0-5.el9_5"},
			"7001[0,0:1.0-5.el9_4) 7002[0,0:1.0-5.el9.4) superseded=1"},
		{"one train", []string{"0:1.0-5.el9_4", "0:1.0-5.el9_5"}, "7001[0,0:1.0-5.el9_4) superseded=1"},
		// "el9_10" sorts before "el9_9" as text.
		{"one train, by rpm's order", []string{"0:1.0-5.el9_10", "0:1.0-5.el9_9"}, "7002[0,0:1.0-5.el9_9) superseded=1"},
		{"two trains", []string{"0:1.0-5.el9_4", "0:1.0-6.el9_4"},
			"7001[0,0:1.0-5.el9_4) 7002[0:1.0-6,0:1.0-6.el9_4) superseded=0"},
		// A train is one by rpm's order too, not by the text of its version.
		// The train above opens at its own release branch: opened at the
		// bare version, because "1.00" is not "1.0" as text, its window held
		// the build the train below had fixed.
		{"a train above the two spellings", []string{"0:1.0-5.el9_4", "0:1.00-5.el9_4", "0:1.0-6.el9_4"},
			"7001[0,0:1.0-5.el9_4) 7002[0,0:1.00-5.el9_4) 7003[0:1.0-6,0:1.0-6.el9_4) superseded=0"},
		{"a train above one spelled the other way", []string{"0:1.00-5.el9_4", "0:1.0-6.el9_4"},
			"7001[0,0:1.00-5.el9_4) 7002[0:1.0-6,0:1.0-6.el9_4) superseded=0"},
		{"a higher fix of a train spelled the other way", []string{"0:1.0-5.el9_4", "0:1.00-5.el9_5"},
			"7001[0,0:1.0-5.el9_4) superseded=1"},
		{"a leading zero in the release branch", []string{"0:1.0-5.el9_4", "0:1.0-05.el9_5", "0:1.0-6.el9_4"},
			"7001[0,0:1.0-5.el9_4) 7003[0:1.0-6,0:1.0-6.el9_4) superseded=1"},
		// rpm skips a separator that begins a release, so ".5.el9_5" sorts
		// between two builds of the 5 branch and is cut as a train of its own
		// (no leading number). The 5 branch met again after it is still the
		// train its lowest fix opened, as it was before trains were compared
		// by rpm's order.
		{"a train met again after another", []string{"0:1.0-5.el9_4", "0:1.0-.5.el9_5", "0:1.0-5.el9_6"},
			"7001[0,0:1.0-5.el9_4) 7002[0:1.0,0:1.0-.5.el9_5) superseded=1"},
		// The version changes between the first two trains and not between
		// the last two: each is told from the one before it.
		{"three trains", []string{"0:1.0-5.el9", "0:2.0-1.el9", "0:2.0-2.el9"},
			"7001[0,0:1.0-5.el9) 7002[0:2.0,0:2.0-1.el9) 7003[0:2.0-2,0:2.0-2.el9) superseded=0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := fixesOf(tc.evrs...)
			whole := map[string]int{}
			for range 300 {
				var st stats
				defs, _, err := parseOVAL(strings.NewReader(doc), &st)
				if err != nil {
					t.Fatal(err)
				}
				advs := normalize(defs, &st)
				var got []string
				for _, a := range advs {
					s := strings.TrimPrefix(a.ID, "ELSA-2026-")
					ev := a.Affected[0].Ranges[0].Events
					for i := 0; i < len(ev); i += 2 {
						s += "[" + ev[i].Introduced + "," + ev[i+1].Fixed + ")"
					}
					got = append(got, s)
				}
				got = append(got, fmt.Sprintf("superseded=%d", st.SupersededFixes))
				if s := strings.Join(got, " "); s != tc.want {
					t.Fatalf("converted to\n%s\nwant\n%s", s, tc.want)
				}
				j, err := json.Marshal(advs)
				if err != nil {
					t.Fatal(err)
				}
				whole[fmt.Sprintf("%s %+v", j, st)]++
			}
			if len(whole) != 1 {
				t.Errorf("%d different results over 300 conversions", len(whole))
			}
		})
	}
}

// The same pair, where a scan sees it.
func TestMatch_EqualFixesHoldTheHost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var st stats
	defs, _, err := parseOVAL(strings.NewReader(fixesOf("0:1.0-5.el9_4", "0:1.0-5.el9.4")), &st)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range normalize(defs, &st) {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"oracle": {Ecosystems: []string{ol9}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for version, want := range map[string]string{
		"1.0-4.el9":   "ELSA-2026-7001=0:1.0-5.el9_4 ELSA-2026-7002=0:1.0-5.el9.4",
		"1.0-5.el9_4": "", "1.0-5.el9.4": "",
	} {
		res, err := matcher.New(db).Match(pkgmeta.Target{Packages: []pkgmeta.Package{ol9Pkg("foo", version)}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Advisory.ID+"="+f.Evidence.Fixed)
		}
		if s := strings.Join(got, " "); s != want || len(res.Skipped) != 0 {
			t.Errorf("foo %s: %q with %d skipped, want %q", version, s, len(res.Skipped), want)
		}
	}
}

// A train above two spellings of one fix, where a scan sees it: the build
// the lower train fixed is not held by the upper one.
func TestMatch_ATrainAboveTwoSpellingsOpensAtItsOwnBranch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var st stats
	defs, _, err := parseOVAL(strings.NewReader(fixesOf("0:1.0-5.el9_4", "0:1.00-5.el9_4", "0:1.0-6.el9_4")), &st)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range normalize(defs, &st) {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"oracle": {Ecosystems: []string{ol9}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for version, want := range map[string]string{
		"1.0-4.el9":   "ELSA-2026-7001=0:1.0-5.el9_4 ELSA-2026-7002=0:1.00-5.el9_4",
		"1.0-5.el9_4": "", "1.00-5.el9_4": "",
		"1.0-6.el9":   "ELSA-2026-7003=0:1.0-6.el9_4",
		"1.0-6.el9_4": "",
	} {
		res, err := matcher.New(db).Match(pkgmeta.Target{Packages: []pkgmeta.Package{ol9Pkg("foo", version)}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Advisory.ID+"="+f.Evidence.Fixed)
		}
		if s := strings.Join(got, " "); s != want || len(res.Skipped) != 0 {
			t.Errorf("foo %s: %q with %d skipped, want %q", version, s, len(res.Skipped), want)
		}
	}
}
