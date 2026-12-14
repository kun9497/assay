package matcher

import (
	"slices"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/version"
)

const vecHigh = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"

// p2r is one of the two path-to-regexp records OSV publishes: each lists
// both CVEs and both GHSA ids as aliases, so the two are one finding, and
// each states its own fix.
func p2r(id, fixed string, rated bool, last string) advisory.Advisory {
	a := advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "GHSA",
		Aliases: []string{"CVE-2026-4867", "CVE-2026-45296", "GHSA-9wv6-86v2-598j", "GHSA-rhx6-c78j-4q9w"},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "path-to-regexp",
			Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
	if last != "" {
		a.Affected[0].Ranges[0].Events[1] = advisory.Event{LastAffected: last}
	}
	if rated {
		a.Severity = []advisory.Severity{{Type: "CVSS_V3", Score: vecHigh}}
	}
	return a
}

func matchP2R(t *testing.T, recs ...advisory.Advisory) Finding {
	t.Helper()
	st := fakeStore{covers: []string{"npm"}, byKey: map[string][]advisory.Advisory{"npm\x00path-to-regexp": recs}}
	res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{
		{Name: "path-to-regexp", Version: "0.1.7", Type: "npm", Ecosystem: "npm"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want the two records grouped into one", len(res.Findings))
	}
	return res.Findings[0]
}

// D185, the caller first. Two records in one finding name different fixes;
// the row is displayed from the rated one, whose fix is the lower. The
// finding's own fix says what that record says, and the advised fix is the
// one that clears both, in whichever order the store returns them.
func TestMatch_D185_AFindingAdvisesTheFixThatClearsEveryRecord(t *testing.T) {
	lower, higher := p2r("GHSA-9wv6-86v2-598j", "0.1.10", true, ""), p2r("GHSA-rhx6-c78j-4q9w", "0.1.13", false, "")
	for name, recs := range map[string][]advisory.Advisory{"lower first": {lower, higher}, "higher first": {higher, lower}} {
		f := matchP2R(t, recs...)
		if f.Advisory.ID != "GHSA-9wv6-86v2-598j" || f.Evidence.Fixed != "0.1.10" {
			t.Fatalf("%s: displayed %s fixed %q; the fixture means the rated record, 0.1.10", name, f.Advisory.ID, f.Evidence.Fixed)
		}
		if f.AdvisedFix != "0.1.13" || f.FixToUpgradeTo() != "0.1.13" {
			t.Errorf("%s: AdvisedFix %q, FixToUpgradeTo %q; want 0.1.13, which clears both", name, f.AdvisedFix, f.FixToUpgradeTo())
		}
	}
	// The displayed record already names the higher fix: nothing to add.
	f := matchP2R(t, p2r("GHSA-9wv6-86v2-598j", "0.1.13", true, ""), p2r("GHSA-rhx6-c78j-4q9w", "0.1.10", false, ""))
	if f.AdvisedFix != "" || f.FixToUpgradeTo() != "0.1.13" {
		t.Errorf("displayed record has the higher fix: AdvisedFix %q, FixToUpgradeTo %q; want none, 0.1.13", f.AdvisedFix, f.FixToUpgradeTo())
	}
	// A grouped record still holds the version at the higher fix: the row
	// names no version one of its own records says is affected.
	f = matchP2R(t, lower, higher, p2r("GHSA-zzzz-zzzz-zzzz", "", false, "0.1.13"))
	if f.AdvisedFix != "" || f.FixToUpgradeTo() != "0.1.10" || !f.FixUnverified {
		t.Errorf("a record affected through 0.1.13: AdvisedFix %q, FixToUpgradeTo %q, unverified %v; want none, the displayed 0.1.10, and said to be unverified", f.AdvisedFix, f.FixToUpgradeTo(), f.FixUnverified)
	}
	// One record alone: its fix, and nothing raised.
	if f = matchP2R(t, lower); f.AdvisedFix != "" {
		t.Errorf("one record: AdvisedFix %q, want none", f.AdvisedFix)
	}
}

// rec is one npm record for path-to-regexp sharing CVE-2026-1 with every
// other one built here, with the ranges given as [introduced, fixed) pairs;
// a fixed of "" leaves the window open, and one beginning "<=" is a last
// affected version.
func rec(id string, rated bool, windows ...[2]string) advisory.Advisory {
	a := advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "GHSA", Aliases: []string{"CVE-2026-1"},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "path-to-regexp"}}}
	for _, w := range windows {
		ev := []advisory.Event{{Introduced: w[0]}}
		switch {
		case len(w[1]) > 2 && w[1][:2] == "<=":
			ev = append(ev, advisory.Event{LastAffected: w[1][2:]})
		case w[1] != "":
			ev = append(ev, advisory.Event{Fixed: w[1]})
		}
		a.Affected[0].Ranges = append(a.Affected[0].Ranges, advisory.Range{Type: advisory.RangeSemver, Events: ev})
	}
	if rated {
		a.Severity = []advisory.Severity{{Type: "CVSS_V3", Score: vecHigh}}
	}
	return a
}

// D197, the caller first, and the invariant itself: scanned again at the
// version a finding says to upgrade to, the vulnerability is not reported,
// or the finding said the fix was not verified. Each shape below named a
// version before that a re-scan still reported, with nothing to say so
// (Codex review 2026-12-14, R4), in whichever order the store returned the
// records.
func TestMatch_D197_TheAdvisedVersionIsHeldAgainstEveryRecord(t *testing.T) {
	listed := rec("GHSA-list-list-list", false)
	listed.Affected[0].Versions = []string{"1.0.0", "1.2.0"}
	for name, tc := range map[string]struct {
		installed  string
		recs       []advisory.Advisory
		fixed      string // the displayed record's own fix
		advised    string // AdvisedFix
		unverified bool
	}{
		// The fleet shape: the displayed record's fix is a pre-release of
		// the version another record's later window ends at.
		"a later window of another record ends higher": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.3.0-0.20260112"}),
				rec("GO-2026-0001", false, [2]string{"1.0.0", "1.0.2"}, [2]string{"1.1.0", "1.1.2"}, [2]string{"1.3.0-0", "1.3.0"})},
			"1.3.0-0.20260112", "1.3.0", false},
		// The record with the later window does not hold the installed
		// version at all, so it is in no finding; it is asked all the same.
		"a record that does not hold the installed version": {"1.0.5",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.3.0-0.20260112"}),
				rec("GO-2026-0001", false, [2]string{"1.0.0", "1.0.2"}, [2]string{"1.3.0-0", "1.3.0"})},
			"1.3.0-0.20260112", "1.3.0", false},
		"a window re-introduced at the fix": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}),
				rec("GHSA-wind-wind-wind", false, [2]string{"0", "1.2.0"}, [2]string{"1.2.0", "1.4.0"})},
			"1.1.0", "1.4.0", false},
		"a list of versions naming the higher fix": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}), rec("GHSA-high-high-high", false, [2]string{"0", "1.2.0"}), listed},
			"1.1.0", "", true},
		"a record affected through the higher fix": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}), rec("GHSA-high-high-high", false, [2]string{"0", "1.2.0"}),
				rec("GHSA-last-last-last", false, [2]string{"0", "<=1.2.0"})},
			"1.1.0", "", true},
		"a record with no end": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}), rec("GHSA-open-open-open", false, [2]string{"0", ""})},
			"1.1.0", "", true},
		// What already was right stays: the higher of two fixes, and
		// nothing added when the displayed record has it.
		"two fixes, the displayed one lower": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}), rec("GHSA-high-high-high", false, [2]string{"0", "1.2.0"})},
			"1.1.0", "1.2.0", false},
		"two fixes, the displayed one higher": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.2.0"}), rec("GHSA-low0-low0-low0", false, [2]string{"0", "1.1.0"})},
			"1.2.0", "", false},
		"one record": {"1.0.0", []advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"})}, "1.1.0", "", false},
		// A record that could not be judged is a skip, and nothing to
		// hold a fix against.
		"a record with a fix that cannot be read": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}), rec("GHSA-badf-badf-badf", false, [2]string{"0", "not a version"})},
			"1.1.0", "", false},
		// Two versions clear every record: the lower is the one to go to.
		"the lowest version that clears": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}),
				rec("GHSA-wind-wind-wind", false, [2]string{"0", "1.2.0"}, [2]string{"1.3.0", "1.4.0"})},
			"1.1.0", "1.2.0", false},
		// The displayed record names no fix: none is put in its place, and
		// nothing is said to be unverified, because nothing was advised.
		"the displayed record names no fix": {"1.0.0",
			[]advisory.Advisory{rec("GHSA-open-open-open", true, [2]string{"0", ""}), rec("GHSA-high-high-high", false, [2]string{"0", "1.2.0"})},
			"", "", false},
		// A window below the installed version is no upgrade: its fix is
		// not advised although no record holds it.
		"a fix below the installed version": {"1.6.0",
			[]advisory.Advisory{rec("GHSA-head-head-head", true, [2]string{"1.5.0", "1.7.0"}),
				rec("GHSA-wind-wind-wind", false, [2]string{"1.0.0", "1.2.0"}, [2]string{"1.5.0", "1.8.0"})},
			"1.7.0", "1.8.0", false},
	} {
		for _, reversed := range []bool{false, true} {
			recs := append([]advisory.Advisory{}, tc.recs...)
			if reversed {
				slices.Reverse(recs)
			}
			st := fakeStore{covers: []string{"npm"}, byKey: map[string][]advisory.Advisory{"npm\x00path-to-regexp": recs}}
			scan := func(v string) []Finding {
				res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "path-to-regexp", Version: v, Type: "npm", Ecosystem: "npm"}}})
				if err != nil {
					t.Fatal(err)
				}
				return res.Findings
			}
			fs := scan(tc.installed)
			if len(fs) != 1 {
				t.Fatalf("%s (reversed %v): %d findings, want one", name, reversed, len(fs))
			}
			f := fs[0]
			if f.Evidence.Fixed != tc.fixed || f.AdvisedFix != tc.advised || f.FixUnverified != tc.unverified {
				t.Errorf("%s (reversed %v): fixed %q, advised %q, unverified %v; want %q, %q, %v", name, reversed, f.Evidence.Fixed, f.AdvisedFix, f.FixUnverified, tc.fixed, tc.advised, tc.unverified)
			}
			if f.FixToUpgradeTo() == "" {
				continue
			}
			if again := scan(f.FixToUpgradeTo()); len(again) != 0 && !f.FixUnverified {
				t.Errorf("%s (reversed %v): scanned again at %s the finding is still reported (%s) and nothing said so", name, reversed, f.FixToUpgradeTo(), again[0].Advisory.ID)
			}
		}
	}
}

// What the rule does not rest on.
func TestSettleAdvice_Guards(t *testing.T) {
	c, ok := version.For("npm")
	if !ok {
		t.Fatal("no npm comparer")
	}
	// No headline fix: the displayed record names nothing to upgrade to,
	// and another record's fix is not put in its place, whatever the
	// comparer makes of an empty string.
	if got, un := settleAdvice(lexical{}, "", nil); got != "" || un {
		t.Errorf("no headline: advised %q, unverified %v; want none, false", got, un)
	}
	if got, un := settleAdvice(nil, "1.0.0", nil); got != "" || un {
		t.Errorf("no comparer: advised %q, unverified %v; want none, false", got, un)
	}
	// With nothing to hold it against, the headline stands.
	if got, un := settleAdvice(c, "1.0.0", nil); got != "" || un {
		t.Errorf("no checks: advised %q, unverified %v; want none, false", got, un)
	}
}

// lexical orders any two strings and never fails, as some ecosystems'
// comparers do: the guards must not rest on a comparer refusing an empty
// version.
type lexical struct{}

func (lexical) Compare(a, b string) (int, error) {
	switch {
	case a < b:
		return -1, nil
	case a > b:
		return 1, nil
	}
	return 0, nil
}

// D185 review, the caller: a grouped record that holds the installed
// version with no stated end -- an open range, or a list of affected
// versions that names the higher fix itself -- is cleared by no version, so
// the row keeps the displayed record's fix and claims nothing more.
func TestMatch_D185_ARecordWithNoEndIsNotSaidToBeCleared(t *testing.T) {
	lower, higher := p2r("GHSA-9wv6-86v2-598j", "0.1.10", true, ""), p2r("GHSA-rhx6-c78j-4q9w", "0.1.13", false, "")
	open := p2r("GHSA-open-open-open", "0.1.10", false, "")
	open.Affected[0].Ranges[0].Events = []advisory.Event{{Introduced: "0"}}
	listed := p2r("PYSEC-0000-1", "0.1.10", false, "")
	listed.Affected[0].Ranges = nil
	listed.Affected[0].Versions = []string{"0.1.7", "0.1.13"}
	for name, third := range map[string]advisory.Advisory{"an open range": open, "a list naming 0.1.13": listed} {
		f := matchP2R(t, lower, higher, third)
		if len(f.Ratings) != 3 {
			t.Fatalf("%s: %d ratings, want the third record grouped", name, len(f.Ratings))
		}
		if f.AdvisedFix != "" || f.FixToUpgradeTo() != "0.1.10" || !f.FixUnverified {
			t.Errorf("%s: AdvisedFix %q, FixToUpgradeTo %q, unverified %v; want none raised, and said to be unverified", name, f.AdvisedFix, f.FixToUpgradeTo(), f.FixUnverified)
		}
	}
}

// Two groups joined by a third record that names both (absorb): the merged
// finding advises on all three records' fixes, in every order the store can
// return them.
func TestMatch_D185_AnAbsorbedGroupKeepsItsAdvice(t *testing.T) {
	rec := func(id, fixed string, rated bool, aliases ...string) advisory.Advisory {
		a := advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "GHSA", Aliases: aliases,
			Affected: []advisory.Affected{{Ecosystem: "npm", Name: "path-to-regexp",
				Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
		if rated {
			a.Severity = []advisory.Severity{{Type: "CVSS_V3", Score: vecHigh}}
		}
		return a
	}
	a := rec("GHSA-aaaa-aaaa-aaaa", "0.1.10", true, "CVE-2026-1")
	b := rec("GHSA-bbbb-bbbb-bbbb", "0.1.13", false, "CVE-2026-2")
	c := rec("GHSA-cccc-cccc-cccc", "0.1.10", false, "CVE-2026-1", "CVE-2026-2")
	for name, order := range map[string][]advisory.Advisory{"a b c": {a, b, c}, "b a c": {b, a, c}} {
		f := matchP2R(t, order...)
		if f.Evidence.Fixed != "0.1.10" || f.AdvisedFix != "0.1.13" {
			t.Errorf("%s: displayed %s fixed %q, advised %q; want 0.1.10 raised to 0.1.13", name, f.Advisory.ID, f.Evidence.Fixed, f.AdvisedFix)
		}
	}
}

// The records asked are the ones that share an identifier with the finding:
// another vulnerability of the same package, with no end, does not make
// this one's fix unverified.
func TestMatch_D197_AnotherVulnerabilityOfThePackageIsNotAsked(t *testing.T) {
	other := rec("GHSA-othr-othr-othr", false, [2]string{"0", ""})
	other.Aliases = []string{"CVE-2026-2"}
	for _, recs := range [][]advisory.Advisory{
		{rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"}), other},
		{other, rec("GHSA-head-head-head", true, [2]string{"0", "1.1.0"})},
	} {
		st := fakeStore{covers: []string{"npm"}, byKey: map[string][]advisory.Advisory{"npm\x00path-to-regexp": recs}}
		res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "path-to-regexp", Version: "1.0.0", Type: "npm", Ecosystem: "npm"}}})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 2 {
			t.Fatalf("%d findings, want the two vulnerabilities apart", len(res.Findings))
		}
		for _, f := range res.Findings {
			if f.Advisory.ID == "GHSA-head-head-head" && (f.FixUnverified || f.AdvisedFix != "" || f.Evidence.Fixed != "1.1.0") {
				t.Errorf("CVE-2026-1: fixed %q, advised %q, unverified %v; want 1.1.0 and nothing more", f.Evidence.Fixed, f.AdvisedFix, f.FixUnverified)
			}
		}
	}
}
