package matcher

import (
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
	if f.AdvisedFix != "" || f.FixToUpgradeTo() != "0.1.10" {
		t.Errorf("a record affected through 0.1.13: AdvisedFix %q, FixToUpgradeTo %q; want none and the displayed 0.1.10", f.AdvisedFix, f.FixToUpgradeTo())
	}
	// One record alone: its fix, and nothing raised.
	if f = matchP2R(t, lower); f.AdvisedFix != "" {
		t.Errorf("one record: AdvisedFix %q, want none", f.AdvisedFix)
	}
}

func TestRaisedFix(t *testing.T) {
	c, ok := version.For("npm")
	if !ok {
		t.Fatal("no npm comparer")
	}
	for _, tc := range []struct {
		name, headline string
		advice         []fixAdvice
		want           string
	}{
		{"a higher fix in the group", "1.0.0", []fixAdvice{{fixed: "1.0.0"}, {fixed: "1.2.0"}}, "1.2.0"},
		{"the highest of three", "1.0.0", []fixAdvice{{fixed: "1.2.0"}, {fixed: "1.0.0"}, {fixed: "1.1.0"}}, "1.2.0"},
		{"nothing higher", "1.2.0", []fixAdvice{{fixed: "1.2.0"}, {fixed: "1.0.0"}}, ""},
		{"no headline fix is not given one", "", []fixAdvice{{}, {fixed: "1.2.0"}}, ""},
		// A record that names neither a fix nor a last affected version
		// holds the version with no stated end: nothing clears it.
		{"a record with no end is cleared by nothing", "1.0.0", []fixAdvice{{fixed: "1.0.0"}, {}, {fixed: "1.2.0"}}, ""},
		{"past a last affected version", "1.0.0", []fixAdvice{{fixed: "1.0.0"}, {fixed: "1.2.0"}, {lastAffected: "1.1.9"}}, "1.2.0"},
		{"at a last affected version", "1.0.0", []fixAdvice{{fixed: "1.0.0"}, {fixed: "1.2.0"}, {lastAffected: "1.2.0"}}, ""},
		{"below a last affected version", "1.0.0", []fixAdvice{{fixed: "1.0.0"}, {fixed: "1.2.0"}, {lastAffected: "1.5.0"}}, ""},
		{"a fix that cannot be read", "1.0.0", []fixAdvice{{fixed: "1.0.0"}, {fixed: "not a version"}}, ""},
		{"a last affected that cannot be read", "1.0.0", []fixAdvice{{fixed: "1.2.0"}, {lastAffected: "not a version"}}, ""},
	} {
		if got := raisedFix(c, tc.headline, tc.advice); got != tc.want {
			t.Errorf("%s: raisedFix = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := raisedFix(nil, "1.0.0", []fixAdvice{{fixed: "1.2.0"}}); got != "" {
		t.Errorf("no comparer: %q, want none", got)
	}
}

// lexical orders any two strings and never fails, as some ecosystems'
// comparers do: the guards in raisedFix must not rest on a comparer
// refusing an empty version.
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

func TestRaisedFix_GuardsThatDoNotRestOnTheComparer(t *testing.T) {
	// No headline fix: the displayed record names nothing to upgrade to,
	// and another record's fix is not put in its place.
	if got := raisedFix(lexical{}, "", []fixAdvice{{}, {fixed: "1.2.0"}}); got != "" {
		t.Errorf("no headline: raisedFix = %q, want none", got)
	}
	// One fix that cannot be read leaves the row as it was, even with a
	// readable higher fix beside it: the unread one may be higher still.
	c, _ := version.For("npm")
	if got := raisedFix(c, "1.0.0", []fixAdvice{{fixed: "1.0.0"}, {fixed: "not a version"}, {fixed: "1.2.0"}}); got != "" {
		t.Errorf("an unreadable fix beside a higher one: raisedFix = %q, want none", got)
	}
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
		if f.AdvisedFix != "" || f.FixToUpgradeTo() != "0.1.10" {
			t.Errorf("%s: AdvisedFix %q, FixToUpgradeTo %q; want none raised", name, f.AdvisedFix, f.FixToUpgradeTo())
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
