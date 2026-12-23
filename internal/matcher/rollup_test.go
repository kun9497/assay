package matcher

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

const rollEco = "Ubuntu:22.04:LTS"

func rollRec(id, fixed string, upstream ...string) advisory.Advisory {
	ev := []advisory.Event{{Introduced: "0"}}
	if fixed != "" {
		ev = append(ev, advisory.Event{Fixed: fixed})
	}
	return advisory.Advisory{ID: id, Database: strings.SplitN(id, "-", 2)[0], Kind: advisory.KindVulnerability, Upstream: upstream,
		Affected: []advisory.Affected{{Ecosystem: rollEco, Name: "openssl", Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: ev}}}}}
}

func keyed(advs []advisory.Advisory) map[string][]advisory.Advisory {
	return map[string][]advisory.Advisory{rollEco + string(rune(0)) + "openssl": advs}
}

// QA 2026-11-20, D172. A notice whose every CVE is reported for the package
// is not a second finding; one that says anything more stays.
func TestMatch_ANoticeIsFoldedOnlyWhenNothingIsLost(t *testing.T) {
	a := rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1")
	b := rollRec("UBUNTU-CVE-2023-2", "2.0", "CVE-2023-2")
	bNoFix := rollRec("UBUNTU-CVE-2023-2", "", "CVE-2023-2")
	bNotHit := rollRec("UBUNTU-CVE-2023-2", "0.5", "CVE-2023-2")
	usn := rollRec("USN-1-1", "2.0", "CVE-2023-1", "CVE-2023-2", "UBUNTU-CVE-2023-1", "UBUNTU-CVE-2023-2")
	usn2 := rollRec("USN-2-1", "2.0", "UBUNTU-CVE-2023-1")
	usnOpen := rollRec("USN-1-1", "", "CVE-2023-1", "CVE-2023-2")
	aliased := rollRec("USN-6-1", "2.0", "CVE-2023-1")
	aliased.Aliases = []string{"X-1"}
	for _, tc := range []struct {
		name string
		advs []advisory.Advisory
		want string // findings, with notices
	}{
		{"every CVE reported", []advisory.Advisory{usn, a, b}, "UBUNTU-CVE-2023-1[USN-1-1] UBUNTU-CVE-2023-2[USN-1-1]"},
		{"two notices", []advisory.Advisory{a, b, usn2, usn}, "UBUNTU-CVE-2023-1[USN-1-1 USN-2-1] UBUNTU-CVE-2023-2[USN-1-1]"},
		{"one CVE has no record", []advisory.Advisory{usn, a}, "UBUNTU-CVE-2023-1[] USN-1-1[]"},
		{"one CVE does not match", []advisory.Advisory{usn, a, bNotHit}, "UBUNTU-CVE-2023-1[] USN-1-1[]"},
		{"one CVE's finding has no fix", []advisory.Advisory{usn, a, bNoFix}, "UBUNTU-CVE-2023-1[] UBUNTU-CVE-2023-2[] USN-1-1[]"},
		{"the notice has no fix either", []advisory.Advisory{usnOpen, a, bNoFix}, "UBUNTU-CVE-2023-1[USN-1-1] UBUNTU-CVE-2023-2[USN-1-1]"},
		{"no fix anywhere and one CVE unreported", []advisory.Advisory{usnOpen, a}, "UBUNTU-CVE-2023-1[] USN-1-1[]"},
		{"another record is the same vulnerability", []advisory.Advisory{aliased, rollRec("X-1", "2.0"), a}, "UBUNTU-CVE-2023-1[] USN-6-1[]"},
		{"it names no CVE", []advisory.Advisory{rollRec("USN-3-1", "2.0"), a}, "UBUNTU-CVE-2023-1[] USN-3-1[]"},
		{"it names something else too", []advisory.Advisory{rollRec("USN-4-1", "2.0", "CVE-2023-1", "LP-1"), a}, "UBUNTU-CVE-2023-1[] USN-4-1[]"},
		{"another record naming the CVE upstream is not its finding", []advisory.Advisory{usn2, rollRec("USN-5-1", "2.0", "CVE-2023-1", "CVE-2023-9")}, "USN-2-1[] USN-5-1[]"},
		{"an errata is not a notice", []advisory.Advisory{rollRec("ALAS-1", "2.0", "CVE-2023-1"), a}, "ALAS-1[] UBUNTU-CVE-2023-1[]"},
		{"DSA", []advisory.Advisory{rollRec("DSA-1-1", "2.0", "DEBIAN-CVE-2023-1"), rollRec("DEBIAN-CVE-2023-1", "2.0")}, "DEBIAN-CVE-2023-1[DSA-1-1]"},
		{"DLA", []advisory.Advisory{rollRec("DLA-1-1", "2.0", "CVE-2023-1"), rollRec("DEBIAN-CVE-2023-1", "2.0")}, "DEBIAN-CVE-2023-1[DLA-1-1]"},
	} {
		st := fakeStore{byKey: keyed(tc.advs)}
		res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "openssl", Version: "1.0", Type: "deb", Ecosystem: rollEco}}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Advisory.ID+"["+strings.Join(f.Notices, " ")+"]")
		}
		if s := strings.Join(dedupSorted(got), " "); s != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, s, tc.want)
		}
	}
}

// A CVE reported for one package covers no other package's notice.
func TestMatch_ANoticeIsFoldedPerPackage(t *testing.T) {
	usn := rollRec("USN-1-1", "2.0", "CVE-2023-1")
	a := rollRec("UBUNTU-CVE-2023-1", "0.9", "CVE-2023-1")
	res, err := New(fakeStore{byKey: keyed([]advisory.Advisory{usn, a})}).Match(pkgmeta.Target{Packages: []pkgmeta.Package{
		{Name: "openssl", Version: "0.5", Type: "deb", Ecosystem: rollEco},
		{Name: "openssl", Version: "1.0", Type: "deb", Ecosystem: rollEco},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.Package.Version+":"+f.Advisory.ID)
	}
	// On 0.5 the notice stays beside the CVE's finding as well: it fixes in
	// 2.0 and the CVE's record in 0.9, so folding would lose its fix (F4).
	if s := strings.Join(dedupSorted(got), " "); s != "0.5:UBUNTU-CVE-2023-1 0.5:USN-1-1 1.0:USN-1-1" {
		t.Errorf("findings %s", s)
	}
}

// QA 2026-12-03 F4: a notice rated above, or fixed above, the CVE finding it
// would fold into stays; an unrated one that says nothing more folds.
func TestMatch_ANoticeWithABandOrFixOfItsOwnStays(t *testing.T) {
	rated := func(a advisory.Advisory, vec string) advisory.Advisory {
		a.Severity = []advisory.Severity{{Type: "CVSS_V3", Score: vec}}
		return a
	}
	const high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	const low = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	for _, tc := range []struct {
		name string
		advs []advisory.Advisory
		want string
	}{
		{"higher band", []advisory.Advisory{rated(rollRec("USN-1-1", "2.0", "CVE-2023-1"), high), rated(rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1"), low)}, "UBUNTU-CVE-2023-1[] USN-1-1[]"},
		{"higher fix", []advisory.Advisory{rollRec("USN-1-1", "3.0", "CVE-2023-1"), rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1")}, "UBUNTU-CVE-2023-1[] USN-1-1[]"},
		{"both", []advisory.Advisory{rated(rollRec("USN-1-1", "3.0", "CVE-2023-1"), high), rated(rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1"), low)}, "UBUNTU-CVE-2023-1[] USN-1-1[]"},
		{"lower band, same fix folds", []advisory.Advisory{rated(rollRec("USN-1-1", "2.0", "CVE-2023-1"), low), rated(rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1"), high)}, "UBUNTU-CVE-2023-1[USN-1-1]"},
		{"same band, same fix folds", []advisory.Advisory{rated(rollRec("USN-1-1", "2.0", "CVE-2023-1"), high), rated(rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1"), high)}, "UBUNTU-CVE-2023-1[USN-1-1]"},
		{"unrated, lower fix folds", []advisory.Advisory{rollRec("USN-1-1", "1.5", "CVE-2023-1"), rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1")}, "UBUNTU-CVE-2023-1[USN-1-1]"},
	} {
		res, err := New(fakeStore{byKey: keyed(tc.advs)}).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "openssl", Version: "1.0", Type: "deb", Ecosystem: rollEco}}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range res.Findings {
			got = append(got, f.Advisory.ID+"["+strings.Join(f.Notices, " ")+"]")
		}
		if s := strings.Join(dedupSorted(got), " "); s != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, s, tc.want)
		}
	}
}

// A kept notice bundles its CVEs: one CVE's waiver leaves the others standing.
func TestMatch_AKeptNoticeBundlesItsCVEs(t *testing.T) {
	res, err := New(fakeStore{byKey: keyed([]advisory.Advisory{rollRec("USN-1-1", "2.0", "CVE-2023-1", "CVE-2023-2")})}).
		Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "openssl", Version: "1.0", Type: "deb", Ecosystem: rollEco}}})
	if err != nil || len(res.Findings) != 1 {
		t.Fatalf("%d findings, %v", len(res.Findings), err)
	}
	if got := strings.Join(res.Findings[0].Bundled, " "); got != "CVE-2023-1 CVE-2023-2" {
		t.Errorf("Bundled = %q, want both CVEs", got)
	}
}

// QA 2026-12-03 C8: an advisory's entries for one package are judged as one,
// so the order they are written in changes neither the advised fix nor
// whether the finding is unfixable.
func TestMatch_EntriesOfOnePackageAreJudgedTogether(t *testing.T) {
	entry := func(events ...advisory.Event) advisory.Affected {
		return advisory.Affected{Ecosystem: "npm", Name: "demo-order", Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: events}}}
	}
	two := entry(advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "2.0.0"})
	three := entry(advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "3.0.0"})
	open := entry(advisory.Event{Introduced: "0"})
	for _, tc := range []struct {
		name  string
		a, b  advisory.Affected
		ver   string
		fixed string
		hits  bool
	}{
		{"two fixes", two, three, "1.0.0", "3.0.0", true},
		{"two fixes, at the lower one", two, three, "2.0.0", "3.0.0", true},
		{"a fix and an open window", two, open, "1.0.0", "2.0.0", true},
	} {
		var got []string
		for _, order := range [][]advisory.Affected{{tc.a, tc.b}, {tc.b, tc.a}} {
			adv := advisory.Advisory{ID: "GHSA-order", Kind: advisory.KindVulnerability, Affected: order}
			st := fakeStore{byKey: map[string][]advisory.Advisory{"npm" + string(rune(0)) + "demo-order": {adv}}}
			res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "demo-order", Version: tc.ver, Type: "npm", Ecosystem: "npm"}}})
			if err != nil {
				t.Fatal(err)
			}
			if (len(res.Findings) == 1) != tc.hits {
				t.Fatalf("%s: %d findings", tc.name, len(res.Findings))
			}
			f := res.Findings[0]
			got = append(got, f.Evidence.Fixed+"/"+string(f.FixState()))
		}
		if got[0] != got[1] || got[0] != tc.fixed+"/fixed" {
			t.Errorf("%s: %v in the two orders, want %s/fixed both", tc.name, got, tc.fixed)
		}
	}
}

// Only entries nothing else tells apart are merged: a module stream's entry
// stays its own, and a later entry's enumerated versions still count.
func TestMatch_EntriesMergeOnlyWhenNothingTellsThemApart(t *testing.T) {
	const eco = "Rocky Linux:9"
	mk := func(affs ...advisory.Affected) *Result {
		st := fakeStore{byKey: map[string][]advisory.Advisory{eco + string(rune(0)) + "nodejs": {{ID: "RLSA-order", Kind: advisory.KindVulnerability, Affected: affs}}}}
		res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "nodejs", Version: "1:16.0.0-1.el9", Type: "rpm", Ecosystem: eco}}})
		if err != nil {
			t.Fatal(err)
		}
		return &res
	}
	plain := advisory.Affected{Ecosystem: eco, Name: "nodejs", Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:16.1.0-1.el9"}}}}}
	stream := advisory.Affected{Ecosystem: eco, Name: "nodejs", ModuleStream: "nodejs:18", Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:18.9.0-1.el9"}}}}}
	if res := mk(plain, stream); len(res.Findings) != 1 || res.Findings[0].Evidence.Fixed != "1:16.1.0-1.el9" {
		t.Errorf("stream entry merged into the mainline one: %+v", res.Findings)
	}
	listed := advisory.Affected{Ecosystem: eco, Name: "nodejs", Versions: []string{"1:16.0.0-1.el9"}}
	none := advisory.Affected{Ecosystem: eco, Name: "nodejs", Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:15.0.0-1.el9"}}}}}
	if res := mk(none, listed); len(res.Findings) != 1 {
		t.Errorf("a later entry's listed version did not count: %d findings", len(res.Findings))
	}
}

// soleCVE is the one CVE a record is, with the record's other names for it,
// and nothing for a record that is a notice, a bundle, no CVE or two.
func TestSoleCVE(t *testing.T) {
	for _, tc := range []struct {
		name  string
		a     advisory.Advisory
		cve   string
		names string
	}{
		{"an id that is no CVE and one CVE alias", advisory.Advisory{ID: "GHSA-ssss-0001-cccc", Aliases: []string{"CVE-2031-7201"}}, "CVE-2031-7201", "GHSA-ssss-0001-cccc"},
		{"the CVE in upstream", advisory.Advisory{ID: "ALPINE-2031-72", Upstream: []string{"CVE-2031-7202"}}, "CVE-2031-7202", "ALPINE-2031-72"},
		{"a CVE id with another name", advisory.Advisory{ID: "CVE-2031-7203", Aliases: []string{"PYSEC-2031-72"}}, "CVE-2031-7203", "PYSEC-2031-72"},
		{"one CVE spelled twice", advisory.Advisory{ID: "GHSA-ssss-0004-cccc", Aliases: []string{"CVE-2031-7204", "DEBIAN-CVE-2031-7204"}}, "CVE-2031-7204", "GHSA-ssss-0004-cccc"},
		{"a distributor's per-CVE id alone", advisory.Advisory{ID: "UBUNTU-CVE-2031-7205"}, "CVE-2031-7205", ""},
		{"no CVE at all", advisory.Advisory{ID: "GHSA-ssss-0006-cccc"}, "", ""},
		{"a CVE record aliasing another CVE", advisory.Advisory{ID: "CVE-2031-7207", Aliases: []string{"CVE-2031-7208"}}, "", ""},
		{"an alias bundle", advisory.Advisory{ID: "AVG-7209", Aliases: []string{"CVE-2031-7209", "CVE-2031-7210"}}, "", ""},
		{"a notice", advisory.Advisory{ID: "USN-7211-1", Upstream: []string{"CVE-2031-7211"}}, "", ""},
	} {
		cve, names := soleCVE(tc.a)
		if cve != tc.cve || strings.Join(names, ",") != tc.names {
			t.Errorf("%s: soleCVE = %q, %q; want %q, %q", tc.name, cve, names, tc.cve, tc.names)
		}
	}
}

// aliasMap: a name given two different CVEs names neither, in either order.
func TestAliasMap_ANameOfTwoCVEsNamesNeither(t *testing.T) {
	for _, pairs := range [][]string{
		{"SHARED", "CVE-2031-7301", "SHARED", "CVE-2031-7302", "OWN", "CVE-2031-7301"},
		{"SHARED", "CVE-2031-7302", "OWN", "CVE-2031-7301", "SHARED", "CVE-2031-7301"},
	} {
		m := aliasMap(pairs)
		if m["SHARED"] != "" || m["OWN"] != "CVE-2031-7301" {
			t.Errorf("aliasMap(%v) = %v; want SHARED naming neither and OWN its CVE", pairs, m)
		}
	}
	if m := aliasMap([]string{"TWICE", "CVE-2031-7303", "TWICE", "CVE-2031-7303"}); m["TWICE"] != "CVE-2031-7303" {
		t.Errorf("a name given one CVE twice = %q, want that CVE", m["TWICE"])
	}
}
