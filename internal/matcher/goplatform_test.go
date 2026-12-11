package matcher

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
)

func goRange(fixed string) []advisory.Range {
	return []advisory.Range{{Type: advisory.RangeSemver,
		Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}
}

// windowsOnly is GO-2026-6604's shape: a standard-library record both of
// whose imports the Go database limits to windows.
func windowsOnly() advisory.Advisory {
	return advisory.Advisory{
		ID: "GO-2099-0001", Database: "GO", Aliases: []string{"CVE-2099-10001"},
		Affected: []advisory.Affected{{Ecosystem: "Go", Name: "stdlib", Ranges: goRange("1.26.9"),
			GoPlatforms: []advisory.GoPlatform{{GOOS: []string{"windows"}}}}},
	}
}

func stdlibOn(goos, goarch string) pkgmeta.Package {
	return pkgmeta.Package{Name: "stdlib", Version: "1.26.8", Type: "golang", Ecosystem: "Go",
		GoOS: goos, GoArch: goarch, Locations: []pkgmeta.Location{{Path: "app"}}}
}

func matchOne(t *testing.T, s fakeStore, pkgs ...pkgmeta.Package) Result {
	t.Helper()
	res, err := New(s).Match(pkgmeta.Target{Packages: pkgs})
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	return res
}

// D181, the caller first: a record limited to windows is not a finding on a
// binary built for linux, is one on a binary built for windows, and is one
// where the scan does not know the platform. Set aside, it is not dropped:
// it is returned with both platforms named.
func TestMatch_GoPlatform_AWindowsOnlyRecord(t *testing.T) {
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00stdlib": {windowsOnly()}}}

	res := matchOne(t, s, stdlibOn("linux", "amd64"))
	if len(res.Findings) != 0 || len(res.Skipped) != 0 {
		t.Fatalf("linux binary: findings %d, skipped %d; want neither", len(res.Findings), len(res.Skipped))
	}
	if len(res.NotApplicable) != 1 {
		t.Fatalf("linux binary: NotApplicable = %d, want 1", len(res.NotApplicable))
	}
	na := res.NotApplicable[0]
	if na.Finding.Advisory.ID != "GO-2099-0001" || na.Cause != NotApplicablePlatform || na.Finding.Evidence.Fixed != "1.26.9" {
		t.Errorf("not applicable = %s, cause %q, fixed %q", na.Finding.Advisory.ID, na.Cause, na.Finding.Evidence.Fixed)
	}
	const want = "GO-2099-0001 is limited to GOOS windows by the Go vulnerability database; this binary's build info says it was built for linux/amd64"
	if na.Reason != want {
		t.Errorf("reason = %q\n  want  %q", na.Reason, want)
	}

	for _, p := range []pkgmeta.Package{stdlibOn("windows", "amd64"), stdlibOn("", "")} {
		res := matchOne(t, s, p)
		if len(res.Findings) != 1 || len(res.NotApplicable) != 0 {
			t.Errorf("GOOS %q: findings %d, not applicable %d; want the finding", p.GoOS, len(res.Findings), len(res.NotApplicable))
		}
	}
}

// A version past the fix is nothing at all: what is set aside is a match,
// not every platform-limited record that names the module.
func TestMatch_GoPlatform_OnlyAMatchIsSetAside(t *testing.T) {
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00stdlib": {windowsOnly()}}}
	p := stdlibOn("linux", "amd64")
	p.Version = "1.26.9"
	if res := matchOne(t, s, p); len(res.Findings)+len(res.NotApplicable)+len(res.Skipped) != 0 {
		t.Errorf("fixed version: %d findings, %d not applicable, %d skipped; want nothing",
			len(res.Findings), len(res.NotApplicable), len(res.Skipped))
	}
}

// The GHSA twin of a platform-limited record states no platform, and it
// still matches: the vulnerability is a finding, with both records' ratings,
// and is not also listed as not applicable.
func TestMatch_GoPlatform_AnotherRecordStillReports(t *testing.T) {
	const mod = "github.com/quic-go/quic-go"
	goRec := advisory.Advisory{ID: "GO-2099-0002", Database: "GO", Aliases: []string{"CVE-2099-10002", "GHSA-aaaa-bbbb-cccc"},
		Affected: []advisory.Affected{{Ecosystem: "Go", Name: mod, Ranges: goRange("0.48.2"),
			GoPlatforms: []advisory.GoPlatform{{GOOS: []string{"linux"}}}}}}
	ghsa := advisory.Advisory{ID: "GHSA-aaaa-bbbb-cccc", Database: "GHSA", Aliases: []string{"CVE-2099-10002"},
		Affected: []advisory.Affected{{Ecosystem: "Go", Name: mod, Ranges: goRange("0.48.2")}}}
	p := pkgmeta.Package{Name: mod, Version: "v0.48.1", Type: "golang", Ecosystem: "Go", GoOS: "windows", GoArch: "amd64"}
	for name, order := range map[string][]advisory.Advisory{"GO first": {goRec, ghsa}, "GHSA first": {ghsa, goRec}} {
		s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00" + mod: order}}
		res := matchOne(t, s, p)
		if len(res.Findings) != 1 || res.Findings[0].Advisory.ID != "GHSA-aaaa-bbbb-cccc" || len(res.NotApplicable) != 0 {
			t.Errorf("%s: findings %d, not applicable %d; want the GHSA finding alone", name, len(res.Findings), len(res.NotApplicable))
		}
	}
	// With no twin the same record is set aside.
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00" + mod: {goRec}}}
	if res := matchOne(t, s, p); len(res.Findings) != 0 || len(res.NotApplicable) != 1 {
		t.Errorf("no twin: findings %d, not applicable %d; want one set aside", len(res.Findings), len(res.NotApplicable))
	}
}

// One record, two entries for the module: one limited to windows, one with
// no condition. They are judged apart, and the unconditioned one is a
// finding on linux; merged, the condition of the first would have decided
// for both, or been lost for both.
func TestMatch_GoPlatform_EntriesOfDifferentPlatformsAreJudgedApart(t *testing.T) {
	const mod = "example.com/m"
	rec := advisory.Advisory{ID: "GO-2099-0003", Database: "GO",
		Affected: []advisory.Affected{
			{Ecosystem: "Go", Name: mod, Ranges: goRange("1.5.0"), GoPlatforms: []advisory.GoPlatform{{GOOS: []string{"windows"}}}},
			{Ecosystem: "Go", Name: mod, Ranges: goRange("1.2.0")},
		}}
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00" + mod: {rec}}}
	on := func(v string) pkgmeta.Package {
		return pkgmeta.Package{Name: mod, Version: v, Type: "golang", Ecosystem: "Go", GoOS: "linux", GoArch: "arm64"}
	}
	// Below both fixes: the unconditioned entry reports it, at ITS fix, and
	// the record is not also listed as not applicable.
	res := matchOne(t, s, on("v1.1.0"))
	if len(res.Findings) != 1 || res.Findings[0].Evidence.Fixed != "1.2.0" || len(res.NotApplicable) != 0 {
		t.Fatalf("v1.1.0: findings %+v, not applicable %d; want one finding fixed at 1.2.0", res.Findings, len(res.NotApplicable))
	}
	// Between them: only the windows entry holds it.
	res = matchOne(t, s, on("v1.3.0"))
	if len(res.Findings) != 0 || len(res.NotApplicable) != 1 {
		t.Errorf("v1.3.0: findings %d, not applicable %d; want one set aside", len(res.Findings), len(res.NotApplicable))
	}
}

// The same binary's package at two places is two answers; one advisory for
// one package is listed once.
func TestMatch_GoPlatform_OnePerPackage(t *testing.T) {
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00stdlib": {windowsOnly()}}}
	a, b := stdlibOn("linux", "amd64"), stdlibOn("linux", "amd64")
	b.Locations = []pkgmeta.Location{{Path: "other"}}
	if res := matchOne(t, s, a, b); len(res.NotApplicable) != 2 {
		t.Errorf("NotApplicable = %d, want 2: one per package", len(res.NotApplicable))
	}
}

// A platform-limited entry whose bound cannot be read would not have applied
// to this binary: nothing is skipped on its account. On a binary it does
// apply to, the skip is reported as ever.
func TestMatch_GoPlatform_AnUnreadableBoundOffPlatformIsNotASkip(t *testing.T) {
	rec := windowsOnly()
	rec.Affected[0].Ranges = goRange("not-a-version")
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00stdlib": {rec}}}
	if res := matchOne(t, s, stdlibOn("linux", "amd64")); len(res.Skipped)+len(res.NotApplicable)+len(res.Findings) != 0 {
		t.Errorf("linux: skipped %d, not applicable %d, findings %d; want nothing", len(res.Skipped), len(res.NotApplicable), len(res.Findings))
	}
	if res := matchOne(t, s, stdlibOn("windows", "amd64")); len(res.Skipped) != 1 {
		t.Errorf("windows: skipped %d, want 1", len(res.Skipped))
	}
}

func TestGoPlatformApplies(t *testing.T) {
	win := []advisory.GoPlatform{{GOOS: []string{"windows"}}}
	jsWasm := []advisory.GoPlatform{{GOOS: []string{"js"}, GOARCH: []string{"wasm"}}}
	arches := []advisory.GoPlatform{{GOARCH: []string{"amd64", "arm64"}}}
	two := []advisory.GoPlatform{{GOOS: []string{"windows"}}, {GOOS: []string{"darwin"}, GOARCH: []string{"arm64"}}}
	for _, c := range []struct {
		name         string
		platforms    []advisory.GoPlatform
		goos, goarch string
		want         bool
	}{
		{"no condition", nil, "linux", "amd64", true},
		{"os in the list", win, "windows", "amd64", true},
		{"os not in the list", win, "linux", "amd64", false},
		{"os unknown", win, "", "amd64", true},
		{"both unknown", win, "", "", true},
		{"os and arch both hold", jsWasm, "js", "wasm", true},
		{"os holds, arch does not", jsWasm, "js", "amd64", false},
		{"arch holds, os does not", jsWasm, "linux", "wasm", false},
		{"os unknown, arch does not hold", jsWasm, "", "amd64", false},
		{"os does not hold, arch unknown", jsWasm, "linux", "", false},
		{"arch second in its list", arches, "linux", "arm64", true},
		{"arch not in its list", arches, "linux", "s390x", false},
		{"arch unknown", arches, "linux", "", true},
		{"second import holds", two, "darwin", "arm64", true},
		{"neither import holds", two, "darwin", "amd64", false},
	} {
		if got := goPlatformApplies(c.platforms, c.goos, c.goarch); got != c.want {
			t.Errorf("%s: goPlatformApplies(%v, %q, %q) = %v, want %v", c.name, c.platforms, c.goos, c.goarch, got, c.want)
		}
	}
}

func TestGoPlatformReason(t *testing.T) {
	for _, c := range []struct {
		platforms    []advisory.GoPlatform
		goos, goarch string
		want         string
	}{
		{[]advisory.GoPlatform{{GOOS: []string{"js"}, GOARCH: []string{"wasm"}}}, "linux", "amd64",
			"limited to GOOS js with GOARCH wasm by the Go vulnerability database; this binary's build info says it was built for linux/amd64"},
		{[]advisory.GoPlatform{{GOARCH: []string{"amd64", "arm64"}}}, "", "s390x",
			"limited to GOARCH amd64 or arm64 by the Go vulnerability database; this binary's build info says it was built for GOARCH s390x"},
		{[]advisory.GoPlatform{{GOOS: []string{"windows"}}, {GOOS: []string{"darwin"}}, {GOOS: []string{"windows"}}}, "linux", "",
			"limited to GOOS darwin; GOOS windows by the Go vulnerability database; this binary's build info says it was built for linux"},
	} {
		got := goPlatformReason("GO-1", c.platforms, c.goos, c.goarch)
		if !strings.HasPrefix(got, "GO-1 is ") || strings.TrimPrefix(got, "GO-1 is ") != c.want {
			t.Errorf("reason = %q\n  want GO-1 is %q", got, c.want)
		}
	}
}

// What is set aside is shown at the severity it would have had: the other
// authorities' ratings for its CVE are attached as they are on a finding.
func TestMatch_GoPlatform_RatingsAreAttached(t *testing.T) {
	s := fakeStore{covers: []string{"Go"},
		byKey: map[string][]advisory.Advisory{"Go\x00stdlib": {windowsOnly()}},
		ratings: map[string][]advisory.Rating{"CVE-2099-10001": {{Source: "NVD", CVE: "CVE-2099-10001",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}}}}
	res := matchOne(t, s, stdlibOn("linux", "amd64"))
	if len(res.NotApplicable) != 1 {
		t.Fatalf("NotApplicable = %d, want 1", len(res.NotApplicable))
	}
	dbs := []string{}
	for _, r := range res.NotApplicable[0].Finding.Ratings {
		dbs = append(dbs, r.Database)
	}
	if len(dbs) != 2 {
		t.Errorf("ratings from %v, want the record's own and NVD's", dbs)
	}
}

// The order is the packages', then the advisories', whatever order the
// inventory and the store gave them in.
func TestMatch_GoPlatform_Sorted(t *testing.T) {
	second := windowsOnly()
	second.ID, second.Aliases = "GO-2099-0000", []string{"CVE-2099-10000"}
	mod := windowsOnly()
	mod.ID, mod.Aliases = "GO-2099-0009", nil
	mod.Affected[0].Name = "example.com/a"
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{
		"Go\x00stdlib":        {windowsOnly(), second},
		"Go\x00example.com/a": {mod},
	}}
	a := pkgmeta.Package{Name: "example.com/a", Version: "v1.0.0", Type: "golang", Ecosystem: "Go", GoOS: "linux"}
	res := matchOne(t, s, stdlibOn("linux", "amd64"), a)
	var got []string
	for _, na := range res.NotApplicable {
		got = append(got, na.Finding.Package.Name+" "+na.Finding.Advisory.ID)
	}
	want := []string{"example.com/a GO-2099-0009", "stdlib GO-2099-0000", "stdlib GO-2099-0001"}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("order = %v\n  want  %v", got, want)
	}
}

func twoEntries(first, second advisory.Affected) fakeStore {
	rec := advisory.Advisory{ID: "GO-2099-0100", Database: "GO",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		Affected: []advisory.Affected{first, second}}
	return fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00example.com/m": {rec}}}
}

func entryM(fixed string, goos ...string) advisory.Affected {
	e := advisory.Affected{Ecosystem: "Go", Name: "example.com/m", Ranges: goRange(fixed)}
	if len(goos) > 0 {
		e.GoPlatforms = []advisory.GoPlatform{{GOOS: goos}}
	}
	return e
}

func moduleM(v, goos string) pkgmeta.Package {
	return pkgmeta.Package{Name: "example.com/m", Version: v, Type: "golang", Ecosystem: "Go", GoOS: goos,
		Locations: []pkgmeta.Location{{Path: "app"}}}
}

// D181 review: the entries that apply to the binary are one union, as they
// were before a condition was stored, whatever order the record lists them
// in: the advised fix is the one that clears them all.
func TestMatch_GoPlatform_ApplicableEntriesAreOneUnion(t *testing.T) {
	for _, goos := range []string{"", "windows"} {
		for name, s := range map[string]fakeStore{
			"conditioned first": twoEntries(entryM("1.5.0", "windows"), entryM("2.0.0")),
			"conditioned last":  twoEntries(entryM("2.0.0"), entryM("1.5.0", "windows")),
		} {
			res := matchOne(t, s, moduleM("v1.1.0", goos))
			if len(res.Findings) != 1 || res.Findings[0].Evidence.Fixed != "2.0.0" {
				t.Errorf("GOOS %q, %s: findings %+v; want one, advised 2.0.0", goos, name, res.Findings)
			}
		}
	}
}

// D181 review: an entry that does not apply to the binary does not steer the
// advice either. The windows entry's fix on the installed release line is
// not this binary's, and the entry that applies is cleared at 1.5.0.
func TestMatch_GoPlatform_AnOffPlatformEntryDoesNotSteerTheAdvice(t *testing.T) {
	for name, s := range map[string]fakeStore{
		"applies first": twoEntries(entryM("1.5.0"), entryM("1.2.5", "windows")),
		"applies last":  twoEntries(entryM("1.2.5", "windows"), entryM("1.5.0")),
	} {
		res := matchOne(t, s, moduleM("v1.2.6", "linux"))
		if len(res.Findings) != 1 || res.Findings[0].Evidence.Fixed != "1.5.0" || len(res.NotApplicable) != 0 {
			t.Errorf("%s: findings %+v, not applicable %d; want one finding advised 1.5.0", name, res.Findings, len(res.NotApplicable))
		}
	}
}

// D181 review: two entries limited to different platforms that both hold the
// version are one answer naming both, in one order.
func TestMatch_GoPlatform_TheReasonNamesEveryPlatform(t *testing.T) {
	const want = "GO-2099-0100 is limited to GOOS darwin; GOOS windows by the Go vulnerability database; this binary's build info says it was built for linux"
	for name, s := range map[string]fakeStore{
		"windows first": twoEntries(entryM("1.5.0", "windows"), entryM("1.5.0", "darwin")),
		"darwin first":  twoEntries(entryM("1.5.0", "darwin"), entryM("1.5.0", "windows")),
	} {
		res := matchOne(t, s, moduleM("v1.1.0", "linux"))
		if len(res.NotApplicable) != 1 || res.NotApplicable[0].Reason != want {
			t.Errorf("%s: not applicable %+v\n  want one, reason %q", name, res.NotApplicable, want)
			continue
		}
		// Only the entry that holds the version is named.
		res = matchOne(t, twoEntries(entryM("1.5.0", "windows"), entryM("1.0.0", "darwin")), moduleM("v1.1.0", "linux"))
		if len(res.NotApplicable) != 1 || !strings.Contains(res.NotApplicable[0].Reason, "limited to GOOS windows by") {
			t.Errorf("one entry holds it: %+v", res.NotApplicable)
		}
	}
}

// What is set aside carries a finding's fields: the band and score it would
// have had, and the name it was matched under.
func TestMatch_GoPlatform_CarriesTheFindingsFields(t *testing.T) {
	res := matchOne(t, twoEntries(entryM("1.5.0", "windows"), entryM("1.0.0", "darwin")), moduleM("v1.1.0", "linux"))
	if len(res.NotApplicable) != 1 {
		t.Fatalf("NotApplicable = %d, want 1", len(res.NotApplicable))
	}
	f := res.NotApplicable[0].Finding
	if f.Severity != severity.Critical || f.Score != 9.8 || f.MatchedName != "example.com/m" {
		t.Errorf("severity %v, score %v, matched name %q; want critical 9.8 under example.com/m", f.Severity, f.Score, f.MatchedName)
	}
}

// Two binaries of one toolchain: the order is the locations', whichever
// binary the inventory lists first.
func TestMatch_GoPlatform_SortedByLocation(t *testing.T) {
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00stdlib": {windowsOnly()}}}
	a, b := stdlibOn("linux", "amd64"), stdlibOn("linux", "amd64")
	a.Locations, b.Locations = []pkgmeta.Location{{Path: "a/tool"}}, []pkgmeta.Location{{Path: "b/tool"}}
	for name, pkgs := range map[string][]pkgmeta.Package{"a first": {a, b}, "b first": {b, a}} {
		res := matchOne(t, s, pkgs...)
		if len(res.NotApplicable) != 2 || res.NotApplicable[0].Finding.Package.Locations[0].Path != "a/tool" {
			t.Errorf("%s: order = %+v, want a/tool first", name, res.NotApplicable)
		}
	}
}

// A build for android holds every linux-tagged file, ios darwin's and
// illumos solaris's: a record limited to the one reaches the other.
func TestMatch_GoPlatform_ImpliedGOOS(t *testing.T) {
	for built, limit := range map[string]string{"android": "linux", "ios": "darwin", "illumos": "solaris"} {
		s := twoEntries(entryM("1.5.0", limit), entryM("1.0.0", limit))
		if res := matchOne(t, s, moduleM("v1.1.0", built)); len(res.Findings) != 1 || len(res.NotApplicable) != 0 {
			t.Errorf("limited to %s, built for %s: findings %d, not applicable %d; want the finding", limit, built, len(res.Findings), len(res.NotApplicable))
		}
		// Not the other way round: a linux build holds no android-only file.
		s = twoEntries(entryM("1.5.0", built), entryM("1.0.0", built))
		if res := matchOne(t, s, moduleM("v1.1.0", limit)); len(res.Findings) != 0 || len(res.NotApplicable) != 1 {
			t.Errorf("limited to %s, built for %s: findings %d, not applicable %d; want it set aside", built, limit, len(res.Findings), len(res.NotApplicable))
		}
	}
}

// A record's entry for ANOTHER module is not this package's, whatever
// platform it is limited to: it is neither held against the package nor
// listed as set aside for it.
func TestMatch_GoPlatform_AnotherModulesEntryIsNotThisPackages(t *testing.T) {
	other := entryM("9.0.0", "windows")
	other.Name = "example.com/other"
	s := twoEntries(other, entryM("1.0.0"))
	if res := matchOne(t, s, moduleM("v1.1.0", "linux")); len(res.Findings)+len(res.NotApplicable) != 0 {
		t.Errorf("findings %d, not applicable %d; want nothing: v1.1.0 is past this module's fix", len(res.Findings), len(res.NotApplicable))
	}
}

// D192 review: a record set aside for its platform carries the attribution
// a finding's rating carries: who wrote each of its entries, and the word
// its score stands for.
func TestMatch_GoPlatform_TheRatingSetAsideSaysWhoseScoreItShows(t *testing.T) {
	a := windowsOnly()
	a.Severity = []advisory.Severity{
		{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N", Source: "CNA"},
		{Type: "VENDOR_WORD", Score: "Critical", Source: "SELF"},
	}
	s := fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00stdlib": {a}}}
	res := matchOne(t, s, stdlibOn("linux", "amd64"))
	if len(res.NotApplicable) != 1 || len(res.NotApplicable[0].Finding.Ratings) != 1 {
		t.Fatalf("not applicable = %+v", res.NotApplicable)
	}
	r := res.NotApplicable[0].Finding.Ratings[0]
	if r.Severity != severity.Critical || r.Word != "Critical" || len(r.Assessments) != 2 ||
		r.Assessments[0].Scorer != "CNA" || r.Assessments[0].Word || r.Assessments[0].Score != 6.8 ||
		r.Assessments[1].Scorer != "SELF" || !r.Assessments[1].Word || r.Assessments[1].Score != 0 || r.Assessments[1].Severity != severity.Critical {
		t.Errorf("rating = %+v", r)
	}
	// The same record on its own platform says the same.
	res = matchOne(t, s, stdlibOn("windows", "amd64"))
	if len(res.Findings) != 1 || res.Findings[0].Ratings[0].Word != "Critical" || len(res.Findings[0].Ratings[0].Assessments) != 2 {
		t.Errorf("finding rating = %+v", res.Findings)
	}
}

// A labelled entry that is a CVSS v2 vector is a score, not a word: it has
// no "CVSS:" prefix, and neither has a word.
func TestRecordAttribution_AV2VectorIsNotAWord(t *testing.T) {
	as, word := recordAttribution([]advisory.Severity{
		{Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:P/I:P/A:P", Source: "NVD"},
		{Type: "Ubuntu", Score: "low", Source: "SELF"},
	}, true, map[string]sevScore{}, map[string]string{})
	if word != "" || len(as) != 2 || as[0].Word || as[0].Score != 7.5 || !as[1].Word || as[1].Score != 0 {
		t.Errorf("assessments = %+v, word %q; want the v2 vector scored 7.5 and the priority a word", as, word)
	}
}
