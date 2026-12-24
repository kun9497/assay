package matcher

import (
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// loneRec is one record of a per-architecture feed for name under key.
func loneRec(id, key, name, arch, fixed string, upstream ...string) advisory.Advisory {
	var arches []string
	if arch != "" {
		arches = []string{arch}
	}
	return advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "CGA", Upstream: upstream,
		Affected: []advisory.Affected{{Ecosystem: key, Name: name, Arches: arches,
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
}

// matchIDs runs Match over pkgs and returns the ids of the records each
// finding was made from, sorted, and the reasons by id.
func matchIDs(t *testing.T, st fakeStore, pkgs ...pkgmeta.Package) (ids []string, reasons map[string]string) {
	t.Helper()
	res, err := New(st).Match(pkgmeta.Target{Packages: pkgs})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("skipped %+v, want nothing skipped", res.Skipped)
	}
	reasons = map[string]string{}
	for _, f := range res.Findings {
		ids = append(ids, f.Advisory.ID)
		reasons[f.Advisory.ID] = f.Evidence.Reason
	}
	sort.Strings(ids)
	return ids, reasons
}

const readFromAnother = "the record is written for "

// D184 revised, the caller first: a record written for one architecture
// alone is read for a package of the other, under both of the feed's keys
// and by every way the scan learns the architecture.
func TestMatch_ALoneArchitectureRecordIsReadForTheOtherArchitecture(t *testing.T) {
	for _, key := range []string{"Chainguard", "Wolfi"} {
		st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{
			key + "\x00conftest": {
				loneRec("CGA-lone-arm0", key, "conftest", "aarch64", "0.70.0-r0", "CVE-2031-7501", "GHSA-lone-7501-aaaa"),
				loneRec("CGA-pair-arm0", key, "conftest", "aarch64", "0.71.0-r0", "CVE-2031-7502"),
				loneRec("CGA-pair-x860", key, "conftest", "x86_64", "0.68.0-r0", "CVE-2031-7502"),
			}}}
		for label, p := range map[string]pkgmeta.Package{
			"the package database's word": {Name: "conftest", Version: "0.69.0-r2", Type: "apk", Ecosystem: key, Arch: "x86_64"},
			"a container tool's word":     {Name: "conftest", Version: "0.69.0-r2", Type: "apk", Ecosystem: key, Arch: "amd64"},
			"the purl's qualifier":        {Name: "conftest", Version: "0.69.0-r2", Type: "apk", Ecosystem: key, PURL: "pkg:apk/wolfi/conftest@0.69.0-r2?arch=x86_64"},
		} {
			ids, reasons := matchIDs(t, st, p)
			if strings.Join(ids, " ") != "CGA-lone-arm0" {
				t.Errorf("%s, %s: findings %v; want the aarch64-only record and not the aarch64 half of a pair", key, label, ids)
				continue
			}
			want := "(the record is written for aarch64, and no record written for x86_64 names this vulnerability for the package: it is read for this package as well)"
			if !strings.HasSuffix(reasons["CGA-lone-arm0"], want) {
				t.Errorf("%s, %s: reason %q, want it to end %q", key, label, reasons["CGA-lone-arm0"], want)
			}
		}
		// On its own architecture nothing is said of another.
		ids, reasons := matchIDs(t, st, pkgmeta.Package{Name: "conftest", Version: "0.69.0-r2", Type: "apk", Ecosystem: key, Arch: "aarch64"})
		if strings.Join(ids, " ") != "CGA-lone-arm0 CGA-pair-arm0" || strings.Contains(reasons["CGA-lone-arm0"]+reasons["CGA-pair-arm0"], readFromAnother) {
			t.Errorf("%s on aarch64: findings %v, reasons %v", key, ids, reasons)
		}
	}
}

// What makes a record the only one, and what does not.
func TestMatch_WhatCountsAsACounterpartOfAnotherArchitecturesRecord(t *testing.T) {
	const key = "Wolfi"
	x86 := pkgmeta.Package{Name: "agent", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "x86_64"}
	arm := func(id string, upstream ...string) advisory.Advisory {
		return loneRec(id, key, "agent", "aarch64", "2.0.0-r0", upstream...)
	}
	// own is an x86_64 record at a fix the package is past, so it makes no
	// finding of its own: what is asked is whether it is a counterpart.
	own := func(id string, upstream ...string) advisory.Advisory {
		return loneRec(id, key, "agent", "x86_64", "0.5.0-r0", upstream...)
	}
	withAliases := func(a advisory.Advisory, aliases ...string) advisory.Advisory {
		a.Aliases, a.Upstream = aliases, nil
		return a
	}
	withRelated := func(a advisory.Advisory, related ...string) advisory.Advisory {
		a.Related, a.Upstream = related, nil
		return a
	}
	for _, tc := range []struct {
		label string
		recs  []advisory.Advisory
		read  bool
	}{
		{"nothing for x86_64", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511")}, true},
		{"an x86_64 record for another vulnerability", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511"), own("CGA-q-x860", "CVE-2031-7512")}, true},
		{"an x86_64 record for the same one", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511"), own("CGA-q-x860", "CVE-2031-7511")}, false},
		{"in the other order", []advisory.Advisory{own("CGA-q-x860", "CVE-2031-7511"), arm("CGA-q-arm0", "CVE-2031-7511")}, false},
		{"sharing one name of two", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511", "GHSA-q-7511-aaaa"), own("CGA-q-x860", "GHSA-q-7511-aaaa")}, false},
		{"sharing a name in another case", []advisory.Advisory{arm("CGA-q-arm0", "cve-2031-7511"), own("CGA-q-x860", "CVE-2031-7511")}, false},
		{"sharing a name through aliases", []advisory.Advisory{withAliases(arm("CGA-q-arm0"), "CVE-2031-7511"), own("CGA-q-x860", "CVE-2031-7511")}, false},
		{"the x86_64 record names it in its aliases", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511"), withAliases(own("CGA-q-x860"), "CVE-2031-7511")}, false},
		{"named in its aliases alone, and nothing for x86_64", []advisory.Advisory{withAliases(arm("CGA-q-arm0"), "CVE-2031-7511")}, true},
		// The feed's other key is another system: its x86_64 entry is no
		// statement about a Wolfi package.
		{"an x86_64 entry under the feed's other key", []advisory.Advisory{func() advisory.Advisory {
			a := arm("CGA-q-arm0", "CVE-2031-7511")
			a.Affected = append(a.Affected, loneRec("x", "Chainguard", "agent", "x86_64", "0.5.0-r0").Affected...)
			return a
		}()}, true},
		{"a record for no architecture", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511"), loneRec("CGA-q-none", key, "agent", "", "0.5.0-r0", "CVE-2031-7511")}, false},
		// `related` names other vulnerabilities: a record that only points
		// at this one is not about it.
		{"an x86_64 record that only relates to it", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511"), withRelated(own("CGA-q-x860"), "CVE-2031-7511")}, true},
		// A record that names no vulnerability cannot be shown to be alone.
		{"a record naming nothing", []advisory.Advisory{arm("CGA-q-arm0")}, false},
		{"a record naming blanks", []advisory.Advisory{arm("CGA-q-arm0", " ", "")}, false},
		// The x86_64 statement is in the same record, as another entry.
		{"one record with an entry for each", []advisory.Advisory{func() advisory.Advisory {
			a := arm("CGA-q-arm0", "CVE-2031-7511")
			a.Affected = append(a.Affected, own("CGA-q-x860", "CVE-2031-7511").Affected...)
			return a
		}()}, false},
		// Another package's x86_64 record for the same vulnerability.
		{"an x86_64 record of another package", []advisory.Advisory{arm("CGA-q-arm0", "CVE-2031-7511"),
			loneRec("CGA-q-x860", key, "other-agent", "x86_64", "0.5.0-r0", "CVE-2031-7511")}, true},
	} {
		st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{key + "\x00agent": tc.recs}}
		ids, _ := matchIDs(t, st, x86)
		if got := strings.Join(ids, " ") == "CGA-q-arm0"; got != tc.read || (!tc.read && len(ids) != 0) {
			t.Errorf("%s: findings %v; the aarch64 record read = %t, want %t", tc.label, ids, got, tc.read)
		}
	}
}

// A package is looked up by its own name and by its origin's. A record of
// the origin written for another architecture is not the only statement
// when the package's own name has one for its architecture.
func TestMatch_ACounterpartUnderAnotherNameOfThePackageCounts(t *testing.T) {
	const key = "Wolfi"
	origin := loneRec("CGA-o-arm0", key, "curl", "aarch64", "9.0.0-r0", "CVE-2031-7521")
	sub := pkgmeta.Package{Name: "libcurl4", Version: "8.0.0-r0", Type: "apk", Ecosystem: key, Arch: "x86_64",
		Source: &pkgmeta.SourcePackage{Name: "curl"}}
	alone := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{key + "\x00curl": {origin}}}
	if ids, _ := matchIDs(t, alone, sub); strings.Join(ids, " ") != "CGA-o-arm0" {
		t.Errorf("origin record alone: findings %v, want it read for the subpackage", ids)
	}
	both := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{
		key + "\x00curl":     {origin},
		key + "\x00libcurl4": {loneRec("CGA-o-x860", key, "libcurl4", "x86_64", "7.0.0-r0", "CVE-2031-7521")}}}
	if ids, _ := matchIDs(t, both, sub); len(ids) != 0 {
		t.Errorf("the subpackage has its own x86_64 record for the vulnerability: findings %v, want none", ids)
	}
	// And the other way round: the origin's x86_64 record is a counterpart
	// of the subpackage's own aarch64 one.
	turned := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{
		key + "\x00curl":     {loneRec("CGA-o-x860", key, "curl", "x86_64", "7.0.0-r0", "CVE-2031-7521")},
		key + "\x00libcurl4": {loneRec("CGA-o-arm0", key, "libcurl4", "aarch64", "9.0.0-r0", "CVE-2031-7521")}}}
	if ids, _ := matchIDs(t, turned, sub); len(ids) != 0 {
		t.Errorf("the origin has an x86_64 record for the vulnerability: findings %v, want none", ids)
	}
}

// The system's architecture, where the package's own word names none.
func TestMatch_ALoneRecordIsReadForANoarchPackageOfTheOtherSystem(t *testing.T) {
	const key = "Wolfi"
	st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{
		key + "\x00ca-bundle": {loneRec("CGA-n-arm0", key, "ca-bundle", "aarch64", "2.0.0-r0", "CVE-2031-7531")}}}
	noarch := pkgmeta.Package{Name: "ca-bundle", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "noarch"}
	neighbour := pkgmeta.Package{Name: "busybox", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "x86_64"}
	ids, reasons := matchIDs(t, st, noarch, neighbour)
	if strings.Join(ids, " ") != "CGA-n-arm0" || !strings.Contains(reasons["CGA-n-arm0"], "written for aarch64, and no record written for x86_64 names") {
		t.Errorf("findings %v, reason %q; want the record read for the x86_64 system's noarch package", ids, reasons["CGA-n-arm0"])
	}
	// With no architecture known every record applies as it always did, and
	// nothing is said about another architecture.
	ids, reasons = matchIDs(t, st, noarch)
	if strings.Join(ids, " ") != "CGA-n-arm0" || strings.Contains(reasons["CGA-n-arm0"], readFromAnother) {
		t.Errorf("architecture unknown: findings %v, reason %q", ids, reasons["CGA-n-arm0"])
	}
}

// A record spelled in Docker's word is told to the reader in the package
// managers'.
func TestMatch_ALoneRecordSpelledInDockersWordIsNamedInThePackageManagers(t *testing.T) {
	const key = "Chainguard"
	st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{
		key + "\x00agent": {loneRec("CGA-d-arm0", key, "agent", "arm64", "2.0.0-r0", "CVE-2031-7541")}}}
	_, reasons := matchIDs(t, st, pkgmeta.Package{Name: "agent", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "amd64"})
	if !strings.Contains(reasons["CGA-d-arm0"], "written for aarch64, and no record written for x86_64 names") {
		t.Errorf("reason %q", reasons["CGA-d-arm0"])
	}
}

// The rule is the per-architecture feed's. Oracle states each architecture's
// fix as a test of its own, and an architecture it does not name is one the
// fix is not for (QA L4): its aarch64 entry stays off an x86_64 package.
func TestMatch_AnotherVendorsArchitectureScopeIsNotWidened(t *testing.T) {
	for _, key := range []string{"Oracle Linux:9", "Alpine:v3.21", "MinimOS"} {
		typ, installed, fixed := "apk", "1.0.0-r0", "9.9.9-r0"
		if strings.HasPrefix(key, "Oracle") {
			typ, installed, fixed = "rpm", "1.0.0-1.el9", "9.9.9-1.el9"
		}
		rec := loneRec("ELSA-2031-7551", key, "kernel-uek", "aarch64", fixed, "CVE-2031-7551")
		st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{key + "\x00kernel-uek": {rec}}}
		ids, _ := matchIDs(t, st, pkgmeta.Package{Name: "kernel-uek", Version: installed, Type: typ, Ecosystem: key, Arch: "x86_64"})
		if len(ids) != 0 {
			t.Errorf("%s: findings %v; an aarch64 entry of this key says nothing of an x86_64 package", key, ids)
		}
		// The control: the same record does hold the aarch64 package.
		ids, _ = matchIDs(t, st, pkgmeta.Package{Name: "kernel-uek", Version: installed, Type: typ, Ecosystem: key, Arch: "aarch64"})
		if strings.Join(ids, " ") != "ELSA-2031-7551" {
			t.Errorf("%s on aarch64: findings %v, want the record", key, ids)
		}
	}
}

// An inventory of two architectures names no single system, and a package
// that states its own is still judged by its own: the sentence names it.
func TestMatch_ALoneRecordInAnInventoryOfTwoArchitectures(t *testing.T) {
	const key = "Wolfi"
	st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{
		key + "\x00agent": {loneRec("CGA-m-arm0", key, "agent", "aarch64", "2.0.0-r0", "CVE-2031-7561")}}}
	ids, reasons := matchIDs(t, st,
		pkgmeta.Package{Name: "agent", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "x86_64"},
		pkgmeta.Package{Name: "busybox", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "aarch64"})
	if strings.Join(ids, " ") != "CGA-m-arm0" || !strings.Contains(reasons["CGA-m-arm0"], "written for aarch64, and no record written for x86_64 names") {
		t.Errorf("findings %v, reason %q", ids, reasons["CGA-m-arm0"])
	}
}

// The candidates the rule reads first are the ones the match reads after:
// each name is asked of the store once.
func TestMatch_APerArchitectureFeedIsLookedUpOncePerName(t *testing.T) {
	const key = "Wolfi"
	calls := map[string]int{}
	st := fakeStore{covers: []string{key}, lookupCalls: calls, byKey: map[string][]advisory.Advisory{
		key + "\x00curl":     {loneRec("CGA-c-arm0", key, "curl", "aarch64", "9.0.0-r0", "CVE-2031-7571")},
		key + "\x00libcurl4": {loneRec("CGA-c-x860", key, "libcurl4", "x86_64", "9.0.0-r0", "CVE-2031-7572")}}}
	ids, _ := matchIDs(t, st, pkgmeta.Package{Name: "libcurl4", Version: "8.0.0-r0", Type: "apk", Ecosystem: key, Arch: "x86_64",
		Source: &pkgmeta.SourcePackage{Name: "curl"}})
	if strings.Join(ids, " ") != "CGA-c-arm0 CGA-c-x860" {
		t.Errorf("findings %v, want both records", ids)
	}
	if len(calls) != 2 {
		t.Errorf("looked up %v, want the two names", calls)
	}
	for k, n := range calls {
		if n != 1 {
			t.Errorf("%q was looked up %d times, want once", k, n)
		}
	}
}

// A record written for another architecture is read only when it states
// where its vulnerability ends. One with no end, wrongly read, is a finding
// no upgrade clears, and a withdrawn counterpart, which is not stored, is
// exactly where it would be wrong (kubectl-1.27-default on aarch64).
func TestMatch_ALoneRecordThatStatesNoEndStaysWithItsArchitecture(t *testing.T) {
	const key = "Wolfi"
	x86 := pkgmeta.Package{Name: "agent", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "x86_64"}
	withEvents := func(events ...advisory.Event) advisory.Advisory {
		a := loneRec("CGA-e-arm0", key, "agent", "aarch64", "", "CVE-2031-7581")
		a.Affected[0].Ranges[0].Events = append([]advisory.Event{{Introduced: "0"}}, events...)
		return a
	}
	for _, tc := range []struct {
		label string
		rec   advisory.Advisory
		read  bool
	}{
		{"no end", withEvents(), false},
		{"a fix", withEvents(advisory.Event{Fixed: "2.0.0-r0"}), true},
		{"a last affected version", withEvents(advisory.Event{LastAffected: "2.0.0-r0"}), true},
		{"a limit", withEvents(advisory.Event{Limit: "2.0.0-r0"}), true},
		{"a limit that is none", withEvents(advisory.Event{Limit: "*"}), false},
		{"no range, a list of versions", func() advisory.Advisory {
			a := withEvents()
			a.Affected[0].Ranges, a.Affected[0].Versions = nil, []string{"1.0.0-r0"}
			return a
		}(), false},
	} {
		st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{key + "\x00agent": {tc.rec}}}
		ids, _ := matchIDs(t, st, x86)
		if got := len(ids) == 1; got != tc.read {
			t.Errorf("%s: findings %v; read = %t, want %t", tc.label, ids, got, tc.read)
		}
		// On its own architecture every one of them is the package's.
		own := x86
		own.Arch = "aarch64"
		if ids, _ := matchIDs(t, st, own); len(ids) != 1 {
			t.Errorf("%s on aarch64: findings %v, want the record", tc.label, ids)
		}
	}
}

// A 32-bit x86 package names no system by its own word and, alone, has no
// inventory to name one: it is judged by that word, and the sentence says it.
func TestMatch_ALoneRecordReadForA32BitPackageNamesItsWord(t *testing.T) {
	const key = "Wolfi"
	st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{
		key + "\x00agent": {loneRec("CGA-i-arm0", key, "agent", "aarch64", "2.0.0-r0", "CVE-2031-7591")}}}
	ids, reasons := matchIDs(t, st, pkgmeta.Package{Name: "agent", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "i686"})
	if strings.Join(ids, " ") != "CGA-i-arm0" || !strings.Contains(reasons["CGA-i-arm0"], "written for aarch64, and no record written for i686 names") {
		t.Errorf("findings %v, reason %q", ids, reasons["CGA-i-arm0"])
	}
}

// An architecture the feed writes no record for at all is read by both
// architectures' records, as a package of unknown architecture is: for a
// vulnerability with a record for each, that is two rows. Stated, not
// repaired: Wolfi and Chainguard build for x86_64 and aarch64 alone.
func TestMatch_AThirdArchitectureIsReadByBothArchitecturesRecords(t *testing.T) {
	const key = "Wolfi"
	st := fakeStore{covers: []string{key}, byKey: map[string][]advisory.Advisory{key + "\x00agent": {
		loneRec("CGA-t-arm0", key, "agent", "aarch64", "2.0.0-r0", "CVE-2031-7595"),
		loneRec("CGA-t-x860", key, "agent", "x86_64", "2.1.0-r0", "CVE-2031-7595")}}}
	ids, _ := matchIDs(t, st, pkgmeta.Package{Name: "agent", Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: "riscv64"})
	if strings.Join(ids, " ") != "CGA-t-arm0 CGA-t-x860" {
		t.Errorf("riscv64: findings %v, want both records", ids)
	}
}
