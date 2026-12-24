package scancmd

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// moduleFix is one record fixing the modular package at one build.
type moduleFix struct {
	id, cve, fixed string
}

// moduleFixDB holds records for httpd in the stream httpd:2.4 under eco.
func moduleFixDB(t *testing.T, eco string, fixes ...moduleFix) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fixes {
		if err := w.Put(advisory.Advisory{ID: f.id, Kind: advisory.KindVulnerability, Database: "fixture",
			Aliases: []string{f.cve},
			Affected: []advisory.Affected{{Ecosystem: eco, Name: "httpd", ModuleStream: "httpd:2.4",
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: f.fixed}}}}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"fixture": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// modularHTTPD is a Trivy-shaped document of one httpd build of the stream
// httpd:2.4.
func modularHTTPD(vendor, release, version string) string {
	purl := "pkg:rpm/" + vendor + "/httpd@" + strings.ReplaceAll(version, "+", "%2B") +
		"?arch=x86_64&distro=" + vendor + "-" + release + "&modularitylabel=httpd:2.4:8070020230131172653:bd1311ed"
	return trivyBOM(vendor, release, purl, "httpd", version, "")
}

// A modular build's release is prefix, module marker, platform, build number,
// context hash and, on a later rebuild of the same release, a number after
// the hash: 2.4.37-51.module+el8.7.0+18499+2e106f0b.5 is the fifth security
// rebuild of 2.4.37-51. Everything from the marker on was cut before two
// builds of one stream were compared, so every rebuild compared equal to the
// build it replaced and the unpatched one was judged to be at the fix. Red
// Hat's CSAF names that .5 build as the only fix of CVE-2023-25690 on RHEL
// 8.7, and the scan of the build before it reported nothing; the published
// database held 7,920 fixed builds of this shape (2026-12-23).
//
// Platform, build number and hash still order nothing: they differ between
// the architectures of one advisory.
func TestRun_AModularRebuildIsAboveTheBuildItReplaces(t *testing.T) {
	const (
		eco = "Red Hat:8"
		fix = "0:2.4.37-51.module+el8.7.0+18499+2e106f0b.5"
	)
	db := moduleFixDB(t, eco, moduleFix{"RHSA-REBUILD", "CVE-2031-9501", fix})
	for _, tc := range []struct {
		name      string
		installed string
		affected  bool
	}{
		{"the build the rebuild replaced", "2.4.37-51.module+el8.7.0+16050+02173b8e", true},
		{"an earlier rebuild", "2.4.37-51.module+el8.7.0+17001+aaaaaaaa.4", true},
		{"the fix itself", "2.4.37-51.module+el8.7.0+18499+2e106f0b.5", false},
		{"the fix as another architecture built it", "2.4.37-51.module+el8.7.0+18502+bbbbbbbb.5", false},
		{"a later rebuild", "2.4.37-51.module+el8.7.0+19000+cccccccc.6", false},
		// Numbers, not text: .14 is above .5.
		{"the fourteenth rebuild", "2.4.37-51.module+el8.7.0+21000+dddddddd.14", false},
		// The release before the marker still decides first.
		{"an earlier release rebuilt more often", "2.4.37-50.module+el8.7.0+19000+cccccccc.9", true},
		{"a later release never rebuilt", "2.4.37-52.module+el8.8.0+19500+eeeeeeee", false},
	} {
		code, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", modularHTTPD("redhat", "8.7", tc.installed)))
		if len(doc.Skipped) != 0 || doc.Summary.Evaluated != 1 {
			t.Errorf("%s: skipped %+v evaluated %d, want the package judged\nstderr: %s", tc.name, doc.Skipped, doc.Summary.Evaluated, stderr)
			continue
		}
		if got := len(doc.Findings) == 1; got != tc.affected || (tc.affected && code != 1) || (!tc.affected && code != 0) {
			t.Errorf("%s: %s gives %d finding(s), exit %d; want affected=%v against the fix %s", tc.name, tc.installed, len(doc.Findings), code, tc.affected, fix)
		}
	}
}

// The same on AlmaLinux, which writes the marker with an underscore; and a
// fix with no number after the hash still equals its other architectures'
// builds, as it did.
func TestRun_AModularRebuildIsOrderedOnAlmaLinuxToo(t *testing.T) {
	db := moduleFixDB(t, "AlmaLinux:8",
		moduleFix{"ALSA-REBUILD", "CVE-2031-9502", "0:2.4.37-65.module_el8.10.0+3872+9b8ab21e.1"},
		moduleFix{"ALSA-PLAIN", "CVE-2031-9503", "0:2.4.37-64.module_el8.10.0+3800+11111111"})
	for _, tc := range []struct {
		installed string
		want      []string
	}{
		{"2.4.37-65.module_el8.10.0+3860+a6e26e50", []string{"ALSA-REBUILD"}},
		{"2.4.37-65.module_el8.10.0+3873+22222222.1", nil},
		{"2.4.37-64.module_el8.10.0+3801+33333333", []string{"ALSA-REBUILD"}},
		{"2.4.37-63.module_el8.9.0+3700+44444444", []string{"ALSA-PLAIN", "ALSA-REBUILD"}},
	} {
		_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", modularHTTPD("almalinux", "8.10", tc.installed)))
		var ids []string
		for _, f := range doc.Findings {
			ids = append(ids, f.Advisory.ID)
		}
		sort.Strings(ids)
		if strings.Join(ids, ",") != strings.Join(tc.want, ",") || len(doc.Skipped) != 0 {
			t.Errorf("%s: findings %v skipped %+v, want %v\nstderr: %s", tc.installed, ids, doc.Skipped, tc.want, stderr)
		}
	}
}

// The advised fix is the lowest version every grouped record clears (D197).
// Two records of one CVE fix the stream at 2.4.37-65: one at the first build
// of that release, one at its eighth rebuild. With the rebuilds equal to the
// build they replaced, the first build was advised, and a scan at it reported
// nothing although the second record's fix is seven rebuilds later.
func TestRun_TheAdvisedModularFixIsTheRebuildThatClearsEveryRecord(t *testing.T) {
	const (
		first  = "0:2.4.37-65.module+el8.10.0+1830+22f0c9e0"
		eighth = "0:2.4.37-65.module+el8.10.0+40197+0231e209.8"
	)
	db := moduleFixDB(t, "Rocky Linux:8",
		moduleFix{"RLSA-FIRST", "CVE-2031-9504", first},
		moduleFix{"RLSA-EIGHTH", "CVE-2031-9504", eighth})

	_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", modularHTTPD("rocky", "8.10", "2.4.37-64.module+el8.10.0+1717+030a9fed")))
	if len(doc.Findings) != 1 {
		t.Fatalf("the build before both fixes: %d findings, want the two records as one\nstderr: %s", len(doc.Findings), stderr)
	}
	f := doc.Findings[0]
	advice := f.AdvisedFix
	if advice == "" {
		advice = f.Evidence.Fixed
	}
	if advice != eighth || f.FixUnverified {
		t.Errorf("advised %q (shown fix %q, advisedFix %q, unverified %v), want %q: the first build is still below the other record's fix",
			advice, f.Evidence.Fixed, f.AdvisedFix, f.FixUnverified, eighth)
	}

	// And the first build of the release is still reported, by the record
	// that fixes the eighth rebuild.
	code, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", modularHTTPD("rocky", "8.10", "2.4.37-65.module+el8.10.0+1830+22f0c9e0")))
	if code != 1 || len(doc.Findings) != 1 || doc.Findings[0].Advisory.ID != "RLSA-EIGHTH" {
		t.Errorf("at the first build of the release: exit %d findings %+v, want RLSA-EIGHTH still reported\nstderr: %s", code, doc.Findings, stderr)
	}
	if code, doc, _ := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", modularHTTPD("rocky", "8.10", "2.4.37-65.module+el8.10.0+40197+0231e209.8"))); code != 0 || len(doc.Findings) != 0 {
		t.Errorf("at the eighth rebuild: exit %d findings %d, want clean", code, len(doc.Findings))
	}
}

// moduleBuildsDB holds one record that states several builds of httpd in the
// stream httpd:2.4 as fixed, each in an entry of its own and none with an
// architecture, as AlmaLinux's and Rocky's records do.
func moduleBuildsDB(t *testing.T, eco, id string, fixed ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var entries []advisory.Affected
	for _, f := range fixed {
		entries = append(entries, advisory.Affected{Ecosystem: eco, Name: "httpd", ModuleStream: "httpd:2.4",
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: f}}}}})
	}
	if err := w.Put(advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "fixture",
		Aliases: []string{"CVE-2031-9505"}, Affected: entries}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"fixture": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// One record can state two builds of one release as fixed, with different
// rebuilds and no architecture: AlmaLinux builds each architecture on its
// own, and ALSA-2022:1915 fixes httpd at ...+2872+fe0ff7aa.1.alma on x86_64
// and at ...+2935+fb177b09.2 on ppc64le (104 such groups in the database of
// 2026-12-13, 25 of them AlmaLinux's). Held to the higher of the two, the
// patched x86_64 package would be reported until its next update. A build
// the record itself names as fixed is at that record's fix; any other build
// is held to the highest it states.
func TestRun_ABuildTheRecordNamesAsFixedIsAtItsFix(t *testing.T) {
	const (
		x8664   = "0:2.4.37-47.module_el8.6.0+2872+fe0ff7aa.1.alma"
		ppc64le = "0:2.4.37-47.module_el8.6.0+2935+fb177b09.2"
	)
	db := moduleBuildsDB(t, "AlmaLinux:8", "ALSA-TWO-BUILDS", x8664, ppc64le)
	for _, tc := range []struct {
		name      string
		installed string
		affected  bool
	}{
		{"the build named for one architecture", "2.4.37-47.module_el8.6.0+2872+fe0ff7aa.1.alma", false},
		{"the build named for the other", "2.4.37-47.module_el8.6.0+2935+fb177b09.2", false},
		{"the release before any rebuild", "2.4.37-47.module_el8.6.0+2800+aaaaaaaa", true},
		// The lower rebuild in a build the record does not name: nothing
		// says it is fixed, and the record's highest stands.
		{"another build of the lower rebuild", "2.4.37-47.module_el8.6.0+2900+bbbbbbbb.1.alma", true},
		{"a later rebuild than either", "2.4.37-47.module_el8.6.0+2999+cccccccc.3", false},
		{"the release after", "2.4.37-48.module_el8.6.0+3100+dddddddd", false},
	} {
		code, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", modularHTTPD("almalinux", "8.6", tc.installed)))
		if len(doc.Skipped) != 0 || doc.Summary.Evaluated != 1 {
			t.Errorf("%s: skipped %+v evaluated %d, want the package judged\nstderr: %s", tc.name, doc.Skipped, doc.Summary.Evaluated, stderr)
			continue
		}
		if got := len(doc.Findings) == 1; got != tc.affected || (tc.affected && code != 1) || (!tc.affected && code != 0) {
			t.Errorf("%s: %s gives %d finding(s), exit %d; want affected=%v", tc.name, tc.installed, len(doc.Findings), code, tc.affected)
		}
	}

	// The named build clears its own release's builds only: a second fix on
	// a later release still holds it.
	later := moduleBuildsDB(t, "AlmaLinux:8", "ALSA-TWO-RELEASES", x8664, ppc64le, "0:2.4.37-51.module_el8.7.0+3300+eeeeeeee")
	if code, doc, _ := runSBOMJSON(t, later, writeSBOM(t, "cyclonedx", modularHTTPD("almalinux", "8.6", "2.4.37-47.module_el8.6.0+2872+fe0ff7aa.1.alma"))); code != 1 || len(doc.Findings) != 1 {
		t.Errorf("a record that also fixes a later release: exit %d findings %d, want the named build still below that fix", code, len(doc.Findings))
	}
}
