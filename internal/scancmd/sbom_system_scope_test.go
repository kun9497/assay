package scancmd

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/rpmdb"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Codex review of 3d4d7321 (2026-12-15), P1-B. Two Rocky 8 systems in one
// SBOM are one ecosystem key. An openssl of epoch 2 on one lent its epoch
// to the other's openssl-libs, or took the other's, by which system was
// listed first: 36 findings one way and 1 the other on the published
// database, where the two systems scanned alone read 24 and 0.

// twoSystemsDoc is a CycloneDX document of operating-system components,
// each holding rpm rows {name, version, epoch}, all built from one SRPM.
func twoSystemsDoc(systems ...[][3]string) string {
	var nodes []string
	for _, rows := range systems {
		var comps []string
		for _, r := range rows {
			purl := fmt.Sprintf("pkg:rpm/rocky/%s@%s?arch=x86_64&distro=rocky-8&upstream=openssl-1.1.1k-1.el8.src.rpm", r[0], r[1])
			if r[2] != "" {
				purl += "&epoch=" + r[2]
			}
			comps = append(comps, fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":%q}`, r[0], r[1], purl))
		}
		nodes = append(nodes, `{"type":"operating-system","name":"rocky","version":"8","components":[`+strings.Join(comps, ",")+`]}`)
	}
	return `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[` + strings.Join(nodes, ",") + `]}`
}

func TestRun_AnotherSystemsEpochDoesNotReachThisSystemsSource(t *testing.T) {
	db := vexDB(t, "Rocky Linux:8", vexAdv{"RLSA-2031:1", "CVE-2031-9301", "openssl", "1:1.1.1k-2.el8"})
	a := [][3]string{{"openssl-libs", "1.1.1k-1.el8", "1"}, {"openssl", "1.1.1k-1.el8", "1"}}
	b := [][3]string{{"openssl", "1.1.1k-1.el8", "2"}}
	// Each system alone is what the two together must read.
	want := map[string]string{}
	for name, rows := range map[string][][3]string{"a": a, "b": b} {
		_, doc, _ := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", twoSystemsDoc(rows)))
		var got []string
		for _, f := range doc.Findings {
			got = append(got, f.Package.Name+" "+f.Package.Version+" source "+f.Package.Source.Version)
		}
		sort.Strings(got)
		want[name] = strings.Join(got, "; ")
	}
	if want["a"] != "openssl 1:1.1.1k-1.el8 source 1:1.1.1k-1.el8; openssl-libs 1:1.1.1k-1.el8 source 1:1.1.1k-1.el8" || want["b"] != "" {
		t.Fatalf("the systems alone read %q and %q; the fixture no longer holds what it was written for", want["a"], want["b"])
	}
	for name, doc := range map[string]string{"a then b": twoSystemsDoc(a, b), "b then a": twoSystemsDoc(b, a)} {
		code, got, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", doc))
		var found []string
		for _, f := range got.Findings {
			found = append(found, f.Package.Name+" "+f.Package.Version+" source "+f.Package.Source.Version)
		}
		sort.Strings(found)
		if strings.Join(found, "; ") != want["a"] || len(got.Skipped) != 0 {
			t.Errorf("%s: exit %d, findings %q, skipped %+v; want system a's findings and nothing of system b's (stderr: %s)", name, code, found, got.Skipped, stderr)
		}
	}
}

// One system that lists the main package of one SOURCERPM at two epochs
// does not say which its subpackage was built from. No listing is
// preferred by its place in the document: the subpackage is not evaluated,
// with both epochs in the reason, in either order. The two main packages
// are their own listings and are judged.
func TestRun_ASourceEpochStatedTwoWaysIsNotChosenByOrder(t *testing.T) {
	db := vexDB(t, "Rocky Linux:8", vexAdv{"RLSA-2031:1", "CVE-2031-9301", "openssl", "1:1.1.1k-2.el8"})
	e1, e2, lib := [3]string{"openssl", "1.1.1k-1.el8", "1"}, [3]string{"openssl", "1.1.1k-1.el8", "2"}, [3]string{"openssl-libs", "1.1.1k-1.el8", "1"}
	for name, rows := range map[string][][3]string{"1 then 2": {e1, e2, lib}, "2 then 1": {e2, e1, lib}, "subpackage first": {lib, e2, e1}} {
		_, got, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", twoSystemsDoc(rows)))
		var found []string
		for _, f := range got.Findings {
			found = append(found, f.Package.Name+" "+f.Package.Version)
		}
		if strings.Join(found, "; ") != "openssl 1:1.1.1k-1.el8" {
			t.Errorf("%s: findings %q, want the epoch-1 main package alone (stderr: %s)", name, found, stderr)
		}
		if len(got.Skipped) != 1 || got.Skipped[0].Package.Name != "openssl-libs" || got.Skipped[0].Cause != "target" ||
			!(strings.Contains(got.Skipped[0].Reason, "with epoch 1 and with epoch 2") || strings.Contains(got.Skipped[0].Reason, "with epoch 2 and with epoch 1")) {
			t.Errorf("%s: skipped = %+v; want openssl-libs alone, cause target, both epochs named", name, got.Skipped)
		}
	}
}

// The helper, for what the scan cannot reach: the unknown system is a
// scope of its own, and a name's epoch stated two ways (step 3) is not
// chosen either.
func TestResolveSourceVersions_ScopedToTheSystem(t *testing.T) {
	src := func(name string) *pkgmeta.SourcePackage { return &pkgmeta.SourcePackage{Name: name} }
	const srpm = "openssl-1.1.1k-1.el8.src.rpm"
	pkgs := []pkgmeta.Package{
		{Name: "openssl", Version: "2:1.1.1k-1.el8", Ecosystem: "Rocky Linux:8", System: "os#1", Upstream: srpm, Source: src("openssl")},
		{Name: "qa-binary", Version: "9.9-1.el8", Ecosystem: "Rocky Linux:8", System: "os#2", Upstream: srpm, Source: src("openssl")},
		{Name: "qa-binary", Version: "9.9-1.el8", Ecosystem: "Rocky Linux:8", System: pkgmeta.SystemUnknown, Upstream: srpm, Source: src("openssl")},
		{Name: "openssl", Version: "3:1.1.1k-1.el8", Ecosystem: "Rocky Linux:8", System: pkgmeta.SystemUnknown, Upstream: srpm, Source: src("openssl")},
		// Step 3: the source's name from two other builds, at two epochs.
		{Name: "perl", Version: "4:5.32.1-1.el8", Ecosystem: "Rocky Linux:8", System: "os#3", Upstream: "perl-5.32.1-1.el8.src.rpm", Source: src("perl")},
		{Name: "perl", Version: "5:5.32.1-2.el8", Ecosystem: "Rocky Linux:8", System: "os#3", Upstream: "perl-5.32.1-2.el8.src.rpm", Source: src("perl")},
		{Name: "perl-B", Version: "1.80-3.el8", Ecosystem: "Rocky Linux:8", System: "os#3", Upstream: "perl-5.32.1-3.el8.src.rpm", Source: src("perl")},
	}
	rpmdb.ResolveSourceVersions(pkgs)
	for i, want := range []string{"2:1.1.1k-1.el8", "1.1.1k-1.el8", "3:1.1.1k-1.el8", "3:1.1.1k-1.el8", "4:5.32.1-1.el8", "5:5.32.1-2.el8"} {
		if got := pkgs[i].Source.Version; got != want || pkgs[i].Unevaluable != "" {
			t.Errorf("%s in %q: source version %q, unevaluable %q; want %q and judged", pkgs[i].Name, pkgs[i].System, got, pkgs[i].Unevaluable, want)
		}
	}
	if !strings.Contains(pkgs[6].Unevaluable, "with epoch 4 and with epoch 5") {
		t.Errorf("perl-B: unevaluable %q, want the two epochs of perl named", pkgs[6].Unevaluable)
	}
}

// Branch review, 2026-12-15. An epoch is a number: one system that lists
// the main package with no epoch and with an explicit 0, or as 1 and as
// 01, has stated one epoch, and its subpackage is judged as before.
func TestRun_OneEpochSpelledTwoWaysIsOneEpoch(t *testing.T) {
	db := vexDB(t, "Rocky Linux:8", vexAdv{"RLSA-2031:1", "CVE-2031-9301", "openssl", "1:1.1.1k-2.el8"})
	lib0, lib1 := [3]string{"openssl-libs", "1.1.1k-1.el8", ""}, [3]string{"openssl-libs", "1.1.1k-1.el8", "1"}
	for name, rows := range map[string][][3]string{
		"none and 00":         {{"openssl", "1.1.1k-1.el8", ""}, {"openssl", "1.1.1k-1.el8", "00"}, lib0},
		"0 in the version":    {{"openssl", "0:1.1.1k-1.el8", ""}, {"openssl", "1.1.1k-1.el8", ""}, lib0},
		"1 and 01":            {{"openssl", "1.1.1k-1.el8", "1"}, {"openssl", "1.1.1k-1.el8", "01"}, lib1},
		"01 and 1, lib first": {lib1, {"openssl", "1.1.1k-1.el8", "01"}, {"openssl", "1.1.1k-1.el8", "1"}},
	} {
		_, got, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", twoSystemsDoc(rows)))
		var lib bool
		for _, f := range got.Findings {
			lib = lib || f.Package.Name == "openssl-libs"
		}
		for _, s := range got.Skipped {
			if s.Package.Name == "openssl-libs" {
				t.Errorf("%s: openssl-libs is not evaluated (%s); one epoch was stated", name, s.Reason)
			}
		}
		if !lib {
			t.Errorf("%s: no finding on openssl-libs, findings %+v (stderr: %s)", name, got.Findings, stderr)
		}
	}
}
