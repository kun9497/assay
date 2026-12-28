package redhat

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// buildFrom runs the whole provider over docs and writes what it emits to a
// database, returning its path and the provider's summary line.
func buildFrom(t *testing.T, docs map[string]string) (string, string) {
	t.Helper()
	s := serve(t, &feed{pointer: "csaf_vex_2026-12-27.tar.zst", archive: archiveOf(t, docs)})
	db := filepath.Join(t.TempDir(), "v.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	var progress bytes.Buffer
	prov, err := New(Options{BaseURL: s.URL, Progress: &progress}).Fetch(context.Background(), w.Put)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{BuiltAt: prov.DataAsOf, Providers: map[string]store.Provenance{"redhat": prov}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return db, progress.String()
}

// scanRHEL scans one RHEL package under --fail-on high and returns the exit
// code and "id severity state" for each finding.
func scanRHEL(t *testing.T, db, major, pkg, evr string) (int, []string) {
	t.Helper()
	return scanRHELOf(t, db, major, pkg, evr, "")
}

// scanRHELOf is scanRHEL for a package built from source, which the purl's
// upstream qualifier names.
func scanRHELOf(t *testing.T, db, major, pkg, evr, source string) (int, []string) {
	t.Helper()
	upstream := ""
	if source != "" {
		upstream = "&upstream=" + source + "-" + evr + ".src.rpm"
	}
	sbom := filepath.Join(t.TempDir(), "s.cdx.json")
	if err := os.WriteFile(sbom, []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
		{"type":"library","name":%q,"version":%q,"purl":"pkg:rpm/redhat/%s@%s?arch=x86_64&distro=rhel-%s.1%s"}]}`,
		pkg, evr, pkg, evr, major, upstream)), 0o600); err != nil {
		t.Fatal(err)
	}
	high := severity.High
	var out, errOut bytes.Buffer
	rc := scancmd.Run(context.Background(), db, sbom, scancmd.Options{Output: "json", FailOn: &high}, &out, &errOut)
	var rep struct {
		Summary struct {
			Evaluated    int `json:"evaluated"`
			Undetermined int `json:"undetermined"`
		} `json:"summary"`
		Findings []struct {
			Advisory struct{ ID string } `json:"advisory"`
			Severity string              `json:"severity"`
			FixState string              `json:"fixState"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	if rep.Summary.Evaluated != 1 {
		t.Fatalf("%s: evaluated %d, want 1\n%s", pkg, rep.Summary.Evaluated, errOut.String())
	}
	got, n := []string{}, 0
	for _, f := range rep.Findings {
		if f.FixState == string(advisory.FixStateUndetermined) {
			n++
		}
		got = append(got, strings.TrimPrefix(f.Advisory.ID, "REDHAT-")+" "+f.Severity+" "+f.FixState)
	}
	if n != rep.Summary.Undetermined {
		t.Errorf("summary.undetermined = %d, want %d", rep.Summary.Undetermined, n)
	}
	slices.Sort(got)
	return rc, got
}

// statusDoc is a document whose product_status lists are written as given,
// under RHEL 9 ("R9") and another product ("X").
func statusDoc(t *testing.T, cve string, status map[string]any) string {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal([]byte(docJSON(t, cve, map[string]string{
		"R9": "cpe:/o:redhat:enterprise_linux:9", "E92": "cpe:/a:redhat:rhel_eus:9.2::appstream",
		"E94": "cpe:/a:redhat:rhel_eus:9.4::appstream", "X": "cpe:/a:redhat:ceph_storage:5",
	}, nil, nil)), &raw); err != nil {
		t.Fatal(err)
	}
	v := raw["vulnerabilities"].([]any)[0].(map[string]any)
	v["product_status"] = status
	v["scores"] = []any{map[string]any{"cvss_v3": map[string]any{"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Decision C2 (2026-12-28), on Red Hat's own document of 2026-12-27
// (security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-105803.json):
// git-lfs is fixed in Hardened Images and under investigation on RHEL 8, 9
// and 10. A RHEL scan said nothing of it.
func TestScan_ARealDocumentsUnderInvestigationIsUndetermined(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "cve-2026-105803.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	db, progress := buildFrom(t, map[string]string{"2026/cve-2026-105803.json": string(doc)})
	for _, major := range []string{"8", "9", "10"} {
		rc, got := scanRHEL(t, db, major, "git-lfs", "3.6.1-1.el"+major)
		if want := []string{"CVE-2026-105803 high undetermined"}; rc != 0 || !slices.Equal(got, want) {
			t.Errorf("RHEL %s: exit %d, %q, want exit 0, %q", major, rc, got, want)
		}
	}
	// "git-lfs" and "git-lfs.src" are one package of each release.
	if want := "3 package entries under investigation stored as undetermined (D188)"; !strings.Contains(progress, want) {
		t.Errorf("progress lacks %q:\n%s", want, progress)
	}
}

// A status Red Hat has settled for the same package wins over "under
// investigation", whichever list is written first, and an id that names no
// package the store could key is counted and stored nowhere.
func TestScan_UnderInvestigationYieldsToASettledStatus(t *testing.T) {
	ui := []string{"R9:pkg", "R9:pkg.src"}
	db, progress := buildFrom(t, map[string]string{
		"1.json": statusDoc(t, "CVE-2026-1001", map[string]any{"under_investigation": ui}),
		"2.json": statusDoc(t, "CVE-2026-1002", map[string]any{"under_investigation": ui, "known_affected": []string{"R9:pkg"}}),
		"3.json": statusDoc(t, "CVE-2026-1003", map[string]any{"under_investigation": ui, "fixed": []string{"R9:pkg-0:2.0-1.el9.x86_64"}}),
		"4.json": statusDoc(t, "CVE-2026-1004", map[string]any{"under_investigation": ui, "known_not_affected": []string{"R9:pkg"}}),
		// Settled for another package only.
		"5.json": statusDoc(t, "CVE-2026-1005", map[string]any{"under_investigation": ui, "known_not_affected": []string{"R9:other"}, "known_affected": []string{"R9:third"}}),
		// Settled for one module stream, under investigation in another and
		// for the ordinary package.
		"6.json": statusDoc(t, "CVE-2026-1006", map[string]any{"under_investigation": []string{"R9:pkg", "R9:pkg::pkg:1"}, "known_affected": []string{"R9:pkg::pkg:2"}}),
		// Unclear: no product, no CPE, an image's name, a build (which says
		// nothing of the others), a module context that names no stream.
		"7.json": statusDoc(t, "CVE-2026-1007", map[string]any{"under_investigation": []string{
			"Red Hat Enterprise Linux 9", "R8:pkg", "R9:rhel9/pkg", "R9:pkg-0:1.0-1.el9.x86_64", "R9:pkg::stream"}}),
		// Outside what the store keys: another product, a flatpak, an image.
		"8.json": statusDoc(t, "CVE-2026-1008", map[string]any{"under_investigation": []string{
			"X:pkg", "R9:pkg::pkg:flatpak", "R9:pkg@sha256:00"}}),
		// What is settled cannot be read: nothing is called unsettled.
		"9.json": statusDoc(t, "CVE-2026-1009", map[string]any{"under_investigation": []string{"R9:pkg"}, "known_not_affected": "R9:pkg"}),
	})
	rc, got := scanRHEL(t, db, "9", "pkg", "1.0-1.el9")
	want := []string{
		"CVE-2026-1001 critical undetermined",
		"CVE-2026-1002 critical unknown",
		"CVE-2026-1003 critical fixed",
		"CVE-2026-1005 critical undetermined",
		"CVE-2026-1006 critical undetermined",
	}
	if rc != 1 || !slices.Equal(got, want) {
		t.Errorf("exit %d, %q\nwant exit 1, %q", rc, got, want)
	}
	if rc, got = scanRHEL(t, db, "9", "pkg", "2.0-1.el9"); rc != 1 || slices.Contains(got, "CVE-2026-1003 critical fixed") {
		t.Errorf("at the fix: exit %d, %q", rc, got)
	}
	for _, w := range []string{
		"4 package entries under investigation stored as undetermined (D188)",
		"3 left to a settled status of the same package",
		"6 ids under investigation that name no package clearly",
		"3 of products outside this store",
	} {
		if !strings.Contains(progress, w) {
			t.Errorf("progress lacks %q:\n%s", w, progress)
		}
	}
}

// Independent review, 2026-12-28. Red Hat lists kernel-rt.src as affected on
// RHEL 9 and the kernel-rt subpackages as under investigation
// (CVE-2026-68118). A document does not say which source a subpackage is
// built from, and the matcher reads one entry of a record, the package's own
// name first: "under investigation" on the subpackage took the place of its
// source's settled status, and the finding stopped gating.
func TestScan_ASubpackageUnderInvestigationDoesNotHideItsSource(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  map[string]any
		rcOld   int
		old     []string // pkg-sub 1.0, built from pkg
		rcNew   int
		fresh   []string // pkg-sub 2.0
		outcome string
	}{
		{"source affected", map[string]any{"under_investigation": []string{"R9:pkg-sub"}, "known_affected": []string{"R9:pkg", "R9:pkg.src"}},
			1, []string{"CVE-2026-1001 critical unknown"}, 1, []string{"CVE-2026-1001 critical unknown"}, "0 package entries under investigation stored"},
		{"source fixed", map[string]any{"under_investigation": []string{"R9:pkg-sub"}, "fixed": []string{"R9:pkg-0:2.0-1.el9.src"}},
			1, []string{"CVE-2026-1001 critical fixed"}, 0, []string{}, "0 package entries under investigation stored"},
		{"source fixed on a support channel", map[string]any{"under_investigation": []string{"R9:pkg-sub"}, "fixed": []string{"E92:pkg-0:2.0-1.el9.src"}},
			0, []string{}, 0, []string{}, "0 package entries under investigation stored"},
		// The source is under investigation itself, and another source is
		// affected: the subpackage is reached through its source.
		{"another source affected", map[string]any{"under_investigation": []string{"R9:pkg-sub", "R9:pkg.src"}, "known_affected": []string{"R9:other.src"}},
			0, []string{"CVE-2026-1001 critical undetermined"}, 0, []string{"CVE-2026-1001 critical undetermined"}, "1 package entries under investigation stored"},
		// Settled on another release, or in a module stream, says nothing of
		// this one.
		{"another release affected", map[string]any{"under_investigation": []string{"R9:pkg-sub"}, "known_affected": []string{"X:pkg.src", "R9:pkg.src::pkg:2"}},
			0, []string{"CVE-2026-1001 critical undetermined"}, 0, []string{"CVE-2026-1001 critical undetermined"}, "1 package entries under investigation stored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, progress := buildFrom(t, map[string]string{
				"1.json": statusDoc(t, "CVE-2026-1001", tc.status),
				"2.json": statusDoc(t, "CVE-2026-1002", map[string]any{"known_affected": []string{"R9:unrelated"}}),
			})
			if rc, got := scanRHELOf(t, db, "9", "pkg-sub", "1.0-1.el9", "pkg"); rc != tc.rcOld || !slices.Equal(got, tc.old) {
				t.Errorf("1.0: exit %d, %q, want exit %d, %q", rc, got, tc.rcOld, tc.old)
			}
			if rc, got := scanRHELOf(t, db, "9", "pkg-sub", "2.0-1.el9", "pkg"); rc != tc.rcNew || !slices.Equal(got, tc.fresh) {
				t.Errorf("2.0: exit %d, %q, want exit %d, %q", rc, got, tc.rcNew, tc.fresh)
			}
			if !strings.Contains(progress, tc.outcome) {
				t.Errorf("progress lacks %q:\n%s", tc.outcome, progress)
			}
		})
	}
}

// Independent review, 2026-12-28: CVE-2024-57793 lists kernel-rt as under
// investigation on RHEL 9 and 5.14.0-687.77.1.el9_8 as fixed on 9.8 EUS. A
// channel's fix is not keyed to the major (D47), but the build is fixed: what
// is undetermined ends at the lowest build a channel lists.
func TestScan_ABuildFixedOnASupportChannelIsNotUndetermined(t *testing.T) {
	db, progress := buildFrom(t, map[string]string{
		"1.json": statusDoc(t, "CVE-2026-1001", map[string]any{
			"under_investigation": []string{"R9:pkg", "R9:pkg.src", "R9:pkg-sub"},
			"fixed": []string{"E94:pkg-0:10.0-1.el9_4.src", "E94:pkg-sub-0:10.0-1.el9_4.x86_64",
				"E92:pkg-0:9.0-1.el9_2.src", "E92:pkg-sub-0:9.0-1.el9_2.x86_64"}}),
		// A release that names no minor is a build all the same.
		"2.json": statusDoc(t, "CVE-2026-1002", map[string]any{
			"under_investigation": []string{"R9:pkg.src"}, "fixed": []string{"E92:pkg-0:9.0-1.el9.src"}}),
	})
	both := []string{"CVE-2026-1001 critical undetermined", "CVE-2026-1002 critical undetermined"}
	for _, tc := range []struct {
		evr  string
		want []string
	}{
		{"8.0-1.el9_1", both}, {"9.0-1.el9_2", []string{}}, {"10.0-1.el9_4", []string{}}, {"11.0-1.el9_5", []string{}},
	} {
		for _, pkg := range []string{"pkg", "pkg-sub"} {
			if rc, got := scanRHELOf(t, db, "9", pkg, tc.evr, "pkg"); rc != 0 || !slices.Equal(got, tc.want) {
				t.Errorf("%s %s: exit %d, %q, want exit 0, %q", pkg, tc.evr, rc, got, tc.want)
			}
		}
	}
	if want := "2 of them only up to a support channel's fix"; !strings.Contains(progress, want) {
		t.Errorf("progress lacks %q:\n%s", want, progress)
	}
}

// "Not affected" said of one build settles nothing for the others, as "under
// investigation" said of one build does not (investigatedKeys).
func TestScan_ANotAffectedBuildDoesNotSettleThePackage(t *testing.T) {
	db, _ := buildFrom(t, map[string]string{
		"2.json": statusDoc(t, "CVE-2026-1002", map[string]any{"known_affected": []string{"R9:unrelated"}}),
		"1.json": statusDoc(t, "CVE-2026-1001", map[string]any{
			"under_investigation": []string{"R9:pkg"}, "known_not_affected": []string{"R9:pkg-0:1.0-1.el9.x86_64"}}),
	})
	if rc, got := scanRHEL(t, db, "9", "pkg", "2.0-1.el9"); rc != 0 || !slices.Equal(got, []string{"CVE-2026-1001 critical undetermined"}) {
		t.Errorf("exit %d, %q, want exit 0 and undetermined", rc, got)
	}
}
