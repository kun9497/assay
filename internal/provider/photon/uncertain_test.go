package photon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// scanBuild scans one Photon 5 package, from a feed through the provider, the
// store and scancmd.Run, with every CVE rated critical by NVD. It returns the
// exit code under --fail-on high, "CVE state fix" for each finding, and the
// summary's undetermined count.
func scanBuild(t *testing.T, rows []rawRow, pkg, installed string) (int, []string, int) {
	t.Helper()
	srv := photonServer(t, map[string][]rawRow{"5.0": rows}, nil)
	defer srv.Close()
	dir := t.TempDir()
	db := filepath.Join(dir, "v.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := New(Options{Majors: oneMajor5, BaseURL: srv.URL + "/"}).Fetch(context.Background(), w.Put)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if err := w.PutRating(advisory.Rating{CVE: r.CVEID, Source: "NVD", Severity: []advisory.Severity{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{BuiltAt: time.Now(), Providers: map[string]store.Provenance{SourceName: prov}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := filepath.Join(dir, "s.cdx.json")
	if err := os.WriteFile(sbom, []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
		{"type":"library","name":%q,"version":%q,"purl":"pkg:rpm/photon/%s@%s?arch=x86_64&distro=photon-5.0"}]}`,
		pkg, installed, pkg, installed)), 0o600); err != nil {
		t.Fatal(err)
	}
	high := severity.High
	var out, errOut bytes.Buffer
	rc := scancmd.Run(context.Background(), db, sbom, scancmd.Options{Output: "json", FailOn: &high}, &out, &errOut)
	var doc struct {
		Summary struct {
			Evaluated    int `json:"evaluated"`
			Undetermined int `json:"undetermined"`
		} `json:"summary"`
		Findings []struct {
			Advisory struct{ ID string } `json:"advisory"`
			FixState string              `json:"fixState"`
			Evidence struct {
				Fixed string `json:"fixed"`
			} `json:"evidence"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	if doc.Summary.Evaluated != 1 {
		t.Fatalf("%s %s: evaluated %d, want 1\n%s", pkg, installed, doc.Summary.Evaluated, errOut.String())
	}
	got := []string{}
	for _, f := range doc.Findings {
		got = append(got, strings.TrimSpace(strings.TrimPrefix(f.Advisory.ID, "PHOTON-")+" "+f.FixState+" "+f.Evidence.Fixed))
	}
	slices.Sort(got)
	return rc, got, doc.Summary.Undetermined
}

func fixedRows(cve, pkg string, vers ...string) (rs []rawRow) {
	for _, v := range vers {
		rs = append(rs, rawRow{CVEID: cve, Pkg: pkg, ResVer: v, Status: "Fixed"})
	}
	return rs
}

// Decision B7 (2026-12-28). Photon 5's sub-release line numbers its builds
// "-0.x" and the feed gives the line no name. A build of it above that line's
// last stated fix and below another line's fix was reported as affected
// although its own line had the fix (postgresql16 16.16-0.0.1, nodejs
// 22.24.0-0.0.1), while the build before it was clean. Neither answer is in
// the feed for such a build: it is undetermined. Fixes and installed builds
// below are the feed's and Photon's own (database of 2026-12-13).
func TestScan_ASubReleaseBuildAboveItsLinesLastFixIsUndetermined(t *testing.T) {
	var rows []rawRow
	rows = append(rows, fixedRows("CVE-2026-14668", "postgresql16", "16.15-0.0.1.ph5", "16.16-1.ph5")...)
	rows = append(rows, fixedRows("CVE-2026-14672", "postgresql16", "16.16-1.ph5")...)
	rows = append(rows, fixedRows("CVE-2026-6473", "postgresql16", "16.15-0.0.1.ph5", "16.15-1.ph5", "16.16-1.ph5")...)
	rows = append(rows, fixedRows("CVE-2026-123863", "nodejs", "22.23.5-0.0.1.ph5", "26.13.1-1.ph5")...)
	rows = append(rows, fixedRows("CVE-2026-48617", "nodejs", "22.23.3-0.0.1.ph5", "24.17.0-1.ph5")...)
	rows = append(rows, fixedRows("CVE-2024-0727", "openssl", "3.0.9-10.ph5", "3.5.7-2.ph5")...)
	// 1.4.2 is a version the feed states for the package, though not for
	// CVE-2026-1101.
	rows = append(rows, fixedRows("CVE-2026-1101", "bind", "1.4.1-0.0.1.ph5", "1.4.3-2.ph5")...)
	rows = append(rows, fixedRows("CVE-2026-1102", "bind", "1.4.2-1.ph5")...)

	for _, tc := range []struct {
		pkg, installed string
		rc             int
		want           []string
	}{
		// The adjacent builds of the one line. The first carries the fixes
		// the feed states at exactly that build.
		{"postgresql16", "16.15-0.0.1.ph5", 1, []string{"CVE-2026-14672 fixed 16.16-1.ph5"}},
		{"postgresql16", "16.16-0.0.1.ph5", 1, []string{
			"CVE-2026-14668 undetermined", "CVE-2026-14672 fixed 16.16-1.ph5", "CVE-2026-6473 undetermined"}},
		{"postgresql16", "16.17-0.0.1.ph5", 0, []string{}},
		// Below the line's own fix nothing is uncertain.
		{"postgresql16", "16.14-0.0.1.ph5", 1, []string{
			"CVE-2026-14668 fixed 16.15-0.0.1.ph5", "CVE-2026-14672 fixed 16.16-1.ph5", "CVE-2026-6473 fixed 16.15-0.0.1.ph5"}},
		// The main line is judged by its own fix, as before.
		{"postgresql16", "16.15-1.ph5", 1, []string{"CVE-2026-14668 fixed 16.16-1.ph5", "CVE-2026-14672 fixed 16.16-1.ph5"}},
		{"postgresql16", "16.16-1.ph5", 0, []string{}},
		// Versions the feed never states, of the first number only the
		// sub-release line has a fix for.
		{"nodejs", "22.24.0-0.0.1.ph5", 0, []string{"CVE-2026-123863 undetermined", "CVE-2026-48617 undetermined"}},
		{"nodejs", "22.23.5-0.0.1.ph5", 0, []string{"CVE-2026-48617 undetermined"}},
		{"nodejs", "22.23.3-0.0.1.ph5", 1, []string{"CVE-2026-123863 fixed 22.23.5-0.0.1.ph5"}},
		{"nodejs", "24.16.0-1.ph5", 1, []string{"CVE-2026-123863 fixed 26.13.1-1.ph5", "CVE-2026-48617 fixed 24.17.0-1.ph5"}},
		{"nodejs", "24.19.0-1.ph5", 1, []string{"CVE-2026-123863 fixed 26.13.1-1.ph5"}},
		{"nodejs", "26.13.1-1.ph5", 0, []string{}},
		// Two fixes of one series, the sub-release's under the main line's:
		// the build that IS the sub-release's fix was reported outright.
		{"bind", "1.4.1-0.0.1.ph5", 1, []string{"CVE-2026-1101 undetermined", "CVE-2026-1102 fixed 1.4.2-1.ph5"}},
		{"bind", "1.4.2-0.0.1.ph5", 1, []string{"CVE-2026-1101 undetermined", "CVE-2026-1102 fixed 1.4.2-1.ph5"}},
		{"bind", "1.4.1-1.ph5", 1, []string{"CVE-2026-1101 fixed 1.4.3-2.ph5", "CVE-2026-1102 fixed 1.4.2-1.ph5"}},
		{"bind", "1.4.3-1.ph5", 1, []string{"CVE-2026-1101 fixed 1.4.3-2.ph5"}},
		// No sub-release fix, no uncertainty.
		{"openssl", "3.2.1-1.ph5", 1, []string{"CVE-2024-0727 fixed 3.5.7-2.ph5"}},
	} {
		rc, got, und := scanBuild(t, rows, tc.pkg, tc.installed)
		n := 0
		for _, w := range tc.want {
			if strings.HasSuffix(w, " undetermined") {
				n++
			}
		}
		if rc != tc.rc || !slices.Equal(got, tc.want) || und != n {
			t.Errorf("%s %s: exit %d, %q, undetermined %d\n want exit %d, %q, undetermined %d",
				tc.pkg, tc.installed, rc, got, und, tc.rc, tc.want, n)
		}
	}
}
