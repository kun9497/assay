package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
	"github.com/kun9497/assay/internal/store/storetest"
)

// QA 2026-12-23 through run: one byte changed in the key a branch page keeps
// of its child hides vulnerabilities from every lookup while each entry is
// still read in order, and `db verify` and `scan --verify-db` passed it.
func TestRun_VerifyFindsADamagedBranchPage(t *testing.T) {
	for _, bucket := range []string{"advisories", "ratings"} {
		t.Run(bucket, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("ASSAY_DB_DIR", dir)
			path, err := store.DefaultPath()
			if err != nil {
				t.Fatal(err)
			}
			w, err := store.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			const n = 3000
			var as []advisory.Advisory
			var rs []advisory.Rating
			for i := range n {
				cve := fmt.Sprintf("CVE-2026-%05d", i)
				as = append(as, advisory.Advisory{ID: fmt.Sprintf("GHSA-%05d", i), Aliases: []string{cve},
					Affected: []advisory.Affected{{Ecosystem: "npm", Name: fmt.Sprintf("pkg%05d", i), Versions: []string{"1.0.0"}}}})
				rs = append(rs, advisory.Rating{CVE: cve, Source: "NVD",
					Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}})
			}
			if err := w.PutMany(as); err != nil {
				t.Fatal(err)
			}
			if err := w.PutRatings(rs); err != nil {
				t.Fatal(err)
			}
			if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"npm"}}}}); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			try := func(args ...string) (int, string, string) {
				var out, errOut bytes.Buffer
				return run(args, &out, &errOut), out.String(), errOut.String()
			}
			// The damage is made on a copy first, to learn which package it
			// hides: that one is what is scanned, whole and damaged.
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			broken := filepath.Join(dir, "broken.db")
			if err := os.WriteFile(broken, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			num := regexp.MustCompile("[0-9]{5}").FindString(storetest.RaiseBranchKey(t, broken, bucket))
			sbom := filepath.Join(dir, "s.cdx.json")
			if err := os.WriteFile(sbom, fmt.Appendf(nil, `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"pkg%[1]s","version":"1.0.0","purl":"pkg:npm/pkg%[1]s@1.0.0"}]}`, num), 0o600); err != nil {
				t.Fatal(err)
			}

			if code, out, errOut := try("db", "verify"); code != 0 || !strings.Contains(out, fmt.Sprintf(": %d entries verified", 3*n)) {
				t.Fatalf("whole: db verify exit %d, %q %q", code, out, errOut)
			}
			if code, _, errOut := try("scan", sbom, "--verify-db", "--fail-on", "high"); code != 1 {
				t.Fatalf("whole: scan of pkg%s exit %d, want its critical finding (1): %s", num, code, errOut)
			}

			damaged, err := os.ReadFile(broken)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			// What the damage costs a scan that does not ask for the check.
			if code, _, errOut := try("scan", sbom, "--fail-on", "high"); code != 0 {
				t.Fatalf("the damage hides nothing from a scan of pkg%s: exit %d, %s", num, code, errOut)
			}
			if code, out, errOut := try("db", "verify"); code != 2 || out != "" || !strings.Contains(errOut, "error: vulnerability database is damaged: bucket "+bucket) {
				t.Errorf("damaged: db verify exit %d, %q %q", code, out, errOut)
			}
			if code, out, errOut := try("scan", sbom, "--verify-db", "--fail-on", "high"); code != 2 || out != "" || !strings.Contains(errOut, "error: --verify-db: vulnerability database is damaged: bucket "+bucket) {
				t.Errorf("damaged: --verify-db exit %d, %q %q", code, out, errOut)
			}
		})
	}
}
