package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/store"
)

// From Canonical's record and tracker to the report: a database written from
// what Fetch emits, scanned with scancmd.Run. Here rather than beside Run's
// own tests because only this package can point the provider at a tracker
// other than Canonical's.
func TestScan_UbuntuProOnlyCVE(t *testing.T) {
	record := func(cve, pkg string) string {
		b, err := json.Marshal(map[string]any{"id": "UBUNTU-" + cve, "upstream": []string{cve},
			"severity": []any{map[string]any{"type": "Ubuntu", "score": "high"}},
			"affected": []any{proEntry("Ubuntu:Pro:20.04:LTS", pkg, "7.1-2+esm3")}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	got, prov, _ := fetchUbuntuPro(t,
		map[string]string{
			"a.json": record("CVE-2026-9320", "closed"),
			"b.json": record("CVE-2026-9321", "unlisted"),
			"c.json": record("CVE-2026-9322", "clean"),
		},
		map[string]string{
			"active/CVE-2026-9320": "Candidate: CVE-2026-9320\nfocal_closed: ignored (end of standard support, was needed)\n",
			"active/CVE-2026-9321": "Candidate: CVE-2026-9321\nesm-infra/focal_unlisted: released (7.1-2+esm3)\n",
			"active/CVE-2026-9322": "Candidate: CVE-2026-9322\nfocal_clean: not-affected (code not present)\n",
		})
	dir := t.TempDir()
	db := filepath.Join(dir, "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": prov}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, source, version string
		finding, state        string
		skipped               int
	}{
		{"mainline, line closed", "closed", "7.1-2", "UBUNTU-CVE-2026-9320", "wont-fix", 0},
		{"mainline, no line", "unlisted", "7.1-2", "UBUNTU-CVE-2026-9321", "unknown", 0},
		{"mainline, not affected", "clean", "7.1-2", "", "", 0},
		{"the ESM build before the fix", "closed", "7.1-2+esm1", "", "", 1},
		{"the ESM build at the fix", "closed", "7.1-2+esm3", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sbom := filepath.Join(t.TempDir(), "s.cdx.json")
			doc := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
 {"type":"library","name":"libgadget1","version":%q,"purl":"pkg:deb/ubuntu/libgadget1@%s?arch=amd64&distro=ubuntu-20.04&upstream=%s"}]}`,
				tc.version, tc.version, tc.source)
			if err := os.WriteFile(sbom, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			scancmd.Run(context.Background(), db, sbom, scancmd.Options{Output: "json"}, &out, &errOut)
			var rep struct {
				Summary struct {
					NotEvaluated int `json:"notEvaluated"`
				} `json:"summary"`
				Findings []struct {
					Advisory struct {
						ID string `json:"id"`
					} `json:"advisory"`
					FixState  string `json:"fixState"`
					Unfixable bool   `json:"unfixable"`
					Severity  string `json:"severity"`
				} `json:"findings"`
			}
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("%v\n%s", err, errOut.String())
			}
			if rep.Summary.NotEvaluated != tc.skipped {
				t.Errorf("not evaluated = %d, want %d\n%s", rep.Summary.NotEvaluated, tc.skipped, out.String())
			}
			if tc.finding == "" {
				if len(rep.Findings) != 0 {
					t.Errorf("findings = %+v, want none", rep.Findings)
				}
				return
			}
			if len(rep.Findings) != 1 {
				t.Fatalf("%d findings, want 1\n%s", len(rep.Findings), out.String())
			}
			if f := rep.Findings[0]; f.Advisory.ID != tc.finding || f.FixState != tc.state || !f.Unfixable || f.Severity != "high" {
				t.Errorf("finding = %+v, want %s, unfixable, state %s, high", f, tc.finding, tc.state)
			}
		})
	}
}
