package scancmd

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/provider/osv"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-03 C9: an OSV record that rates its packages separately rates
// each for itself. Package A rated Low beside package B rated Critical was
// reported Critical, and --fail-on high went from 0 to 1 on B's rating.
// Driven from the OSV record through the store to the scan's verdict.
func TestRun_AnAffectedEntrysSeverityRatesItsOwnPackageOnly(t *testing.T) {
	const low = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	const critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	const entry = `{"package":{"ecosystem":"PyPI","name":%q},"severity":[{"type":"CVSS_V3","score":%q}],"versions":["1.0.0"]}`
	a, b := fmt.Sprintf(entry, "product-a", low), fmt.Sprintf(entry, "product-b", critical)
	for _, tc := range []struct {
		label, entries, scan string
		wantBand             severity.Band
		wantCode             int
	}{
		{"A alone, scan A", a, "product-a", severity.Low, 0},
		{"A then B, scan A", a + "," + b, "product-a", severity.Low, 0},
		{"B then A, scan A", b + "," + a, "product-a", severity.Low, 0},
		{"A then B, scan B", a + "," + b, "product-b", severity.Critical, 1},
		{"B then A, scan B", b + "," + a, "product-b", severity.Critical, 1},
	} {
		t.Run(tc.label, func(t *testing.T) {
			raw := []byte(`{"schema_version":"1.7.0","modified":"2026-12-01T00:00:00Z","id":"GHSA-demo-scope","affected":[` + tc.entries + "]}")
			ad, ok, err := osv.Convert(raw, "PyPI")
			if err != nil || !ok {
				t.Fatalf("convert: %v %t", err, ok)
			}
			path := filepath.Join(t.TempDir(), "vulnerability.db")
			db, err := store.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Put(ad); err != nil {
				t.Fatal(err)
			}
			if err := db.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"PyPI"}}}}); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			bom := writeSBOM(t, "cyclonedx", fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":%q,"version":"1.0.0","purl":"pkg:pypi/%s@1.0.0"}]}`, tc.scan, tc.scan))
			band := severity.High
			out, diag, code := provRun(t, path, bom, Options{IgnoreFile: IgnoreNone, Output: "json", FailOn: &band})
			var doc report.Document
			if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Findings) != 1 {
				t.Fatalf("exit %d, %d findings: %s", code, len(doc.Findings), diag)
			}
			if got := doc.Findings[0].Severity; got != tc.wantBand.String() || code != tc.wantCode {
				t.Errorf("severity %s exit %d, want %s exit %d", got, code, tc.wantBand, tc.wantCode)
			}
		})
	}
}
