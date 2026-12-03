package scancmd

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/severity"
)

// QA 2026-12-03 J2, image path. npm and Node strip a leading UTF-8 BOM from
// a package.json before parsing it, so an installed package saved with one
// is the same install to them. The probe read it raw, counted it as a skip,
// and --fail-on high passed an image whose vulnerable package npm itself
// reported. Caller first: driven through Run on a docker-archive image.
func TestRun_QA1203_J2_InstalledPackageJSONWithABOMIsRead(t *testing.T) {
	bom := string([]byte{0xEF, 0xBB, 0xBF})
	high := severity.High
	for _, tt := range []struct {
		name     string
		body     string
		wantCode int
		wantEval int
		findings int
	}{
		{"plain", `{"name":"minimatch","version":"3.0.4"}`, 1, 2, 1},
		{"utf-8 bom", bom + `{"name":"minimatch","version":"3.0.4"}`, 1, 2, 1},
		// Only the mark is forgiven: a truncated document still cannot be
		// read, and stays a counted skip rather than a package.
		{"bom then truncated", bom + `{"name":"minimatch","vers`, 0, 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tarPath := filepath.Join(t.TempDir(), "image.tar")
			writeProbeImage(t, tarPath, append(alpineEntries(),
				probeEntry{name: "usr/lib/node_modules/minimatch/package.json", body: []byte(tt.body)},
			))
			var out, errOut bytes.Buffer
			code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOn: &high}, &out, &errOut)
			if code != tt.wantCode {
				t.Fatalf("Run = %d, want %d\nstderr: %s", code, tt.wantCode, errOut.String())
			}
			doc := decodeProbe(t, out.String())
			if doc.Summary.Components != 2 || doc.Summary.Evaluated != tt.wantEval {
				t.Errorf("summary = %+v, want 2 components, %d evaluated", doc.Summary, tt.wantEval)
			}
			if len(doc.Findings) != tt.findings {
				t.Errorf("findings = %d, want %d\n%s", len(doc.Findings), tt.findings, out.String())
			}
		})
	}
}
