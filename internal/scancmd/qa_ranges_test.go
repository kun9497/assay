package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-03 G8 and G9 through Run: a finite OSV limit bounds the range
// from above, and a SEMVER-typed range is compared as SemVer in an
// ecosystem whose own order is not.
func rangeRun(t *testing.T, eco, name, purl, ver string, r advisory.Range) (int, report.Document) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-qa-range", Kind: advisory.KindVulnerability,
		Affected: []advisory.Affected{{Ecosystem: eco, Name: name, Ranges: []advisory.Range{r}}},
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"`+name+`","version":"`+ver+`","purl":"`+purl+ver+`"}]}`)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, sbom, Options{Output: "json", IgnoreFile: IgnoreNone}, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v (stderr %s)", err, errOut.String())
	}
	return code, doc
}

func TestRun_G8_ALimitIsAnExclusiveUpperBound(t *testing.T) {
	for _, tc := range []struct {
		limit, ver string
		want       int
	}{{"2.0.0", "1.9.0", 1}, {"2.0.0", "2.0.0", 0}, {"2.0.0", "2.0.1", 0}, {"*", "2.0.1", 1}} {
		r := advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Limit: tc.limit}}}
		_, doc := rangeRun(t, "npm", "qa-limit", "pkg:npm/qa-limit@", tc.ver, r)
		if len(doc.Findings) != tc.want {
			t.Errorf("limit %s, %s: %d findings, want %d", tc.limit, tc.ver, len(doc.Findings), tc.want)
		}
		for _, f := range doc.Findings {
			if f.FixState == "fixed" {
				t.Errorf("limit %s, %s: a limit was reported as a fix", tc.limit, tc.ver)
			}
		}
	}
}

func TestRun_G9_ASemverRangeIsComparedAsSemver(t *testing.T) {
	for _, tc := range []struct {
		typ  advisory.RangeType
		want int
	}{{advisory.RangeSemver, 1}, {advisory.RangeEcosystem, 0}} {
		r := advisory.Range{Type: tc.typ, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.0.0"}}}
		_, doc := rangeRun(t, "PyPI", "qa-semver", "pkg:pypi/qa-semver@", "1.0.0-1", r)
		if len(doc.Findings) != tc.want {
			t.Errorf("PyPI %s fixed=1.0.0, 1.0.0-1: %d findings, want %d", tc.typ, len(doc.Findings), tc.want)
		}
	}
}
