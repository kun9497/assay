package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The reviewed input (QA 2026-12-08): an SBOM whose file name holds a space
// and a "#". Written as typed, its SARIF location parsed as the path
// "clean Alpine " and the fragment "1.cdx.json". Parsed back, every run-level
// result's location must be the file that was scanned: the Alpine scope
// result, and the not-evaluated result of the component with no version.
func TestRun_SARIFRunLevelLocationsResolveToTheScannedFile(t *testing.T) {
	const name = "clean Alpine #1.cdx.json"
	const sbom = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` +
		`{"type":"library","name":"busybox","version":"1.36.1-r15","purl":"pkg:apk/alpine/busybox@1.36.1-r15?arch=x86_64&distro=alpine-3.19.1"},` +
		`{"type":"library","name":"noversion","purl":"pkg:npm/noversion"}]}`
	dir := t.TempDir()
	abs := filepath.Join(dir, name)
	if err := os.WriteFile(abs, []byte(sbom), 0o644); err != nil {
		t.Fatal(err)
	}
	// An absolute path decodes to itself with forward slashes; on Windows the
	// drive sits behind the file scheme's leading slash.
	absWant := filepath.ToSlash(abs)
	if !strings.HasPrefix(absWant, "/") {
		absWant = "/" + absWant
	}
	t.Chdir(dir)

	for _, tc := range []struct{ target, wantPath string }{
		{name, name},
		{"sbom:" + name, name},
		{abs, absWant},
	} {
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), d179DB(t), tc.target, Options{Output: "sarif"}, &out, &errOut); code != 0 {
			t.Fatalf("target %q: Run = %d\nstderr: %s", tc.target, code, errOut.String())
		}
		var doc struct {
			Runs []struct {
				Results []struct {
					RuleID    string `json:"ruleId"`
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
						} `json:"physicalLocation"`
					} `json:"locations"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("target %q: SARIF does not parse: %v", tc.target, err)
		}
		seen := map[string]bool{}
		for _, r := range doc.Runs[0].Results {
			if r.RuleID != alpineScopeRule && r.RuleID != "assay/not-evaluated" {
				continue
			}
			seen[r.RuleID] = true
			if len(r.Locations) != 1 {
				t.Fatalf("target %q: %s has %d locations", tc.target, r.RuleID, len(r.Locations))
			}
			raw := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
			u, err := url.Parse(raw)
			if err != nil {
				t.Errorf("target %q: %s uri %q does not parse: %v", tc.target, r.RuleID, raw, err)
				continue
			}
			if u.Path != tc.wantPath || u.Fragment != "" || u.RawQuery != "" || u.Opaque != "" {
				t.Errorf("target %q: %s uri %q parses to path %q, opaque %q, query %q, fragment %q; want the path %q alone",
					tc.target, r.RuleID, raw, u.Path, u.Opaque, u.RawQuery, u.Fragment, tc.wantPath)
			}
		}
		if !seen[alpineScopeRule] || !seen["assay/not-evaluated"] {
			t.Errorf("target %q: run-level results seen = %v, want both", tc.target, seen)
		}
	}
}
