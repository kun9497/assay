package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// resolveSARIFURI is what a SARIF consumer does with an artifactLocation.uri:
// parse it, and resolve it against the directory the run was made in. It
// returns the path on this machine the URI names.
func resolveSARIFURI(t *testing.T, raw, cwd string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("uri %q does not parse: %v", raw, err)
	}
	if u.Fragment != "" || u.RawQuery != "" || u.Opaque != "" {
		t.Fatalf("uri %q has opaque %q, query %q, fragment %q; want a path alone", raw, u.Opaque, u.RawQuery, u.Fragment)
	}
	switch u.Scheme {
	case "":
		if u.Host != "" {
			t.Fatalf("uri %q names the host %q", raw, u.Host)
		}
		if strings.HasPrefix(u.Path, "/") {
			if runtime.GOOS == "windows" {
				// This process would find it on its own current drive; a
				// consumer on another drive would not.
				t.Fatalf("uri %q is rooted and names no drive", raw)
			}
			return filepath.FromSlash(u.Path)
		}
		return filepath.Join(cwd, filepath.FromSlash(u.Path))
	case "file":
		p := u.Path
		if u.Host != "" {
			return `\\` + u.Host + filepath.FromSlash(p)
		}
		if runtime.GOOS == "windows" {
			p = strings.TrimPrefix(p, "/") // "/C:/x" is the drive path C:/x
		}
		return filepath.FromSlash(p)
	}
	t.Fatalf("uri %q has the scheme %q", raw, u.Scheme)
	return ""
}

// The reviewed inputs (QA 2026-12-08). An SBOM whose file name holds a space
// and a "#", named every way a caller can name it. Written as typed, its
// SARIF location parsed as the path "clean Alpine " and the fragment
// "1.cdx.json"; the first fix left three spellings pointing elsewhere: a
// POSIX path with two leading slashes (the host "tmp"), a Windows
// extended-length path (the host "?", which a parser refuses) and a Windows
// drive-relative path (a file named "C:clean ...").
//
// The assertion is not the URI's spelling. Resolved the way a consumer
// resolves it, every run-level result's location is the file that was read:
// the Alpine scope result, and the not-evaluated result of the component
// with no version.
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
	scanned, err := os.Stat(abs)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	targets := map[string]string{
		"relative":        name,
		"dot relative":    "./" + name,
		"sbom: prefix":    "sbom:" + name,
		"absolute":        abs,
		"sbom: absolute":  "sbom:" + abs,
		"parent relative": filepath.Join("..", filepath.Base(dir), name),
	}
	if runtime.GOOS == "windows" {
		targets["extended-length"] = `\\?\` + abs
		targets["drive-relative"] = filepath.VolumeName(abs) + name
		targets["forward slashes"] = filepath.ToSlash(abs)
		// Rooted, no drive: the current drive's, which the URI must name.
		targets["rooted, no drive"] = strings.TrimPrefix(abs, filepath.VolumeName(abs))
	} else {
		targets["two leading slashes"] = "/" + abs
	}

	for label, target := range targets {
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), d179DB(t), target, Options{Output: "sarif"}, &out, &errOut); code != 0 {
			t.Fatalf("%s (%q): Run = %d\nstderr: %s", label, target, code, errOut.String())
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
			t.Fatalf("%s (%q): SARIF does not parse: %v", label, target, err)
		}
		seen := map[string]bool{}
		for _, r := range doc.Runs[0].Results {
			if r.RuleID != alpineScopeRule && r.RuleID != "assay/not-evaluated" {
				continue
			}
			seen[r.RuleID] = true
			if len(r.Locations) != 1 {
				t.Fatalf("%s (%q): %s has %d locations", label, target, r.RuleID, len(r.Locations))
			}
			raw := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
			resolved := resolveSARIFURI(t, raw, dir)
			got, err := os.Stat(resolved)
			if err != nil {
				t.Errorf("%s (%q): %s uri %q resolves to %q, which is not a file: %v", label, target, r.RuleID, raw, resolved, err)
				continue
			}
			if !os.SameFile(got, scanned) {
				t.Errorf("%s (%q): %s uri %q resolves to %q, not the scanned file", label, target, r.RuleID, raw, resolved)
			}
		}
		if !seen[alpineScopeRule] || !seen["assay/not-evaluated"] {
			t.Errorf("%s (%q): run-level results seen = %v, want both", label, target, seen)
		}
	}
}
