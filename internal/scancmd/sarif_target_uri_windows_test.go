//go:build windows

package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// runLevelURIs scans target as SARIF and returns the locations of the two
// run-level results an Alpine SBOM with a versionless component carries,
// with what the run printed on stderr.
func runLevelURIs(t *testing.T, target string) (uris []string, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d179DB(t), target, Options{Output: "sarif"}, &out, &errOut); code != 0 {
		t.Fatalf("%q: Run = %d\nstderr: %s", target, code, errOut.String())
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
		t.Fatalf("%q: SARIF does not parse: %v", target, err)
	}
	for _, r := range doc.Runs[0].Results {
		if r.RuleID == alpineScopeRule || r.RuleID == "assay/not-evaluated" {
			uris = append(uris, r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
	}
	if len(uris) != 2 {
		t.Fatalf("%q: %d run-level results, want 2", target, len(uris))
	}
	return uris, errOut.String()
}

// twoReaders opens a resolved path the two ways Windows readers do: as Win32
// takes it (trailing dots and spaces dropped: Python, .NET), and as written
// (Node, which puts the extended-length prefix in front itself). Each entry
// is nil when that reader finds no file.
func twoReaders(path string) map[string]os.FileInfo {
	got := map[string]os.FileInfo{}
	if fi, err := os.Stat(path); err == nil {
		got["as Win32 reads it"] = fi
	} else {
		got["as Win32 reads it"] = nil
	}
	if fi, err := os.Stat(`\\?\` + path); err == nil {
		got["as written"] = fi
	} else {
		got["as written"] = nil
	}
	return got
}

// The e43f00f cross-check (QA 2026-12-08), on real files. Three SBOMs whose
// names differ only by a trailing dot or space: one name to Win32, three
// files under the extended-length prefix.
//
// The measure is the file a reader gets back, in both kinds of reader. A
// location may fail to open; it may never open a file other than the one
// that was scanned, which is what the first version did for a normalising
// reader and what a test of the URI's spelling cannot see.
func TestRun_SARIFLocationNeverOpensAnotherFile(t *testing.T) {
	const sbom = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` +
		`{"type":"library","name":"busybox","version":"1.36.1-r15","purl":"pkg:apk/alpine/busybox@1.36.1-r15?arch=x86_64&distro=alpine-3.19.1"},` +
		`{"type":"library","name":"noversion","purl":"pkg:npm/noversion"}]}`
	dir := t.TempDir()
	plain := filepath.Join(dir, "bill.cdx.json")
	// Written through the prefix, or Win32 would write all three to `plain`.
	for i, name := range []string{plain, plain + ".", plain + " "} {
		if err := os.WriteFile(`\\?\`+name, []byte(sbom+strings.Repeat("\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)

	t.Run("a name only the prefix reaches gets no file location", func(t *testing.T) {
		targets := []string{`\\?\` + plain + ".", `\\?\` + plain + " "}
		// The same file by its volume: resolving the volume to its drive
		// would take the prefix off and leave the name to Win32.
		if vol := volumeNameOf(t, plain); vol != "" {
			targets = append(targets, vol+strings.TrimPrefix(plain, filepath.VolumeName(plain)+`\`)+".")
		}
		for _, target := range targets {
			scanned, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			uris, stderr := runLevelURIs(t, target)
			if !strings.Contains(stderr, "warning: SARIF locations do not name "+target) {
				t.Errorf("%q: no warning that the locations do not name the target\nstderr: %s", target, stderr)
			}
			for _, raw := range uris {
				resolved := resolveSARIFURI(t, raw, dir)
				for reader, fi := range twoReaders(resolved) {
					if fi != nil && !os.SameFile(fi, scanned) {
						t.Errorf("%q: uri %q, %s, opens another file (%s)", target, raw, reader, resolved)
					}
				}
			}
		}
	})

	t.Run("a name Win32 rewrites is located by the file that was read", func(t *testing.T) {
		// No prefix: the scan of "bill.cdx.json." reads bill.cdx.json.
		read, err := os.Stat(plain)
		if err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"bill.cdx.json.", plain + ".", "bill.cdx.json ", `.\bill.cdx.json.`} {
			uris, stderr := runLevelURIs(t, target)
			if strings.Contains(stderr, "SARIF locations do not name") {
				t.Errorf("%q: warned, but the file has a location\nstderr: %s", target, stderr)
			}
			for _, raw := range uris {
				resolved := resolveSARIFURI(t, raw, dir)
				for reader, fi := range twoReaders(resolved) {
					if fi == nil || !os.SameFile(fi, read) {
						t.Errorf("%q: uri %q, %s, does not open the file that was read (%s)", target, raw, reader, resolved)
					}
				}
			}
		}
	})

	t.Run("a volume-GUID path is located under its drive", func(t *testing.T) {
		vol := volumeNameOf(t, plain)
		if vol == "" {
			t.Skip("the drive has no volume name")
		}
		target := vol + strings.TrimPrefix(plain, filepath.VolumeName(plain)+`\`)
		scanned, err := os.Stat(target)
		if err != nil {
			t.Fatalf("the volume path %q does not open: %v", target, err)
		}
		uris, _ := runLevelURIs(t, target)
		for _, raw := range uris {
			if !strings.HasPrefix(raw, "file:///") {
				t.Errorf("%q: uri %q is not a drive path's", target, raw)
				continue
			}
			resolved := resolveSARIFURI(t, raw, dir)
			for reader, fi := range twoReaders(resolved) {
				if fi == nil || !os.SameFile(fi, scanned) {
					t.Errorf("%q: uri %q, %s, does not open the scanned file (%s)", target, raw, reader, resolved)
				}
			}
		}
	})
}

// volumeNameOf is the volume-GUID root of the drive a path is on,
// `\\?\Volume{...}\`, or "" when Windows gives none.
func volumeNameOf(t *testing.T, path string) string {
	t.Helper()
	root, err := windows.UTF16PtrFromString(filepath.VolumeName(path) + `\`)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(root, &buf[0], uint32(len(buf))); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf)
}
