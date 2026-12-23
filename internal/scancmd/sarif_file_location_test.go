package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Where a scanned Go binary's or jar's results point (review 2026-12-23,
// second round). A finding, a waived finding, a skip and an unread part of a
// single-file target are located at that file, and so are the run-level
// results; on Windows the two were written by different rules, and one
// document said bin%5Capp.jar and bin/app.jar for one file.
//
// This file runs on every CI leg. What only Windows spells (a backslash as a
// separator, a drive) is in sarif_file_location_windows_test.go, run by the
// windows-latest leg; what only the others do (a backslash as a letter) is in
// sarif_file_location_other_test.go, run by the Linux and macOS legs.

// nestedEntry is where sarifJarInBin's nested library sits, as a location
// spells it after the archive's own.
const nestedEntry = "%21BOOT-INF/lib/log4j-core-2.13.0.jar"

// sarifJarInBin writes bin/app.jar into a fresh directory and makes that the
// working directory. The jar holds a vulnerable library of its own, one in a
// nested archive, and an archive it cannot name, which a run-level result
// counts.
func sarifJarInBin(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	jar := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", map[string][]byte{
		"BOOT-INF/lib/log4j-core-2.13.0.jar": jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.13.0", nil),
		"BOOT-INF/lib/plain.jar":             jarWith(t, "", "", "", map[string][]byte{"a/B.class": []byte("bytecode")}),
	})
	if err := os.WriteFile(filepath.Join(dir, "bin", "app.jar"), jar, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	return dir
}

// sarifLocated scans target as SARIF and returns "rule uri" for each result,
// "waived" in front of a suppressed one, sorted. exit is the scan's.
func sarifLocated(t *testing.T, db, target string, opts Options, exit int) []string {
	t.Helper()
	opts.Output = "sarif"
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), db, target, opts, &out, &errOut); code != exit {
		t.Fatalf("%q: Run = %d, want %d\nstderr: %s", target, code, exit, errOut.String())
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID       string            `json:"ruleId"`
				Suppressions []json.RawMessage `json:"suppressions"`
				Locations    []struct {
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
	var got []string
	for _, r := range doc.Runs[0].Results {
		if len(r.Locations) != 1 {
			t.Fatalf("%q: %s has %d locations", target, r.RuleID, len(r.Locations))
		}
		s := r.RuleID + " " + r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if len(r.Suppressions) > 0 {
			s = "waived " + s
		}
		got = append(got, s)
	}
	slices.Sort(got)
	return got
}

// waiveLog4j is a configuration that waives both of the jar's findings.
func waiveLog4j(t *testing.T) string {
	return writeFile(t, "waive.yaml", "ignore:\n  - package: org.apache.logging.log4j:log4j-core\n    reason: fixture\n")
}

// checkJarLocated holds every kind of result a scan of sarifJarInBin's jar
// writes to the location uri, the nested library's to the entry behind it.
func checkJarLocated(t *testing.T, target, uri string) {
	t.Helper()
	const adv, not = "GHSA-d193-0000-0001-org.apache.logging.log4j:log4j-core ", "assay/not-evaluated "
	for _, tc := range []struct {
		name string
		db   string
		opts Options
		exit int
		want []string
	}{
		{"findings", d193DB(t), Options{IgnoreFile: IgnoreNone}, 0, []string{adv + uri, adv + uri + nestedEntry, not + uri}},
		{"waived", d193DB(t), Options{IgnoreFile: waiveLog4j(t)}, 0, []string{not + uri, "waived " + adv + uri, "waived " + adv + uri + nestedEntry}},
		// A database without Maven: each package is a skip, beside the
		// run-level count, and nothing evaluated is exit 2.
		{"skips", vexDB(t, "Alpine:v3.19", vexAdv{"ALPINE-X", "CVE-2031-1", "busybox", "9"}), Options{IgnoreFile: IgnoreNone}, 2,
			[]string{not + uri, not + uri, not + uri + nestedEntry}},
	} {
		slices.Sort(tc.want)
		if got := sarifLocated(t, tc.db, target, tc.opts, tc.exit); !slices.Equal(got, tc.want) {
			t.Errorf("%q, %s:\n got %q\nwant %q", target, tc.name, got, tc.want)
		}
	}
}

func TestRun_SARIFFileTargetResultsPointAtTheFile(t *testing.T) {
	sarifJarInBin(t)
	for _, target := range []string{"bin/app.jar", "jar:bin/app.jar"} {
		checkJarLocated(t, target, "bin/app.jar")
	}
}
