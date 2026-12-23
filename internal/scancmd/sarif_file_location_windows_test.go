//go:build windows

package scancmd

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fileURIOf is the file URI of an absolute drive path.
func fileURIOf(abs string) string {
	return (&url.URL{Scheme: "file", Path: "/" + filepath.ToSlash(abs)}).String()
}

// On Windows a target is typed with backslashes, with a drive, or under the
// extended-length prefix. Every result about the file names it as the
// run-level results do: relative when it was, a file URI when it was not.
func TestRun_SARIFFileTargetResultsPointAtTheFile_Windows(t *testing.T) {
	dir := sarifJarInBin(t)
	abs := filepath.Join(dir, "bin", "app.jar")
	for target, uri := range map[string]string{
		`bin\app.jar`:         "bin/app.jar",
		`jar:bin\app.jar`:     "bin/app.jar",
		`.\bin\app.jar`:       "./bin/app.jar",
		abs:                   fileURIOf(abs),
		"jar:" + abs:          fileURIOf(abs),
		filepath.ToSlash(abs): fileURIOf(abs),
		`\\?\` + abs:          fileURIOf(abs),
		strings.ToLower(abs):  fileURIOf(strings.ToLower(abs)),
	} {
		checkJarLocated(t, target, uri)
	}
}

// The same for a Go binary: a finding, an unread part and the run-level
// count of its unversioned main module.
func TestRun_SARIFGoBinaryResultsPointAtTheFile_Windows(t *testing.T) {
	_, arm := buildDarwinSlices(t)
	fat, err := os.ReadFile(writeFat(t, []fatSlice{{machoCPUArm64, 0, arm}, {machoCPUAmd64, 3, bytes.Repeat([]byte{0x5a}, 4096)}}))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "uni app"), fat, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(dir))
	db := buildMatrixDB(t, []matrixAdv{{id: "GHSA-universal-hit", pkg: "go.etcd.io/bbolt", fixed: "99.0.0", vectors: []string{vecCritical}}})
	abs := filepath.Join(dir, "uni app")
	for target, uri := range map[string]string{
		"file:" + filepath.Base(dir) + `\uni app`: filepath.Base(dir) + "/uni%20app",
		"file:" + abs: fileURIOf(abs),
	} {
		want := []string{"GHSA-universal-hit-go.etcd.io/bbolt " + uri, "assay/not-evaluated " + uri, "assay/not-read " + uri}
		if got := sarifLocated(t, db, target, Options{IgnoreFile: IgnoreNone}, 0); !slices.Equal(got, want) {
			t.Errorf("%q:\n got %q\nwant %q", target, got, want)
		}
	}
}
