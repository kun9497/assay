//go:build !windows

package scancmd

import (
	"os"
	"testing"
)

// Off Windows a backslash is a letter of a file's name, and what a result
// points at is what it was before Windows' rule: the path as typed, each
// segment encoded.
func TestRun_SARIFFileTargetResultsPointAtTheFile_BackslashInAName(t *testing.T) {
	sarifJarInBin(t)
	if err := os.Rename("bin/app.jar", `bin/a\b.jar`); err != nil {
		t.Fatal(err)
	}
	checkJarLocated(t, `bin/a\b.jar`, "bin/a%5Cb.jar")
}
