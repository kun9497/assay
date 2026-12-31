package scancmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A TOML lockfile holding a line that is neither a table header nor a
// `key = value` assignment is not TOML, and what its tool would make of it
// is not known: the file is unread, never the shorter inventory the other
// lines spell. #495 read `package = []` followed by such a line as an empty
// poetry.lock, exit 0 where it had been exit 2 (review after db37d0c3). And
// an empty poetry.lock is the one Poetry writes, which always carries a
// [metadata] table with a lock-version: Poetry itself refuses a lock without
// either, so a file of `package = []` alone is a cut-off lock, not an empty
// one.
func TestRun_ATOMLLockfileWithALineTOMLCannotHoldIsNotRead(t *testing.T) {
	const (
		meta     = "\n[metadata]\nlock-version = \"2.1\"\npython-versions = \"^3.12\"\ncontent-hash = \"abc\"\n"
		poetryPk = "[[package]]\nname = \"requests\"\nversion = \"2.20.0\"\noptional = false\n"
		cargoPk  = "version = 4\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\n"
		oldHash  = "1cecdb5c4f27a43e0bfaed3c063b275782ac693a803e2b2ecd482fcb6a737d5e"
		uvPk     = "version = 1\nrevision = 3\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n"
	)
	for name, tc := range map[string]struct {
		file, body string
		unread     bool
		reason     string
	}{
		// What the tools write stays read.
		"poetry.lock, empty, as Poetry writes it": {"poetry.lock", "package = []\n" + meta, false, ""},
		"poetry.lock, empty, a tab in the array":  {"poetry.lock", "package = [\t]\n" + meta, false, ""},
		"poetry.lock, empty, tabs around it":      {"poetry.lock", "package\t=\t[ \t ]\t# none\n" + meta, false, ""},
		"poetry.lock, a package":                  {"poetry.lock", poetryPk + meta, false, ""},
		"poetry.lock, a package, no metadata":     {"poetry.lock", poetryPk, false, ""},
		"Cargo.lock, a crate":                     {"Cargo.lock", cargoPk, false, ""},
		"uv.lock, the root project":               {"uv.lock", uvPk, false, ""},
		"poetry.lock, a quoted and dotted key":    {"poetry.lock", poetryPk + "\"files\" . x = 1\n" + meta, false, ""},
		// Poetry 1.0.0 and 1.0.5, run 2026-12-31, write no lock-version in any
		// lock: this is their empty one, byte for byte less the line endings,
		// and Poetry 1.0.10 installs from it.
		"poetry.lock, empty, written before lock-version": {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"" + oldHash + "\"\npython-versions = \"^3.7\"\n\n[metadata.files]\n", false, ""},
		"poetry.lock, the same with CRLF":                 {"poetry.lock", "package = []\r\n\r\n[metadata]\r\ncontent-hash = \"" + oldHash + "\"\r\npython-versions = \"^3.7\"\r\n\r\n[metadata.files]\r\n", false, ""},

		// A line TOML cannot hold.
		"poetry.lock, empty, then a stray line":         {"poetry.lock", "package = []\ninvalid input\n" + meta, true, "line 2"},
		"poetry.lock, empty, a stray line, no metadata": {"poetry.lock", "package = []\ninvalid input\n", true, "line 2"},
		"poetry.lock, a stray line in a package":        {"poetry.lock", "[[package]]\nname = \"requests\"\ninvalid input\nversion = \"2.20.0\"\n" + meta, true, "line 3"},
		"poetry.lock, a stray line in [metadata]":       {"poetry.lock", poetryPk + meta + "invalid input\n", true, "line 10"},
		"poetry.lock, a key with a space in it":         {"poetry.lock", poetryPk + "not a key = 1\n" + meta, true, "line 5"},
		"poetry.lock, an assignment with no key":        {"poetry.lock", poetryPk + "= 1\n" + meta, true, "line 5"},
		"poetry.lock, an assignment with no value":      {"poetry.lock", poetryPk + "files =\n" + meta, true, "line 5"},
		"Cargo.lock, the marker, then a stray line":     {"Cargo.lock", "version = 4\ninvalid input\n", true, "line 2"},
		"Cargo.lock, a stray line in a crate":           {"Cargo.lock", cargoPk + "invalid input\n", true, "line 6"},
		"uv.lock, the marker, then a stray line":        {"uv.lock", "version = 1\ninvalid input\n", true, "line 2"},
		"uv.lock, a stray line in a package":            {"uv.lock", uvPk + "invalid input\n", true, "line 8"},

		// What an empty lock of Poetry holds, missing.
		"poetry.lock, the package array alone":            {"poetry.lock", "package = []\n", true, "[metadata]"},
		"poetry.lock, [metadata] with no lock-version":    {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"abc\"\n", true, "lock-version"},
		"poetry.lock, old shape, the hash cut short":      {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"1cecdb5c\"\npython-versions = \"^3.7\"\n", true, "lock-version"},
		"poetry.lock, old shape, no python-versions":      {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"" + oldHash + "\"\n", true, "lock-version"},
		"poetry.lock, old shape, the hash in upper case":  {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"" + strings.ToUpper(oldHash) + "\"\npython-versions = \"^3.7\"\n", true, "lock-version"},
		"poetry.lock, old shape, the hash one digit long": {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"" + oldHash + "0\"\npython-versions = \"^3.7\"\n", true, "lock-version"},
		"poetry.lock, old shape, the hash with a prefix":  {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"sha256:" + oldHash + "\"\npython-versions = \"^3.7\"\n", true, "lock-version"},
		// The array is empty and the lock's own file list still names a
		// package: a lock that lost its blocks, not one that locks nothing.
		"poetry.lock, old shape, files name a package":  {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"" + oldHash + "\"\npython-versions = \"^3.7\"\n\n[metadata.files]\nrequests = [{file = \"requests-2.20.0.tar.gz\", hash = \"sha256:aa\"}]\n", true, "lock-version"},
		"poetry.lock, old shape, hashes name a package": {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"" + oldHash + "\"\npython-versions = \"^3.7\"\n\n[metadata.hashes]\nrequests = [\"aa\"]\n", true, "lock-version"},
		"poetry.lock, old shape, files is not a table":  {"poetry.lock", "package = []\n\n[metadata]\ncontent-hash = \"" + oldHash + "\"\npython-versions = \"^3.7\"\nfiles = \"requests\"\n", true, "lock-version"},
		"poetry.lock, lock-version in another table":    {"poetry.lock", "package = []\n\n[extras]\nlock-version = \"2.1\"\n\n[metadata]\ncontent-hash = \"abc\"\n", true, "lock-version"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		code, doc, stderr := scanEntries(t, entriesDB(t), "dir:"+dir)
		listed := len(doc.Unread) == 1 && doc.Unread[0].Path == tc.file && doc.Summary.UnreadManifests == 1
		want := 0
		if tc.unread {
			want = 2
		}
		if code != want || listed != tc.unread || doc.Summary.NotEvaluated != 0 {
			t.Errorf("%s: exit %d, unread %+v (%d), %d not evaluated; want exit %d, listed %v, 0\n%s", name, code, doc.Unread, doc.Summary.UnreadManifests, doc.Summary.NotEvaluated, want, tc.unread, stderr)
			continue
		}
		if tc.unread && !strings.Contains(doc.Unread[0].Reason, tc.reason) {
			t.Errorf("%s: unread reason %q does not name %q", name, doc.Unread[0].Reason, tc.reason)
		}
	}
}
