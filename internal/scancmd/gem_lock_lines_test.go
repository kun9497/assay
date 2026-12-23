package scancmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// conflicted is a Gemfile.lock as git leaves it when two branches changed
// one gem, in the diff3 style when base is set.
func conflicted(base bool) string {
	marker := func(c string) string { return strings.Repeat(c, 7) }
	lines := []string{"GEM", "  remote: https://rubygems.org/", "  specs:", "    ast (2.4.2)", marker("<") + " HEAD", "    nokogiri (1.13.8)"}
	if base {
		lines = append(lines, marker("|")+" merged common ancestors", "    nokogiri (1.13.7)")
	}
	lines = append(lines, marker("="), "    nokogiri (1.13.9)", marker(">")+" feature", "    rack (2.2.3)", "", "PLATFORMS", "  ruby", "")
	return strings.Join(lines, "\n")
}

// Second review round, language-inventory-1. A merge conflict's markers are
// unindented lines, so each ended the specs before it and every gem after it
// was neither cataloged nor counted: 62 findings were 0, exit 0 under every
// gate. Bundler refuses a lockfile that holds one, and so does the scan
// (D200).
//
// Nothing else is refused that Bundler reads. A section it does not know is
// passed over as its parser passes over it: three sections Bundler 4.1 writes
// were not in the list an earlier form of this rule held, and every lockfile
// that Bundler writes would have been unread.
func TestRun_AGemfileLockWithAMergeConflictIsNotRead(t *testing.T) {
	const gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    ast (2.4.2)\n    rack (2.2.3)\n"
	every := "GIT\n  remote: https://example.invalid/x.git\n  revision: abc\n  specs:\n\nPATH\n  remote: .\n  specs:\n\n" +
		"PLUGIN SOURCE\n  remote: https://example.invalid\n  type: custom\n  specs:\n\n" + gem +
		"\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nCHECKSUMS\n  rack (2.2.3) sha256=ab\n\nRUBY VERSION\n   ruby 3.3.0p0\n\nBUNDLED WITH\n   2.5.6\n"
	marker := func(c string, n int) string { return strings.Repeat(c, n) }
	for name, tc := range map[string]struct {
		body   string
		reason string // "" for a file that is read
		// evaluated is how many gems a file that is read gives.
		evaluated int
	}{
		"every section Bundler writes": {every, "", 2},
		"CRLF line ends":               {strings.ReplaceAll(every, "\n", "\r\n"), "", 2},
		// Bundler 4.1's lockfile_generator.rb writes these three.
		"overrides":                       {gem + "\nOVERRIDES\n  rack (>= 2)\n", "", 2},
		"content addresses and Ruby ABIs": {gem + "\nCONTENT ADDRESSES\n  ast (2.4.2-x86_64-linux) 0123456789abcdef abi=3.4\n\nRUBY ABIS\n  3.4\n", "", 2},
		// A section no Bundler writes yet is the next one it will.
		"a section this build does not know": {gem + "\nFUTURE SECTION\n  rack (2.2.3) something\n\nBUNDLED WITH\n   9.9.9\n", "", 2},
		// Bundler's parser ends a section at any unindented line and reads
		// on, so the lines below one are not locked by its own account.
		"a stray word at the end":   {every + "leftover\n", "", 2},
		"a stray word in the specs": {"GEM\n  remote: https://rubygems.org/\n  specs:\n    ast (2.4.2)\nleftover\n    rack (2.2.3)\n", "", 1},
		// Six of a marker's character are not a marker.
		"six equals signs": {gem + marker("=", 6) + "\n", "", 2},

		"a merge conflict":        {conflicted(false), `line 5: "<<<<<<< HEAD" is a merge conflict marker`, 0},
		"a merge conflict, diff3": {conflicted(true), `line 5: "<<<<<<< HEAD" is a merge conflict marker`, 0},
		// Each marker alone, as a half-resolved conflict leaves it.
		"the opening marker left behind": {gem + marker("<", 7) + " HEAD\n    puma (5.0.0)\n", `line 6: "<<<<<<< HEAD" is a merge conflict marker`, 0},
		"a separator left behind":        {gem + marker("=", 7) + "\n    puma (5.0.0)\n", `line 6: "=======" is a merge conflict marker`, 0},
		"the closing marker left behind": {gem + marker(">", 7) + " feature\n    puma (5.0.0)\n", `line 6: ">>>>>>> feature" is a merge conflict marker`, 0},
		"the base marker left behind":    {gem + marker("|", 7) + " base\n    puma (5.0.0)\n", `line 6: "||||||| base" is a merge conflict marker`, 0},
		// Bundler looks for a marker anywhere in the file, not at a line's start.
		"a marker inside a line": {gem + "\nPLATFORMS\n  ruby " + marker("=", 7) + "\n", `is a merge conflict marker`, 0},
		"a marker with CRLF":     {strings.ReplaceAll(conflicted(false), "\n", "\r\n"), `line 5: "<<<<<<< HEAD" is a merge conflict marker`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			code, doc, stderr := scanEntries(t, entriesDB(t), "dir:"+dir)
			if tc.reason == "" {
				if code != 0 || len(doc.Unread) != 0 || doc.Summary.Evaluated != tc.evaluated {
					t.Errorf("exit %d, unread %+v, %d evaluated; want 0, none, %d\n%s", code, doc.Unread, doc.Summary.Evaluated, tc.evaluated, stderr)
				}
				return
			}
			if code != 2 || len(doc.Unread) != 1 || doc.Unread[0].Path != "Gemfile.lock" || !strings.Contains(doc.Unread[0].Reason, tc.reason) || doc.Summary.Evaluated != 0 {
				t.Errorf("exit %d, unread %+v, %d evaluated; want 2, one entry with %q, 0\n%s", code, doc.Unread, doc.Summary.Evaluated, tc.reason, stderr)
			}
		})
	}
}
