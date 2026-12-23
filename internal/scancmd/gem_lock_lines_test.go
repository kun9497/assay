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

// Second review round, language-inventory-1. An unindented line Bundler does
// not write ended the specs before it, and every gem after it was neither
// cataloged nor counted: with a merge conflict in the lock, 62 findings were
// 0, exit 0 under every gate. Such a file is unread (D200).
func TestRun_AGemfileLockWithALineBundlerDoesNotWriteIsNotRead(t *testing.T) {
	const gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    ast (2.4.2)\n    rack (2.2.3)\n"
	every := "GIT\n  remote: https://example.invalid/x.git\n  revision: abc\n  specs:\n\nPATH\n  remote: .\n  specs:\n\n" +
		"PLUGIN SOURCE\n  remote: https://example.invalid\n  type: custom\n  specs:\n\n" + gem +
		"\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nCHECKSUMS\n  rack (2.2.3) sha256=ab\n\nRUBY VERSION\n   ruby 3.3.0p0\n\nBUNDLED WITH\n   2.5.6\n"
	for name, tc := range map[string]struct {
		body   string
		reason string // "" for a file that is read
	}{
		"every section Bundler writes": {every, ""},
		"CRLF line ends":               {strings.ReplaceAll(every, "\n", "\r\n"), ""},
		// Bundler 4.1's lockfile_generator.rb writes these three.
		"overrides":                       {gem + "\nOVERRIDES\n  rack (>= 2)\n", ""},
		"content addresses and Ruby ABIs": {gem + "\nCONTENT ADDRESSES\n  ast (2.4.2-x86_64-linux) 0123456789abcdef abi=3.4\n\nRUBY ABIS\n  3.4\n", ""},
		"a merge conflict":                {conflicted(false), `line 5: "<<<<<<< HEAD" is no section`},
		"a merge conflict, diff3":         {conflicted(true), `line 5: "<<<<<<< HEAD" is no section`},
		"a separator left behind":         {gem + "=======\n    puma (5.0.0)\n", `line 6: "=======" is no section`},
		"a stray word at the end":         {every + "leftover\n", `"leftover" is no section`},
		"a header in lower case":          {gem + "platforms\n  ruby\n", `line 6: "platforms" is no section`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			code, doc, stderr := scanEntries(t, entriesDB(t), "dir:"+dir)
			if tc.reason == "" {
				if code != 0 || len(doc.Unread) != 0 || doc.Summary.Evaluated != 2 {
					t.Errorf("exit %d, unread %+v, %d evaluated; want 0, none, 2\n%s", code, doc.Unread, doc.Summary.Evaluated, stderr)
				}
				return
			}
			if code != 2 || len(doc.Unread) != 1 || doc.Unread[0].Path != "Gemfile.lock" || !strings.Contains(doc.Unread[0].Reason, tc.reason) || doc.Summary.Evaluated != 0 {
				t.Errorf("exit %d, unread %+v, %d evaluated; want 2, one entry with %q, 0\n%s", code, doc.Unread, doc.Summary.Evaluated, tc.reason, stderr)
			}
		})
	}
}
