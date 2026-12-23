package scancmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Second review round, language-inventory-2. Bundler names the lock
// gems.locked where the project's file is gems.rb, and NuGet names it
// packages.<project>.lock.json where that file is there; both are the
// format already read, and each was passed over without a word.
func TestRun_LockfilesUnderTheirOtherNames(t *testing.T) {
	const (
		npm   = `{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"}}}`
		gems  = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nDEPENDENCIES\n  rack\n"
		nuget = `{"version":1,"dependencies":{"net8.0":{"Deployed.Lib":{"type":"Direct","resolved":"13.0.0"}}}}`
	)
	deep := "a/b/c/d/e/f/g/"
	for name, tc := range map[string]struct {
		file, body          string
		evaluated, findings int
		unread              string
	}{
		"gems.locked":                        {"gems.locked", gems, 1, 0, ""},
		"gems.locked, a merge conflict":      {"gems.locked", conflicted(false), 0, 0, "line 5"},
		"gems.locked, not a lockfile":        {"gems.locked", "", 0, 0, "not a Gemfile.lock"},
		"gems.locked, past the depth limit":  {deep + "gems.locked", gems, 0, 0, "depth limit"},
		"a project's NuGet lock":             {"packages.My.Web_App.lock.json", nuget, 1, 1, ""},
		"a project's NuGet lock, version 3":  {"packages.App.lock.json", `{"version":3,"net8.0":{}}`, 0, 0, "version 3"},
		"a project's NuGet lock, too deep":   {deep + "packages.App.lock.json", nuget, 0, 0, "depth limit"},
		"packages.lock.json (control)":       {"packages.lock.json", nuget, 1, 1, ""},
		"no project name":                    {"packages..lock.json", nuget, 0, 0, ""},
		"another tool's packages.json":       {"packages.App.json", nuget, 0, 0, ""},
		"another file ending in .lock.json":  {"mypackages.App.lock.json", nuget, 0, 0, ""},
		"gems.locked under a different case": {"Gems.locked", gems, 0, 0, ""},
		"a copy of it":                       {"gems.locked.bak", gems, 0, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for p, body := range map[string]string{"package-lock.json": npm, tc.file: tc.body} {
				p = filepath.Join(dir, filepath.FromSlash(p))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			code, doc, stderr := scanEntries(t, entriesDB(t), "dir:"+dir)
			want := 0
			if tc.unread != "" {
				want = 2
			}
			if code != want || doc.Summary.Evaluated != tc.evaluated || doc.Summary.Findings != tc.findings {
				t.Errorf("exit %d, %d evaluated, %d findings; want %d, %d, %d\n%s", code, doc.Summary.Evaluated, doc.Summary.Findings, want, tc.evaluated, tc.findings, stderr)
			}
			if tc.unread == "" && len(doc.Unread) != 0 {
				t.Errorf("unread = %+v, want none", doc.Unread)
			}
			if tc.unread != "" && (len(doc.Unread) != 1 || doc.Unread[0].Path != tc.file || !strings.Contains(doc.Unread[0].Reason, tc.unread)) {
				t.Errorf("unread = %+v, want %s: %q", doc.Unread, tc.file, tc.unread)
			}
		})
	}
}
