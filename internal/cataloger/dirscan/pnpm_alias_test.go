package dirscan

import (
	"strings"
	"testing"
)

const pnpmHead = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: 4.17.15\n        version: 4.17.15\n"

// QA 2026-12-02 E4. pnpm's YAML loader resolves an alias, so `packages:
// *table` is the anchored map; yaml.v3 keeps it as an alias node and the
// reader skipped it as "not a mapping", returning an empty scan that looked
// complete. Both spellings now read the same package; an empty map is still
// empty, a packages: that is not a map is refused, and a merge key is named
// rather than read or dropped.
func TestParse_QA1202_E4_PnpmPackagesWrittenAsAnAliasIsRead(t *testing.T) {
	for _, tt := range []struct {
		name, lock string
		want       string
		unread     bool
		unusable   string
	}{
		{"literal", pnpmHead + "packages:\n  lodash@4.17.15:\n    resolution: {integrity: sha512-aaaa}\n", "lodash@4.17.15", false, ""},
		{"alias", pnpmHead + "x-table: &table\n  lodash@4.17.15:\n    resolution: {integrity: sha512-aaaa}\npackages: *table\n", "lodash@4.17.15", false, ""},
		{"aliased entry and resolution", pnpmHead + "x-res: &res {integrity: sha512-aaaa}\nx-entry: &entry\n  resolution: *res\npackages:\n  lodash@4.17.15: *entry\n", "lodash@4.17.15", false, ""},
		{"aliased key", pnpmHead + "x-key: &k lodash@4.17.15\npackages:\n  *k : {resolution: {integrity: sha512-aaaa}}\n", "lodash@4.17.15", false, ""},
		{"empty map", "lockfileVersion: '9.0'\npackages: {}\n", "", false, ""},
		{"null", "lockfileVersion: '9.0'\npackages:\n", "", false, ""},
		{"a list", "lockfileVersion: '9.0'\npackages:\n  - lodash@4.17.15\n", "", true, ""},
		{"merge key", pnpmHead + "x-table: &table\n  lodash@4.17.15:\n    resolution: {integrity: sha512-aaaa}\npackages:\n  <<: *table\n", "", false, "<<"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target, _, found, err := Parse(writeTree(t, map[string]string{"pnpm-lock.yaml": tt.lock}))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			var names []string
			for _, p := range target.Packages {
				names = append(names, p.Name+"@"+p.Version)
			}
			if got := strings.Join(names, " "); got != tt.want {
				t.Errorf("packages = %q, want %q", got, tt.want)
			}
			if got := len(found.Unread) != 0; got != tt.unread {
				t.Errorf("unread = %+v, want unread %v", found.Unread, tt.unread)
			}
			var lines []string
			for _, u := range found.Unusable {
				lines = append(lines, u.Line)
				if u.Line == "<<" && !strings.Contains(u.Reason, "merge key") {
					t.Errorf("merge key disclosed as %q, want it named as a merge key", u.Reason)
				}
			}
			if got := strings.Join(lines, " "); got != tt.unusable {
				t.Errorf("unusable = %q, want %q", got, tt.unusable)
			}
		})
	}
}
