package dirscan

import "testing"

// QA 2026-12-03 J2, lockfile path. npm installs from a package-lock.json
// that starts with a UTF-8 BOM (its JSON reader strips one); this scan made
// the same file an unread manifest and exited 2 on a lockfile whose
// vulnerable package npm had just installed. A truncated document is still
// unread: only the mark is forgiven.
func TestParse_NPMLockWithABOMIsRead(t *testing.T) {
	bom := string([]byte{0xEF, 0xBB, 0xBF})
	lock := `{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz","integrity":"sha512-x"}}}`

	for _, tt := range []struct {
		name, body string
		wantPkg    bool
	}{
		{"plain", lock, true},
		{"utf-8 bom", bom + lock, true},
		{"bom then truncated", bom + lock[:40], false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"package-lock.json": tt.body})
			target, _, found, err := Parse(root)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			var got bool
			for _, p := range target.Packages {
				if p.Name == "lodash" && p.Version == "4.17.20" {
					got = true
				}
			}
			if got != tt.wantPkg {
				t.Errorf("lodash@4.17.20 cataloged = %v, want %v (packages %+v)", got, tt.wantPkg, target.Packages)
			}
			if unread := len(found.Unread) != 0; unread == tt.wantPkg {
				t.Errorf("unread = %+v, want unread only when the document is truncated", found.Unread)
			}
		})
	}
}
