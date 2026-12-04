package npmlock

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// QA 2026-12-04, the B5 follow-up: which node_modules link entries are
// confirmed project code (not counted) and which keep the not-evaluated
// count. The scan-level effect is held in scancmd; these rows reach the
// branches of confirmLink the scan tests do not separate.
func TestParse_QA1204_LinkConfirmation(t *testing.T) {
	member := `{"name":"widget","version":"1.0.0"}`
	for _, tt := range []struct {
		name       string
		entries    string
		dirs       []string // directories created with a package.json
		wantTarget string   // non-empty: confirmed, pointing here
		wantComps  int
		wantReason string
	}{
		{"confirmed", `"node_modules/widget":{"resolved":"packages/widget","link":true},"packages/widget":` + member,
			[]string{"packages/widget"}, "packages/widget", 0, localLinkReason},
		{"member sorts before its link", `"apps/widget":` + member + `,"node_modules/widget":{"resolved":"apps/widget","link":true}`,
			[]string{"apps/widget"}, "apps/widget", 0, localLinkReason},
		{"resolved spelled unclean", `"node_modules/widget":{"resolved":"./packages//widget","link":true},"packages/widget":` + member,
			[]string{"packages/widget"}, "packages/widget", 0, localLinkReason},
		{"nested link", `"packages/a/node_modules/widget":{"resolved":"packages/widget","link":true},"packages/a":{"name":"a","version":"1.0.0"},"packages/widget":` + member,
			[]string{"packages/widget", "packages/a"}, "packages/widget", 0, localLinkReason},
		{"directory missing", `"node_modules/widget":{"resolved":"packages/widget","link":true},"packages/widget":` + member,
			nil, "", 1, "was not found"},
		{"entry missing", `"node_modules/widget":{"resolved":"packages/widget","link":true}`,
			[]string{"packages/widget"}, "", 1, "was not found"},
		{"escapes through a clean", `"node_modules/widget":{"resolved":"packages/../../widget","link":true},"../widget":` + member,
			[]string{"packages/widget"}, "", 1, "cannot be confirmed"},
		{"drive-qualified", `"node_modules/widget":{"resolved":"C:/widget","link":true},"C:/widget":` + member,
			[]string{"packages/widget"}, "", 1, "cannot be confirmed"},
		{"no resolved", `"node_modules/widget":{"link":true}`,
			[]string{"packages/widget"}, "", 1, "cannot be confirmed"},
		{"the project root itself", `"node_modules/widget":{"resolved":".","link":true}`,
			nil, "", 1, "cannot be confirmed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, d := range tt.dirs {
				if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(d), "package.json"), []byte(member), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			lock := filepath.Join(dir, "package-lock.json")
			body := `{"lockfileVersion":3,"packages":{"":{"name":"root"},` + tt.entries + `}}`
			if err := os.WriteFile(lock, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			pkgs, stats, skipped, err := Parse(lock)
			if err != nil {
				t.Fatal(err)
			}
			if len(pkgs) != 0 {
				t.Errorf("packages = %+v, want none", pkgs)
			}
			if stats.Components != tt.wantComps || stats.SkippedNoVersion != tt.wantComps {
				t.Errorf("stats = %+v, want components and no-version both %d", stats, tt.wantComps)
			}
			var link *Skipped
			for i := range skipped {
				if skipped[i].Name == "widget" && strings.Contains(skipped[i].Reason, "link") {
					link = &skipped[i]
				}
				// A confirmed member is named on its link's line only.
				if tt.wantTarget != "" && skipped[i].Name == "widget" && skipped[i].Reason == localDirReason {
					t.Errorf("confirmed member also disclosed as a directory to pin: %+v", skipped[i])
				}
			}
			if link == nil {
				t.Fatalf("skipped = %+v, want the widget link named", skipped)
			}
			if link.LinkTarget != tt.wantTarget || !strings.Contains(link.Reason, tt.wantReason) {
				t.Errorf("link = %+v, want target %q and reason containing %q", *link, tt.wantTarget, tt.wantReason)
			}
		})
	}
}
