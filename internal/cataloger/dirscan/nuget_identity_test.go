package dirscan

import (
	"strings"
	"testing"
)

// QA 2026-12-02 E15. NuGet package ids are case-insensitive and its
// versions normalize (12.0.1 == 12.0.1.0), so two frameworks locking
// "Newtonsoft.Json" and "newtonsoft.json" at one release are one component:
// before, the scan cataloged two and reported the same GHSA twice. A real
// second version stays its own component, and the first spelling (sorted
// frameworks, then names) is the one reported.
func TestParse_NuGetLockCaseAndVersionSpellingsAreOneComponent(t *testing.T) {
	for _, tt := range []struct {
		name, lock string
		want       []string
	}{
		{"id case differs", `{"dependencies": {
  "net6.0": {"Newtonsoft.Json.Fixture": {"type": "Direct", "resolved": "12.0.1"}},
  "net7.0": {"newtonsoft.json.fixture": {"type": "Direct", "resolved": "12.0.1"}}}}`,
			[]string{"Newtonsoft.Json.Fixture@12.0.1"}},
		{"version spelling differs", `{"dependencies": {
  "net6.0": {"Newtonsoft.Json.Fixture": {"type": "Direct", "resolved": "12.0.1"}},
  "net7.0": {"newtonsoft.json.fixture": {"type": "Direct", "resolved": "12.0.1.0"}}}}`,
			[]string{"Newtonsoft.Json.Fixture@12.0.1"}},
		{"real second version", `{"dependencies": {
  "net6.0": {"Newtonsoft.Json.Fixture": {"type": "Direct", "resolved": "12.0.1"}},
  "net7.0": {"newtonsoft.json.fixture": {"type": "Direct", "resolved": "12.0.2"}}}}`,
			[]string{"Newtonsoft.Json.Fixture@12.0.1", "newtonsoft.json.fixture@12.0.2"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"packages.lock.json": tt.lock})
			target, stats, _, err := Parse(root)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			var got []string
			for _, p := range target.Packages {
				got = append(got, p.Name+"@"+p.Version)
			}
			if strings.Join(got, " ") != strings.Join(tt.want, " ") {
				t.Errorf("packages = %v, want %v", got, tt.want)
			}
			if stats.Components != len(tt.want) || stats.Cataloged != len(tt.want) {
				t.Errorf("stats = %+v, want %d components, all cataloged", stats, len(tt.want))
			}
		})
	}
}
