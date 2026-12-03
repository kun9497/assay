package vex

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Load reads a document's revision: v0.2.0's integer version and
// last_updated, and v0.0.1's version string.
func TestLoad_ReadsTheRevision(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, body string
		version    int
		hasVersion bool
		updated    string
	}{
		{"v2", `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","timestamp":"2026-11-01T00:00:00Z","version":2,"last_updated":"2026-11-04T00:00:00Z","statements":[]}`, 2, true, "2026-11-04T00:00:00Z"},
		{"v1 string", `{"@context":"https://openvex.dev/ns","@id":"x","author":"a","timestamp":"2026-11-01T00:00:00Z","version":"3","statements":[]}`, 3, true, ""},
		{"absent", `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","statements":[]}`, 0, false, ""},
		{"not a number", `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"a","version":"two","statements":[]}`, 0, false, ""},
	} {
		p := filepath.Join(dir, tc.name+".json")
		if err := os.WriteFile(p, []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		d, err := Load(p)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if d.Version != tc.version || d.HasVersion != tc.hasVersion {
			t.Errorf("%s: version %d/%v, want %d/%v", tc.name, d.Version, d.HasVersion, tc.version, tc.hasVersion)
		}
		if tc.updated == "" {
			if d.HasLastUpdated {
				t.Errorf("%s: last_updated %v, want none", tc.name, d.LastUpdated)
			}
		} else if want, _ := time.Parse(time.RFC3339, tc.updated); !d.HasLastUpdated || !d.LastUpdated.Equal(want) {
			t.Errorf("%s: last_updated %v/%v, want %v", tc.name, d.LastUpdated, d.HasLastUpdated, want)
		}
	}
}
