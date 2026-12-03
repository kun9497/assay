package npmlock

import "testing"

func TestIsInstallPath(t *testing.T) {
	for key, want := range map[string]bool{
		"node_modules/a":                       true,
		"node_modules/@s/a":                    true,
		"node_modules/a/node_modules/b":        true,
		"packages/x/node_modules/b":            true,
		"packages/x":                           false,
		"../shared":                            false,
		"packages/node_modules_like":           false,
		"vendor/node_modules":                  false,
		"packages/node_modules-fork/lib/thing": false,
	} {
		if got := isInstallPath(key); got != want {
			t.Errorf("isInstallPath(%q) = %v, want %v", key, got, want)
		}
	}
}

// Node's lookup: the requester's own node_modules, then each ancestor's.
func TestResolveFrom(t *testing.T) {
	entries := map[string]packageEntry{
		"":                              {},
		"node_modules/a":                {},
		"node_modules/a/node_modules/b": {},
		"node_modules/a/node_modules/e": {},
		"node_modules/b":                {},
		"node_modules/e":                {},
		"node_modules/c":                {},
		"node_modules/@s/d":             {},
		"packages/w":                    {},
	}
	for _, tt := range []struct {
		from, name, want string
		ok               bool
	}{
		{"", "b", "node_modules/b", true},
		{"node_modules/a", "b", "node_modules/a/node_modules/b", true},
		{"node_modules/a", "c", "node_modules/c", true},
		{"node_modules/a/node_modules/b", "c", "node_modules/c", true},
		// The nearest ancestor wins over the root's hoisted copy.
		{"node_modules/a/node_modules/b", "e", "node_modules/a/node_modules/e", true},
		{"node_modules/@s/d", "b", "node_modules/b", true},
		{"packages/w", "c", "node_modules/c", true},
		{"", "@s/d", "node_modules/@s/d", true},
		{"node_modules/a", "missing", "", false},
	} {
		got, ok := resolveFrom(entries, tt.from, tt.name)
		if got != tt.want || ok != tt.ok {
			t.Errorf("resolveFrom(%q, %q) = %q %v, want %q %v", tt.from, tt.name, got, ok, tt.want, tt.ok)
		}
	}
}

// Every dependency map is read, and a registry spec never marks a key.
func TestRequestedSources(t *testing.T) {
	entries := map[string]packageEntry{
		"": {
			Dependencies:         map[string]string{"a": "^1.0.0"},
			DevDependencies:      map[string]string{"b": "https://host/b.tgz"},
			OptionalDependencies: map[string]string{"c": "git+https://host/c.git"},
			PeerDependencies:     map[string]string{"d": "file:../d"},
		},
		"node_modules/a": {}, "node_modules/b": {}, "node_modules/c": {}, "node_modules/d": {},
	}
	got := requestedSources(entries)
	want := map[string]SourceClass{"node_modules/b": SourceVCS, "node_modules/c": SourceVCS, "node_modules/d": SourceLocal}
	if len(got) != len(want) {
		t.Fatalf("requestedSources = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("requestedSources[%q] = %v, want %v", k, got[k], v)
		}
	}
}
