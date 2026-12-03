package scancmd

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source"
)

// QA 2026-12-03 L1: dpkg's journal under var/lib/dpkg/updates is applied over
// status the way dpkg reads its own database.

func debStanza(name, version, status string) string {
	return "Package: " + name + "\nStatus: " + status + "\nArchitecture: amd64\nVersion: " + version + "\n\n"
}

func journalImage(t *testing.T, files map[string]string) *source.Image {
	t.Helper()
	all := map[string]string{osReleasePath: osReleaseDebian12}
	for k, v := range files {
		all[k] = v
	}
	return &source.Image{Layers: []source.Layer{imageLayer(t, "sha256:deb", all)}}
}

func inventory(t *testing.T, img *source.Image) (map[string]string, map[string]string, int) {
	t.Helper()
	target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	vers, paths := map[string]string{}, map[string]string{}
	for _, p := range target.Packages {
		vers[p.Name] = p.Version
		if len(p.Locations) > 0 {
			paths[p.Name] = p.Locations[0].Path
		}
	}
	return vers, paths, stats.SkippedNoVersion
}

func TestCatalogFromImage_DpkgJournalIsApplied(t *testing.T) {
	hello := debStanza("hello", "2.10-3", "install ok installed")
	curl := debStanza("curl", "7.88.1-10+deb12u2", "install ok installed")
	for _, tc := range []struct {
		name     string
		files    map[string]string
		want     map[string]string
		wantPath map[string]string
		noted    bool
	}{
		{"checkpointed", map[string]string{dpkgDBPath: hello + curl},
			map[string]string{"hello": "2.10-3", "curl": "7.88.1-10+deb12u2"}, map[string]string{"curl": "/var/lib/dpkg/status"}, false},
		{"installed in the journal", map[string]string{dpkgDBPath: hello, dpkgUpdatesDir + "/0000": curl},
			map[string]string{"hello": "2.10-3", "curl": "7.88.1-10+deb12u2"}, map[string]string{"curl": "/var/lib/dpkg/updates/0000"}, false},
		{"removed in the journal", map[string]string{dpkgDBPath: hello + curl, dpkgUpdatesDir + "/0000": debStanza("curl", "7.88.1-10+deb12u2", "deinstall ok config-files")},
			map[string]string{"hello": "2.10-3"}, nil, false},
		{"a write in progress is not read", map[string]string{dpkgDBPath: hello, dpkgUpdatesDir + "/tmp.i": curl},
			map[string]string{"hello": "2.10-3"}, nil, false},
		{"applied in name order", map[string]string{dpkgDBPath: hello,
			dpkgUpdatesDir + "/0001": debStanza("curl", "7.88.1-10+deb12u5", "install ok installed"),
			dpkgUpdatesDir + "/0000": curl},
			map[string]string{"hello": "2.10-3", "curl": "7.88.1-10+deb12u5"}, map[string]string{"curl": "/var/lib/dpkg/updates/0001"}, false},
		{"a journal dpkg refuses leaves status and is noted", map[string]string{dpkgDBPath: hello,
			dpkgUpdatesDir + "/0000": curl, dpkgUpdatesDir + "/00001": curl},
			map[string]string{"hello": "2.10-3"}, nil, true},
		{"a name longer than dpkg reads is refused", map[string]string{dpkgDBPath: hello,
			dpkgUpdatesDir + "/000000": curl},
			map[string]string{"hello": "2.10-3"}, nil, true},
		{"a record with no Package is refused", map[string]string{dpkgDBPath: hello,
			dpkgUpdatesDir + "/0000": curl + "Status: install ok installed\nVersion: 1\n\n"},
			map[string]string{"hello": "2.10-3"}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := journalImage(t, tc.files)
			vers, paths, _ := inventory(t, img)
			if len(vers) != len(tc.want) {
				t.Errorf("packages = %v, want %v", vers, tc.want)
			}
			for n, v := range tc.want {
				if vers[n] != v {
					t.Errorf("%s = %q, want %q (all: %v)", n, vers[n], v, vers)
				}
			}
			for n, p := range tc.wantPath {
				if paths[n] != p {
					t.Errorf("%s location = %q, want %q", n, paths[n], p)
				}
			}
			var noted []string
			for _, u := range img.Unresolved() {
				noted = append(noted, u.Path+": "+u.Reason)
			}
			hit := slices.ContainsFunc(noted, func(s string) bool { return strings.HasPrefix(s, "/var/lib/dpkg/updates: ") })
			if hit != tc.noted {
				t.Errorf("unresolved = %v, want the journal noted: %v", noted, tc.noted)
			}
		})
	}
}

// A package the journal installed was written by the journal's layer, not
// status's.
func TestCatalogFromImage_DpkgJournalPackageCarriesItsLayer(t *testing.T) {
	img := &source.Image{Layers: []source.Layer{
		imageLayer(t, "sha256:base", map[string]string{osReleasePath: osReleaseDebian12, dpkgDBPath: debStanza("hello", "2.10-3", "install ok installed")}),
		imageLayer(t, "sha256:upd", map[string]string{dpkgUpdatesDir + "/0000": debStanza("curl", "7.88.1-10+deb12u2", "install ok installed")}),
	}}
	target, _, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	layers := map[string]string{}
	for _, p := range target.Packages {
		layers[p.Name] = p.Locations[0].LayerDigest
	}
	if layers["curl"] != "sha256:upd" || layers["hello"] != "sha256:base" {
		t.Errorf("layers = %v, want curl from sha256:upd and hello from sha256:base", layers)
	}
}
