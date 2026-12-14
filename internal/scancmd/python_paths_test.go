package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// pyPackagesOf scans the image and returns its PyPI packages as
// "name@version @ location ...", with the exit code under the strict gate.
func pyPackagesOf(t *testing.T, layers ...[]probeLayerEntry) ([]string, int, string) {
	t.Helper()
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, layers...)
	var out, errOut bytes.Buffer
	code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json", ListPackages: true}, &out, &errOut)
	var doc struct {
		Packages []struct {
			Name, Version, Ecosystem string
			Locations                []struct{ Path string }
		} `json:"packages"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	var got []string
	for _, p := range doc.Packages {
		if p.Ecosystem != "PyPI" {
			continue
		}
		var locs []string
		for _, l := range p.Locations {
			locs = append(locs, l.Path)
		}
		sort.Strings(locs)
		got = append(got, p.Name+"@"+p.Version+" @ "+strings.Join(locs, " "))
	}
	sort.Strings(got)
	return got, code, out.String()
}

// Codex review 2026-12-14, R1, the caller's test: a distribution installed
// for a free-threaded interpreter is read, in the fixed site directory and
// in a virtual environment, and the interpreter itself is named as a
// runtime. Under python3.13t all three were absent.
func TestRun_AFreeThreadedPythonIsRead(t *testing.T) {
	got, _, out := pyPackagesOf(t, append(alpineLayer(),
		probeLayerEntry{name: "usr/local/lib/python3.13t/site-packages/aio-1.0.dist-info/METADATA", body: pyMeta("aio", "1.0")},
		probeLayerEntry{name: "opt/venv/lib/python3.13t/site-packages/flaskish-2.0.dist-info/METADATA", body: pyMeta("flaskish", "2.0")},
		probeLayerEntry{name: "opt/x/lib/python3.13tools/site-packages/nope-9.dist-info/METADATA", body: pyMeta("nope", "9")},
		probeLayerEntry{name: "usr/local/bin/python3.13t", mode: 0o755, body: elfNamed("x")},
	))
	wantInventory(t, got,
		"aio@1.0 @ usr/local/lib/python3.13t/site-packages/aio-1.0.dist-info/METADATA",
		"flaskish@2.0 @ opt/venv/lib/python3.13t/site-packages/flaskish-2.0.dist-info/METADATA")
	if !strings.Contains(out, `"path": "usr/local/bin/python3.13t"`) {
		t.Errorf("the free-threaded interpreter is not among unpackagedRuntimes:\n%s", out)
	}
}

// R2, the caller's test: a distribution with a dist-info and an egg-info in
// one site directory is one package, whether both are regular files or one
// is a hardlink, in one layer or two. The same distribution in another
// environment is another package.
func TestRun_OneInstallIsOnePackageHoweverItsMetadataIsLinked(t *testing.T) {
	const site = "usr/lib/python3.11/site-packages/"
	const dist, egg = site + "requests-2.25.0.dist-info/METADATA", site + "requests-2.25.0.egg-info/PKG-INFO"
	const venv = "opt/venv/lib/python3.11/site-packages/requests-2.25.0.dist-info/METADATA"
	meta := pyMeta("requests", "2.25.0")
	one := []string{"requests@2.25.0 @ " + dist + " " + egg}
	for name, layers := range map[string][][]probeLayerEntry{
		"two regular files":       {append(alpineLayer(), probeLayerEntry{name: dist, body: meta}, probeLayerEntry{name: egg, body: meta})},
		"the egg-info a hardlink": {append(alpineLayer(), probeLayerEntry{name: dist, body: meta}, probeLayerEntry{name: egg, link: dist, hard: true})},
		"the dist-info a hardlink to a store": {append(alpineLayer(), probeLayerEntry{name: "root/cache/m", body: meta},
			probeLayerEntry{name: dist, link: "root/cache/m", hard: true}, probeLayerEntry{name: egg, body: meta})},
		"both hardlinks": {append(alpineLayer(), probeLayerEntry{name: "root/cache/m", body: meta},
			probeLayerEntry{name: dist, link: "root/cache/m", hard: true}, probeLayerEntry{name: egg, link: "root/cache/m", hard: true})},
		"the hardlink in a later layer": {append(alpineLayer(), probeLayerEntry{name: dist, body: meta}),
			{{name: egg, link: dist, hard: true}}},
	} {
		got, _, _ := pyPackagesOf(t, layers...)
		if strings.Join(got, "\n") != strings.Join(one, "\n") {
			t.Errorf("%s: PyPI packages =\n  %s\nwant one package at both files", name, strings.Join(got, "\n  "))
		}
	}
	// Another environment's copy is another install, linked or not.
	got, _, _ := pyPackagesOf(t, append(alpineLayer(), probeLayerEntry{name: dist, body: meta},
		probeLayerEntry{name: venv, link: dist, hard: true}))
	wantInventory(t, got, "requests@2.25.0 @ "+dist, "requests@2.25.0 @ "+venv)
}
