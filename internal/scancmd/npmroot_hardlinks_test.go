package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
)

// A hardlink under an npm root, or in a moved root's physical directory,
// that is not a package.json is the wide reader's: Python metadata is read,
// an archive is listed unread, a Plug'n'Play loader is named (Codex review
// 2026-12-14, P1-2; found independently as N-LINK-1 for the moved root).
func TestProbes_HardlinksUnderNpmRootsAreReadByKind(t *testing.T) {
	const npmPy = "usr/lib/node_modules/tool/venv/lib/python3.12/site-packages/aio-1.0.dist-info/METADATA"
	const movedPy = "opt/new-global/node_modules/tool/venv/lib/python3.12/site-packages/aio-1.0.dist-info/METADATA"
	const npmJar = "usr/lib/node_modules/tool/vendor/tool.jar"
	const npmPnp = "opt/app-root/src/node_modules/tool/.pnp.cjs"
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		{name: "root/store/py", body: pyMeta("aio", "1.0")},
		{name: "root/store/jar", body: []byte("PK")},
		{name: "root/store/pnp", body: []byte("x")},
		{name: "root/store/mm", body: pj("mm", "1.0.0")},
		{name: npmPy, link: "root/store/py", hard: true},
		{name: movedPy, link: "root/store/py", hard: true},
		{name: npmJar, link: "root/store/jar", hard: true},
		{name: npmPnp, link: "root/store/pnp", hard: true},
		// still the root rules': a hardlinked installed package.json, under a
		// root and under a moved root
		{name: "usr/lib/node_modules/mm/package.json", link: "root/store/mm", hard: true},
		{name: "opt/new-global/node_modules/mm2/package.json", link: "root/store/mm", hard: true},
		{name: "usr/local/lib", link: "/opt/new-global"},
	})}}
	pkgs, _, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pkgs {
		for _, l := range p.Locations {
			got = append(got, p.Ecosystem+" "+p.Name+"@"+p.Version+" @ "+l.Path)
		}
	}
	sort.Strings(got)
	wantInventory(t, got,
		"PyPI aio@1.0 @ "+npmPy,
		"PyPI aio@1.0 @ "+movedPy,
		"npm mm@1.0.0 @ usr/lib/node_modules/mm/package.json",
		"npm mm@1.0.0 @ usr/local/lib/node_modules/mm2/package.json",
	)
	unread := map[string]bool{}
	for _, u := range img.Unresolved() {
		unread[u.Path] = true
	}
	if !unread[npmJar] {
		t.Errorf("unread = %+v, want the hardlinked archive under the npm root", img.Unresolved())
	}
	for _, s := range scope {
		switch s.Ecosystem {
		case "npm":
			if len(s.Unreadable) != 1 || s.Unreadable[0] != npmPnp {
				t.Errorf("npm unreadable = %v, want the hardlinked loader", s.Unreadable)
			}
		case "Maven":
			if s.State != "partial" || s.Archives == nil || *s.Archives != 1 {
				t.Errorf("Maven = %s archives %v, want partial / 1", s.State, s.Archives)
			}
		}
	}
}

// The caller's test, through the scan: the same bytes as a hardlink under a
// global npm root reach the inventory or the strict gate, as they do as a
// regular file. Before, both scans were exit 0 with nothing read and nothing
// listed.
func TestRun_HardlinksUnderAGlobalNpmRootReachTheScan(t *testing.T) {
	const py = "usr/lib/node_modules/worker/venv/lib/python3.12/site-packages/aio-1.0.dist-info/METADATA"
	const jar = "usr/local/lib/node_modules/tool/vendor/tool.jar"
	// Every ecosystem the image holds is in the database, so the strict
	// gate's exit is about the archive and nothing else.
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-link-0000-0001", Kind: advisory.KindVulnerability, Database: "GHSA",
		Affected: []advisory.Affected{{Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core",
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.15.0"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19", "Maven", "PyPI"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, hard := range []bool{false, true} {
		entries := []probeLayerEntry{
			{name: "root/store/py", body: pyMeta("aio", "1.0")},
			{name: "root/store/blob", body: jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)},
		}
		if hard {
			entries = append(entries, probeLayerEntry{name: py, link: "root/store/py", hard: true},
				probeLayerEntry{name: jar, link: "root/store/blob", hard: true})
		} else {
			entries = append(entries, probeLayerEntry{name: py, body: pyMeta("aio", "1.0")},
				probeLayerEntry{name: jar, body: jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)})
		}
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), entries)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), db, "docker-archive:"+tarPath,
			Options{Output: "json", FailOnIncomplete: true, ListPackages: true}, &out, &errOut)
		var doc struct {
			Packages []struct{ Name, Ecosystem string } `json:"packages"`
			Findings []struct {
				Package struct{ Name string } `json:"package"`
			} `json:"findings"`
			Unread []struct {
				Path string `json:"path"`
			} `json:"unread"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("hard=%v: %v\n%s", hard, err, errOut.String())
		}
		hasPy := false
		for _, p := range doc.Packages {
			hasPy = hasPy || (p.Ecosystem == "PyPI" && p.Name == "aio")
		}
		if !hasPy {
			t.Errorf("hard=%v: packages %+v lack the Python distribution under the npm root", hard, doc.Packages)
		}
		if !hard {
			// The archive is read and its library found; nothing is unread.
			if code != 0 || len(doc.Findings) != 1 || doc.Findings[0].Package.Name != "org.apache.logging.log4j:log4j-core" {
				t.Errorf("regular: exit %d, findings %+v; want 0 with log4j-core\n%s", code, doc.Findings, errOut.String())
			}
			continue
		}
		// A hardlinked archive is not read forward (D193): it is listed
		// unread and the strict gate fails, where it was silently absent.
		listed := false
		for _, u := range doc.Unread {
			listed = listed || u.Path == jar
		}
		if !listed || code != 2 {
			t.Errorf("hardlinked: exit %d, unread %+v; want 2 with %s listed", code, doc.Unread, jar)
		}
	}
}
