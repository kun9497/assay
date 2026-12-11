package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
)

// d180Inventory runs the application probes over layers (lowest first) and
// returns every npm and PyPI package as "ecosystem name@version @ path",
// one line per location, sorted, with the number of counted skips.
func d180Inventory(t *testing.T, layers ...[]probeLayerEntry) ([]string, int) {
	t.Helper()
	img := &source.Image{}
	for i, es := range layers {
		img.Layers = append(img.Layers, layerWithModes(t, "sha256:layer"+string(rune('a'+i)), es))
	}
	pkgs, stats, _, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range pkgs {
		if p.Ecosystem != "npm" && p.Ecosystem != "PyPI" {
			continue
		}
		for _, l := range p.Locations {
			out = append(out, p.Ecosystem+" "+p.Name+"@"+p.Version+" @ "+l.Path)
		}
	}
	sort.Strings(out)
	return out, stats.SkippedNoVersion
}

func pj(name, version string) []byte {
	return []byte(`{"name":"` + name + `","version":"` + version + `"}`)
}

func pyMeta(name, version string) []byte {
	return []byte("Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n\nbody\n")
}

func wantInventory(t *testing.T, got []string, want ...string) {
	t.Helper()
	sort.Strings(want)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("inventory =\n  %v\nwant\n  %v", got, want)
	}
}

// D180 rule 8 on the shape of a real Node application image (ghost:5): the
// application's tree is read wherever it is, the application's own manifest
// is a package, and what is not an install is not read as one.
func TestProbes_D180_NpmAnywhere(t *testing.T) {
	const app = "var/lib/ghost/versions/5.1.0"
	got, skipped := d180Inventory(t, []probeLayerEntry{
		{name: "usr/local/lib/node_modules/npm/package.json", body: pj("npm", "10.0.0")},
		// The application itself, outside every node_modules.
		{name: app + "/package.json", body: pj("ghost", "5.1.0")},
		// Its dependencies: top level, nested, scoped.
		{name: app + "/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		{name: app + "/node_modules/minimatch/node_modules/ms/package.json", body: pj("ms", "2.0.0")},
		{name: app + "/node_modules/@s/pkg/package.json", body: pj("@s/pkg", "1.2.3")},
		// Not installs: a module-type marker and a test fixture inside a
		// package. The fixture names a real package and version, so reading
		// it would show.
		{name: app + "/node_modules/minimatch/dist/cjs/package.json", body: []byte(`{"type":"commonjs"}`)},
		{name: app + "/node_modules/minimatch/test/fixtures/package.json", body: pj("lodash", "0.0.1")},
		{name: app + "/node_modules/.pnpm-ish/package.json", body: pj("dotdir", "1.0.0")},
		// Outside node_modules without a version: a directory's marker, no
		// package and no skip.
		{name: app + "/content/package.json", body: []byte(`{"private":true}`)},
		// An install without a version: a counted skip, as under the roots.
		{name: app + "/node_modules/broken/package.json", body: []byte(`{"name":"broken"}`)},
		// Symlinks are not followed: the application's second name, and
		// Debian's usr/share/node_modules -> nodejs.
		{name: "var/lib/ghost/current", link: "versions/5.1.0"},
		{name: "usr/share/nodejs/x/package.json", body: pj("x", "1.0.0")},
		{name: "usr/share/node_modules", link: "nodejs"},
		// A manifest that is itself a symlink is not a candidate.
		{name: "srv/node_modules/linked/package.json", link: "../../real.json"},
		// An application tree under a Python prefix is still the wide
		// match's: usr/lib is a root of the pass, and its match declines it.
		{name: "usr/lib/tool/node_modules/dep/package.json", body: pj("dep", "4.5.6")},
		// A standalone tool with no node_modules beside it.
		{name: "opt/yarn-v1.22.22/package.json", body: pj("yarn", "1.22.22")},
	})
	wantInventory(t, got,
		"npm npm@10.0.0 @ usr/local/lib/node_modules/npm/package.json",
		"npm ghost@5.1.0 @ "+app+"/package.json",
		"npm minimatch@3.0.4 @ "+app+"/node_modules/minimatch/package.json",
		"npm ms@2.0.0 @ "+app+"/node_modules/minimatch/node_modules/ms/package.json",
		"npm @s/pkg@1.2.3 @ "+app+"/node_modules/@s/pkg/package.json",
		"npm x@1.0.0 @ usr/share/nodejs/x/package.json",
		"npm dep@4.5.6 @ usr/lib/tool/node_modules/dep/package.json",
		"npm yarn@1.22.22 @ opt/yarn-v1.22.22/package.json",
	)
	if skipped != 1 {
		t.Errorf("counted skips = %d, want 1 (the install without a version, and nothing else)", skipped)
	}
}

// The same name and version at two paths is two packages, each at its own
// path (rule 1): a reader has to see which copy a finding is about.
func TestProbes_D180_TwoCopiesAreTwoPackages(t *testing.T) {
	got, _ := d180Inventory(t, []probeLayerEntry{
		{name: "app/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		{name: "srv/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		{name: "opt/a/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA", body: pyMeta("requests", "2.20.0")},
		{name: "opt/b/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA", body: pyMeta("requests", "2.20.0")},
	})
	wantInventory(t, got,
		"npm minimatch@3.0.4 @ app/node_modules/minimatch/package.json",
		"npm minimatch@3.0.4 @ srv/node_modules/minimatch/package.json",
		"PyPI requests@2.20.0 @ opt/a/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA",
		"PyPI requests@2.20.0 @ opt/b/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA",
	)
}

// An application tree a later layer took away is not installed, whichever
// way the layer says so. Each row's lower layer holds a vulnerable copy.
func TestProbes_D180_LayersDecideOutsideTheRoots(t *testing.T) {
	lower := []probeLayerEntry{
		{name: "app/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		{name: "opt/venv/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA", body: pyMeta("requests", "2.20.0")},
	}
	const npmAt = "npm minimatch@3.0.4 @ app/node_modules/minimatch/package.json"
	const pyAt = "PyPI requests@2.20.0 @ opt/venv/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA"
	for _, tc := range []struct {
		name  string
		upper []probeLayerEntry
		want  []string
	}{
		{"an unrelated layer (control)", []probeLayerEntry{{name: "etc/hostname", body: []byte("h")}}, []string{npmAt, pyAt}},
		{"whiteout of the trees", []probeLayerEntry{{name: "app/.wh.node_modules"}, {name: "opt/.wh.venv"}}, nil},
		{"opaque directories", []probeLayerEntry{{name: "app/.wh..wh..opq"}, {name: "opt/venv/.wh..wh..opq"}}, nil},
		{"ancestors replaced by symlinks, no whiteout",
			[]probeLayerEntry{{name: "app", link: "/srv/app"}, {name: "opt/venv", link: "/srv/venv"}}, nil},
		{"a regular file put at node_modules and at the dist-info",
			[]probeLayerEntry{{name: "app/node_modules", body: []byte("x")},
				{name: "opt/venv/lib/python3.12/site-packages/requests-2.20.0.dist-info", body: []byte("x")}}, nil},
		{"upgraded in place",
			[]probeLayerEntry{{name: "app/node_modules/minimatch/package.json", body: pj("minimatch", "9.9.9")},
				{name: "opt/venv/lib/python3.12/site-packages/.wh.requests-2.20.0.dist-info"},
				{name: "opt/venv/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA", body: pyMeta("requests", "2.31.0")}},
			[]string{"npm minimatch@9.9.9 @ app/node_modules/minimatch/package.json",
				"PyPI requests@2.31.0 @ opt/venv/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := d180Inventory(t, lower, tc.upper)
			wantInventory(t, got, tc.want...)
		})
	}
}

// One install, one package: a tree a fixed root reaches through a link is
// the package at the root's name, and is not read again at the name the
// files physically have, although that name is now inside what the pass
// reads.
func TestProbes_D180_ARootsInstallIsNotCountedTwice(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []probeLayerEntry
		want    []string
	}{
		{"the root's parent is a link to a tree shaped like node_modules",
			[]probeLayerEntry{
				{name: "opt/new-global/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
				{name: "usr/local/lib", link: "/opt/new-global"}},
			[]string{"npm minimatch@3.0.4 @ usr/local/lib/node_modules/minimatch/package.json"}},
		{"a package directory under the root is a link to a manifest outside node_modules",
			[]probeLayerEntry{
				{name: "opt/mm/package.json", body: pj("minimatch", "3.0.4")},
				{name: "usr/lib/node_modules/minimatch", link: "/opt/mm"}},
			[]string{"npm minimatch@3.0.4 @ usr/lib/node_modules/minimatch/package.json"}},
		{"the same, the target behind a link the pass did not record",
			[]probeLayerEntry{
				{name: "opt/release/mm/package.json", body: pj("minimatch", "3.0.4")},
				{name: "opt/current", link: "release"},
				{name: "usr/lib/node_modules/minimatch", link: "/opt/current/mm"}},
			[]string{"npm minimatch@3.0.4 @ usr/lib/node_modules/minimatch/package.json"}},
		{"a package directory under the root is a link to an install elsewhere",
			[]probeLayerEntry{
				{name: "srv/app/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
				{name: "usr/lib/node_modules/minimatch", link: "/srv/app/node_modules/minimatch"}},
			[]string{"npm minimatch@3.0.4 @ usr/lib/node_modules/minimatch/package.json"}},
		{"a hardlink under the root to a manifest elsewhere is two names, two packages",
			[]probeLayerEntry{
				{name: "opt/mm/package.json", body: pj("minimatch", "3.0.4")},
				{name: "usr/lib/node_modules/minimatch/package.json", link: "opt/mm/package.json", hard: true}},
			[]string{"npm minimatch@3.0.4 @ opt/mm/package.json",
				"npm minimatch@3.0.4 @ usr/lib/node_modules/minimatch/package.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := d180Inventory(t, tc.entries)
			wantInventory(t, got, tc.want...)
		})
	}
}

// Rule 4: a distribution's metadata in or beneath a python3 site directory
// anywhere. Python 2, and a directory merely called site-packages, stay out.
func TestProbes_D180_PythonAnywhere(t *testing.T) {
	const venv = "opt/venv/lib/python3.12/site-packages"
	const user = "home/airflow/.local/lib/python3.13/site-packages"
	got, skipped := d180Inventory(t, []probeLayerEntry{
		{name: "usr/lib/python3/dist-packages/pip-24.0.dist-info/METADATA", body: pyMeta("pip", "24.0")},
		{name: venv + "/requests-2.20.0.dist-info/METADATA", body: pyMeta("requests", "2.20.0")},
		{name: venv + "/old-1.0.egg-info/PKG-INFO", body: pyMeta("old", "1.0")},
		{name: venv + "/single-2.0.egg-info", body: pyMeta("single", "2.0")},
		// A dist-info and a stale egg-info of one distribution in one
		// directory are one package with both locations.
		{name: user + "/twice-3.0.dist-info/METADATA", body: pyMeta("twice", "3.0")},
		{name: user + "/twice-3.0.egg-info/PKG-INFO", body: pyMeta("twice", "3.0")},
		// A copy a package carries inside itself, at any depth.
		{name: user + "/ray/_private/thirdparty_files/aiohttp-3.14.3.dist-info/METADATA", body: pyMeta("aiohttp", "3.14.3")},
		{name: "usr/lib/python3/dist-packages/setuptools/_vendor/zipp-3.19.dist-info/METADATA", body: pyMeta("zipp", "3.19")},
		// The lib64 twin of a venv is a symlink, not a second tree.
		{name: "opt/venv/lib64", link: "lib"},
		// Not read: Python 2, no interpreter directory, other files.
		{name: "opt/py2/lib/python2.7/site-packages/legacy-1.0.dist-info/METADATA", body: pyMeta("legacy", "1.0")},
		{name: "srv/site-packages/loose-1.0.dist-info/METADATA", body: pyMeta("loose", "1.0")},
		{name: venv + "/requests-2.20.0.dist-info/RECORD", body: []byte("x")},
		// No version: a counted skip.
		{name: venv + "/noversion-0.dist-info/METADATA", body: []byte("Name: noversion\n\n")},
	})
	wantInventory(t, got,
		"PyPI pip@24.0 @ usr/lib/python3/dist-packages/pip-24.0.dist-info/METADATA",
		"PyPI requests@2.20.0 @ "+venv+"/requests-2.20.0.dist-info/METADATA",
		"PyPI old@1.0 @ "+venv+"/old-1.0.egg-info/PKG-INFO",
		"PyPI single@2.0 @ "+venv+"/single-2.0.egg-info",
		"PyPI twice@3.0 @ "+user+"/twice-3.0.dist-info/METADATA",
		"PyPI twice@3.0 @ "+user+"/twice-3.0.egg-info/PKG-INFO",
		"PyPI aiohttp@3.14.3 @ "+user+"/ray/_private/thirdparty_files/aiohttp-3.14.3.dist-info/METADATA",
		"PyPI zipp@3.19 @ usr/lib/python3/dist-packages/setuptools/_vendor/zipp-3.19.dist-info/METADATA",
	)
	if skipped != 1 {
		t.Errorf("counted skips = %d, want 1 (the metadata without a version)", skipped)
	}
}

// Rule 3: a manifest whose own name is a hardlink entry is read. pnpm links
// package files from its store and uv from its cache; when the store sorts
// first in the layer, every manifest name is the link and the bytes sit at a
// name no rule matches. The same tree read as 0 of its packages.
func TestProbes_D180_HardlinkedManifestsAreRead(t *testing.T) {
	const npmName = "usr/src/app/node_modules/.pnpm/minimatch@3.0.4/node_modules/minimatch/package.json"
	const pyName = "srv/app/.venv/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA"
	store := []probeLayerEntry{
		{name: "root/.cache/uv/archive-v0/abc/requests-2.20.0.dist-info/METADATA", body: pyMeta("requests", "2.20.0")},
		{name: "root/.local/share/pnpm/store/v3/files/9e/16c5", body: pj("minimatch", "3.0.4")},
	}
	links := []probeLayerEntry{
		{name: pyName, link: "root/.cache/uv/archive-v0/abc/requests-2.20.0.dist-info/METADATA", hard: true},
		{name: npmName, link: "root/.local/share/pnpm/store/v3/files/9e/16c5", hard: true},
		// pnpm's top-level name is a symlink to the install: not followed,
		// so the package is not counted a second time.
		{name: "usr/src/app/node_modules/minimatch", link: ".pnpm/minimatch@3.0.4/node_modules/minimatch"},
	}
	both := []string{"npm minimatch@3.0.4 @ " + npmName, "PyPI requests@2.20.0 @ " + pyName}

	t.Run("store and links in one layer", func(t *testing.T) {
		got, _ := d180Inventory(t, append(append([]probeLayerEntry{}, store...), links...))
		wantInventory(t, got, both...)
	})
	t.Run("store in a lower layer", func(t *testing.T) {
		got, _ := d180Inventory(t, store, links)
		wantInventory(t, got, both...)
	})
	t.Run("the linked names whited out above", func(t *testing.T) {
		got, _ := d180Inventory(t, append(append([]probeLayerEntry{}, store...), links...),
			[]probeLayerEntry{{name: "usr/src/.wh.app"}, {name: "srv/.wh.app"}})
		wantInventory(t, got)
	})
	t.Run("a link whose target is not in the image is unread, not silent", func(t *testing.T) {
		img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
			{name: npmName, link: "root/store/gone", hard: true}})}}
		pkgs, _, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(pkgs) != 0 {
			t.Errorf("packages = %v, want none", pkgs)
		}
		if un := img.Unresolved(); len(un) != 1 || un[0].Path != npmName {
			t.Errorf("unread = %+v, want the hardlink's own name", un)
		}
		for _, s := range scope {
			if s.Ecosystem == "npm" && s.State != "partial" {
				t.Errorf("npm scope = %q, want partial", s.State)
			}
		}
	})
}

// Rule 2, through the scan: outside the roots a manifest an OS package
// installed is left to the OS inventory; under a root D162's rule stands
// and the copy is reported with its owner.
func TestRun_D180_OSOwnedManifestsOutsideTheRootsAreNotReported(t *testing.T) {
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:nodejs-minimatch\nV:3.0.4-r0\nA:noarch\no:nodejs-minimatch\n" +
		"F:usr/share/webapp/node_modules/minimatch\nR:package.json\n" +
		"F:usr/lib/node_modules/minimatch\nR:package.json\n\n"
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: "usr/share/webapp/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		{name: "usr/lib/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		{name: "app/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
	})
	var out, errOut bytes.Buffer
	high := severity.High
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOn: &high}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1 (the application's own copy is a critical finding)\nstderr: %s", code, errOut.String())
	}
	var paths []string
	for _, f := range decodeProbe(t, out.String()).Findings {
		if f.Package.Name == "minimatch" {
			for _, l := range f.Package.Locations {
				paths = append(paths, l.Path)
			}
		}
	}
	sort.Strings(paths)
	want := []string{"app/node_modules/minimatch/package.json", "usr/lib/node_modules/minimatch/package.json"}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("minimatch finding locations = %v, want %v (the apk-owned copy outside the roots left to the OS inventory)", paths, want)
	}
}

// Rules 5 and 7, through the scan: what is counted and not read shows in
// every place a reader looks -- the JSON record, the stderr note and the
// table on stdout -- and changes no counter and no exit code, under the
// strict gate too.
func TestRun_D180_ArchivesAndPlugAndPlayAreNamedNotRead(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath,
		append(alpineLayer(),
			probeLayerEntry{name: "app/lib/a.jar", body: []byte("PK")},
			probeLayerEntry{name: "app/lib/b.WAR", body: []byte("PK")},
			probeLayerEntry{name: "app/lib/gone.jar", body: []byte("PK")},
			probeLayerEntry{name: "usr/lib/jvm/x/lib/c.ear", body: []byte("PK")},
			probeLayerEntry{name: "app/lib/notes.jar.txt", body: []byte("x")},
			probeLayerEntry{name: "srv/web/.pnp.cjs", body: []byte("x")}),
		[]probeLayerEntry{{name: "app/lib/.wh.gone.jar"}})

	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0: an unread archive is a statement of scope, not an incomplete check\nstderr: %s", code, errOut.String())
	}
	var doc struct {
		Summary struct {
			Components   int `json:"components"`
			NotEvaluated int `json:"notEvaluated"`
		} `json:"summary"`
		InventoryScope struct {
			ApplicationScope []struct {
				Ecosystem  string   `json:"ecosystem"`
				State      string   `json:"state"`
				Reach      string   `json:"reach"`
				OSOwned    *int     `json:"osOwned"`
				Archives   *int     `json:"archives"`
				Unreadable []string `json:"unreadable"`
			} `json:"applicationScope"`
		} `json:"inventoryScope"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Components != 1 || doc.Summary.NotEvaluated != 0 {
		t.Errorf("summary = %+v, want the OS package alone and nothing not evaluated", doc.Summary)
	}
	seen := map[string]bool{}
	for _, a := range doc.InventoryScope.ApplicationScope {
		seen[a.Ecosystem] = true
		switch a.Ecosystem {
		case "npm":
			if a.Reach != "image" || a.OSOwned == nil || *a.OSOwned != 0 || !reflect.DeepEqual(a.Unreadable, []string{"srv/web/.pnp.cjs"}) {
				t.Errorf("npm record = %+v, want reach image, osOwned 0 present, the loader unreadable", a)
			}
		case "PyPI":
			if a.Reach != "image" || a.OSOwned == nil {
				t.Errorf("PyPI record = %+v, want reach image and osOwned present", a)
			}
		case "Go":
			if a.Reach != "image" || a.OSOwned == nil || *a.OSOwned != 0 || a.Archives != nil {
				t.Errorf("Go record = %+v, want reach image, osOwned 0 present, no archive count", a)
			}
		case "Maven":
			// a.jar, b.WAR and c.ear; gone.jar is whited out, notes.jar.txt
			// is not an archive.
			if a.State != "not-read" || a.Archives == nil || *a.Archives != 3 {
				t.Errorf("Maven record = %+v, want not-read with 3 archives", a)
			}
		}
	}
	for _, eco := range []string{"npm", "PyPI", "Go", "Maven"} {
		if !seen[eco] {
			t.Errorf("no %s record", eco)
		}
	}
	for _, want := range []string{
		"Java packages (3 jar, war or ear file(s) in the image)",
		"the npm packages of 1 Yarn Plug'n'Play install(s) (.pnp.cjs)",
	} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr note lacks %q:\n%s", want, errOut.String())
		}
	}

	// The table: the line is on stdout, where the summary's "0 not
	// evaluated" is.
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{}, &out, &errOut); code != 0 {
		t.Fatalf("table exit = %d\n%s", code, errOut.String())
	}
	const line = "not read: 3 Java archive(s) (jar, war, ear) in the image; scan an SBOM of the image or the archives themselves for those\n"
	if !strings.Contains(out.String(), line) {
		t.Errorf("stdout lacks the archive line:\n%s", out.String())
	}

	// And an image with none prints no such line.
	plain := filepath.Join(t.TempDir(), "plain.tar")
	writeLayeredProbeImage(t, plain, alpineLayer())
	out.Reset()
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+plain, Options{}, &out, io.Discard); code != 0 {
		t.Fatalf("plain exit = %d", code)
	}
	if strings.Contains(out.String(), "Java archive") {
		t.Errorf("an image without archives printed the archive line:\n%s", out.String())
	}
}

// An archive is counted by name and never read: a jar far over the scan's
// budget costs nothing.
func TestRun_D180_ArchivesAreNotReadOrCharged(t *testing.T) {
	lowerLimit(t, &source.MaxScanBytes, 64<<10)
	lowerLimit(t, &source.MaxFileBytes, 16<<10)
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(),
		probeLayerEntry{name: "app/big.jar", body: bytes.Repeat([]byte{'x'}, 256<<10)}))
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0: the archive is not read\nstderr: %s", code, errOut.String())
	}
}

// The application's own findings reach the report and the gate: the
// customer's case, an image whose only vulnerable package is in the
// application's tree, exited 0 under the documented gate.
func TestRun_D180_ApplicationFindingsReachTheGate(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(),
		probeLayerEntry{name: "app/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")}))
	high := severity.High
	var out, errOut bytes.Buffer
	code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOn: &high, FailOnIncomplete: true}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want 1\nstderr: %s", code, errOut.String())
	}
	doc := decodeProbe(t, out.String())
	if len(doc.Findings) != 1 || doc.Findings[0].Package.Name != "minimatch" ||
		len(doc.Findings[0].Package.Locations) != 1 || doc.Findings[0].Package.Locations[0].Path != "app/node_modules/minimatch/package.json" ||
		doc.Findings[0].Package.Locations[0].LayerDigest == "" {
		t.Errorf("findings = %+v, want minimatch at the application's path with its layer", doc.Findings)
	}
}

// A moved root's physical tree stays the root's when a manifest in it is a
// hardlink: one package, at the root's name.
func TestProbes_D180_AHardlinkedManifestUnderAMovedRootIsOnePackage(t *testing.T) {
	got, _ := d180Inventory(t, []probeLayerEntry{
		{name: "opt/content/mm.json", body: pj("minimatch", "3.0.4")},
		{name: "opt/new-global/node_modules/minimatch/package.json", link: "opt/content/mm.json", hard: true},
		{name: "usr/local/lib", link: "/opt/new-global"},
	})
	wantInventory(t, got, "npm minimatch@3.0.4 @ usr/local/lib/node_modules/minimatch/package.json")
}

// What is not an install is not read at all, not read and then set aside:
// a package's own nested package.json files cost nothing against the scan's
// budget. ghost:5 holds 1,567 of them.
func TestRun_D180_NonInstallManifestsAreNotReadOrCharged(t *testing.T) {
	lowerLimit(t, &source.MaxScanBytes, 16<<10)
	entries := append(alpineLayer(), probeLayerEntry{name: "app/node_modules/x/package.json", body: pj("x", "1.0.0")})
	filler := bytes.Repeat([]byte{' '}, 1024)
	for i := 0; i < 64; i++ {
		entries = append(entries, probeLayerEntry{
			name: "app/node_modules/x/lib/m" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "/package.json",
			body: append([]byte(`{"type":"module"}`), filler...)})
	}
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, entries)
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0: 64 KiB of nested package.json files were read against a 16 KiB budget\nstderr: %s", code, errOut.String())
	}
}

// D180 review: a hardlinked manifest beneath one of the pass's other roots
// (usr/lib and usr/local/lib are Python's prefixes, usr/libexec a bin
// directory) was recorded as a link, handed to the npm root rules, which do
// nothing with it, and so read by nobody and reported by nobody.
func TestProbes_D180_HardlinkedManifestsUnderThePassesOtherRoots(t *testing.T) {
	got, _ := d180Inventory(t, []probeLayerEntry{
		{name: "root/.cache/uv/a/req-2.0.dist-info/METADATA", body: pyMeta("req", "2.0")},
		{name: "root/store/9e", body: pj("mm", "1.0.0")},
		// uv pip install --system: directly in a standard site directory.
		{name: "usr/local/lib/python3.12/site-packages/req-2.0.dist-info/METADATA", link: "root/.cache/uv/a/req-2.0.dist-info/METADATA", hard: true},
		// Beneath a standard site directory.
		{name: "usr/lib/python3/dist-packages/x/_vendor/req-2.0.dist-info/METADATA", link: "root/.cache/uv/a/req-2.0.dist-info/METADATA", hard: true},
		// Application trees under usr/lib, usr/local/lib and usr/libexec.
		{name: "usr/lib/app/node_modules/mm/package.json", link: "root/store/9e", hard: true},
		{name: "usr/local/lib/app/node_modules/.pnpm/mm@1.0.0/node_modules/mm/package.json", link: "root/store/9e", hard: true},
		{name: "usr/libexec/app/node_modules/mm/package.json", link: "root/store/9e", hard: true},
	})
	wantInventory(t, got,
		"PyPI req@2.0 @ usr/local/lib/python3.12/site-packages/req-2.0.dist-info/METADATA",
		"PyPI req@2.0 @ usr/lib/python3/dist-packages/x/_vendor/req-2.0.dist-info/METADATA",
		"npm mm@1.0.0 @ usr/lib/app/node_modules/mm/package.json",
		"npm mm@1.0.0 @ usr/local/lib/app/node_modules/.pnpm/mm@1.0.0/node_modules/mm/package.json",
		"npm mm@1.0.0 @ usr/libexec/app/node_modules/mm/package.json",
	)
}

// D180 review: a root linked to an application's directory took the
// application's own manifest with it. Re-homed it is <root>/package.json,
// which is no install, so it vanished; where it stands it is a manifest
// outside every node_modules.
func TestProbes_D180_AMovedRootKeepsTheApplicationsOwnManifest(t *testing.T) {
	got, _ := d180Inventory(t, []probeLayerEntry{
		{name: "app/package.json", body: pj("myapp", "1.0.0")},
		{name: "app/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		{name: "usr/lib/node_modules", link: "/app"},
	})
	wantInventory(t, got,
		"npm myapp@1.0.0 @ app/package.json",
		"npm minimatch@3.0.4 @ usr/lib/node_modules/minimatch/package.json",
	)
}

// The layer a package is located in, outside the roots: the layer that
// holds its manifest, and for a hardlinked one the layer that made the link.
func TestProbes_D180_PackagesOutsideTheRootsCarryTheirLayer(t *testing.T) {
	img := &source.Image{Layers: []source.Layer{
		layerWithModes(t, "sha256:base", []probeLayerEntry{
			{name: "root/store/9e", body: pj("linked", "1.0.0")},
			{name: "root/cache/m", body: pyMeta("pylinked", "1.0")}}),
		layerWithModes(t, "sha256:app", []probeLayerEntry{
			{name: "app/node_modules/plain/package.json", body: pj("plain", "1.0.0")},
			{name: "app/package.json", body: pj("theapp", "1.0.0")},
			{name: "opt/venv/lib/python3.12/site-packages/pyplain-1.0.dist-info/METADATA", body: pyMeta("pyplain", "1.0")},
			{name: "app/node_modules/linked/package.json", link: "root/store/9e", hard: true},
			{name: "opt/venv/lib/python3.12/site-packages/pylinked-1.0.dist-info/METADATA", link: "root/cache/m", hard: true}}),
	}}
	pkgs, _, _, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, p := range pkgs {
		for _, l := range p.Locations {
			seen[p.Name] = l.LayerDigest
		}
	}
	want := map[string]string{"plain": "sha256:app", "theapp": "sha256:app", "pyplain": "sha256:app", "linked": "sha256:app", "pylinked": "sha256:app"}
	if !reflect.DeepEqual(seen, want) {
		t.Errorf("layers = %v, want %v", seen, want)
	}
}

// Each ecosystem's record answers for its own unread manifests: a Python
// hardlink that does not resolve makes PyPI partial and leaves npm alone.
func TestProbes_D180_AnUnresolvedHardlinkMarksItsOwnEcosystem(t *testing.T) {
	const py = "opt/venv/lib/python3.12/site-packages/gone-1.0.dist-info/METADATA"
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		{name: py, link: "root/cache/gone", hard: true}})}}
	_, _, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, s := range scope {
		states[s.Ecosystem] = s.State
	}
	if states["PyPI"] != "partial" || states["npm"] != "none" {
		t.Errorf("states = %v, want PyPI partial and npm none", states)
	}
	if un := img.Unresolved(); len(un) != 1 || un[0].Path != py {
		t.Errorf("unread = %+v, want the Python hardlink's own name", un)
	}
}

// Python metadata over the per-file limit outside the standard directories
// is declined, as a regular file and behind a hardlink, and the scan goes
// on; a readable neighbour is still a package.
func TestProbes_D180_OversizePythonMetadataIsDeclinedOutsideTheRoots(t *testing.T) {
	lowerLimit(t, &source.MaxFileBytes, 256)
	big := append(pyMeta("big", "1.0"), bytes.Repeat([]byte{'x'}, 1024)...)
	const site = "opt/venv/lib/python3.12/site-packages"
	entries := []probeLayerEntry{
		{name: "root/cache/big", body: big},
		{name: site + "/big-1.0.dist-info/METADATA", body: big},
		{name: site + "/linkedbig-1.0.dist-info/METADATA", link: "root/cache/big", hard: true},
		{name: site + "/ok-1.0.dist-info/METADATA", body: pyMeta("ok", "1.0")},
	}
	got, _ := d180Inventory(t, entries)
	wantInventory(t, got, "PyPI ok@1.0 @ "+site+"/ok-1.0.dist-info/METADATA")

	// Declined is not unread: nothing is listed and the record stays read,
	// as for the oversize regular file beside it.
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", entries)}}
	_, _, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	if un := img.Unresolved(); len(un) != 0 {
		t.Errorf("unread = %+v, want none: a declined file is not a failed read", un)
	}
	for _, s := range scope {
		if s.Ecosystem == "PyPI" && s.State != "read" {
			t.Errorf("PyPI state = %q, want read", s.State)
		}
	}
}

// A hardlinked archive is counted like a regular one, and an executable in
// a bin directory whose name ends .jar is still the Go probe's to read.
func TestProbes_D180_ArchivesByHardlinkAndInBinDirectories(t *testing.T) {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		{name: "root/m2/a.jar", body: []byte("PK")},
		{name: "app/lib/a.jar", link: "root/m2/a.jar", hard: true},
		{name: "usr/bin/tool.jar", body: bin, mode: 0o755},
	})}}
	pkgs, _, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	goFound := false
	for _, p := range pkgs {
		if p.Name == "go.etcd.io/bbolt" {
			goFound = true
		}
	}
	if !goFound {
		t.Error("the Go binary named tool.jar in usr/bin was not read")
	}
	for _, s := range scope {
		if s.Ecosystem == "Maven" && (s.Archives == nil || *s.Archives != 2) {
			t.Errorf("archives = %v, want 2 (the regular one and its hardlink; not the executable)", s.Archives)
		}
	}
}

// Rule 2 through the scan, for both ecosystems and for a manifest that
// would not have made a package: outside the roots an OS package's own
// files are left to the OS inventory, counted on the record, and are no
// counted skip -- the strict gate has nothing to say about them.
func TestRun_D180_OSOwnedManifestsAreCountedNotSkipped(t *testing.T) {
	const venv = "opt/tool/lib/python3.12/site-packages"
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:webapp\nV:1.0-r0\nA:noarch\no:webapp\n" +
		"F:usr/share/webapp/node_modules/broken\nR:package.json\n" +
		"F:usr/share/webapp/node_modules/minimatch\nR:package.json\n" +
		"F:" + venv + "/x-1.dist-info\nR:METADATA\n" +
		"F:" + venv + "/requests-2.20.0.dist-info\nR:METADATA\n\n"
	img := pyLayeredImage(t, []p4Entry{
		{name: osReleasePath, body: osReleaseAlpine319},
		{name: apkDBPath, body: apkDB},
		{name: "usr/share/webapp/node_modules/broken/package.json", body: `{"name":"broken"}`},
		{name: "usr/share/webapp/node_modules/minimatch/package.json", body: `{"name":"minimatch","version":"3.0.4"}`},
		{name: venv + "/x-1.dist-info/METADATA", body: "Name: x\n\n"},
		{name: venv + "/requests-2.20.0.dist-info/METADATA", body: pyRequestsMeta},
	})
	r := pyRun(t, img, Options{FailOnIncomplete: true})
	if r.code != 0 {
		t.Fatalf("exit = %d, want 0: the OS package's own files are not incomplete checks\n%s", r.code, r.stderr)
	}
	if r.doc.Summary.Components != 2 || r.doc.Summary.NotEvaluated != 0 || len(r.pypi) != 0 {
		t.Errorf("summary = %+v, pypi findings = %v; want the two OS packages alone", r.doc.Summary, r.pypi)
	}
	var doc struct {
		InventoryScope struct {
			ApplicationScope []struct {
				Ecosystem string `json:"ecosystem"`
				State     string `json:"state"`
				OSOwned   *int   `json:"osOwned"`
			} `json:"applicationScope"`
		} `json:"inventoryScope"`
	}
	var out, errOut bytes.Buffer
	Run(context.Background(), pyProbeDB(t), img, Options{Output: "json"}, &out, &errOut)
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, a := range doc.InventoryScope.ApplicationScope {
		if a.Ecosystem == "npm" || a.Ecosystem == "PyPI" {
			// "read": the probe found content there, and left it to the OS.
			if a.OSOwned == nil || *a.OSOwned != 2 || a.State != "read" {
				t.Errorf("%s record = %+v (osOwned %v), want read with osOwned 2", a.Ecosystem, a, a.OSOwned)
			}
		}
	}
	if !strings.Contains(errOut.String(), "(2 installed by OS packages are left to the OS inventory)") {
		t.Errorf("the note does not say what was left to the OS inventory:\n%s", errOut.String())
	}
}

// An image whose only Python is a virtual environment: PyPI is read, and
// the finding reaches the gate.
func TestRun_D180_AVirtualEnvironmentAloneIsRead(t *testing.T) {
	img := pyLayeredImage(t, append(pyAlpine(),
		p4Entry{name: "opt/venv/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA", body: pyRequestsMeta}))
	r := pyRun(t, img, Options{})
	if state, _, ok := r.doc.scopeOf("PyPI"); !ok || state != "read" {
		t.Errorf("PyPI scope = %q (present %v), want read", state, ok)
	}
	if got := r.pypi["requests@2.20.0"]; got != "opt/venv/lib/python3.12/site-packages/requests-2.20.0.dist-info/METADATA" {
		t.Errorf("requests finding at %q, want the virtual environment's METADATA", got)
	}
}

// Two names under the npm roots whose reads end at one file are one
// install with both names, however each name spells its way there (the
// b732cac rule: two roots leading to one physical install are one package).
// The link rules grouped by the target as the recorded links spell it, so a
// second spelling -- through a link the pass did not record, through a
// re-homed root, through a manifest link beside a directory link -- was a
// second package and a second finding. The name a read ends at
// (source.FileFromLayer.EntryPath) is the same for both.
func TestProbes_D180_TwoRootNamesForOneFileAreOnePackage(t *testing.T) {
	const a = "usr/lib/node_modules/minimatch/package.json"
	const b = "usr/local/lib/node_modules/minimatch/package.json"
	for _, tc := range []struct {
		name    string
		entries []probeLayerEntry
		want    []string
	}{
		{"one spelling goes through a link the pass did not record",
			[]probeLayerEntry{
				{name: "opt/release/mm/package.json", body: pj("minimatch", "3.0.4")},
				{name: "opt/current", link: "release"},
				{name: "usr/lib/node_modules/minimatch", link: "/opt/current/mm"},
				{name: "usr/local/lib/node_modules/minimatch", link: "/opt/release/mm"}},
			[]string{"npm minimatch@3.0.4 @ " + a, "npm minimatch@3.0.4 @ " + b}},
		{"a re-homed root, and a package link into its physical directory",
			[]probeLayerEntry{
				{name: "opt/nm/minimatch/package.json", body: pj("minimatch", "3.0.4")},
				{name: "usr/lib/node_modules", link: "/opt/nm"},
				{name: "usr/local/lib/node_modules/minimatch", link: "/opt/nm/minimatch"}},
			[]string{"npm minimatch@3.0.4 @ " + a, "npm minimatch@3.0.4 @ " + b}},
		{"a manifest link and a directory link to one install",
			[]probeLayerEntry{
				{name: "srv/app/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
				{name: a, link: "/srv/app/node_modules/minimatch/package.json"},
				{name: "usr/local/lib/node_modules/minimatch", link: "/srv/app/node_modules/minimatch"}},
			[]string{"npm minimatch@3.0.4 @ " + a, "npm minimatch@3.0.4 @ " + b}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", tc.entries)}}
			pkgs, stats, _, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
			if err != nil {
				t.Fatal(err)
			}
			var lines []string
			n := 0
			for _, p := range pkgs {
				if p.Ecosystem != "npm" {
					continue
				}
				n++
				for _, l := range p.Locations {
					lines = append(lines, "npm "+p.Name+"@"+p.Version+" @ "+l.Path)
				}
			}
			sort.Strings(lines)
			if n != 1 || stats.Components != 1 || stats.Cataloged != 1 {
				t.Errorf("packages = %d, components = %d, cataloged = %d; want one install", n, stats.Components, stats.Cataloged)
			}
			wantInventory(t, lines, tc.want...)
		})
	}
}

// Two DIFFERENT files are two installs even when the two names look alike,
// and a hardlink is a name of its own: the merge is on the file the read
// ended at, nothing looser.
func TestProbes_D180_TwoRootNamesForTwoFilesStayTwoPackages(t *testing.T) {
	got, _ := d180Inventory(t, []probeLayerEntry{
		{name: "opt/one/mm/package.json", body: pj("minimatch", "3.0.4")},
		{name: "opt/two/mm/package.json", body: pj("minimatch", "3.0.4")},
		{name: "usr/lib/node_modules/minimatch", link: "/opt/one/mm"},
		{name: "usr/local/lib/node_modules/minimatch", link: "/opt/two/mm"},
		{name: "opt/app-root/src/node_modules/minimatch/package.json", link: "opt/one/mm/package.json", hard: true},
	})
	wantInventory(t, got,
		"npm minimatch@3.0.4 @ usr/lib/node_modules/minimatch/package.json",
		"npm minimatch@3.0.4 @ usr/local/lib/node_modules/minimatch/package.json",
		// The hardlink is a third name with a file of its own. Its target,
		// opt/one/mm/package.json, is the file the first root's link reads,
		// and is that install, not a fourth package.
		"npm minimatch@3.0.4 @ opt/app-root/src/node_modules/minimatch/package.json",
	)
}
