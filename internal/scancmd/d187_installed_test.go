package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
)

// D187: the gems, Composer packages and NuGet packages installed in an
// image are read from the records each ecosystem keeps of what it
// installed. The comparison of 2026-12-10 found all three unread and
// unmentioned: 78 tuples both peers reported, under a scope note that named
// Java alone and a strict gate that exited 0.

// gemSpec is a specification as Gem::Specification#to_ruby writes it.
func gemSpec(name, version string) []byte {
	return []byte("# -*- encoding: utf-8 -*-\n# stub: " + name + " " + version + " ruby lib\n\n" +
		"Gem::Specification.new do |s|\n  s.name = \"" + name + "\".freeze\n  s.version = \"" + version + "\"\n\n" +
		"  s.require_paths = [\"lib\".freeze]\n  s.summary = \"x\".freeze\nend\n")
}

// depsJSON is a self-contained application's manifest: one package that is
// deployed, one referenced at compile time only, one the target does not
// list, the runtime pack and the project itself.
const depsJSON = `{
  "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0/linux-x64", "signature": ""},
  "targets": {
    ".NETCoreApp,Version=v8.0": {},
    ".NETCoreApp,Version=v8.0/linux-x64": {
      "API/1.0.0": {"runtime": {"API.dll": {}}},
      "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.4": {"runtime": {"System.dll": {}}, "native": {"libclrjit.so": {}}},
      "Deployed.Lib/12.0.1": {"runtime": {"lib/net8.0/Deployed.Lib.dll": {}}},
      "Native.Only/2.0.0": {"native": {"runtimes/linux-x64/native/libx.so": {}}},
      "Rid.Only/3.0.0": {"runtimeTargets": {"runtimes/linux/lib/x.dll": {"rid": "linux", "assetType": "runtime"}}},
      "Compile.Only/4.3.0": {"compile": {"ref/netstandard1.3/Compile.Only.dll": {}}},
      "Empty.Entry/5.0.0": {}
    }
  },
  "libraries": {
    "API/1.0.0": {"type": "project", "serviceable": false, "sha512": ""},
    "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.4": {"type": "runtimepack", "serviceable": false, "sha512": ""},
    "Deployed.Lib/12.0.1": {"type": "package", "serviceable": true, "sha512": "x"},
    "Native.Only/2.0.0": {"type": "package", "serviceable": true, "sha512": "x"},
    "Rid.Only/3.0.0": {"type": "package", "serviceable": true, "sha512": "x"},
    "Compile.Only/4.3.0": {"type": "package", "serviceable": true, "sha512": "x"},
    "Empty.Entry/5.0.0": {"type": "package", "serviceable": true, "sha512": "x"},
    "Not.Listed/6.0.0": {"type": "package", "serviceable": true, "sha512": "x"},
    "Some.Reference/7.0.0": {"type": "referenceassembly", "serviceable": false, "sha512": ""}
  }
}`

const composerInstalled = `{"packages": [
  {"name": "twig/twig", "version": "v3.4.0", "version_normalized": "3.4.0.0", "type": "library", "install-path": "../twig/twig"},
  {"name": "acme/branch", "version": "dev-main", "type": "library"},
  {"name": "acme/local", "version": "1.0.0", "type": "library", "dist": {"type": "path", "url": "../modules/local"}}
], "dev": false, "dev-package-names": []}`

// d187DB holds one advisory for each ecosystem D187 reads, each above the
// gate, and declares the ecosystems covered.
func d187DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range []struct{ eco, name, fixed string }{
		{"RubyGems", "rack", "2.2.4"},
		{"Packagist", "twig/twig", "3.4.3"},
		{"NuGet", "deployed.lib", "13.0.1"},
		{"NuGet", "microsoft.netcore.app.runtime.linux-x64", "8.0.5"},
		// A range that would match the compile-only reference and the
		// project, were either cataloged.
		{"NuGet", "compile.only", "9.0.0"},
		{"NuGet", "api", "9.0.0"},
	} {
		id := "GHSA-d187-0000-000" + string(rune('1'+i))
		if err := w.Put(advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "GHSA",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: a.eco, Name: a.name,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: a.fixed}}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19", "RubyGems", "Packagist", "NuGet"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

const (
	d187Gem      = "usr/lib/ruby/gems/3.2.0/specifications/rack-2.2.3.gemspec"
	d187Composer = "var/www/html/vendor/composer/installed.json"
	d187Deps     = "app/API.deps.json"
)

// The caller's test: through the scan, each ecosystem's installed package
// is in the inventory, at the record that names it and in that record's
// layer, is matched, and reaches the gate. The strict gate sees the branch
// Composer installed without a version, and nothing else.
func TestRun_D187_InstalledPackagesReachTheGate(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{
		{name: d187Gem, body: gemSpec("rack", "2.2.3")},
		{name: "usr/lib/ruby/gems/3.2.0/specifications/json-2.6.3.gemspec", body: gemSpec("json", "2.6.3")},
		{name: "usr/lib/ruby/gems/3.2.0/specifications/default/json-2.6.3.gemspec", body: gemSpec("json", "2.6.3")},
		{name: d187Composer, body: []byte(composerInstalled)},
		{name: d187Deps, body: []byte(depsJSON)},
	})
	high := severity.High
	var out, errOut bytes.Buffer
	code := Run(context.Background(), d187DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOn: &high}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit = %d, want 1\nstderr: %s", code, errOut.String())
	}
	var doc struct {
		Summary struct {
			Components   int `json:"components"`
			NotEvaluated int `json:"notEvaluated"`
		} `json:"summary"`
		Findings []struct {
			Package struct {
				Name, Version, Ecosystem, PURL string
				Locations                      []struct{ Path, LayerDigest string }
			} `json:"package"`
		} `json:"findings"`
		InventoryScope struct {
			ApplicationScope []struct {
				Ecosystem string `json:"ecosystem"`
				State     string `json:"state"`
				Reach     string `json:"reach"`
				OSOwned   *int   `json:"osOwned"`
			} `json:"applicationScope"`
		} `json:"inventoryScope"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	layers := map[string]bool{}
	for _, f := range doc.Findings {
		if len(f.Package.Locations) != 1 {
			t.Errorf("%s has %d locations, want its one record", f.Package.Name, len(f.Package.Locations))
			continue
		}
		got = append(got, f.Package.Ecosystem+" "+f.Package.PURL+" @ "+f.Package.Locations[0].Path)
		layers[f.Package.Locations[0].LayerDigest] = true
	}
	sort.Strings(got)
	want := []string{
		"NuGet pkg:nuget/Deployed.Lib@12.0.1 @ " + d187Deps,
		"NuGet pkg:nuget/Microsoft.NETCore.App.Runtime.linux-x64@8.0.4 @ " + d187Deps,
		"Packagist pkg:composer/twig/twig@v3.4.0 @ " + d187Composer,
		"RubyGems pkg:gem/rack@2.2.3 @ " + d187Gem,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	if len(layers) != 1 || layers[""] {
		t.Errorf("layers = %v, want the one layer the records are in", layers)
	}
	// busybox; rack and json (once, though two files record it); twig and
	// the branch; the runtime pack, Deployed.Lib, Native.Only, Rid.Only and
	// Not.Listed.
	if doc.Summary.Components != 10 || doc.Summary.NotEvaluated != 1 {
		t.Errorf("summary = %+v, want 10 components and the one branch not evaluated", doc.Summary)
	}
	states := map[string]string{}
	for _, a := range doc.InventoryScope.ApplicationScope {
		states[a.Ecosystem] = a.State + "/" + a.Reach
		switch {
		case a.Ecosystem == "NuGet":
			// The OS-owned rule is not applied to a deps.json.
			if a.OSOwned != nil {
				t.Errorf("NuGet: osOwned = %d, want it absent", *a.OSOwned)
			}
		case a.State == "read" && (a.OSOwned == nil || *a.OSOwned != 0):
			t.Errorf("%s: osOwned = %v, want 0 present", a.Ecosystem, a.OSOwned)
		}
	}
	for eco, want := range map[string]string{"RubyGems": "read/image", "Packagist": "read/image", "NuGet": "read/image", "Maven": "none/image", "crates.io": "not-read/"} {
		if states[eco] != want {
			t.Errorf("%s record = %q, want %q", eco, states[eco], want)
		}
	}

	// The branch is what the strict gate is for.
	out.Reset()
	if code := Run(context.Background(), d187DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 2 {
		t.Errorf("strict exit = %d, want 2 for the package installed from a branch", code)
	}

	// And an image with none of them says none, not read.
	plain := filepath.Join(t.TempDir(), "plain.tar")
	writeLayeredProbeImage(t, plain, alpineLayer())
	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), d187DB(t), "docker-archive:"+plain, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 0 {
		t.Fatalf("plain exit = %d\n%s", code, errOut.String())
	}
	d := decodeProbe(t, out.String())
	for _, eco := range []string{"RubyGems", "Packagist", "NuGet"} {
		if state, _, ok := d.scopeOf(eco); !ok || state != "none" {
			t.Errorf("plain image: %s = %q (present %v), want none", eco, state, ok)
		}
	}
}

// d187Inventory is what the probes catalog for the three ecosystems, each
// as "ecosystem name@version @ path", a package with two locations as
// "... @ path + path", and the counted skips.
func d187Inventory(t *testing.T, layers ...[]probeLayerEntry) ([]string, int, *source.Image, map[string]string) {
	t.Helper()
	img := &source.Image{}
	for i, es := range layers {
		img.Layers = append(img.Layers, layerWithModes(t, "sha256:layer"+string(rune('a'+i)), es))
	}
	pkgs, stats, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range pkgs {
		switch p.Ecosystem {
		case "RubyGems", "Packagist", "NuGet":
			var at []string
			for _, l := range p.Locations {
				at = append(at, l.Path)
			}
			out = append(out, p.Ecosystem+" "+p.Name+"@"+p.Version+" @ "+strings.Join(at, " + "))
		default:
			t.Errorf("a %s package %s from %v: none of these fixtures holds one", p.Ecosystem, p.Name, p.Locations)
		}
	}
	sort.Strings(out)
	states := map[string]string{}
	for _, s := range scope {
		states[s.Ecosystem] = s.State
	}
	return out, stats.SkippedNoVersion, img, states
}

// Which files are an installed gem's specification, and what is read from
// one.
func TestProbes_D187_Gems(t *testing.T) {
	const home = "usr/local/bundle"
	got, skips, _, states := d187Inventory(t, []probeLayerEntry{
		{name: home + "/specifications/rack-2.2.3.gemspec", body: gemSpec("rack", "2.2.3")},
		// Ruby's own, in default, and the same gem at the same version in
		// both: one package, two locations.
		{name: home + "/specifications/json-2.6.3.gemspec", body: gemSpec("json", "2.6.3")},
		{name: home + "/specifications/default/json-2.6.3.gemspec", body: gemSpec("json", "2.6.3")},
		{name: home + "/specifications/default/uri-0.12.1.gemspec", body: gemSpec("uri", "0.12.1")},
		// A second gem home is a second install.
		{name: "opt/app/vendor/bundle/ruby/3.2.0/specifications/rack-2.2.3.gemspec", body: gemSpec("rack", "2.2.3")},
		// A version RubyGems did not write as a literal: counted, not guessed.
		{name: home + "/specifications/odd-1.0.gemspec", body: []byte("Gem::Specification.new do |s|\n  s.name = \"odd\".freeze\n  s.version = Odd::VERSION\nend\n")},
		// Not installed gems: a gem's own source gemspec, the user's index
		// cache, a directory deeper than default, a hidden file.
		{name: home + "/gems/rack-2.2.3/rack.gemspec", body: gemSpec("rack", "9.9.9")},
		{name: "root/.local/share/gem/specs/rubygems.org%443/quick/Marshal.4.8/rack-3.0.0.gemspec", body: gemSpec("rack", "3.0.0")},
		{name: home + "/specifications/default/old/rack-1.0.0.gemspec", body: gemSpec("rack", "1.0.0")},
		{name: home + "/specifications/.gemspec", body: gemSpec("hidden", "1.0.0")},
		{name: "specifications.gemspec", body: gemSpec("stray", "1.0.0")},
	})
	wantInventory(t, got,
		"RubyGems rack@2.2.3 @ "+home+"/specifications/rack-2.2.3.gemspec",
		"RubyGems json@2.6.3 @ "+home+"/specifications/default/json-2.6.3.gemspec + "+home+"/specifications/json-2.6.3.gemspec",
		"RubyGems uri@0.12.1 @ "+home+"/specifications/default/uri-0.12.1.gemspec",
		"RubyGems rack@2.2.3 @ opt/app/vendor/bundle/ruby/3.2.0/specifications/rack-2.2.3.gemspec",
	)
	if skips != 1 {
		t.Errorf("counted skips = %d, want 1 (the computed version)", skips)
	}
	if states["RubyGems"] != "read" || states["Packagist"] != "none" || states["NuGet"] != "none" {
		t.Errorf("states = %v", states)
	}
}

// installed.json in both of Composer's shapes, and only where Composer
// keeps it.
func TestProbes_D187_Composer(t *testing.T) {
	got, skips, _, states := d187Inventory(t, []probeLayerEntry{
		{name: d187Composer, body: []byte(composerInstalled)},
		// Composer 1: the array itself, here saved with a byte order mark.
		{name: "srv/old/vendor/composer/installed.json", body: append([]byte{0xEF, 0xBB, 0xBF}, []byte(`[{"name":"monolog/monolog","version":"1.25.0"}]`)...)},
		// A vendor directory under another name still has composer/.
		{name: "srv/app/lib/composer/installed.json", body: []byte(`{"packages":[{"name":"psr/log","version":"1.1.4"}]}`)},
		// Not the JSON it should be: one counted skip.
		{name: "srv/broken/vendor/composer/installed.json", body: []byte(`{"packages": [`)},
		// Some other program's installed.json, and the lockfile, which also
		// lists what a production install left out.
		{name: "srv/app/data/installed.json", body: []byte(`{"packages":[{"name":"not/composer","version":"1.0.0"}]}`)},
		{name: "var/www/html/composer.lock", body: []byte(`{"packages":[],"packages-dev":[{"name":"phpunit/phpunit","version":"9.0.0"}]}`)},
	})
	wantInventory(t, got,
		"Packagist twig/twig@v3.4.0 @ "+d187Composer,
		"Packagist monolog/monolog@1.25.0 @ srv/old/vendor/composer/installed.json",
		"Packagist psr/log@1.1.4 @ srv/app/lib/composer/installed.json",
	)
	if skips != 2 {
		t.Errorf("counted skips = %d, want 2 (the branch, and the file that does not parse)", skips)
	}
	if states["Packagist"] != "read" || states["RubyGems"] != "none" {
		t.Errorf("states = %v", states)
	}
}

// Which libraries of a deps.json are the application's packages.
func TestProbes_D187_NuGet(t *testing.T) {
	// No runtime target the reader can place: every package is kept.
	unplaced := strings.Replace(depsJSON, `"name": ".NETCoreApp,Version=v8.0/linux-x64"`, `"name": ".NETCoreApp,Version=v9.0"`, 1)
	if unplaced == depsJSON {
		t.Fatal("fixture: the runtime target was not replaced")
	}
	got, skips, _, states := d187Inventory(t, []probeLayerEntry{
		{name: d187Deps, body: []byte(depsJSON)},
		// With an execute bit, directly in a bin directory, where the Go
		// probe takes executables: still the manifest it is named as.
		{name: "usr/bin/tool.deps.json", mode: 0o755, body: []byte("\xef\xbb\xbf" + `{"libraries":{"Padded.Lib/1.0.0":{"type":"package"},"Bad.Key":{"type":"package"},"` +
			strings.Repeat("x", 2048) + `/1.0.0":{"type":"project"}}}`)},
		{name: "srv/unplaced/App.deps.json", body: []byte(unplaced)},
		{name: "srv/broken/App.deps.json", body: []byte(`{"libraries": `)},
		// Not manifests by name.
		{name: "srv/app/deps.json", body: []byte(depsJSON)},
		{name: "srv/app/.deps.json", body: []byte(depsJSON)},
		{name: "srv/app/App.runtimeconfig.json", body: []byte(depsJSON)},
	})
	wantInventory(t, got,
		"NuGet Deployed.Lib@12.0.1 @ "+d187Deps,
		"NuGet Native.Only@2.0.0 @ "+d187Deps,
		"NuGet Rid.Only@3.0.0 @ "+d187Deps,
		"NuGet Not.Listed@6.0.0 @ "+d187Deps,
		"NuGet Microsoft.NETCore.App.Runtime.linux-x64@8.0.4 @ "+d187Deps,
		"NuGet Padded.Lib@1.0.0 @ usr/bin/tool.deps.json",
		"NuGet Deployed.Lib@12.0.1 @ srv/unplaced/App.deps.json",
		"NuGet Native.Only@2.0.0 @ srv/unplaced/App.deps.json",
		"NuGet Rid.Only@3.0.0 @ srv/unplaced/App.deps.json",
		"NuGet Not.Listed@6.0.0 @ srv/unplaced/App.deps.json",
		"NuGet Compile.Only@4.3.0 @ srv/unplaced/App.deps.json",
		"NuGet Empty.Entry@5.0.0 @ srv/unplaced/App.deps.json",
		"NuGet Microsoft.NETCore.App.Runtime.linux-x64@8.0.4 @ srv/unplaced/App.deps.json",
	)
	if skips != 2 {
		t.Errorf("counted skips = %d, want 2 (the key with no version, and the file that does not parse)", skips)
	}
	if states["NuGet"] != "read" {
		t.Errorf("states = %v", states)
	}
}

// The layer rules reach the records: one an upper layer removed is not an
// install, one that is a hardlink is read at its own name, and a hardlink
// that leads nowhere is listed unread and makes its own ecosystem partial.
func TestProbes_D187_LayersAndHardlinks(t *testing.T) {
	const spec = "usr/local/bundle/specifications/"
	got, _, img, states := d187Inventory(t,
		[]probeLayerEntry{
			{name: spec + "gone-1.0.0.gemspec", body: gemSpec("gone", "1.0.0")},
			{name: "root/store/a", body: gemSpec("linked", "1.2.3")},
			{name: "root/store/b", body: []byte(`{"packages":[{"name":"linked/php","version":"2.0.0"}]}`)},
			{name: "root/store/c", body: []byte(`{"libraries":{"Linked.Net/3.0.0":{"type":"package"}}}`)},
		},
		[]probeLayerEntry{
			{name: spec + ".wh.gone-1.0.0.gemspec"},
			{name: spec + "linked-1.2.3.gemspec", link: "root/store/a", hard: true},
			{name: "app/vendor/composer/installed.json", link: "root/store/b", hard: true},
			{name: "app/App.deps.json", link: "root/store/c", hard: true},
			{name: "srv/App.deps.json", link: "root/store/missing", hard: true},
		})
	wantInventory(t, got,
		"RubyGems linked@1.2.3 @ "+spec+"linked-1.2.3.gemspec",
		"Packagist linked/php@2.0.0 @ app/vendor/composer/installed.json",
		"NuGet Linked.Net@3.0.0 @ app/App.deps.json",
	)
	if states["NuGet"] != "partial" || states["RubyGems"] != "read" || states["Packagist"] != "read" {
		t.Errorf("states = %v, want NuGet partial and the others read", states)
	}
	if un := img.Unresolved(); len(un) != 1 || un[0].Path != "srv/App.deps.json" {
		t.Errorf("unread = %+v, want the hardlink that does not resolve", un)
	}
}

// A record an OS package installed is left to the OS inventory (D180 rule
// 2), by the package's file list and not by where the file is: of two gems
// in specifications/default, the one no package owns is read.
func TestRun_D187_OSOwnedRecordsAreLeftToTheOSInventory(t *testing.T) {
	const specs = "usr/lib/ruby/gems/3.2.0/specifications"
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:ruby-libs\nV:3.2.4-r0\nA:x86_64\no:ruby\n" +
		"F:" + specs + "/default\nR:uri-0.12.1.gemspec\n\n"
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: specs + "/default/uri-0.12.1.gemspec", body: gemSpec("uri", "0.12.1")},
		{name: specs + "/default/cgi-0.3.6.gemspec", body: gemSpec("cgi", "0.3.6")},
	})
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d187DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, errOut.String())
	}
	var doc struct {
		Summary struct {
			Components int `json:"components"`
		} `json:"summary"`
		InventoryScope struct {
			ApplicationScope []struct {
				Ecosystem string `json:"ecosystem"`
				State     string `json:"state"`
				OSOwned   *int   `json:"osOwned"`
			} `json:"applicationScope"`
		} `json:"inventoryScope"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	// busybox-binsh, ruby-libs and cgi.
	if doc.Summary.Components != 3 {
		t.Errorf("components = %d, want 3: the two OS packages and the gem none of them owns", doc.Summary.Components)
	}
	for _, a := range doc.InventoryScope.ApplicationScope {
		if a.Ecosystem == "RubyGems" && (a.State != "read" || a.OSOwned == nil || *a.OSOwned != 1) {
			t.Errorf("RubyGems record = %+v (osOwned %v), want read with osOwned 1", a, a.OSOwned)
		}
	}
	if !strings.Contains(errOut.String(), "Ruby gems by their installed specifications anywhere in the image (1 installed by OS packages are left to the OS inventory)") {
		t.Errorf("the note does not say what was left to the OS inventory:\n%s", errOut.String())
	}
}

// An image whose only content of an ecosystem is OS-owned says read, not
// none: the probe found records there and left them.
func TestProbes_D187_OnlyOSOwnedIsRead(t *testing.T) {
	const apkDB = "P:php-app\nV:1.0-r0\nA:noarch\no:php-app\nF:usr/share/app/vendor/composer\nR:installed.json\n\n"
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: "usr/share/app/vendor/composer/installed.json", body: []byte(composerInstalled)},
	})
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d187DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0: the OS package's record is not this probe's to count (its branch is no skip)\n%s", code, errOut.String())
	}
	d := decodeProbe(t, out.String())
	if state, _, _ := d.scopeOf("Packagist"); state != "read" || d.Summary.Components != 1 {
		t.Errorf("Packagist = %q, components = %d; want read and the OS package alone", state, d.Summary.Components)
	}
}

// A record over the per-file limit fails the scan, as an installed
// package.json over it does: an error, never a shorter inventory (D112).
func TestRun_D187_ARecordOverTheLimitFailsTheScan(t *testing.T) {
	lowerLimit(t, &source.MaxFileBytes, 4<<10)
	big := []byte(`{"packages":[{"name":"twig/twig","version":"v3.4.0","description":"` + strings.Repeat("x", 8<<10) + `"}]}`)
	for name, entries := range map[string][]probeLayerEntry{
		"a regular file": {{name: d187Composer, body: big}},
		"a hardlink":     {{name: "root/store/big", body: big}, {name: d187Composer, link: "root/store/big", hard: true}},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, append(alpineLayer(), entries...))
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), d187DB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 2 {
			t.Errorf("%s: exit = %d, want 2\n%s", name, code, errOut.String())
		}
	}
}

// D187 review: a record that is a hardlink under an npm root, or under the
// directory an npm root was moved to, was left to the npm link rules, which
// read package.json files and nothing else: read by nobody, listed by
// nobody.
func TestProbes_D187_HardlinkedRecordsUnderTheNpmRoots(t *testing.T) {
	got, _, img, states := d187Inventory(t, []probeLayerEntry{
		{name: "root/store/c", body: []byte(`{"libraries":{"Linked.Net/3.0.0":{"type":"package"}}}`)},
		{name: "root/store/g", body: gemSpec("linked", "1.2.3")},
		{name: "usr/lib/node_modules/tool/Tool.deps.json", link: "root/store/c", hard: true},
		{name: "usr/lib/node_modules/tool/vendor/specifications/linked-1.2.3.gemspec", link: "root/store/g", hard: true},
		{name: "usr/lib/node_modules/tool/Gone.deps.json", link: "root/store/missing", hard: true},
		{name: "opt/new-global/node_modules/x/App.deps.json", link: "root/store/c", hard: true},
		{name: "usr/local/lib", link: "/opt/new-global"},
	})
	wantInventory(t, got,
		"NuGet Linked.Net@3.0.0 @ usr/lib/node_modules/tool/Tool.deps.json",
		"RubyGems linked@1.2.3 @ usr/lib/node_modules/tool/vendor/specifications/linked-1.2.3.gemspec",
		"NuGet Linked.Net@3.0.0 @ opt/new-global/node_modules/x/App.deps.json",
	)
	if states["NuGet"] != "partial" {
		t.Errorf("NuGet = %q, want partial for the hardlink that does not resolve", states["NuGet"])
	}
	// The moved root itself holds no npm package in this fixture, which the
	// npm rules say for themselves.
	un := img.Unresolved()
	if len(un) != 2 || un[0].Path != "usr/lib/node_modules/tool/Gone.deps.json" || un[1].Path != "usr/local/lib/node_modules" {
		t.Errorf("unread = %+v, want the hardlink that does not resolve (and the empty moved root)", un)
	}
}

// D187 review: a deps.json an OS package installed is read all the same.
// The runtime Microsoft's own repository installs on Debian is owned by a
// package no distribution advisory names; left to the OS inventory it was
// judged by nobody. The package names its owner.
func TestRun_D187_AnOSOwnedDepsJSONIsRead(t *testing.T) {
	const dir = "usr/share/dotnet/shared/Microsoft.NETCore.App/8.0.4"
	const apkDB = "P:dotnet-runtime-8.0\nV:8.0.4-r0\nA:x86_64\no:dotnet-runtime-8.0\n" +
		"F:" + dir + "\nR:Microsoft.NETCore.App.deps.json\n\n"
	const shared = `{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0/linux-x64"},
		"targets":{".NETCoreApp,Version=v8.0/linux-x64":{"Microsoft.NETCore.App.Runtime.linux-x64/8.0.4":{"runtime":{"System.dll":{}}}}},
		"libraries":{"Microsoft.NETCore.App.Runtime.linux-x64/8.0.4":{"type":"package"}}}`
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: dir + "/Microsoft.NETCore.App.deps.json", body: []byte(shared)},
	})
	var out, errOut bytes.Buffer
	high := severity.High
	if code := Run(context.Background(), d187DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOn: &high}, &out, &errOut); code != 1 {
		t.Fatalf("exit = %d, want 1: the runtime's advisory is above the gate\n%s", code, errOut.String())
	}
	var doc struct {
		Findings []struct {
			Package struct {
				Name      string
				Locations []struct {
					Path    string
					OwnedBy *struct{ Name string } `json:"ownedBy"`
				}
			} `json:"package"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].Package.Name != "Microsoft.NETCore.App.Runtime.linux-x64" ||
		len(doc.Findings[0].Package.Locations) != 1 || doc.Findings[0].Package.Locations[0].OwnedBy == nil ||
		doc.Findings[0].Package.Locations[0].OwnedBy.Name != "dotnet-runtime-8.0" {
		t.Errorf("findings = %+v, want the runtime, located at its deps.json and naming the OS package that owns it", doc.Findings)
	}
}
