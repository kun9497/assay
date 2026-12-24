package scancmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/severity"
)

// What an image scan says of three installs it had passed over: a Yarn
// Plug'n'Play loader under its older name, the store of Yarn 4's pnpm linker
// and an executable packed with UPX (review of 2026-12-23).

type appScopeDoc struct {
	Packages []listedPackage `json:"packages"`
	Findings []struct {
		Package struct{ Name string } `json:"package"`
	} `json:"findings"`
	Unread []struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	} `json:"unread"`
	Summary struct {
		NotEvaluated int `json:"notEvaluated"`
	} `json:"summary"`
	InventoryScope struct {
		ApplicationScope []struct {
			Ecosystem  string   `json:"ecosystem"`
			State      string   `json:"state"`
			OSOwned    *int     `json:"osOwned"`
			Unreadable []string `json:"unreadable"`
		} `json:"applicationScope"`
		UnpackagedRuntimes []struct {
			Name, Version, Path string
		} `json:"unpackagedRuntimes"`
	} `json:"inventoryScope"`
}

// located is every package of one ecosystem, one line per location.
func (d appScopeDoc) located(eco string) []string {
	var out []string
	for _, p := range d.Packages {
		for _, l := range p.Locations {
			if p.Ecosystem == eco {
				out = append(out, p.Name+"@"+p.Version+" @ "+l.Path)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (d appScopeDoc) count(eco string) int {
	n := 0
	for _, p := range d.Packages {
		if p.Ecosystem == eco {
			n++
		}
	}
	return n
}

// scanAppScope scans an image of these layers, lowest first, under both gates
// a pipeline sets.
func scanAppScope(t *testing.T, layers ...[]probeLayerEntry) (appScopeDoc, string, int) {
	t.Helper()
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, layers...)
	high := severity.High
	var out, errOut bytes.Buffer
	code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath,
		Options{Output: "json", ListPackages: true, FailOn: &high, FailOnIncomplete: true}, &out, &errOut)
	var doc appScopeDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d: %v\n%s", code, err, errOut.String())
	}
	return doc, errOut.String(), code
}

func equalStrings(a, b []string) bool {
	return len(a) == len(b) && (len(a) == 0 || reflect.DeepEqual(a, b))
}

// D180 rule 7 under the loader's older name. Yarn 1 writes .pnp.js
// (src/constants.js, PNP_FILENAME) and so did Yarn 2 until .pnp.cjs replaced
// it; for such an application the scan said npm was read.
func TestRun_APlugAndPlayLoaderUnderEitherName(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []probeLayerEntry
		want  []string
		note  string
	}{
		{"Yarn 1 and early Yarn 2", []probeLayerEntry{{name: "app/.pnp.js", body: []byte("x"), mode: 0o755}},
			[]string{"app/.pnp.js"}, "the npm packages of 1 Yarn Plug'n'Play install(s) (.pnp.js)"},
		{"the current name", []probeLayerEntry{{name: "app/.pnp.cjs", body: []byte("x"), mode: 0o755}},
			[]string{"app/.pnp.cjs"}, "the npm packages of 1 Yarn Plug'n'Play install(s) (.pnp.cjs)"},
		{"both, in two applications", []probeLayerEntry{{name: "srv/.pnp.js", body: []byte("x")}, {name: "app/.pnp.cjs", body: []byte("x")}},
			[]string{"app/.pnp.cjs", "srv/.pnp.js"}, "the npm packages of 2 Yarn Plug'n'Play install(s) (.pnp.cjs, .pnp.js)"},
		{"a hardlink entry", []probeLayerEntry{{name: "cache/x", body: []byte("x")}, {name: "app/.pnp.js", link: "cache/x", hard: true}},
			[]string{"app/.pnp.js"}, "(.pnp.js)"},
		{"other files of an install", []probeLayerEntry{{name: "app/.pnp.data.json", body: []byte("{}")}, {name: "app/pnp.js", body: []byte("x")},
			{name: "app/x.pnp.js", body: []byte("x")}, {name: "app/.pnp.js.map", body: []byte("x")}},
			nil, ""},
	} {
		doc, stderr, code := scanAppScope(t, alpineLayer(), append(tc.files, probeLayerEntry{name: "app/package.json", body: pj("acme-app", "1.0.0")}))
		if code != 0 {
			t.Errorf("%s: exit = %d, want 0: a loader changes no exit code\n%s", tc.name, code, stderr)
		}
		for _, a := range doc.InventoryScope.ApplicationScope {
			if a.Ecosystem == "npm" && !equalStrings(a.Unreadable, tc.want) {
				t.Errorf("%s: npm unreadable = %v, want %v", tc.name, a.Unreadable, tc.want)
			}
		}
		if tc.note != "" && !strings.Contains(stderr, tc.note) || tc.note == "" && strings.Contains(stderr, "Plug'n'Play install(s)") {
			t.Errorf("%s: note, want %q in\n%s", tc.name, tc.note, stderr)
		}
	}
}

// Yarn 4 with `nodeLinker: pnpm` holds each package at
// node_modules/.store/<key>/package and links node_modules/<name> to it
// (PnpmLinker.ts, getPackagePaths). The links are not followed outside the
// npm roots, so the store entry is where such a package is read, and every
// dependency of the application was in no list at all.
func TestRun_YarnsPnpmLinkerStoreIsRead(t *testing.T) {
	const (
		mmKey    = "/.store/minimatch-npm-3.0.4-6e76f51c23"
		scopeKey = "/.store/@acme-tool-npm-1.2.3-0123456789"
	)
	// The install as Yarn lays it out under nm, a node_modules directory: a
	// scoped package that depends on minimatch, and each package's link to
	// itself beside it.
	install := func(nm string) []probeLayerEntry {
		return []probeLayerEntry{
			{name: nm + mmKey + "/package/package.json", body: pj("minimatch", "3.0.4")},
			{name: nm + mmKey + "/package/test/package.json", body: pj("fixture", "0.0.1")},
			{name: nm + mmKey + "/node_modules/minimatch", link: "../package"},
			{name: nm + scopeKey + "/package/package.json", body: pj("@acme/tool", "1.2.3")},
			{name: nm + scopeKey + "/node_modules/@acme/tool", link: "../../package"},
			{name: nm + scopeKey + "/node_modules/minimatch", link: "../../minimatch-npm-3.0.4-6e76f51c23/package"},
			{name: nm + "/minimatch", link: ".store/minimatch-npm-3.0.4-6e76f51c23/package"},
			{name: nm + "/@acme/tool", link: "../.store/@acme-tool-npm-1.2.3-0123456789/package"},
		}
	}
	at := func(nm string) []string {
		return []string{"@acme/tool@1.2.3 @ " + nm + scopeKey + "/package/package.json",
			"minimatch@3.0.4 @ " + nm + mmKey + "/package/package.json"}
	}
	const root = "opt/app-root/src/node_modules"
	for _, tc := range []struct {
		name   string
		layers [][]probeLayerEntry
		want   []string
		// pkgs is how many packages want is, where one has two names.
		pkgs int
		code int
	}{
		{"anywhere in the image", [][]probeLayerEntry{install("app/node_modules")}, at("app/node_modules"), 2, 1},
		{"under an npm root, its links followed", [][]probeLayerEntry{install(root)}, at(root), 2, 1},
		// Yarn hardlinks package files from its index, and an index that
		// sorts first in the layer leaves every manifest a link entry.
		{"manifests hardlinked from the index", [][]probeLayerEntry{{
			{name: "root/.yarn/berry/index/9e", body: pj("minimatch", "3.0.4")},
			{name: "srv/node_modules" + mmKey + "/package/package.json", link: "root/.yarn/berry/index/9e", hard: true},
			{name: root + mmKey + "/package/package.json", link: "root/.yarn/berry/index/9e", hard: true},
			{name: root + "/minimatch", link: ".store/minimatch-npm-3.0.4-6e76f51c23/package"},
		}}, []string{"minimatch@3.0.4 @ " + root + mmKey + "/package/package.json",
			"minimatch@3.0.4 @ srv/node_modules" + mmKey + "/package/package.json"}, 2, 1},
		{"a root's link into an application's store", [][]probeLayerEntry{install("app/node_modules"),
			{{name: "usr/lib/node_modules/minimatch", link: "/app/node_modules" + mmKey + "/package"}}},
			[]string{"@acme/tool@1.2.3 @ app/node_modules" + scopeKey + "/package/package.json",
				"minimatch@3.0.4 @ usr/lib/node_modules/minimatch/package.json"}, 2, 1},
		{"a store entry removed above", [][]probeLayerEntry{install("app/node_modules"),
			{{name: "app/node_modules/.store/.wh.minimatch-npm-3.0.4-6e76f51c23"}}},
			[]string{"@acme/tool@1.2.3 @ app/node_modules" + scopeKey + "/package/package.json"}, 1, 0},
		// Controls: the layouts read before are read as before.
		{"plain node_modules", [][]probeLayerEntry{{{name: "app/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")}}},
			[]string{"minimatch@3.0.4 @ app/node_modules/minimatch/package.json"}, 1, 1},
		{"pnpm's own store", [][]probeLayerEntry{{
			{name: root + "/.pnpm/minimatch@3.0.4/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
			{name: root + "/minimatch", link: ".pnpm/minimatch@3.0.4/node_modules/minimatch"},
		}}, []string{"minimatch@3.0.4 @ " + root + "/.pnpm/minimatch@3.0.4/node_modules/minimatch/package.json"}, 1, 1},
		{"npm's linked strategy, the same directory name", [][]probeLayerEntry{{
			{name: "app/node_modules/.store/minimatch@3.0.4-x/node_modules/minimatch/package.json", body: pj("minimatch", "3.0.4")},
		}}, []string{"minimatch@3.0.4 @ app/node_modules/.store/minimatch@3.0.4-x/node_modules/minimatch/package.json"}, 1, 1},
		// Not the shape Yarn 3.2 and later write: unread inside
		// node_modules, and outside every node_modules an ordinary manifest,
		// both as before. .store/<key>/package.json is where Yarn 3.1.0 and
		// 3.1.1 put a package, the linker's first form, and is not read.
		{"other manifests beneath a .store directory", [][]probeLayerEntry{{
			{name: "app/node_modules/.store/package.json", body: pj("minimatch", "3.0.1")},
			{name: "app/node_modules/.store/k/package.json", body: pj("minimatch", "3.0.1")},
			{name: "app/node_modules/.store/package/package.json", body: pj("minimatch", "3.0.1")},
			{name: "app/node_modules/.store/@s/k/package/package.json", body: pj("minimatch", "3.0.1")},
			{name: "app/node_modules/.store/k/dist/package.json", body: pj("minimatch", "3.0.1")},
			{name: "app/node_modules/.other/k/package/package.json", body: pj("minimatch", "3.0.1")},
			{name: "app/node_modules/x/.store/k/package/package.json", body: pj("minimatch", "3.0.1")},
			{name: "data/.store/k/package/package.json", body: pj("standalone", "1.0.0")},
		}}, []string{"standalone@1.0.0 @ data/.store/k/package/package.json"}, 1, 0},
	} {
		doc, stderr, code := scanAppScope(t, append([][]probeLayerEntry{alpineLayer()}, tc.layers...)...)
		if got := doc.located("npm"); !equalStrings(got, tc.want) || doc.count("npm") != tc.pkgs || code != tc.code {
			t.Errorf("%s: exit %d, %d packages\n  %s\nwant exit %d, %d\n  %s\n%s", tc.name, code, doc.count("npm"),
				strings.Join(got, "\n  "), tc.code, tc.pkgs, strings.Join(tc.want, "\n  "), stderr)
		}
		if len(doc.Unread) != 0 {
			t.Errorf("%s: unread = %+v, want none", tc.name, doc.Unread)
		}
	}
}

// A root that is a link: its store is the root's install, at the root's
// name, once, whether or not the physical directory is called node_modules.
func TestRun_YarnsStoreUnderAMovedRootIsOneInstall(t *testing.T) {
	const entry = "/.store/minimatch-npm-3.0.4-6e76f51c23/package"
	for _, phys := range []string{"opt/global/node_modules", "opt/global-tree"} {
		doc, stderr, code := scanAppScope(t, alpineLayer(), []probeLayerEntry{
			{name: phys + entry + "/package.json", body: pj("minimatch", "3.0.4")},
			{name: phys + "/minimatch", link: entry[1:]},
			{name: "usr/lib/node_modules", link: "/" + phys},
		})
		if n := doc.count("npm"); code != 1 || n != 1 {
			t.Errorf("%s: exit %d, %d npm packages %v, want 1 and one package\n%s", phys, code, n, doc.located("npm"), stderr)
		}
		for _, l := range doc.located("npm") {
			if !strings.HasPrefix(l, "minimatch@3.0.4 @ usr/lib/node_modules/") {
				t.Errorf("%s: located %s, want the root's name", phys, l)
			}
		}
		if len(doc.Unread) != 0 {
			t.Errorf("%s: unread = %+v", phys, doc.Unread)
		}
	}
}

// upxELF is an ELF executable as UPX leaves one: a header, the program
// headers of two loads and a stack, UPX's l_info after them, and bytes that
// hold no build info. note, when given, is a PT_NOTE body UPX 5 copies
// between the program headers and l_info.
func upxELF(note []byte) []byte {
	b := make([]byte, 64+3*56)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = 2, 1, 1
	le := binary.LittleEndian
	le.PutUint64(b[0x20:], 64)
	le.PutUint16(b[0x34:], 64)
	le.PutUint16(b[0x36:], 56)
	le.PutUint16(b[0x38:], 3)
	seg := func(i int, typ, flags uint32, off, size, align uint64) {
		ph := b[64+56*i:]
		le.PutUint32(ph[0:], typ)
		le.PutUint32(ph[4:], flags)
		le.PutUint64(ph[8:], off)
		le.PutUint64(ph[32:], size)
		le.PutUint64(ph[48:], align)
	}
	seg(0, 1, 6, 0, 4096, 4096) // PT_LOAD rw
	seg(1, 1, 5, 0, 4096, 4096) // PT_LOAD rx
	if note == nil {
		seg(2, 0x6474e551, 6, 0, 0, 16) // PT_GNU_STACK
	} else {
		seg(2, 4, 4, uint64(len(b)), uint64(len(note)), 4) // PT_NOTE
		b = append(b, note...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	b = append(b, 1, 2, 3, 4) // l_checksum
	b = append(b, "UPX!"...)  // l_magic
	b = append(b, 0, 0, 13, 22)
	return append(b, bytes.Repeat([]byte{0xa5}, 4096)...)
}

const packedReason = "executable whose Go build info could not be read: it is packed with UPX, " +
	"and neither whether it is a Go binary nor which modules it holds can be told"

// An executable packed with UPX has its build info compressed with the rest,
// so both readers called it no Go binary and nothing said it was there.
func TestRun_AnExecutablePackedWithUPXIsListedUnread(t *testing.T) {
	plain := upxELF(nil)
	unpacked := bytes.Replace(plain, []byte("UPX!"), []byte("none"), 1)
	elsewhere := append(append([]byte(nil), unpacked...), "UPX!"...)
	const goState = "partial"
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:tool\nV:1.0-r0\nA:x86_64\no:tool\nF:usr/lib/tool\nR:helper\nF:usr/bin\nR:tool\n\n"
	owning := []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseAlpine319)}, {name: apkDBPath, body: []byte(apkDB)}}
	for _, tc := range []struct {
		name  string
		base  []probeLayerEntry
		files []probeLayerEntry
		// want is the paths listed unread.
		want    []string
		state   string
		osOwned int
		code    int
	}{
		{"in a bin directory, held whole", alpineLayer(), []probeLayerEntry{{name: "usr/bin/tool", body: plain, mode: 0o755}},
			[]string{"usr/bin/tool"}, goState, 0, 2},
		{"anywhere else, read as a stream", alpineLayer(), []probeLayerEntry{{name: "opt/tool", body: plain, mode: 0o755}},
			[]string{"opt/tool"}, goState, 0, 2},
		{"UPX 5, a note before its header", alpineLayer(), []probeLayerEntry{
			{name: "usr/bin/tool", body: upxELF([]byte("a note of odd size.")), mode: 0o755},
			{name: "opt/tool", body: upxELF([]byte("a note of odd size.")), mode: 0o755}},
			[]string{"opt/tool", "usr/bin/tool"}, goState, 0, 2},
		{"an OS package's, outside the bin directories", owning, []probeLayerEntry{{name: "usr/lib/tool/helper", body: plain, mode: 0o755}},
			nil, "read", 1, 0},
		{"an OS package's, in one", owning, []probeLayerEntry{{name: "usr/bin/tool", body: plain, mode: 0o755}},
			[]string{"usr/bin/tool"}, goState, 0, 2},
		{"named as an archive", alpineLayer(), []probeLayerEntry{{name: "usr/bin/tool.jar", body: plain, mode: 0o755}, {name: "opt/tool.jar", body: plain, mode: 0o755}},
			[]string{"opt/tool.jar", "usr/bin/tool.jar"}, goState, 0, 2},
		// Controls: a C program, one that holds the four bytes elsewhere, a
		// script that holds them, and a packed file with no execute bit.
		{"not packed", alpineLayer(), []probeLayerEntry{
			{name: "usr/bin/c", body: unpacked, mode: 0o755}, {name: "opt/c", body: unpacked, mode: 0o755},
			{name: "usr/bin/d", body: elsewhere, mode: 0o755}, {name: "opt/d", body: elsewhere, mode: 0o755},
			{name: "usr/bin/s", body: append([]byte("#!/bin/sh\n"), plain[10:]...), mode: 0o755},
			{name: "opt/s", body: append([]byte("#!/bin/sh\n"), plain[10:]...), mode: 0o755},
			{name: "opt/noexec", body: plain, mode: 0o644}},
			nil, "none", 0, 0},
	} {
		// One layer: a file put over an OS package's in a later layer is no
		// longer the package's (D162).
		doc, stderr, code := scanAppScope(t, append(append([]probeLayerEntry{}, tc.base...), tc.files...))
		var got []string
		for _, u := range doc.Unread {
			got = append(got, u.Path)
			if u.Reason != packedReason {
				t.Errorf("%s: %s: reason = %q", tc.name, u.Path, u.Reason)
			}
		}
		sort.Strings(got)
		if !equalStrings(got, tc.want) || code != tc.code {
			t.Errorf("%s: exit %d, unread %v; want %d, %v\n%s", tc.name, code, got, tc.code, tc.want, stderr)
		}
		for _, a := range doc.InventoryScope.ApplicationScope {
			if a.Ecosystem == "Go" && (a.State != tc.state || a.OSOwned == nil || *a.OSOwned != tc.osOwned) {
				t.Errorf("%s: Go record %+v, want %s with %d left to the OS", tc.name, a, tc.state, tc.osOwned)
			}
		}
	}
}

// A Go binary whose data holds UPX's magic, in the place and out of it, is a
// Go binary: what the reader finds comes before what the file looks like.
func TestRun_AGoBinaryHoldingUPXsMagicIsRead(t *testing.T) {
	bin := bboltBinary(t)
	if bytes.Contains(bin, []byte("UPX!")) {
		t.Fatal("the fixture already holds the magic")
	}
	appended := append(append([]byte(nil), bin...), "UPX!"...)
	// Directly after the program headers, over bytes the reader does not need.
	placed := append([]byte(nil), bin...)
	end := 64 + 56*int(binary.LittleEndian.Uint16(placed[0x38:]))
	copy(placed[end+4:], "UPX!")
	doc, stderr, code := scanAppScope(t, alpineLayer(), []probeLayerEntry{
		{name: "usr/bin/a", body: appended, mode: 0o755}, {name: "opt/a", body: appended, mode: 0o755},
		{name: "usr/bin/b", body: placed, mode: 0o755}, {name: "opt/b", body: placed, mode: 0o755}})
	var at []string
	for _, l := range doc.located("Go") {
		if name, p, _ := strings.Cut(l, " @ "); strings.HasPrefix(name, "go.etcd.io/bbolt@") {
			at = append(at, p)
		}
	}
	sort.Strings(at)
	if want := []string{"opt/a", "opt/b", "usr/bin/a", "usr/bin/b"}; !equalStrings(at, want) || len(doc.Unread) != 0 {
		t.Errorf("exit %d, bbolt at %v, unread %+v; want %v and none\n%s", code, at, doc.Unread, want, stderr)
	}
}

// D191's list keeps a packed interpreter: that it cannot be looked into does
// not take away its name. Its version is compressed with the rest.
func TestRun_APackedRuntimeIsStillNamed(t *testing.T) {
	doc, stderr, _ := scanAppScope(t, alpineLayer(), []probeLayerEntry{
		{name: "usr/local/bin/node", body: upxELF(nil), mode: 0o755},
		{name: "opt/node/node", body: upxELF(nil), mode: 0o755}})
	var got []string
	for _, r := range doc.InventoryScope.UnpackagedRuntimes {
		got = append(got, r.Name+" "+r.Version+"@ "+r.Path)
	}
	if want := []string{"Node.js @ opt/node/node", "Node.js @ usr/local/bin/node"}; !equalStrings(got, want) || len(doc.Unread) != 2 {
		t.Errorf("runtimes = %v, unread = %+v; want %v and both\n%s", got, doc.Unread, want, stderr)
	}

	// A Go binary called node whose build info does not read is known to be
	// Go, and is no interpreter.
	old := oldFormat(t, bboltBinary(t))
	doc, stderr, _ = scanAppScope(t, alpineLayer(), []probeLayerEntry{
		{name: "usr/local/bin/node", body: old, mode: 0o755}, {name: "opt/node/node", body: old, mode: 0o755}})
	if len(doc.InventoryScope.UnpackagedRuntimes) != 0 || len(doc.Unread) != 2 {
		t.Errorf("Go binaries: runtimes = %+v, unread = %+v; want none and both\n%s", doc.InventoryScope.UnpackagedRuntimes, doc.Unread, stderr)
	}
}

// An image that is one packed executable on scratch has no package database
// and nothing the probes can read, so the scan is refused, as it was. The
// refusal said nothing was found; it now names the executable and why.
// hairyhenderson/gomplate's -slim images are this.
func TestRun_AnImageOfOnePackedExecutableNamesIt(t *testing.T) {
	code, _, stderr := scanD183(t, Options{}, []probeLayerEntry{{name: "bin/app", body: upxELF(nil), mode: 0o755}})
	if code != 2 || strings.Count(stderr, "error: ") != 1 {
		t.Fatalf("exit = %d, want 2 with one error line\n%s", code, stderr)
	}
	const named = "; not resolved: bin/app (" + packedReason + "); and none of the application packages an image scan reads "
	const rest = "so there is nothing to check: scan the application's lockfile, directory or binary, or an SBOM of the image\n"
	if !strings.Contains(stderr, "no supported package database found") || !strings.Contains(stderr, named) || !strings.HasSuffix(stderr, rest) {
		t.Errorf("the refusal does not name the packed executable:\n%s", stderr)
	}
}

// `assay scan file:<binary>` reads through debug/buildinfo, which calls a Go
// program packed with UPX "not a Go executable".
func TestRun_APackedBinaryScannedAsAFile(t *testing.T) {
	for name, body := range map[string][]byte{"UPX 4": upxELF(nil), "UPX 5": upxELF([]byte("a note of odd size."))} {
		path := filepath.Join(t.TempDir(), "tool")
		if err := os.WriteFile(path, body, 0o755); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := Run(context.Background(), probeDB(t), "file:"+path, Options{}, &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "it is packed with UPX, and neither whether it is a Go binary") ||
			strings.Contains(errOut.String(), "not a Go executable") {
			t.Errorf("%s: exit = %d, want 2 saying it is packed\n%s", name, code, errOut.String())
		}
	}
	// A file that is not packed keeps debug/buildinfo's own words.
	path := filepath.Join(t.TempDir(), "c")
	if err := os.WriteFile(path, bytes.Replace(upxELF(nil), []byte("UPX!"), []byte("none"), 1), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "file:"+path, Options{}, &out, &errOut); code != 2 || strings.Contains(errOut.String(), "packed") {
		t.Errorf("not packed: exit = %d, want 2 without the word packed\n%s", code, errOut.String())
	}
}
