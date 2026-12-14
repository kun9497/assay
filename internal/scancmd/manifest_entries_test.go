package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// Codex review of db37d0c3 (N-META-1, -2, -4, -5, -6), the callers' tests.
// Each row is a record of packages, or a lockfile, that either a tool writes
// (and must stay what it was) or no tool writes (and had been read as fewer
// packages than it names, or as none, with nothing not evaluated).

// entriesDB covers every ecosystem these rows key, with one critical
// advisory for each normal twin's package, so a row that is read finds it
// and a row that is passed over does not.
func entriesDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ecosystems := []string{"Alpine:v3.19", "Debian:12", "Arch:rolling", "NuGet", "Packagist", "npm", "PyPI", "crates.io", "RubyGems"}
	for i, a := range []struct{ eco, name, fixed string }{
		{"NuGet", "deployed.lib", "13.0.1"},
		{"Packagist", "twig/twig", "3.4.3"},
		{"Alpine:v3.19", "musl", "1.2.4-r3"},
		{"Debian:12", "bash", "5.2.15-3"},
		{"Arch:rolling", "bash", "5.2.038-1"},
	} {
		if err := w.Put(advisory.Advisory{ID: "GHSA-meta-0000-000" + string(rune('1'+i)), Kind: advisory.KindVulnerability, Database: "GHSA",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: a.eco, Name: a.name,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: a.fixed}}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: ecosystems}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

type entriesSummary struct {
	Summary struct {
		Components       int `json:"components"`
		Evaluated        int `json:"evaluated"`
		NotEvaluated     int `json:"notEvaluated"`
		IncompleteChecks int `json:"incompleteChecks"`
		UnreadManifests  int `json:"unreadManifests"`
		Findings         int `json:"findings"`
	} `json:"summary"`
	Unread []struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	} `json:"unread"`
}

func scanEntries(t *testing.T, db, target string) (int, entriesSummary, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, target, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut)
	var doc entriesSummary
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%s: %v\nstdout: %s\nstderr: %s", target, err, out.String(), errOut.String())
	}
	return code, doc, errOut.String()
}

// N-META-4, deps.json: a library the runtime target deploys must say what
// kind of library it is. One that does not -- its entry null, empty, or of
// a type the format does not define -- is one package not evaluated. What
// the SDK writes stays as it was.
func TestRun_ADeployedLibraryOfNoKnownTypeIsCounted(t *testing.T) {
	const deps = "app/App.deps.json"
	doc := func(entry string) string {
		return `{"runtimeTarget":{"name":"t"},"targets":{"t":{"App/1.0.0":{"runtime":{"App.dll":{}}},"Deployed.Lib/13.0.0":{"runtime":{"lib/x.dll":{}}}}},` +
			`"libraries":{"App/1.0.0":{"type":"project"},"Deployed.Lib/13.0.0":` + entry + `}}`
	}
	for name, tc := range map[string]struct {
		body              string
		notEval, findings int
	}{
		"a package":                     {doc(`{"type":"package","serviceable":true}`), 0, 1},
		"a package, type capitalised":   {doc(`{"type":"Package"}`), 0, 1},
		"a project":                     {doc(`{"type":"project"}`), 0, 0},
		"a reference":                   {doc(`{"type":"reference"}`), 0, 0},
		"a reference assembly":          {doc(`{"type":"referenceassembly"}`), 0, 0},
		"an msbuild project":            {doc(`{"type":"msbuildproject"}`), 0, 0},
		"an entry of null":              {doc(`null`), 1, 0},
		"an empty entry":                {doc(`{}`), 1, 0},
		"an entry with no type":         {doc(`{"serviceable":true}`), 1, 0},
		"an entry with an empty type":   {doc(`{"type":""}`), 1, 0},
		"an entry of an unknown type":   {doc(`{"type":"Package2"}`), 1, 0},
		"an entry whose type is null":   {doc(`{"type":null}`), 1, 0},
		"no runtime target, no type":    {`{"libraries":{"Deployed.Lib/13.0.0":{}}}`, 1, 0},
		"no runtime target, a package":  {`{"libraries":{"Deployed.Lib/13.0.0":{"type":"package"}}}`, 0, 1},
		"no runtime target, a project":  {`{"libraries":{"App/1.0.0":{"type":"project"}}}`, 0, 0},
		"compile-only, no type":         {`{"runtimeTarget":{"name":"t"},"targets":{"t":{"Deployed.Lib/13.0.0":{"compile":{"ref/x.dll":{}}}}},"libraries":{"Deployed.Lib/13.0.0":{}}}`, 0, 0},
		"compile-only, an unknown type": {`{"runtimeTarget":{"name":"t"},"targets":{"t":{"Deployed.Lib/13.0.0":{}}},"libraries":{"Deployed.Lib/13.0.0":{"type":"other"}}}`, 0, 0},
		"native asset, no type":         {`{"runtimeTarget":{"name":"t"},"targets":{"t":{"Deployed.Lib/13.0.0":{"native":{"x.so":{}}}}},"libraries":{"Deployed.Lib/13.0.0":{}}}`, 1, 0},
		"runtimeTargets asset, no type": {`{"runtimeTarget":{"name":"t"},"targets":{"t":{"Deployed.Lib/13.0.0":{"runtimeTargets":{"x.dll":{}}}}},"libraries":{"Deployed.Lib/13.0.0":{"type":"x"}}}`, 1, 0},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: deps, body: []byte(tc.body)}})
		code, doc, stderr := scanEntries(t, entriesDB(t), "docker-archive:"+tarPath)
		want := 0
		if tc.notEval > 0 {
			want = 2
		}
		if code != want || doc.Summary.NotEvaluated != tc.notEval || doc.Summary.Findings != tc.findings {
			t.Errorf("%s: exit %d, %d not evaluated, %d findings; want %d, %d, %d\n%s", name, code, doc.Summary.NotEvaluated, doc.Summary.Findings, want, tc.notEval, tc.findings, stderr)
		}
	}
}

// N-META-4, Composer: every element of the packages list is a package. One
// that is not an object naming one is a package not evaluated, in an image's
// installed.json and in a directory's composer.lock alike.
func TestRun_AComposerEntryNamingNoPackageIsCounted(t *testing.T) {
	const twig = `{"name":"twig/twig","version":"v3.4.2"}`
	for name, tc := range map[string]struct {
		list              string
		notEval, findings int
	}{
		"a package":                     {`[` + twig + `]`, 0, 1},
		"nothing installed":             {`[]`, 0, 0},
		"a path repository":             {`[{"name":"app/local","version":"1.0.0","dist":{"type":"path","url":"../local"}}]`, 0, 0},
		"a null element":                {`[null]`, 1, 0},
		"an empty element":              {`[{}]`, 1, 0},
		"an element with no name":       {`[{"version":"v3.4.2"}]`, 1, 0},
		"an element with an empty name": {`[{"name":"","version":"v3.4.2"}]`, 1, 0},
		"a package and a null":          {`[` + twig + `,null]`, 1, 1},
	} {
		t.Run("installed.json "+name, func(t *testing.T) {
			tarPath := filepath.Join(t.TempDir(), "image.tar")
			writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: "app/vendor/composer/installed.json", body: []byte(`{"packages":` + tc.list + `}`)}})
			code, doc, stderr := scanEntries(t, entriesDB(t), "docker-archive:"+tarPath)
			want := 0
			if tc.notEval > 0 {
				want = 2
			}
			if code != want || doc.Summary.NotEvaluated != tc.notEval || doc.Summary.Findings != tc.findings {
				t.Errorf("exit %d, %d not evaluated, %d findings; want %d, %d, %d\n%s", code, doc.Summary.NotEvaluated, doc.Summary.Findings, want, tc.notEval, tc.findings, stderr)
			}
		})
		t.Run("composer.lock "+name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(`{"packages":`+tc.list+`,"packages-dev":[]}`), 0o644); err != nil {
				t.Fatal(err)
			}
			code, doc, stderr := scanEntries(t, entriesDB(t), "dir:"+dir)
			want := 0
			if tc.notEval > 0 {
				want = 2
			}
			if code != want || doc.Summary.NotEvaluated != tc.notEval || doc.Summary.Findings != tc.findings {
				t.Errorf("exit %d, %d not evaluated, %d findings; want %d, %d, %d\n%s", code, doc.Summary.NotEvaluated, doc.Summary.Findings, want, tc.notEval, tc.findings, stderr)
			}
		})
	}
}

// N-META-1, -2 and -5: a lockfile in a directory scan that parses and is not
// a lockfile its tool writes is a manifest not read -- listed in unread[],
// exit 2 under the strict gate -- and what each tool writes for a project
// with no dependency is read as the empty lockfile it is.
func TestRun_ALockfileNoToolWritesIsNotRead(t *testing.T) {
	const (
		npmEmpty     = `{"name":"empty","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"empty","version":"1.0.0"}}}`
		cargoRoot    = "[root]\nname = \"hello\"\nversion = \"0.1.0\"\ndependencies = [\n]\n"
		cargoEmpty   = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\n"
		uvEmpty      = "version = 1\nrevision = 3\nrequires-python = \">=3.11\"\n\n[[package]]\nname = \"hello\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n"
		uvNoMember   = "version = 1\nrevision = 3\nrequires-python = \">=3.13\"\n"
		gemEmpty     = "GEM\n  remote: https://rubygems.org/\n  specs:\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n\nBUNDLED WITH\n   2.4.10\n"
		poetryEmpty  = "# This file is automatically @generated by Poetry 1.8.3 and should not be changed by hand.\npackage = []\n\n[metadata]\nlock-version = \"2.0\"\npython-versions = \"^3.12\"\ncontent-hash = \"abc\"\n"
		pnpmEmpty    = "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .: {}\n"
		pipfileEmpty = `{"_meta":{"hash":{"sha256":"x"},"pipfile-spec":6,"requires":{},"sources":[]},"default":{},"develop":{}}`
	)
	for name, tc := range map[string]struct {
		file, body string
		unread     bool
	}{
		// What the tools write for no dependency.
		"npm 7+, no dependency":            {"package-lock.json", npmEmpty, false},
		"npm 5-6, no dependency":           {"package-lock.json", `{"name":"x","version":"1.0.0","lockfileVersion":1}`, false},
		"npm 3-4 shrinkwrap, no lock ver":  {"npm-shrinkwrap.json", `{"name":"x","version":"1.0.0"}`, false},
		"npm, an empty packages object":    {"package-lock.json", `{"lockfileVersion":3,"packages":{}}`, false},
		"NuGet, no package":                {"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{}}}`, false},
		"Pipfile.lock, no package":         {"Pipfile.lock", pipfileEmpty, false},
		"Cargo.lock, the root crate alone": {"Cargo.lock", cargoEmpty, false},
		"Cargo.lock, the marker alone":     {"Cargo.lock", "version = 3\n", false},
		// Cargo before 2017 wrote the root crate as a [root] table and no
		// top-level version, so a crate with no dependency locks to that
		// table alone, or with a [metadata] table after it.
		"Cargo.lock, a pre-2017 [root] alone": {"Cargo.lock", cargoRoot, false},
		"Cargo.lock, [root] and [metadata]":   {"Cargo.lock", cargoRoot + "\n[metadata]\n", false},
		"uv.lock, the root project alone":     {"uv.lock", uvEmpty, false},
		"uv.lock, a root with no member":      {"uv.lock", uvNoMember, false},
		"Gemfile.lock, no gem":                {"Gemfile.lock", gemEmpty, false},
		"poetry.lock, no dependency":          {"poetry.lock", poetryEmpty, false},
		"pnpm-lock.yaml, no dependency":       {"pnpm-lock.yaml", pnpmEmpty, false},
		// What no tool writes.
		"npm, an empty object":               {"package-lock.json", `{}`, true},
		"npm, null":                          {"package-lock.json", `null`, true},
		"npm, a version and nothing":         {"package-lock.json", `{"lockfileVersion":3}`, true},
		"npm, null packages":                 {"package-lock.json", `{"lockfileVersion":3,"packages":null}`, true},
		"npm, no version and nothing":        {"package-lock.json", `{"name":"x","version":"1.0.0"}`, true},
		"npm shrinkwrap, null":               {"npm-shrinkwrap.json", `null`, true},
		"NuGet, an empty object":             {"packages.lock.json", `{}`, true},
		"NuGet, null":                        {"packages.lock.json", `null`, true},
		"NuGet, null dependencies":           {"packages.lock.json", `{"version":1,"dependencies":null}`, true},
		"NuGet, version 3 layout":            {"packages.lock.json", `{"version":3,"net8.0":{"framework":"net8.0","dependencies":{}}}`, true},
		"Pipfile.lock, an empty object":      {"Pipfile.lock", `{}`, true},
		"Pipfile.lock, null":                 {"Pipfile.lock", `null`, true},
		"Pipfile.lock, null categories":      {"Pipfile.lock", `{"_meta":{},"default":null,"develop":null}`, true},
		"Cargo.lock, empty":                  {"Cargo.lock", "", true},
		"Cargo.lock, not a lockfile":         {"Cargo.lock", "hello world\n", true},
		"Cargo.lock, [metadata] alone":       {"Cargo.lock", "[metadata]\n", true},
		"uv.lock, empty":                     {"uv.lock", "", true},
		"Gemfile.lock, empty":                {"Gemfile.lock", "", true},
		"Gemfile.lock, not a lockfile":       {"Gemfile.lock", "hello world\nnot a lockfile\n", true},
		"Gemfile.lock, no source section":    {"Gemfile.lock", "PLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nBUNDLED WITH\n   2.4.10\n", true},
		"poetry.lock, metadata alone":        {"poetry.lock", "[metadata]\nlock-version = \"2.0\"\n", true},
		"poetry.lock, a package array of 1":  {"poetry.lock", "package = [1]\n\n[metadata]\nlock-version = \"2.0\"\n", true},
		"pnpm-lock.yaml, no lockfileVersion": {"pnpm-lock.yaml", "importers:\n  .: {}\n", true},
		"pnpm-lock.yaml, empty":              {"pnpm-lock.yaml", "", true},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		code, doc, stderr := scanEntries(t, entriesDB(t), "dir:"+dir)
		listed := len(doc.Unread) == 1 && doc.Unread[0].Path == tc.file && doc.Unread[0].Reason != "" && doc.Summary.UnreadManifests == 1
		want := 0
		if tc.unread {
			want = 2
		}
		if code != want || listed != tc.unread || doc.Summary.NotEvaluated != 0 {
			t.Errorf("%s: exit %d, unread %+v (%d), %d not evaluated; want exit %d, listed %v, 0\n%s", name, code, doc.Unread, doc.Summary.UnreadManifests, doc.Summary.NotEvaluated, want, tc.unread, stderr)
		}
	}
}

// N-META-6: an installed-package record with no version is one package not
// evaluated -- counted once, not handed to the matcher to fail one check per
// advisory -- and a dpkg stanza whose files are gone is not counted at all.
func TestRun_AnOSRecordWithNoVersionIsOneSkip(t *testing.T) {
	const (
		apkMusl     = "P:musl\nV:1.2.4-r2\nA:x86_64\n\n"
		apkNoVer    = "P:musl-utils\nA:x86_64\no:musl\n\n"
		dpkgBash    = "Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2\nArchitecture: amd64\n\n"
		dpkgNoVer   = "Package: bash-doc\nStatus: install ok installed\nArchitecture: all\nSource: bash\n\n"
		dpkgRemoved = "Package: oldpkg\nStatus: deinstall ok config-files\nArchitecture: amd64\n\n"
		pacBash     = "%NAME%\nbash\n\n%VERSION%\n5.2.037-1\n\n%ARCH%\nx86_64\n"
		pacNoVer    = "%NAME%\nreadline\n\n%ARCH%\nx86_64\n"
	)
	apk := func(db string) []probeLayerEntry {
		return []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseAlpine319)}, {name: apkDBPath, body: []byte(db)}}
	}
	dpkg := func(db string) []probeLayerEntry {
		return []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseDebian12)}, {name: dpkgDBPath, body: []byte(db)}}
	}
	pacman := func(descs ...string) []probeLayerEntry {
		l := []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseArch)}}
		for i, d := range descs {
			l = append(l, probeLayerEntry{name: pacmanLocalDir + "/pkg" + string(rune('a'+i)) + "-1-1/desc", body: []byte(d)})
		}
		return l
	}
	for name, tc := range map[string]struct {
		layer                                []probeLayerEntry
		components, evaluated, notEval, find int
	}{
		"apk, versioned":                 {apk(apkMusl), 1, 1, 0, 1},
		"apk, one record with no V:":     {apk(apkMusl + apkNoVer), 2, 1, 1, 1},
		"apk, no record with a version":  {apk(apkNoVer), 1, 0, 1, 0},
		"dpkg, versioned":                {dpkg(dpkgBash), 1, 1, 0, 1},
		"dpkg, an installed stanza bare": {dpkg(dpkgBash + dpkgNoVer), 2, 1, 1, 1},
		"dpkg, a removed stanza bare":    {dpkg(dpkgBash + dpkgRemoved), 1, 1, 0, 1},
		"pacman, versioned":              {pacman(pacBash), 1, 1, 0, 1},
		"pacman, a desc with no version": {pacman(pacBash, pacNoVer), 2, 1, 1, 1},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, tc.layer)
		code, doc, stderr := scanEntries(t, entriesDB(t), "docker-archive:"+tarPath)
		want := 0
		if tc.notEval > 0 {
			want = 2
		}
		s := doc.Summary
		if code != want || s.Components != tc.components || s.Evaluated != tc.evaluated || s.NotEvaluated != tc.notEval || s.IncompleteChecks != 0 || s.Findings != tc.find {
			t.Errorf("%s: exit %d, summary %+v; want exit %d, %d components, %d evaluated, %d not evaluated, 0 incomplete checks, %d findings\n%s",
				name, code, s, want, tc.components, tc.evaluated, tc.notEval, tc.find, stderr)
		}
		if tc.notEval > 0 && !strings.Contains(stderr, "not evaluated") && !strings.Contains(stderr, "could be evaluated") {
			t.Errorf("%s: stderr does not say a package was not evaluated:\n%s", name, stderr)
		}
	}
}

// A record with no version is not evaluated, and still owns its files: the
// Python distribution its dpkg list names stays the OS inventory's (D178),
// where handing the probes only the versioned records read it a second
// time, as an application package of its own.
func TestRun_AnOSRecordWithNoVersionStillOwnsItsFiles(t *testing.T) {
	const meta = "usr/lib/python3/dist-packages/requests-2.25.0.dist-info/METADATA"
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseDebian12)},
		{name: dpkgDBPath, body: []byte("Package: python3-requests\nStatus: install ok installed\nArchitecture: all\n\n" +
			"Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.15-2\n\n")},
		{name: "var/lib/dpkg/info/python3-requests.list", body: []byte("/.\n/usr/lib/python3/dist-packages/requests-2.25.0.dist-info\n/" + meta + "\n")},
		{name: meta, body: []byte("Metadata-Version: 2.1\nName: requests\nVersion: 2.25.0\n")},
	})
	code, doc, stderr := scanEntries(t, entriesDB(t), "docker-archive:"+tarPath)
	if s := doc.Summary; code != 2 || s.Components != 2 || s.NotEvaluated != 1 || s.Evaluated != 1 {
		t.Errorf("exit %d, summary %+v; want exit 2, bash evaluated and the bare record not, requests not read\n%s", code, s, stderr)
	}
}

// N-META-6, named: the records counted above are named on stderr, so the
// operator can find them, and stdout's report is what it was. A name is
// untrusted text from the image and is escaped before it reaches the
// terminal; past ten names the rest are counted.
func TestRun_AnOSRecordWithNoVersionIsNamedOnStderr(t *testing.T) {
	const prefix = " installed package record(s) state no version and were not evaluated: "
	bare := func(name string) string { return "P:" + name + "\nA:x86_64\n\n" }
	for name, tc := range map[string]struct {
		names    []string
		want     string
		absent   []string
		rawBytes string
	}{
		"one record": {
			names: []string{"musl-utils"},
			want:  "1" + prefix + "musl-utils\n",
		},
		"twelve records, one of them hostile": {
			names: []string{"evil\x1b[31m", "bare01", "bare02", "bare03", "bare04", "bare05", "bare06", "bare07", "bare08", "bare09", "bare10", "bare11"},
			want: "12" + prefix + `evil\x1b[31m, bare01, bare02, bare03, bare04, bare05, bare06, bare07, bare08, bare09` +
				", and 2 more\n",
			absent:   []string{"bare10", "bare11"},
			rawBytes: "\x1b",
		},
	} {
		db := "P:musl\nV:1.2.4-r2\nA:x86_64\n\n"
		for _, n := range tc.names {
			db += bare(n)
		}
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseAlpine319)}, {name: apkDBPath, body: []byte(db)}})
		var out, errOut bytes.Buffer
		Run(context.Background(), entriesDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut)
		stderr := errOut.String()
		if !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: stderr does not hold %q:\n%s", name, tc.want, stderr)
		}
		for _, n := range tc.absent {
			if strings.Contains(stderr, n) {
				t.Errorf("%s: stderr names %q, past the ten:\n%s", name, n, stderr)
			}
		}
		if tc.rawBytes != "" && strings.Contains(stderr, tc.rawBytes) {
			t.Errorf("%s: stderr carries a raw control byte:\n%q", name, stderr)
		}
		if !json.Valid(out.Bytes()) {
			t.Fatalf("%s: stdout is not one JSON document:\n%s", name, out.String())
		}
		// The hostile name is JSON-escaped on stdout, so its plain prefix is
		// what a leak would show.
		for _, n := range append([]string{"evil"}, tc.names...) {
			if strings.Contains(out.String(), n) {
				t.Errorf("%s: stdout names the bare record %q:\n%s", name, n, out.String())
			}
		}
	}
}
