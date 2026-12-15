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
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// blankDB is entriesDB's shape with one advisory per ecosystem these rows
// match: twig/twig < 3.4.3, lodash < 4.17.21, Deployed.Lib < 13.0.1.
func blankDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range []struct{ eco, name, fixed string }{
		{"Packagist", "twig/twig", "3.4.3"},
		{"npm", "lodash", "4.17.21"},
		{"NuGet", "deployed.lib", "13.0.1"},
	} {
		if err := w.Put(advisory.Advisory{ID: "GHSA-blnk-0000-000" + string(rune('1'+i)), Kind: advisory.KindVulnerability, Database: "GHSA",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: a.eco, Name: a.name,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: a.fixed}}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19", "NuGet", "Packagist", "npm"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

type blankReport struct {
	Packages []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"packages"`
	Summary struct {
		Components       int `json:"components"`
		Evaluated        int `json:"evaluated"`
		NotEvaluated     int `json:"notEvaluated"`
		IncompleteChecks int `json:"incompleteChecks"`
		Findings         int `json:"findings"`
	} `json:"summary"`
}

func scanBlank(t *testing.T, target string) (int, blankReport, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	band := severity.High
	code := Run(context.Background(), blankDB(t), target, Options{Output: "json", FailOn: &band, FailOnIncomplete: true, ListPackages: true}, &out, &errOut)
	var doc blankReport
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%s: %v\nstdout: %s\nstderr: %s", target, err, out.String(), errOut.String())
	}
	return code, doc, errOut.String()
}

// A name or version that is blank, or padded with blanks, is judged by what
// the format's own tool makes of it (review after db37d0c3). Composer trims
// a version before it normalises it (VersionParser::normalize) and node-semver
// trims one before it parses it, so a padded version is the version: read as
// the clean twin, purl and all. No Composer, npm or NuGet name can hold
// whitespace -- Composer's is vendor/name of [a-z0-9_.-], npm's
// validate-npm-package-name refuses spaces and leading or trailing blanks,
// NuGet's id is \w+([.-]\w+)* -- and none of the three tools trims one, so a
// blank or padded name is a package whose identity is lost: counted not
// evaluated, as a missing name already was. A whitespace-only version is no
// version, and takes the missing version's skip, not one failed check per
// advisory. Each of these had been cataloged and matched nothing, exit 0
// where the clean twin is exit 1.
func TestRun_ABlankOrPaddedNameOrVersionIsJudgedByItsFormat(t *testing.T) {
	type want struct {
		notEval, findings int
		purl              string // the one package listed, when one is
	}
	composer := func(name, ver string) string {
		return `[{"name":` + quote(name) + `,"version":` + quote(ver) + `}]`
	}
	npm := func(name, ver string) string {
		return `{"name":` + quote(name) + `,"version":` + quote(ver) + `}`
	}
	nuget := func(id, ver string) string {
		return `{"version":1,"dependencies":{"net8.0":{` + quote(id) + `:{"type":"Direct","resolved":` + quote(ver) + `}}}}`
	}
	type row struct {
		name, kind, body string
		want             want
	}
	var rows []row
	for _, c := range []struct {
		label, name, ver string
		want             want
	}{
		{"clean", "twig/twig", "v3.4.2", want{0, 1, "pkg:composer/twig/twig@v3.4.2"}},
		{"name of spaces", "   ", "v3.4.2", want{1, 0, ""}},
		{"name padded", " twig/twig ", "v3.4.2", want{1, 0, ""}},
		{"name with a tab", "twig/\ttwig", "v3.4.2", want{1, 0, ""}},
		{"version padded", "twig/twig", " v3.4.2\t", want{0, 1, "pkg:composer/twig/twig@v3.4.2"}},
		{"version of spaces", "twig/twig", "   ", want{1, 0, ""}},
	} {
		rows = append(rows,
			row{"installed.json " + c.label, "installed.json", `{"packages":` + composer(c.name, c.ver) + `}`, c.want},
			row{"composer.lock " + c.label, "composer.lock", `{"packages":` + composer(c.name, c.ver) + `,"packages-dev":[]}`, c.want})
	}
	for _, c := range []struct {
		label, name, ver string
		want             want
	}{
		{"clean", "lodash", "4.17.20", want{0, 1, "pkg:npm/lodash@4.17.20"}},
		{"name of spaces", "   ", "4.17.20", want{1, 0, ""}},
		{"name padded", " lodash ", "4.17.20", want{1, 0, ""}},
		{"version padded", "lodash", " 4.17.20 ", want{0, 1, "pkg:npm/lodash@4.17.20"}},
		{"version of spaces", "lodash", "   ", want{1, 0, ""}},
	} {
		rows = append(rows, row{"node_modules " + c.label, "npm", npm(c.name, c.ver), c.want})
	}
	for _, c := range []struct {
		label, id, ver string
		want           want
	}{
		{"clean", "Deployed.Lib", "13.0.0", want{0, 1, "pkg:nuget/Deployed.Lib@13.0.0"}},
		{"id of spaces", "   ", "13.0.0", want{1, 0, ""}},
		{"id padded", " Deployed.Lib ", "13.0.0", want{1, 0, ""}},
		{"version of spaces", "Deployed.Lib", "   ", want{1, 0, ""}},
	} {
		rows = append(rows, row{"packages.lock.json " + c.label, "packages.lock.json", nuget(c.id, c.ver), c.want})
	}

	for _, r := range rows {
		var target string
		switch r.kind {
		case "installed.json", "npm":
			at := "app/vendor/composer/installed.json"
			if r.kind == "npm" {
				at = "app/node_modules/lodash/package.json"
			}
			tarPath := filepath.Join(t.TempDir(), "image.tar")
			writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: at, body: []byte(r.body)}})
			target = "docker-archive:" + tarPath
		default:
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, r.kind), []byte(r.body), 0o644); err != nil {
				t.Fatal(err)
			}
			target = "dir:" + dir
		}
		code, doc, stderr := scanBlank(t, target)
		wantExit := 0
		switch {
		case r.want.notEval > 0:
			wantExit = 2
		case r.want.findings > 0:
			wantExit = 1
		}
		s := doc.Summary
		var purl string
		for _, p := range doc.Packages {
			if !strings.HasPrefix(p.PURL, "pkg:apk/") {
				purl = p.PURL
			}
		}
		if code != wantExit || s.NotEvaluated != r.want.notEval || s.Findings != r.want.findings || s.IncompleteChecks != 0 || purl != r.want.purl {
			t.Errorf("%s: exit %d, summary %+v, purl %q; want exit %d, %d not evaluated, %d findings, 0 incomplete checks, purl %q\n%s",
				r.name, code, s, purl, wantExit, r.want.notEval, r.want.findings, r.want.purl, stderr)
		}
	}
}

// An apk record whose V: holds only blanks has no version: one skip named
// on stderr (D200's OS rule), not a package evaluated against nothing.
func TestRun_AnOSRecordWithABlankVersionIsOneSkip(t *testing.T) {
	for name, tc := range map[string]struct {
		v                 string
		notEval, evaluted int
	}{
		"a version":         {"V:1.2.3-r0", 0, 2},
		"no V: value":       {"V:", 1, 1},
		"a V: of spaces":    {"V:   ", 1, 1},
		"a V: of a tab":     {"V:\t", 1, 1},
		"no V: line at all": {"", 1, 1},
	} {
		db := "P:musl\nV:1.2.4-r2\nA:x86_64\n\nP:qa-check\n" + tc.v + "\nA:x86_64\n\n"
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseAlpine319)}, {name: apkDBPath, body: []byte(db)}})
		code, doc, stderr := scanBlank(t, "docker-archive:"+tarPath)
		want := 0
		if tc.notEval > 0 {
			want = 2
		}
		if s := doc.Summary; code != want || s.NotEvaluated != tc.notEval || s.Evaluated != tc.evaluted || s.IncompleteChecks != 0 {
			t.Errorf("%s: exit %d, summary %+v; want exit %d, %d not evaluated, %d evaluated\n%s", name, code, s, want, tc.notEval, tc.evaluted, stderr)
		}
		if tc.notEval > 0 && !bytes.Contains([]byte(stderr), []byte("qa-check")) {
			t.Errorf("%s: stderr does not name the record:\n%s", name, stderr)
		}
	}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// The same rule across the other readers: a name or a version of blanks
// alone is none, and the package is counted not evaluated -- never one
// cataloged to match nothing, nor one failed check per advisory.
func TestRun_ABlankNameOrVersionIsNoneInEveryReader(t *testing.T) {
	const poetryMeta = "\n[metadata]\nlock-version = \"2.1\"\ncontent-hash = \"abc\"\n"
	for name, tc := range map[string]struct{ file, body string }{
		"Cargo.lock name":           {"Cargo.lock", "version = 4\n\n[[package]]\nname = \"   \"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"},
		"Cargo.lock version":        {"Cargo.lock", "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"   \"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"},
		"uv.lock version":           {"uv.lock", "version = 1\n\n[[package]]\nname = \"requests\"\nversion = \"   \"\nsource = { registry = \"https://pypi.org/simple\" }\n"},
		"poetry.lock name":          {"poetry.lock", "[[package]]\nname = \"   \"\nversion = \"2.20.0\"\n" + poetryMeta},
		"poetry.lock version":       {"poetry.lock", "[[package]]\nname = \"requests\"\nversion = \"   \"\n" + poetryMeta},
		"Pipfile.lock name":         {"Pipfile.lock", `{"_meta":{},"default":{"   ":{"version":"==2.25.0"}},"develop":{}}`},
		"package-lock.json v3 ver":  {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/lodash":{"version":"   "}}}`},
		"package-lock.json v3 name": {"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"r"},"node_modules/   ":{"version":"4.17.20"}}}`},
		"package-lock.json v1 ver":  {"package-lock.json", `{"lockfileVersion":1,"dependencies":{"lodash":{"version":"   "}}}`},
		"Gemfile.lock version":      {"Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack ( )\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n"},
		"yarn.lock v1 version":      {"yarn.lock", "# yarn lockfile v1\n\n\nlodash@^4.17.0:\n  version \"   \"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"\n"},
		"yarn.lock berry version":   {"yarn.lock", "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.0\":\n  version: \"   \"\n  resolution: \"lodash@npm:4.17.20\"\n"},
		"pnpm-lock.yaml version":    {"pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4\n        version: 4.17.20\n\npackages:\n\n  'lodash@ ':\n    resolution: {integrity: sha512-x}\n"},
		"go.mod version":            {"go.mod", "module example.com/app\n\ngo 1.21\n\nrequire golang.org/x/text \"   \"\n"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		code, doc, stderr := scanBlank(t, "dir:"+dir)
		if s := doc.Summary; code != 2 || s.NotEvaluated < 1 || s.IncompleteChecks != 0 || len(doc.Packages) != 0 {
			t.Errorf("%s: exit %d, summary %+v, packages %+v; want exit 2, the blank one not evaluated, nothing cataloged\n%s", name, code, s, doc.Packages, stderr)
		}
	}
}

// Image readers: a gemspec, a deps.json library and a CycloneDX component.
func TestRun_ABlankNameOrVersionIsNoneInImagesAndSBOMs(t *testing.T) {
	for name, tc := range map[string]struct{ at, body string }{
		"gemspec name":       {"usr/local/bundle/specifications/rack-2.0.0.gemspec", "Gem::Specification.new do |s|\n  s.name = \"   \"\n  s.version = \"2.0.0\"\nend\n"},
		"gemspec version":    {"usr/local/bundle/specifications/rack-2.0.0.gemspec", "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.version = \"   \"\nend\n"},
		"deps.json id":       {"app/App.deps.json", `{"runtimeTarget":{"name":"t"},"targets":{"t":{"   /13.0.0":{"runtime":{"x.dll":{}}}}},"libraries":{"   /13.0.0":{"type":"package"}}}`},
		"deps.json version":  {"app/App.deps.json", `{"runtimeTarget":{"name":"t"},"targets":{"t":{"Deployed.Lib/   ":{"runtime":{"x.dll":{}}}}},"libraries":{"Deployed.Lib/   ":{"type":"package"}}}`},
		"deps.json id inner": {"app/App.deps.json", `{"runtimeTarget":{"name":"t"},"targets":{"t":{" Deployed.Lib /13.0.0":{"runtime":{"x.dll":{}}}}},"libraries":{" Deployed.Lib /13.0.0":{"type":"package"}}}`},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: tc.at, body: []byte(tc.body)}})
		code, doc, stderr := scanBlank(t, "docker-archive:"+tarPath)
		var app int
		for _, p := range doc.Packages {
			if !strings.HasPrefix(p.PURL, "pkg:apk/") {
				app++
			}
		}
		if s := doc.Summary; code != 2 || s.NotEvaluated != 1 || s.IncompleteChecks != 0 || app != 0 {
			t.Errorf("%s: exit %d, summary %+v, %d application packages; want exit 2, 1 not evaluated, none cataloged\n%s", name, code, s, app, stderr)
		}
	}
	for name, comp := range map[string]string{
		"CycloneDX, an npm version of blanks":    `{"type":"library","name":"lodash","version":"   ","purl":"pkg:npm/lodash@%20%20"}`,
		"CycloneDX, an Alpine version of blanks": `{"type":"library","name":"musl","version":"   ","purl":"pkg:apk/alpine/musl@%20%20?arch=x86_64&distro=alpine-3.19.9"}`,
	} {
		sbom := filepath.Join(t.TempDir(), "bom.json")
		if err := os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`+comp+`]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, doc, stderr := scanBlank(t, sbom); code != 2 || doc.Summary.NotEvaluated != 1 || doc.Summary.IncompleteChecks != 0 {
			t.Errorf("%s: exit %d, summary %+v; want exit 2, 1 not evaluated\n%s", name, code, doc.Summary, stderr)
		}
	}
}

// Bitnami's two markers and an SPDX SBOM: a version of blanks alone is
// none, and so is a legacy component's name of blanks.
func TestRun_ABlankBitnamiOrSPDXVersionIsNone(t *testing.T) {
	db := ecosDB(t, []string{"Debian:12", "Bitnami"})
	strict := Options{FailOnUnknown: true, FailOnIncomplete: true, FailOnIncompleteTarget: true}
	for name, marker := range map[string]map[string]string{
		"legacy, a version of blanks": {bitnamiLegacyPath: `{"postgresql":{"type":"NAMI","version":"   "}}`},
		"legacy, a name of blanks":    {bitnamiLegacyPath: `{"   ":{"type":"NAMI","version":"17.5.0-14"}}`},
		"spdx, a version of blanks":   {"opt/bitnami/test/.spdx-test.spdx": bitnamiMarkerWith("pkg:bitnami/qa-local@1.0.0", "pkg:bitnami/test@%20%20")},
	} {
		files := map[string]string{osReleasePath: osReleaseDebian12, dpkgDBPath: dpkgOneBase}
		for k, v := range marker {
			files[k] = v
		}
		code, doc, stderr := runImage(t, db, files, strict)
		if code != 2 || doc.Summary.TargetIncomplete != 1 {
			t.Errorf("%s: exit=%d targetIncomplete=%d, want 2/1 (summary %+v; stderr: %s)", name, code, doc.Summary.TargetIncomplete, doc.Summary, stderr)
		}
	}
	for name, purl := range map[string]string{
		"SPDX, an npm version of blanks":    "pkg:npm/lodash@%20%20",
		"SPDX, an Alpine version of blanks": "pkg:apk/alpine/musl@%20%20?arch=x86_64&distro=alpine-3.19.9",
	} {
		sbom := filepath.Join(t.TempDir(), "bom.spdx.json")
		if err := os.WriteFile(sbom, []byte(`{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","packages":[{"name":"x","SPDXID":"SPDXRef-a","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"`+purl+`"}]}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, doc, stderr := scanBlank(t, sbom); code != 2 || doc.Summary.NotEvaluated != 1 || doc.Summary.IncompleteChecks != 0 {
			t.Errorf("%s: exit %d, summary %+v; want exit 2, 1 not evaluated\n%s", name, code, doc.Summary, stderr)
		}
	}
}

// A package.json outside node_modules is a package only when it names a
// name and a version (CatalogStandalone): a padded version is the version,
// and a name npm cannot have is none, so no package -- not one matched
// against nothing.
func TestRun_AStandalonePackageJSONIsJudgedByNpmsRules(t *testing.T) {
	for name, tc := range map[string]struct {
		body     string
		findings int
		purl     string
	}{
		"clean":             {`{"name":"lodash","version":"4.17.20"}`, 1, "pkg:npm/lodash@4.17.20"},
		"version padded":    {`{"name":"lodash","version":" 4.17.20 "}`, 1, "pkg:npm/lodash@4.17.20"},
		"version of blanks": {`{"name":"lodash","version":"   "}`, 0, ""},
		"name padded":       {`{"name":" lodash ","version":"4.17.20"}`, 0, ""},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: "srv/app/package.json", body: []byte(tc.body)}})
		code, doc, stderr := scanBlank(t, "docker-archive:"+tarPath)
		var purl string
		for _, p := range doc.Packages {
			if !strings.HasPrefix(p.PURL, "pkg:apk/") {
				purl = p.PURL
			}
		}
		want := 0
		if tc.findings > 0 {
			want = 1
		}
		if code != want || doc.Summary.Findings != tc.findings || doc.Summary.NotEvaluated != 0 || doc.Summary.IncompleteChecks != 0 || purl != tc.purl {
			t.Errorf("%s: exit %d, summary %+v, purl %q; want exit %d, %d findings, purl %q\n%s", name, code, doc.Summary, purl, want, tc.findings, tc.purl, stderr)
		}
	}
}
