package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// lockDB rates lodash and @qa/scoped (npm), qa-req (PyPI) and qa-crate
// (crates.io) critical below 2.0.0.
func lockDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range [][3]string{
		{"QA1228-0001", "npm", "lodash"}, {"QA1228-0002", "npm", "@qa/scoped"},
		{"QA1228-0003", "PyPI", "qa-req"}, {"QA1228-0004", "crates.io", "qa-crate"},
	} {
		if err := w.Put(advisory.Advisory{
			ID: r[0], Kind: advisory.KindVulnerability, Database: "GHSA",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: r[1], Name: r[2], Ranges: []advisory.Range{{
				Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.0.0"}},
			}}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"PyPI", "crates.io", "npm"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// lockCase is one lockfile scanned as CI scans it: --fail-on high with
// --fail-on-incomplete.
type lockCase struct {
	name, file, body string
	exit             int
	found            string // findings as "name@version", space separated
	notEvaluated     int
	unread           bool
	stderr           string // must be on stderr when set
}

func runLockCases(t *testing.T, cases []lockCase) {
	t.Helper()
	db := lockDB(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, c.file), []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			high := severity.High
			var out, errOut bytes.Buffer
			code := Run(context.Background(), db, "dir:"+dir, Options{Output: "json", FailOn: &high, FailOnIncomplete: true}, &out, &errOut)
			var r struct {
				Summary struct {
					Components, Evaluated, NotEvaluated, UnreadManifests, IncompleteChecks int
				}
				Findings []struct {
					Package struct{ Name, Version string }
				}
			}
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatalf("decode: %v\nstderr: %s", err, errOut.String())
			}
			var found []string
			for _, f := range r.Findings {
				found = append(found, f.Package.Name+"@"+f.Package.Version)
			}
			slices.Sort(found)
			s := r.Summary
			if code != c.exit || strings.Join(found, " ") != c.found || s.NotEvaluated != c.notEvaluated ||
				(s.UnreadManifests == 1) != c.unread || s.IncompleteChecks != 0 {
				t.Errorf("exit %d, findings %q, summary %+v; want exit %d, findings %q, %d not evaluated, unread %v\nstderr: %s",
					code, found, s, c.exit, c.found, c.notEvaluated, c.unread, errOut.String())
			}
			if !strings.Contains(errOut.String(), c.stderr) {
				t.Errorf("stderr does not say %q:\n%s", c.stderr, errOut.String())
			}
		})
	}
}

// Items 4 and 12 of the 2026-12-28 crosscheck. A name its ecosystem cannot
// hold is a package whose identity is lost: counted not evaluated with a
// reason, never cataloged to match nothing (exit 0), and never trimmed into
// the name it resembles.
func TestRun_ALockfileNameItsEcosystemCannotHoldIsNotEvaluated(t *testing.T) {
	const (
		npmBad   = "is not a name npm accepts"
		pyBad    = "is not a name PyPI accepts"
		crateBad = "is not a name Cargo accepts"
		zwsp     = "\\u200b" // the JSON and TOML escape, not the character
	)
	v3 := func(entries string) string {
		return `{"lockfileVersion":3,"packages":{"":{"name":"r"},` + entries + `}}`
	}
	v2 := func(entries, deps string) string {
		return `{"lockfileVersion":2,"packages":{"":{"name":"r"},` + entries + `},"dependencies":{` + deps + `}}`
	}
	v1 := func(deps string) string { return `{"lockfileVersion":1,"dependencies":{` + deps + `}}` }
	uv := func(name string) string {
		return "version = 1\n[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
	}
	poetry := func(name string) string {
		return "[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\n\n[metadata]\nlock-version = \"2.1\"\n"
	}
	cargo := func(name string) string {
		return "version = 3\n[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	}
	pip := func(name string) string {
		return `{"_meta":{},"default":{"` + name + `":{"version":"==1.0.0"}},"develop":{}}`
	}
	pnpm := func(key string) string {
		return "lockfileVersion: '9.0'\npackages:\n  '" + key + "':\n    resolution: {integrity: sha512-abc}\n"
	}
	runLockCases(t, []lockCase{
		{"npm v3 plain", "package-lock.json", v3(`"node_modules/lodash":{"version":"1.0.0"}`), 1, "lodash@1.0.0", 0, false, ""},
		{"npm v3 name padded", "package-lock.json", v3(`"node_modules/lodash":{"name":" lodash ","version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v3 name of blanks", "package-lock.json", v3(`"node_modules/lodash":{"name":"  ","version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v3 name with a tab", "package-lock.json", v3(`"node_modules/lodash":{"name":"lodash\t","version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v3 name with a zero-width space", "package-lock.json", v3(`"node_modules/lodash":{"name":"lodash` + zwsp + `","version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v3 path padded", "package-lock.json", v3(`"node_modules/ lodash ":{"version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v3 path padded under a sound name", "package-lock.json", v3(`"node_modules/ lodash ":{"name":"lodash","version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v3 alias", "package-lock.json", v3(`"node_modules/util":{"name":"lodash","version":"1.0.0"}`), 1, "lodash@1.0.0", 0, false, ""},
		{"npm v3 scoped alias", "package-lock.json", v3(`"node_modules/@a/b":{"name":"@qa/scoped","version":"1.0.0"}`), 1, "@qa/scoped@1.0.0", 0, false, ""},
		{"npm v3 scoped", "package-lock.json", v3(`"node_modules/a/node_modules/@qa/scoped":{"version":"1.0.0"}`), 1, "@qa/scoped@1.0.0", 0, false, ""},
		{"npm v3 scope padded", "package-lock.json", v3(`"node_modules/@qa/scoped":{"name":"@qa/ scoped","version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v2 name padded", "package-lock.json", v2(`"node_modules/lodash":{"name":" lodash","version":"1.0.0"}`, `"lodash":{"version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v1 plain", "package-lock.json", v1(`"lodash":{"version":"1.0.0"}`), 1, "lodash@1.0.0", 0, false, ""},
		{"npm v1 key padded", "package-lock.json", v1(`" lodash ":{"version":"1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v1 key padded, its dependencies read", "package-lock.json", v1(`" a ":{"version":"1.0.0","dependencies":{"lodash":{"version":"1.0.0"}}}`), 2, "lodash@1.0.0", 1, false, npmBad},
		{"npm v1 alias", "package-lock.json", v1(`"util":{"version":"npm:lodash@1.0.0"}`), 1, "lodash@1.0.0", 0, false, ""},
		{"npm v1 scoped alias", "package-lock.json", v1(`"util":{"version":"npm:@qa/scoped@1.0.0"}`), 1, "@qa/scoped@1.0.0", 0, false, ""},
		{"npm v1 alias name padded", "package-lock.json", v1(`"util":{"version":"npm: lodash @1.0.0"}`), 2, "", 1, false, npmBad},
		{"npm v1 alias key padded", "package-lock.json", v1(`" util ":{"version":"npm:lodash@1.0.0"}`), 2, "", 1, false, npmBad},

		{"pip plain", "Pipfile.lock", pip("qa-req"), 1, "qa-req@1.0.0", 0, false, ""},
		{"pip other spelling", "Pipfile.lock", pip("QA_Req"), 1, "QA_Req@1.0.0", 0, false, ""},
		{"pip padded", "Pipfile.lock", pip(" qa-req "), 2, "", 1, false, pyBad},
		{"pip zero-width", "Pipfile.lock", pip("qa-req" + zwsp), 2, "", 1, false, pyBad},
		{"poetry plain", "poetry.lock", poetry("qa-req"), 1, "qa-req@1.0.0", 0, false, ""},
		{"poetry padded", "poetry.lock", poetry(" qa-req "), 2, "", 1, false, pyBad},
		{"poetry inner blank", "poetry.lock", poetry("qa req"), 2, "", 1, false, pyBad},
		{"uv plain", "uv.lock", uv("qa-req"), 1, "qa-req@1.0.0", 0, false, ""},
		{"uv padded", "uv.lock", uv(" qa-req "), 2, "", 1, false, pyBad},
		{"cargo plain", "Cargo.lock", cargo("qa-crate"), 1, "qa-crate@1.0.0", 0, false, ""},
		{"cargo padded", "Cargo.lock", cargo(" qa-crate "), 2, "", 1, false, crateBad},
		{"pnpm plain", "pnpm-lock.yaml", pnpm("lodash@1.0.0"), 1, "lodash@1.0.0", 0, false, ""},
		{"pnpm scoped", "pnpm-lock.yaml", pnpm("@qa/scoped@1.0.0"), 1, "@qa/scoped@1.0.0", 0, false, ""},
		{"pnpm padded", "pnpm-lock.yaml", pnpm(" lodash @1.0.0"), 2, "", 1, false, npmBad},
		{"pnpm 6 padded", "pnpm-lock.yaml", strings.Replace(pnpm("/lodash @1.0.0"), "9.0", "6.0", 1), 2, "", 1, false, npmBad},
		{"pnpm 5 padded", "pnpm-lock.yaml", strings.Replace(pnpm("/ lodash/1.0.0"), "9.0", "5.4", 1), 2, "", 1, false, npmBad},
		{"yarn v1 plain", "yarn.lock", "# yarn lockfile v1\n\n\nlodash@^1.0.0:\n  version \"1.0.0\"\n", 1, "lodash@1.0.0", 0, false, ""},
		{"yarn v1 padded", "yarn.lock", "# yarn lockfile v1\n\n\n\" lodash @^1.0.0\":\n  version \"1.0.0\"\n", 2, "", 1, false, npmBad},
		{"yarn berry padded", "yarn.lock", "__metadata:\n  version: 8\n\n\" lodash @npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \" lodash @npm:1.0.0\"\n", 2, "", 1, false, npmBad},
	})
}

// Item 4, the review of its fix. The root's own specs say which package each
// node_modules entry of its dependencies is, and npm lets no override change
// one (EOVERRIDE, npm 11.16.0, run 2026-12-28). An entry that says it is
// another has an identity the file contradicts.
func TestRun_AnNpmNameTheRootContradictsIsNotEvaluated(t *testing.T) {
	const contradicts = "so the package it is cannot be told"
	lock := func(root, key, name string) string {
		if name != "" {
			name = `"name":"` + name + `",`
		}
		return `{"lockfileVersion":3,"packages":{"":{` + root + `},"` + key + `":{` + name + `"version":"1.0.0"}}}`
	}
	const at = "node_modules/lodash"
	runLockCases(t, []lockCase{
		{"no name", "package-lock.json", lock(`"dependencies":{"lodash":"^1"}`, at, ""), 1, "lodash@1.0.0", 0, false, ""},
		{"its own name", "package-lock.json", lock(`"dependencies":{"lodash":"^1"}`, at, "lodash"), 1, "lodash@1.0.0", 0, false, ""},
		{"another name", "package-lock.json", lock(`"dependencies":{"lodash":"^1"}`, at, "left-pad"), 2, "", 1, false, contradicts},
		{"another case", "package-lock.json", lock(`"dependencies":{"lodash":"^1"}`, at, "Lodash"), 2, "", 1, false, contradicts},
		{"another name, dev", "package-lock.json", lock(`"devDependencies":{"lodash":"^1"}`, at, "left-pad"), 2, "", 1, false, contradicts},
		{"another name, optional", "package-lock.json", lock(`"optionalDependencies":{"lodash":"^1"}`, at, "left-pad"), 2, "", 1, false, contradicts},
		{"alias", "package-lock.json", lock(`"dependencies":{"util":"npm:lodash@^1"}`, "node_modules/util", "lodash"), 1, "lodash@1.0.0", 0, false, ""},
		{"alias, no version", "package-lock.json", lock(`"dependencies":{"util":"npm:@qa/scoped"}`, "node_modules/util", "@qa/scoped"), 1, "@qa/scoped@1.0.0", 0, false, ""},
		{"alias in capitals, which npm reads", "package-lock.json", lock(`"dependencies":{"util":"NPM:lodash@^1"}`, "node_modules/util", "lodash"), 1, "lodash@1.0.0", 0, false, ""},
		{"alias of another package", "package-lock.json", lock(`"dependencies":{"util":"npm:lodash@^1"}`, "node_modules/util", "left-pad"), 2, "", 1, false, contradicts},
		{"alias whose entry lost its name", "package-lock.json", lock(`"dependencies":{"util":"npm:lodash@^1"}`, "node_modules/util", ""), 2, "", 1, false, contradicts},
		{"alias in dev beside a peer range", "package-lock.json", lock(`"devDependencies":{"util":"npm:lodash@^1"},"peerDependencies":{"util":"^1"}`, "node_modules/util", "lodash"), 1, "lodash@1.0.0", 0, false, ""},
		// An override may alias what is not the root's own, and the lock does
		// not record overrides (both generated with npm 11.16.0).
		{"overridden under a package", "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1"}},"node_modules/a":{"version":"1.0.0","dependencies":{"util":"1"}},"node_modules/util":{"name":"lodash","version":"1.0.0"}}}`, 1, "lodash@1.0.0", 0, false, ""},
		{"overridden under a member", "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"workspaces":["p"]},"p":{"version":"1.0.0","dependencies":{"util":"1"}},"node_modules/util":{"name":"lodash","version":"1.0.0"}}}`, 1, "lodash@1.0.0", 0, false, ""},
	})
}

// Item 5. npm writes an entry for every dependency of the root project,
// whatever --omit left out of node_modules (npm 7.24.2, 8.19.4, 9.9.3 and
// 11.16.0). One the root requires and the lockfile does not hold is a
// dependency nobody evaluated. Nobody else's is asked for: a directory's
// entry can outlive its dependencies in a lockfile npm wrote (see
// TestRun_AnNpmLockWithAnExtraneousDirectoryIsComplete).
func TestRun_ARequiredNpmDependencyWithNoEntryIsNotEvaluated(t *testing.T) {
	const missing = "has no entry in this lockfile"
	lock := func(root, rest string) string {
		return `{"lockfileVersion":3,"packages":{"":{` + root + `},"node_modules/minimist":{"version":"1.2.8"}` + rest + `}}`
	}
	runLockCases(t, []lockCase{
		{"resolved", "package-lock.json", lock(`"dependencies":{"minimist":"1"}`, ""), 0, "", 0, false, ""},
		{"missing", "package-lock.json", lock(`"dependencies":{"lodash":"1","minimist":"1"}`, ""), 2, "", 1, false, missing},
		{"dev missing", "package-lock.json", lock(`"devDependencies":{"lodash":"1"}`, ""), 2, "", 1, false, missing},
		{"in both lists, counted once", "package-lock.json", lock(`"dependencies":{"lodash":"1"},"devDependencies":{"lodash":"1"}`, ""), 2, "", 1, false, missing},
		{"a member's missing, not reported", "package-lock.json", lock(`"workspaces":["w"]`, `,"w":{"version":"1.0.0","dependencies":{"lodash":"1"}}`), 0, "", 0, false, ""},
		// An entry for the name under any directory counts as its entry: npm
		// keys the root's own packages by another path when the project was
		// reached through a link (`npm --prefix <link>/app install`, npm
		// 11.16.0), and asking for "node_modules/<name>" alone called such a
		// lock, which `npm ci` installs from, incomplete (third review,
		// 2026-12-28). A dependency resolved only for a member is therefore
		// no longer reported.
		{"resolved for a member alone", "package-lock.json", lock(`"dependencies":{"lodash":"1"},"workspaces":["w"]`, `,"w":{"version":"1.0.0"},"w/node_modules/lodash":{"version":"1.0.0"}`), 1, "lodash@1.0.0", 0, false, ""},
		{"keyed through a link to the project", "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"1"},"devDependencies":{"minimist":"1"}},"../../real/app/node_modules/lodash":{"version":"1.0.0"},"../../real/app/node_modules/minimist":{"version":"1.2.8"}}}`, 1, "lodash@1.0.0", 0, false, ""},
		{"a member's nested", "package-lock.json", lock(`"workspaces":["w"]`, `,"w":{"version":"1.0.0","dependencies":{"lodash":"1","minimist":"1"}},"w/node_modules/lodash":{"version":"1.0.0"}`), 1, "lodash@1.0.0", 0, false, ""},
		{"the root's bundled", "package-lock.json", lock(`"bundleDependencies":["lodash"],"dependencies":{"lodash":"1"}`, ""), 2, "", 1, false, missing},
		{"optional", "package-lock.json", lock(`"optionalDependencies":{"lodash":"1"}`, ""), 0, "", 0, false, ""},
		{"optional, listed in both", "package-lock.json", lock(`"dependencies":{"lodash":"1"},"optionalDependencies":{"lodash":"1"}`, ""), 0, "", 0, false, ""},
		{"peer", "package-lock.json", lock(`"peerDependencies":{"lodash":"1"}`, ""), 0, "", 0, false, ""},
		{"optional peer", "package-lock.json", lock(`"peerDependencies":{"lodash":"1"},"peerDependenciesMeta":{"lodash":{"optional":true}}`, ""), 0, "", 0, false, ""},
		{"another platform's, listed", "package-lock.json", lock(`"optionalDependencies":{"lodash":"3"}`, `,"node_modules/lodash":{"version":"3.0.0","optional":true,"os":["aix"],"cpu":["ppc64"]}`), 0, "", 0, false, ""},
		{"an installed package's own", "package-lock.json", lock(``, `,"node_modules/a":{"version":"1.0.0","dependencies":{"lodash":"1"}}`), 0, "", 0, false, ""},
		{"outside the project", "package-lock.json", lock(``, `,"../ext":{"version":"1.0.0","dependencies":{"lodash":"1"}}`), 0, "", 0, false, ""},
		{"alias", "package-lock.json", lock(`"dependencies":{"util":"npm:lodash@1"}`, `,"node_modules/util":{"name":"lodash","version":"1.0.0"}`), 1, "lodash@1.0.0", 0, false, ""},
		{"v1", "package-lock.json", `{"lockfileVersion":1,"requires":true,"dependencies":{"minimist":{"version":"1.2.8","requires":{"lodash":"1"}}}}`, 0, "", 0, false, ""},
		{"v2", "package-lock.json", `{"lockfileVersion":2,"packages":{"":{"dependencies":{"lodash":"1","minimist":"1"}},"node_modules/minimist":{"version":"1.2.8"}},"dependencies":{"minimist":{"version":"1.2.8"}}}`, 2, "", 1, false, missing},
	})
}

// The review of item 5's fix. When a workspace member or a file: directory is
// removed, npm 7, 8 and 9 take its dependencies out of the lockfile and keep
// its own entry, marked extraneous. Each file here was written by the npm it
// is named after, and `npm ci` installs from it: nothing is missing.
func TestRun_AnNpmLockWithAnExtraneousDirectoryIsComplete(t *testing.T) {
	files, err := filepath.Glob("testdata/npm-extraneous/*.json")
	if err != nil || len(files) != 3 {
		t.Fatalf("fixtures = %v, %v; want 3", files, err)
	}
	db := lockDB(t)
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var lock struct {
				Packages map[string]struct{ Extraneous, Link bool }
			}
			if err := json.Unmarshal(data, &lock); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			write := func(name string, data []byte) {
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write("package-lock.json", data)
			installed, extraneous := 0, 0
			for key, e := range lock.Packages {
				switch {
				case key == "" || e.Link:
				case strings.Contains(key, "node_modules/"):
					installed++
				case e.Extraneous:
					extraneous++ // its directory is gone from the checkout
				default:
					write(key+"/package.json", []byte("{}"))
				}
			}
			if extraneous == 0 || installed == 0 {
				t.Fatalf("fixture has %d extraneous directories and %d packages, want both", extraneous, installed)
			}
			high := severity.High
			var out, errOut bytes.Buffer
			code := Run(context.Background(), db, "dir:"+dir, Options{Output: "json", FailOn: &high, FailOnIncomplete: true}, &out, &errOut)
			var r struct {
				Summary struct{ Components, Evaluated, NotEvaluated int }
			}
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatalf("decode: %v\nstderr: %s", err, errOut.String())
			}
			if s := r.Summary; code != 0 || s.NotEvaluated != 0 || s.Evaluated != installed || s.Components != installed {
				t.Errorf("exit %d, summary %+v; want exit 0 and %d packages, all evaluated\nstderr: %s", code, s, installed, errOut.String())
			}
		})
	}
}

// Items 9, 10 and 11: a TOML lockfile is judged by what it means, not by how
// it is spelled, and one its tool refuses is unread.
func TestRun_ATOMLLockfileIsJudgedByItsMeaning(t *testing.T) {
	const meta = "\n[metadata]\nlock-version = \"2.1\"\n"
	poetry := func(body string) string { return "[[package]]\n" + body + meta }
	nv := "name = \"qa-req\"\nversion = \"1.0.0\"\n"
	uvHead := "version = 1\n"
	crate := "name = \"qa-crate\"\nversion = \"1.0.0\"\n"
	var cases []lockCase
	add := func(file string, exit int, found string, notEval int, unread bool, stderr string, bodies ...string) {
		for _, b := range bodies {
			cases = append(cases, lockCase{file + " " + b, file, b, exit, found, notEval, unread, stderr})
		}
	}
	// One package, nine spellings.
	add("poetry.lock", 1, "qa-req@1.0.0", 0, false, "",
		poetry(nv),
		poetry("name = \"qa\\u002dreq\"\nversion = \"1.0.0\"\n"),
		poetry("name = \"\\U00000071a-req\"\nversion = '1.0.0'\n"),
		poetry("\"name\" = 'qa-req'\n'version' = \"1\\u002e0.0\"\n"),
		poetry("\"n\\u0061me\" = \"qa-req\"\nversion = \"\"\"1.0.0\"\"\"\n"),
		poetry("name = '''\nqa-req'''\nversion = \"1.0.0\"\n"),
		"package = [ { name = \"qa-req\", version = \"1.0.0\" } ]\n"+meta,
		"[[\"pack\\u0061ge\"]]\n"+nv+meta,
		"[metadata]\nlock-version = '2.1'\n[[package]]\n"+nv,
		poetry(nv+"source = { type = \"legacy\", url = \"https://x.invalid/simple\" }\n"),
		// Poetry 1.0.0 to 1.0.5 wrote a named index with no type, and every
		// Poetry since reads an empty one the same way.
		poetry(nv+"[package.source]\nreference = \"corp\"\nurl = \"https://x.invalid/simple\"\n"),
		poetry(nv+"[package.source]\nreference = \"corp\"\ntype = \"\"\nurl = \"https://x.invalid/simple\"\n"),
	)
	// A git source, however it is written.
	add("poetry.lock", 2, "", 1, false, "git",
		poetry(nv+"[package.source]\ntype = \"git\"\n"),
		poetry(nv+"[package.source]\ntype = 'git'\n"),
		poetry(nv+"[package.source]\n\"type\" = \"git\"\n"),
		poetry(nv+"[package.source]\ntype = \"g\\u0069t\"\n"),
		poetry(nv+"[package.\"source\"]\ntype = \"\"\"git\"\"\"\n"),
		poetry(nv+"source = { type = \"git\" }\n"),
		poetry(nv+"source.type = \"git\"\n"),
		poetry(nv+"[package.dependencies]\nx = \"1\"\n[package.source]\ntype = \"git\"\n"),
	)
	// A source that says nothing this reader knows is not a PyPI release.
	add("poetry.lock", 2, "", 1, false, "source",
		poetry(nv+"[package.source]\ntype = \" git \"\n"),
		poetry(nv+"[package.source]\ntype = \"hg\"\n"),
		poetry(nv+"[package.source]\ntype = 1\n"),
		poetry(nv+"[package.source]\nurl = \"https://x.invalid/a.git\"\n"),
		poetry(nv+"[package.source]\nreference = \"corp\"\n"),
		poetry(nv+"[package.source]\nreference = 1\nurl = \"https://x.invalid/simple\"\n"),
		poetry(nv+"[package.source]\nreference = \"corp\"\ntype = false\nurl = \"https://x.invalid/simple\"\n"),
		poetry(nv+"[package.source]\nreference = \"main\"\nresolved_reference = \"abc\"\nurl = \"https://x.invalid/a.git\"\n"),
		poetry(nv+"source = \"git\"\n"),
	)
	// The project itself, never a PyPI release.
	add("uv.lock", 0, "", 0, false, "virtual",
		uvHead+"[[package]]\n"+nv+"source = { virtual = \".\" }\n",
		uvHead+"[[package]]\n"+nv+"source = { 'virtual' = '.' }\n",
		uvHead+"[[package]]\n"+nv+"source = { \"virtual\" = \".\" }\n",
		uvHead+"[[package]]\n"+nv+"source = { \"virtu\\u0061l\" = \".\" }\n",
		uvHead+"[[package]]\n"+nv+"\"source\" = { virtual = \".\" }\n",
		uvHead+"[[package]]\n"+nv+"source.virtual = \".\"\n",
		uvHead+"[[package]]\n"+nv+"[package.source]\nvirtual = \".\"\n",
		uvHead+"[[package]]\n"+nv+"[package.metadata]\nx = 1\n[package.source]\nvirtual = \".\"\n",
	)
	add("uv.lock", 1, "qa-req@1.0.0", 0, false, "",
		uvHead+"[[package]]\n"+nv+"source = { registry = \"https://pypi.org/simple\" }\n",
		"version = 0x1\n[[package]]\n"+nv+"[package.source]\n'registry' = 'https://pypi.org/simple'\n",
		uvHead+"[[package]]\nname = \"qa\\u002dreq\"\nversion = \"1.0.0\"\nsource.registry = \"https://pypi.org/simple\"\n",
	)
	// uv reads "distribution" as the older name of "package" (0.9.26, run
	// 2026-12-28), and refuses a lock with both.
	add("uv.lock", 1, "qa-req@1.0.0", 0, false, "",
		uvHead+"[[distribution]]\n"+nv+"source = { registry = \"https://pypi.org/simple\" }\n[[distribution]]\nname = \"p\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n[distribution.metadata]\nx = 1\n",
	)
	add("uv.lock", 0, "", 0, false, "", uvHead+"distribution = []\n")
	add("uv.lock", 2, "", 0, true, "",
		uvHead+"[[package]]\n"+nv+"[[distribution]]\n"+nv, uvHead+"package = []\n[[distribution]]\n"+nv, uvHead+"[distribution]\n"+nv)
	add("uv.lock", 2, "", 1, false, "source",
		uvHead+"[[package]]\n"+nv+"[package.source]\ngit = \"https://x.invalid/a.git\"\n",
		uvHead+"[[package]]\n"+nv+"source = { url = \"https://x.invalid/a.zip\", subdirectory = \"a\" }\n",
		uvHead+"[[package]]\n"+nv+"source = { subdirectory = \"a\", url = \"https://x.invalid/a.zip\" }\n",
		uvHead+"[[package]]\n"+nv+"source = { \"virtual \" = \".\" }\n",
		uvHead+"[[package]]\n"+nv+"source = { registry = \"https://x.invalid\", virtual = \".\" }\n",
		uvHead+"[[package]]\n"+nv+"source = { virtual = false }\n",
		uvHead+"[[package]]\n"+nv+"source = {}\n",
	)
	add("Cargo.lock", 1, "qa-crate@1.0.0", 0, false, "",
		"version = 3\n[[package]]\n"+crate+"source = \"registry+https://x.invalid\"\n",
		"version = 3\n[[package]]\nname = \"qa\\u002dcrate\"\n\"version\" = '1.0.0'\n",
	)
	add("Cargo.lock", 2, "", 1, false, "source",
		"version = 3\n[[package]]\n"+crate+"source = \"git+https://x.invalid\"\n",
		"version = 3\n[[package]]\n"+crate+"'source' = \"g\\u0069t+https://x.invalid\"\n",
		"version = 3\n[[package]]\n"+crate+"source = { git = \"https://x.invalid\" }\n",
		"version = 3\n[[package]]\n"+crate+"source = \" git+https://x.invalid\"\n",
	)

	// Sound empty locks.
	add("poetry.lock", 0, "", 0, false, "",
		"package = []\n"+meta, "package = [ # none\n]\n[metadata]\n'lock-version' = \"\\u0032.1\"\n",
		"metadata.lock-version = \"1.0\"\npackage = []\n")
	add("uv.lock", 0, "", 0, false, "", "version = 1\n", "version = 1\nrevision = 3\npackage = []\n", "\"version\" = +1\n")
	add("Cargo.lock", 0, "", 0, false, "", "version = 3\n", "version = 4\n", "'version' = 4 # v\npackage = []\n")

	// Damaged ones, and locks whose version is not one their tool writes.
	for _, v := range []string{"garbage", "false", `""`, "", `" 2.1"`, "2.1", `"two"`, "[]", "{}", "1979-05-27", `"-1"`, `"999"`} {
		add("poetry.lock", 2, "", 0, true, "", "package = []\n[metadata]\nlock-version = "+v+"\n")
	}
	for _, v := range []string{"garbage", "false", `""`, "", `"1"`, "1.0", "0", "-1", "999", "[1]", "01"} {
		add("uv.lock", 2, "", 0, true, "", "version = "+v+"\n")
		add("Cargo.lock", 2, "", 0, true, "", "version = "+v+"\n")
	}
	add("poetry.lock", 2, "", 0, true, "",
		"package = []\n[metadata\nlock-version = \"2.1\"\n",
		"package = []\nmetadata = \"lock-version\"\n",
		"package = []\npackage = []\n"+meta,
		"package = \"\"\n"+meta,
		"[package]\n"+nv+meta,
		"[[package]]\n"+nv+"\n[metadata]\nlock-version = false\n",
		"[[package]]\n"+nv+"junk = not a value\n"+meta,
	)
	add("uv.lock", 2, "", 0, true, "",
		"version = false\n[[package]]\n"+nv, uvHead+"package = {}\n", uvHead+"[package]\n"+nv, uvHead+"[[package\n", uvHead+"version = 1\n")
	add("Cargo.lock", 2, "", 0, true, "",
		"version = \"\"\n[[package]]\n"+crate, "version = 3\npackage = 1\n", "[root]\n", "[root]\nname = \"\"\nversion = \"\"\n", "[[root]]\nname = \"a\"\nversion = \"1.0.0\"\n")
	runLockCases(t, cases)
}
