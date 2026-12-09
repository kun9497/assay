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
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-04, the B5 follow-up. #407 stopped the workspace member being
// cataloged as the public package it borrowed a name from, but the
// node_modules link entry beside it was still counted as a component nobody
// could evaluate, so a monorepo whose lockfile held only its own workspaces
// exited 2 under --fail-on-incomplete -- and, with nothing else in it, exited
// 2 outright as "none of the 1 component(s) could be evaluated". A link the
// lockfile and the checkout both confirm points at a directory of this
// project is project code: it is named on stderr, and a lockfile holding
// nothing else says "public dependencies: 0, evaluated: 0" and passes the
// strict gates. A link nothing confirms keeps the old incomplete answer.

const qa1204RootPJ = `{"name":"monorepo","version":"1.0.0","private":true,"workspaces":["packages/*"]}`

func qa1204Write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func qa1204Lock(entries string) string {
	return `{"name":"monorepo","lockfileVersion":3,"requires":true,"packages":{` +
		`"":{"name":"monorepo","version":"1.0.0","workspaces":["packages/*"]},` + entries + `}}`
}

const (
	qa1204Link    = `"node_modules/widget":{"resolved":"packages/widget","link":true}`
	qa1204Member  = `"packages/widget":{"name":"widget","version":"1.0.0"}`
	qa1204Lodash  = `{"version":"1.0.0","resolved":"https://registry.npmjs.org/lodash/-/lodash-1.0.0.tgz","integrity":"sha512-x"}`
	qa1204ZeroMsg = "public dependencies: 0, evaluated: 0"
)

// qa1204DB holds one critical npm advisory for "lodash" below 2.0.0, and
// declares npm covered so an evaluated package is really evaluated (D20).
func qa1204DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{
		ID: "GHSA-crit", Kind: advisory.KindVulnerability, Database: "GHSA",
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "lodash", Ranges: []advisory.Range{{
			Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.0.0"}},
		}}}},
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"npm"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func qa1204Run(t *testing.T, dir string) (int, string) {
	t.Helper()
	db := qa1204DB(t)
	high := severity.High
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, "dir:"+dir,
		Options{FailOn: &high, FailOnIncomplete: true, FailOnIncompleteTarget: true}, &out, &errOut)
	return code, errOut.String() + out.String()
}

// qa1204NpmPackages is how many npm packages the same scan inventoried, read
// from the JSON report's coverage (npmPackagesIn): a workspace member's own
// package.json is project code and a link is not an install, so only what the
// lockfile pins from a registry is a package.
func qa1204NpmPackages(t *testing.T, dir string) int {
	t.Helper()
	high := severity.High
	var out, errOut bytes.Buffer
	Run(context.Background(), qa1204DB(t), "dir:"+dir,
		Options{Output: "json", FailOn: &high, FailOnIncomplete: true, FailOnIncompleteTarget: true}, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v\nstdout: %s\nstderr: %s", err, out.String(), errOut.String())
	}
	return npmPackagesIn(doc.Coverage)
}

func TestRun_QA1204_NPMWorkspaceOnlyLockfilePassesStrictGates(t *testing.T) {
	dir := t.TempDir()
	qa1204Write(t, dir, map[string]string{
		"package.json":                 qa1204RootPJ,
		"packages/widget/package.json": `{"name":"widget","version":"1.0.0"}`,
		"package-lock.json":            qa1204Lock(qa1204Link + "," + qa1204Member),
	})
	code, text := qa1204Run(t, dir)
	if code != 0 {
		t.Fatalf("Run = %d, want 0 under --fail-on-incomplete for a workspace-only lockfile:\n%s", code, text)
	}
	if !strings.Contains(text, "local only: package-lock.json: "+qa1204ZeroMsg) {
		t.Errorf("the customer was not told the lockfile held no public dependency:\n%s", text)
	}
	if !strings.Contains(text, "local link: package-lock.json: widget -> packages/widget (") {
		t.Errorf("the confirmed link was not named:\n%s", text)
	}
	// The member directory is the link's own target: it is the line above,
	// not a second "pin this" request.
	if n := qa1204NpmPackages(t, dir); n != 0 {
		t.Errorf("npm packages inventoried = %d, want %d", n, 0)
	}
	if strings.Contains(text, "not pinned: package-lock.json: widget") {
		t.Errorf("a confirmed workspace was still listed as something to pin:\n%s", text)
	}
}

func TestRun_QA1204_NPMWorkspacePublicDependencyIsStillEvaluated(t *testing.T) {
	for _, tt := range []struct{ name, entries string }{
		{"nested under the workspace", qa1204Link + "," + qa1204Member + `,"packages/widget/node_modules/lodash":` + qa1204Lodash},
		{"hoisted to the root", qa1204Link + "," + qa1204Member + `,"node_modules/lodash":` + qa1204Lodash},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			qa1204Write(t, dir, map[string]string{
				"package.json":                 qa1204RootPJ,
				"packages/widget/package.json": `{"name":"widget","version":"1.0.0"}`,
				"package-lock.json":            qa1204Lock(tt.entries),
			})
			code, text := qa1204Run(t, dir)
			if code != 1 {
				t.Fatalf("Run = %d, want 1 (the public dependency's critical finding):\n%s", code, text)
			}
			if n := qa1204NpmPackages(t, dir); n != 1 {
				t.Errorf("npm packages inventoried = %d, want %d", n, 1)
			}
			if !strings.Contains(text, "GHSA-crit") {
				t.Errorf("the public dependency was not reported:\n%s", text)
			}
			if strings.Contains(text, qa1204ZeroMsg) {
				t.Errorf("a lockfile with a public dependency claimed it had none:\n%s", text)
			}
		})
	}
}

func TestRun_QA1204_NPMUnconfirmedLinkKeepsIncompletePolicy(t *testing.T) {
	memberPJ := map[string]string{"packages/widget/package.json": `{"name":"widget","version":"1.0.0"}`}
	for _, tt := range []struct {
		name    string
		entries string
		files   map[string]string
		reason  string
		// npmPackages: an unconfirmed link is a component nobody can evaluate,
		// not a package; the last row's target is a real install entry.
		npmPackages int
	}{
		{"target directory missing", qa1204Link + "," + qa1204Member, nil, "not found", 0},
		{"target directory has no package.json", qa1204Link + "," + qa1204Member,
			map[string]string{"packages/widget/index.js": "x"}, "not found", 0},
		{"no lockfile entry for the target", qa1204Link, memberPJ, "not found", 0},
		{"no recorded target", `"node_modules/widget":{"link":true}`, memberPJ, "cannot be confirmed", 0},
		{"target outside the project", `"node_modules/widget":{"resolved":"../outside","link":true},"../outside":{"name":"widget","version":"1.0.0"}`,
			memberPJ, "cannot be confirmed", 0},
		{"absolute target", `"node_modules/widget":{"resolved":"/abs/widget","link":true},"/abs/widget":{"name":"widget","version":"1.0.0"}`,
			memberPJ, "cannot be confirmed", 0},
		{"target is an install path", `"node_modules/widget":{"resolved":"node_modules/real","link":true},"node_modules/real":{"version":"1.0.0"}`,
			memberPJ, "cannot be confirmed", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{"package.json": qa1204RootPJ, "package-lock.json": qa1204Lock(tt.entries)}
			for k, v := range tt.files {
				files[k] = v
			}
			qa1204Write(t, dir, files)
			code, text := qa1204Run(t, dir)
			if code != 2 {
				t.Fatalf("Run = %d, want 2 for an unconfirmed link under --fail-on-incomplete:\n%s", code, text)
			}
			if strings.Contains(text, qa1204ZeroMsg) || strings.Contains(text, "local link: ") {
				t.Errorf("an unconfirmed link was treated as confirmed:\n%s", text)
			}
			if !strings.Contains(text, "not pinned: package-lock.json: widget (") {
				t.Errorf("the unconfirmed link was not named:\n%s", text)
			}
			if n := qa1204NpmPackages(t, dir); n != tt.npmPackages {
				t.Errorf("npm packages inventoried = %d, want %d", n, tt.npmPackages)
			}
			if !strings.Contains(text, tt.reason) {
				t.Errorf("the disclosure does not say why (%q):\n%s", tt.reason, text)
			}
		})
	}
}

func TestRun_QA1204_NPMGarbledLockfileStaysUnread(t *testing.T) {
	dir := t.TempDir()
	lock := qa1204Lock(qa1204Link + "," + qa1204Member)
	qa1204Write(t, dir, map[string]string{
		"package.json":                 qa1204RootPJ,
		"packages/widget/package.json": `{"name":"widget","version":"1.0.0"}`,
		"package-lock.json":            lock[:len(lock)/2],
	})
	code, text := qa1204Run(t, dir)
	if code != 2 {
		t.Fatalf("Run = %d, want 2 for a lockfile that does not parse:\n%s", code, text)
	}
	if n := qa1204NpmPackages(t, dir); n != 0 {
		t.Errorf("npm packages inventoried = %d, want %d", n, 0)
	}
	if !strings.Contains(text, "not read: package-lock.json (") || strings.Contains(text, qa1204ZeroMsg) {
		t.Errorf("a garbled lockfile was not reported unread:\n%s", text)
	}
}

// A workspace directory that is itself a symlink out of the checkout is not
// project code, whatever the lockfile says about it.
func TestRun_QA1204_NPMWorkspaceSymlinkOutOfProjectIsUnconfirmed(t *testing.T) {
	outside := t.TempDir()
	qa1204Write(t, outside, map[string]string{"package.json": `{"name":"widget","version":"1.0.0"}`})
	dir := t.TempDir()
	qa1204Write(t, dir, map[string]string{
		"package.json":      qa1204RootPJ,
		"package-lock.json": qa1204Lock(qa1204Link + "," + qa1204Member),
	})
	if err := os.MkdirAll(filepath.Join(dir, "packages"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "packages", "widget")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	code, text := qa1204Run(t, dir)
	if code != 2 || strings.Contains(text, "local link: ") {
		t.Fatalf("Run = %d, want 2 and no confirmed link for a workspace symlinked out of the project:\n%s", code, text)
	}
}
