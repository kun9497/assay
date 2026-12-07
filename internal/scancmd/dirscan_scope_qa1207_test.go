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

// QA 2026-12-07 (crosscheck 4, source-qa/results.json), end to end through
// Run on a directory: a lockfile past the walk's depth cap, an independent
// app below someone else's lockfile, and a package-lock.json npm ignores.

func lodashLock(version string) string {
	return `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/lodash":{"version":"` + version + `"}}}`
}

func writeTreeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// lodashDB holds one npm advisory, lodash below 4.17.21, rated critical.
func lodashDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-lodash", Kind: advisory.KindVulnerability, Database: "GHSA",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "lodash",
			Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "4.17.21"}}}}}}}); err != nil {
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

type dirScopeScan struct {
	code   int
	stderr string
	doc    struct {
		Findings []struct{ Advisory struct{ ID string } } `json:"findings"`
		Unread   []struct{ Path, Reason string }          `json:"unread"`
		Summary  struct {
			TargetIncomplete int `json:"targetIncomplete"`
			UnreadManifests  int `json:"unreadManifests"`
		} `json:"summary"`
	}
}

func dirScopeRun(t *testing.T, files map[string]string, opts Options) dirScopeScan {
	t.Helper()
	root := t.TempDir()
	writeTreeFiles(t, root, files)
	db := lodashDB(t)
	opts.Output = "json"
	var out, errOut bytes.Buffer
	r := dirScopeScan{code: Run(context.Background(), db, "dir:"+root, opts, &out, &errOut), stderr: errOut.String()}
	if err := json.Unmarshal(out.Bytes(), &r.doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, r.stderr)
	}
	return r
}

// A lockfile one level past the cap was read at depth 6 (a finding, exit 1)
// and vanished at depth 7 (nothing, not even a note, exit 0). Now it is
// named, counted, and trips the target gate.
func TestRun_QA1207_ALockfilePastTheDepthCapIsNamed(t *testing.T) {
	const deep = "l1/l2/l3/l4/l5/l6/l7/package-lock.json"
	files := map[string]string{"package-lock.json": lodashLock("4.17.21"), deep: lodashLock("4.17.20")}
	r := dirScopeRun(t, files, Options{FailOn: &bandHigh, FailOnIncomplete: true, FailOnIncompleteTarget: true})
	if r.code != 2 || len(r.doc.Findings) != 0 || r.doc.Summary.UnreadManifests != 1 || len(r.doc.Unread) != 1 || r.doc.Unread[0].Path != deep {
		t.Errorf("exit=%d findings=%d unreadManifests=%d unread=%+v; want 2, 0, 1, the deep lockfile\n%s", r.code, len(r.doc.Findings), r.doc.Summary.UnreadManifests, r.doc.Unread, r.stderr)
	}
	if !strings.Contains(r.stderr, deep) || !strings.Contains(r.stderr, "depth limit") {
		t.Errorf("stderr does not name the deep lockfile and the limit:\n%s", r.stderr)
	}
	// The same lockfile at depth 6 is read.
	files = map[string]string{"package-lock.json": lodashLock("4.17.21"), "l1/l2/l3/l4/l5/l6/package-lock.json": lodashLock("4.17.20")}
	if r := dirScopeRun(t, files, Options{FailOn: &bandHigh, FailOnIncomplete: true, FailOnIncompleteTarget: true}); r.code != 1 || len(r.doc.Findings) != 1 || len(r.doc.Unread) != 0 {
		t.Errorf("depth 6: exit=%d findings=%d unread=%+v; want 1, 1, none", r.code, len(r.doc.Findings), r.doc.Unread)
	}
}

// An independent service under a root lockfile that does not name it gets
// the same note it gets beside a sibling's lockfile; a real workspace member
// does not.
func TestRun_QA1207_AnIndependentAppBelowALockfileIsNamed(t *testing.T) {
	const svc = "services/billing/package.json"
	for _, tc := range []struct {
		name  string
		files map[string]string
		note  bool
	}{
		{"root lockfile, not a workspace", map[string]string{"package.json": `{"name":"root"}`, "package-lock.json": lodashLock("4.17.21"), svc: `{"name":"billing","dependencies":{"is-number":"7.0.0"}}`}, true},
		{"sibling lockfile", map[string]string{"web/package.json": `{"name":"web"}`, "web/package-lock.json": lodashLock("4.17.21"), svc: `{"name":"billing"}`}, true},
		{"npm workspace member", map[string]string{"package.json": `{"name":"root","workspaces":["services/*"]}`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"services/billing":{"version":"1.0.0"},"node_modules/billing":{"link":true,"resolved":"services/billing"}}}`, svc: `{"name":"billing"}`}, false},
		// The lockfile states its members, and a workspaces glob naming the
		// app is not enough when the lockfile does not: its dependencies were
		// never resolved into it.
		{"stale npm lockfile, workspaces glob", map[string]string{"package.json": `{"name":"root","workspaces":["services/*"]}`, "package-lock.json": lodashLock("4.17.21"), svc: `{"name":"billing"}`}, true},
		{"yarn workspace member", map[string]string{"package.json": `{"name":"root","workspaces":{"packages":["services/**"]}}`, "yarn.lock": "# yarn lockfile v1\n\nlodash@4.17.21:\n  version \"4.17.21\"\n", svc: `{"name":"billing"}`}, false},
		{"pnpm importer", map[string]string{"package.json": `{"name":"root"}`, "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  services/billing: {}\n", svc: `{"name":"billing"}`}, false},
		{"pnpm, not an importer", map[string]string{"package.json": `{"name":"root"}`, "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .: {}\n", svc: `{"name":"billing"}`}, true},
	} {
		r := dirScopeRun(t, tc.files, Options{FailOnIncomplete: true})
		noted := strings.Contains(r.stderr, "not read: "+svc)
		if noted != tc.note {
			t.Errorf("%s: noted=%v, want %v\n%s", tc.name, noted, tc.note, r.stderr)
		}
		if r.code != 0 {
			t.Errorf("%s: exit=%d; want 0 (a note, not incompleteness, as beside a sibling)", tc.name, r.code)
		}
	}
}

// npm installs from npm-shrinkwrap.json and ignores a package-lock.json
// beside it: the stale lodash in the ignored file is not a finding, and the
// file is named as ignored.
func TestRun_QA1207_AShrinkwrapHidesThePackageLockBesideIt(t *testing.T) {
	shrink := `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/is-number":{"version":"7.0.0"}}}`
	r := dirScopeRun(t, map[string]string{"package.json": `{"name":"x"}`, "npm-shrinkwrap.json": shrink, "package-lock.json": lodashLock("4.17.20")},
		Options{FailOn: &bandHigh, FailOnIncomplete: true, FailOnIncompleteTarget: true})
	if r.code != 0 || len(r.doc.Findings) != 0 || !strings.Contains(r.stderr, "package-lock.json (ignored: npm-shrinkwrap.json beside it takes precedence") {
		t.Errorf("exit=%d findings=%d; want 0, 0, and the ignored file named\n%s", r.code, len(r.doc.Findings), r.stderr)
	}
	// Different directories: each lockfile is its own project's.
	r = dirScopeRun(t, map[string]string{"a/npm-shrinkwrap.json": shrink, "b/package-lock.json": lodashLock("4.17.20")}, Options{FailOn: &bandHigh})
	if r.code != 1 || len(r.doc.Findings) != 1 {
		t.Errorf("separate directories: exit=%d findings=%d; want 1, 1", r.code, len(r.doc.Findings))
	}
}
