package dirscan

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/kun9497/assay/internal/source"
)

// QA 2026-12-07 (crosscheck 4, source-qa/nested-app). A package.json under a
// directory holding a lockfile was taken as resolved by it, because a
// workspace keeps one lockfile at its root for every member. An independent
// service below a root lockfile that does not name it is no member: npm
// installs it from no lockfile at all, and the "not read" note the same
// service got beside a sibling lockfile disappeared under a parent one.
// Membership is read from what each lockfile states: package-lock.json's and
// npm-shrinkwrap.json's `packages` keys, pnpm-lock.yaml's `importers`, and,
// for yarn.lock (which records no workspace) and a lockfile too old to say,
// the root package.json's `workspaces` globs.

// memberOf reports whether the package.json in dir is resolved by a lockfile
// in lockDir (lockDir is dir or one of its ancestors, both relative to root,
// forward-slashed). A lockfile beside the package.json resolves it. Above
// it, a lockfile resolves it when it names dir as a workspace member. A
// lockfile or package.json that cannot be read or parsed counts as
// resolving: its own parse failure is reported where it is read, and a
// guess here would add a second, possibly wrong, statement about it.
func memberOf(root, lockDir, dir string, names []string) bool {
	if lockDir == dir {
		return true
	}
	rel := strings.TrimPrefix(dir, lockDir+"/")
	if lockDir == "." {
		rel = dir
	}
	decided := false
	for _, n := range names {
		keys, ok := lockMembers(filepath.Join(root, filepath.FromSlash(lockDir), n), n)
		if !ok {
			return true
		}
		if keys == nil {
			continue // states no membership (yarn.lock, lockfileVersion 1)
		}
		decided = true
		if keys[rel] {
			return true
		}
	}
	if decided {
		return false
	}
	globs, ok := workspaceGlobs(filepath.Join(root, filepath.FromSlash(lockDir), "package.json"))
	if !ok {
		return true
	}
	for _, g := range globs {
		if matchWorkspace(strings.TrimPrefix(path.Clean(g), "./"), rel) {
			return true
		}
	}
	return false
}

// lockMembers returns the workspace directories a lockfile names, relative
// to its own directory; nil when the format records none; ok false when the
// file could not be read or parsed.
func lockMembers(p, name string) (map[string]bool, bool) {
	b, ok := readBounded(p)
	if !ok {
		return nil, false
	}
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json":
		var doc struct {
			Packages map[string]json.RawMessage `json:"packages"`
		}
		if json.Unmarshal(b, &doc) != nil {
			return nil, false
		}
		if doc.Packages == nil {
			return nil, true
		}
		keys := map[string]bool{}
		// "" is the root and node_modules/... are installed packages; neither
		// can equal a member directory the walk yields (it never descends
		// into node_modules), so every key is kept as it is.
		for k := range doc.Packages {
			keys[k] = true
		}
		return keys, true
	case "pnpm-lock.yaml":
		var doc struct {
			Importers map[string]yaml.Node `yaml:"importers"`
		}
		if yaml.Unmarshal(b, &doc) != nil {
			return nil, false
		}
		if doc.Importers == nil {
			return nil, true
		}
		keys := map[string]bool{}
		for k := range doc.Importers {
			keys[strings.TrimPrefix(k, "./")] = true
		}
		return keys, true
	}
	return nil, true
}

// workspaceGlobs reads package.json's `workspaces`: an array of globs, or
// yarn's {"packages": [...]} object.
func workspaceGlobs(p string) ([]string, bool) {
	b, ok := readBounded(p)
	if !ok {
		return nil, false
	}
	var doc struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil, false
	}
	if len(doc.Workspaces) == 0 {
		return nil, true
	}
	var list []string
	if json.Unmarshal(doc.Workspaces, &list) == nil {
		return list, true
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if json.Unmarshal(doc.Workspaces, &obj) == nil {
		return obj.Packages, true
	}
	return nil, false
}

// matchWorkspace matches a workspace glob against a directory, segment by
// segment; "**" matches any number of segments.
func matchWorkspace(glob, dir string) bool {
	return matchSegs(strings.Split(glob, "/"), strings.Split(dir, "/"))
}

func matchSegs(g, d []string) bool {
	if len(g) == 0 {
		return len(d) == 0
	}
	if g[0] == "**" {
		for i := 0; i <= len(d); i++ {
			if matchSegs(g[1:], d[i:]) {
				return true
			}
		}
		return false
	}
	if len(d) == 0 {
		return false
	}
	if ok, err := path.Match(g[0], d[0]); err != nil || !ok {
		return false
	}
	return matchSegs(g[1:], d[1:])
}

func readBounded(p string) ([]byte, bool) {
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > source.MaxFileBytes {
		return nil, false
	}
	b, err := os.ReadFile(p)
	return b, err == nil
}
