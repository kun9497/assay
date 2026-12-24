// Package npminstalled reads the npm packages INSTALLED in a container image
// -- node_modules/<pkg>/package.json files under the image's global
// node_modules roots -- into the normalized inventory (D160, the first
// fixed-location probe for application packages inside an image).
//
// It is not a lockfile reader. A lockfile declares what a project depends
// on; an installed tree is what is actually on disk, nested copies and all,
// and an image has no lockfile to prefer (dirscan prunes node_modules for
// the opposite reason, D26: a checkout's installed tree is not its declared
// dependencies). Measured 2026-11-09 on the 26 scanner-diff targets: every
// installed package.json on every image sits under one of Roots -- 236 on
// ubi8/nodejs-18, npm's own bundled tree -- and none anywhere else.
package npminstalled

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
	"unicode"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/npmlock"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Roots are the node_modules directories the image probe reads, fixed in
// code like D112's limits: a configurable root would be a number nobody
// could reason about in a bug report. The three are where a global npm
// install lands on the measured images (usr/lib for RPM- and deb-packaged
// node, usr/local/lib for an upstream node tarball, opt/app-root/src for
// Red Hat's s2i layout). A tree anywhere else is disclosed as not read.
var Roots = []string{"usr/lib/node_modules", "usr/local/lib/node_modules", "opt/app-root/src/node_modules"}

// IsInstalledPackageJSON reports whether p (an image path, no leading slash)
// is the package.json of an INSTALLED package: node_modules/<pkg>/package.json
// or node_modules/@<scope>/<pkg>/package.json, at any depth. A package's own
// nested files (esm/package.json saying {"type":"module"}, a test fixture, a
// template) are not packages, and syft draws the line in the same place.
//
// And the package.json of a package in the store of Yarn 4's pnpm linker
// (inYarnStore), whose directory is named for nothing but its place there.
func IsInstalledPackageJSON(p string) bool {
	if path.Base(p) != "package.json" {
		return false
	}
	pkgDir := path.Dir(p)
	if strings.HasPrefix(path.Base(pkgDir), "@") {
		// node_modules/@types is a scope directory holding packages, not a
		// package; a package.json directly in it is nobody's.
		return false
	}
	if strings.HasPrefix(path.Base(pkgDir), ".") {
		// npm refuses a package name that starts with a dot, and writes its
		// own dot directories under node_modules (.bin, .package-lock.json's
		// neighbours, pnpm's .pnpm store): none is an install.
		return false
	}
	parent := path.Dir(pkgDir)
	if path.Base(parent) == "node_modules" || inYarnStore(pkgDir) {
		return true
	}
	return strings.HasPrefix(path.Base(parent), "@") && path.Base(path.Dir(parent)) == "node_modules"
}

// inYarnStore reports whether dir is where Yarn 4 with `nodeLinker: pnpm`
// puts a package: node_modules/.store/<key>/package, exactly (plugin-pnpm's
// getPackagePaths, under pnpmStoreFolder's default). The key is one
// directory whatever the package, a scoped one's too
// (@types-node-npm-20.1.0-<hash>), and says nothing this reads: the name and
// the version are the manifest's.
//
// The package's other name, node_modules/<name>, is a symlink to this
// directory, and so is every dependency at <key>/node_modules/<name>. A link
// is followed under the global roots alone (D180), so a store entry is
// where such a package is found, and there each install lost every
// dependency without a word.
//
// Not every package.json beneath a .store: npm's linked strategy uses the
// directory's name too and keeps <key>/node_modules/<name> in it, which is
// an install by the rule above.
func inYarnStore(dir string) bool {
	store := path.Dir(path.Dir(dir))
	return path.Base(dir) == "package" && path.Base(store) == ".store" && path.Base(path.Dir(store)) == "node_modules"
}

// OutsideNodeModules reports whether p (an image path) is a package.json
// with no node_modules directory anywhere above it: the manifest of an
// application or of a standalone tool, not of something installed into a
// tree (D180). /var/lib/ghost/versions/5.130.6/package.json is Ghost itself,
// and its own advisories are the ones a reader of that image most needs.
func OutsideNodeModules(p string) bool {
	if path.Base(p) != "package.json" {
		return false
	}
	for d := path.Dir(p); d != "." && d != "/" && d != ""; d = path.Dir(d) {
		if path.Base(d) == "node_modules" {
			return false
		}
	}
	return true
}

// CatalogStandalone turns the package.json files outside every node_modules
// (OutsideNodeModules) into packages, in path order. Such a file is a
// package only when it names both a name and a version. One that does not
// is no component and no skip: a package.json is also how a directory says
// {"type":"module"} or {"private":true}, and an application that never set
// a version has none to judge. Inside node_modules a manifest without a
// version is a counted skip (Catalog), because there a package directory is
// known to be an install.
func CatalogStandalone(files map[string][]byte) []pkgmeta.Package {
	paths := make([]string, 0, len(files))
	for p := range files {
		if OutsideNodeModules(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var pkgs []pkgmeta.Package
	for _, p := range paths {
		var pj struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if err := json.Unmarshal(npmlock.StripBOM(files[p]), &pj); err != nil {
			continue
		}
		// Catalog's rule for a name and a version: a name npm cannot have
		// names no package here either, and a padded version is the version.
		pj.Version = strings.TrimSpace(pj.Version)
		if !validName(pj.Name) || pj.Version == "" {
			continue
		}
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      pj.Name,
			Version:   pj.Version,
			Type:      "npm",
			Ecosystem: "npm",
			PURL:      "pkg:npm/" + pj.Name + "@" + pj.Version,
			Locations: []pkgmeta.Location{{Path: p}},
		})
	}
	return pkgs
}

// Catalog turns the installed package.json files in files (path -> bytes, as
// the image probe collected them) into packages, in path order so two runs
// over one image are byte-identical. A path that is not an installed
// package.json is not a component and is ignored; an installed one that
// cannot be read, or names no name or no version, is a counted skip (D36's
// SkippedNoVersion: a component whose version is unknown), never a package
// with an empty field.
//
// Nested trees are packages in their own right -- node_modules/npm/node_modules/
// minimatch is minimatch at that version, located at that path -- and two
// copies of one name at two versions are two packages, each carrying its own
// location, so a reader sees which copy a finding is about.
func Catalog(files map[string][]byte) ([]pkgmeta.Package, cyclonedx.Stats) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if IsInstalledPackageJSON(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	var (
		pkgs  []pkgmeta.Package
		stats cyclonedx.Stats
	)
	for _, p := range paths {
		stats.Components++
		var pj struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		// npm and Node both strip a leading UTF-8 BOM before parsing a
		// package.json; reading it raw made a BOM-saved install a counted
		// skip the severity gate never saw (QA 2026-12-03 J2).
		if err := json.Unmarshal(npmlock.StripBOM(files[p]), &pj); err != nil {
			stats.SkippedNoVersion++
			continue
		}
		// node-semver trims a version before it parses one, so a padded
		// version is the version npm reads; one of blanks alone is none.
		// A name is not: validate-npm-package-name refuses a space anywhere
		// in it and leading or trailing blanks, so a blank or padded name is
		// a package whose identity is lost, counted as a missing one is. Each
		// had been cataloged to match nothing (review after db37d0c3).
		pj.Version = strings.TrimSpace(pj.Version)
		switch {
		case !validName(pj.Name):
			stats.SkippedNoVersion++
			continue
		case pj.Version == "":
			stats.SkippedNoVersion++
			continue
		}
		stats.Cataloged++
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      pj.Name,
			Version:   pj.Version,
			Type:      "npm",
			Ecosystem: "npm",
			// The lockfile cataloger's spelling, so a VEX statement written
			// against either reaches the package (D121).
			PURL:      "pkg:npm/" + pj.Name + "@" + pj.Version,
			Locations: []pkgmeta.Location{{Path: p}},
		})
	}
	return pkgs, stats
}

// validName reports whether name can be an npm package's: present, and
// holding no whitespace.
func validName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, unicode.IsSpace)
}
