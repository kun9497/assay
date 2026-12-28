// Package npmlock turns a package-lock.json file into the normalized package
// inventory, using nothing but the standard library.
//
// npm has written two incompatible shapes under the same filename: v2/v3
// (npm 7+) carry a flat "packages" object keyed by install path, v1 (npm 6)
// carries a "dependencies" tree keyed by bare name and nested recursively.
// Which is present is decided by which field actually holds data rather than
// by lockfileVersion - real repositories contain files whose declared
// version does not match their actual shape, and the field that is there is
// the one that is true.
package npmlock

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// lockDoc is the top-level shape shared by every lockfileVersion. Only one of
// Packages/Dependencies is ever populated in a well-formed file; both are
// decoded so Parse can pick whichever has entries rather than trusting the
// version number.
type lockDoc struct {
	Packages     map[string]packageEntry `json:"packages"`
	Dependencies map[string]depEntry     `json:"dependencies"`
}

// packageEntry is one value in the v2/v3 "packages" object.
type packageEntry struct {
	// Name is the package's registry identity, written by npm only when it
	// differs from the install path's last segment: an alias
	// (`utility-alias: npm:lodash@4.17.20` installs lodash under
	// node_modules/utility-alias and records "name": "lodash") or a
	// workspace whose directory is not its package name. Advisories are
	// written against this, never the alias -- a lockfile read by install
	// path alone cataloged "utility-alias", a package nothing is written
	// against, and judged the installed lodash clean (2026-10-22 external
	// review, #1).
	Name    string `json:"name"`
	Version string `json:"version"`
	// Resolved is where npm fetched the entry from. A registry tarball is an
	// https URL on whatever host the registry is - a private one included,
	// which is why nothing here keys on the host - and anything else is
	// read by ClassifySource.
	Resolved string `json:"resolved"`
	// Link marks a workspace entry that points at a local directory rather
	// than a registry-resolved package - there is no published version to
	// place inside an advisory range.
	Link bool `json:"link"`
	// The dependency specs this entry's own package.json declared, as npm
	// copied them into the lockfile. They are the only place a v2/v3 file
	// records that a dependency was asked for by URL: npm writes the
	// installed copy's own "version" (4.17.20) and its tarball URL in
	// "resolved", which reads exactly like a registry mirror's. npm 6 put
	// the spec itself in "version", which is why the v1 reader already
	// refused the same install (QA 2026-12-03 H6).
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	// BundleDependencies names the dependencies the package carries inside
	// itself. Kept raw: npm writes a list, and a package.json may say true,
	// which must not make the whole lockfile unreadable.
	BundleDependencies json.RawMessage `json:"bundleDependencies"`
}

// bundles reports whether the entry lists dep as bundled.
func (e packageEntry) bundles(dep string) bool {
	var names []string
	return json.Unmarshal(e.BundleDependencies, &names) == nil && slices.Contains(names, dep)
}

// depEntry is one value in the v1 "dependencies" tree. Dependencies nests
// recursively: a package's own transitive dependencies are listed under it,
// keyed the same way as the top level.
type depEntry struct {
	Version      string              `json:"version"`
	Resolved     string              `json:"resolved"`
	Dependencies map[string]depEntry `json:"dependencies"`
}

// Skipped is one entry this parser saw and declined to catalog, with why -
// the same shape pnpmlock and yarnlock return, so dirscan names it beside the
// count instead of leaving a reader with "1 not evaluated" and no entry.
type Skipped struct {
	Name   string
	Reason string
	// LinkTarget is set only on a workspace link this reader confirmed
	// points at a directory of this project (see confirmLink): the
	// directory, as the lockfile keys it. Such an entry is not a skip at
	// all -- it is project code, counted nowhere and named for information
	// -- and travels in this slice only so Parse keeps one return shape.
	LinkTarget string
}

// SourceClass is what a dependency spec or a resolved location says about
// where the package came from.
type SourceClass int

const (
	// SourceRegistry is a registry release, or nothing this reader can tell
	// apart from one: a semver version, a range, an https tarball URL.
	SourceRegistry SourceClass = iota
	// SourceVCS is a git checkout or a non-registry URL.
	SourceVCS
	// SourceLocal is a file:/link: path inside or beside this checkout.
	SourceLocal
)

// ClassifySource reads a spec npm (or yarn v1, which shares npm's spellings)
// wrote for a dependency, and says whether it names something other than a
// registry release.
//
// A git, VCS-shorthand or path dependency carries the version its own
// package.json declares - the FORK's self-declared version, not a registry
// release. Reporting it risks both a false positive (this checkout may carry
// the fix under the old number) and a false negative (the fork may sit at a
// "fixed" number without the fix), so callers refuse it the way pnpm's
// causeGit and yarn berry's https: arm do.
//
// The prefixes are npm's own spec grammar (npm-package-arg). urlIsVCS is for
// a field that holds a SPEC rather than a fetch location - npm 6's version,
// yarn v1's header range - where any URL at all ("https://host/x.tgz") is a
// non-registry dependency. A resolved field is a fetch location, where an
// https URL is how every registry tarball is written, so it passes false.
func ClassifySource(spec string, urlIsVCS bool) SourceClass {
	s := strings.ToLower(strings.TrimSpace(spec))
	for _, p := range []string{"git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:"} {
		if strings.HasPrefix(s, p) {
			return SourceVCS
		}
	}
	if strings.HasPrefix(s, "file:") || strings.HasPrefix(s, "link:") {
		return SourceLocal
	}
	if urlIsVCS && strings.Contains(s, "://") {
		return SourceVCS
	}
	return SourceRegistry
}

// SkipReason is the disclosure for a refused source. It names the class and
// never the URL: a git+https spec can carry a token in its userinfo, and the
// disclosure goes to stderr and CI logs.
func SkipReason(c SourceClass) string {
	if c == SourceLocal {
		return "resolves to a local file:/link: path, not a registry release"
	}
	return "resolves to a git or non-registry URL; its version is the fork's own, not a registry release"
}

// BadNameReason is the disclosure for a name npm cannot have (pkgmeta's
// ValidNPMName).
func BadNameReason(name string) string {
	return fmt.Sprintf("the name %q is not a name npm accepts, so the package it is cannot be told", name)
}

// utf8BOM is the UTF-8 byte order mark, spelled as bytes so no escape
// sequence has to survive an editor or a tool argument (CLAUDE.md).
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// StripBOM drops one leading UTF-8 byte order mark. npm reads every JSON
// file it owns through a BOM strip (its parse-json helper), and so does
// Node's require for a package.json, so a lockfile or an installed
// package.json saved with a BOM is the same file to npm. encoding/json
// rejects it as an invalid character instead, which turned a lockfile npm
// installs from into an unread manifest (exit 2) and, in an image, an
// installed package into a counted skip that --fail-on high did not see
// (QA 2026-12-03 J2). Only the mark is removed: anything else malformed
// still fails to parse.
func StripBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, utf8BOM)
}

// Parse reads the package-lock.json at path and returns the packages it
// resolves, alongside every entry it refused because its source is not a
// registry. path is also what every returned Package's single Location
// names, and what any returned error names - the caller may be scanning many
// lockfiles in one pass, and a bare "package-lock.json" in an error would not
// say which one.
func Parse(path string) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// os.ReadFile's own error already names the full path ("open <path>:
		// ..."), so wrapping it again here would only double it up.
		return nil, cyclonedx.Stats{}, nil, err
	}
	return ParseBytes(path, data)
}

// ParseBytes is Parse over bytes the caller has already read. A directory
// scan reads each manifest once and records the hash of the bytes it parsed,
// rather than parsing one read and hashing another (the D196 follow-up).
func ParseBytes(path string, data []byte) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped, error) {
	var doc lockDoc
	if err := json.Unmarshal(StripBOM(data), &doc); err != nil {
		// Unlike os.ReadFile's, encoding/json's error carries no file
		// identity at all ("unexpected end of JSON input"), so the path must
		// be added here. It must be the real path, not a hard-coded
		// "package-lock.json" - a wrapper that spells the filename in its own
		// format string would satisfy a naive substring check while still
		// dropping both the actual path and the cause (CLAUDE.md's
		// "substring assertions" note).
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
	}

	if err := checkContainer(StripBOM(data), path); err != nil {
		return nil, cyclonedx.Stats{}, nil, err
	}

	var (
		pkgs    []pkgmeta.Package
		stats   cyclonedx.Stats
		skipped []Skipped
	)
	switch {
	case len(doc.Packages) > 0:
		catalogPackages(doc.Packages, path, &pkgs, &stats, &skipped)
	case len(doc.Dependencies) > 0:
		catalogDependencies(doc.Dependencies, path, &pkgs, &stats, &skipped)
	}
	return pkgs, stats, skipped, nil
}

// checkContainer refuses a document that parses and is not a lockfile npm
// writes: one that is not an object (`null`), or that names neither of the
// two lists a lockfile's packages are in. npm 7 and later write "packages"
// for every project, with the root "" entry in it when there is no
// dependency (npm 11.16.0, generated 2026-12-14). What stays empty is the
// shape an older npm wrote for no dependency: lockfileVersion 1 with no
// "dependencies" (npm 5 and 6), and an npm-shrinkwrap.json with no
// lockfileVersion at all, which npm before 5 wrote. Read as empty, `{}`,
// `null` and `{"lockfileVersion":3}` were a clean scan of an inventory no
// one had listed (Codex review of db37d0c3, N-META-1).
func checkContainer(data []byte, path string) error {
	var shape map[string]json.RawMessage
	if err := json.Unmarshal(data, &shape); err != nil || shape == nil {
		return fmt.Errorf("parse %s: the document is not a lockfile object", path)
	}
	for _, key := range []string{"packages", "dependencies"} {
		if raw, ok := shape[key]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil
		}
	}
	version, hasVersion := shape["lockfileVersion"]
	if hasVersion && string(bytes.TrimSpace(version)) == "1" {
		return nil
	}
	if !hasVersion && filepath.Base(path) == "npm-shrinkwrap.json" {
		return nil
	}
	return fmt.Errorf("parse %s: the document names neither a packages nor a dependencies object", path)
}

// catalogPackages walks the v2/v3 "packages" object in sorted key order, so
// the returned slice does not vary between runs of the same file - a map
// range here would reach the report.
func catalogPackages(entries map[string]packageEntry, path string, pkgs *[]pkgmeta.Package, stats *cyclonedx.Stats, skipped *[]Skipped) {
	requested := requestedSources(entries)
	asked := rootNames(entries[""])
	// Judged in a pass of their own: a member directory sorts before its
	// link as often as after it ("apps/x" < "node_modules/x" <
	// "packages/x"), and the member's disclosure depends on the answer.
	links := map[string]linkCheck{}
	confirmed := map[string]bool{}
	for _, key := range sortedKeys(entries) {
		if e := entries[key]; e.Link && isInstallPath(key) {
			lc := confirmLink(entries, e, filepath.Dir(path))
			links[key] = lc
			if lc.reason == "" {
				confirmed[lc.target] = true
			}
		}
	}
	for _, key := range sortedKeys(entries) {
		e := entries[key]

		if lc, ok := links[key]; ok {
			name := nameFromInstallPath(key)
			if lc.reason == "" {
				// QA 2026-12-04 (B5 follow-up). A link the lockfile and the
				// checkout both place inside this project is project code,
				// exactly as the member directory it points at is: not a
				// component, so not one nobody could evaluate. Counting it
				// made a monorepo of nothing but its own workspaces exit 2
				// under --fail-on-incomplete, and exit 2 outright when the
				// lockfile held nothing else ("none of the 1 component(s)
				// could be evaluated"). The registry packages installed
				// beneath or beside it are separate keys and are read below.
				*skipped = append(*skipped, Skipped{Name: name, Reason: localLinkReason, LinkTarget: lc.target})
				continue
			}
			// A link nothing confirms -- no target recorded, one outside
			// the project, or one the lockfile or the checkout does not
			// hold -- could be any code at all. It keeps the answer every
			// link had before: a component that was seen and could not be
			// evaluated, now with its reason named.
			stats.Components++
			stats.SkippedNoVersion++
			*skipped = append(*skipped, Skipped{Name: name, Reason: lc.reason})
			continue
		}

		if key != "" && !isInstallPath(key) {
			// A key with no node_modules/ segment is a directory of this
			// checkout -- a workspace member ("packages/local-impl") or a
			// file: dependency's target ("../shared") -- that the
			// node_modules link entry beside it points at. Its "name" and
			// "version" are the local package.json's own, so cataloging it
			// put a public package's advisories on a workspace that only
			// borrowed its name (QA 2026-12-02 B5: a local "lodash@4.17.20"
			// tripped --fail-on high on four lodash GHSAs). It is project
			// code, like the "" root: shown, not counted -- the link entry
			// already counts the dependency once, as not evaluated -- the
			// same answer pnpmlock gives a workspace member. Registry
			// packages installed under it ("packages/x/node_modules/y")
			// carry a node_modules/ segment and are still read.
			if confirmed[key] {
				// Named once, on its link's line, rather than again as
				// something to pin: there is nothing here to pin.
				continue
			}
			name := e.Name
			if name == "" {
				name = key
			}
			*skipped = append(*skipped, Skipped{Name: name, Reason: localDirReason})
			continue
		}

		// The "" key is the root project itself. It is not a component at
		// all, so it is skipped BEFORE the count - the same way gomod.Parse
		// counts requires but not the `module` line, and cyclonedx.Parse
		// counts components but not metadata.component.
		//
		// Counting it was measurably wrong, not merely untidy: every npm 7+
		// lockfile carries this key, so it put NotEvaluated at 1 on every
		// healthy npm scan and made `--fail-on-incomplete` exit 2 on a
		// directory where nothing had gone wrong. A lockfile with no
		// dependencies went further - one component, none evaluated, so
		// Trustworthy() was false and the scan exited 2 outright.
		if key == "" {
			continue
		}
		stats.Components++

		// "link" marks a workspace symlink to a local directory, and an empty
		// version means the entry has nothing a comparer can place inside a
		// range. Both ARE dependencies, unlike the root, so they are counted
		// and then skipped - the invariant (Components == Cataloged + skips)
		// accounts for them, and the report says they were seen and could not
		// be evaluated.
		if e.Link || strings.TrimSpace(e.Version) == "" || strings.TrimSpace(nameFromInstallPath(key)) == "" {
			stats.SkippedNoVersion++
			continue
		}

		name := nameFromInstallPath(key)
		loc := pkgmeta.Location{Path: path}
		if e.Name != "" && e.Name != name {
			// The registry identity is what is matched and what the purl
			// spells; the install path is kept beside the lockfile as the
			// place the aliased copy lives, so the report can still say
			// where it is.
			name = e.Name
			loc.Install = key
		}
		if bad, ok := firstBadName(nameFromInstallPath(key), name); ok {
			// Both the stated name and the path it is installed under: npm
			// installs neither from a name it refuses, and a stated name
			// with a stray blank had replaced the path's sound one and been
			// cataloged to match nothing.
			stats.SkippedNoVersion++
			*skipped = append(*skipped, Skipped{Name: bad, Reason: BadNameReason(bad)})
			continue
		}

		// Read from resolved, not version: npm 7+ writes the fork's own
		// package.json version into "version" for a git dependency and
		// records where it came from only here. Counted as SkippedNoVersion,
		// as the Link arm above is: the same "no registry release" answer
		// this reader already gives a workspace link.
		c := ClassifySource(e.Resolved, false)
		if c == SourceRegistry {
			// A registry-looking resolved URL is also what npm writes for a
			// dependency asked for by tarball URL; only the spec of the
			// package that requested it tells the two apart.
			c = requested[key]
		}
		if c != SourceRegistry {
			stats.SkippedNoVersion++
			*skipped = append(*skipped, Skipped{Name: name, Reason: SkipReason(c)})
			continue
		}
		if names := asked[key]; len(names) > 0 && !slices.Contains(names, name) {
			stats.SkippedNoVersion++
			*skipped = append(*skipped, Skipped{Name: name, Reason: fmt.Sprintf("the project asks for %q at this path and the entry is %q, so the package it is cannot be told", names[0], name)})
			continue
		}

		*pkgs = append(*pkgs, pkgmeta.Package{
			Name:      name,
			Version:   e.Version,
			Type:      "npm",
			Ecosystem: "npm",
			PURL:      "pkg:npm/" + name + "@" + e.Version,
			Locations: []pkgmeta.Location{loc},
		})
		stats.Cataloged++
	}
	for _, dep := range unresolved(entries) {
		stats.Components++
		stats.SkippedNoVersion++
		*skipped = append(*skipped, Skipped{Name: dep, Reason: unresolvedReason})
	}
}

// The dispositions of a node_modules link entry. localLinkReason is
// informational; the other two keep the entry counted as not evaluated.
const (
	localLinkReason   = "a workspace link to a directory of this project; project code, not a registry release"
	linkUnknownReason = "a link whose target cannot be confirmed as a directory of this project; its contents were not evaluated"
)

func linkMissingReason(target string) string {
	return "a workspace link whose target " + target + " was not found in this lockfile and checkout; its contents were not evaluated"
}

// linkCheck is confirmLink's answer: the target directory as the lockfile
// keys it, and an empty reason when the link is confirmed.
type linkCheck struct {
	target string
	reason string
}

// confirmLink decides whether a node_modules link entry points at a
// directory of this project. Every condition is something the lockfile or
// the checkout states, not something inferred from the link's name:
//
//   - its "resolved" is a relative path that stays inside the lockfile's
//     directory and is not itself an install path;
//   - the lockfile holds an entry keyed by that path (npm writes the member
//     beside its link, with the member's own package.json name and version);
//   - that directory exists in the checkout with a package.json, and its
//     real location -- after symlinks -- is still inside the project.
//
// A link failing the first or last is of unknown origin; one failing the
// middle two is broken. Both stay counted as not evaluated.
func confirmLink(entries map[string]packageEntry, e packageEntry, lockDir string) linkCheck {
	r := filepath.ToSlash(strings.TrimSpace(e.Resolved))
	if r == "" || strings.Contains(r, ":") || strings.HasPrefix(r, "/") {
		return linkCheck{reason: linkUnknownReason}
	}
	target := filepath.ToSlash(filepath.Clean(filepath.FromSlash(r)))
	if target == "." || target == ".." || strings.HasPrefix(target, "../") || target == "node_modules" || isInstallPath(target) {
		return linkCheck{reason: linkUnknownReason}
	}
	if _, ok := entries[target]; !ok {
		return linkCheck{target: target, reason: linkMissingReason(target)}
	}
	dir := filepath.Join(lockDir, filepath.FromSlash(target))
	if fi, err := os.Stat(filepath.Join(dir, "package.json")); err != nil || fi.IsDir() {
		return linkCheck{target: target, reason: linkMissingReason(target)}
	}
	realRoot, err := filepath.EvalSymlinks(lockDir)
	if err != nil {
		return linkCheck{target: target, reason: linkUnknownReason}
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return linkCheck{target: target, reason: linkUnknownReason}
	}
	rel, err := filepath.Rel(realRoot, realDir)
	if err != nil || rel == "." || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return linkCheck{target: target, reason: linkUnknownReason}
	}
	return linkCheck{target: target}
}

// localDirReason is the disclosure for a v2/v3 entry keyed by a directory
// of the checkout rather than an install path.
const localDirReason = "a local workspace or file: directory of this project, not a registry release; nothing to evaluate"

// isInstallPath reports whether a v2/v3 packages key names a copy installed
// under some node_modules directory, as opposed to a directory of the
// project itself.
func isInstallPath(key string) bool {
	return strings.HasPrefix(key, "node_modules/") || strings.Contains(key, "/node_modules/")
}

// requestedSources maps each installed key to the non-registry source some
// entry's dependency spec asked for it by, following Node's resolution from
// the requesting entry's directory upward -- the copy npm installed for that
// spec, hoisted or nested. A key no non-registry spec resolves to is absent
// (SourceRegistry). Read as a spec, so any URL counts, as in npm 6's version
// field: a dependency asked for by tarball URL is the tarball's own
// package.json version, not a registry release, even when the URL happens to
// look like a registry's. An alias ("npm:lodash@4.17.20") and a range stay
// registry specs.
func requestedSources(entries map[string]packageEntry) map[string]SourceClass {
	out := map[string]SourceClass{}
	for _, from := range sortedKeys(entries) {
		e := entries[from]
		for _, deps := range []map[string]string{e.Dependencies, e.DevDependencies, e.OptionalDependencies, e.PeerDependencies} {
			for _, dep := range sortedKeys(deps) {
				c := ClassifySource(deps[dep], true)
				if c == SourceRegistry {
					continue
				}
				// Any non-registry class refuses the copy; which one is
				// kept (the last in sorted order) only picks the wording.
				if to, ok := resolveFrom(entries, from, dep); ok {
					out[to] = c
				}
			}
		}
	}
	return out
}

// rootNames maps the install path of each dependency of the root project to
// the registry names its specs ask for there: its own, or an alias's target.
// npm installs one of them: it refuses an override that changes a root
// dependency (EOVERRIDE). It is asked of the root alone. An override may put
// another package under any other requester, and the lockfile does not record
// overrides, so there a stated name is the only word on what was installed
// (npm 11.16.0, all three run 2026-12-28).
func rootNames(root packageEntry) map[string][]string {
	out := map[string][]string{}
	for _, deps := range []map[string]string{root.Dependencies, root.DevDependencies, root.OptionalDependencies, root.PeerDependencies} {
		for dep, spec := range deps {
			name := dep
			if target, _, ok := aliasSpec(spec); ok {
				name = target
			}
			key := "node_modules/" + dep
			out[key] = append(out[key], name)
		}
	}
	return out
}

// resolveFrom finds the install path Node would load dependency name from
// when required by the entry at key from: from's own node_modules first,
// then each ancestor directory's, up to the project root.
func resolveFrom(entries map[string]packageEntry, from, name string) (string, bool) {
	dir := from
	for {
		cand := "node_modules/" + name
		if dir != "" {
			cand = dir + "/" + cand
		}
		if _, ok := entries[cand]; ok {
			return cand, true
		}
		if dir == "" {
			return "", false
		}
		if i := strings.LastIndex(dir, "/"); i >= 0 {
			dir = dir[:i]
		} else {
			dir = ""
		}
	}
}

// aliasSpec reads the spec of an alias, "npm:lodash@4.17.20", which npm 6
// also wrote whole into the v1 "version" field. It returns the
// registry name and version, or ok=false when version is not an alias spec.
// Split on the LAST '@', because a scoped target ("npm:@scope/real@2.0.0")
// carries one in its name. A spec with no version part ("npm:lodash")
// returns the name and an empty version, which the caller counts the way it
// counts any versionless entry.
func aliasSpec(version string) (name, ver string, ok bool) {
	const prefix = "npm:"
	if len(version) < len(prefix) || !strings.EqualFold(version[:len(prefix)], prefix) {
		return "", "", false // npm reads the prefix in any case
	}
	spec := version[len(prefix):]
	if i := strings.LastIndex(spec, "@"); i > 0 {
		return spec[:i], spec[i+1:], true
	}
	return spec, "", true
}

// catalogDependencies walks the v1 "dependencies" tree, recursing into each
// entry's own nested "dependencies" so transitive packages are not missed -
// reading only the top level would silently return the direct dependencies
// alone. Keys are sorted at every level for the same determinism reason as
// catalogPackages.
func catalogDependencies(entries map[string]depEntry, path string, pkgs *[]pkgmeta.Package, stats *cyclonedx.Stats, skipped *[]Skipped) {
	catalogDependenciesUnder("", entries, path, pkgs, stats, skipped)
}

// catalogDependenciesUnder is catalogDependencies with the install directory
// the tree so far resolves to ("" at the top, "node_modules/a" for a's own
// nested dependencies), so an alias's recorded location is its real path.
func catalogDependenciesUnder(dir string, entries map[string]depEntry, path string, pkgs *[]pkgmeta.Package, stats *cyclonedx.Stats, skipped *[]Skipped) {
	for _, key := range sortedKeys(entries) {
		e := entries[key]
		stats.Components++

		// An alias in the v1 shape: the key is the install name and the
		// version field carries "npm:<name>@<version>" (see aliasSpec). The
		// registry identity is cataloged, the install name kept as the
		// location, matching catalogPackages' reading of the v3 "name" field.
		name, version := key, e.Version
		loc := pkgmeta.Location{Path: path}
		install := dir + "node_modules/" + key
		if n, v, ok := aliasSpec(e.Version); ok {
			name, version = n, v
			loc.Install = install
		}

		// npm 6 writes a git dependency's spec into "version" itself
		// ("git+https://...#<sha>", "github:user/repo#<sha>"), so that is
		// read first, as a spec; "resolved", when present, as a location.
		// Before this, the spec reached the comparer as a version and failed
		// there under the wrong cause.
		vc := ClassifySource(version, true)
		if vc == SourceRegistry {
			vc = ClassifySource(e.Resolved, false)
		}
		bad, badName := firstBadName(key, name)

		switch {
		case strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "":
			// Blanks alone are no name and no version (review after
			// db37d0c3).
			stats.SkippedNoVersion++
		case vc != SourceRegistry:
			stats.SkippedNoVersion++
			*skipped = append(*skipped, Skipped{Name: name, Reason: SkipReason(vc)})
		case badName:
			stats.SkippedNoVersion++
			*skipped = append(*skipped, Skipped{Name: bad, Reason: BadNameReason(bad)})
		default:
			*pkgs = append(*pkgs, pkgmeta.Package{
				Name:      name,
				Version:   version,
				Type:      "npm",
				Ecosystem: "npm",
				PURL:      "pkg:npm/" + name + "@" + version,
				Locations: []pkgmeta.Location{loc},
			})
			stats.Cataloged++
		}

		if len(e.Dependencies) > 0 {
			catalogDependenciesUnder(install+"/", e.Dependencies, path, pkgs, stats, skipped)
		}
	}
}

// firstBadName returns the first of names npm cannot have, if any is one.
func firstBadName(names ...string) (string, bool) {
	for _, n := range names {
		if !pkgmeta.ValidNPMName(n) {
			return n, true
		}
	}
	return "", false
}

// unresolvedReason is the disclosure for a dependency the project requires
// and the lockfile does not resolve.
const unresolvedReason = "the project requires it and it has no entry in this lockfile, so the version installed is not known"

// unresolved returns, in order, the dependencies the project itself requires
// that no entry resolves. npm writes an entry for every one of them --
// development ones too, and whatever --omit kept out of node_modules (npm
// 11.16.0, run 2026-12-28) -- so one that is missing was lost from the file,
// and the entries that are left had been a complete, clean inventory.
//
// The one exception is what a directory bundles: npm leaves that to the
// directory of a file: dependency and names it there only. It does write an
// entry for what the root or a workspace member bundles, but nothing on a
// member's own entry says it is one, so only the root's are asked for.
//
// The project is the "" root and the directories of this checkout the
// lockfile keys (workspace members, file: directories). It is asked of
// nothing else. An installed package's own dependencies are not asked: that
// is npm's resolution, bundled and overridden copies included, and this
// reader does not redo it. Nor are those of a directory outside the project
// ("../shared"), which npm does not resolve. Optional and peer dependencies
// may be absent from a sound lock.
func unresolved(entries map[string]packageEntry) []string {
	missing := map[string]bool{}
	for from, e := range entries {
		if isInstallPath(from) || from == ".." || strings.HasPrefix(from, "../") {
			continue
		}
		for _, deps := range []map[string]string{e.Dependencies, e.DevDependencies} {
			for dep := range deps {
				if _, optional := e.OptionalDependencies[dep]; optional || from != "" && e.bundles(dep) {
					continue
				}
				if _, ok := resolveFrom(entries, from, dep); !ok {
					missing[dep] = true
				}
			}
		}
	}
	return sortedKeys(missing)
}

// nameFromInstallPath returns the segment after the LAST "node_modules/" in
// an install-path key. A nested install
// ("node_modules/a/node_modules/lodash") is package lodash, not "a/lodash" -
// taking the whole key as the name would produce a package nothing has
// advisories for. A scoped package's own segment ("@scope/pkg") is returned
// whole: stripping the scope produces a different package with different
// advisories.
func nameFromInstallPath(key string) string {
	const marker = "node_modules/"
	if i := strings.LastIndex(key, marker); i >= 0 {
		return key[i+len(marker):]
	}
	return key
}

// sortedKeys returns m's keys in sorted order. Both entry map types are
// generic-instantiated through this so every map range in this package - v3
// flat, v1 top level, v1 nested - goes through the same sort.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
