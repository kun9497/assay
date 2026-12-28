// Package dirscan finds manifest files under a directory root, bounded so
// that a scan cannot be made arbitrarily slow or misled by files that are not
// this project's own. It does not read or parse any manifest - that is each
// per-ecosystem cataloger's job - it only locates them.
package dirscan

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/source"
)

// Kind identifies which recognized manifest a Manifest is.
type Kind string

const (
	KindGoMod      Kind = "go.mod"
	KindNPMLock    Kind = "package-lock.json"
	KindPoetryLock Kind = "poetry.lock"
	// KindRequirements is read since D38: a line pinned with == is a
	// resolved version, and a line that is not is counted as not pinned.
	// (Until then it was recognized and never read, D26.)
	KindRequirements Kind = "requirements.txt"

	// KindNPMShrinkwrap is package-lock.json's schema under another name: npm
	// writes it when a project wants its lockfile published with the package.
	// It routes to the same parser.
	KindNPMShrinkwrap Kind = "npm-shrinkwrap.json"
	KindPipfileLock   Kind = "Pipfile.lock"
	KindYarnLock      Kind = "yarn.lock"
	KindCargoLock     Kind = "Cargo.lock"

	// KindPnpmLock is read since D103 (dirscan.go's dispatch calls
	// pnpmlock.Parse) - gopkg.in/yaml.v3 became a direct dependency for the
	// D102 ignore file, which removed the reason it was ever left unread.
	//
	// KindUVLock is read since D63, by the block scanner Cargo.lock and
	// poetry.lock share: the subset uv writes needs no TOML library. (D61
	// had refused it for wanting one.) Why a Kind is kept for a file even
	// while it has no parser: before KindPnpmLock had one, a repository
	// whose only lockfile was pnpm-lock.yaml scanned to completion, found
	// nothing, and exited 0 - nothing in the report said a lockfile had been
	// passed over. "Found nothing" and "did not look" are the two facts this
	// project exists to keep apart.
	KindPnpmLock Kind = "pnpm-lock.yaml"
	KindUVLock   Kind = "uv.lock"

	// KindGemfileLock is bundler's lockfile. Capitalized as bundler writes
	// it, the same as Pipfile.lock - matching is by exact equality, so a
	// lowercase "gemfile.lock" is not recognized. gems.locked is the same
	// file where the project's own is gems.rb rather than Gemfile
	// (bundler/shared_helpers.rb, default_lockfile, read 2026-12-23).
	KindGemfileLock  Kind = "Gemfile.lock"
	KindComposerLock Kind = "composer.lock"
	// KindNuGetLock is packages.lock.json, NuGet's opt-in lockfile - opt-in
	// because unlike the other ecosystems here, a bare NuGet project has no
	// lockfile at all until "RestorePackagesWithLockFile" is turned on. A
	// project may have its own under another name (isProjectNuGetLock).
	KindNuGetLock Kind = "packages.lock.json"

	// KindJarArchive is a Java archive (.jar or .war), D70 — Maven's path
	// into a directory scan, since unlike the lockfile ecosystems above a
	// checked-out Maven project has no lockfile at all (D69's own note on
	// why it has no entry there). One Kind for both extensions: a .war is a
	// jar with a servlet-container layout, not a different archive format,
	// and jar.Parse reads either the same way.
	KindJarArchive Kind = "jar-archive"
)

// Manifest is one recognized file found by the walk.
type Manifest struct {
	Path string // relative to the scanned root, always forward-slashed
	Kind Kind
}

// excludedDirs are never descended into. A lockfile inside a dependency tree
// describes that dependency's own requirements, not this project's -
// node_modules alone can hold tens of thousands of them - and .git holds no
// manifests at all, only history.
var excludedDirs = map[string]bool{
	"node_modules": true,
	"vendor":       true,
	".git":         true,
}

// manifestKinds maps a recognized filename to its Kind. Matching is by exact
// equality only: "package-lock.json.bak" and "my-go.mod" are not manifests,
// and a prefix/suffix match would wrongly claim they are.
var manifestKinds = map[string]Kind{
	"go.mod":              KindGoMod,
	"package-lock.json":   KindNPMLock,
	"poetry.lock":         KindPoetryLock,
	"requirements.txt":    KindRequirements,
	"npm-shrinkwrap.json": KindNPMShrinkwrap,
	// Capitalized as pipenv writes it. Matching is by exact equality, so a
	// lowercase "pipfile.lock" is not recognized - on a case-insensitive
	// filesystem the walk sees whatever name the directory entry actually
	// carries, and inventing a case-folding rule here would diverge from
	// every other name in this map.
	"Pipfile.lock":   KindPipfileLock,
	"yarn.lock":      KindYarnLock,
	"Cargo.lock":     KindCargoLock,
	"pnpm-lock.yaml": KindPnpmLock,
	"uv.lock":        KindUVLock,

	"Gemfile.lock":       KindGemfileLock,
	"gems.locked":        KindGemfileLock,
	"composer.lock":      KindComposerLock,
	"packages.lock.json": KindNuGetLock,
}

// maxDepth is how many directory levels below root are descended into. A
// manifest exactly at the limit is included; one level past it is not. The
// cap exists so a deeply (or maliciously) nested tree cannot make a scan
// arbitrarily slow.
const maxDepth = 6

// lookDepth and lookBudget bound the look past maxDepth (QA 2026-12-07): the
// walk goes on below the cap reading names only, so a manifest there is
// named as not read instead of vanishing. The same npm lockfile scanned with
// 4 findings at depth 6 and with nothing, not even a note, at depth 7, while
// Trivy and Grype both reported it. The look is bounded twice -- by depth and
// by the number of entries it visits -- so a maliciously deep or wide tree
// still cannot make a scan slow; where either bound stops it, that directory
// is named as not looked into.
const lookDepth = 32

// lookBudget is a variable only so a test can reach it without writing
// 100000 files.
var lookBudget = 100000

// depthReason is why a manifest past maxDepth is not read.
const depthReason = "past the directory walk's depth limit (6 levels below the scanned root), so it was not read; scan its own directory to read it"

// Walk returns every recognized manifest under root, sorted by Path, together
// with every entry it could not read, also sorted by Path.
//
// A per-entry error - an unreadable subdirectory, most often - does not abort
// the walk, so that one bad subtree does not cost the rest of an
// otherwise-readable scan; only a failure reading root itself is returned as an
// error, since at that point there is nothing to report at all.
//
// It is RECORDED rather than swallowed, which is the whole reason for the
// second return value. filepath.WalkDir reports a directory's own ReadDir
// failure as a second callback call on that directory, and continuing from
// there means continuing over an empty entry list: the entire subtree is never
// visited. Returning only the manifests would state, with no qualification,
// that these are the manifests under root - a claim about coverage this scan
// cannot stand behind, and the silent kind of wrong. A lockfile holding a
// critical finding, inside a directory the scanner could not open, made the
// scan exit 0 with "0 not evaluated" and an explicitly armed
// --fail-on-incomplete. Each entry here becomes an Unread{Failed: true} in
// Parse, which is what reaches both the "not read:" disclosure and the exit
// code.
func Walk(root string) ([]Manifest, []Unread, error) {
	manifests, skipped, _, err := walk(root)
	return manifests, skipped, err
}

// Inputs names, joined to root, the files a directory scan of root reads or
// reports on: every recognized manifest, whether the scan reads it or says
// why not, and every package.json, which decides what a lockfile above it
// resolves. unlisted are the directories the walk could not list and would
// have read from: what is in them is not known, where nothing in one it left
// unvisited for its depth is ever read. An error is Walk's: root itself could
// not be listed.
func Inputs(root string) (files, unlisted []string, err error) {
	manifests, skipped, packageJSONs, err := walk(root)
	if err != nil {
		return nil, nil, err
	}
	add := func(rel string) { files = append(files, filepath.Join(root, filepath.FromSlash(rel))) }
	for _, m := range manifests {
		add(m.Path)
	}
	for _, p := range packageJSONs {
		add(p)
	}
	for _, u := range skipped {
		p := filepath.Join(root, filepath.FromSlash(u.Path))
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			if depth(filepath.FromSlash(u.Path)) < maxDepth {
				unlisted = append(unlisted, p)
			}
			continue
		}
		files = append(files, p)
	}
	return files, unlisted, nil
}

// walk is Walk, which also returns every package.json it saw.
func walk(root string) ([]Manifest, []Unread, []string, error) {
	var manifests []Manifest
	var skipped []Unread
	// package.json files seen, and the directories holding an npm lockfile:
	// joined after the walk, since a directory's entries arrive in name
	// order and the lockfile may come after the package.json it resolves.
	var packageJSONs []string
	npmLocks := map[string][]string{}
	looked := 0
	lookStopped := false

	// WalkDir does not follow a root that is a link or a Windows junction, so
	// a scan of one saw a single non-directory entry and reported that it
	// held no manifest (QA 2026-11-20). Every path recorded is relative to
	// root, so following it changes none of them.
	if own, err := os.Lstat(root); err == nil && !own.IsDir() {
		// A trailing separator, not EvalSymlinks, which does not resolve a
		// junction: both systems read "link/" as what the link points at.
		if to, err := os.Stat(root); err == nil && to.IsDir() {
			root += string(filepath.Separator)
		}
	}

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			// An entry below root could not be read: either a directory whose
			// contents WalkDir could not list (the second callback call it
			// makes for exactly that, and the case that loses a whole subtree),
			// or a single entry that could not even be stat'd. Both are the
			// same fact - we looked and could not see it - so both are
			// recorded, and neither aborts the walk: the rest of the tree may
			// still be readable and worth reporting.
			skipped = append(skipped, Unread{
				Path:   relOrRaw(root, path),
				Reason: err.Error(),
				Failed: true,
			})
			return nil
		}

		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}

		if d.IsDir() {
			if path == root {
				return nil
			}
			if excludedDirs[d.Name()] {
				return fs.SkipDir
			}
			// A directory at exactly maxDepth separators below root is one
			// level below the deepest directory allowed to contribute a
			// manifest (see the file case below), so descending into it
			// would only ever surface files past the cap. Pruning here -
			// rather than relying only on the file-side check - is what
			// keeps a maliciously deep tree from being walked at all.
			if depth(rel) >= maxDepth {
				// Past the cap: looked into for names only, within lookDepth
				// and lookBudget; a directory either bound stops is named.
				switch {
				case depth(rel) >= lookDepth:
					skipped = append(skipped, Unread{Path: filepath.ToSlash(rel), Failed: true,
						Reason: "past the directory walk's depth limit, and too deep to look into for manifests; scan it directly"})
					return fs.SkipDir
				case looked >= lookBudget:
					if !lookStopped {
						lookStopped = true
						skipped = append(skipped, Unread{Path: filepath.ToSlash(rel), Failed: true,
							Reason: "past the directory walk's depth limit, and the look for manifests below it stopped here after 100000 entries; this and later deep directories were not looked into"})
					}
					return fs.SkipDir
				}
			}
			if depth(rel) > maxDepth {
				looked++
			}
			return nil
		}
		if depth(rel) > maxDepth {
			looked++
		}

		// Below the depth cap only the manifest check further down runs (it
		// names a manifest there as not read); a package.json or lockfile
		// there resolves nothing this scan reads.
		if depth(rel) <= maxDepth {
			slashed := filepath.ToSlash(rel)
			if reason, known := notReadReasons[d.Name()]; known {
				skipped = append(skipped, Unread{Path: slashed, Reason: reason})
			}
			dir := filepath.ToSlash(filepath.Dir(rel))
			if d.Name() == "package.json" {
				packageJSONs = append(packageJSONs, slashed)
			}
			if slices.Contains(npmLockNames, d.Name()) {
				npmLocks[dir] = append(npmLocks[dir], d.Name())
			}
		}

		kind, ok := manifestKinds[d.Name()]
		if !ok && isRequirementsVariant(d.Name()) {
			kind, ok = KindRequirements, true
		}
		if !ok && isProjectNuGetLock(d.Name()) {
			kind, ok = KindNuGetLock, true
		}
		if !ok && isJarOrWar(d.Name()) {
			// The one Kind in this package matched by suffix alone: unlike a
			// lockfile, a jar's filename is chosen by whoever built it
			// (mylib-1.2.3.jar, app.war), not fixed by the tool that produced
			// it, so there is no single exact string to put in manifestKinds.
			kind, ok = KindJarArchive, true
		}
		if !ok {
			return nil
		}
		// depth(rel) for a file equals how many directory levels below root
		// its containing directory sits (the file's own path segment does
		// not count as a level). A manifest exactly at the cap is included;
		// one level past it is not.
		if depth(rel) > maxDepth {
			// A manifest this scan would have read, had it been shallower,
			// is named. Until 2026-12-23 requirements.txt and uv.lock were
			// left out here, on a comment that said they are read at no
			// depth: both have been read for months (D38, D63), so one
			// level past the cap they vanished with nothing said (Django
			// 3.2.12: 27 findings at depth 6, exit 0 and no line at 7).
			skipped = append(skipped, Unread{Path: filepath.ToSlash(rel), Reason: depthReason, Failed: true})
			return nil
		}
		manifests = append(manifests, Manifest{Path: filepath.ToSlash(rel), Kind: kind})
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}

	for _, p := range packageJSONs {
		dir := path.Dir(p)
		switch lockDir, ok := lockedAbove(npmLocks, dir); {
		case !ok:
			skipped = append(skipped, Unread{Path: p, Reason: packageJSONReason})
		case !resolvedAbove(root, npmLocks, dir):
			skipped = append(skipped, Unread{Path: p, Reason: notMemberReason(lockDir, npmLocks[lockDir])})
		}
	}

	// npm installs from npm-shrinkwrap.json when both it and
	// package-lock.json sit in one directory, and does not read the other
	// (QA 2026-12-07: a stale package-lock.json beside the shrinkwrap failed
	// CI on 4 lodash advisories for a tree `npm ls` does not hold). The one
	// npm ignores is named, not read.
	shrinkwrapped := map[string]bool{}
	for _, m := range manifests {
		if m.Kind == KindNPMShrinkwrap {
			shrinkwrapped[path.Dir(m.Path)] = true
		}
	}
	kept := manifests[:0]
	for _, m := range manifests {
		if m.Kind == KindNPMLock && shrinkwrapped[path.Dir(m.Path)] {
			skipped = append(skipped, Unread{Path: m.Path, Reason: shrinkwrapReason})
			continue
		}
		kept = append(kept, m)
	}
	manifests = kept

	sort.Slice(manifests, func(i, j int) bool { return manifests[i].Path < manifests[j].Path })
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].Path < skipped[j].Path })
	return manifests, skipped, packageJSONs, nil
}

// relOrRaw is path relative to root, forward-slashed, falling back to path
// itself when filepath.Rel cannot express one.
//
// Rel fails on inputs a walk should never produce - a different Windows volume,
// or one path absolute and the other relative - but "should never" is not a
// guarantee, and the caller is an error path that must not lose its entry. The
// manifest side can afford to give up on an unrelatable path (it would only
// drop a file the scan was going to report anyway); this side cannot, because
// dropping it is precisely the silent loss of coverage the entry exists to
// announce. An absolute path is a worse Path than a relative one - it names the
// scanning machine rather than the tree - but a named subtree with an ugly path
// is strictly better than an unnamed one.
func relOrRaw(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

// isJarOrWar reports whether name ends in .jar or .war, case-insensitively —
// a build tool can write "app.WAR" on a case-preserving filesystem, and a
// checked-out repository's filenames are not under this project's control.
func isJarOrWar(name string) bool {
	return source.IsJavaArchiveName(name)
}

// isRequirementsVariant reports whether name is one of the spellings a
// project splits its requirements file into: requirements-dev.txt,
// requirements_test.txt, requirements.prod.txt. They are the same format as
// requirements.txt and are read the same way (D38); only the exact name was
// recognized, so a pin in requirements-prod.txt was never looked at (QA
// 2026-11-20). Lower-case as pip's own documentation spells it; the bare
// name is manifestKinds' entry, not this function's.
func isRequirementsVariant(name string) bool {
	rest, ok := strings.CutPrefix(name, "requirements")
	if !ok || !strings.HasSuffix(rest, ".txt") || len(rest) <= len(".txt") {
		return false
	}
	return rest[0] == '-' || rest[0] == '_' || rest[0] == '.'
}

// isProjectNuGetLock reports whether name is packages.<project>.lock.json,
// the lockfile NuGet reads for one project where several share a directory
// ("If you have multiple projects in the same directory, NuGet supports
// project specific lock file packages.<project_name>.lock.json", Microsoft's
// PackageReference page; NuGet.Client's PackagesLockFileUtilities
// .GetNuGetLockFilePath builds the name; both read 2026-12-23). It is
// packages.lock.json's format under another name, and was passed over
// without a word.
func isProjectNuGetLock(name string) bool {
	project, ok := strings.CutPrefix(name, "packages.")
	if !ok {
		return false
	}
	project, ok = strings.CutSuffix(project, ".lock.json")
	return ok && project != ""
}

// notReadReasons are manifests a directory scan recognizes and does not
// read, with why. Each states dependencies without stating the versions that
// were resolved, or in a format this build has no reader for, so there is
// nothing to place inside an advisory range -- and saying nothing about them
// read as "this project has no such dependencies" (QA 2026-11-20). They are
// named on stderr and are not incompleteness (Unread.Failed is false):
// nothing was looked at and found unreadable, and no flag the caller sets
// changes what the file states.
var notReadReasons = map[string]string{
	"pom.xml":         "a Maven project file: it declares dependencies, not the versions a build resolved; scan the built jar or an SBOM",
	"gradle.lockfile": "a Gradle lockfile, which this version does not read; scan the built jar or an SBOM",
}

// lockedAbove reports the nearest directory, dir itself or one above it up
// to the scanned root, that holds an npm lockfile.
func lockedAbove(locks map[string][]string, dir string) (string, bool) {
	for {
		if len(locks[dir]) > 0 {
			return dir, true
		}
		if dir == "." || dir == "/" {
			return "", false
		}
		dir = path.Dir(dir)
	}
}

// resolvedAbove reports whether a lockfile beside dir, or one above it that
// names dir as a workspace member, resolves the package.json in dir. A
// workspace keeps one lockfile at its root for every member, so "beside"
// alone would name each member of a monorepo that is in fact resolved; and
// "above" alone hid an independent app under someone else's lockfile.
func resolvedAbove(root string, locks map[string][]string, dir string) bool {
	d := dir
	for {
		if names := locks[d]; len(names) > 0 && memberOf(root, d, dir, names) {
			return true
		}
		if d == "." || d == "/" {
			return false
		}
		d = path.Dir(d)
	}
}

// notMemberReason is why a package.json below a lockfile that does not name
// it is not read.
func notMemberReason(lockDir string, names []string) string {
	return "no lockfile beside it, and " + path.Join(lockDir, names[0]) +
		" above it does not list it as a workspace member: its ranges resolve to no one version"
}

const shrinkwrapReason = "ignored: npm-shrinkwrap.json beside it takes precedence, and npm installs from that file without reading this one"

// npmLockNames are the lockfiles that resolve a package.json beside them.
var npmLockNames = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}

const packageJSONReason = "no lockfile beside or above it (package-lock.json, npm-shrinkwrap.json, yarn.lock or pnpm-lock.yaml): its ranges resolve to no one version"

// depth counts filepath.Separator occurrences in rel (root-relative,
// OS-separated). An entry directly in root has depth 0; each additional
// path segment before it adds one - so depth is exactly the number of
// directory levels below root that rel's containing directory sits at.
func depth(rel string) int {
	n := 0
	for _, r := range rel {
		if r == filepath.Separator {
			n++
		}
	}
	return n
}
