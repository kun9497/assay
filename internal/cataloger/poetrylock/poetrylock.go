// Package poetrylock turns a poetry.lock file into the normalized package
// inventory, using nothing but the standard library.
//
// poetry.lock is TOML, read through tomlblock as Cargo.lock and uv.lock are.
// This reader used to match the lines Poetry is known to write and ignore
// the rest. An escaped name was then a package that matches nothing, and a
// git source in single quotes a PyPI release (the 2026-12-28 crosscheck,
// item 9), so what a lock says is now taken from the parsed document.
package poetrylock

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/tomlblock"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Skipped is one [[package]] block this parser saw and declined to catalog,
// with why - the shape pnpmlock and yarnlock return, so dirscan can name it.
type Skipped struct {
	Name   string
	Reason string
}

// lockVersion is the form Poetry's lock-version has: a release number.
var lockVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// newestMajor is the highest major lock-version Poetry has written.
const newestMajor = 2

// sourceKind reads a block's source: registry is whether the version beside
// it is a package index's release, and reason why not. Poetry writes no
// source for a PyPI release, and a type for every other: legacy, or an older
// or newer word for a named package index, or where the tree was taken from.
//
// Poetry 1.0.0 to 1.0.5 wrote a named index with no type, as its url and
// reference alone, while it typed every other source; later ones read the
// missing type as an empty one (poetry/packages/locker.py and
// legacy_repository.py of 1.0.0, 1.0.5 and 1.0.10, read 2026-12-28).
//
// A source that is there and says none of these is not taken for a release.
func sourceKind(source any) (registry bool, reason string) {
	if source == nil {
		return true, ""
	}
	if t, ok := source.(*tomlblock.Table); ok {
		if t.Len() == 0 {
			return true, ""
		}
		if untypedIndex(t) {
			return true, ""
		}
		switch typ := t.Str("type"); typ {
		case "legacy", "pypi", "supplemental", "explicit":
			return true, ""
		case "git", "url", "file", "directory":
			// The version is the one that tree declares.
			return false, "resolves to a " + typ + " source; its version is not a PyPI release"
		}
	}
	return false, "states a source this reader does not recognize; whether it is a PyPI release is not known"
}

// untypedIndex reports a source of a url and a reference and nothing else,
// its type missing or empty.
func untypedIndex(t *tomlblock.Table) bool {
	keys := 2
	if typ, has := t.Get("type"); has {
		if typ != "" {
			return false
		}
		keys++
	}
	ref, _ := t.Get("reference")
	_, isString := ref.(string)
	return isString && t.Str("url") != "" && t.Len() == keys
}

// Parse reads the poetry.lock at path and returns the packages it locks.
// path is also what every returned Package's single Location names, and
// what any returned error names — a caller scanning many lockfiles in one
// pass needs to know which one failed.
func Parse(path string) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// os.ReadFile's own error already names the full path ("open
		// <path>: ..."), so wrapping it again here would only double it up.
		return nil, cyclonedx.Stats{}, nil, err
	}
	return ParseBytes(path, data)
}

// ParseBytes is Parse over bytes the caller has already read. A directory
// scan reads each manifest once and records the hash of the bytes it parsed,
// rather than parsing one read and hashing another (the D196 follow-up).
func ParseBytes(path string, data []byte) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped, error) {
	var (
		pkgs    []pkgmeta.Package
		stats   cyclonedx.Stats
		skipped []Skipped
	)
	doc, err := tomlblock.Scan(data)
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("read %s: %w", path, err)
	}
	if err := checkFormat(doc); err != nil {
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("%s: %w", path, err)
	}
	// Every block takes exactly one of Cataloged and SkippedNoVersion beside
	// Components, so nothing seen can end up outside the
	// Components == Cataloged + skips invariant every cataloger holds.
	for _, b := range doc.Blocks {
		stats.Components++
		if registry, reason := sourceKind(b.Source); !registry {
			// A git/url/file/directory dependency is a real one whose
			// version is that tree's own, not a PyPI release - a false
			// positive and a false negative both ride on reading it.
			// Counted and named, as gemlock counts its GIT/PATH sections.
			// Counting the local types too is safe here, unlike uv.lock:
			// poetry.lock never lists the project itself.
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{Name: b.Name, Reason: reason})
			continue
		}
		if b.Name == "" || strings.TrimSpace(b.Version) == "" {
			// Seen but unusable, and counted rather than dropped.
			// cyclonedx.Stats has no "missing name" bucket, so a block
			// missing either is a SkippedNoVersion, as in gomod.
			stats.SkippedNoVersion++
			continue
		}
		if !pkgmeta.ValidPyPIName(b.Name) {
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{Name: b.Name, Reason: fmt.Sprintf("the name %q is not a name PyPI accepts, so the package it is cannot be told", b.Name)})
			continue
		}
		stats.Cataloged++
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      b.Name,
			Version:   b.Version,
			Type:      "pypi",
			Ecosystem: "PyPI",
			// Plain concatenation, as everywhere: PEP 503 normalization
			// happens once, at match time (pkgmeta.NormalizeName).
			PURL:      "pkg:pypi/" + b.Name + "@" + b.Version,
			Locations: []pkgmeta.Location{{Path: path}},
		})
	}
	return pkgs, stats, skipped, nil
}

// contentHash is the content-hash Poetry writes: the SHA-256 of the project's
// dependency sections, in lower-case hex.
var contentHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// beforeLockVersion reports whether a [metadata] table with no lock-version
// is what a Poetry from before that field wrote for a project with no
// dependency. Poetry 1.0.0 and 1.0.5, run on 2026-12-31, write no
// lock-version in any lock, and their empty lock is `package = []` and a
// [metadata] of content-hash, python-versions and an empty [metadata.files];
// 1.0.10 writes the field and installs from the older file. Both keys are
// asked for, and the hash at its full length, so that a lock cut off inside
// [metadata] is still not an empty one. And the lock's own list of files
// (`files`, `hashes` before Poetry 1.0) must name nothing: an empty array
// beside files of a package is a lock that lost its blocks.
func beforeLockVersion(meta *tomlblock.Table) bool {
	if !contentHash.MatchString(meta.Str("content-hash")) || meta.Str("python-versions") == "" {
		return false
	}
	for _, key := range []string{"files", "hashes"} {
		v, ok := meta.Get(key)
		if !ok {
			continue
		}
		if listed, isTable := v.(*tomlblock.Table); !isTable || listed.Len() != 0 {
			return false
		}
	}
	return true
}

// checkFormat tells a lock that locks nothing from a file that is not a lock.
//
// Poetry always sets the package array, and writes it as `package = []` when
// there is nothing to lock (Locker._compute_lock_data), so a file without it
// is not a poetry.lock. After it comes [metadata] with a lock-version, and
// Poetry refuses a lock that has neither (Locker._get_lock_data, both
// poetry/packages/locker.py, read 2026-12-15): `package = []` alone is what a
// lock cut off after its first line looks like. A lock that does list
// packages is read without them, as a lock older than lock-version is.
//
// One empty lock has no lock-version and is whole: the one a Poetry older
// than the field wrote (beforeLockVersion).
//
// A lock-version that is there must be one, whatever the lock lists. An empty
// lock of a major version nobody has written yet is not known to be empty.
func checkFormat(doc tomlblock.Doc) error {
	if !doc.Listed {
		return errors.New("no [[package]] blocks found")
	}
	empty := len(doc.Blocks) == 0
	missing := errors.New("an empty package array with no [metadata] lock-version, and not the [metadata] an older Poetry wrote; this lock is not whole")
	m, ok := doc.Get("metadata")
	if !ok {
		if empty {
			return missing
		}
		return nil
	}
	meta, ok := m.(*tomlblock.Table)
	if !ok {
		return errors.New("metadata is not a table; it holds the lock-version")
	}
	if _, ok := meta.Get("lock-version"); !ok {
		if empty && !beforeLockVersion(meta) {
			return missing
		}
		return nil
	}
	v := meta.Str("lock-version")
	if !lockVersion.MatchString(v) {
		return errors.New("the [metadata] lock-version is not a version")
	}
	major, _, _ := strings.Cut(v, ".")
	if n, err := strconv.Atoi(major); empty && (err != nil || n < 1 || n > newestMajor) {
		return fmt.Errorf("the lock-version is %s, a format this reader does not know, and it lists no package", v)
	}
	return nil
}
