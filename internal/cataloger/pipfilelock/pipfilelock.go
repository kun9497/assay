// Package pipfilelock turns a Pipfile.lock file into the normalized package
// inventory the matcher consumes.
//
// Pipfile.lock is JSON and pins every resolved dependency with "==", so unlike
// requirements.txt (D26) there is nothing to guess at: a version here is a
// single resolved version, which is exactly what a comparer needs.
package pipfilelock

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// lockDoc is a Pipfile.lock: one object per package category, keyed by the
// category's name, beside "_meta", which carries the hash of the Pipfile it
// was resolved from and names no packages.
//
// The categories are not a fixed pair. pipenv has let a Pipfile declare its
// own since 2022.10.9 -- a [docs] or [prod] table, installed with
// `pipenv install --categories` -- and writes each to the lock under its own
// name. This parser declared "default" and "develop" alone, so every package
// in any other category was dropped without a count: a vulnerable pin there
// scanned clean, exit 0 (QA 2026-11-20). Every key but "_meta" is read.
type lockDoc map[string]json.RawMessage

// metaKey is the one top-level key that is not a package category.
const metaKey = "_meta"

// categories is the lock's package categories in the order they are read:
// default, then develop, then every other in name order, so the returned
// slice does not vary between runs and a package two categories share is
// attributed as it always was.
func (d lockDoc) categories() []string {
	var rest []string
	for name := range d {
		if name != metaKey && name != "default" && name != "develop" {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	return append([]string{"default", "develop"}, rest...)
}

// entry is one resolved dependency. Version is absent for dependencies pinned
// to a VCS ref or a local path, which pipenv records as "git"/"ref" or "path"
// instead - those name no released version a comparer can place inside an
// advisory range.
type entry struct {
	Version string `json:"version"`
}

// Skipped is one entry this parser saw and declined to catalog, with why -
// the shape pnpmlock and yarnlock return, so dirscan can name it.
type Skipped struct {
	Name   string
	Reason string
}

// Parse reads the Pipfile.lock at path and returns the packages it resolves.
// path is what every returned Package's single Location names and what any
// returned error names, the same as the other per-file catalogers.
func Parse(path string) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// os.ReadFile's error already carries the full path.
		return nil, cyclonedx.Stats{}, nil, err
	}
	return ParseBytes(path, data)
}

// ParseBytes is Parse over bytes the caller has already read. A directory
// scan reads each manifest once and records the hash of the bytes it parsed,
// rather than parsing one read and hashing another (the D196 follow-up).
func ParseBytes(path string, data []byte) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped, error) {
	var doc lockDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		// encoding/json's error carries no file identity, so the real path is
		// added here - not a hard-coded "Pipfile.lock", which would satisfy a
		// naive substring check while dropping which file failed.
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
	}

	var (
		pkgs    []pkgmeta.Package
		stats   cyclonedx.Stats
		skipped []Skipped
		// seen dedupes across the two sections. A package listed in both
		// default and develop is one component, not two, and emitting it
		// twice would double it in every finding the matcher produces.
		seen = map[string]bool{}
	)

	// pipenv writes every category its Pipfile declares, default and develop
	// always, each an object even when it is empty (pipenv/project.py,
	// get_or_create_lockfile, read 2026-12-14). A document with neither is
	// not a Pipfile.lock of a project with no package: `{}`, `null` and
	// null categories had been read as one, a clean scan (Codex review of
	// db37d0c3, N-META-1).
	if !isObject(doc["default"]) && !isObject(doc["develop"]) {
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: the document has neither a default nor a develop object", path)
	}

	// Each category in sorted key order, so the returned slice does not vary
	// between runs of the same file - a map range here would reach the
	// report.
	for _, category := range doc.categories() {
		raw, ok := doc[category]
		if !ok {
			continue
		}
		if !isObject(raw) {
			// A category pipenv writes is an object, `{}` when it holds
			// nothing; `null` is not an empty category but no category at
			// all, and encoding/json reads it into a nil map without an
			// error. Beside an object in the other category it had been read
			// as empty, exit 0 (review after db37d0c3), against D103's rule
			// that a category which is not an object of packages fails the
			// file.
			return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: category %q is %s, not an object of packages", path, category, strings.TrimSpace(string(raw)))
		}
		var section map[string]entry
		if err := json.Unmarshal(raw, &section); err != nil {
			// A top-level key that is not an object of packages. Refused
			// rather than passed over: what it holds was not read, and the
			// caller reports the file unread instead of a shorter inventory.
			return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: category %q: %w", path, category, err)
		}
		for _, name := range sortedKeys(section) {
			e := section[name]

			version, ok := pinnedVersion(e.Version)
			if !ok {
				// Counted and skipped rather than dropped: a VCS-pinned or
				// path dependency IS a dependency, and one silently discarded
				// here is indistinguishable from one that never existed.
				stats.Components++
				stats.SkippedNoVersion++
				continue
			}

			if !pkgmeta.ValidPyPIName(name) {
				stats.Components++
				stats.SkippedNoVersion++
				skipped = append(skipped, Skipped{Name: name, Reason: fmt.Sprintf("the name %q is not a name PyPI accepts, so the package it is cannot be told", name)})
				continue
			}

			key := name + "@" + version
			if seen[key] {
				// Not counted again either: it is the same component, so
				// incrementing Components here would break the
				// Components == Cataloged + skips invariant by counting one
				// component twice against a single Cataloged.
				continue
			}
			seen[key] = true

			stats.Components++
			stats.Cataloged++
			pkgs = append(pkgs, pkgmeta.Package{
				Name:    name,
				Version: version,
				Type:    "pypi",
				// Plain concatenation, as in poetrylock: PEP 503
				// normalization happens once, at match time
				// (pkgmeta.NormalizeName), not duplicated here.
				Ecosystem: "PyPI",
				PURL:      "pkg:pypi/" + name + "@" + version,
				Locations: []pkgmeta.Location{{Path: path}},
			})
		}
	}

	return pkgs, stats, skipped, nil
}

// pinnedVersion turns a Pipfile.lock version string into the bare version it
// pins, and reports whether it pins exactly one.
//
// pipenv writes "==3.2.19". Anything else - an empty string from a VCS entry,
// or a range that a hand-edited file might carry - names more than one version
// or none, and D26's argument against requirements.txt applies unchanged:
// choosing a version the file did not resolve fabricates precision, and doing
// so is wrong in both directions (a false positive against a version nobody
// installed, or a false negative that clears one they did).
func pinnedVersion(raw string) (string, bool) {
	const pin = "=="
	if !strings.HasPrefix(raw, pin) {
		return "", false
	}
	v := strings.TrimSpace(raw[len(pin):])
	if v == "" {
		return "", false
	}
	// A second operator or a comma means the string is a range expression
	// ("==3.2,!=3.2.1"), not a pin, however it came to be in the file.
	//
	// '!' alone is not an operator: it is PEP 440's epoch separator, and
	// pipenv writes "==0!2.20.0" as it was resolved. Listing '!' here refused
	// that pin, so a vulnerable requests scanned clean under --fail-on
	// (QA K3). The one operator that contains '!' is "!=", whose '=' this set
	// still catches.
	if strings.ContainsAny(v, ",<>=~ ") {
		return "", false
	}
	return v, true
}

func sortedKeys(m map[string]entry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// isObject reports whether raw is a JSON object, empty or not.
func isObject(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return strings.HasPrefix(s, "{")
}
