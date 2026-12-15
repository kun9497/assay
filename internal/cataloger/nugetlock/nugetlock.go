// Package nugetlock turns a packages.lock.json file into the normalized
// package inventory the matcher consumes.
//
// packages.lock.json is NuGet's opt-in lockfile, and it nests every resolved
// dependency under its own target framework moniker - a multi-target project
// can resolve the same package to a different version per framework - so
// this walks every framework rather than just the first, and dedupes what it
// finds across them.
package nugetlock

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/version"
)

// lockDoc is the part of packages.lock.json this parser reads. "version" is
// the lockfile schema version, not a package's, and is not declared here.
type lockDoc struct {
	Version json.RawMessage `json:"version"`
	// Dependencies is a pointer so a document without the member, or with a
	// null one, is told from one whose object is empty.
	Dependencies *map[string]map[string]entry `json:"dependencies"`
}

// entry is one resolved dependency under one framework. Resolved is absent
// for a "type": "Project" entry - a reference to another project in the same
// solution, not a package with a released version a comparer can place
// inside an advisory range.
type entry struct {
	Type     string `json:"type"`
	Resolved string `json:"resolved"`
}

// Parse reads the packages.lock.json at path and returns the packages it
// resolves. path is what every returned Package's single Location names and
// what any returned error names, the same as the other per-file catalogers.
func Parse(path string) ([]pkgmeta.Package, cyclonedx.Stats, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		// os.ReadFile's error already carries the full path.
		return nil, cyclonedx.Stats{}, err
	}
	return ParseBytes(path, data)
}

// ParseBytes is Parse over bytes the caller has already read. A directory
// scan reads each manifest once and records the hash of the bytes it parsed,
// rather than parsing one read and hashing another (the D196 follow-up).
func ParseBytes(path string, data []byte) ([]pkgmeta.Package, cyclonedx.Stats, error) {
	var doc lockDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		// encoding/json's error carries no file identity, so the real path is
		// added here - not a hard-coded "packages.lock.json", which would
		// satisfy a naive substring check while dropping which file failed.
		return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: %w", path, err)
	}
	// NuGet writes "dependencies" in every version 1 and 2 lockfile, one
	// object per target framework (NuGet.Client, PackagesLockFileFormat.cs,
	// read 2026-12-14), and its own reader refuses one without it. `{}`,
	// `null` and a null "dependencies" are not a lockfile of a project with
	// no package; read as empty they were a clean scan (Codex review of
	// db37d0c3, N-META-1). A version 3 lockfile puts each target at the top
	// level instead, a layout this reader does not read: refused with that
	// reason rather than read as empty. The version is held whether or not
	// the document also carries a dependencies object: a version 3 file with
	// one had been read by the version 1 and 2 rules (review after db37d0c3).
	if v := strings.TrimSpace(string(doc.Version)); v != "" && v != "null" && v != "1" && v != "2" {
		return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: lockfile version %s keeps its targets outside a dependencies object, a layout this reader does not read", path, v)
	}
	if doc.Dependencies == nil {
		return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: the document has no dependencies object", path)
	}
	// Each framework is an object, `{}` when nothing resolved for it. A null
	// one is not an empty framework, and encoding/json reads it into a nil
	// map without an error: `{"net8.0":null}` had been a clean scan.
	var frameworks struct {
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &frameworks); err != nil {
		return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, fw := range sortedRaw(frameworks.Dependencies) {
		if v := strings.TrimSpace(string(frameworks.Dependencies[fw])); !strings.HasPrefix(v, "{") {
			return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: framework %q is %s, not an object of packages", path, fw, v)
		}
	}
	dependencies := *doc.Dependencies

	var (
		pkgs  []pkgmeta.Package
		stats cyclonedx.Stats
		// seenPkg dedupes a resolved package across frameworks on NuGet's
		// own identity: net6.0 and net7.0 routinely resolve the same package
		// to the same version, and counting each framework's copy would
		// inflate every finding the matcher produces off it. Keyed by the
		// lowercased id - NuGet ids are case-insensitive, so
		// "Newtonsoft.Json" and "newtonsoft.json" are one package - and
		// holding the versions already emitted, compared by the NuGet
		// comparer rather than as strings, because 12.0.1 and 12.0.1.0 are
		// one release to NuGet (QA 2026-12-02 E15: one framework spelling
		// the id in lowercase reported the same GHSA twice).
		seenPkg = map[string][]string{}
		// seenProject dedupes a "type": "Project" reference by name alone -
		// it carries no resolved version to key on, and the same project
		// reference reappears under every framework a multi-target project
		// targets, but must still be counted (and skipped) exactly once,
		// not once per framework.
		seenProject = map[string]bool{}
		// seenInvalid dedupes an id no NuGet package can have, by its
		// spelling, the way seenProject does a project reference.
		seenInvalid = map[string]bool{}
	)

	// Frameworks in sorted order, then each framework's package names in
	// sorted order, so the returned slice does not vary between runs of the
	// same file - a map range here would reach the report.
	for _, framework := range sortedFrameworks(dependencies) {
		for _, name := range sortedNames(dependencies[framework]) {
			e := dependencies[framework][name]

			if strings.ContainsFunc(name, unicode.IsSpace) {
				// No NuGet id holds whitespace (PackageIdValidator:
				// \w+([.-]\w+)*) and NuGet does not trim one, so a blank or
				// padded id names no package: counted not evaluated, where
				// it had been cataloged to match nothing (review after
				// db37d0c3). Counted once, however many frameworks list it.
				if seenInvalid[name] {
					continue
				}
				seenInvalid[name] = true
				stats.Components++
				stats.SkippedNoVersion++
				continue
			}
			if strings.TrimSpace(e.Resolved) == "" {
				// A "Project" reference (or any other entry NuGet writes
				// with no resolved version) names no released package.
				// Counted, not dropped: a component silently discarded here
				// is indistinguishable from one that never existed.
				if seenProject[strings.ToLower(name)] {
					continue
				}
				seenProject[strings.ToLower(name)] = true
				stats.Components++
				stats.SkippedNoVersion++
				continue
			}

			id := strings.ToLower(name)
			if sameRelease(seenPkg[id], e.Resolved) {
				// Not counted again either: it is the same component
				// resolved identically under another framework, so
				// incrementing Components here would break the
				// Components == Cataloged + skips invariant by counting one
				// component twice against a single Cataloged. The first
				// spelling seen (frameworks, then names, in sorted order)
				// is the one reported.
				continue
			}
			seenPkg[id] = append(seenPkg[id], e.Resolved)

			stats.Components++
			stats.Cataloged++
			pkgs = append(pkgs, pkgmeta.Package{
				// Kept exactly as NuGet wrote it. pkgmeta.NormalizeName
				// lowercases at match time; duplicating that rule here is
				// how it drifts out of sync with the one definition the
				// store and matcher both use (the same reasoning
				// poetrylock's PURL comment gives for PEP 503
				// normalization).
				Name:      name,
				Version:   e.Resolved,
				Type:      "nuget",
				Ecosystem: "NuGet",
				PURL:      "pkg:nuget/" + name + "@" + e.Resolved,
				Locations: []pkgmeta.Location{{Path: path}},
			})
		}
	}

	return pkgs, stats, nil
}

// sameRelease reports whether v is one of the versions already emitted for
// a package id, by NuGet's ordering (D9: the comparer that owns the rule,
// not a second copy of it). A version the comparer cannot read falls back
// to exact string equality, so an unreadable spelling is still reported
// once and reaches the matcher, which surfaces it as unorderable, rather
// than being folded into a readable neighbour.
func sameRelease(seen []string, v string) bool {
	for _, s := range seen {
		if s == v {
			return true
		}
		if c, err := (version.NuGet{}).Compare(s, v); err == nil && c == 0 {
			return true
		}
	}
	return false
}

func sortedFrameworks(m map[string]map[string]entry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedNames(m map[string]entry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedRaw(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
