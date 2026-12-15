// Package composerlock turns a composer.lock file into the normalized
// package inventory the matcher consumes.
package composerlock

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// lockDoc is the part of composer.lock this parser reads. Composer writes
// many more top-level keys - a content hash, platform requirements, aliases
// - that name no package and are not declared here.
type lockDoc struct {
	// Packages is a pointer so a document without the member, or with a
	// null one, is told from one whose list is empty.
	Packages    *[]entry `json:"packages"`
	PackagesDev []entry  `json:"packages-dev"`
}

// errNoPackages is a document that parses and does not hold the list both
// of Composer's files name packages in. Composer writes `"packages": []`
// for an install of nothing; `null`, `{}` and `{"packages": null}` are not
// that, and read as empty they were a clean scan of an unknown inventory
// (Codex review 2026-12-14, R3).
func errNoPackages(path string) error {
	return fmt.Errorf("parse %s: the document has no packages list", path)
}

// entry is one resolved package. Version is kept exactly as Composer wrote
// it; see the "v" prefix comment in Parse for why.
type entry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Dist and Source say where Composer took the package from. A path
	// repository writes "type": "path" with the local directory as the url:
	// the package is that directory's own composer.json, whatever name and
	// version it declares.
	Dist   origin `json:"dist"`
	Source origin `json:"source"`
}

type origin struct {
	Type string `json:"type"`
}

// Skipped is one entry this parser saw and declined to catalog, with why -
// the same shape npmlock and pnpmlock return, so dirscan names it.
type Skipped struct {
	Name   string
	Reason string
}

// localReason is the disclosure for a path-repository package.
const localReason = "installed from a local path repository, not a Packagist release; nothing to evaluate"

// Parse reads the composer.lock at path and returns the packages it
// resolves, alongside the entries it declined because they are local. path
// is what every returned Package's single Location names and what any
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
		// added here - not a hard-coded "composer.lock", which would satisfy
		// a naive substring check while dropping which file failed.
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
	}

	if doc.Packages == nil {
		return nil, cyclonedx.Stats{}, nil, errNoPackages(path)
	}
	pkgs, stats, skipped := catalog([][]entry{*doc.Packages, doc.PackagesDev}, path)
	return pkgs, stats, skipped, nil
}

// catalog is the entry rules of Parse, shared with Installed so an installed
// package is declined, skipped or kept by the one definition a locked one is.
func catalog(sections [][]entry, path string) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped) {
	var (
		pkgs    []pkgmeta.Package
		stats   cyclonedx.Stats
		skipped []Skipped
		// seen dedupes across packages and packages-dev, the same as
		// pipfilelock's default/develop: a package pinned to the same
		// version in both is one component, not two, and emitting it twice
		// would double it in every finding the matcher produces.
		seen = map[string]bool{}
	)

	// packages before packages-dev. Both are read - packages-dev installs in
	// CI too, the same reasoning Pipfile's develop section gets - and unlike
	// pipfilelock's object keys these are JSON arrays, so there is no map to
	// sort for determinism.
	for _, section := range sections {
		for _, e := range section {
			// Composer trims a version before it normalises one
			// (VersionParser::normalize), so a padded version is the
			// version, and is reported as Composer reads it; one of blanks
			// alone is no version, the skip below. A name is not trimmed by
			// Composer, and no Composer name holds whitespace (vendor/name
			// of [a-z0-9_.-]): a blank or padded one names no package
			// Packagist has, and had been cataloged to match nothing, exit
			// 0 where its clean twin is exit 1 (review after db37d0c3).
			e.Version = strings.TrimSpace(e.Version)
			if e.Name == "" || strings.ContainsFunc(e.Name, unicode.IsSpace) {
				// An element that is not an object naming a package: null,
				// {}, an entry with no name. Composer lists only packages
				// in these arrays -- the project itself is never one of
				// them, unlike npm's "" root key -- so a nameless element
				// is a package whose identity is lost. Counted (D36): it
				// had been passed over, and a document of nothing else read
				// as a clean install (Codex review of db37d0c3, N-META-4).
				stats.Components++
				stats.SkippedNoVersion++
				continue
			}

			if strings.EqualFold(e.Dist.Type, "path") || strings.EqualFold(e.Source.Type, "path") {
				// A path repository: the code is a directory of this
				// project (or beside it), and its composer.json may borrow
				// any public name and version. Matching it attributed
				// symfony/http-foundation v4.4.0's four GHSAs to a local
				// module that only declared that name (QA 2026-12-02 E14).
				// Project code, like npm's and pnpm's workspace members:
				// disclosed, not counted, so the same name and version
				// from Packagist is still evaluated wherever it appears.
				skipped = append(skipped, Skipped{Name: e.Name + "@" + e.Version, Reason: localReason})
				continue
			}

			if e.Version == "" || strings.HasPrefix(e.Version, "dev-") {
				// "dev-main", "dev-feature/x": a branch alias, not a
				// released version. Composer resolves it to whatever commit
				// HEAD was at install time, and the Packagist Comparer
				// refuses branches by design (D9) - there is no ordering
				// rule for a name, only for a version. Counted, not
				// dropped: a component silently discarded here is
				// indistinguishable from one that never existed.
				stats.Components++
				stats.SkippedNoVersion++
				continue
			}

			key := e.Name + "@" + e.Version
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
				Name: e.Name,
				// Kept verbatim, "v" prefix and all. Composer writes both
				// "v1.2.3" and "1.2.3" depending on how the tag was cut, and
				// the Packagist Comparer normalizes that at comparison time
				// (D9) - stripping the prefix here would be a second
				// definition of a rule that comparer already owns.
				Version: e.Version,
				Type:    "composer",
				// Plain concatenation, as pipfilelock and poetrylock do:
				// normalization happens once, at match time
				// (pkgmeta.NormalizeName), not duplicated here.
				Ecosystem: "Packagist",
				PURL:      "pkg:composer/" + e.Name + "@" + e.Version,
				Locations: []pkgmeta.Location{{Path: path}},
			})
		}
	}

	return pkgs, stats, skipped
}

// IsInstalledJSON reports whether name (an image path) is the record
// Composer keeps of what it installed: installed.json in a directory named
// composer, which is where every vendor directory has it whatever the
// vendor directory itself is called. An installed.json elsewhere is some
// other program's file.
func IsInstalledJSON(name string) bool {
	return strings.HasSuffix("/"+name, "/composer/installed.json")
}

// Installed reads a vendor/composer/installed.json (D187): what Composer
// installed, which is what an image holds, where composer.lock beside it
// also lists the packages-dev a production install left out (57 of
// phpmyadmin's 113 locked packages are not in its image). Composer 2 writes
// an object with a packages array; Composer 1 wrote the array itself, and
// both are read. The entries are composer.lock's and are judged by its
// rules.
func Installed(data []byte, path string) ([]pkgmeta.Package, cyclonedx.Stats, []Skipped, error) {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	var doc lockDoc
	var err error
	if len(data) > 0 && data[0] == '[' {
		doc.Packages = &[]entry{}
		err = json.Unmarshal(data, doc.Packages)
	} else {
		err = json.Unmarshal(data, &doc)
	}
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if doc.Packages == nil {
		return nil, cyclonedx.Stats{}, nil, errNoPackages(path)
	}
	pkgs, stats, skipped := catalog([][]entry{*doc.Packages}, path)
	return pkgs, stats, skipped, nil
}
