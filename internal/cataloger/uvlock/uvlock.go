// Package uvlock turns a uv.lock file into the normalized package inventory
// the matcher consumes.
//
// uv.lock is TOML with the same [[package]] array as Cargo.lock and
// poetry.lock, so it shares tomlblock's reader rather than carrying a second
// copy of it.
package uvlock

import (
	"fmt"
	"os"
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

// newestVersion is the highest lockfile version uv reads: 0.9.26 refuses
// version 2 by name (run 2026-12-28).
const newestVersion = 1

// sourceKinds are the keys uv writes a source under, one to a block. Another
// key may stand beside it (a url source's subdirectory). uv 0.9.26 refuses a
// lock whose source has none of them (run 2026-12-28).
var sourceKinds = []string{"registry", "git", "url", "path", "directory", "editable", "virtual"}

// unknownSource is a source that is there and does not say which kind it is.
const unknownSource = "unknown"

// sourceKind returns which of sourceKinds a block's source is, "" when the
// block has none, and unknownSource when it has one this cannot place: no
// known key, more than one, or one whose value is not a string. Those are not
// PyPI releases by default -- a virtual project and a git fork each were,
// wherever the key was spelled in a way the reader had not met.
func sourceKind(source any) string {
	if source == nil {
		return ""
	}
	t, ok := source.(*tomlblock.Table)
	if !ok {
		return unknownSource
	}
	kind := unknownSource
	for _, k := range sourceKinds {
		v, has := t.Get(k)
		if !has {
			continue
		}
		if _, isString := v.(string); !isString || kind != unknownSource {
			return unknownSource
		}
		kind = k
	}
	return kind
}

// Parse reads the uv.lock at path and returns the packages it resolves,
// alongside every block it refused because it does not come from a registry.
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
	var (
		pkgs    []pkgmeta.Package
		stats   cyclonedx.Stats
		skipped []Skipped
	)
	// uv 0.2.30 and 0.2.34 wrote the array as "distribution", under the same
	// version 1, and 0.9.26 still reads it (all run 2026-12-28). Not looked
	// for, such a lock has a version and no package: an empty lock, and a
	// clean scan.
	doc, err := tomlblock.Scan(data, "distribution")
	if err != nil {
		// Reported unread by the caller: a file whose blocks are not known
		// is not a shorter inventory.
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	// uv opens every lockfile with `version = N`, and writes nothing more
	// than that preamble for a workspace root with no member (uv 0.9.26,
	// generated 2026-12-14), so a file with the version and no block is
	// read as the empty lock it is. One with neither -- an empty file, or
	// text that is not a uv.lock -- had been read as one too, a clean scan
	// (Codex review of db37d0c3, N-META-2).
	hasVersion, err := doc.Versions(newestVersion)
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if len(doc.Blocks) == 0 && !hasVersion {
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: no [[package]] block and no lockfile version; not a uv.lock", path)
	}
	for _, b := range doc.Blocks {
		kind := sourceKind(b.Source)
		switch kind {
		case "git", "url", "path", "directory":
			// The version beside a git checkout, a URL archive or a path to
			// another tree is the one that tree's own metadata declares, not a
			// PyPI release: reporting it risks both a false positive and a
			// false negative. Counted and named, as pipfilelock counts its
			// git/path entries and pnpm its causeGit.
			stats.Components++
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{
				Name:   b.Name,
				Reason: "resolves to a git, URL or path source; its version is not a PyPI release",
			})
			continue
		case unknownSource:
			stats.Components++
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{
				Name:   b.Name,
				Reason: "states a source this reader does not recognize; whether it is a PyPI release is not known",
			})
			continue
		case "editable", "virtual":
			// The project itself and every workspace member: uv writes them
			// as editable when they are packages and as virtual when they
			// are not. Shown, not counted - pnpm's causeLocal (D103) -
			// because counting would make every healthy uv scan incomplete,
			// the defect npmlock's root "" key once had.
			//
			// "virtual" used to be cataloged as a PyPI release. A virtual
			// project is never built or installed, so its name and version
			// are the project's own: one named requests 2.20.0 with no
			// dependencies reported four PyPI advisories against a venv
			// with no requests in it (QA B6).
			skipped = append(skipped, Skipped{
				Name:   b.Name,
				Reason: map[string]string{"editable": "an editable", "virtual": "a virtual"}[kind] + " source in this checkout (the project or a workspace member), nothing to evaluate",
			})
			continue
		}

		stats.Components++
		if b.Name == "" || strings.TrimSpace(b.Version) == "" {
			// Counted, then skipped: there is nothing here for a comparer to
			// place inside an advisory range, and a block dropped silently is
			// indistinguishable from one that was never in the file.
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
			Name:    b.Name,
			Version: b.Version,
			Type:    "pypi",
			// Plain concatenation, as in poetrylock: PEP 503 normalization
			// happens once, at match time (pkgmeta.NormalizeName). uv already
			// writes normalized names, but relying on that here would put a
			// second definition of the rule in the tree.
			Ecosystem: "PyPI",
			PURL:      "pkg:pypi/" + b.Name + "@" + b.Version,
			Locations: []pkgmeta.Location{{Path: path}},
		})
	}

	return pkgs, stats, skipped, nil
}
