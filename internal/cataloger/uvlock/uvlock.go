// Package uvlock turns a uv.lock file into the normalized package inventory
// the matcher consumes.
//
// uv.lock is the same flat [[package]] shape as Cargo.lock and poetry.lock, so
// it shares tomlblock's scanner rather than carrying a second copy of it. D61
// claimed this file needed a TOML library; that was reasoning from the format's
// name rather than from the file, and D62 records the measurement that
// corrected it — 77 of 77 blocks on uv's own 1,650-line lockfile.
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

// sourceKey returns the one key of a uv.lock inline source table
// (`{ git = "..." }` gives "git"). uv writes exactly one key there - registry,
// git, url, path, directory, editable or virtual - so the first is the kind.
// Anything that is not an inline table gives "".
func sourceKey(raw string) string {
	inner, ok := strings.CutPrefix(raw, "{")
	if !ok {
		return ""
	}
	eq := strings.Index(inner, "=")
	if eq < 0 {
		return ""
	}
	return strings.TrimSpace(inner[:eq])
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
	blocks, err := tomlblock.Scan(data)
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
	if len(blocks) == 0 {
		top, err := tomlblock.TopLevel(data)
		if err != nil {
			return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if _, ok := top["version"]; !ok {
			return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: no [[package]] block and no lockfile version; not a uv.lock", path)
		}
	}
	for _, b := range blocks {
		switch sourceKey(b.Source) {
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
			kind := "an editable"
			if sourceKey(b.Source) == "virtual" {
				kind = "a virtual"
			}
			skipped = append(skipped, Skipped{
				Name:   b.Name,
				Reason: kind + " source in this checkout (the project or a workspace member), nothing to evaluate",
			})
			continue
		}

		stats.Components++
		if b.Name == "" || b.Version == "" {
			// Counted, then skipped: there is nothing here for a comparer to
			// place inside an advisory range, and a block dropped silently is
			// indistinguishable from one that was never in the file.
			stats.SkippedNoVersion++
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
