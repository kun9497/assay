// Package cargolock turns a Cargo.lock file into the normalized package
// inventory the matcher consumes.
//
// Cargo.lock is TOML, read through tomlblock as uv.lock and poetry.lock are.
package cargolock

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

// newestVersion is the highest lockfile version taken as one of Cargo's. 4 is
// the newest seen in a real lock (2026-12-28); 5 leaves room for one more,
// because a refusal here stops a scan of an empty lock and nothing else.
const newestVersion = 5

// Parse reads the Cargo.lock at path and returns the packages it resolves,
// alongside every block it refused because it does not come from a registry.
// path is what every returned Package's single Location names and what any
// returned error names.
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
	doc, err := tomlblock.Scan(data)
	if err != nil {
		// Reported unread by the caller: a file whose blocks are not known
		// is not a shorter inventory.
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := checkFormat(doc, path); err != nil {
		return nil, cyclonedx.Stats{}, nil, err
	}
	for _, b := range doc.Blocks {
		stats.Components++
		if b.Name == "" || strings.TrimSpace(b.Version) == "" {
			// Counted, then skipped. cyclonedx.Stats has no separate
			// "missing name" bucket, so both route through SkippedNoVersion
			// as poetrylock does for the same reason.
			stats.SkippedNoVersion++
			continue
		}
		source, isString := b.Source.(string)
		if b.Source != nil && !isString || isString && !strings.HasPrefix(source, "git+") &&
			!strings.HasPrefix(source, "registry+") && !strings.HasPrefix(source, "sparse+") {
			// A source is one of the kinds Cargo writes or it says nothing
			// about where the crate is from.
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{
				Name:   b.Name,
				Reason: "states a source this reader does not recognize; whether it is a crates.io release is not known",
			})
			continue
		}
		if strings.HasPrefix(source, "git+") {
			// A git dependency's version is the FORK's own Cargo.toml
			// version, not a crates.io release: reporting it risks both a
			// false positive (the fork may carry the fix under the old
			// number) and a false negative (it may sit at a "fixed" number
			// without the fix). Counted and named, as pnpm's causeGit and
			// gemlock's GIT section are.
			//
			// A registry+ (or sparse+) source stays: an alternate registry
			// is still a registry release. A block with NO source stays
			// too, as before: Cargo writes none for the workspace's own
			// crates, the root project included, so counting those would
			// make every healthy Cargo scan incomplete - the defect
			// npmlock's root "" key once had. A path crate outside the
			// workspace is the same unsourced shape and cannot be told
			// apart here; its name rarely collides with a published crate,
			// which is the accepted cost.
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{
				Name:   b.Name,
				Reason: "resolves to a git source; its version is the fork's own, not a crates.io release",
			})
			continue
		}
		if !pkgmeta.ValidCrateName(b.Name) {
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{Name: b.Name, Reason: fmt.Sprintf("the name %q is not a name Cargo accepts, so the package it is cannot be told", b.Name)})
			continue
		}
		stats.Cataloged++
		pkgs = append(pkgs, pkgmeta.Package{
			Name:    b.Name,
			Version: b.Version,
			Type:    "cargo",
			// The purl type and the ecosystem key are different strings:
			// pkg:cargo/<crate>, but OSV keys the ecosystem "crates.io".
			// Writing "cargo" here would send every lookup to a bucket that
			// does not exist, and a lookup that finds nothing reports clean.
			Ecosystem: "crates.io",
			PURL:      "pkg:cargo/" + b.Name + "@" + b.Version,
			Locations: []pkgmeta.Location{{Path: path}},
		})
	}

	return pkgs, stats, skipped, nil
}

// checkFormat refuses a file with no [[package]] block, no top-level
// version and no [root] table: an empty file, or text that is not a
// Cargo.lock. Cargo lists the root crate itself, so a lockfile of a crate
// with no dependency still holds one block, and the formats since Rust 1.53
// open with `version = N`. Cargo before 2017 wrote the root crate as a
// [root] table instead, with no top-level version, so a crate of that era
// with no dependency locks to [root] alone (and an optional [metadata]); the
// table is the format's marker, and the file is read as the empty lock main
// read it as. A file of a marker alone is left as it is read: whether Cargo
// writes one for a workspace with no member is not established. Read as
// empty, an empty Cargo.lock had been a clean scan (Codex review of
// db37d0c3, N-META-2). What the marker says is held too: a version that is no
// integer, or a [root] that names no crate, is a damaged file and not an
// empty one (the 2026-12-28 crosscheck, item 11).
func checkFormat(doc tomlblock.Doc, path string) error {
	hasVersion, err := doc.Versions(newestVersion)
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	if hasVersion || len(doc.Blocks) > 0 {
		return nil
	}
	if v, _ := doc.Get("root"); v != nil {
		if root, ok := v.(*tomlblock.Table); ok && pkgmeta.ValidCrateName(root.Str("name")) && strings.TrimSpace(root.Str("version")) != "" {
			return nil
		}
		return fmt.Errorf("parse %s: no [[package]] block, and [root] names no crate and version", path)
	}
	return fmt.Errorf("parse %s: no [[package]] block, no lockfile version and no [root] table; not a Cargo.lock", path)
}
