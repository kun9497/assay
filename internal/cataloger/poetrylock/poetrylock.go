// Package poetrylock turns a poetry.lock file into the normalized package
// inventory, using nothing but the standard library.
//
// poetry.lock is TOML, and this repository takes no TOML dependency
// (CLAUDE.md: "no third-party dependencies yet" — adding one is a real
// decision this task does not get to make). A permissive, tolerant reader
// is not a safer substitute for a real TOML library either: the subset
// poetry.lock actually uses is small and rigid — a sequence of [[package]]
// tables, each carrying quoted single-line name/version strings — but a
// parser that "does its best" on the parts it does not fully understand
// (nested tables, multi-line arrays, escaped strings) can attribute a value
// to the wrong package or the wrong field without any error at all. The
// failure mode of guessing at TOML is not a crash, it is a WRONG VERSION,
// and a wrong version that happens to fall outside the vulnerable range is
// a silent false negative — the exact failure class D9 exists to prevent.
// So this reader recognizes only the line shapes poetry.lock is defined to
// produce for the two fields it reads (a bare header line, or `key =
// "single-line value"`) and either ignores or counts anything else — see
// Parse and finalize for exactly which.
//
// Lines come from tomlblock.Lines, which removes comments outside strings
// and leaves out every line inside a multi-line string (`"""..."""`) or a
// multi-line array, so a continuation line that happens to read
// `name = "..."` or to start with `[` is never taken for this file's own
// structure. This paragraph used to accept that hazard as one Poetry never
// produces; the comment after a header that QA E3 found is one Poetry's TOML
// reader accepts, and reading the file as TOML reads it was the fix for both.
// A `name` or `version` written as a multi-line string still yields no field,
// and the block is counted, not guessed at.
package poetrylock

import (
	"fmt"
	"os"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/tomlblock"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// pending accumulates the two fields this parser reads from one [[package]]
// table. Both must be present for the block to be usable: a name with no
// version cannot be placed in a comparer's range, and a version with no name
// cannot be turned into a purl or matched against anything.
type pending struct {
	name    string
	version string
	// sourceType is [package.source]'s `type`, read because a git, url,
	// file or directory source's version is the one that tree declares,
	// not a PyPI release. legacy, supplemental, explicit and any other
	// type poetry writes for a named package index stay registry releases.
	sourceType string
}

// Skipped is one [[package]] block this parser saw and declined to catalog,
// with why - the shape pnpmlock and yarnlock return, so dirscan can name it.
type Skipped struct {
	Name   string
	Reason string
}

// nonRegistrySource reports whether a [package.source] type names something
// other than a package index.
func nonRegistrySource(typ string) bool {
	switch typ {
	case "git", "url", "file", "directory":
		return true
	}
	return false
}

// section is which table the lines being read belong to.
type section int

const (
	sectionNone     section = iota // preamble, [metadata], or a closed block
	sectionPackage                 // the [[package]] table's own keys
	sectionSource                  // its [package.source] sub-table
	sectionSubOther                // any other [package.*] sub-table
	sectionMetadata                // the [metadata] table
)

func (p pending) complete() bool {
	// Blanks alone are no name and no version: neither is a PyPI one.
	return strings.TrimSpace(p.name) != "" && strings.TrimSpace(p.version) != ""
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
		cur     pending
		// havePkg is whether a [[package]] is waiting to be finalized. It
		// outlives sect: [package.source] sits after the package's own keys
		// and before the next [[package]], so the block cannot be judged
		// until then.
		havePkg   bool
		sect      section
		sawHeader bool
		// sawMetadata and sawLockVersion are what Poetry writes into every
		// lock: a [metadata] table with a lock-version key. They are held
		// only for a lock with no [[package]], where nothing else says the
		// file is whole.
		sawMetadata    bool
		sawLockVersion bool
	)

	// finalize closes out the block currently being accumulated in cur.
	// Every call increments exactly one of Cataloged/SkippedNoVersion,
	// alongside Components — so nothing this parser saw a [[package]]
	// header for can end up outside the Components == Cataloged + skips
	// invariant every cataloger in this repo holds.
	finalize := func() {
		stats.Components++
		if nonRegistrySource(cur.sourceType) {
			// A git/url/file/directory dependency is a real one whose
			// version is that tree's own, not a PyPI release - a false
			// positive and a false negative both ride on reading it.
			// Counted and named, as pipfilelock counts its git/path entries
			// and gemlock its GIT/PATH sections. Counting the local types too
			// is safe here, unlike uv.lock: poetry.lock never lists the
			// project itself.
			stats.SkippedNoVersion++
			skipped = append(skipped, Skipped{
				Name:   cur.name,
				Reason: "resolves to a " + cur.sourceType + " source; its version is not a PyPI release",
			})
			return
		}
		if !cur.complete() {
			// Seen but unusable, and counted rather than dropped: a block
			// silently discarded here is indistinguishable from one that
			// never existed (the argument cyclonedx.go:37-41 makes for
			// nested SBOM components). cyclonedx.Stats has no dedicated
			// "missing name" bucket, so a block missing either field — name,
			// version, or both — is routed through SkippedNoVersion, the
			// same way gomod.go routes both "no path" and "no version"
			// requirements through its own single SkippedNoVersion counter.
			stats.SkippedNoVersion++
			return
		}
		stats.Cataloged++
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      cur.name,
			Version:   cur.version,
			Type:      "pypi",
			Ecosystem: "PyPI",
			// Plain concatenation, the same as gomod.go:96, gobinary.go:60
			// and npmlock: PEP 503 normalization happens once, at match
			// time (pkgmeta.NormalizeName, purl.go:109-128), not here —
			// duplicating that rule in every cataloger is how it drifts out
			// of sync with the one definition the store and matcher both
			// use.
			PURL:      "pkg:pypi/" + cur.name + "@" + cur.version,
			Locations: []pkgmeta.Location{{Path: path}},
		})
	}

	// tomlblock.Lines, not a bufio.Scanner over the raw text: it removes a
	// comment after a header or a value without touching a '#' inside a
	// string, and leaves out the lines inside a multi-line string or array.
	// Comparing raw lines with "[[package]]" took `[[package]] # locked`
	// for some other table, and the package under it was finalized as
	// nobody's - requests 2.20.0 gone from the inventory, nothing incomplete
	// (QA E3). It also lifts the 64 KiB line limit the Scanner had.
	lines, err := tomlblock.Lines(data)
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, fmt.Errorf("read %s: %w", path, err)
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "[") {
			key, array, ok := tomlblock.Header(line)
			if !ok {
				return nil, cyclonedx.Stats{}, nil, fmt.Errorf("read %s: table header %q is not one this reader can name", path, line)
			}
			switch {
			case array && key == "package":
				// A new package table starts. Whatever was pending from the
				// previous one is now complete, however that turned out —
				// finalize it before resetting cur, or its fields would
				// leak into the block about to start.
				if havePkg {
					finalize()
				}
				cur = pending{}
				havePkg, sect = true, sectionPackage
				sawHeader = true
			case havePkg && !array && key == "package.source":
				sect = sectionSource
			case !array && key == "metadata":
				if havePkg {
					finalize()
				}
				havePkg, sect = false, sectionMetadata
				sawMetadata = true
			case havePkg && strings.HasPrefix(key, "package."):
				// [package.dependencies], [package.extras] and the like:
				// still this package's tables, so the block stays pending
				// for a [package.source] that may follow, but their keys
				// are not the package's. Their own "name"/"version" keys
				// belong to THAT table, and attributing one to the package
				// would silently overwrite a correct version with an
				// unrelated one.
				sect = sectionSubOther
			default:
				// [metadata], or anything else that is not this package's:
				// the block ends here.
				if havePkg {
					finalize()
				}
				havePkg, sect = false, sectionNone
			}
			continue
		}

		if sect == sectionMetadata {
			if k, _, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "lock-version" {
				sawLockVersion = true
			}
			continue
		}
		if sect != sectionPackage && sect != sectionSource {
			// Content of some table this parser does not read — [metadata],
			// or a sub-table such as [package.dependencies].
			continue
		}

		key, value, ok := parseQuotedAssignment(line)
		if !ok {
			// An unrecognized line inside a [[package]] block: a non-string
			// value (optional = false), a nested array, anything this
			// parser does not read. Ignored rather than rejected — this
			// parser only ever reads name and version, and everything else
			// in a [[package]] block is exactly this: content it
			// intentionally does not understand.
			continue
		}
		if sect == sectionSource {
			// Only `type` is read here. [package.source] carries url,
			// reference and resolved_reference too, none of them the
			// package's name or version.
			if key == "type" {
				cur.sourceType = value
			}
			continue
		}
		switch key {
		case "name":
			cur.name = value
		case "version":
			cur.version = value
		}
	}
	if havePkg {
		// EOF with a block open — the last [[package]] in the file, which
		// closes at end-of-file rather than at another header.
		finalize()
	}

	if !sawHeader {
		// Zero [[package]] blocks is "an empty lockfile" in one spelling
		// only: Poetry always sets the package array, and writes it as
		// `package = []` above [metadata] when there is nothing to lock
		// (poetry/packages/locker.py, `lock["package"] = AoT(...)`, read
		// 2026-12-14). That file had been refused, exit 2 for a project
		// with no dependency (Codex review of db37d0c3, N-META-5). A file
		// with no [[package]] header and no such array is not a
		// poetry.lock, and returning it as "no packages" would report a
		// clean scan for a file this parser never actually understood.
		//
		// The array is compared with TOML's whitespace (space and tab)
		// taken out, so `package = [\t]` names the same empty array as
		// `package = []`; only spaces had been, and the tab spelling was
		// refused (review after db37d0c3).
		top, err := tomlblock.TopLevel(data)
		if err != nil {
			return nil, cyclonedx.Stats{}, nil, fmt.Errorf("read %s: %w", path, err)
		}
		if v, ok := top["package"]; !ok || strings.NewReplacer(" ", "", "\t", "").Replace(v) != "[]" {
			return nil, cyclonedx.Stats{}, nil, fmt.Errorf("%s: no [[package]] blocks found", path)
		}
		// And the empty array alone is not the empty lock. Poetry writes
		// the package array FIRST and the [metadata] table, holding
		// lock-version, python-versions and content-hash, after it
		// (Locker._compute_lock_data); reading a lock, it refuses one with
		// no metadata entry or no lock-version in it (Locker._get_lock_data,
		// poetry/packages/locker.py, read 2026-12-15). A file of
		// `package = []` alone is what a lock cut off after its first line
		// looks like, and had been read as a project with no dependency.
		if !sawMetadata || !sawLockVersion {
			return nil, cyclonedx.Stats{}, nil, fmt.Errorf("%s: an empty package array with no [metadata] lock-version; Poetry writes both, so this lock is not whole", path)
		}
	}

	return pkgs, stats, skipped, nil
}

// parseQuotedAssignment recognizes the one line shape this parser reads a
// value from: key = "value", a single-line quoted string with nothing else
// on the line. poetry.lock never spans a name or version across multiple
// lines or uses TOML's other string forms (literal '...', multi-line
// """...""") for either field, so this is the entire grammar this parser
// needs — not a general TOML value parser, and deliberately so: anything
// outside this shape is left to the "unrecognized line" fallback in Parse
// rather than guessed at.
func parseQuotedAssignment(line string) (key, value string, ok bool) {
	eq := strings.IndexByte(line, '=')
	if eq < 0 {
		return "", "", false
	}
	key = strings.TrimSpace(line[:eq])
	rest := strings.TrimSpace(line[eq+1:])
	if len(rest) < 2 || rest[0] != '"' {
		return "", "", false
	}
	end := strings.IndexByte(rest[1:], '"')
	if end < 0 {
		return "", "", false
	}
	return key, rest[1 : 1+end], true
}
