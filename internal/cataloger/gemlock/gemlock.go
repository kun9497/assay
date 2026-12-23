// Package gemlock turns a Gemfile.lock file into the normalized package
// inventory the matcher consumes.
//
// Gemfile.lock is bundler's own text format - not TOML, JSON or YAML - so
// this reads it as lines rather than reusing tomlblock or a generic decoder.
// The shape that matters is narrow: the GEM section's "specs:" block lists
// one resolved gem per line at exactly 4 spaces of indent, "name (version)",
// followed by that gem's own dependency constraints at 6 spaces. Those
// 6-space lines are not packages - they are what the 4-space entry above
// them depends on, still expressed as a version constraint rather than a
// resolved version - and are skipped rather than parsed.
package gemlock

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Parse reads the Gemfile.lock at path and returns the packages it resolves.
// path is what every returned Package's single Location names and what any
// returned error names, the same as the other per-file catalogers.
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
	var (
		pkgs    []pkgmeta.Package
		stats   cyclonedx.Stats
		section string // the current unindented header: "GEM", "GIT", "PATH", ...
		inSpecs bool   // whether "  specs:" has been seen since the last header
		// sawSource is whether any source section's header was read.
		sawSource bool
		// conflict is the first line that holds a merge conflict marker.
		conflict error
	)

	// Split in memory rather than through bufio.Scanner: a Scanner stops at
	// its first line over 64 KiB, which drops every spec after it while Parse
	// reports success (QA 2026-10-30). The whole file is already held. A
	// trailing CR is removed, as ScanLines removes it.
	n := 0
	for raw := range bytes.Lines(data) {
		n++
		line := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if conflict == nil && conflictMarker(line) {
			// A marker is an unindented line: taken for a section, it ended
			// the specs before it, and every gem below was neither cataloged
			// nor counted (62 findings became 0, exit 0). The file is unread,
			// never the part of it above the line (D200).
			conflict = fmt.Errorf("parse %s: line %d: %.60q is a merge conflict marker; Bundler refuses a lockfile that holds one, and it is not read", path, n, strings.TrimSpace(line))
		}

		indent := leadingSpaces(line)
		if indent == 0 {
			// An unindented line ends whatever section came before it and
			// starts a new one. PLATFORMS, DEPENDENCIES and BUNDLED WITH all
			// arrive this way and carry no specs: block of their own, so
			// inSpecs simply never turns true again while one of them is
			// current.
			section = strings.TrimSpace(line)
			inSpecs = false
			if sourceSections[section] {
				sawSource = true
			}
			continue
		}

		if indent == 2 && strings.TrimSpace(line) == "specs:" {
			inSpecs = true
			continue
		}

		if indent != 4 || !inSpecs {
			// Everything else at this depth - "remote:"/"revision:" at 2
			// spaces, a spec's own dependency constraints at 6 - names no
			// package of its own. The 6-space case is the one that matters:
			// it is a version CONSTRAINT ("= 7.0.4", "~> 2.0"), not a
			// resolved version, and treating it as a package would count the
			// same gem twice under two different "versions".
			continue
		}

		name, version, locked, ok := specLine(line)
		if !ok {
			// Indented correctly but not "name (version)" - malformed rather
			// than absent. Counted, not dropped: a spec line that vanishes
			// here is indistinguishable from one that was never in the file,
			// which breaks the Components == Cataloged + skips invariant.
			stats.Components++
			stats.SkippedNoVersion++
			continue
		}

		stats.Components++

		if section != "GEM" {
			// GIT and PATH specs resolve a real gem too, but not from
			// rubygems.org - the source is a fork or a local checkout, and a
			// fork's version number carries no promise that it matches the
			// upstream advisory data this scan compares against. Same
			// treatment as Pipfile's VCS entries (D26's argument, applied
			// here).
			stats.SkippedNoVersion++
			continue
		}

		stats.Cataloged++
		pkgs = append(pkgs, pkgmeta.Package{
			Name:    name,
			Version: version,
			Type:    "gem",
			// Plain concatenation, as pipfilelock and poetrylock do:
			// normalization happens once, at match time
			// (pkgmeta.NormalizeName), not duplicated here.
			Ecosystem: "RubyGems",
			// The lockfile's own spelling, platform included, which is
			// what syft writes too: a VEX statement written against a
			// syft SBOM names this purl (D121's reason for OS packages).
			PURL:      "pkg:gem/" + name + "@" + locked,
			Locations: []pkgmeta.Location{{Path: path}},
		})
	}

	if !sawSource {
		// Bundler writes a source section for every source the Gemfile
		// has, and for the default rubygems source when it names none, so
		// a lockfile of a Gemfile with no gem still opens with "GEM" and an
		// empty "specs:" (bundler/lockfile_generator.rb, add_sources, and
		// SourceList#lock_sources, read 2026-12-14). A file without one --
		// empty, PLATFORMS and DEPENDENCIES alone, or text that is not a
		// Gemfile.lock -- had been read as a project with no gem, a clean
		// scan (Codex review of db37d0c3, N-META-2).
		return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: no GEM, GIT, PATH or PLUGIN SOURCE section; not a Gemfile.lock", path)
	}
	if conflict != nil {
		return nil, cyclonedx.Stats{}, conflict
	}
	return pkgs, stats, nil
}

// sourceSections are the unindented headers bundler writes a source under.
var sourceSections = map[string]bool{"GEM": true, "GIT": true, "PATH": true, "PLUGIN SOURCE": true}

// conflictMarker reports whether a line holds one of the four markers git
// leaves in a file it could not merge. It is Bundler's own test, and the one
// thing its parser refuses a lockfile for: lib/bundler/lockfile_parser.rb
// raises "contains merge conflicts" when the file matches
// /<<<<<<<|=======|>>>>>>>|\|\|\|\|\|\|\|/ anywhere, read on 2026-12-23 in
// rubygems/rubygems at bundler-v1.17.3, bundler-v2.2.33, v4.0.0, v4.1.0 and
// the default branch.
//
// No other unindented line is refused. That parser ends the section at any
// line that does not begin with white space and reads on, so a section it
// does not know is passed over, and so it is here. An earlier form of this
// rule refused every unindented line outside a list of the sections Bundler
// writes; the list was short by the three that Bundler 4.1 added (OVERRIDES,
// CONTENT ADDRESSES, RUBY ABIS), and the next section Bundler adds would
// have made every lockfile it writes unread until this list caught up.
func conflictMarker(line string) bool {
	for _, c := range "<=>|" {
		if strings.Contains(line, strings.Repeat(string(c), 7)) {
			return true
		}
	}
	return false
}

// leadingSpaces counts the space characters at the start of line. Gemfile.lock
// is bundler's own output and is always space-indented, never tabs.
func leadingSpaces(line string) int {
	n := 0
	for _, r := range line {
		if r != ' ' {
			break
		}
		n++
	}
	return n
}

// specLine parses a "specs:" entry already known to sit at exactly 4 spaces
// of indent: "name (version)", optionally with the platform bundler appends
// for a native gem ("nokogiri (1.13.8-x86_64-linux)"). It returns the
// version alone and, as locked, the text between the parentheses.
//
// The platform is not part of the version (audit A6, D155). Bundler's own
// grammar (lockfile_parser.rb, NAME_VERSION) reads the version up to the
// first hyphen and the platform after it, and RubyGems rewrites any hyphen in
// a real version to ".pre.", so a lockfile version never holds one. Kept in
// the version, the platform read as a prerelease ("1.13.8.pre.arm64.pre.darwin",
// below 1.13.8) or, with x86_64's underscore, as no version at all.
func specLine(line string) (name, version, locked string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasSuffix(trimmed, ")") {
		return "", "", "", false
	}
	open := strings.LastIndex(trimmed, " (")
	if open < 0 {
		return "", "", "", false
	}
	name = trimmed[:open]
	locked = trimmed[open+2 : len(trimmed)-1]
	version, _, _ = strings.Cut(locked, "-")
	if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
		return "", "", "", false
	}
	return name, version, locked, true
}
