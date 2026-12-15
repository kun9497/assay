// Package geminstalled reads the Ruby gems installed in an image (D187):
// the specification RubyGems writes for each one, `<name>-<version>.gemspec`
// in a gem home's `specifications` directory or, for the gems Ruby ships
// with, in `specifications/default`. Nothing is evaluated: a gemspec is Ruby
// source, and only the two assignments RubyGems itself generates as string
// literals are read.
package geminstalled

import (
	"bufio"
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// IsSpecification reports whether name (an image path) is an installed
// gem's specification: a .gemspec directly in a directory named
// specifications, or in its default child.
//
// Not a gem's own source gemspec (`gems/<name>-<v>/<name>.gemspec`, which
// says what the author wrote and often computes its version), and not the
// specification cache under a user's home (`.local/share/gem/specs`, what a
// `gem install` downloaded an index of): neither says a gem is installed.
// fluentd's image holds 32 of the cache files beside its 101 specifications.
func IsSpecification(name string) bool {
	if !strings.HasSuffix(name, ".gemspec") || path.Base(name) == ".gemspec" {
		return false
	}
	return gemHome(name) != ""
}

// gemHome is the directory a specification's gem is installed under, the
// parent of its specifications directory, or "" when name is in no such
// directory. A specifications directory at the image's root has home ".".
func gemHome(name string) string {
	d := path.Dir(name)
	if path.Base(d) == "default" {
		d = path.Dir(d)
	}
	if path.Base(d) != "specifications" {
		return ""
	}
	return path.Dir(d)
}

// The two lines Gem::Specification#to_ruby writes first in every
// specification it generates: `s.name = "async".freeze` and
// `s.version = "1.31.0"`. The receiver is whatever the block names it; the
// value is a double-quoted literal with no interpolation and no escape,
// frozen or not (RubyGems before 2.7 did not freeze).
//
// RubyGems up to 1.3 wrote a string as `%q{rails}`, which is as literal: no
// interpolation and, with no brace or backslash inside, nothing to unescape
// (D187 review: every gem of such an image had been a counted skip).
var (
	nameLine    = regexp.MustCompile(`^\s*\w+\.name\s*=\s*(?:"([^"\\#]+)"|%q\{([^{}\\]+)\})(\.freeze)?\s*$`)
	versionLine = regexp.MustCompile(`^\s*\w+\.version\s*=\s*(?:"([^"\\#]+)"|%q\{([^{}\\]+)\})(\.freeze)?\s*$`)
)

// literals returns the name and the version a specification assigns as
// string literals, the first of each. A value written any other way -- a
// constant, a method call, an interpolated string -- is not a literal and
// comes back "": reading it would mean running Ruby, and guessing it would
// put a package in the inventory that may not be the one installed.
func literals(b []byte) (name, version string) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if name == "" {
			if m := nameLine.FindStringSubmatch(line); m != nil {
				name = m[1] + m[2]
				continue
			}
		}
		if version == "" {
			if m := versionLine.FindStringSubmatch(line); m != nil {
				version = m[1] + m[2]
			}
		}
		if name != "" && version != "" {
			break
		}
	}
	return name, version
}

// Catalog turns the specifications (path -> bytes, every path
// IsSpecification) into RubyGems packages, each located at its
// specification, in path order. One whose name or version is not a literal
// is counted in SkippedNoVersion (D36): an installed gem whose version is
// unknown, not one silently dropped. A gem that is in a gem home's
// specifications and again in its default directory at one version (json
// 2.6.3 in ruby:3.2) is one package with both locations; the same gem in two
// gem homes is two (D180 rule 1).
//
// The version is the gem's alone. A native gem's platform is a separate
// assignment (`s.platform = "x86_64-linux"`) and is not read, so nothing has
// to be cut from the version as it is in a Gemfile.lock (D155).
func Catalog(files map[string][]byte) ([]pkgmeta.Package, cyclonedx.Stats) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if IsSpecification(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	var (
		pkgs  []pkgmeta.Package
		stats cyclonedx.Stats
		seen  = map[string]int{}
	)
	for _, p := range paths {
		stats.Components++
		name, version := literals(files[p])
		if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
			// Blanks alone are no name and no version (review after
			// db37d0c3).
			stats.SkippedNoVersion++
			continue
		}
		key := gemHome(p) + "\x00" + name + "\x00" + version
		if i, ok := seen[key]; ok {
			stats.Components--
			pkgs[i].Locations = append(pkgs[i].Locations, pkgmeta.Location{Path: p})
			continue
		}
		stats.Cataloged++
		seen[key] = len(pkgs)
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      name,
			Version:   version,
			Type:      "gem",
			Ecosystem: "RubyGems",
			PURL:      "pkg:gem/" + name + "@" + version,
			Locations: []pkgmeta.Location{{Path: p}},
		})
	}
	return pkgs, stats
}
