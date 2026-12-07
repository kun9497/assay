// Package pythoninstalled reads the Python distributions installed in an
// image's standard site directories (D178): each `<name>.dist-info/METADATA`,
// each `<name>.egg-info/PKG-INFO` and each single-file `<name>.egg-info`
// directly under a `site-packages` or `dist-packages` directory of a fixed
// interpreter prefix. Only the core-metadata Name and Version headers are
// read; nothing is imported or executed.
//
// The roots are fixed, like npminstalled.Roots (D160): where an interpreter
// installs into by default on the distros and the official python images.
// A virtual environment elsewhere (/opt/venv, /app/.venv) is not read, and
// the scope record says so.
package pythoninstalled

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

// Prefixes are the directories under which a site directory is looked for:
// the system interpreter's (usr/lib, Debian's usr/lib/python3 included),
// the RPM distros' 64-bit one, and the one `pip install` and the official
// python images use (usr/local/lib).
var Prefixes = []string{"usr/lib", "usr/lib64", "usr/local/lib", "usr/local/lib64"}

// Roots spells the site directories for the scope record and the stderr
// note: what Prefixes and siteDir admit, in the form a reader recognises.
var Roots = []string{
	"usr/lib/python3*/site-packages", "usr/lib/python3*/dist-packages",
	"usr/lib64/python3*/site-packages",
	"usr/local/lib/python3*/site-packages", "usr/local/lib/python3*/dist-packages",
	"usr/local/lib64/python3*/site-packages",
}

// siteDir matches a site directory: a prefix, then python3 or python3.N,
// then site-packages or dist-packages. Python 2 is not admitted: its
// distributions predate the metadata this reads, and no OSV PyPI range
// distinguishes the two.
var siteDir = regexp.MustCompile(`^usr/(local/)?lib(64)?/python3(\.[0-9]+)?/(site|dist)-packages$`)

// IsMetadata reports whether name is a distribution's core-metadata file
// directly in a site directory: <site>/<x>.dist-info/METADATA,
// <site>/<x>.egg-info/PKG-INFO, or the single file <site>/<x>.egg-info.
func IsMetadata(name string) bool {
	dir, base := path.Split(name)
	dir = strings.TrimSuffix(dir, "/")
	switch {
	case base == "METADATA" && strings.HasSuffix(dir, ".dist-info"):
		return siteDir.MatchString(path.Dir(dir))
	case base == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info"):
		return siteDir.MatchString(path.Dir(dir))
	case strings.HasSuffix(base, ".egg-info"):
		return siteDir.MatchString(dir)
	}
	return false
}

// headers reads the Name and Version core-metadata fields (RFC 822 style
// headers ending at the first blank line). A field given twice keeps its
// first value, as importlib.metadata does.
func headers(b []byte) (name, version string) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // a continuation line of a multi-line field
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "name":
			if name == "" {
				name = v
			}
		case "version":
			if version == "" {
				version = v
			}
		}
	}
	return name, version
}

// Catalog turns the metadata files (path -> bytes, every path IsMetadata)
// into PyPI packages, each located at its metadata file, in path order. A
// file with no Name or no Version is counted in SkippedNoVersion (D36): a
// distribution whose version is unknown, not one silently dropped. Two
// metadata files for one name and version in one site directory (a
// dist-info beside a stale egg-info) are one package with both locations.
func Catalog(files map[string][]byte) ([]pkgmeta.Package, cyclonedx.Stats) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if IsMetadata(p) {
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
		name, version := headers(files[p])
		if name == "" || version == "" {
			stats.SkippedNoVersion++
			continue
		}
		site := siteOf(p)
		key := site + "\x00" + pkgmeta.NormalizeName("PyPI", name) + "\x00" + version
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
			Type:      "pypi",
			Ecosystem: "PyPI",
			PURL:      "pkg:pypi/" + strings.ToLower(name) + "@" + version,
			Locations: []pkgmeta.Location{{Path: p}},
		})
	}
	return pkgs, stats
}

// siteOf is the site directory a metadata path IsMetadata admitted sits in.
func siteOf(p string) string {
	d := path.Dir(p)
	if siteDir.MatchString(d) {
		return d // the single-file egg-info
	}
	return path.Dir(d)
}
