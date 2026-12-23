// Package pythoninstalled reads the Python distributions installed in an
// image's standard site directories (D178): each `<name>.dist-info/METADATA`,
// each `<name>.egg-info/PKG-INFO`, each single-file `<name>.egg-info` and each
// egg directory's `<name>-<version>-py<X.Y>.egg/EGG-INFO/PKG-INFO` directly
// under a `site-packages` or `dist-packages` directory of a fixed
// interpreter prefix. Only the core-metadata Name and Version headers are
// read; nothing is imported or executed.
//
// Since D180 the image scan reads the same metadata in or beneath a site
// directory anywhere in the image (IsMetadataAnywhere, CatalogAnywhere): a
// virtual environment, a user site, a copy a package carries inside itself.
// The fixed prefixes below remain as the directories the pass has always
// read, and IsMetadata as the stricter rule D178 wrote for them.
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

// interpreterDir is the directory CPython 3 names its library after:
// python3, or python3.N, or python3.Nt for a free-threaded build (PEP 703:
// `lib/python3.13t/site-packages`). Written once, for both rules below. The
// `t` was not admitted, and a distribution installed for a free-threaded
// interpreter was read by neither rule: aiohttp's 17 findings under
// python3.13 were none under python3.13t, exit 0 (Codex review 2026-12-14,
// R1). The path separator that follows in each rule anchors it: a directory
// named python3.13tools is not one.
const interpreterDir = `python3(\.[0-9]+t?)?`

// siteDir matches a site directory: a prefix, then python3 or python3.N,
// then site-packages or dist-packages. Python 2 is not admitted: its
// distributions predate the metadata this reads, and no OSV PyPI range
// distinguishes the two.
var siteDir = regexp.MustCompile(`^usr/(local/)?lib(64)?/` + interpreterDir + `/(site|dist)-packages$`)

// anySite matches a path that lies in or beneath a site directory anywhere
// in the image (D180): some python3 or python3.N directory's site-packages
// or dist-packages, then anything. The interpreter directory is still
// required, so Python 2 stays out as it does in siteDir, and a directory
// merely named site-packages is not one.
var anySite = regexp.MustCompile(`(^|/)` + interpreterDir + `/(site|dist)-packages(/|$)`)

// IsMetadataAnywhere is IsMetadata without the fixed prefixes and without
// "directly": a distribution's core-metadata file in or beneath a site
// directory anywhere -- a virtual environment (/opt/venv, /app/.venv, a
// user site under /home), and a copy a package carries inside itself
// (ray's thirdparty_files, setuptools/_vendor). It is true of every name
// IsMetadata is true of.
func IsMetadataAnywhere(name string) bool {
	return anySite.MatchString(containerOf(name))
}

// containerOf is the directory a metadata file's distribution is installed
// in -- the directory holding the .dist-info, .egg-info or .egg -- or ""
// when name is not a metadata file by its shape.
//
// An egg is a directory only when setuptools unpacked it (a package with a
// compiled extension, or one marked not zip-safe); its name may end in a
// platform (`-py3.9-linux-x86_64.egg`), so the suffix alone is the test, as
// it is for the other two. A zipped .egg is a file: its metadata is an entry
// inside it, and it is not read.
func containerOf(name string) string {
	dir, base := path.Split(name)
	dir = strings.TrimSuffix(dir, "/")
	switch {
	case base == "METADATA" && strings.HasSuffix(dir, ".dist-info"):
		return path.Dir(dir)
	case base == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info"):
		return path.Dir(dir)
	case base == "PKG-INFO" && path.Base(dir) == "EGG-INFO" && strings.HasSuffix(path.Dir(dir), ".egg"):
		return path.Dir(path.Dir(dir))
	case strings.HasSuffix(base, ".egg-info") && dir != "":
		return dir
	}
	return ""
}

// IsMetadata reports whether name is a distribution's core-metadata file
// directly in a site directory: <site>/<x>.dist-info/METADATA,
// <site>/<x>.egg-info/PKG-INFO, the single file <site>/<x>.egg-info, or
// <site>/<x>.egg/EGG-INFO/PKG-INFO. The shapes are containerOf's, so this
// rule and the anywhere rule admit the same ones.
func IsMetadata(name string) bool {
	return siteDir.MatchString(containerOf(name))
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
	return catalog(files, IsMetadata)
}

// CatalogAnywhere is Catalog for the files IsMetadataAnywhere admits. Two
// metadata files for one name and version are one package only when they
// sit in the same directory; the same distribution in two environments, or
// at the top of a site directory and again inside a package that carries
// its own copy, is two packages, each at its own path (D180 rule 1).
func CatalogAnywhere(files map[string][]byte) ([]pkgmeta.Package, cyclonedx.Stats) {
	return catalog(files, IsMetadataAnywhere)
}

func catalog(files map[string][]byte, admit func(string) bool) ([]pkgmeta.Package, cyclonedx.Stats) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if admit(p) {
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
		site := containerOf(p)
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
