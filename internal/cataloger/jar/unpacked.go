package jar

import (
	"io"
	"strings"
)

// IsUnpackedPom reports whether name, a file's path in an image, is the
// Maven identity of an application that lies there unpacked:
// META-INF/maven/<groupId>/<artifactId>/pom.properties, at the image's root
// or beneath any directory. A servlet container unpacks a WAR that way, and
// the Paketo buildpacks a Spring Boot jar. The libraries beside it stay
// archives and were read, so an image looked inventoried while the
// application itself was in no list: geoserver 2.24.0's own critical advisory
// was missed (review of 2026-12-24).
//
// The path is held to the layout Maven writes, one directory for each
// coordinate, where isPomProperties is content with a prefix and a suffix:
// an entry's name begins at its archive's root, and here the root is itself a
// guess. The two directories are not compared with what the file states,
// because an archive's are not either.
func IsUnpackedPom(name string) bool {
	dir, ok := strings.CutSuffix(name, pomPropertiesSuffix)
	if !ok {
		return false
	}
	seg := strings.Split(dir, "/")
	n := len(seg)
	return n >= 4 && seg[n-4] == "META-INF" && seg[n-3] == "maven"
}

// ReadUnpacked reads the pom.properties of an unpacked application, the file
// at path, by the rules an archive's is read by: a package when it states all
// three coordinates, one counted and named skip when it does not or cannot
// be read. Several files under one root are several packages, as several
// entries of one shaded archive are.
//
// What differs is what there is no archive for. The package is located at
// the file, a skip names the file with no entry, and no hash is given: a hash
// of these few lines is not one of the application a VEX statement could be
// scoped to.
func (s *Scan) ReadUnpacked(r io.Reader, path string) StreamResult {
	p := s.newParser(path)
	data, _, err := p.readBounded(r, path, path, true)
	if err != nil {
		return UnreadUnpacked(path, limitDetail(err))
	}
	p.stats.Components++
	p.componentFrom(data, path, nil, nil)
	return StreamResult{Packages: p.pkgs, Stats: p.stats, Unidentified: p.unid}
}

// UnreadUnpacked is what ReadUnpacked gives for a file it cannot read, for a
// caller that knows so without reading it: an image's layer states a file's
// size in front of it, and one over a limit need not be read to learn that
// it is. detail is what PomRefused said, "" for a file that is damaged.
func UnreadUnpacked(path, detail string) StreamResult {
	p := newParser(path)
	p.stats.Components++
	p.skipPom(nil, detail)
	return StreamResult{Stats: p.stats, Unidentified: p.unid}
}
