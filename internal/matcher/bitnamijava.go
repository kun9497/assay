package matcher

import "regexp"

// bitnamiJavaComponents are Bitnami's builds of OpenJDK: the only component
// names whose advisories number one Java major two ways (measured
// 2026-12-24 on the published database: 249 records each).
var bitnamiJavaComponents = map[string]bool{"java": true, "java-min": true, "jre": true}

// oldJavaNumbering matches a version in Java's numbering before Java 9,
// 1.<major>.<update>, with whatever follows the update. The major is 1 to
// 8: Java 9 dropped the leading "1." (JEP 223), so 1.10.2 is no Java 10 and
// is left as it is written.
var oldJavaNumbering = regexp.MustCompile(`^1\.([1-8])\.([0-9]+)(.*)$`)

// bitnamiJavaVersion reads a Bitnami Java component's version in Java's old
// numbering as the same release in the new one: 1.8.432-7-1, which is 8u432,
// is 8.0.432-7-1 (D99 revised 2026-12-24). The matcher judges such a
// component in the new numbering first and in its own when that reading
// finds nothing.
//
// Bitnami versions its Java 8 component the old way, and most of its
// records write Java 8 the new way with the old numbering's own range cut
// out: [0,1.8.0) and then [1.9.0,8.0.511), or [8.0.0,8.0.261) behind an
// empty [1.8.0,1.8.0). The installed 1.8.432 is in none of those windows, so
// a Java 8 image was clean of every such CVE with its package counted as
// evaluated. The same holds one major down: those records write Java 7 as
// 7.0.N, and read as itself 1.7.80 is found below the cut and told to
// upgrade to 1.8.0, which is no fix.
//
// The component's own numbering is still read, second, because the feed
// writes some records in it: BIT-java-2026-114820 states [1.8.0,
// 1.8.513-9-0), builds of the component itself. Read in the new numbering
// alone, 8.0.432 is in none of that record's windows.
//
// By component name, because the data cannot say it: a record that closes
// one window at 1.8.0 and opens the next at 8.0.0 has the shape of any
// project fixed on a 1.x and an 8.x line, where 1.8.3 is a version of its
// own. For such a component nothing changes.
func bitnamiJavaVersion(ecosystem, name, v string) (string, bool) {
	if ecosystem != "Bitnami" || !bitnamiJavaComponents[name] {
		return "", false
	}
	m := oldJavaNumbering.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	return m[1] + ".0." + m[2] + m[3], true
}
