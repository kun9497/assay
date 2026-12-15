package jar

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// levelKeys is each named unit as its levels, quoted one by one so a level
// that holds the separator cannot read as two, with the reason.
func levelKeys(us []Unidentified) []string {
	out := []string{}
	for _, u := range us {
		q := []string{}
		for _, l := range u.EntryPath {
			q = append(q, "<"+l+">")
		}
		k := strings.Join(q, "") + ": " + u.Reason
		if u.EntryPath == nil {
			k = "nil: " + u.Reason
		}
		if strings.Join(u.EntryPath, jarLocationSeparator) != u.Entry {
			k += " (entry " + u.Entry + " is not the levels joined)"
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Every unit carries its nesting levels, one element per level and each the
// name as stored, in both readers: the archive itself carries none, and an
// entry whose own name holds the separator is one level, not two (R5).
func TestUnidentified_EntryPathIsOneElementPerLevel(t *testing.T) {
	nameless := rawZip(t, class("a/B.class", 10))
	a := rawZip(t, rawEntry{name: "b.jar", body: nameless, stored: true})
	inner := rawZip(t, pom("org.inner", "lib", "1.0"))
	deep := rawZip(t, rawEntry{name: "lib/inner.jar", body: inner, stored: true}, pom("org.mid", "mid", "2.0"))
	deeper := rawZip(t, rawEntry{name: "lib/deep.jar", body: deep, stored: true}, pom("org.x", "deeper", "1"))
	deepest := rawZip(t, rawEntry{name: "lib/deeper.jar", body: deeper, stored: true}, pom("org.x", "deepest", "1"))
	tooDeep := rawZip(t, rawEntry{name: "lib/deepest.jar", body: deepest, stored: true}, pom("org.x", "top", "1"))
	half := rawZip(t, rawEntry{name: "META-INF/maven/g/a/pom.properties", body: []byte("groupId=g\nartifactId=a\n")})
	for name, tc := range map[string]struct {
		data []byte
		want []string
	}{
		"the archive itself": {nameless, []string{"nil: no-pom-properties"}},
		"a name with the separator, and the nesting it reads like": {
			rawZip(t, rawEntry{name: "a.jar!b.jar", body: nameless, stored: true}, rawEntry{name: "a.jar", body: a, stored: true}, pom("org.example", "app", "1")),
			[]string{"<a.jar!b.jar>: no-pom-properties", "<a.jar>: no-pom-properties", "<a.jar><b.jar>: no-pom-properties"},
		},
		"past the depth": {tooDeep, []string{"<lib/deepest.jar><lib/deeper.jar><lib/deep.jar><lib/inner.jar>: nested-archive-too-deep"}},
		"a nested no zip": {
			rawZip(t, rawEntry{name: "x!y.jar", body: []byte("not a zip"), stored: true}, pom("org.example", "app", "1")),
			[]string{"<x!y.jar>: nested-archive-unreadable"},
		},
		"a pom.properties in a nested archive": {
			rawZip(t, rawEntry{name: "lib/half.jar", body: half, stored: true}, pom("org.example", "app", "1")),
			[]string{"<lib/half.jar><META-INF/maven/g/a/pom.properties>: pom-properties-incomplete"},
		},
	} {
		got, path := bothIn(t, name, t.TempDir(), tc.data)
		if keys := levelKeys(got.Unidentified); !reflect.DeepEqual(keys, tc.want) {
			t.Errorf("%s: stream levels %v, want %v", name, keys, tc.want)
		}
		_, _, unid, err := ParseNamed(path)
		if err != nil {
			t.Fatal(err)
		}
		if keys := levelKeys(unid); !reflect.DeepEqual(keys, tc.want) {
			t.Errorf("%s: Parse levels %v, want %v", name, keys, tc.want)
		}
	}
}

// pkgLevels is each package as name, version, path and its location's levels
// quoted one by one, in the order the reader returned them.
func pkgLevels(r StreamResult, path string) []string {
	out := []string{}
	for _, p := range r.Packages {
		l := p.Locations[0]
		k := p.Name + " " + strings.TrimPrefix(l.Path, path)
		if l.EntryPath == nil {
			k += " nil"
		}
		for _, e := range l.EntryPath {
			k += " <" + e + ">"
		}
		out = append(out, k)
	}
	return out
}

// An identified package carries its nesting levels on its location, from the
// same list an unidentified unit is named by, in both readers (both checks
// the stream reader against Parse). Its joined path is unchanged, so the
// entry named "a.jar!b.jar" and b.jar inside a.jar share a path and differ
// in levels; their order is the levels', whichever order the archive stored
// them in.
func TestPackages_LocationCarriesItsLevels(t *testing.T) {
	lib := rawZip(t, pom("org.lib", "lib", "1.0"))
	a := rawZip(t, rawEntry{name: "b.jar", body: lib, stored: true})
	want := []string{
		"org.example:app  nil",
		// Level by level: "a.jar" sorts before "a.jar!b.jar".
		"org.lib:lib !a.jar!b.jar <a.jar> <b.jar>",
		"org.lib:lib !a.jar!b.jar <a.jar!b.jar>",
	}
	for name, entries := range map[string][]rawEntry{
		"the name first": {
			{name: "a.jar!b.jar", body: lib, stored: true}, {name: "a.jar", body: a, stored: true}, pom("org.example", "app", "1"),
		},
		"the nesting first": {
			{name: "a.jar", body: a, stored: true}, {name: "a.jar!b.jar", body: lib, stored: true}, pom("org.example", "app", "1"),
		},
	} {
		got, path := bothIn(t, name, t.TempDir(), rawZip(t, entries...))
		if keys := pkgLevels(got, path); !reflect.DeepEqual(keys, want) {
			t.Errorf("%s: packages %v, want %v", name, keys, want)
		}
	}
}
