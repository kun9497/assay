package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// A record is stored whole and one lookup needs one package's part of it.
// Ubuntu's kernel CVEs hold an entry for every kernel flavour of every
// release, each listing its versions; decoded whole, a lookup of one kernel
// name built 1.9 million entries and 43.6 million version strings to use
// 12,341 of the entries (4.5 GiB for one package, 2026-12-16).

func wideAdvisory(id string, others, versions int) advisory.Advisory {
	a := advisory.Advisory{ID: id, Aliases: []string{"CVE-2031-0001"}, Summary: "a summary",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}
	list := func(tag string) []string {
		vs := make([]string, versions)
		for i := range vs {
			vs[i] = fmt.Sprintf("6.8.0-%d.%d%s", i, i, tag)
		}
		return vs
	}
	for i := 0; i < others; i++ {
		a.Affected = append(a.Affected, advisory.Affected{Ecosystem: "Ubuntu:24.04:LTS", Name: fmt.Sprintf("linux-flavour-%d", i), Versions: list("f")})
		a.Affected = append(a.Affected, advisory.Affected{Ecosystem: fmt.Sprintf("Ubuntu:%d.04:LTS", 10+i%12), Name: "linux", Versions: list("r")})
	}
	// The key's own entries, two of them and not adjacent, to hold order.
	mine := func(fix string) advisory.Affected {
		return advisory.Affected{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux", Versions: list("m"),
			Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: fix}}}}}
	}
	a.Affected = append([]advisory.Affected{mine("6.8.0-31.31")}, a.Affected...)
	a.Affected = append(a.Affected, mine("6.8.0-40.40"))
	return a
}

func openTemp(t *testing.T) *Bolt {
	t.Helper()
	db, err := Create(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// The caller's view: Lookup answers with the key's entries, in their stored
// order, every other field as stored; the record itself stays whole.
func TestLookup_AnswersWithTheKeysOwnEntries(t *testing.T) {
	db := openTemp(t)
	stored := wideAdvisory("UBUNTU-CVE-2031-0001", 40, 30)
	if err := db.Put(stored); err != nil {
		t.Fatal(err)
	}
	got, err := db.Lookup("Ubuntu:24.04:LTS", "linux")
	if err != nil || len(got) != 1 {
		t.Fatalf("Lookup = %d advisories, %v; want the one", len(got), err)
	}
	want := stored
	want.Affected = []advisory.Affected{stored.Affected[0], stored.Affected[len(stored.Affected)-1]}
	if !reflect.DeepEqual(got[0], want) {
		a, _ := json.Marshal(got[0].Affected)
		t.Errorf("Lookup answered %d entries (%.200s...), want the key's two in stored order and every other field as stored", len(got[0].Affected), a)
	}
	// Another name of the record reaches its own entry and not this one's.
	other, err := db.Lookup("Ubuntu:24.04:LTS", "linux-flavour-7")
	if err != nil || len(other) != 1 || len(other[0].Affected) != 1 || other[0].Affected[0].Name != "linux-flavour-7" {
		t.Errorf("Lookup(linux-flavour-7) = %+v, %v; want its one entry", other, err)
	}
	whole, ok, err := db.Advisory(stored.ID)
	if err != nil || !ok || len(whole.Affected) != len(stored.Affected) {
		t.Errorf("Advisory() holds %d entries, %v, %v; the record is stored whole (%d)", len(whole.Affected), ok, err, len(stored.Affected))
	}
}

// What the change is for: the entries of other packages are not built. The
// count is of allocations, which is exact where a byte count is not: decoded
// whole, this record costs one allocation per listed version (2,430 here)
// and more; kept to its key, a few per entry split off.
func TestLookup_DoesNotBuildOtherPackagesEntries(t *testing.T) {
	db := openTemp(t)
	const others, versions = 40, 30
	if err := db.Put(wideAdvisory("UBUNTU-CVE-2031-0002", others, versions)); err != nil {
		t.Fatal(err)
	}
	entries := 2*others + 2
	allocs := testing.AllocsPerRun(5, func() {
		if _, err := db.Lookup("Ubuntu:24.04:LTS", "linux"); err != nil {
			t.Fatal(err)
		}
	})
	if limit := float64(entries*4 + 2*versions + 200); allocs > limit {
		t.Errorf("one lookup made %.0f allocations for a record of %d entries and %d listed versions; want under %.0f: the other packages' entries are being built", allocs, entries, entries*versions, limit)
	}
}

// The name is compared as the index compares it, and an entry not spelled
// as Marshal spells it (another field first) is still read.
func TestDecodeForKey_NamesAndSpellings(t *testing.T) {
	blob := []byte(`{"id":"X-1","affected":[
		{"name":"Django","ecosystem":"PyPI","versions":["1.0"]},
		{"ecosystem":"PyPI","name":"django_extra","versions":["2.0"]},
		{"ecosystem":"PyPI","name":"DJANGO","versions":["3.0"]},
		{"ecosystem":"PyPI:x","name":"django","versions":["4.0"]},
		{"ecosystem":"npm","name":"django","versions":["5.0"]},
		{"name":"django","ecosystem":"npm","versions":["6.0"]}]}`)
	a, err := decodeForKey(blob, "PyPI", "django")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, aff := range a.Affected {
		got = append(got, aff.Name+"@"+aff.Versions[0])
	}
	if want := []string{"Django@1.0", "DJANGO@3.0"}; !reflect.DeepEqual(got, want) || a.ID != "X-1" {
		t.Errorf("decodeForKey kept %v (id %q), want %v: the two spellings of the PyPI name and nothing of another name or ecosystem", got, a.ID, want)
	}
	if _, err := decodeForKey([]byte(`{"id":"X-2","affected":[{"ecosystem":7}]}`), "PyPI", "django"); err == nil {
		t.Error("an entry whose ecosystem is no string decoded without an error")
	}
}
