package rpmdb

import (
	"crypto"
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/filedigest"
)

// digestHeader is a header of the given files under /d/ with FILEDIGESTS as
// typed, and FILEDIGESTALGO when algo is given.
func digestHeader(name string, bases, digests []string, digestType uint32, algo []byte, algoType uint32) []byte {
	var (
		data  []byte
		index []indexEntry
	)
	add := func(tag, typ, count uint32, b []byte) {
		for typ == typeInt32 && len(data)%4 != 0 {
			data = append(data, 0)
		}
		index = append(index, indexEntry{tag: tag, typ: typ, offset: uint32(len(data)), count: count})
		data = append(data, b...)
	}
	list := func(ss []string) []byte { return []byte(strings.Join(ss, "\x00") + "\x00") }
	add(tagName, typeString, 1, list([]string{name}))
	add(tagVersion, typeString, 1, list([]string{"1"}))
	add(tagRelease, typeString, 1, list([]string{"1"}))
	add(tagBaseNames, typeStringArray, uint32(len(bases)), list(bases))
	add(tagDirNames, typeStringArray, 1, list([]string{"/d/"}))
	add(tagDirIndexes, typeInt32, uint32(len(bases)), make([]byte, 4*len(bases)))
	if digests != nil {
		add(tagFileDigests, digestType, uint32(len(digests)), list(digests))
	}
	if algo != nil {
		add(tagFileDigestAlgo, algoType, 1, algo)
	}
	return assemble(index, data)
}

func algoBytes(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

// What a header states of each file, caller first: through a database read,
// by the algorithm it names. Every shape this build cannot read is "none
// stated", and the file list stands without it.
func TestReadNDB_FileDigests(t *testing.T) {
	hexes := func(n int) string { return strings.Repeat("ab", n) }
	sum := func(h crypto.Hash, n int) filedigest.Digest {
		return filedigest.Digest{Hash: h, Sum: strings.Repeat("\xab", n)}
	}
	none := filedigest.Digest{}
	for _, tc := range []struct {
		name     string
		digest   string
		algo     []byte
		algoType uint32
		want     filedigest.Digest
	}{
		{"no algorithm is MD5", hexes(16), nil, 0, sum(crypto.MD5, 16)},
		{"1", hexes(16), algoBytes(1), typeInt32, sum(crypto.MD5, 16)},
		{"2", hexes(20), algoBytes(2), typeInt32, sum(crypto.SHA1, 20)},
		{"8", hexes(32), algoBytes(8), typeInt32, sum(crypto.SHA256, 32)},
		{"9", hexes(48), algoBytes(9), typeInt32, sum(crypto.SHA384, 48)},
		{"10", hexes(64), algoBytes(10), typeInt32, sum(crypto.SHA512, 64)},
		{"11", hexes(28), algoBytes(11), typeInt32, sum(crypto.SHA224, 28)},
		{"an algorithm not known here", hexes(20), algoBytes(3), typeInt32, none},
		{"an unreadable algorithm is not a missing one", hexes(16), []byte("8\x00"), typeString, none},
		{"another algorithm's length", hexes(32), nil, 0, none},
		{"not hex", strings.Repeat("zz", 16), nil, 0, none},
		{"empty", "", nil, 0, none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := digestHeader("p", []string{"a", "b", "c"}, []string{"", tc.digest, ""}, typeStringArray, tc.algo, tc.algoType)
			res, err := ReadNDB(buildNDB(t, 2, []ndbEntry{{pkgidx: 1, blob: h}}), "SLES:15.SP6", "Packages.db")
			if err != nil || len(res.Files) != 3 {
				t.Fatalf("%d files, %v", len(res.Files), err)
			}
			for p, want := range map[string]filedigest.Digest{"/d/a": none, "/d/b": tc.want, "/d/c": none} {
				if got := res.Owners(p); len(got) != 1 || got[0].Package != 0 || got[0].Digest != want {
					t.Errorf("%s: %+v, want %+v", p, got, want)
				}
			}
		})
	}
}

// A list that is not one entry per file cannot be paired with them, and one
// of another type is not a list.
func TestFileDigests_AListThatDoesNotFitStatesNothing(t *testing.T) {
	d := strings.Repeat("ab", 16)
	for name, blob := range map[string][]byte{
		"short":        digestHeader("p", []string{"a", "b"}, []string{d}, typeStringArray, nil, 0),
		"long":         digestHeader("p", []string{"a", "b"}, []string{d, d, d}, typeStringArray, nil, 0),
		"another type": digestHeader("p", []string{"a", "b"}, []string{d, d}, typeI18NString, nil, 0),
		"no tag":       digestHeader("p", []string{"a", "b"}, nil, 0, nil, 0),
	} {
		l := fileListOf(mustParse(t, blob))
		if len(l.bases) != 2 || l.digests != nil {
			t.Errorf("%s: %d files, digests %v; want 2 and none", name, len(l.bases), l.digests)
		}
	}
}

// A path several packages list has them all, the last first, each with its
// own digest; one package listing it twice is one owner.
func TestResult_Owners(t *testing.T) {
	a, b := strings.Repeat("aa", 16), strings.Repeat("bb", 16)
	one := digestHeader("one", []string{"x"}, []string{a}, typeStringArray, nil, 0)
	two := digestHeader("two", []string{"x"}, nil, 0, nil, 0)
	three := digestHeader("three", []string{"x", "x", "y"}, []string{a, b, a}, typeStringArray, nil, 0)
	four := digestHeader("four", []string{"x"}, []string{""}, typeStringArray, nil, 0)
	res, err := ReadNDB(buildNDB(t, 5, []ndbEntry{{pkgidx: 1, blob: one}, {pkgidx: 2, blob: two}, {pkgidx: 3, blob: three}, {pkgidx: 4, blob: four}}), "SLES:15.SP6", "Packages.db")
	if err != nil {
		t.Fatal(err)
	}
	sumA, sumB := strings.Repeat("\xaa", 16), strings.Repeat("\xbb", 16)
	want := []struct {
		pkg int
		sum string
	}{{3, ""}, {2, sumB}, {1, ""}, {0, sumA}}
	got := res.Owners("/d/x")
	if len(got) != len(want) {
		t.Fatalf("Owners = %+v", got)
	}
	for i, w := range want {
		if got[i].Package != w.pkg || got[i].Digest.Sum != w.sum {
			t.Errorf("owner %d = %+v, want %+v", i, got[i], w)
		}
	}
	if res.Files["/d/x"] != 3 || res.Owners("/d/none") != nil {
		t.Errorf("Files = %v, an unlisted path has owners %v", res.Files, res.Owners("/d/none"))
	}
	n := map[string]int{}
	res.EachDigest(func(p string, d filedigest.Digest) {
		if !d.Stated() {
			t.Errorf("EachDigest gave %s an unstated digest", p)
		}
		n[p]++
	})
	if n["/d/x"] != 2 || n["/d/y"] != 1 || len(n) != 2 {
		t.Errorf("EachDigest visited %v, want x twice and y once", n)
	}
}

// The real BerkeleyDB header: SHA-256, 64 hex digits, on the binary, and
// none on a directory or a link.
func TestReadBDB_FixtureStatesTheDigestOfItsFiles(t *testing.T) {
	db, err := os.ReadFile(bdbFixture)
	if err != nil {
		t.Fatal(err)
	}
	res, err := ReadBDB(db, "RHEL:8", "Packages")
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Owners("/usr/bin/passwd"); len(got) != 1 || got[0].Digest.Hash != crypto.SHA256 || len(got[0].Digest.Sum) != 32 {
		t.Errorf("/usr/bin/passwd: %+v, want a SHA-256", got)
	}
	unstated := 0
	for p := range res.Files {
		if !res.Owners(p)[0].Digest.Stated() {
			unstated++
		}
	}
	if unstated == 0 {
		t.Error("every path has a digest, directories and links included")
	}
}
