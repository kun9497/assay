package rpmdb

import (
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"reflect"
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

// A path several packages list has the owners a search for its owner can
// reach, the last first, each with its own digest: on to the newest that
// states none, and one for each digest. One package listing it twice is one
// owner.
func TestResult_Owners(t *testing.T) {
	a, b, c := strings.Repeat("aa", 16), strings.Repeat("bb", 16), strings.Repeat("cc", 16)
	sumA, sumB, sumC := strings.Repeat("\xaa", 16), strings.Repeat("\xbb", 16), strings.Repeat("\xcc", 16)
	type owner struct {
		pkg int
		sum string
	}
	header := func(name string, digests ...string) []byte {
		bases := make([]string, len(digests))
		for i := range bases {
			bases[i] = "x"
		}
		if digests == nil {
			return digestHeader(name, []string{"x"}, nil, 0, nil, 0)
		}
		return digestHeader(name, bases, digests, typeStringArray, nil, 0)
	}
	for _, tc := range []struct {
		name    string
		headers [][]byte
		want    []owner
		digests int // what EachDigest visits for the path
	}{
		{"each its own digest", [][]byte{header("0", a), header("1", b), header("2", c)},
			[]owner{{2, sumC}, {1, sumB}, {0, sumA}}, 3},
		{"listed twice by one package", [][]byte{header("0", a), header("1", a, b)},
			[]owner{{1, sumB}, {0, sumA}}, 2},
		// Nothing contradicts an owner that states none, so the search ends
		// there and what lies behind it is not kept.
		{"none stated by the last", [][]byte{header("0", a), header("1", b), header("2", "")},
			[]owner{{2, ""}}, 0},
		{"none stated by one in the middle", [][]byte{header("0", a), header("1"), header("2", b), header("3", c)},
			[]owner{{3, sumC}, {2, sumB}, {1, ""}}, 2},
		// The newer of two that state one digest answers for both.
		{"a digest stated again", [][]byte{header("0", a), header("1", b), header("2", a)},
			[]owner{{2, sumA}, {1, sumB}}, 2},
		{"the same digest by every package", [][]byte{header("0", a), header("1", a), header("2", a)},
			[]owner{{2, sumA}}, 1},
		{"a digest stated again behind one that states none", [][]byte{header("0"), header("1", a), header("2", b), header("3", a)},
			[]owner{{3, sumA}, {2, sumB}, {0, ""}}, 2},
	} {
		var entries []ndbEntry
		for i, h := range tc.headers {
			entries = append(entries, ndbEntry{pkgidx: uint32(i + 1), blob: h})
		}
		res, err := ReadNDB(buildNDB(t, uint32(len(entries)+1), entries), "SLES:15.SP6", "Packages.db")
		if err != nil {
			t.Fatal(err)
		}
		var got []owner
		for _, o := range res.Owners("/d/x") {
			got = append(got, owner{o.Package, o.Digest.Sum})
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: Owners = %+v, want %+v", tc.name, got, tc.want)
		}
		if res.Files["/d/x"] != len(tc.headers)-1 || res.Owners("/d/none") != nil {
			t.Errorf("%s: Files = %v, an unlisted path has owners %v", tc.name, res.Files, res.Owners("/d/none"))
		}
		n := 0
		res.EachDigest(func(p string, d filedigest.Digest) {
			if !d.Stated() || p != "/d/x" {
				t.Errorf("%s: EachDigest gave %s the digest %+v", tc.name, p, d)
			}
			n++
		})
		if n != tc.digests {
			t.Errorf("%s: EachDigest visited %d digests, want %d", tc.name, n, tc.digests)
		}
	}
}

// The owners kept behind the first are bounded with the paths: a database
// whose packages list one path under ever other digests fails at the bound,
// and one whose packages agree keeps nothing and reads.
func TestReadNDB_OwnersKeptAreBounded(t *testing.T) {
	digest := func(i int) string { return fmt.Sprintf("%032x", i+1) }
	var differing, agreeing []ndbEntry
	const packages = 40
	for i := range packages {
		differing = append(differing, ndbEntry{pkgidx: uint32(i + 1), blob: digestHeader(fmt.Sprint("p", i), []string{"x"}, []string{digest(i)}, typeStringArray, nil, 0)})
		agreeing = append(agreeing, ndbEntry{pkgidx: uint32(i + 1), blob: digestHeader(fmt.Sprint("p", i), []string{"x"}, []string{digest(0)}, typeStringArray, nil, 0)})
	}
	// The paths themselves, and one owner short of what forty differing
	// packages keep behind the last.
	paths := int64(packages * len("/d/x"))
	lowerFileListBound(t, paths+int64(packages-2)*(32+16))
	res, err := ReadNDB(buildNDB(t, packages+1, differing), "SLES:15.SP6", "Packages.db")
	if !errors.Is(err, ErrNDB) || !strings.Contains(err.Error(), "more differing digests than") {
		t.Errorf("differing digests past the bound: %v, want an ErrNDB naming it", err)
	}
	if len(res.Packages) != 0 || res.Files != nil {
		t.Errorf("a refused database still gave %d packages and %d files", len(res.Packages), len(res.Files))
	}
	MaxFileListBytes = paths + int64(packages-1)*(32+16)
	if res, err = ReadNDB(buildNDB(t, packages+1, differing), "SLES:15.SP6", "Packages.db"); err != nil || len(res.Owners("/d/x")) != packages {
		t.Errorf("at the bound: %d owners, %v; want %d", len(res.Owners("/d/x")), err, packages)
	}
	// Agreeing packages keep no owner behind the last, whatever their number.
	MaxFileListBytes = paths
	if res, err = ReadNDB(buildNDB(t, packages+1, agreeing), "SLES:15.SP6", "Packages.db"); err != nil || len(res.Owners("/d/x")) != 1 {
		t.Errorf("agreeing packages: %d owners, %v; want 1 within the paths' own bound", len(res.Owners("/d/x")), err)
	}
	// An owner that is dropped is no longer charged: where every third
	// package states no digest, no more than two are ever kept, one of them
	// without a digest, and the database reads within the cost of those two.
	var dropping []ndbEntry
	for i := range packages {
		blob := digestHeader(fmt.Sprint("p", i), []string{"x"}, []string{digest(i)}, typeStringArray, nil, 0)
		if i%3 == 2 {
			blob = digestHeader(fmt.Sprint("p", i), []string{"x"}, nil, 0, nil, 0)
		}
		dropping = append(dropping, ndbEntry{pkgidx: uint32(i + 1), blob: blob})
	}
	MaxFileListBytes = paths + 32 + (32 + 16)
	if res, err = ReadNDB(buildNDB(t, packages+1, dropping), "SLES:15.SP6", "Packages.db"); err != nil || len(res.Owners("/d/x")) != 2 {
		t.Errorf("owners dropped along the way: %d owners, %v; want the last and the one before it that states none", len(res.Owners("/d/x")), err)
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
