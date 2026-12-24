package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store/storetest"
)

// QA 2026-12-23. A lookup is routed by the keys a branch page copies from its
// children, and the walk behind the digests never compares them.

const (
	treeNames   = 1000
	treePerName = 3
)

// treeDB holds three advisories under each name, so that a name's keys can
// lie on two leaves, and a rating for each advisory: enough for branch pages
// in every bucket (storetest.Branches fails a test where there are none).
func treeDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.db")
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var as []advisory.Advisory
	var rs []advisory.Rating
	for i := range treeNames * treePerName {
		as = append(as, sample(fmt.Sprintf("GHSA-%05d", i), "npm", treeName(i/treePerName)))
		rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2026-%05d", i), Source: "NVD"})
	}
	if err := w.PutMany(as); err != nil {
		t.Fatal(err)
	}
	if err := w.PutRatings(rs); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(Meta{Providers: map[string]Provenance{"osv": {Ecosystems: []string{"npm"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func treeName(i int) string { return fmt.Sprintf("pkg%05d", i) }

// Every kind of damage to a tree, in every bucket a lookup reads. The first
// three are damage the digests do not see; the rest were caught before and are
// here so that the whole list is held in one place. A row whose damage can be
// met in more than one way names no message.
func TestVerify_DamagedTree(t *testing.T) {
	whole := treeDB(t)
	for _, bucket := range []string{"advisories", "by-id", "ratings"} {
		mid := func(path string) (storetest.Page, int) {
			// The widest: a root over two branch pages has no middle child.
			p := slices.MaxFunc(storetest.Branches(t, path, bucket), func(a, b storetest.Page) int { return len(a.Elems) - len(b.Elems) })
			return p, len(p.Elems) / 2
		}
		leaf := func(path string) storetest.Elem {
			pages := slices.DeleteFunc(storetest.Tree(t, path, bucket), func(p storetest.Page) bool { return !p.Leaf })
			p := pages[len(pages)/2]
			return p.Elems[len(p.Elems)/2]
		}
		for _, tc := range []struct {
			name, want string
			edit       func(path string)
		}{
			{"branch key raised", "a lookup does not find key", func(path string) { storetest.RaiseBranchKey(t, path, bucket) }},
			{"branch key lowered", "a lookup does not find key", func(path string) {
				p, i := mid(path)
				storetest.Patch(t, path, p.Elems[i].KeyAt, 0)
			}},
			// The keys from the changed copy up to the last of the leaf
			// before are sent on to the next leaf, and no leaf's first key
			// is among them: only the seek for that last key meets it.
			{"branch key lowered onto the last key of the leaf before", "a lookup does not find key", func(path string) {
				p, i := mid(path)
				for _, leaf := range storetest.Tree(t, path, bucket) {
					if leaf.ID != p.Elems[i-1].Child {
						continue
					}
					last := leaf.Elems[len(leaf.Elems)-1].Key
					if !leaf.Leaf || len(leaf.Elems) < 2 || len(last) != len(p.Elems[i].Key) {
						t.Fatalf("the child before the middle one is no leaf of two keys as long as the branch key: %+v", leaf)
					}
					storetest.Patch(t, path, p.Elems[i].KeyAt, last...)
					return
				}
				t.Fatal("the child before the middle one is not in the tree")
			}},
			// Every seek still arrives; only a fetch of the second child's
			// first key by name is sent to the first child, and comes back
			// empty. Lookup and Advisory fetch by-id that way.
			{"first branch key raised past the second", "a lookup does not find key", func(path string) {
				p, _ := mid(path)
				storetest.Patch(t, path, p.Elems[0].KeyAt, 0xff)
			}},
			// Only the seek reads a branch key, so only it meets one that
			// lies outside the file.
			{"branch key's offset past the file", "", func(path string) {
				p, i := mid(path)
				storetest.Patch(t, path, p.Elems[i].At+3, 0x7f)
			}},
			{"child pointer to the next child", "", func(path string) {
				p, i := mid(path)
				next := p.Elems[i+1].Child
				storetest.Patch(t, path, p.Elems[i].At+storetest.ChildAt, byte(next), byte(next>>8), byte(next>>16))
			}},
			{"branch element count one short", "does not hold what its build recorded", func(path string) {
				p, _ := mid(path)
				n := len(p.Elems) - 1
				storetest.Patch(t, path, p.At+storetest.CountAt, byte(n), byte(n>>8))
			}},
			{"leaf key", "", func(path string) {
				e := leaf(path)
				storetest.Patch(t, path, e.KeyAt+len(e.Key)-1, e.Key[len(e.Key)-1]^1)
			}},
			{"leaf value", "does not hold what its build recorded", func(path string) {
				e := leaf(path)
				storetest.Patch(t, path, e.KeyAt+len(e.Key), ' ')
			}},
		} {
			t.Run(bucket+"/"+tc.name, func(t *testing.T) {
				if bucket == "advisories" && tc.name == "leaf value" {
					t.Skip("an index entry holds no value (D67)")
				}
				path := copyDB(t, whole)
				tc.edit(path)
				_, err := verifyAt(t, path)
				if !errors.Is(err, ErrDamaged) || !strings.Contains(err.Error(), tc.want) || (tc.want != "" && !strings.Contains(err.Error(), "bucket "+bucket)) {
					t.Errorf("Verify = %v, want ErrDamaged and %q in bucket %s", err, tc.want, bucket)
				}
			})
		}
	}
	if n, err := verifyAt(t, whole); err != nil || n != 3*treeNames*treePerName {
		t.Errorf("undamaged: %d entries, %v; want %d", n, err, 3*treeNames*treePerName)
	}
}

// The changed key passes its leaf's first key and stops short of the second.
// Every whole key is still found by a seek, the first by stepping over the end
// of the leaf before, and only the prefix a lookup really asks for is lost: a
// check that sought each stored key passed this. A fetch of the first key by
// name does not step, and is what Verify meets the damage with.
func TestVerify_ABranchKeyBetweenItsLeafsFirstTwo(t *testing.T) {
	path := treeDB(t)
	leaves := map[uint64]storetest.Page{}
	for _, p := range storetest.Tree(t, path, "ratings") {
		leaves[p.ID] = p
	}
	last := len("CVE-2026-00000") - 1
	for _, p := range storetest.Branches(t, path, "ratings") {
		for _, e := range p.Elems[1:] {
			leaf := leaves[e.Child]
			if !leaf.Leaf || len(leaf.Elems) < 2 || e.Key[last] == '9' {
				continue
			}
			cve, _, _ := strings.Cut(string(leaf.Elems[1].Key), keySep)
			first, _, _ := strings.Cut(string(leaf.Elems[0].Key), keySep)
			storetest.Patch(t, path, e.KeyAt+last, e.Key[last]+1)
			b, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if rs, err := b.RatingsFor(cve); err != nil || len(rs) != 0 {
				t.Fatalf("RatingsFor(%s) = %d ratings, %v; the damage was meant to hide its one", cve, len(rs), err)
			}
			if _, err := b.Verify(); !errors.Is(err, ErrDamaged) || !strings.Contains(err.Error(), first) {
				t.Errorf("Verify = %v, want ErrDamaged naming %s, the leaf's first key", err, first)
			}
			return
		}
	}
	t.Fatal("no branch key could be raised by one")
}

// Verify looks up twice for each leaf and answers for every lookup, so this
// holds the one to the other: over changed branch keys at every position, no change
// that leaves some name's lookup short is let pass. The reverse does not hold,
// and need not: a stored key can be lost to a lookup of itself while every
// name's prefix still leads to it, and Verify calls that damage too.
func TestVerify_FailsWheneverALookupIsShort(t *testing.T) {
	path := treeDB(t)
	lost, passed := 0, 0
	for _, p := range storetest.Branches(t, path, "advisories") {
		for i := 0; i < len(p.Elems); i += 5 {
			e := p.Elems[i]
			for _, off := range []int{0, len("npm\x00pkg000"), len("npm\x00pkg0000"), len(e.Key) - 1} {
				for _, b := range []byte{0, e.Key[off] - 1, e.Key[off] + 1, 0xff} {
					storetest.Patch(t, path, e.KeyAt+off, b)
					short := shortLookup(t, path)
					_, err := verifyAt(t, path)
					if short != "" {
						lost++
					}
					if err == nil {
						passed++
						if short != "" {
							t.Errorf("child %d, byte %d of %q set to %#x: verified, and the lookup of %s is short", i, off, e.Key, b, short)
						}
					}
				}
				storetest.Patch(t, path, e.KeyAt+off, e.Key[off])
			}
		}
	}
	if lost == 0 || passed == 0 {
		t.Fatalf("%d changes lost a lookup and %d verified; both kinds are needed", lost, passed)
	}
}

// shortLookup returns the first name whose advisories are not all found.
func shortLookup(t *testing.T, path string) string {
	t.Helper()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for i := range treeNames {
		got, err := b.Lookup("npm", treeName(i))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != treePerName {
			return treeName(i)
		}
	}
	return ""
}

func copyDB(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "copy.db")
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}
