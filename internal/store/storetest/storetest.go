// Package storetest damages a finished database the way a disk does: by
// changing bytes of its file, not through bbolt, which would rebuild whatever
// it wrote. It reads bbolt's page layout itself, because bbolt exports none of
// it, so that a test can say which branch page it damages (D173).
package storetest

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// bbolt's page layout: a 16-byte header (page id, flags, element count,
// overflow), then the elements. A branch element is 16 bytes: the key's
// offset from the element, its size, and the child's page id. A leaf element
// is 16 as well: flags, the key's offset, its size, the value's size.
const (
	headerSize  = 16
	elementSize = 16
	flagBranch  = 0x01
	flagLeaf    = 0x02

	// CountAt is where a page's header keeps its element count.
	CountAt = 10
	// ChildAt is where a branch element keeps its child's page id.
	ChildAt = 8
)

// Elem is one element of a page. Offsets are into the file.
type Elem struct {
	At    int    // the element itself
	KeyAt int    // its key
	Key   []byte // for a branch page, the copy of the child's first key
	Child uint64 // for a branch page, the child's page id
}

// Page is one page of a bucket's tree.
type Page struct {
	ID    uint64
	At    int
	Leaf  bool
	Elems []Elem
}

// Tree returns every page of one bucket, a page before its children.
func Tree(t *testing.T, path, bucket string) []Page {
	t.Helper()
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	size := db.Info().PageSize
	var root uint64
	if err := db.View(func(tx *bolt.Tx) error {
		if bk := tx.Bucket([]byte(bucket)); bk != nil {
			root = uint64(bk.RootPage())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if root == 0 {
		t.Fatalf("bucket %s of %s has no page of its own", bucket, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pages []Page
	var visit func(id uint64)
	visit = func(id uint64) {
		at := int(id) * size
		flags := binary.LittleEndian.Uint16(raw[at+8:])
		if flags != flagBranch && flags != flagLeaf {
			t.Fatalf("page %d has flags %#x; this reader does not know the layout", id, flags)
		}
		p := Page{ID: id, At: at, Leaf: flags == flagLeaf}
		for i := range int(binary.LittleEndian.Uint16(raw[at+CountAt:])) {
			e := Elem{At: at + headerSize + i*elementSize}
			pos, ksize := e.At, e.At+4
			if p.Leaf {
				pos, ksize = e.At+4, e.At+8
			} else {
				e.Child = binary.LittleEndian.Uint64(raw[e.At+ChildAt:])
			}
			e.KeyAt = e.At + int(binary.LittleEndian.Uint32(raw[pos:]))
			e.Key = raw[e.KeyAt : e.KeyAt+int(binary.LittleEndian.Uint32(raw[ksize:]))]
			p.Elems = append(p.Elems, e)
		}
		pages = append(pages, p)
		for _, e := range p.Elems {
			if !p.Leaf {
				visit(e.Child)
			}
		}
	}
	visit(root)
	return pages
}

// Branches returns a bucket's branch pages, and stops the test when there is
// none with three children: a database that small has nothing a damaged branch
// key could hide, and a test of one would pass without testing it.
func Branches(t *testing.T, path, bucket string) []Page {
	t.Helper()
	var out []Page
	wide := false
	for _, p := range Tree(t, path, bucket) {
		if !p.Leaf {
			out = append(out, p)
			wide = wide || len(p.Elems) >= 3
		}
	}
	if !wide {
		t.Fatalf("bucket %s has no branch page with three children (%d branch pages); the fixture is too small to test one", bucket, len(out))
	}
	return out
}

// Patch writes b into the file at off.
func Patch(t *testing.T, path string, off int, b ...byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(b, int64(off)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// RaiseBranchKey changes one byte of one key in a branch page of bucket, so
// that it passes the first keys of the leaf it leads to and stays below the
// next branch key: the page itself is still in order. It returns the leaf's
// second key, for which a lookup now goes to the leaf before. Not the first:
// a lookup of a prefix just under that one ends at the edge of the leaf
// before, steps on, and finds it all the same.
func RaiseBranchKey(t *testing.T, path, bucket string) string {
	t.Helper()
	leaves := map[uint64]Page{}
	for _, p := range Tree(t, path, bucket) {
		if p.Leaf {
			leaves[p.ID] = p
		}
	}
	for _, p := range Branches(t, path, bucket) {
		for i := len(p.Elems) / 2; i+1 < len(p.Elems); i++ {
			e, next := p.Elems[i], p.Elems[i+1].Key
			leaf := leaves[e.Child]
			if len(leaf.Elems) < 2 {
				continue
			}
			second := leaf.Elems[1].Key
			for off := len(e.Key) - 1; off >= 0; off-- {
				raised := bytes.Clone(e.Key)
				raised[off] = 0xff
				if bytes.Compare(raised, second) > 0 && bytes.Compare(raised, next) < 0 {
					Patch(t, path, e.KeyAt+off, 0xff)
					return string(second)
				}
			}
		}
	}
	t.Fatalf("no branch key of bucket %s can be raised past its leaf's second key and stay below the next", bucket)
	return ""
}
