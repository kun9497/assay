package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime/debug"
	"unsafe"

	bolt "go.etcd.io/bbolt"
)

// ErrDamaged marks a database whose contents are not the ones its build
// recorded (D173).
var ErrDamaged = errors.New("vulnerability database is damaged")

// ErrNoDigests marks a database built before contents were recorded.
var ErrNoDigests = errors.New("vulnerability database records no content digests")

// dataBuckets is what the digests cover: everything but the metadata record
// that holds them, which `db update` rewrites after the build (D127).
var dataBuckets = [][]byte{bucketAdvisories, bucketByID, bucketRatings, bucketEnrichment}

// bucketDigest is the sha256 over a bucket's entries in key order, each length
// given before its bytes so no two different contents spell one stream. Over
// the entries rather than the file: `db push` compacts and strips, and
// `db update` writes a record into what it pulled, so a file hash names a
// file no one else has.
//
// Keys must ascend. They do in any healthy tree, and a damaged branch page
// that points back at a page already read would otherwise be walked forever.
// No test holds that line: without such a cycle, entries out of order give
// another digest anyway.
func bucketDigest(bk *bolt.Bucket) (digest string, entries int, err error) {
	h := sha256.New()
	var n [8]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	var prev []byte
	if bk != nil {
		c := bk.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if entries > 0 && bytes.Compare(k, prev) <= 0 {
				return "", entries, fmt.Errorf("key %q is out of order", k)
			}
			prev = append(prev[:0], k...)
			write(k)
			write(v)
			entries++
		}
	}
	return hex.EncodeToString(h.Sum(nil)), entries, nil
}

// lookupsReach requires that a lookup of any key, or of any prefix that ends
// just before one, arrives at the entry the walk read there. A walk goes from
// leaf to leaf and never compares the keys a branch page copies from its
// children, while a lookup is routed by nothing else: with one byte of one
// copy changed, every entry is still read in order, the digest matches, and
// the lookups of a leaf come back empty with no error (QA 2026-12-23).
//
// Two seeks for each leaf answer for every string there is. A page is
// searched the same way whatever is sought, so a larger string is never sent
// to an earlier leaf than a smaller one, and what lies between two strings
// that arrive where they should does too. The two are the first string after
// the leaf's first key, which must find the entry that follows it, and the
// leaf's last key. A seek for the first key itself would prove nothing: sent
// to the leaf before, it steps over that leaf's end onto the key it wants,
// and so does every whole key while the prefix of the next name is lost. The
// last leaf's last key is not sought, as no leaf lies beyond to be sent to.
// Seeking around every key instead gives the same answer for many times the
// seeks.
//
// Where a leaf begins is read off the keys' addresses, since bbolt does not
// say: a leaf page holds its entries end to end, and the next page's lie past
// its header. An entry taken for a leaf's first costs two seeks and no more.
//
// Only for a bucket whose digest has matched. bbolt's descent for a key has no
// guard against a branch page that leads back to itself, and overflows the
// stack there, which no recover catches; a walk that ended has followed every
// pointer, so there is no such page left.
//
// Not bbolt's own Tx.Check, which finds this damage too: it reads in a
// goroutine of its own, where guarded cannot reach, and a branch key whose
// offset points past the file killed the process. What it adds -- the free
// list, pages nothing points at -- no lookup reads.
func lookupsReach(bk *bolt.Bucket) error {
	// Every database is created with every bucket, and a lookup in one that is
	// gone panics. An empty one has the digest of none at all, so a lost
	// empty bucket is met here and nowhere before.
	if bk == nil {
		return errors.New("it is missing")
	}
	walk, lookup := bk.Cursor(), bk.Cursor()
	var prev, after []byte
	var prevBegins bool // prev is the first key of its leaf
	var end uintptr     // the address just past prev's entry
	for k, v := walk.First(); k != nil; k, v = walk.Next() {
		at := uintptr(unsafe.Pointer(unsafe.SliceData(k)))
		begins := at != end
		if prevBegins {
			after = append(append(after[:0], prev...), 0)
			if got, _ := lookup.Seek(after); !bytes.Equal(got, k) {
				return fmt.Errorf("a lookup does not find key %q", k)
			}
		}
		if begins && prev != nil {
			if got, _ := lookup.Seek(prev); !bytes.Equal(got, prev) {
				return fmt.Errorf("a lookup does not find key %q", prev)
			}
		}
		prev, prevBegins, end = k, begins, at+uintptr(len(k)+len(v))
	}
	return nil
}

// recordDigests fills m.Digests from what tx holds.
func recordDigests(tx *bolt.Tx, m *Meta) error {
	m.Digests = make(map[string]string, len(dataBuckets))
	for _, name := range dataBuckets {
		d, _, err := bucketDigest(tx.Bucket(name))
		if err != nil {
			return fmt.Errorf("digest bucket %s: %w", name, err)
		}
		m.Digests[string(name)] = d
	}
	return nil
}

// Verify reads every entry, compares it with the digests the build recorded
// and holds lookups to it (lookupsReach), returning how many entries it read. bbolt checksums no data page,
// so a page damaged on disk after the install makes lookups miss, with no
// error: a scan of it reads clean (QA 2026-11-20).
//
// A damaged page can also make bbolt panic, or read past the file through its
// memory map; both are the damage being looked for and are returned as it.
func (b *Bolt) Verify() (entries int, err error) {
	m, err := b.Meta()
	if err != nil {
		return 0, err
	}
	if len(m.Digests) == 0 {
		return 0, ErrNoDigests
	}
	err = guarded(func() error {
		return b.db.View(func(tx *bolt.Tx) error {
			for _, name := range dataBuckets {
				got, n, err := bucketDigest(tx.Bucket(name))
				if err != nil {
					return fmt.Errorf("%w: bucket %s: %v", ErrDamaged, name, err)
				}
				entries += n
				if want := m.Digests[string(name)]; got != want {
					return fmt.Errorf("%w: bucket %s does not hold what its build recorded (%d entries read)", ErrDamaged, name, n)
				}
				if err := lookupsReach(tx.Bucket(name)); err != nil {
					return fmt.Errorf("%w: bucket %s: %v", ErrDamaged, name, err)
				}
			}
			return nil
		})
	})
	return entries, err
}

// guarded runs read and returns a panic or a memory fault in it as
// ErrDamaged. bbolt trusts its pages, so a damaged one reaches it as an
// out-of-range slice or an address outside the map.
func guarded(read func() error) (err error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: reading it failed: %v", ErrDamaged, r)
		}
	}()
	return read()
}
