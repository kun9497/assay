package store

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// The same source compacts to the same bytes, every time. bolt.Compact let a
// write transaction span a bucket boundary, and bbolt spills the buckets a
// transaction touched in map order, so the published layer of one unchanged
// database took three digests in twelve pushes (2026-12-16). Eight buckets
// whose first value already exceeds the inline limit make every boundary
// count; with the old compaction twenty runs agreeing is roughly
// (7/8)^(7*19), about 2e-8.
func TestCompactInto_IsByteReproducible(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.db")
	db, err := bolt.Open(src, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	value := bytes.Repeat([]byte("v"), 2048) // over pageSize/4: never inline
	if err := db.Update(func(tx *bolt.Tx) error {
		for b := 0; b < 8; b++ {
			bk, err := tx.CreateBucket([]byte(fmt.Sprintf("bucket-%d", b)))
			if err != nil {
				return err
			}
			for i := 0; i < 40; i++ {
				if err := bk.Put([]byte(fmt.Sprintf("key-%04d", i)), value); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	var first [32]byte
	for run := 0; run < 20; run++ {
		dst := filepath.Join(dir, fmt.Sprintf("dst-%02d.db", run))
		if err := CompactInto(dst, src); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if run == 0 {
			first = sum
		} else if sum != first {
			t.Fatalf("run %d compacted to %x, run 0 to %x", run, sum[:8], first[:8])
		}
	}
}

// A nested bucket is refused, not copied under a rule compactFlat does not
// apply to it.
func TestCompactInto_RefusesANestedBucket(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.db")
	db, err := bolt.Open(src, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		bk, err := tx.CreateBucket([]byte("outer"))
		if err != nil {
			return err
		}
		_, err = bk.CreateBucket([]byte("inner"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	err = CompactInto(filepath.Join(dir, "dst.db"), src)
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte(`nested bucket "inner"`)) {
		t.Fatalf("err = %v, want the nested bucket named", err)
	}
}
