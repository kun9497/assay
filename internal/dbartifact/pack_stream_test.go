package dbartifact

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Pack streams the database into a file instead of holding it and its gzip
// in memory (2026-12-17: 9.3 GB of heap on a 7.5 GB database). The layer it
// hands back must be what the in-memory Pack produced, byte for byte, with
// the digest and size of those bytes -- a registry checks both, and a puller
// decompresses them.
func TestPack_TheStreamedLayerIsTheGzipOfTheFile(t *testing.T) {
	// Larger than the 1 MiB write buffer and not a multiple of it, with
	// content flate both compresses and cannot.
	raw := make([]byte, 3<<20+12345)
	x := uint32(1)
	for i := range raw {
		if i%4096 < 2048 {
			x = x*1664525 + 1013904223
			raw[i] = byte(x >> 24)
		}
	}
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	zw := gzip.NewWriter(&want)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(want.Bytes())

	img, err := Pack(path, Meta{SchemaVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	layers, err := img.Layers()
	if err != nil || len(layers) != 1 {
		t.Fatalf("layers = %d, %v", len(layers), err)
	}
	rc, err := layers[0].Compressed()
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("the layer is %d bytes and differs from the %d-byte gzip of the file", len(got), want.Len())
	}
	if d, err := layers[0].Digest(); err != nil || d.Hex != hex.EncodeToString(sum[:]) {
		t.Errorf("digest = %v, %v; want sha256:%x", d, err, sum)
	}
	if n, err := layers[0].Size(); err != nil || n != int64(want.Len()) {
		t.Errorf("size = %d, %v; want %d", n, err, want.Len())
	}
	mf, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if mf.Layers[0].Digest.Hex != hex.EncodeToString(sum[:]) || mf.Layers[0].Size != int64(want.Len()) {
		t.Errorf("manifest names layer %s (%d bytes), want sha256:%x (%d)", mf.Layers[0].Digest, mf.Layers[0].Size, sum, want.Len())
	}
	// And it unpacks to the file.
	out := filepath.Join(t.TempDir(), "out.db")
	if err := Unpack(img, out); err != nil {
		t.Fatal(err)
	}
	back, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(back, raw) {
		t.Errorf("Unpack gave %d bytes (%v), want the %d packed", len(back), err, len(raw))
	}
}
