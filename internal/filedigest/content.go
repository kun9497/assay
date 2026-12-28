package filedigest

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
)

// contentHashes are the hashes a scan computes of content it read itself, by
// the names pkgmeta.Package.Digests uses. A VEX product may state several for
// one build, and each it states is a condition: a value the scan cannot
// compare is a condition it cannot say was met. These four are the ones SBOM
// tools write; md5, sha1 and sha512 cost under 3 ms per MiB together
// (measured 2026-12-28), and SHA-384 and the SHA-3 family as much again each,
// which is why they are not here.
var contentHashes = map[string]func() hash.Hash{
	"md5": md5.New, "sha1": sha1.New, "sha256": sha256.New, "sha512": sha512.New,
}

// ContentHashSize is the number of hex digits of a hash a Content computes,
// 0 for an algorithm it does not.
func ContentHashSize(algorithm string) int {
	n, ok := contentHashes[algorithm]
	if !ok {
		return 0
	}
	return 2 * n().Size()
}

// Content hashes what is written to it under every algorithm above.
type Content struct{ sums map[string]hash.Hash }

// NewContent returns an empty Content.
func NewContent() *Content {
	c := &Content{sums: make(map[string]hash.Hash, len(contentHashes))}
	for name, n := range contentHashes {
		c.sums[name] = n()
	}
	return c
}

// Write never fails.
func (c *Content) Write(p []byte) (int, error) {
	for _, h := range c.sums {
		h.Write(p)
	}
	return len(p), nil
}

// Sums is the hashes of what has been written: algorithm to lowercase hex.
func (c *Content) Sums() map[string]string {
	out := make(map[string]string, len(c.sums))
	for name, h := range c.sums {
		out[name] = hex.EncodeToString(h.Sum(nil))
	}
	return out
}

// OfContent is the Sums of b.
func OfContent(b []byte) map[string]string {
	c := NewContent()
	c.Write(b)
	return c.Sums()
}
