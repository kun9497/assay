package filedigest

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"hash"
)

// contentHashes are the hashes a scan can compute of content it read itself,
// by the names pkgmeta.Package.Digests uses: the ones SBOM tools write. A VEX
// product may state several for one build, and each it states is a condition: a
// value the scan cannot compare is a condition it cannot say was met.
var contentHashes = map[string]func() hash.Hash{
	"md5": md5.New, "sha1": sha1.New, "sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New,
	"sha3256": func() hash.Hash { return sha3.New256() },
	"sha3384": func() hash.Hash { return sha3.New384() },
	"sha3512": func() hash.Hash { return sha3.New512() },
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

// Content hashes what is written to it under one or more of them.
type Content struct{ sums map[string]hash.Hash }

// NewContent returns an empty Content computing SHA-256 and those of also it
// knows. Not all of them always: the seven others take 13 ms per MiB together,
// thirty times SHA-256 (measured 2026-12-28), and only a VEX document that
// states one asks for it.
func NewContent(also ...string) *Content {
	c := &Content{sums: map[string]hash.Hash{"sha256": sha256.New()}}
	for _, name := range also {
		if n, ok := contentHashes[name]; ok && c.sums[name] == nil {
			c.sums[name] = n()
		}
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

// OfContent is every hash of b, for content small enough that which of them
// are wanted does not matter.
func OfContent(b []byte) map[string]string {
	all := make([]string, 0, len(contentHashes))
	for name := range contentHashes {
		all = append(all, name)
	}
	c := NewContent(all...)
	c.Write(b)
	return c.Sums()
}
