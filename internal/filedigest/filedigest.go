// Package filedigest is the digest a package database states for a file it
// installed: apk in a `Z:` line, rpm in FILEDIGESTS. The two databases spell
// it differently and mean the same thing by it, which is what lets the
// ownership rule (D162) ask one question of both: are these still the
// package's bytes?
package filedigest

import (
	"crypto"
	_ "crypto/md5" // the algorithms the two databases state; a crypto.Hash
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"strings"
)

// Digest is one stated digest. Sum is raw bytes, not a spelling of them:
// the first len(Sum) bytes of the content's digest by Hash. It is shorter
// than the hash only where a database truncates it (apk-tools 3 records the
// first twenty bytes of a SHA-256). The zero Digest is "none stated".
type Digest struct {
	Hash crypto.Hash
	Sum  string
}

// Stated reports whether the record states a digest at all.
func (d Digest) Stated() bool { return d.Sum != "" }

// Is reports whether full, the content's whole digest by d.Hash, is the one
// stated.
func (d Digest) Is(full string) bool { return d.Stated() && strings.HasPrefix(full, d.Sum) }
