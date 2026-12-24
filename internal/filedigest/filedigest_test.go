package filedigest

import (
	"crypto"
	"testing"
)

func TestDigest(t *testing.T) {
	d := Digest{Hash: crypto.SHA256, Sum: "abcd"}
	for full, want := range map[string]bool{"abcd": true, "abcdef": true, "abce": false, "abc": false, "": false} {
		if d.Is(full) != want {
			t.Errorf("%q is %q: %v, want %v", full, d.Sum, !want, want)
		}
	}
	if !d.Stated() || (Digest{}).Stated() || (Digest{}).Is("abcd") {
		t.Error("the zero Digest is a stated one, or some content's")
	}
	for _, h := range []crypto.Hash{crypto.MD5, crypto.SHA1, crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		if !h.Available() {
			t.Errorf("%v is not linked in", h)
		}
	}
}
