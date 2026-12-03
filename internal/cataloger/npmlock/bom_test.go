package npmlock

import (
	"bytes"
	"testing"
)

// StripBOM removes exactly one leading mark and nothing else: a second mark,
// or one later in the document, is content encoding/json must still reject.
func TestStripBOM(t *testing.T) {
	bom := []byte{0xEF, 0xBB, 0xBF}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for _, tt := range []struct {
		name     string
		in, want []byte
	}{
		{"none", []byte(`{}`), []byte(`{}`)},
		{"leading", cat(bom, []byte(`{}`)), []byte(`{}`)},
		{"two leading", cat(bom, bom, []byte(`{}`)), cat(bom, []byte(`{}`))},
		{"not leading", cat([]byte(` `), bom, []byte(`{}`)), cat([]byte(` `), bom, []byte(`{}`))},
		{"partial mark", cat(bom[:2], []byte(`{}`)), cat(bom[:2], []byte(`{}`))},
	} {
		if got := StripBOM(tt.in); !bytes.Equal(got, tt.want) {
			t.Errorf("%s: StripBOM(%q) = %q, want %q", tt.name, tt.in, got, tt.want)
		}
	}
}
