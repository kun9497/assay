package apkdb

import (
	"crypto"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/filedigest"
)

// What a `Z:` line states, in each form apk-tools writes or reads, and that
// anything else is "none stated" and never a digest that would call the file
// replaced.
func TestParseFiles_Checksums(t *testing.T) {
	content := []byte("content")
	s1, s256, m5 := sha1.Sum(content), sha256.Sum256(content), md5.Sum(content)
	b64 := base64.StdEncoding.EncodeToString
	none := filedigest.Digest{}
	for _, tc := range []struct {
		name, flags, z string
		want           filedigest.Digest
	}{
		{"SHA-1", "", "Q1" + b64(s1[:]), filedigest.Digest{Hash: crypto.SHA1, Sum: string(s1[:])}},
		{"other flags leave it a SHA-1", "fsx", "Q1" + b64(s1[:]), filedigest.Digest{Hash: crypto.SHA1, Sum: string(s1[:])}},
		{"apk-tools 3's twenty bytes of a SHA-256", "xS", "Q1" + b64(s256[:20]), filedigest.Digest{Hash: crypto.SHA256, Sum: string(s256[:20])}},
		{"a whole SHA-256", "", "Q2" + b64(s256[:]), filedigest.Digest{Hash: crypto.SHA256, Sum: string(s256[:])}},
		{"an MD5 in hex", "", hex.EncodeToString(m5[:]), filedigest.Digest{Hash: crypto.MD5, Sum: string(m5[:])}},
		{"empty", "", "", none},
		{"a prefix alone", "", "Q1", none},
		{"short", "", "Q1" + b64(s1[:19]), none},
		{"long", "", "Q1" + b64(s256[:]), none},
		{"a short SHA-256", "", "Q2" + b64(s1[:]), none},
		{"not base64", "", "Q1" + strings.Repeat("!", 28), none},
		{"a digest and then something else", "", "Q1" + b64(s1[:]) + "!", none},
		{"another prefix", "", "Q3" + b64(s1[:]), none},
		{"hex of another length", "", hex.EncodeToString(s1[:]), none},
	} {
		db := "P:one\nV:1\n"
		if tc.flags != "" {
			db += "f:" + tc.flags + "\n"
		}
		db += "F:usr/bin\nM:0:0:755\nR:tool\na:0:0:755\nZ:" + tc.z + "\n\n"
		got, err := ParseFiles(strings.NewReader(db))
		if err != nil {
			t.Fatal(err)
		}
		if f := got["usr/bin/tool"]; f.Package != "one" || f.Digest != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, f, tc.want)
		}
	}
}

// A Z: line is about the R: line before it, in its own record, and the S
// flag is the record's.
func TestParseFiles_AChecksumIsItsOwnFiles(t *testing.T) {
	sum := func(b byte) string {
		return "Q1" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune(b)), 20)))
	}
	db := "P:one\nZ:" + sum('x') + "\nf:S\nF:a\nZ:" + sum('x') + "\nR:first\nZ:" + sum('1') + "\nR:second\nR:\nZ:" + sum('x') + "\nR:third\nZ:" + sum('3') + "\n" +
		"F:b\nZ:" + sum('x') + "\nR:fourth\n\nZ:" + sum('x') + "\nP:two\nF:c\nR:fifth\nZ:" + sum('5') + "\n" +
		// Two records with no blank line between them.
		"P:three\nZ:" + sum('x') + "\nf:S\nF:d\nR:sixth\nZ:" + sum('6') + "\nP:four\nF:e\nR:seventh\nZ:" + sum('7') + "\n"
	got, err := ParseFiles(strings.NewReader(db))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		hash crypto.Hash
		b    string
	}{
		"a/first": {crypto.SHA256, "1"}, "a/second": {}, "a/third": {crypto.SHA256, "3"}, "b/fourth": {},
		"c/fifth": {crypto.SHA1, "5"}, "d/sixth": {crypto.SHA256, "6"}, "e/seventh": {crypto.SHA1, "7"},
	}
	if len(got) != len(want) {
		t.Errorf("files = %v", got)
	}
	for p, w := range want {
		if d := got[p].Digest; d.Hash != w.hash || d.Sum != strings.Repeat(w.b, 20) {
			t.Errorf("%s: %+v, want %+v", p, d, w)
		}
	}
}
