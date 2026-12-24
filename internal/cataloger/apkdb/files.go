package apkdb

import (
	"bufio"
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/kun9497/assay/internal/filedigest"
)

// MaxFileListBytes bounds the file paths built from one installed database,
// summed over every record in it. A path is its directory's `F:` line joined
// to its own `R:` line, and the directory is written once, so the sum grows
// as the product of two sizes the file states: 2,000 names under one
// 20,000-byte directory are a 38 KB database and 40 MB of paths. The figure
// is D112's per-file one, 512 MiB; a real system's whole file list is tens
// of megabytes. A variable so a test can lower it.
var MaxFileListBytes int64 = 512 << 20

// File is one file of the installed database: the package whose record lists
// it, and the digest the record states of its content, if it states one.
type File struct {
	Package string
	Digest  filedigest.Digest
}

// ParseFiles reads the file ownership an apk installed database carries
// inline (D162): within a record, each `F:` line names a directory and each
// `R:` line after it a file in that directory. The result maps "dir/file"
// (no leading slash, as apk spells it) to the owning package's name -- the
// `P:` of the record the lines sit in -- and the digest its `Z:` line
// states. A record with no `P:` owns nothing;
// an `R:` before any `F:` is a malformed line and is skipped, like any other
// line Parse does not read. Paths past MaxFileListBytes in total are an
// error and no map: part of one would leave files with no owner and nothing
// to say why.
func ParseFiles(r io.Reader) (map[string]File, error) {
	out := map[string]File{}
	var (
		name, dir string
		built     int64
		// file is the path of the last R: line, which a Z: line is about;
		// "" where there is none it can be about.
		file string
		// sha256160 is the record's own `f:` flag S: apk-tools 3 sets it for
		// a package whose digests are SHA-256 cut to twenty bytes, and
		// writes those behind the prefix of a SHA-1 (apk_db_fdb_read).
		sha256160 bool
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			name, dir, file, sha256160 = "", "", "", false
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || len(key) != 1 {
			continue
		}
		switch key[0] {
		case 'P':
			// A new record: its files start with its own F:, whatever the
			// previous record left (two records not parted by a blank
			// line, or an R: before any F:).
			name, dir, file, sha256160 = value, "", "", false
		case 'f':
			sha256160 = strings.Contains(value, "S")
		case 'F':
			dir, file = value, ""
		case 'R':
			file = ""
			if name == "" || dir == "" || value == "" {
				continue
			}
			built += int64(len(dir) + 1 + len(value))
			if built > MaxFileListBytes {
				return nil, fmt.Errorf("its packages' file lists spell more than %d bytes of paths, the most this reader builds from one database", MaxFileListBytes)
			}
			file = dir + "/" + value
			out[file] = File{Package: name}
		case 'Z':
			if file != "" {
				out[file] = File{Package: name, Digest: checksum(value, sha256160)}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// checksum reads the value of a `Z:` line, the digest of the file's content
// (of the link's target for a symlink). The forms are apk-tools' own:
//
//   - Q1 and base64 of twenty bytes: the SHA-1, which every 2.x release
//     writes (apk_blob_push_csum). In a record flagged S it is the first
//     twenty bytes of the SHA-256 instead: apk-tools 3 writes both through
//     apk_blob_push_hash, which goes by the length alone, and tells them
//     apart by that flag when it reads them back. Read as a SHA-1, no file
//     of such a package would be the package's.
//   - Q2 and base64 of thirty-two bytes: the whole SHA-256, which
//     apk_blob_pull_digest reads.
//   - thirty-two hex digits with no prefix: an MD5, which 2.x still writes
//     for a record that has one.
//
// Anything else states no digest. A value that cannot be read says nothing
// about the file, and least of all that it was replaced.
func checksum(v string, sha256160 bool) filedigest.Digest {
	switch {
	case strings.HasPrefix(v, "Q1"):
		h := crypto.SHA1
		if sha256160 {
			h = crypto.SHA256
		}
		return fromBase64(h, v[2:], crypto.SHA1.Size())
	case strings.HasPrefix(v, "Q2"):
		return fromBase64(crypto.SHA256, v[2:], crypto.SHA256.Size())
	}
	if b, err := hex.DecodeString(v); err == nil && len(b) == crypto.MD5.Size() {
		return filedigest.Digest{Hash: crypto.MD5, Sum: string(b)}
	}
	return filedigest.Digest{}
}

func fromBase64(h crypto.Hash, v string, size int) filedigest.Digest {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != size {
		return filedigest.Digest{}
	}
	return filedigest.Digest{Hash: h, Sum: string(b)}
}
