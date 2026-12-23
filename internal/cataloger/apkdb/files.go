package apkdb

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// MaxFileListBytes bounds the file paths built from one installed database,
// summed over every record in it. A path is its directory's `F:` line joined
// to its own `R:` line, and the directory is written once, so the sum grows
// as the product of two sizes the file states: 2,000 names under one
// 20,000-byte directory are a 38 KB database and 40 MB of paths. The figure
// is D112's per-file one, 512 MiB; a real system's whole file list is tens
// of megabytes. A variable so a test can lower it.
var MaxFileListBytes int64 = 512 << 20

// ParseFiles reads the file ownership an apk installed database carries
// inline (D162): within a record, each `F:` line names a directory and each
// `R:` line after it a file in that directory. The result maps "dir/file"
// (no leading slash, as apk spells it) to the owning package's name -- the
// `P:` of the record the lines sit in. A record with no `P:` owns nothing;
// an `R:` before any `F:` is a malformed line and is skipped, like any other
// line Parse does not read. Paths past MaxFileListBytes in total are an
// error and no map: part of one would leave files with no owner and nothing
// to say why.
func ParseFiles(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	var (
		name, dir string
		built     int64
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			name, dir = "", ""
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
			name, dir = value, ""
		case 'F':
			dir = value
		case 'R':
			if name == "" || dir == "" || value == "" {
				continue
			}
			built += int64(len(dir) + 1 + len(value))
			if built > MaxFileListBytes {
				return nil, fmt.Errorf("its packages' file lists spell more than %d bytes of paths, the most this reader builds from one database", MaxFileListBytes)
			}
			out[dir+"/"+value] = name
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
