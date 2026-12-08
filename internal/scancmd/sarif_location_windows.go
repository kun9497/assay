//go:build windows

package scancmd

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/source"
)

// checkedLocalPath returns the path to write a SARIF location from, and
// whether there is one (QA 2026-12-08).
//
// A Windows path does not name one file to every reader. Win32 drops a
// trailing dot or space from a name, takes some names for devices, and does
// neither under the extended-length prefix; a reader of a file URI may open
// its path either way (Python and .NET as Win32 does, Node as written). Two
// versions of this code decided which spellings were safe by looking at the
// string, and each left spellings that opened another file. So nothing is
// decided from the spelling here. A candidate path is opened both ways, as a
// reader would, and is written only when both are the file the scan read.
//
// The candidates, in order: the path as the scan was given it, which is what
// was written before and stays a relative path when it was one; then the
// file's own final path as Windows reports it, which is where a name Win32
// rewrote (`bill.cdx.json.` read as `bill.cdx.json`), a volume-GUID path and
// a device-prefixed path come out as an ordinary drive path. So does a
// drive-relative path (`C:sbom.json`) or a rooted one with no drive: a URI
// can carry neither a drive's current directory nor the current drive, so
// the typed form of those never passes. When neither candidate passes there
// is no safe location, and the caller says so.
//
// A path that cannot be opened at all is passed through: the scan has its
// own error for that, and there is nothing to compare with.
func checkedLocalPath(local string, isDir bool) (string, bool) {
	read, err := os.Stat(scanSpelling(local, isDir))
	if err != nil {
		return local, true
	}
	for _, candidate := range []string{local, finalPath(scanSpelling(local, isDir))} {
		if candidate != "" && everyReaderOpens(candidate, read) {
			return candidate, true
		}
	}
	return "", false
}

// scanSpelling is the path as the scan opens it. A directory is read through
// its children (`dir\go.mod`), and Win32 keeps a trailing space on a segment
// that is not the last, so the directory `proj ` is the one the scan reads
// where `proj ` alone would open `proj`. The separator makes the stat agree
// with the scan.
//
// A bare drive (`C:`) and an empty path are the current directory, on that
// drive or this one, and a separator straight after either would make it the
// root: the dot keeps it the directory the scan walks.
func scanSpelling(local string, isDir bool) string {
	if !isDir {
		return local
	}
	if local == "" || local == filepath.VolumeName(local) && strings.HasSuffix(local, ":") {
		return local + `.\`
	}
	if !strings.HasSuffix(local, `\`) && !strings.HasSuffix(local, "/") {
		return local + `\`
	}
	return local
}

// everyReaderOpens reports whether the path a URI for p carries is the file
// read, both to a reader that opens it as Win32 does and to one that opens
// it as written.
func everyReaderOpens(p string, read os.FileInfo) bool {
	abs := p
	if p == "" {
		return false
	}
	if filepath.VolumeName(p) == "" && !os.IsPathSeparator(p[0]) {
		// A relative reference, resolved against the directory of the run.
		wd, err := os.Getwd()
		if err != nil {
			return false
		}
		abs = filepath.Join(wd, p)
	} else {
		var ok bool
		if abs, ok = report.WindowsURIPath(p); !ok {
			return false
		}
	}
	written := `\\?\` + abs
	if strings.HasPrefix(abs, `\\`) {
		written = `\\?\UNC\` + abs[2:]
	}
	// A colon past the drive's names an alternate data stream. Every stream
	// of a file is the same file to SameFile, so `s.json:alt` and
	// `s.json:alt.` would pass as one while holding different content; a
	// stream is not something this check can tell apart, so it is not named.
	if strings.Contains(strings.TrimPrefix(abs, filepath.VolumeName(abs)), ":") {
		return false
	}
	for _, spelling := range []string{abs, written} {
		fi, err := os.Stat(spelling)
		if err != nil || !os.SameFile(fi, read) {
			return false
		}
	}
	return true
}

// finalPath is the path Windows itself reports for the file p opens, with a
// drive letter (`\\?\C:\dir\file`, `\\?\UNC\server\share\file`), or "" when
// it has none to give: a volume with no drive letter, or a file that does
// not open.
func finalPath(p string) string {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return ""
	}
	// No access rights: the handle is for asking the name, and
	// FILE_FLAG_BACKUP_SEMANTICS is what lets it be a directory's.
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return ""
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n])
		}
		buf = make([]uint16, n+1)
	}
}

// selectorSurvives reports whether an oci-dir: location written from dir and
// selector is read back as that directory and that selector (QA 2026-12-08).
//
// The question is asked of the string a reader will have, not of the one
// the scan had. The first check stat'ed `<dir>@<selector>` as the scan knew
// it, under the extended-length prefix, where `layout@stable.` is no
// directory. The location carries no prefix, and without one Windows drops
// the dot: beside a directory `layout@stable`, the written
// `oci-dir:C:/.../layout@stable.` was that directory, another layout with
// another image, and both scans exited 0. So the written path is given to
// the function a scan splits it with, and must come back as the directory
// it was written from.
func selectorSurvives(dir, selector string) bool {
	written := dir
	if filepath.VolumeName(dir) != "" || os.IsPathSeparator(dir[0]) {
		var ok bool
		if written, ok = report.WindowsURIPath(dir); !ok {
			return false
		}
	}
	return source.LayoutPath(written+selector) == written
}
