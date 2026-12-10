//go:build windows

package source

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// unlinkedTemp is a temporary file Windows deletes when its one handle
// closes, which a killed process's does too. A name cannot be removed while
// the file is open here, so this is the equivalent of the Unix unlink: opened
// with no sharing, so nothing else can open it, and FILE_FLAG_DELETE_ON_CLOSE.
// A scan interrupted mid-way leaves nothing.
func unlinkedTemp() (*os.File, error) {
	dir := os.TempDir()
	var last error
	for range 16 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		name := filepath.Join(dir, "assay-layer-"+hex.EncodeToString(b[:]))
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, nil, windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
		if err == nil {
			return os.NewFile(uintptr(h), name), nil
		}
		last = err
		if !errors.Is(err, windows.ERROR_FILE_EXISTS) {
			break
		}
	}
	return nil, &os.PathError{Op: "create", Path: dir, Err: last}
}
