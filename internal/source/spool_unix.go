//go:build !windows

package source

import "os"

// unlinkedTemp is a temporary file with its name already removed: the open
// descriptor is the only way to it, and the kernel frees it when that closes,
// which a killed process does too. A scan interrupted mid-way leaves nothing.
func unlinkedTemp() (*os.File, error) {
	f, err := os.CreateTemp("", "assay-layer-*")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
