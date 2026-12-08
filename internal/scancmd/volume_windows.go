//go:build windows

package scancmd

import (
	"strings"

	"golang.org/x/sys/windows"
)

// volumeMountPath rewrites a volume-GUID path, `\\?\Volume{...}\dir\file`,
// to the same file under one of the volume's mount points (`C:\dir\file`),
// or returns it unchanged when the volume has none or the lookup fails (QA
// 2026-12-08).
//
// The scan reads such a path as given. Its URI is the difficulty: measured,
// `file:////%3F/Volume%7B...%7D/...` opens the file in Python and is refused
// by Node's fileURLToPath and by .NET's Uri, while `file:///C:/...` opens the
// same file in all three. An unmounted volume keeps the first form: it fails
// in two readers, and opens another file in none.
func volumeMountPath(p string) string {
	const prefix = `\\?\Volume{`
	if len(p) < len(prefix) || !strings.EqualFold(p[:len(prefix)], prefix) {
		return p
	}
	end := strings.Index(p, `}\`)
	if end < 0 {
		return p
	}
	volume, rest := p[:end+2], p[end+2:]
	name, err := windows.UTF16PtrFromString(volume)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_PATH+1)
	var n uint32
	if err := windows.GetVolumePathNamesForVolumeName(name, &buf[0], uint32(len(buf)), &n); err != nil {
		return p
	}
	// A list of NUL-terminated strings ending in an empty one. A drive root
	// (`C:\`) is preferred to a folder the volume is mounted on.
	mount := ""
	for start, i := 0, 0; i < len(buf) && i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		s := windows.UTF16ToString(buf[start:i])
		start = i + 1
		if s == "" {
			break
		}
		if mount == "" || len(s) == 3 && len(mount) != 3 {
			mount = s
		}
	}
	if mount == "" {
		return p
	}
	if !strings.HasSuffix(mount, `\`) {
		mount += `\`
	}
	return mount + rest
}
