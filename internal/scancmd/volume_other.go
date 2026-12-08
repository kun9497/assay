//go:build !windows

package scancmd

// volumeMountPath is Windows' concern: no other host has volume-GUID paths.
func volumeMountPath(p string) string { return p }
