//go:build !windows

package scancmd

// checkedLocalPath is Windows' concern (sarif_location_windows.go). On any
// other host a path names one file to every reader, so the path the scan was
// given is the path to write.
func checkedLocalPath(local string, isDir bool) (string, bool) { return local, true }

// selectorSurvives: the path written is the path typed, which the scan has
// just split into this directory and this selector.
func selectorSurvives(dir, selector string) bool { return true }
