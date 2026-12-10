//go:build windows

package source

import (
	"testing"

	"golang.org/x/sys/windows"
)

// The portable test opens the held file with os.Open, which Windows refuses
// for any delete-on-close file because Go does not offer to share deletion.
// A process that does offer every kind of sharing is the one the empty share
// mode is there for, so this asks the way such a process would.
func TestUnlinkedTemp_NoOtherHandleCanBeOpened(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	f, err := unlinkedTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err == nil {
		windows.CloseHandle(h)
		t.Fatal("a second handle to the held file was opened")
	}
}
