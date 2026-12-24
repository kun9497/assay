package apkdb

import (
	"fmt"
	"strings"
	"testing"
)

// The paths one installed database spells are bounded in total, across its
// records; one byte past the bound is an error and no map.
func TestParseFiles_IsBoundedAcrossTheDatabase(t *testing.T) {
	// Two records of 3 files, each path 100+1+2 bytes.
	dir := strings.Repeat("d", 100)
	db := "P:one\nF:" + dir + "\nR:a0\nR:a1\nR:a2\n\nP:two\nF:" + dir + "\nR:b0\nR:b1\nR:b2\n\n"
	const total = 2 * 3 * 103
	prev := MaxFileListBytes
	if prev != 512<<20 {
		t.Errorf("the bound is %d bytes, want 512 MiB", prev)
	}
	t.Cleanup(func() { MaxFileListBytes = prev })

	MaxFileListBytes = total
	if got, err := ParseFiles(strings.NewReader(db)); err != nil || len(got) != 6 || got[dir+"/b2"].Package != "two" {
		t.Errorf("at the bound: %d files, %v; want 6", len(got), err)
	}
	MaxFileListBytes = total - 1
	got, err := ParseFiles(strings.NewReader(db))
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d bytes of paths", total-1)) || got != nil {
		t.Errorf("one byte past the bound: %d files, %v; want no map and an error naming it", len(got), err)
	}
}
