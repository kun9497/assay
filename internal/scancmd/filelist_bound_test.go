package scancmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/apkdb"
	"github.com/kun9497/assay/internal/cataloger/rpmdb"
)

// A package database whose file lists spell more bytes of paths than the
// bound cannot be read, and the scan ends as it does over any other it
// cannot read: exit 2, no report, the database and the bound named. Without
// a bound a 38 KB database built 40 MB of paths, and each doubling of either
// count doubled it.
func TestRun_APackageDatabaseWhoseFileListsPassTheBoundIsRefused(t *testing.T) {
	// 4 files of 201 bytes: 804 of paths, whichever database spells them.
	dir := strings.Repeat("d", 199)
	apk := "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\nF:" + dir + "\nR:0\nR:1\nR:2\nR:3\n\n"
	rpm := buildNDBFixture(t, 2, []ndbFixtureEntry{{pkgidx: 1, header: rpmHeaderWithFiles("qa-rpm", "1.0", "1",
		[]string{"/" + dir[1:] + "/0", "/" + dir[1:] + "/1", "/" + dir[1:] + "/2", "/" + dir[1:] + "/3"})}})
	const total = 804

	for _, tc := range []struct {
		name, db string
		entries  []probeLayerEntry
		bound    *int64
	}{
		{"apk", apkDBPath, []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseAlpine319)}, {name: apkDBPath, body: []byte(apk)}}, &apkdb.MaxFileListBytes},
		{"rpm", "usr/lib/sysimage/rpm/Packages.db", []probeLayerEntry{{name: osReleasePath, body: []byte(osReleaseSLES15)}, {name: "usr/lib/sysimage/rpm/Packages.db", body: rpm}}, &rpmdb.MaxFileListBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := *tc.bound
			t.Cleanup(func() { *tc.bound = prev })

			*tc.bound = total - 1
			code, doc, stderr := scanD183(t, Options{}, tc.entries)
			if code != 2 || doc.InventoryScope.OSPackages != "" {
				t.Errorf("past the bound: exit = %d, osPackages = %q; want 2 and no report", code, doc.InventoryScope.OSPackages)
			}
			if !strings.Contains(stderr, tc.db) || !strings.Contains(stderr, fmt.Sprintf("more than %d bytes of paths", total-1)) {
				t.Errorf("stderr does not name the database and the bound:\n%s", stderr)
			}

			*tc.bound = total
			_, doc, stderr = scanD183(t, Options{}, tc.entries)
			if doc.InventoryScope.OSPackages == "" || strings.Contains(stderr, "bytes of paths") {
				t.Errorf("at the bound the database is not read:\n%s", stderr)
			}
		})
	}
}
