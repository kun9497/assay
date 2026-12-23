package rpmdb

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func lowerFileListBound(t *testing.T, n int64) {
	t.Helper()
	prev := MaxFileListBytes
	if prev != 512<<20 {
		t.Errorf("the bound is %d bytes before this test lowers it, want 512 MiB", prev)
	}
	MaxFileListBytes = n
	t.Cleanup(func() { MaxFileListBytes = prev })
}

// The paths one database's file lists spell are bounded in total, across its
// packages, and one byte past the bound fails the read: an ownership table
// cut short would leave files with no owner and nothing to say why.
func TestReadNDB_FileListsAreBoundedAcrossTheDatabase(t *testing.T) {
	// Two packages of 3 files, each path 100+2 bytes: 306 a package.
	dir := "/" + strings.Repeat("d", 98) + "/"
	list := func(first string) []byte {
		return fileListHeader(t, []string{first + "0", first + "1", first + "2"}, []string{dir}, []int32{0, 0, 0}, nevra()...)
	}
	db := buildNDB(t, 3, []ndbEntry{{pkgidx: 1, blob: list("a")}, {pkgidx: 2, blob: list("b")}})
	const total = 2 * 3 * 102

	lowerFileListBound(t, total)
	res, err := ReadNDB(db, "SLES:15.6", "Packages.db")
	if err != nil || len(res.Files) != 6 || len(res.Packages) != 2 {
		t.Fatalf("at the bound: %d files of %d packages, %v; want 6 of 2", len(res.Files), len(res.Packages), err)
	}
	MaxFileListBytes = total - 1
	res, err = ReadNDB(db, "SLES:15.6", "Packages.db")
	if !errors.Is(err, ErrNDB) || !strings.Contains(err.Error(), fmt.Sprintf("Packages.db: its packages' file lists spell more than %d bytes", total-1)) {
		t.Errorf("one byte past the bound: %v, want an ErrNDB naming it", err)
	}
	if len(res.Packages) != 0 || res.Files != nil {
		t.Errorf("a refused database still gave %d packages and %d files", len(res.Packages), len(res.Files))
	}
}

// The other two backends hold the same bound, over the real headers.
func TestReadBDBAndReadSQLite_FileListsAreBounded(t *testing.T) {
	for _, tc := range []struct {
		name, fixture string
		read          func([]byte) (Result, error)
		want          error
	}{
		{"BerkeleyDB", bdbFixture, func(b []byte) (Result, error) { return ReadBDB(b, "RHEL:8", "Packages") }, ErrBDB},
		{"SQLite", "testdata/rpmdb-files.sqlite", func(b []byte) (Result, error) { return ReadSQLite(b, WALAbsent, "RHEL:9", "rpmdb.sqlite") }, ErrSQLite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := os.ReadFile(tc.fixture)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tc.read(db)
			if err != nil {
				t.Fatal(err)
			}
			if res.fileBytes == 0 {
				t.Fatal("the fixture lists no files")
			}
			lowerFileListBound(t, res.fileBytes)
			if again, err := tc.read(db); err != nil || len(again.Files) != len(res.Files) {
				t.Errorf("at the bound: %d files, %v; want %d", len(again.Files), err, len(res.Files))
			}
			MaxFileListBytes--
			if _, err := tc.read(db); !errors.Is(err, tc.want) || !strings.Contains(err.Error(), "bytes of paths") {
				t.Errorf("one byte past the bound: %v, want %v naming it", err, tc.want)
			}
		})
	}
}

// The size is known from the parts: a header past the bound is refused
// before its paths are built.
func TestFileList_IsRefusedBeforeItIsBuilt(t *testing.T) {
	bases := make([]string, 2000)
	for i := range bases {
		bases[i] = fmt.Sprintf("%05d", i)
	}
	h := mustParse(t, fileListHeader(t, bases, []string{"/" + strings.Repeat("d", 9999)}, make([]int32, len(bases)), nevra()...))
	const size = 2000 * 10005
	if got := fileListOf(h).size(); got != size {
		t.Fatalf("size = %d, want %d", got, size)
	}
	lowerFileListBound(t, size-1)
	var r Result
	got := testing.AllocsPerRun(1, func() {
		if err := r.own(h, 0); err == nil {
			t.Error("own took a list past the bound")
		}
	})
	// The arrays are read (one string a name); the 2,000 paths are not made.
	if got > 3000 {
		t.Errorf("own allocated %.0f times for a list it refused", got)
	}
}
