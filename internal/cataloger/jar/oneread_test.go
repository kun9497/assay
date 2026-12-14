package jar

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
)

// The D196 follow-up: ReadOpen is the one read a Java archive gets. These
// drive it with a file served from memory whose size, time or sequential
// bytes move between the parse and the hash, the shape of a jar replaced
// during a scan.

type movingFile struct {
	rd    *bytes.Reader
	seq   io.ReadSeeker
	stats []movingInfo
	calls int
}

type movingInfo struct {
	size int64
	mod  time.Time
}

func (i movingInfo) Name() string       { return "moving.jar" }
func (i movingInfo) Size() int64        { return i.size }
func (i movingInfo) Mode() os.FileMode  { return 0o644 }
func (i movingInfo) ModTime() time.Time { return i.mod }
func (i movingInfo) IsDir() bool        { return false }
func (i movingInfo) Sys() any           { return nil }

var t0 = time.Unix(1700000000, 0)

func newMoving(data []byte, after ...movingInfo) *movingFile {
	return &movingFile{rd: bytes.NewReader(data), stats: append([]movingInfo{{int64(len(data)), t0}}, after...)}
}

func (f *movingFile) ReadAt(p []byte, off int64) (int, error) { return f.rd.ReadAt(p, off) }
func (f *movingFile) Read(p []byte) (int, error) {
	if f.seq != nil {
		return f.seq.Read(p)
	}
	return f.rd.Read(p)
}
func (f *movingFile) Seek(off int64, whence int) (int64, error) {
	if f.seq != nil {
		return f.seq.Seek(off, whence)
	}
	return f.rd.Seek(off, whence)
}
func (f *movingFile) Stat() (os.FileInfo, error) {
	i := f.stats[min(f.calls, len(f.stats)-1)]
	f.calls++
	return i, nil
}

func oneReadJar(t *testing.T, withPom bool) []byte {
	t.Helper()
	var inner bytes.Buffer
	iz := zip.NewWriter(&inner)
	w, _ := iz.Create("a/A.class")
	w.Write([]byte("class"))
	iz.Close()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if withPom {
		w, _ = zw.Create("META-INF/maven/g/a/pom.properties")
		w.Write([]byte("groupId=g\nartifactId=a\nversion=1.0\n"))
	}
	w, _ = zw.Create("lib/notnamed.jar")
	w.Write(inner.Bytes())
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// A stable file: packages, counts, names and the hash of the very bytes.
// The hash is taken when the archive names no package too (it used to be
// taken only to stamp packages, and the manifest's record was a second read).
func TestReadOpen_AStableArchiveIsHashedOnTheHandleItWasParsedFrom(t *testing.T) {
	for _, withPom := range []bool{true, false} {
		data := oneReadJar(t, withPom)
		a, err := ReadOpen(newMoving(data), "x.jar")
		if err != nil {
			t.Fatal(err)
		}
		if a.SHA256 != sumOf(data) {
			t.Errorf("withPom=%v: SHA256 = %q, want %s", withPom, a.SHA256, sumOf(data))
		}
		if len(a.Unidentified) != a.Stats.SkippedNoVersion || a.Stats.SkippedNoVersion == 0 {
			t.Errorf("withPom=%v: %d named, %d counted", withPom, len(a.Unidentified), a.Stats.SkippedNoVersion)
		}
		if withPom && (len(a.Packages) != 1 || a.Packages[0].Digests["sha256"] != sumOf(data)) {
			t.Errorf("packages = %+v, want g:a stamped with the archive's hash", a.Packages)
		}
	}
}

// Every way the file can be seen to move is a ChangedError naming the path,
// and nothing of the read is returned.
func TestReadOpen_AnArchiveThatMovesWhileReadIsAChangedError(t *testing.T) {
	data := oneReadJar(t, true)
	n := int64(len(data))
	for _, tc := range []struct {
		name string
		f    *movingFile
	}{
		{"time moved", newMoving(data, movingInfo{n, t0.Add(time.Nanosecond)})},
		{"size moved", newMoving(data, movingInfo{n - 1, t0})},
		{"more bytes under the hash", func() *movingFile {
			f := newMoving(data)
			f.seq = bytes.NewReader(append(append([]byte{}, data...), 0))
			return f
		}()},
		{"fewer bytes under the hash", func() *movingFile {
			f := newMoving(data)
			f.seq = bytes.NewReader(data[:n-1])
			return f
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := ReadOpen(tc.f, "x.jar")
			var ce *ChangedError
			if !errors.As(err, &ce) || ce.Path != "x.jar" {
				t.Fatalf("err = %v, want a ChangedError for x.jar", err)
			}
			if a.SHA256 != "" || a.Packages != nil || a.Unidentified != nil || a.Stats != (cyclonedx.Stats{}) {
				t.Errorf("a changed archive returned %+v", a)
			}
		})
	}
}

type failSeq struct{ io.ReadSeeker }

func (failSeq) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// The hash's read failing is the read's error, returned -- it used to leave
// the packages unstamped and the manifest's hash to a second read.
func TestReadOpen_AFailedHashReadIsAnError(t *testing.T) {
	data := oneReadJar(t, true)
	f := newMoving(data)
	f.seq = failSeq{bytes.NewReader(data)}
	if _, err := ReadOpen(f, "x.jar"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want the read's own error", err)
	}
}

func TestArchiveConsistent(t *testing.T) {
	if err := (Archive{}).Consistent(); err != nil {
		t.Errorf("empty archive: %v", err)
	}
	if err := (Archive{Stats: cyclonedx.Stats{SkippedNoVersion: 1}}).Consistent(); err == nil {
		t.Error("a count with no name passed")
	}
	if err := (Archive{Unidentified: []Unidentified{{}}}).Consistent(); err == nil {
		t.Error("a name with no count passed")
	}
	if err := (Archive{Stats: cyclonedx.Stats{SkippedNoVersion: 1}, Unidentified: []Unidentified{{}}}).Consistent(); err != nil {
		t.Errorf("one named and counted: %v", err)
	}
}
