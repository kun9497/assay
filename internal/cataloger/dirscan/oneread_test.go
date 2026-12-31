package dirscan

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/jar"
)

// The D196 follow-up (crosscheck db37d0c3, P1). A Java archive was read three
// times -- once for its packages and counts, once for the names of what it
// could not identify, once for its hash -- and every lockfile twice, once by
// its parser and once for its hash. A file replaced during a scan produced a
// report whose list said one thing and whose count another: a jar's
// unidentified unit named with nothing counted not evaluated, exit 0 under
// --fail-on-incomplete. These tests stand in a file whose bytes on disk are
// not the bytes the scan is served, through the openManifest seam, so the
// shape is deterministic: what is recorded must all be what one open served.

// memFile is an open manifest served from memory. stats are returned in turn
// by Stat, the last repeating, so a test can move the size or the time between
// the look before a read and the look after it; seq, when set, is what a
// sequential Read returns instead of data -- a file rewritten between the
// parse's reads at offsets and the hash's read from the start.
type memFile struct {
	data  []byte
	seq   *bytes.Reader
	rd    *bytes.Reader
	stats []memInfo
	calls int
}

type memInfo struct {
	size int64
	mod  time.Time
}

func (i memInfo) Name() string       { return "mem" }
func (i memInfo) Size() int64        { return i.size }
func (i memInfo) Mode() os.FileMode  { return 0o644 }
func (i memInfo) ModTime() time.Time { return i.mod }
func (i memInfo) IsDir() bool        { return false }
func (i memInfo) Sys() any           { return nil }

func newMemFile(data []byte) *memFile {
	return &memFile{data: data, rd: bytes.NewReader(data),
		stats: []memInfo{{size: int64(len(data)), mod: time.Unix(1700000000, 0)}}}
}

func (f *memFile) ReadAt(p []byte, off int64) (int, error) { return f.rd.ReadAt(p, off) }
func (f *memFile) Read(p []byte) (int, error) {
	if f.seq != nil {
		return f.seq.Read(p)
	}
	return f.rd.Read(p)
}
func (f *memFile) Seek(off int64, whence int) (int64, error) {
	if f.seq != nil {
		return f.seq.Seek(off, whence)
	}
	return f.rd.Seek(off, whence)
}
func (f *memFile) Stat() (os.FileInfo, error) {
	i := f.stats[min(f.calls, len(f.stats)-1)]
	f.calls++
	return i, nil
}
func (f *memFile) Close() error { return nil }

// serve replaces openManifest for the test: a path in files is served from
// memory, any other from disk, and every open is counted by path.
func serve(t *testing.T, files map[string]func() *memFile) map[string]int {
	t.Helper()
	opens := map[string]int{}
	prev := openManifest
	openManifest = func(path string) (manifestFile, error) {
		opens[filepath.Base(filepath.Dir(path))+"/"+filepath.Base(path)]++
		for name, mk := range files {
			if strings.HasSuffix(filepath.ToSlash(path), "/"+name) {
				return mk(), nil
			}
		}
		return prev(path)
	}
	t.Cleanup(func() { openManifest = prev })
	return opens
}

// jarWithUnnamed is an archive naming one Maven package beside a nested
// archive that names none: one unit cataloged, one unidentified.
func jarWithUnnamed(t *testing.T) []byte {
	t.Helper()
	var inner bytes.Buffer
	iz := zip.NewWriter(&inner)
	w, _ := iz.Create("a/A.class")
	w.Write([]byte("class"))
	if err := iz.Close(); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ = zw.Create("META-INF/maven/org.example/oneread/pom.properties")
	w.Write([]byte("groupId=org.example\nartifactId=oneread\nversion=1.0\n"))
	w, _ = zw.Create("lib/notnamed.jar")
	w.Write(inner.Bytes())
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// The reviewer's "extra" direction: the archive on disk names nothing it
// cannot identify, the one the scan is served does. Everything recorded --
// the packages, the count, the list and the hash -- must be the served
// archive's, from one open.
func TestParse_AJarIsOpenedOnceAndEverythingRecordedIsOfThatRead(t *testing.T) {
	served := jarWithUnnamed(t)
	onDisk := buildJar(t, "org.example", "ondisk", "2.0")
	root := writeTree(t, map[string]string{"app/current.jar": string(onDisk)})
	opens := serve(t, map[string]func() *memFile{"app/current.jar": func() *memFile { return newMemFile(served) }})

	target, stats, mf, err := Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	if opens["app/current.jar"] != 1 {
		t.Errorf("current.jar opened %d times, want once", opens["app/current.jar"])
	}
	if len(mf.Unread) != 0 {
		t.Fatalf("Unread = %+v, want none", mf.Unread)
	}
	if len(mf.UnidentifiedArchives) != 1 || stats.SkippedNoVersion != 1 {
		t.Errorf("unidentified %d named, %d counted; want the served archive's 1 and 1: %+v",
			len(mf.UnidentifiedArchives), stats.SkippedNoVersion, mf.UnidentifiedArchives)
	}
	if len(mf.UnidentifiedArchives) == 1 {
		if u := mf.UnidentifiedArchives[0]; u.Path != "app/current.jar" || u.Entry != "lib/notnamed.jar" {
			t.Errorf("unidentified = %+v, want app/current.jar lib/notnamed.jar", u)
		}
	}
	if len(target.Packages) != 1 || target.Packages[0].Name != "org.example:oneread" {
		t.Errorf("packages = %+v, want the served archive's org.example:oneread", target.Packages)
	}
	if len(mf.Read) != 1 || mf.Read[0].SHA256 != hexSum(served) {
		t.Errorf("Read = %+v, want SHA256 %s, the served bytes' (disk holds %s)", mf.Read, hexSum(served), hexSum(onDisk))
	}
	if len(target.Packages) == 1 && target.Packages[0].Digests["sha256"] != hexSum(served) {
		t.Errorf("package digest = %v, want the served bytes' %s", target.Packages[0].Digests, hexSum(served))
	}
}

// A jar whose size or time moved between the look before the read and the
// look after it is unread, Failed, with the change named -- never a record
// whose packages are of one file and whose hash is of another. The lockfile
// beside it is still read: one file changing costs only that file.
func TestParse_AJarThatChangesWhileReadIsAFailedUnread(t *testing.T) {
	served := jarWithUnnamed(t)
	for _, tc := range []struct {
		name  string
		after memInfo
		grown bool
	}{
		{"time moved", memInfo{size: int64(len(served)), mod: time.Unix(1700000001, 0)}, false},
		{"size moved", memInfo{size: int64(len(served)) + 1, mod: time.Unix(1700000000, 0)}, false},
		{"grew under the hash", memInfo{size: int64(len(served)), mod: time.Unix(1700000000, 0)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeTree(t, map[string]string{
				"app/current.jar":  string(served),
				"requirements.txt": "Django==3.2.12\n",
			})
			serve(t, map[string]func() *memFile{"app/current.jar": func() *memFile {
				f := newMemFile(served)
				f.stats = append(f.stats, tc.after)
				if tc.grown {
					f.seq = bytes.NewReader(append(append([]byte{}, served...), 'x'))
				}
				return f
			}})
			target, stats, mf, err := Parse(root)
			if err != nil {
				t.Fatal(err)
			}
			want := (&jar.ChangedError{Path: filepath.Join(root, "app", "current.jar")}).Error()
			if len(mf.Unread) != 1 || mf.Unread[0].Path != "app/current.jar" || !mf.Unread[0].Failed || mf.Unread[0].Reason != want {
				t.Fatalf("Unread = %+v, want app/current.jar Failed %q", mf.Unread, want)
			}
			if len(mf.UnidentifiedArchives) != 0 || stats.SkippedNoVersion != 0 {
				t.Errorf("a changed archive left %d named and %d counted unidentified", len(mf.UnidentifiedArchives), stats.SkippedNoVersion)
			}
			for _, r := range mf.Read {
				if r.Path == "app/current.jar" {
					t.Errorf("a changed archive was recorded read: %+v", r)
				}
			}
			var django bool
			for _, p := range target.Packages {
				if strings.Contains(p.Name, "oneread") {
					t.Errorf("a changed archive's package was kept: %+v", p)
				}
				django = django || strings.EqualFold(p.Name, "django")
			}
			if !django {
				t.Error("requirements.txt beside the changed archive was not read")
			}
		})
	}
}

// The list and the count are equal by construction in jar's parser; the
// aggregation holds it anyway, so an archive whose two disagree is unread
// rather than reported. Both directions: a count with no name (the reviewer's
// notEvaluated 1, list empty) and a name with no count (list 1, exit 0).
func TestParse_AnArchiveWhoseListIsNotItsCountIsAFailedUnread(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    jar.Archive
	}{
		{"counted, not named", jar.Archive{Stats: cyclonedx.Stats{Components: 1, SkippedNoVersion: 1}, SHA256: "aa"}},
		{"named, not counted", jar.Archive{Unidentified: []jar.Unidentified{{Reason: jar.ReasonNoPomProperties}}, SHA256: "aa"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"app/current.jar": string(jarWithUnnamed(t))})
			prev := readJar
			readJar = func(*jar.Scan, jar.File, string, ...string) (jar.Archive, error) { return tc.a, nil }
			t.Cleanup(func() { readJar = prev })
			_, stats, mf, err := Parse(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(mf.Unread) != 1 || !mf.Unread[0].Failed || !strings.Contains(mf.Unread[0].Reason, "counted as unidentified") {
				t.Fatalf("Unread = %+v, want the archive Failed with its list and count named", mf.Unread)
			}
			if len(mf.UnidentifiedArchives) != 0 || stats.SkippedNoVersion != 0 || len(mf.Read) != 0 {
				t.Errorf("an inconsistent archive was reported: %d named, %d counted, Read %+v",
					len(mf.UnidentifiedArchives), stats.SkippedNoVersion, mf.Read)
			}
		})
	}
}

// Every lockfile kind: opened once, and everything recorded is of the bytes
// that open served. The file on disk holds a line that is no manifest at all;
// the scan is served a valid one. A package at the manifest's path can only
// have come from the served bytes, and the recorded hash must be theirs: a
// parser that read the file itself, or a hash taken by a second read, would
// see the disk's line instead.
func TestParse_EveryLockfileIsHashedFromTheBytesItsParserRead(t *testing.T) {
	served := map[string]string{
		"gomod/go.mod":               "module example.com/x\n\ngo 1.22\n\nrequire gopkg.in/yaml.v2 v2.2.1\n",
		"npm/package-lock.json":      `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/lodash":{"version":"4.17.11"}}}`,
		"shrink/npm-shrinkwrap.json": shrinkwrap,
		"req/requirements.txt":       "Django==3.2.12\n",
		"poetry/poetry.lock":         "[[package]]\nname = \"django\"\nversion = \"3.2.12\"\n",
		"yarn/yarn.lock":             yarnV1,
		"berry/yarn.lock":            yarnBerryCallerFixture,
		"cargo/Cargo.lock":           cargoLock,
		"pipfile/Pipfile.lock":       pipfileLock,
		"uv/uv.lock":                 uvLock,
		"gem/Gemfile.lock":           gemfileLock,
		"composer/composer.lock":     composerLock,
		"nuget/packages.lock.json":   nugetLock,
		"pnpm/pnpm-lock.yaml":        pnpmCallerFixture,
	}
	const onDisk = "the bytes on disk are not this manifest\n"
	disk := map[string]string{}
	mk := map[string]func() *memFile{}
	for name, body := range served {
		disk[name] = onDisk
		mk[name] = func() *memFile { return newMemFile([]byte(body)) }
	}
	root := writeTree(t, disk)
	opens := serve(t, mk)

	target, _, mf, err := Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(mf.Unread) != 0 {
		t.Fatalf("Unread = %+v, want every served manifest read", mf.Unread)
	}
	got := map[string]string{}
	for _, r := range mf.Read {
		got[r.Path] = r.SHA256
	}
	pkgsAt := map[string]int{}
	for _, p := range target.Packages {
		pkgsAt[p.Locations[0].Path]++
	}
	for name, b := range served {
		if got[name] != hexSum([]byte(b)) {
			t.Errorf("%s: SHA256 = %q, want %s, the served bytes' (disk %s)", name, got[name], hexSum([]byte(b)), hexSum([]byte(onDisk)))
		}
		if opens[name] != 1 {
			t.Errorf("%s opened %d times, want once", name, opens[name])
		}
		if pkgsAt[name] == 0 {
			t.Errorf("%s: no package from the served bytes", name)
		}
	}
}

// A read that fails after the open is an unread manifest, Failed, carrying
// the error -- never a record with an empty hash.
func TestParse_ALockfileWhoseReadFailsIsAFailedUnread(t *testing.T) {
	root := writeTree(t, map[string]string{"npm/package-lock.json": `{"lockfileVersion":3,"packages":{}}`})
	prev := openManifest
	openManifest = func(string) (manifestFile, error) { return failingFile{}, nil }
	t.Cleanup(func() { openManifest = prev })
	_, _, mf, err := Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(mf.Unread) != 1 || !mf.Unread[0].Failed || !strings.Contains(mf.Unread[0].Reason, errFailingRead.Error()) || len(mf.Read) != 0 {
		t.Errorf("Unread = %+v, Read = %+v; want the lockfile Failed with the read's error", mf.Unread, mf.Read)
	}
}

var errFailingRead = io.ErrClosedPipe

type failingFile struct{}

func (failingFile) ReadAt([]byte, int64) (int, error) { return 0, errFailingRead }
func (failingFile) Read([]byte) (int, error)          { return 0, errFailingRead }
func (failingFile) Seek(int64, int) (int64, error)    { return 0, nil }
func (failingFile) Stat() (os.FileInfo, error)        { return memInfo{}, nil }
func (failingFile) Close() error                      { return nil }

// pnpm's decoder stops at a later document it cannot decode and keeps what it
// read before it. The rest of the file is still drained into the hash, so the
// recorded digest is of the whole file the decode read from, not of whatever
// prefix the decoder's buffer happened to reach.
func TestParse_APnpmLockStoppedEarlyIsStillHashedWhole(t *testing.T) {
	body := pnpmCallerFixture + "---\n" + "a: b: c\n" + strings.Repeat("# padding past any read buffer\n", 1<<13)
	root := writeTree(t, map[string]string{"pnpm/pnpm-lock.yaml": body})
	_, _, mf, err := Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(mf.Unread) != 0 || len(mf.Read) != 1 {
		t.Fatalf("Read = %+v, Unread = %+v; want the lockfile read", mf.Read, mf.Unread)
	}
	if mf.Read[0].SHA256 != hexSum([]byte(body)) {
		t.Errorf("SHA256 = %s, want the whole file's %s", mf.Read[0].SHA256, hexSum([]byte(body)))
	}
	var sawStop bool
	for _, u := range mf.Unusable {
		sawStop = sawStop || strings.HasPrefix(u.Line, "(document")
	}
	if !sawStop {
		t.Errorf("Unusable = %+v; the fixture's second document did not stop the decoder, so it tests nothing", mf.Unusable)
	}
}

// A whole-read lockfile is read into a buffer sized once from the open file's
// Stat, as os.ReadFile sizes its own; io.ReadAll over the hash grew by append
// and peaked about 1.5x higher on a 286 MiB requirements.txt. A Stat that
// understates is only an estimate: a file that grows past it is still read
// whole, and hashed whole, from the one open. The package that proves it sits
// past the stated size, so a read held to the estimate cannot reach it.
func TestParse_ALockfileLargerThanItsStatIsReadAndHashedWhole(t *testing.T) {
	body := strings.Repeat("# padding past the stated size and the 512-byte floor\n", 64) + "Django==3.2.12\n"
	root := writeTree(t, map[string]string{"req/requirements.txt": "the bytes on disk are not this manifest\n"})
	serve(t, map[string]func() *memFile{"req/requirements.txt": func() *memFile {
		f := newMemFile([]byte(body))
		f.stats = []memInfo{{size: 16, mod: time.Unix(1700000000, 0)}}
		return f
	}})
	target, _, mf, err := Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(mf.Unread) != 0 || len(mf.Read) != 1 {
		t.Fatalf("Read = %+v, Unread = %+v; want the lockfile read", mf.Read, mf.Unread)
	}
	if mf.Read[0].SHA256 != hexSum([]byte(body)) {
		t.Errorf("SHA256 = %s, want the whole served file's %s", mf.Read[0].SHA256, hexSum([]byte(body)))
	}
	if len(target.Packages) != 1 || !strings.EqualFold(target.Packages[0].Name, "django") {
		t.Errorf("packages = %+v, want django from past the stated size", target.Packages)
	}
}

// The buffer is allocated once at the stated size plus the byte that reads
// EOF, so a file whose Stat is right is never copied to grow it. A read that
// ignored Stat would start small and finish with a capacity that is not this.
func TestReadWhole_SizesItsBufferFromStat(t *testing.T) {
	body := bytes.Repeat([]byte("Django==3.2.12\n"), 1000)
	h := sha256.New()
	data, err := readWhole(newMemFile(body), h)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, body) {
		t.Fatalf("read %d bytes, want the file's %d", len(data), len(body))
	}
	if cap(data) != len(body)+1 {
		t.Errorf("cap = %d, want %d: the stated size plus one, allocated once", cap(data), len(body)+1)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != hexSum(body) {
		t.Errorf("hash = %s, want %s", got, hexSum(body))
	}
}

// The caller's half of the sizing rule: what Parse hands a byte parser is the
// buffer allocated once at the file's stated size plus one. A dispatch that
// read with io.ReadAll again would hand over a buffer grown by append, whose
// capacity is not this.
func TestParse_ALockfilesParserIsHandedABufferSizedFromStat(t *testing.T) {
	body := strings.Repeat("Django==3.2.12\n", 1000)
	root := writeTree(t, map[string]string{"req/requirements.txt": body})
	serve(t, map[string]func() *memFile{"req/requirements.txt": func() *memFile { return newMemFile([]byte(body)) }})
	prev := byteParsers[KindRequirements]
	gotLen, gotCap := -1, -1
	byteParsers[KindRequirements] = func(full, rel string, data []byte) (parsed, error) {
		gotLen, gotCap = len(data), cap(data)
		return prev(full, rel, data)
	}
	t.Cleanup(func() { byteParsers[KindRequirements] = prev })
	if _, _, _, err := Parse(root); err != nil {
		t.Fatal(err)
	}
	if gotLen != len(body) || gotCap != len(body)+1 {
		t.Errorf("parser got len %d cap %d, want len %d cap %d", gotLen, gotCap, len(body), len(body)+1)
	}
}
