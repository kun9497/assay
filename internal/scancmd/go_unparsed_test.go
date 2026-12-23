package scancmd

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (d d183Doc) goState() string {
	for _, a := range d.InventoryScope.ApplicationScope {
		if a.Ecosystem == "Go" {
			return a.State
		}
	}
	return ""
}

// damagedModuleText returns bin with the first dependency line of every copy
// of its module text reduced to one column, which debug.ParseBuildInfo
// refuses. The file's size, sections and build-info blob are otherwise as
// the linker wrote them.
func damagedModuleText(t *testing.T, bin []byte) []byte {
	t.Helper()
	const tab, lf = 9, 10
	line := []byte("dep" + string(rune(tab)) + "go.etcd.io/bbolt" + string(rune(tab)))
	bad := append([]byte(nil), bin...)
	copies := 0
	for at := 0; ; copies++ {
		i := bytes.Index(bin[at:], line)
		if i < 0 {
			break
		}
		at += i + len(line)
		for j := at - 1; bad[j] != lf; j++ {
			if bad[j] == tab {
				bad[j] = ' '
			}
		}
	}
	if copies == 0 {
		t.Fatal("the fixture holds no module text to damage")
	}
	return bad
}

// withoutBuildInfo returns bin with the build-info magic gone: the same ELF,
// as a program no Go linker wrote would be.
func withoutBuildInfo(t *testing.T, bin []byte) []byte {
	t.Helper()
	magic := []byte(" Go buildinf:")
	if !bytes.Contains(bin, magic) {
		t.Fatal("the fixture holds no build-info magic")
	}
	return bytes.ReplaceAll(bin, magic, bytes.Repeat([]byte("x"), len(magic)))
}

// pointerHeaderBinary rewrites bin's build-info blob as a toolchain before
// Go 1.18 laid it out: the header points at two Go string headers, and they
// at the strings. Its main module is versioned, so nothing in it is a
// counted skip.
func pointerHeaderBinary(t *testing.T, bin []byte) []byte {
	t.Helper()
	at := bytes.Index(bin, []byte(" Go buildinf:")) - 1
	f, err := elf.NewFile(bytes.NewReader(bin))
	if at < 0 || err != nil {
		t.Fatalf("no build info in the fixture (%d, %v)", at, err)
	}
	var addr uint64
	for _, p := range f.Progs {
		if off := uint64(at); p.Type == elf.PT_LOAD && off >= p.Off && off < p.Off+p.Filesz {
			addr = p.Vaddr + off - p.Off
		}
	}
	const vers = "go1.17.13"
	mark := strings.Repeat("0", 16)
	mod := mark + "path\texample.test/old\nmod\texample.test/old\tv1.0.0\t\ndep\tgo.etcd.io/bbolt\tv1.3.0\t\n" + mark
	old := append([]byte(nil), bin...)
	old[at+14], old[at+15] = 8, 0
	put := func(off int, v uint64) { binary.LittleEndian.PutUint64(old[at+off:], v) }
	put(16, addr+32)
	put(24, addr+48)
	put(32, addr+64)
	put(40, uint64(len(vers)))
	put(48, addr+64+uint64(len(vers)))
	put(56, uint64(len(mod)))
	copy(old[at+64:], vers+mod)
	if bi, err := buildinfo.Read(bytes.NewReader(old)); err != nil || bi.GoVersion != vers || len(bi.Deps) != 1 {
		t.Fatalf("debug/buildinfo does not read the fixture: %v, %v", bi, err)
	}
	return old
}

// D180 stage 2: a Go binary whose build info is there and does not parse is
// listed unread, wherever it stands and whichever reader had it. It was
// dropped as "not a Go binary": no package, no unread entry, a Go scope of
// `none` and exit 0 under --fail-on-incomplete, where the same file as a
// file: target is exit 2.
func TestRun_AGoBinaryWhoseBuildInfoDoesNotParseIsUnread(t *testing.T) {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	bad, notGo := damagedModuleText(t, bin), withoutBuildInfo(t, bin)

	for _, name := range []string{
		"srv/damaged",             // read from the stream
		"usr/bin/damaged",         // read whole
		"usr/bin/damaged.jar",     // read whole, under an archive's name
		"srv/damaged-archive.jar", // from the stream, under an archive's name
	} {
		t.Run(name, func(t *testing.T) {
			code, doc, stderr := scanD183(t, Options{FailOnIncomplete: true},
				append(alpineLayer(), probeLayerEntry{name: name, body: bad, mode: 0o755}))
			if code != 2 {
				t.Errorf("exit = %d, want 2\n%s", code, stderr)
			}
			if len(doc.Unread) != 1 || doc.Unread[0].Path != name ||
				doc.Unread[0].Reason != "executable whose Go build info could not be read: could not parse Go build info: line 3: expected 2 or 3 columns; got 1" {
				t.Errorf("unread = %+v, want %s with the parser's reason", doc.Unread, name)
			}
			if doc.goState() != "partial" {
				t.Errorf("Go scope = %q, want partial", doc.goState())
			}
			if doc.Summary.TargetIncomplete != 1 {
				t.Errorf("targetIncomplete = %d, want 1", doc.Summary.TargetIncomplete)
			}
			if !strings.Contains(stderr, "not read: "+name+" (executable whose Go build info") {
				t.Errorf("stderr does not name the file:\n%s", stderr)
			}
		})
	}

	// An executable with no build info is still passed over without a word.
	for _, name := range []string{"srv/cprogram", "usr/bin/cprogram"} {
		t.Run(name, func(t *testing.T) {
			code, doc, stderr := scanD183(t, Options{FailOnIncomplete: true},
				append(alpineLayer(), probeLayerEntry{name: name, body: notGo, mode: 0o755}))
			if code != 0 || len(doc.Unread) != 0 || doc.goState() != "none" {
				t.Errorf("exit = %d, unread = %+v, Go scope = %q; want 0, none, none\n%s", code, doc.Unread, doc.goState(), stderr)
			}
		})
	}

	// The file: target the contract is held against.
	path := filepath.Join(t.TempDir(), "damaged")
	if err := os.WriteFile(path, bad, 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := Run(t.Context(), probeDB(t), "file:"+path, Options{}, &out, &errOut); code != 2 {
		t.Errorf("file: target exit = %d, want 2", code)
	}
}

// Rule 5 stands: outside the bin directories a binary an OS package
// installed is the OS inventory's, damaged or not. Directly in one it is
// read whoever owns it (D162), and so listed.
func TestRun_AnOwnedBinaryWhoseBuildInfoDoesNotParse(t *testing.T) {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	bad := damagedModuleText(t, bin)
	for _, tc := range []struct {
		dir, state string
		unread     int
	}{{"srv", "read", 0}, {"usr/bin", "partial", 1}} {
		t.Run(tc.dir, func(t *testing.T) {
			_, doc, stderr := scanD183(t, Options{}, []probeLayerEntry{
				{name: osReleasePath, body: []byte(osReleaseAlpine319)},
				{name: apkDBPath, body: []byte("P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\nF:" + tc.dir + "\nR:owned\n\n")},
				{name: tc.dir + "/owned", body: bad, mode: 0o755},
			})
			if len(doc.Unread) != tc.unread || doc.goState() != tc.state {
				t.Errorf("unread = %+v, Go scope = %q; want %d and %q\n%s", doc.Unread, doc.goState(), tc.unread, tc.state, stderr)
			}
		})
	}
}

// withoutSections returns bin with its section header table gone, as sstrip
// leaves a binary. In a position-independent one debug/buildinfo then looks
// for the build info in the wrong segment and says "not a Go executable".
func withoutSections(t *testing.T, bin []byte) []byte {
	t.Helper()
	b := append([]byte(nil), bin...)
	binary.LittleEndian.PutUint64(b[0x28:], 0) // e_shoff
	binary.LittleEndian.PutUint16(b[0x3c:], 0) // e_shnum
	binary.LittleEndian.PutUint16(b[0x3e:], 0) // e_shstrndx
	if _, err := buildinfo.Read(bytes.NewReader(b)); err == nil {
		t.Fatal("debug/buildinfo reads the fixture, so it shows nothing")
	}
	return b
}

// Review of the change above: a Go binary whose build info is intact, but
// which debug/buildinfo cannot locate, was listed unread in a bin directory
// and read in full anywhere else. One file is one answer.
func TestRun_AGoBinaryDebugBuildinfoCannotLocateIsReadInABinDirectory(t *testing.T) {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t, "-buildmode=pie"))
	if err != nil {
		t.Fatal(err)
	}
	stripped := withoutSections(t, bin)
	for _, name := range []string{"srv/stripped", "usr/bin/stripped", "usr/bin/stripped.jar"} {
		t.Run(name, func(t *testing.T) {
			_, doc, stderr := scanD183(t, Options{}, append(alpineLayer(), probeLayerEntry{name: name, body: stripped, mode: 0o755}))
			if len(doc.Unread) != 0 || doc.goState() != "read" {
				t.Errorf("unread = %+v, Go scope = %q; want none and read", doc.Unread, doc.goState())
			}
			bbolt := 0
			for _, f := range doc.Findings {
				if f.Package.Name == "go.etcd.io/bbolt" {
					bbolt++
				}
			}
			if bbolt == 0 {
				t.Errorf("no finding on the linked module:\n%s", stderr)
			}
			// D183: its unversioned main module is counted and named.
			if u := doc.goUnversioned(); len(u) != 1 || u[0] != name+" (example.test/probed)" || doc.Summary.TargetIncomplete != 1 {
				t.Errorf("unversioned = %v, targetIncomplete = %d; want the main module, 1", u, doc.Summary.TargetIncomplete)
			}
		})
	}

	// Located by the search and still not parsed: unread, for that reason.
	code, doc, stderr := scanD183(t, Options{FailOnIncomplete: true},
		append(alpineLayer(), probeLayerEntry{name: "usr/bin/both", body: withoutSections(t, damagedModuleText(t, bin)), mode: 0o755}))
	if code != 2 || len(doc.Unread) != 1 || !strings.HasSuffix(doc.Unread[0].Reason, "line 3: expected 2 or 3 columns; got 1") {
		t.Errorf("exit = %d, unread = %+v; want 2 and the parser's reason\n%s", code, doc.Unread, stderr)
	}
}

// A file held whole is not described as a stream. The inline flag is cleared
// on a current binary, so the header is read as one written before Go 1.18
// and its pointers lead nowhere.
func TestRun_AnUnreadablePointerHeaderInABinDirectory(t *testing.T) {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	bin[bytes.Index(bin, []byte(" Go buildinf:"))-1+15] &^= 0x2
	code, doc, stderr := scanD183(t, Options{FailOnIncomplete: true},
		append(alpineLayer(), probeLayerEntry{name: "usr/bin/pointers", body: bin, mode: 0o755}))
	const want = "executable whose Go build info could not be read: it is in the form used before Go 1.18, and the strings it points to could not be read"
	if code != 2 || len(doc.Unread) != 1 || doc.Unread[0].Path != "usr/bin/pointers" || doc.Unread[0].Reason != want {
		t.Errorf("exit = %d, unread = %+v; want 2 and %q\n%s", code, doc.Unread, want, stderr)
	}
}

// Which reader has a bin directory's file does not depend on its name: a
// binary built before Go 1.18 is read whole there, under an archive's name
// as under any other, and from the stream it cannot be.
func TestRun_APointerHeaderBinaryNamedAsAnArchive(t *testing.T) {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	old := pointerHeaderBinary(t, bin)
	for _, tc := range []struct {
		name   string
		unread int
	}{{"usr/bin/old-server.jar", 0}, {"srv/old-server.jar", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			_, doc, stderr := scanD183(t, Options{}, append(alpineLayer(), probeLayerEntry{name: tc.name, body: old, mode: 0o755}))
			bbolt := false
			for _, f := range doc.Findings {
				bbolt = bbolt || f.Package.Name == "go.etcd.io/bbolt"
			}
			if len(doc.Unread) != tc.unread || bbolt != (tc.unread == 0) {
				t.Errorf("unread = %+v, bbolt found %v; want %d unread\n%s", doc.Unread, bbolt, tc.unread, stderr)
			}
		})
	}
}
