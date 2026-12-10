package gobinary

import (
	"bytes"
	"debug/buildinfo"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const streamGoMod = "module example.test/app\n\ngo 1.21\n"
const streamMainGo = "package main\n\nfunc main() { println(\"hi\") }\n"

// buildFor builds the fixture for linux/<arch> with the given go build
// flags and returns the binary's bytes.
func buildFor(t *testing.T, arch string, flags ...string) []byte {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH; this test needs a toolchain to build its fixture")
	}
	dir := t.TempDir()
	writeModule(t, dir, streamGoMod, streamMainGo)
	bin := filepath.Join(dir, "app.bin")
	args := append([]string{"build", "-buildvcs=false", "-o", bin}, flags...)
	cmd := exec.Command("go", append(args, ".")...)
	cmd.Dir = dir
	cmd.Env = append(gitEnv(), "GOFLAGS=-mod=mod", "GOPROXY=off", "GOSUMDB=off", "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, modCacheEnv(t))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build for linux/%s %v failed: %v\n%s", arch, flags, err, out)
	}
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// oneByte hands a reader's bytes out one at a time: a stream gives no
// promise about how much a Read returns, and a reader that assumed full
// chunks would pass on a bytes.Reader and fail on a tar entry.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

// The stream reader says what debug/buildinfo says, for every way a Linux
// Go binary is laid out that this project can build: both word sizes, both
// byte orders, a position-independent build (whose blob is not in the
// first writable segment), a stripped one, and one with no build id.
func TestReadStream_AgreesWithDebugBuildinfo(t *testing.T) {
	for _, tc := range []struct {
		name  string
		arch  string
		flags []string
	}{
		{"amd64", "amd64", nil},
		{"arm64", "arm64", nil},
		{"386, 32-bit", "386", nil},
		{"arm, 32-bit", "arm", nil},
		{"s390x, big-endian", "s390x", nil},
		{"ppc64le", "ppc64le", nil},
		{"amd64 position-independent", "amd64", []string{"-buildmode=pie"}},
		{"amd64 stripped", "amd64", []string{"-ldflags=-s -w"}},
		{"amd64 without a build id", "amd64", []string{"-ldflags=-buildid="}},
		{"amd64 trimpath", "amd64", []string{"-trimpath"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := buildFor(t, tc.arch, tc.flags...)
			want, err := buildinfo.Read(bytes.NewReader(data))
			if err != nil {
				t.Fatalf("debug/buildinfo: %v", err)
			}
			for _, how := range []struct {
				name string
				r    io.Reader
			}{{"whole reads", bytes.NewReader(data)}, {"one byte at a time", oneByte{bytes.NewReader(data)}}} {
				vers, mod, err := ReadStream(how.r)
				if err != nil {
					t.Fatalf("%s: ReadStream: %v", how.name, err)
				}
				if vers != want.GoVersion {
					t.Errorf("%s: toolchain = %q, want %q", how.name, vers, want.GoVersion)
				}
				// The module information as debug/buildinfo hands it on:
				// without the sentinels around it, beginning at its first
				// line.
				if !strings.HasPrefix(mod, "path\t") || !strings.HasSuffix(mod, "\n") {
					t.Errorf("%s: module info is not bare: %q ... %q", how.name, mod[:min(len(mod), 24)], mod[max(0, len(mod)-24):])
				}
				tgt, _, err := ParseInfo(vers, mod, "app", false)
				if err != nil {
					t.Fatalf("%s: ParseInfo: %v", how.name, err)
				}
				ref, _, err := ParseBytes(data, "app", false)
				if err != nil {
					t.Fatal(err)
				}
				if len(tgt.Packages) != len(ref.Packages) {
					t.Fatalf("%s: %d packages, ParseBytes gives %d", how.name, len(tgt.Packages), len(ref.Packages))
				}
				for i := range tgt.Packages {
					if tgt.Packages[i].Name != ref.Packages[i].Name || tgt.Packages[i].Version != ref.Packages[i].Version || tgt.Packages[i].PURL != ref.Packages[i].PURL {
						t.Errorf("%s: package %d = %+v, ParseBytes gives %+v", how.name, i, tgt.Packages[i], ref.Packages[i])
					}
				}
			}
		})
	}
}

// With dependencies and a replace directive: the module list is the part a
// stream is most likely to cut short, so it is compared entry by entry.
func TestReadStream_ModuleListWithDependencies(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH; this test needs a toolchain to build its fixture")
	}
	dir := t.TempDir()
	// A module already in this repository's module cache, so no download.
	writeModule(t, dir,
		"module example.test/app\n\ngo 1.26\n\nrequire go.etcd.io/bbolt v1.5.0\n",
		"package main\n\nimport _ \"go.etcd.io/bbolt\"\n\nfunc main() {}\n")
	// A Linux build whatever the host: the stream reader reads ELF.
	bin := runGoBuild(t, dir, ".", "-buildvcs=false", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	ref, refStats, err := ParseBytes(data, "app", false)
	if err != nil {
		t.Fatal(err)
	}
	vers, mod, err := ReadStream(oneByte{bytes.NewReader(data)})
	if err != nil {
		t.Fatal(err)
	}
	tgt, stats, err := ParseInfo(vers, mod, "app", false)
	if err != nil {
		t.Fatal(err)
	}
	if stats != refStats || len(tgt.Packages) != len(ref.Packages) || len(tgt.Packages) < 2 {
		t.Fatalf("stats %+v with %d packages, ParseBytes gives %+v with %d (want at least the dependency and stdlib)", stats, len(tgt.Packages), refStats, len(ref.Packages))
	}
	for i := range tgt.Packages {
		if tgt.Packages[i].PURL != ref.Packages[i].PURL {
			t.Errorf("package %d = %s, ParseBytes gives %s", i, tgt.Packages[i].PURL, ref.Packages[i].PURL)
		}
	}
}

// What is not a Go binary is ErrNotGo, whatever it is: nothing here is a
// failure to read one.
func TestReadStream_NotGo(t *testing.T) {
	goBin := buildFor(t, "amd64")
	// A well-formed ELF64 header with one writable segment of plain data.
	elf := make([]byte, 64+56+4096)
	copy(elf, "\x7fELF")
	elf[4], elf[5] = 2, 1
	binary.LittleEndian.PutUint64(elf[0x20:], 64)
	binary.LittleEndian.PutUint16(elf[0x36:], 56)
	binary.LittleEndian.PutUint16(elf[0x38:], 1)
	binary.LittleEndian.PutUint32(elf[64:], 1)       // PT_LOAD
	binary.LittleEndian.PutUint32(elf[64+4:], 6)     // RW
	binary.LittleEndian.PutUint64(elf[64+8:], 120)   // offset
	binary.LittleEndian.PutUint64(elf[64+32:], 4096) // file size
	// The magic at an address that is not 16-aligned is not the blob.
	misaligned := append([]byte(nil), elf...)
	copy(misaligned[120+7:], buildInfoMagic)

	for name, data := range map[string][]byte{
		"empty":                        nil,
		"a script":                     []byte("#!/bin/sh\nexec true\n"),
		"three bytes of ELF magic":     []byte("\x7fEL"),
		"an ELF header and no more":    elf[:64],
		"an ELF with no build info":    elf,
		"the magic off its alignment":  misaligned,
		"a Go binary cut in its head":  goBin[:100],
		"a Go binary cut before data":  goBin[:len(goBin)/4],
		"an unknown ELF class":         append([]byte("\x7fELF\x03\x01"), make([]byte, 64)...),
		"an unknown ELF byte order":    append([]byte("\x7fELF\x02\x03"), make([]byte, 64)...),
		"program headers before here":  func() []byte { b := append([]byte(nil), elf...); binary.LittleEndian.PutUint64(b[0x20:], 8); return b }(),
		"no program headers":           func() []byte { b := append([]byte(nil), elf...); binary.LittleEndian.PutUint16(b[0x38:], 0); return b }(),
		"a program header size of one": func() []byte { b := append([]byte(nil), elf...); binary.LittleEndian.PutUint16(b[0x36:], 1); return b }(),
	} {
		if _, _, err := ReadStream(bytes.NewReader(data)); !errors.Is(err, ErrNotGo) {
			t.Errorf("%s: err = %v, want ErrNotGo", name, err)
		}
	}
}

// A Go binary the stream cannot finish is ErrNotStreamable, which a caller
// must not take for "not a Go binary": the pre-1.18 header that points at
// its strings, and a module list that runs past what is held.
func TestReadStream_NotStreamable(t *testing.T) {
	data := buildFor(t, "amd64")
	at := bytes.Index(data, []byte(buildInfoMagic))
	if at < 0 {
		t.Fatal("no build info magic in the fixture")
	}
	old := append([]byte(nil), data...)
	old[at+15] &^= flagsVersionInline
	if _, _, err := ReadStream(bytes.NewReader(old)); !errors.Is(err, ErrNotStreamable) || !strings.Contains(err.Error(), "before Go 1.18") {
		t.Errorf("pointer-format header: err = %v, want ErrNotStreamable naming Go 1.18", err)
	}
	if _, err := buildinfo.Read(bytes.NewReader(data)); err != nil {
		t.Fatalf("the unmodified fixture does not read: %v", err)
	}

	// A length that claims more than the reader holds.
	long := append([]byte(nil), data...)
	n := binary.PutUvarint(long[at+buildInfoHeaderSize:], uint64(maxBuildInfo)+1)
	_ = n
	if _, _, err := ReadStream(bytes.NewReader(long)); !errors.Is(err, ErrNotStreamable) {
		t.Errorf("over-long toolchain string: err = %v, want ErrNotStreamable", err)
	}
}

// The reader holds a bounded amount however large the binary: appended
// megabytes after the data segment are not read into memory, and a blob in
// a later writable segment is still found past a first one that has none.
func TestReadStream_ReadsForwardOnlyAndFindsALaterSegment(t *testing.T) {
	data := buildFor(t, "amd64", "-buildmode=pie")
	r := &countingReader{r: bytes.NewReader(append(append([]byte(nil), data...), make([]byte, 8<<20)...))}
	if _, _, err := ReadStream(r); err != nil {
		t.Fatal(err)
	}
	if r.n > int64(len(data)) {
		t.Errorf("read %d bytes of a %d-byte binary with 8 MiB appended: the reader went past the build info", r.n, len(data))
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// syntheticELF is a little-endian ELF64 with one PT_LOAD segment of the
// given flags, mapped at vaddr, whose bytes are seg.
func syntheticELF(flags uint32, vaddr uint64, seg []byte) []byte {
	b := make([]byte, 64+56)
	copy(b, "\x7fELF")
	b[4], b[5] = 2, 1
	binary.LittleEndian.PutUint64(b[0x20:], 64)
	binary.LittleEndian.PutUint16(b[0x36:], 56)
	binary.LittleEndian.PutUint16(b[0x38:], 1)
	binary.LittleEndian.PutUint32(b[64:], 1)
	binary.LittleEndian.PutUint32(b[64+4:], flags)
	binary.LittleEndian.PutUint64(b[64+8:], 120)
	binary.LittleEndian.PutUint64(b[64+16:], vaddr)
	binary.LittleEndian.PutUint64(b[64+32:], uint64(len(seg)))
	return append(b, seg...)
}

// syntheticBlob is an inline-format build-info blob for the given strings.
func syntheticBlob(version, modinfo string) []byte {
	b := make([]byte, buildInfoHeaderSize)
	copy(b, buildInfoMagic)
	b[14], b[15] = 8, flagsVersionInline
	b = binary.AppendUvarint(b, uint64(len(version)))
	b = append(b, version...)
	sentinel := "0123456789abcdef"
	mod := sentinel + modinfo + sentinel
	b = binary.AppendUvarint(b, uint64(len(mod)))
	return append(b, mod...)
}

// The magic is found wherever it falls against the reader's chunks: here it
// starts eight bytes before a 64 KiB boundary, so a reader that searched
// each chunk alone would never see it whole.
func TestReadStream_MagicAcrossAChunkBoundary(t *testing.T) {
	const at = 64<<10 - 8
	seg := make([]byte, at)
	seg = append(seg, syntheticBlob("go1.99.1", "path\texample.test/app\nmod\texample.test/app\t(devel)\t\n")...)
	seg = append(seg, make([]byte, 4096)...)
	// Mapped at 8, so the blob's address, 8 + at, is 16-aligned.
	vers, mod, err := ReadStream(bytes.NewReader(syntheticELF(6, 8, seg)))
	if err != nil {
		t.Fatalf("ReadStream: %v", err)
	}
	if vers != "go1.99.1" || !strings.HasPrefix(mod, "path\texample.test/app\n") || !strings.HasSuffix(mod, "(devel)\t\n") {
		t.Errorf("version %q, module info %q; want go1.99.1 and the module info without its sentinels", vers, mod)
	}
}

// Only writable data is searched: the same blob in a read-only segment is
// a string in someone's rodata, not this binary's build info.
func TestReadStream_BlobInAReadOnlySegmentIsNotBuildInfo(t *testing.T) {
	seg := append(syntheticBlob("go1.99.1", "path\tx\n"), make([]byte, 1024)...)
	if _, _, err := ReadStream(bytes.NewReader(syntheticELF(4, 0, seg))); !errors.Is(err, ErrNotGo) {
		t.Errorf("read-only segment: err = %v, want ErrNotGo", err)
	}
	if vers, _, err := ReadStream(bytes.NewReader(syntheticELF(6, 0, seg))); err != nil || vers != "go1.99.1" {
		t.Errorf("writable segment (control): %q, %v", vers, err)
	}
}
