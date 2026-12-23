package scancmd

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// sparseEntry is one GNU sparse tar entry (PAX, format 0.1) at path that
// holds data and declares size bytes: archive/tar gives a reader zeros for
// the rest without reading the layer. Written by hand, since archive/tar
// writes no sparse entry.
func sparseEntry(path string, size int64, data []byte) []byte {
	block := func(name string, n int, typ byte) []byte {
		b := make([]byte, 512)
		copy(b, name)
		copy(b[100:], "0000755")
		copy(b[124:], fmt.Sprintf("%011o", n))
		copy(b[148:], "        ")
		b[156] = typ
		copy(b[257:], "ustar")
		copy(b[263:], "00")
		sum := 0
		for _, c := range b {
			sum += int(c)
		}
		copy(b[148:], fmt.Sprintf("%06o", sum))
		b[154] = 0
		return b
	}
	var pax []byte
	for _, r := range [][2]string{
		{"GNU.sparse.major", "0"}, {"GNU.sparse.minor", "1"}, {"GNU.sparse.name", path},
		{"GNU.sparse.size", strconv.FormatInt(size, 10)}, {"GNU.sparse.numblocks", "1"},
		{"GNU.sparse.map", "0," + strconv.Itoa(len(data))},
	} {
		rec := " " + r[0] + "=" + r[1] + "\n"
		n := len(rec)
		for len(strconv.Itoa(n))+len(rec) != n {
			n = len(strconv.Itoa(n)) + len(rec)
		}
		pax = append(pax, strconv.Itoa(n)+rec...)
	}
	pad := func(b []byte) []byte { return append(b, make([]byte, (512-len(b)%512)%512)...) }
	out := append(block("paxhdr", len(pax), tar.TypeXHeader), pad(pax)...)
	return append(append(out, block("sparse", len(data), tar.TypeReg)...), pad(append([]byte(nil), data...))...)
}

// elfHead is an ELF file's first 512 bytes with one PT_LOAD: size bytes at
// off, writable or not.
func elfHead(off, size uint64, flags uint32) []byte {
	b := make([]byte, 512)
	copy(b, "\x7fELF\x02\x01\x01")
	le := binary.LittleEndian
	le.PutUint16(b[16:], 2)
	le.PutUint16(b[18:], 62)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[32:], 64) // e_phoff
	le.PutUint16(b[52:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 1)
	le.PutUint32(b[64:], 1) // PT_LOAD
	le.PutUint32(b[68:], flags)
	le.PutUint64(b[72:], off)
	le.PutUint64(b[80:], 0x1000)
	le.PutUint64(b[96:], size)
	le.PutUint64(b[104:], size)
	return b
}

// storedJarHead is a zip local header whose one stored entry runs to the
// end of a file of size bytes, its size in a zip64 field.
func storedJarHead(size uint64) []byte {
	b := make([]byte, 512)
	le := binary.LittleEndian
	le.PutUint32(b, 0x04034b50)
	le.PutUint16(b[4:], 45)
	le.PutUint32(b[18:], 0xffffffff)
	le.PutUint32(b[22:], 0xffffffff)
	le.PutUint16(b[26:], 5)
	le.PutUint16(b[28:], 20)
	copy(b[30:], "a.bin")
	le.PutUint16(b[35:], 1)
	le.PutUint16(b[37:], 16)
	le.PutUint64(b[39:], size-100)
	le.PutUint64(b[47:], size-100)
	return b
}

// A scan's deadline holds inside one layer entry (D112). The Go build-info
// reader, the runtime probe and the Java archive reader read a file to the
// size it declares, and --timeout was looked at between entries: a layer of
// 3,072 bytes whose one sparse entry declared 1 TiB kept a scan with
// --timeout 2s running for 21 seconds, and one declaring 2^62 did not end.
func TestRun_TheDeadlineHoldsInsideOneEntry(t *testing.T) {
	const huge = 1 << 62
	const pfR, pfW = 4, 2
	db := probeDB(t)
	for _, tc := range []struct {
		name, at, entry string
		size            int64
		data            []byte
		timeout         time.Duration
		done            bool // the scan finishes
	}{
		{"a segment scanned", "archive", "opt/x", huge, elfHead(512, huge-512, pfR|pfW), time.Second, false},
		{"a segment skipped to", "archive", "opt/x", huge, elfHead(huge-4096, 4096, pfR|pfW), time.Second, false},
		{"a runtime's version looked for", "archive", "opt/node", huge, elfHead(512, huge-512, pfR), time.Second, false},
		{"a Java archive's entry", "archive", "opt/app.jar", huge, storedJarHead(huge), time.Second, false},
		{"in an OCI layout", "layout", "opt/x", huge, elfHead(512, huge-512, pfR|pfW), time.Second, false},
		{"in a registry", "registry", "opt/app.jar", huge, storedJarHead(huge), time.Second, false},
		{"a size that is read in time", "archive", "opt/x", 1 << 20, elfHead(512, 1<<20-512, pfR|pfW), time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := targetOfLayers(t, tc.at, p4Tar(t,
				p4Entry{name: osReleasePath, body: osReleaseAlpine319}, p4Entry{name: apkDBPath, body: apkOneRecord}),
				append(sparseEntry(tc.entry, tc.size, tc.data), make([]byte, 1024)...))
			ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
			defer cancel()
			type result struct {
				code        int
				out, stderr string
			}
			end := make(chan result, 1)
			go func() {
				var out, errOut bytes.Buffer
				code := Run(ctx, db, target, Options{Output: "json", Timeout: tc.timeout}, &out, &errOut)
				end <- result{code, out.String(), errOut.String()}
			}()
			var got result
			select {
			case got = <-end:
			case <-time.After(tc.timeout + 15*time.Second):
				t.Fatal("the scan is still running 15 seconds past its deadline")
			}
			if tc.done {
				if got.code != 0 || !strings.Contains(got.out, `"unread": []`) {
					t.Errorf("exit %d, want 0 and nothing unread\n%s\n%s", got.code, got.stderr, got.out)
				}
				return
			}
			if got.code != 2 || got.out != "" || !strings.Contains(got.stderr, "error: scan did not finish within 1s (--timeout): ") {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and the timeout named", got.code, got.out, got.stderr)
			}
		})
	}
}

// targetOfLayers writes raw as an image's layers, lowest first, where at
// says, and returns the scan target.
func targetOfLayers(t *testing.T, at string, raw ...[]byte) string {
	t.Helper()
	img := v1.Image(empty.Image)
	for _, b := range raw {
		l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
		if err != nil {
			t.Fatal(err)
		}
		if img, err = mutate.AppendLayers(img, l); err != nil {
			t.Fatal(err)
		}
	}
	switch at {
	case "layout":
		dir := t.TempDir()
		p, err := layout.Write(dir, empty.Index)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.AppendImage(img); err != nil {
			t.Fatal(err)
		}
		return "oci-dir:" + dir
	case "registry":
		isolateCredentials(t)
		s := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
		t.Cleanup(s.Close)
		target := strings.TrimPrefix(s.URL, "http://") + "/scan/image:1"
		ref, err := name.ParseReference(target)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, img); err != nil {
			t.Fatal(err)
		}
		return target
	}
	ref, err := name.ParseReference("scancmd-layers:latest")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(path, ref, img); err != nil {
		t.Fatal(err)
	}
	return "docker-archive:" + path
}
