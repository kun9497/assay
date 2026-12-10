package source

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// spoolRegistry serves a two-layer image and counts the GETs of each layer
// blob. tamper, when set, answers a blob request itself and reports true.
type spoolRegistry struct {
	ref    string
	blobs  []v1.Hash
	sizes  []int64
	gets   map[string]int
	tamper func(w http.ResponseWriter, r *http.Request, digest string) bool
}

func newSpoolRegistry(t *testing.T) *spoolRegistry {
	t.Helper()
	isolateEnv(t)
	img, err := random.Image(4096, 2)
	if err != nil {
		t.Fatal(err)
	}
	sr := &spoolRegistry{gets: map[string]int{}}
	ls, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		d, err := l.Digest()
		if err != nil {
			t.Fatal(err)
		}
		n, err := l.Size()
		if err != nil {
			t.Fatal(err)
		}
		sr.blobs, sr.sizes = append(sr.blobs, d), append(sr.sizes, n)
	}
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			for _, d := range sr.blobs {
				if strings.HasSuffix(r.URL.Path, "/blobs/"+d.String()) {
					sr.gets[d.String()]++
					if sr.tamper != nil && sr.tamper(w, r, d.String()) {
						return
					}
				}
			}
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	tagged, err := name.ParseReference(host + "/spool/two:latest")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tagged, img); err != nil {
		t.Fatal(err)
	}
	md, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	sr.ref = host + "/spool/two@" + md.String()
	return sr
}

func (sr *spoolRegistry) open(t *testing.T) *Image {
	t.Helper()
	img, err := Open(context.Background(), sr.ref, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(img.Close)
	if len(img.Layers) != 2 {
		t.Fatalf("layers = %d, want 2", len(img.Layers))
	}
	return img
}

func readLayerBytes(t *testing.T, l Layer) ([]byte, error) {
	t.Helper()
	rc, err := l.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func mustRead(t *testing.T, l Layer) []byte {
	t.Helper()
	b, err := readLayerBytes(t, l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// countTemps makes spoolTemp count its calls, and fail when fail is set.
func countTemps(t *testing.T, fail bool) *int {
	t.Helper()
	n := new(int)
	old := spoolTemp
	spoolTemp = func() (*os.File, error) {
		*n++
		if fail {
			return nil, errors.New("no temporary directory")
		}
		return old()
	}
	t.Cleanup(func() { spoolTemp = old })
	return n
}

// keepTemps records every file spoolTemp hands out, so a test can see that
// each was closed: the count of held files says nothing of a file that was
// dropped from the count and left open.
func keepTemps(t *testing.T) *[]*os.File {
	t.Helper()
	var made []*os.File
	old := spoolTemp
	spoolTemp = func() (*os.File, error) {
		f, err := old()
		if err == nil {
			made = append(made, f)
		}
		return f, err
	}
	t.Cleanup(func() { spoolTemp = old })
	return &made
}

func wantAllClosed(t *testing.T, made []*os.File, want int) {
	t.Helper()
	if len(made) != want {
		t.Fatalf("%d temporary files were made, want %d", len(made), want)
	}
	for i, f := range made {
		// A second Close is the one probe that says "closed" the same way
		// on every platform; Stat on Windows reports an invalid handle.
		if err := f.Close(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("temporary file %d was still open (Close: %v)", i, err)
		}
	}
}

func TestSpool_EveryPassReadsTheOneDownload(t *testing.T) {
	sr := newSpoolRegistry(t)
	made := keepTemps(t)
	img := sr.open(t)
	base := SpoolFilesOpen()
	for i, l := range img.Layers {
		first := mustRead(t, l)
		for pass := 2; pass <= 4; pass++ {
			if again := mustRead(t, l); !bytes.Equal(first, again) {
				t.Fatalf("layer %d pass %d read different bytes", i, pass)
			}
		}
		if n := sr.gets[sr.blobs[i].String()]; n != 1 {
			t.Errorf("layer %d was requested %d times over four passes, want once", i, n)
		}
	}
	if n := SpoolFilesOpen() - base; n != 2 {
		t.Errorf("%d temporary files held, want one per layer", n)
	}
	img.Close()
	if n := SpoolFilesOpen() - base; n != 0 {
		t.Errorf("%d temporary files held after Close", n)
	}
	wantAllClosed(t, *made, 2)
	img.Close() // a second Close is a no-op, not a second release
	if n := SpoolFilesOpen() - base; n != 0 {
		t.Errorf("a second Close moved the count to %d", n)
	}
}

// An Image built by hand has no spool, and Close must not mind.
func TestSpool_CloseOnAHandBuiltImage(t *testing.T) {
	(&Image{}).Close()
}

// A layer past what is left of the budget is streamed on every pass; the
// layer that fits is still held.
func TestSpool_LayerPastTheBudgetIsStreamed(t *testing.T) {
	sr := newSpoolRegistry(t)
	old := MaxSpoolBytes
	img := sr.open(t)
	// The budget is exactly the larger layer, read first: the boundary is
	// "fits", not "fits with room". The other layer would fit an empty
	// budget and finds nothing left of this one.
	big, small := 1, 0
	if sr.sizes[0] > sr.sizes[1] {
		big, small = 0, 1
	}
	MaxSpoolBytes = sr.sizes[big]
	t.Cleanup(func() { MaxSpoolBytes = old })
	base := SpoolFilesOpen()

	a := mustRead(t, img.Layers[big])
	mustRead(t, img.Layers[big])
	b := mustRead(t, img.Layers[small])
	if again := mustRead(t, img.Layers[small]); !bytes.Equal(b, again) || len(a) == 0 {
		t.Fatal("the streamed layer read different bytes on its second pass")
	}
	if n := sr.gets[sr.blobs[big].String()]; n != 1 {
		t.Errorf("the layer that fits exactly was requested %d times, want once", n)
	}
	if n := sr.gets[sr.blobs[small].String()]; n != 2 {
		t.Errorf("the layer past the budget was requested %d times over two passes, want 2", n)
	}
	if n := SpoolFilesOpen() - base; n != 1 {
		t.Errorf("%d temporary files held, want 1", n)
	}
}

// No temporary file can be made: the scan reads as it did before, and does
// not ask the directory again for the next layer.
func TestSpool_NoTemporaryFileFallsBackToTheRegistry(t *testing.T) {
	sr := newSpoolRegistry(t)
	temps := countTemps(t, true)
	img := sr.open(t)
	for i, l := range img.Layers {
		mustRead(t, l)
		mustRead(t, l)
		if n := sr.gets[sr.blobs[i].String()]; n != 2 {
			t.Errorf("layer %d was requested %d times over two passes, want 2", i, n)
		}
	}
	if *temps != 1 {
		t.Errorf("the temporary directory was asked %d times, want once", *temps)
	}
}

// The file is made and then refuses the write (a full disk): the same fall
// back, the pass that met it included, and nothing held.
func TestSpool_WriteFailureFallsBackToTheRegistry(t *testing.T) {
	sr := newSpoolRegistry(t)
	old := spoolTemp
	calls := 0
	spoolTemp = func() (*os.File, error) {
		calls++
		f, err := old()
		if err != nil {
			return nil, err
		}
		// A closed file fails every write.
		f.Close()
		return f, nil
	}
	t.Cleanup(func() { spoolTemp = old })
	base := SpoolFilesOpen()
	img := sr.open(t)
	for _, l := range img.Layers {
		if len(mustRead(t, l)) == 0 {
			t.Fatal("the pass that met the write failure read nothing")
		}
	}
	if calls != 1 {
		t.Errorf("the temporary directory was asked %d times, want once", calls)
	}
	if n := SpoolFilesOpen() - base; n != 0 {
		t.Errorf("%d temporary files held, want 0", n)
	}
}

// What the registry does is still the pass's error, and it is not remembered:
// the next pass asks again and reads the layer.
func TestSpool_RegistryErrorIsReturnedAndNotRemembered(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(w http.ResponseWriter, r *http.Request, digest string) bool
	}{
		{"refused", func(w http.ResponseWriter, _ *http.Request, _ string) bool {
			http.Error(w, "gone", http.StatusNotFound)
			return true
		}},
		{"cut mid-stream", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sr := newSpoolRegistry(t)
			if tc.tamper == nil {
				// The size the manifest states, so the request is accepted,
				// and fewer bytes than that: the failure arrives on a Read.
				tc.tamper = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
					w.Header().Set("Content-Length", strconv.FormatInt(sr.sizes[1], 10))
					w.Write([]byte("short"))
					return true
				}
			}
			made := keepTemps(t)
			img := sr.open(t)
			base := SpoolFilesOpen()
			sr.tamper = tc.tamper
			if _, err := readLayerBytes(t, img.Layers[1]); err == nil {
				t.Fatal("a layer the registry did not deliver was read without an error")
			}
			if n := SpoolFilesOpen() - base; n != 0 {
				t.Errorf("%d temporary files held after a failed download", n)
			}
			wantAllClosed(t, *made, 1)
			sr.tamper = nil
			if len(mustRead(t, img.Layers[1])) == 0 {
				t.Fatal("the pass after the failure read nothing")
			}
			mustRead(t, img.Layers[1])
			// One failed, one that filled the file, none for the third pass.
			if n := sr.gets[sr.blobs[1].String()]; n != 2 {
				t.Errorf("the layer was requested %d times, want 2", n)
			}
		})
	}
}

// A blob that is not the one the manifest names never becomes the held copy.
func TestSpool_BlobNotMatchingItsDigestIsNotHeld(t *testing.T) {
	sr := newSpoolRegistry(t)
	img := sr.open(t)
	base := SpoolFilesOpen()
	sr.tamper = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		forged := bytes.Repeat([]byte{'x'}, int(sr.sizes[1]))
		w.Write(forged)
		return true
	}
	if _, err := readLayerBytes(t, img.Layers[1]); err == nil {
		t.Fatal("a forged blob was read without an error")
	}
	if n := SpoolFilesOpen() - base; n != 0 {
		t.Errorf("%d temporary files held: the forged blob was kept", n)
	}
}

// A layout or a tarball is already a file: nothing is copied for it. Driven
// through Open, which is where the kind of target is decided.
func TestSpool_OnlyARegistryImageIsHeld(t *testing.T) {
	temps := countTemps(t, false)
	img, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "layout")
	lp, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := lp.AppendImage(img); err != nil {
		t.Fatal(err)
	}
	tar := filepath.Join(t.TempDir(), "image.tar")
	tag, err := name.NewTag("spool/local:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := tarball.WriteToFile(tar, tag, img); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"oci-dir:" + dir, "docker-archive:" + tar} {
		out, err := Open(context.Background(), ref, "")
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		mustRead(t, out.Layers[0])
		out.Close()
	}
	if *temps != 0 {
		t.Errorf("local images made %d temporary file(s)", *temps)
	}
}

// The file has no name anyone else can open while it is held, and nothing is
// left when it is closed -- which is also what a killed process does to it.
func TestUnlinkedTemp_LeavesNothing(t *testing.T) {
	dir := t.TempDir()
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, dir)
	}
	f, err := unlinkedTemp()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("blob")); err != nil {
		t.Fatal(err)
	}
	if other, err := os.Open(f.Name()); err == nil {
		other.Close()
		t.Errorf("the temporary file can be opened by name while it is held")
	}
	got := make([]byte, 4)
	if _, err := f.ReadAt(got, 0); err != nil || string(got) != "blob" {
		t.Errorf("read back %q, %v", got, err)
	}
	f.Close()
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("%d file(s) left in the temporary directory after close", len(left))
	}
}

func TestCopyTelling_SaysWhichSideFailed(t *testing.T) {
	boom := errors.New("boom")
	n, werr, rerr := copyTelling(io.Discard, io.MultiReader(strings.NewReader("abc"), errReader{boom}))
	if n != 3 || werr != nil || !errors.Is(rerr, boom) {
		t.Errorf("read failure: n=%d werr=%v rerr=%v", n, werr, rerr)
	}
	_, werr, rerr = copyTelling(errWriter{boom}, strings.NewReader("abc"))
	if !errors.Is(werr, boom) || rerr != nil {
		t.Errorf("write failure: werr=%v rerr=%v", werr, rerr)
	}
	_, werr, rerr = copyTelling(shortWriter{}, strings.NewReader("abc"))
	if !errors.Is(werr, io.ErrShortWrite) || rerr != nil {
		t.Errorf("short write: werr=%v rerr=%v", werr, rerr)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type errWriter struct{ err error }

func (e errWriter) Write([]byte) (int, error) { return 0, e.err }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
