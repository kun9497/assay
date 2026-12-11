package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/klauspost/compress/zstd"
)

// Branch review of D186: a pass over the held copy stops for a context that
// is done, as a pass over the registry's response did. The first build read
// the file with no context at all.
func TestSpool_HeldLayerReadStopsWhenTheContextIsDone(t *testing.T) {
	sr := newSpoolRegistry(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	img, err := Open(ctx, sr.ref, "")
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	mustRead(t, img.Layers[1])
	cancel()
	_, err = readLayerBytes(t, img.Layers[1])
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("read of the held layer after cancel: %v, want context.Canceled", err)
	}
	if n := sr.gets[sr.blobs[1].String()]; n != 1 {
		t.Fatalf("fixture: the layer was requested %d times; the second read must be of the held copy", n)
	}
}

// The held blob is decompressed by what its first bytes say, for each of the
// three forms a layer takes, and every pass yields the layer's own tar.
func TestSpool_HeldLayerIsReadInEveryCompression(t *testing.T) {
	isolateEnv(t)
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	body := strings.Repeat("assay", 4000)
	if err := tw.WriteHeader(&tar.Header{Name: "etc/os-release", Mode: 0o644, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(body))
	tw.Close()

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw.Bytes())
	zw.Close()
	var zs bytes.Buffer
	enc, err := zstd.NewWriter(&zs)
	if err != nil {
		t.Fatal(err)
	}
	enc.Write(raw.Bytes())
	enc.Close()

	diff, _, err := v1.SHA256(bytes.NewReader(raw.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image,
		static.NewLayer(gz.Bytes(), types.OCILayer),
		static.NewLayer(zs.Bytes(), types.OCILayerZStd),
		static.NewLayer(raw.Bytes(), types.OCIUncompressedLayer),
	)
	if err != nil {
		t.Fatal(err)
	}
	img, err = mutate.ConfigFile(img, &v1.ConfigFile{
		OS: "linux", Architecture: runtime.GOARCH,
		RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{diff, diff, diff}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	tagged, err := name.ParseReference(host + "/spool/kinds:latest")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tagged, img); err != nil {
		t.Fatal(err)
	}

	made := keepTemps(t)
	out, err := Open(context.Background(), tagged.String(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for i, kind := range []string{"gzip", "zstd", "uncompressed"} {
		for pass := 1; pass <= 2; pass++ {
			got, err := readLayerBytes(t, out.Layers[i])
			if err != nil {
				t.Fatalf("%s pass %d: %v", kind, pass, err)
			}
			if !bytes.Equal(got, raw.Bytes()) {
				t.Errorf("%s pass %d: read %d bytes, want the layer's %d-byte tar", kind, pass, len(got), raw.Len())
			}
		}
	}
	if len(*made) != 3 {
		t.Errorf("%d layers were held, want all 3: a layer read from the registry proves nothing here", len(*made))
	}
}

// A blob too short to carry a magic number is read as it is.
func TestDecompressed_ShortBlob(t *testing.T) {
	rc, err := decompressed(strings.NewReader("ab"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err != nil || string(got) != "ab" {
		t.Errorf("read %q, %v", got, err)
	}
}

// Review gap: the write-failure test handed out a file that was already
// closed, so it could not see whether the spool closed it. This one hands
// out an open file that refuses writes.
func TestSpool_WriteFailureClosesTheFile(t *testing.T) {
	sr := newSpoolRegistry(t)
	path := t.TempDir() + "/readonly"
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var made []*os.File
	old := spoolTemp
	spoolTemp = func() (*os.File, error) {
		f, err := os.Open(path) // read-only: every Write fails
		if err == nil {
			made = append(made, f)
		}
		return f, err
	}
	t.Cleanup(func() { spoolTemp = old })
	img := sr.open(t)
	if len(mustRead(t, img.Layers[1])) == 0 {
		t.Fatal("the pass that met the write failure read nothing")
	}
	wantAllClosed(t, made, 1)
}
