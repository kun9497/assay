package scancmd

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/source"
)

// D186 at the scan: a registry image's layer is downloaded once however many
// passes the scan makes over it, the report is the one the repeated downloads
// gave, and the scan lets go of what it held.
func TestRun_RegistryLayerIsDownloadedOnce(t *testing.T) {
	isolateCredentials(t)
	honest, _, mt := layerPair(t, "gzip")
	raw, _ := uncompressedTar(t, honest, "gzip")
	img, ld, _ := pinnedImage(t, honest, mt, raw)

	var gets int
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+ld.String()) {
			gets++
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	host := strings.TrimPrefix(s.URL, "http://")
	tagged, err := name.ParseReference(host + "/spool/alpine:3.19")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tagged, img); err != nil {
		t.Fatalf("push: %v", err)
	}
	md, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pinned := host + "/spool/alpine@" + md.String()
	db := layerDigestDB(t)

	// The control first: with no budget every pass asks the registry, which
	// is what the scan did before and what this fixture must be able to show.
	old := source.MaxSpoolBytes
	source.MaxSpoolBytes = 0
	t.Cleanup(func() { source.MaxSpoolBytes = old })
	gets = 0
	want, errOut, code := scanFailOnLow(t, db, pinned)
	if code != 1 || !strings.Contains(want, "ALPINE-2024-0001") {
		t.Fatalf("streamed scan: Run = %d, want 1 with the finding\nstderr: %s", code, errOut)
	}
	if gets < 2 {
		t.Fatalf("fixture: the streamed scan asked for the layer %d time(s); it must make more than one pass for this test to mean anything", gets)
	}

	source.MaxSpoolBytes = old
	gets = 0
	got, errOut, code := scanFailOnLow(t, db, pinned)
	if code != 1 {
		t.Fatalf("Run = %d, want 1\nstderr: %s", code, errOut)
	}
	if gets != 1 {
		t.Errorf("the layer was requested %d times, want once", gets)
	}
	if got != want {
		t.Errorf("the report differs from the streamed scan's:\n--- held\n%s\n--- streamed\n%s", got, want)
	}
	if n := source.SpoolFilesOpen(); n != 0 {
		t.Errorf("%d temporary layer file(s) still held after the scan", n)
	}
}
