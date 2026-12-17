package dbcmd

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/store"
)

// setAnnotation republishes the image at ref with one manifest annotation
// replaced: what a manifest edited by hand, or written by a build this one
// does not read, looks like.
func setAnnotation(t *testing.T, ref, key, value string) {
	t.Helper()
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	img, err := remote.Image(r)
	if err != nil {
		t.Fatal(err)
	}
	mf, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	anns := map[string]string{}
	for k, v := range mf.Annotations {
		anns[k] = v
	}
	anns[key] = value
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	bare := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	bare = mutate.ConfigMediaType(bare, mf.Config.MediaType)
	bare, err = mutate.Append(bare, mutate.Addendum{Layer: layers[0], MediaType: mf.Layers[0].MediaType})
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, mutate.Annotations(bare, anns).(v1.Image)); err != nil {
		t.Fatal(err)
	}
}

// Review of main 19a5dacb, 2026-12-16, through Push. A published manifest
// whose coverage annotation does not read had made the whole comparison
// "could not be performed": refused with no remedy, and under --force
// published with every guard skipped and one line that named none of them.
// The baseline is in the published layer whatever the manifest says, so the
// comparison runs against that: the loss is found, refused by name, and
// named again when --force publishes it.
func TestPush_AnAnnotationThatDoesNotReadIsComparedFromTheLayer(t *testing.T) {
	files := map[string]int{"v3.25/main": 304, "v3.25/community": 523}
	bearing := map[string]int{"v3.25/main": 298, "v3.25/community": 512}
	lost := map[string]int{"v3.25/main": 304, "v3.25/community": 300}
	lostBearing := map[string]int{"v3.25/main": 298, "v3.25/community": 295}
	const loss = "v3.25/community 523 -> 300"
	const fromLayer = "comparing against a baseline unpacked from its layer"
	for _, tc := range []struct{ name, key, value string }{
		{"fix-bearing is not JSON", dbartifact.AnnotationSecDBFixBearing, "not json"},
		{"secdb files hold a negative count", dbartifact.AnnotationSecDBFiles, `{"v3.25/main":-1}`},
		{"rating counts are not JSON", dbartifact.AnnotationRatingCounts, "{"},
		{"advisory coverage is not JSON", dbartifact.AnnotationAdvisories, "[]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := liveRegistry(t)
			if code, errOut := pushTo(t, publishDBBearing(t, files, bearing), ref, false); code != 0 {
				t.Fatalf("publishing the baseline = %d\n%s", code, errOut)
			}
			setAnnotation(t, ref, tc.key, tc.value)
			before := manifestDigest(t, ref)

			// The same content republished is not a regression: the layer's
			// own record says so.
			if code, errOut := pushTo(t, publishDBBearing(t, files, bearing), ref, false); code != 0 || !strings.Contains(errOut, fromLayer) {
				t.Fatalf("republishing the same counts = %d, want 0 saying the baseline came from the layer\n%s", code, errOut)
			}
			setAnnotation(t, ref, tc.key, tc.value)
			before = manifestDigest(t, ref)

			code, errOut := pushTo(t, publishDBBearing(t, lost, lostBearing), ref, false)
			if code != 2 || !strings.Contains(errOut, loss) || !strings.Contains(errOut, fromLayer) {
				t.Errorf("Push = %d, want 2 naming %q against the layer's baseline\n%s", code, loss, errOut)
			}
			if !strings.Contains(errOut, tc.key) {
				t.Errorf("the annotation that did not read is not named (%s):\n%s", tc.key, errOut)
			}
			if got := manifestDigest(t, ref); got != before {
				t.Errorf("the refused push moved the tag from %s to %s", before, got)
			}

			code, errOut = pushTo(t, publishDBBearing(t, lost, lostBearing), ref, true)
			if code != 0 || !strings.Contains(errOut, "warning: ") || !strings.Contains(errOut, loss) ||
				!strings.Contains(errOut, "publishing anyway because --force was given") {
				t.Errorf("Push --force = %d, want 0 with a warning naming %q\n%s", code, loss, errOut)
			}
			if got := manifestDigest(t, ref); got == before {
				t.Errorf("the forced push did not replace the tag")
			}
		})
	}
}

// --force overrides what the operator read. A refusal used to name the first
// check that failed and stop, so a forced push went past the others unseen:
// here a secdb file lost its packages AND the EPSS snapshot fell, and both
// are named, in the refusal and in the forced push's warnings.
func TestPush_EveryFailedCheckIsNamed(t *testing.T) {
	ref := liveRegistry(t)
	files := map[string]int{"v3.25/main": 304, "v3.25/community": 523}
	if code, errOut := pushTo(t, publishDB(t, files, 100, 20), ref, false); code != 0 {
		t.Fatalf("publishing the baseline = %d\n%s", code, errOut)
	}
	before := manifestDigest(t, ref)
	const secdb, epss = "v3.25/community 523 -> 300", "holds 100 rating(s) and this one holds 50 from EPSS"
	narrower := func() string {
		return publishDB(t, map[string]int{"v3.25/main": 304, "v3.25/community": 300}, 50, 20)
	}
	code, errOut := pushTo(t, narrower(), ref, false)
	if code != 2 || !strings.Contains(errOut, secdb) || !strings.Contains(errOut, epss) {
		t.Errorf("Push = %d, want 2 naming both %q and %q\n%s", code, secdb, epss, errOut)
	}
	if strings.Count(errOut, "error: ") != 1 {
		t.Errorf("want one error line with the other refusals beneath it:\n%s", errOut)
	}
	if got := manifestDigest(t, ref); got != before {
		t.Errorf("the refused push moved the tag")
	}
	code, errOut = pushTo(t, narrower(), ref, true)
	if code != 0 || !strings.Contains(errOut, secdb) || !strings.Contains(errOut, epss) {
		t.Errorf("Push --force = %d, want 0 with both %q and %q in its warnings\n%s", code, secdb, epss, errOut)
	}
	if n := strings.Count(errOut, "publishing anyway because --force was given"); n != 1 {
		t.Errorf("the forced push says it publishes %d time(s), want once:\n%s", n, errOut)
	}
}

// A comparison that could not be made at all -- the registry answers the
// manifest read with a server error -- is refused, and --force publishes
// saying that nothing was compared: the override is then of every check
// there might have been, not of one the operator read.
func TestPush_ForcedPastAnUnreachableBaselineSaysNothingWasCompared(t *testing.T) {
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/manifests/") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	ref := strings.TrimPrefix(srv.URL, "http://") + "/assay-db:v" + strconv.Itoa(store.SchemaVersion)
	files := map[string]int{"v3.25/main": 304}
	code, errOut := pushTo(t, publishDB(t, files, 100, 20), ref, false)
	if code != 2 || !strings.Contains(errOut, "cannot verify published coverage") || strings.Contains(errOut, "pushing to") {
		t.Fatalf("Push = %d, want 2 without a push\n%s", code, errOut)
	}
	code, errOut = pushTo(t, publishDB(t, files, 100, 20), ref, true)
	if code != 0 || !strings.Contains(errOut, "NO comparison against the published artifact made") {
		t.Errorf("Push --force = %d, want 0 saying no comparison was made\n%s", code, errOut)
	}
}
