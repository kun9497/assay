package dbartifact

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
)

// QA 2026-12-02 B8 and G4: the rating windows' ends and the end-of-life
// releases round-trip through the manifest, are written (empty) even when
// the database has none -- so a later push need not unpack it to learn that
// -- and a corrupt value fails rather than reading as absent.
func TestHistoryAnnotations_RoundTripAndRejectInvalidValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	img, err := Pack(path, Meta{SchemaVersion: 9, RatingsUntil: map[string]time.Time{"NVD": until}, EOLReleases: []string{"debian:12", "debian:6"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := MetaOf(img)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RatingsUntil["NVD"].Equal(until) || len(got.RatingsUntil) != 1 {
		t.Errorf("RatingsUntil = %v", got.RatingsUntil)
	}
	if !reflect.DeepEqual(got.EOLReleases, []string{"debian:12", "debian:6"}) {
		t.Errorf("EOLReleases = %v", got.EOLReleases)
	}

	empty, err := Pack(path, Meta{SchemaVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	got, err = MetaOf(empty)
	if err != nil {
		t.Fatal(err)
	}
	if got.RatingsUntil == nil || len(got.RatingsUntil) != 0 || got.EOLReleases == nil || len(got.EOLReleases) != 0 {
		t.Errorf("a database with neither: RatingsUntil %#v, EOLReleases %#v; want both empty and non-nil", got.RatingsUntil, got.EOLReleases)
	}

	for _, tc := range []struct{ annotation, value string }{
		{AnnotationRatingsUntil, `null`}, {AnnotationRatingsUntil, `{broken`}, {AnnotationRatingsUntil, `{"NVD":"yesterday"}`},
		{AnnotationEOLReleases, `null`}, {AnnotationEOLReleases, `{"debian":"6"}`},
	} {
		bad := mutate.Annotations(img, map[string]string{tc.annotation: tc.value}).(v1.Image)
		if _, err := MetaOf(bad); err == nil {
			t.Errorf("%s=%s read without error", tc.annotation, tc.value)
		}
	}
}
