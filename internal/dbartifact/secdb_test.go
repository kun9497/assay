package dbartifact

import (
	"maps"
	"os"
	"path/filepath"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
)

// D190 revised: the per-file secdb record round-trips through the manifest,
// is written (empty) for a database without one, reads as nil on an
// artifact published before the annotation, and a corrupt or negative value
// fails rather than reading as absent.
func TestSecDBFilesAnnotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := map[string]int{"v3.25/community": 523, "v3.3/community": 0}
	img, err := Pack(path, Meta{SchemaVersion: 9, SecDBFiles: files})
	if err != nil {
		t.Fatal(err)
	}
	got, err := MetaOf(img)
	if err != nil || !maps.Equal(got.SecDBFiles, files) {
		t.Fatalf("SecDBFiles = %v, %v; want %v", got.SecDBFiles, err, files)
	}
	none, err := Pack(path, Meta{SchemaVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := MetaOf(none); err != nil || got.SecDBFiles == nil || len(got.SecDBFiles) != 0 {
		t.Errorf("no record: SecDBFiles = %#v, %v; want empty and non-nil", got.SecDBFiles, err)
	}
	// An artifact published before the annotation: only the schema.
	older := mutate.Annotations(empty.Image, map[string]string{AnnotationSchema: "9"}).(v1.Image)
	if got, err := MetaOf(older); err != nil || got.SecDBFiles != nil {
		t.Errorf("an older artifact: SecDBFiles = %#v, %v; want nil", got.SecDBFiles, err)
	}
	for _, v := range []string{`null`, `{broken`, `{"v3.25/main":-1}`, `{"v3.25/main":"many"}`} {
		bad := mutate.Annotations(img, map[string]string{AnnotationSecDBFiles: v}).(v1.Image)
		if _, err := MetaOf(bad); err == nil {
			t.Errorf("%s=%s read without error", AnnotationSecDBFiles, v)
		}
	}
}

// D190 revised 2026-12-16: the record of the packages that name a CVE fix
// round-trips beside the package count, is written ("{}") for a database
// without it, reads as nil on an artifact that carries only the package
// count (every artifact before it), leaves that count's reading as it was,
// and a corrupt or negative value fails rather than reading as absent.
func TestSecDBFixBearingAnnotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := map[string]int{"v3.25/community": 523, "v3.3/community": 0}
	bearing := map[string]int{"v3.25/community": 512, "v3.3/community": 0}
	img, err := Pack(path, Meta{SchemaVersion: 9, SecDBFiles: files, SecDBFixBearing: bearing})
	if err != nil {
		t.Fatal(err)
	}
	mf, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if got := mf.Annotations[AnnotationSecDBFiles]; got != `{"v3.25/community":523,"v3.3/community":0}` {
		t.Errorf("%s = %s: the package count's annotation changed", AnnotationSecDBFiles, got)
	}
	got, err := MetaOf(img)
	if err != nil || !maps.Equal(got.SecDBFixBearing, bearing) || !maps.Equal(got.SecDBFiles, files) {
		t.Fatalf("SecDBFixBearing = %v, SecDBFiles = %v, %v", got.SecDBFixBearing, got.SecDBFiles, err)
	}
	none, err := Pack(path, Meta{SchemaVersion: 9, SecDBFiles: files})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := MetaOf(none); err != nil || got.SecDBFixBearing == nil || len(got.SecDBFixBearing) != 0 {
		t.Errorf("no record: SecDBFixBearing = %#v, %v; want empty and non-nil", got.SecDBFixBearing, err)
	}
	// Today's artifact: the package count and no fix record.
	older := mutate.Annotations(empty.Image, map[string]string{AnnotationSchema: "9", AnnotationSecDBFiles: `{"v3.25/main":304}`}).(v1.Image)
	if got, err := MetaOf(older); err != nil || got.SecDBFixBearing != nil || !maps.Equal(got.SecDBFiles, map[string]int{"v3.25/main": 304}) {
		t.Errorf("an older artifact: SecDBFixBearing = %#v, SecDBFiles = %v, %v; want nil and the count", got.SecDBFixBearing, got.SecDBFiles, err)
	}
	for _, v := range []string{`null`, `{broken`, `{"v3.25/main":-1}`, `{"v3.25/main":"many"}`} {
		bad := mutate.Annotations(img, map[string]string{AnnotationSecDBFixBearing: v}).(v1.Image)
		if _, err := MetaOf(bad); err == nil {
			t.Errorf("%s=%s read without error", AnnotationSecDBFixBearing, v)
		}
	}
}
