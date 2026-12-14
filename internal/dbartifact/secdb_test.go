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
	files := map[string]int{"v3.25/community": 7664, "v3.3/community": 0}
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
