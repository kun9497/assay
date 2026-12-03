package source

import (
	"context"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
)

// QA 2026-12-03 L5: one manifest, opened three ways -- as a layout's only
// entry, by tag out of a two-entry layout, and chosen out of that index --
// is judged on one platform. The config names OS and CPU and no variant
// (OCI makes it optional); the descriptor names the variant.
func TestOpen_VariantlessConfigTakesTheDescriptorsVariantOnEveryPath(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cfg      v1.Platform // what the image config says
		desc     string      // what the index descriptor says
		other    string      // the second index entry
		request  string
		wantPlat string
		wantErr  string // the refusal, for a request below the image
	}{
		{name: "arm v6 asked as v6", cfg: v1.Platform{OS: "linux", Architecture: "arm"}, desc: "linux/arm/v6", other: "linux/arm64",
			request: "linux/arm/v6", wantPlat: "linux/arm/v6"},
		{name: "arm v6 asked as v5", cfg: v1.Platform{OS: "linux", Architecture: "arm"}, desc: "linux/arm/v6", other: "linux/arm64",
			request: "linux/arm/v5", wantErr: "linux/arm/v5"},
		{name: "amd64 v3 asked as v3", cfg: v1.Platform{OS: "linux", Architecture: "amd64"}, desc: "linux/amd64/v3", other: "linux/arm64",
			request: "linux/amd64/v3", wantPlat: "linux/amd64/v3"},
		{name: "amd64 v3 asked as plain amd64", cfg: v1.Platform{OS: "linux", Architecture: "amd64"}, desc: "linux/amd64/v3", other: "linux/arm64",
			request: "linux/amd64", wantErr: "linux/amd64"},
		// The control: a config naming its own variant is judged by it.
		{name: "config with its variant", cfg: v1.Platform{OS: "linux", Architecture: "arm", Variant: "v6"}, desc: "linux/arm/v6", other: "linux/arm64",
			request: "linux/arm/v6", wantPlat: "linux/arm/v6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := platformImage(t, tc.cfg)
			d, err := img.Digest()
			if err != nil {
				t.Fatal(err)
			}
			single := t.TempDir()
			lp, err := layout.Write(single, empty.Index)
			if err != nil {
				t.Fatal(err)
			}
			if err := lp.AppendImage(img, layout.WithPlatform(plat(tc.desc)), named("test")); err != nil {
				t.Fatal(err)
			}
			multi := t.TempDir()
			mp, err := layout.Write(multi, empty.Index)
			if err != nil {
				t.Fatal(err)
			}
			if err := mp.AppendImage(img, layout.WithPlatform(plat(tc.desc)), named("test")); err != nil {
				t.Fatal(err)
			}
			if err := mp.AppendImage(platformImage(t, plat(tc.other)), layout.WithPlatform(plat(tc.other)), named("other")); err != nil {
				t.Fatal(err)
			}
			for _, ref := range []string{
				"oci-dir:" + single,
				"oci-dir:" + single + "@test",
				"oci-dir:" + multi,
				"oci-dir:" + multi + "@test",
			} {
				got, err := Open(context.Background(), ref, tc.request)
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("%s: err = %v, want a refusal naming %s", ref, err, tc.wantErr)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s: Open: %v", ref, err)
					continue
				}
				if got.Platform.Platform != tc.wantPlat || got.Platform.ManifestDigest != d.String() || got.Platform.Match != MatchExact {
					t.Errorf("%s: chose %+v, want %s exact on %s", ref, got.Platform, tc.wantPlat, d)
				}
			}
		})
	}
}

func TestVariantFromDescriptor(t *testing.T) {
	desc := func(s string) *v1.Platform { p := plat(s); return &p }
	for _, tc := range []struct {
		name string
		got  v1.Platform
		desc *v1.Platform
		want string
	}{
		{"filled from the descriptor", plat("linux/arm"), desc("linux/arm/v6"), "linux/arm/v6"},
		{"spellings agree after normalising", plat("linux/x86_64"), desc("linux/amd64/v3"), "linux/x86_64/v3"},
		{"config's own variant kept", plat("linux/arm/v7"), desc("linux/arm/v6"), "linux/arm/v7"},
		{"other CPU not filled", plat("linux/arm64"), desc("linux/arm/v6"), "linux/arm64"},
		{"other OS not filled", plat("windows/arm"), desc("linux/arm/v6"), "windows/arm"},
		{"descriptor without variant", plat("linux/arm"), desc("linux/arm"), "linux/arm"},
		{"no descriptor", plat("linux/arm"), nil, "linux/arm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := variantFromDescriptor(tc.got, tc.desc)
			s := got.OS + "/" + got.Architecture
			if got.Variant != "" {
				s += "/" + got.Variant
			}
			if s != tc.want {
				t.Errorf("= %s, want %s", s, tc.want)
			}
		})
	}
}
