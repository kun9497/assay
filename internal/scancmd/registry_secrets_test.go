package scancmd

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/source/credtest"
)

// What a registry, a helper or the command line itself puts in front of a
// scan (D118, decision B5), driven through Run with the sidecar written.

func scanRegistry(t *testing.T) (*credtest.Registry, string) {
	t.Helper()
	reg := credtest.New(t)
	ref := reg.Host + "/team/app:1"
	if err := remote.Write(mustRef(t, ref), alpineImage(t)); err != nil {
		t.Fatal(err)
	}
	return reg, ref
}

func TestRun_ARegistrysSecretsAreNotPrinted(t *testing.T) {
	for _, leak := range credtest.Leaks(t) {
		// Every request, then only those after the manifest: the config is
		// read inside the pull and a layer after it has returned.
		for _, what := range []string{"all", "config", "layer"} {
			t.Run(leak.Name+"/"+what, func(t *testing.T) {
				dc := credtest.Isolate(t)
				reg, ref := scanRegistry(t)
				img, err := remote.Image(mustRef(t, ref))
				if err != nil {
					t.Fatal(err)
				}
				m, err := img.Manifest()
				if err != nil {
					t.Fatal(err)
				}
				part := map[string]string{"all": "/", "config": m.Config.Digest.String(), "layer": m.Layers[0].Digest.String()}[what]
				reg.Lock(func(w http.ResponseWriter, r *http.Request) bool {
					return (r.URL.Path == "/v2/" || strings.Contains(r.URL.Path, part)) && leak.Gate(w, r)
				})
				credtest.WriteConfig(t, dc, credtest.Auths(reg.Host, credtest.User, credtest.Pass))
				got, code := scanStreams(t, ref)
				if code != 2 || !strings.Contains(got["stderr"], "error: ") {
					t.Errorf("Run = %d, want 2 with an error:\n%s", code, got["stderr"])
				}
				credtest.NoneLeaked(t, got)
			})
		}
	}
}

// An index entry that could not be read is a note inside the platform miss,
// which is passed on as written: the address in it has to go as well.
func TestRun_ARegistrysSecretsAreNotPrintedInAPlatformMiss(t *testing.T) {
	for _, leak := range credtest.Leaks(t) {
		t.Run(leak.Name, func(t *testing.T) {
			dc := credtest.Isolate(t)
			reg := credtest.New(t)
			ref := reg.Host + "/team/app:1"
			unread := imageForArch(t, "riscv64")
			config, err := unread.ConfigName()
			if err != nil {
				t.Fatal(err)
			}
			if err := remote.WriteIndex(mustRef(t, ref), mutate.AppendManifests(empty.Index,
				mutate.IndexAddendum{Add: imageForArch(t, "s390x"), Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "s390x"}}},
				mutate.IndexAddendum{Add: unread})); err != nil {
				t.Fatal(err)
			}
			reg.Lock(func(w http.ResponseWriter, r *http.Request) bool {
				return (r.URL.Path == "/v2/" || strings.HasSuffix(r.URL.Path, config.String())) && leak.Gate(w, r)
			})
			credtest.WriteConfig(t, dc, credtest.Auths(reg.Host, credtest.User, credtest.Pass))
			got, code := scanStreams(t, ref)
			if code != 2 || !strings.Contains(got["stderr"], "could not be read: ") && !strings.Contains(got["stderr"], "answered 403 Forbidden") {
				t.Errorf("Run = %d, want 2 with the entry that was not read:\n%s", code, got["stderr"])
			}
			credtest.NoneLeaked(t, got)
		})
	}
}

func TestRun_AFailingHelpersStreamsAreNotPrinted(t *testing.T) {
	dc := credtest.Isolate(t)
	reg, ref := scanRegistry(t)
	reg.Lock(credtest.Private)
	credtest.FailingHelper(t)
	credtest.WriteConfig(t, dc, `{"credHelpers":{"`+reg.Host+`":"zz"}}`)
	got, code := scanStreams(t, ref)
	if code != 2 || !strings.Contains(got["stderr"], "the credential helper it names failed: exit status 3") {
		t.Errorf("Run = %d, want 2 naming the helper's failure:\n%s", code, got["stderr"])
	}
	credtest.NoneLeaked(t, got)
}

// Decision B6: a login that parses and is refused ends the scan, though the
// image is one an anonymous pull would have been given.
func TestRun_ARefusedLoginIsNotRetriedAnonymously(t *testing.T) {
	credtest.Isolate(t)
	reg, ref := scanRegistry(t)
	reg.Lock(credtest.PublicButStale)
	if got, code := scanStreams(t, ref); code != 0 {
		t.Fatalf("the image is not public: Run = %d\n%s", code, got["stderr"])
	}
	reg.Lock(credtest.PublicButStale)
	t.Setenv("DOCKER_AUTH_CONFIG", credtest.Auths(reg.Host, credtest.User, credtest.StalePass))
	got, code := scanStreams(t, ref)
	if code != 2 || !strings.Contains(got["stderr"], "answered 401 Unauthorized to the credentials offered from the DOCKER_AUTH_CONFIG variable") {
		t.Errorf("Run = %d, want 2 naming the variable:\n%s", code, got["stderr"])
	}
	for _, r := range reg.Seen() {
		if r.Path != "/v2/" && r.Authorization == "" {
			t.Errorf("%s %s was sent without the login", r.Method, r.Path)
		}
	}
	credtest.NoneLeaked(t, got)
}

// A target that carries a user and password is no image reference. It is
// refused without being printed or recorded as typed; one without them is
// still shown whole.
func TestRun_UserinfoInTheTargetIsNotRecorded(t *testing.T) {
	const secret = credtest.URLUser + ":" + credtest.URLPass + "@"
	for _, tt := range []struct{ target, shown string }{
		{"https://" + secret + "registry.example/app:1?t=" + credtest.Signature, "https://registry.example/app:1"},
		{secret + "registry.example/app:1", "registry.example/app:1"},
		{secret + "registry.example/app@sha256:" + strings.Repeat("ab", 32), "registry.example/app@sha256:" + strings.Repeat("ab", 32)},
		{"registry.example/App:1", "registry.example/App:1"},
		{"registry.example/app@sha256:short", "registry.example/app@sha256:short"},
		{"https://registry.example/app:1", "https://registry.example/app:1"},
	} {
		t.Run(tt.shown, func(t *testing.T) {
			credtest.Isolate(t)
			got, code := scanStreams(t, tt.target)
			if code != 2 || !strings.Contains(got["stderr"], tt.shown) || !strings.Contains(got["the sidecar"], tt.shown) {
				t.Errorf("Run = %d, want 2 naming %s:\n%s\n%s", code, tt.shown, got["stderr"], got["the sidecar"])
			}
			credtest.NoneLeaked(t, got)
		})
	}
	// The way out before Run, which writes the same record.
	side := filepath.Join(t.TempDir(), "prov.json")
	var errOut strings.Builder
	Refuse(secret+"registry.example/app:1", Options{ProvenanceFile: side}, io.EOF, &errOut)
	b, err := os.ReadFile(side)
	if err != nil {
		t.Fatal(err)
	}
	credtest.NoneLeaked(t, map[string]string{"Refuse's sidecar": string(b), "stderr": errOut.String()})
}

// A file whose name looks like a login and a host is a file.
func TestRun_AFileNamedLikeUserinfoIsStillAFile(t *testing.T) {
	t.Chdir(t.TempDir())
	const file = "a@b"
	if err := os.WriteFile(file, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var errOut strings.Builder
	Run(context.Background(), testDB(t), file, Options{}, io.Discard, &errOut)
	if !strings.Contains(errOut.String(), "scanned a@b as an sbom") {
		t.Errorf("stderr:\n%s", errOut.String())
	}
}
