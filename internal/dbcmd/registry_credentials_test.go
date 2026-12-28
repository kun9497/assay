package dbcmd

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/dbcmd/trust"
	"github.com/kun9497/assay/internal/source/credtest"
	"github.com/kun9497/assay/internal/store"
)

// `db update`, `db build --seed` and `db push` resolve credentials through
// the chain a scan uses, and word a failure as it does (D118, decision B5).
// Every test here drives the command.

// registryCommand is one command that talks to a registry.
type registryCommand struct {
	name string
	// run returns what the command wrote, the process's own stderr included.
	run func(t *testing.T, ref string) (streams map[string]string, code int)
}

func registryCommands() []registryCommand {
	command := func(f func(t *testing.T, ref string, stdout, stderr io.Writer) int) func(*testing.T, string) (map[string]string, int) {
		return func(t *testing.T, ref string) (map[string]string, int) {
			t.Helper()
			var out, errOut bytes.Buffer
			var code int
			past := credtest.CatchStderr(t, func() { code = f(t, ref, &out, &errOut) })
			return map[string]string{"stdout": out.String(), "stderr": errOut.String(), "the process's stderr": past}, code
		}
	}
	db := func(t *testing.T) string { return filepath.Join(t.TempDir(), "vulnerability.db") }
	return []registryCommand{
		{"db update", command(func(t *testing.T, ref string, stdout, stderr io.Writer) int {
			return Pull(context.Background(), db(t), ref, false, stdout, stderr)
		})},
		{"db build --seed", command(func(t *testing.T, ref string, stdout, stderr io.Writer) int {
			return PullSeed(context.Background(), db(t), ref, stdout, stderr)
		})},
		{"db push", command(func(t *testing.T, ref string, stdout, stderr io.Writer) int {
			return Push(context.Background(), pushable(t, time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)), ref, false, stdout, stderr)
		})},
		{"db push --force", command(func(t *testing.T, ref string, stdout, stderr io.Writer) int {
			return Push(context.Background(), pushable(t, time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)), ref, true, stdout, stderr)
		})},
	}
}

// signedRegistry holds a signed database at the returned reference.
func signedRegistry(t *testing.T) (*credtest.Registry, string) {
	t.Helper()
	reg := credtest.New(t)
	ref := reg.Host + "/team/assay-db:v" + itoa(store.SchemaVersion)
	var logs bytes.Buffer
	if code := Push(context.Background(), pushable(t, time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)), ref, false, io.Discard, &logs); code != 0 {
		t.Fatalf("publish the fixture: %s", logs.String())
	}
	signPublished(t, ref)
	return reg, ref
}

func TestRegistryCommands_ResolveTheScansChain(t *testing.T) {
	podman := func(t *testing.T, host, pass string) {
		p := filepath.Join(t.TempDir(), "auth.json")
		if err := os.WriteFile(p, []byte(credtest.Auths(host, credtest.User, pass)), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("REGISTRY_AUTH_FILE", p)
	}
	environment := func(t *testing.T) {
		t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", credtest.User)
		t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", credtest.Pass)
	}
	for _, tt := range []struct {
		name, source string
		setup        func(t *testing.T, dockerConfig, host string)
	}{
		{"environment, ahead of a stale docker login", "the environment", func(t *testing.T, dc, host string) {
			environment(t)
			credtest.WriteConfig(t, dc, credtest.Auths(host, credtest.User, credtest.StalePass))
		}},
		{"environment scoped to the registry", "the environment", func(t *testing.T, _, host string) {
			environment(t)
			t.Setenv("ASSAY_REGISTRY_AUTH_AUTHORITY", host)
		}},
		{"environment scoped elsewhere leaves the docker login", "the docker config", func(t *testing.T, dc, host string) {
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", credtest.User)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", credtest.StalePass)
			t.Setenv("ASSAY_REGISTRY_AUTH_AUTHORITY", "other.example")
			credtest.WriteConfig(t, dc, credtest.Auths(host, credtest.User, credtest.Pass))
		}},
		{"DOCKER_AUTH_CONFIG with no docker config", "the DOCKER_AUTH_CONFIG variable", func(t *testing.T, _, host string) {
			t.Setenv("DOCKER_AUTH_CONFIG", credtest.Auths(host, credtest.User, credtest.Pass))
		}},
		{"docker config", "the docker config", func(t *testing.T, dc, host string) {
			credtest.WriteConfig(t, dc, credtest.Auths(host, credtest.User, credtest.Pass))
		}},
		{"podman file beside another registry's docker login", "the podman auth file", func(t *testing.T, dc, host string) {
			credtest.WriteConfig(t, dc, credtest.Auths("other.example", credtest.User, credtest.StalePass))
			podman(t, host, credtest.Pass)
		}},
	} {
		for _, cmd := range registryCommands() {
			t.Run(tt.name+"/"+cmd.name, func(t *testing.T) {
				dc := credtest.Isolate(t)
				reg, ref := signedRegistry(t)
				reg.Lock(credtest.Private)
				tt.setup(t, dc, reg.Host)
				got, code := cmd.run(t, ref)
				if code != 0 {
					t.Errorf("exit %d, want 0", code)
				}
				if want := "registry credentials for " + reg.Host + ": from " + tt.source + "\n"; strings.Count(got["stderr"], want) != 1 {
					t.Errorf("stderr does not say %q once:\n%s", want, got["stderr"])
				}
				credtest.NoneLeaked(t, got)
			})
		}
	}
}

// A half-set credential stops the command before any request, as it stops a
// scan.
func TestRegistryCommands_HalfSetEnvironmentMakesNoRequest(t *testing.T) {
	for _, cmd := range registryCommands() {
		t.Run(cmd.name, func(t *testing.T) {
			credtest.Isolate(t)
			reg, ref := signedRegistry(t)
			reg.Lock(credtest.Private)
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", credtest.User)
			got, code := cmd.run(t, ref)
			if code != 2 || !strings.Contains(got["stderr"], "ASSAY_REGISTRY_AUTH_USERNAME is set without ASSAY_REGISTRY_AUTH_PASSWORD") {
				t.Errorf("exit %d, want 2 naming the variables:\n%s", code, got["stderr"])
			}
			if n := len(reg.Seen()); n != 0 {
				t.Errorf("%d requests reached the registry", n)
			}
			credtest.NoneLeaked(t, got)
		})
	}
}

func TestRegistryCommands_AFailingHelpersOutputIsNotPrinted(t *testing.T) {
	for _, cmd := range registryCommands() {
		t.Run(cmd.name, func(t *testing.T) {
			dc := credtest.Isolate(t)
			reg, ref := signedRegistry(t)
			reg.Lock(credtest.Private)
			credtest.FailingHelper(t)
			credtest.WriteConfig(t, dc, `{"credHelpers":{"`+reg.Host+`":"zz"}}`)
			got, code := cmd.run(t, ref)
			if code != 2 || !strings.Contains(got["stderr"], "the credential helper it names failed: exit status 3") {
				t.Errorf("exit %d, want 2 naming the helper's failure:\n%s", code, got["stderr"])
			}
			credtest.NoneLeaked(t, got)
		})
	}
}

// What a registry answers with can hold a secret of its own: the signed
// address it redirects to, a store's refusal, the login echoed back.
func TestRegistryCommands_ARegistrysSecretsAreNotPrinted(t *testing.T) {
	for _, leak := range credtest.Leaks(t) {
		for _, cmd := range registryCommands() {
			t.Run(leak.Name+"/"+cmd.name, func(t *testing.T) {
				dc := credtest.Isolate(t)
				reg, ref := signedRegistry(t)
				reg.Lock(leak.Gate)
				credtest.WriteConfig(t, dc, credtest.Auths(reg.Host, credtest.User, credtest.Pass))
				got, code := cmd.run(t, ref)
				if code != 2 || !strings.Contains(got["stderr"], "error: ") {
					t.Errorf("exit %d, want 2 with an error:\n%s", code, got["stderr"])
				}
				credtest.NoneLeaked(t, got)
			})
		}
	}
}

// The manifest is served and the signature or the layer behind it is not: the
// failures that arrive after the first request.
func TestRegistryCommands_ALaterRequestsSecretsAreNotPrinted(t *testing.T) {
	for _, leak := range credtest.Leaks(t) {
		for _, what := range []string{"signature", "signature's payload", "database"} {
			for _, cmd := range registryCommands()[:2] {
				t.Run(leak.Name+"/"+what+"/"+cmd.name, func(t *testing.T) {
					dc := credtest.Isolate(t)
					reg, ref := signedRegistry(t)
					r, d := hashOf(t, ref)
					sig := trust.SigTag(d)
					part := map[string]string{"signature": sig,
						"signature's payload": firstLayer(t, r.Context().Tag(sig)), "database": firstLayer(t, r)}[what]
					reg.Lock(func(w http.ResponseWriter, r *http.Request) bool {
						return (r.URL.Path == "/v2/" || strings.Contains(r.URL.Path, part)) && leak.Gate(w, r)
					})
					credtest.WriteConfig(t, dc, credtest.Auths(reg.Host, credtest.User, credtest.Pass))
					got, code := cmd.run(t, ref)
					if code != 2 {
						t.Errorf("exit %d, want 2:\n%s", code, got["stderr"])
					}
					credtest.NoneLeaked(t, got)
				})
			}
		}
	}
}

// firstLayer is the digest of the only blob the pull of r reads.
func firstLayer(t *testing.T, r name.Reference) string {
	t.Helper()
	img, err := remote.Image(r)
	if err != nil {
		t.Fatal(err)
	}
	m, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	return m.Layers[0].Digest.String()
}

// Decision B6. A variable that does not parse is warned of without its value
// and the next link answers; a login that parses and is refused is exit 2,
// with no request made again without it.
func TestRegistryCommands_BrokenVariableAndRefusedLogin(t *testing.T) {
	for _, cmd := range registryCommands() {
		t.Run("variable does not parse/"+cmd.name, func(t *testing.T) {
			dc := credtest.Isolate(t)
			reg, ref := signedRegistry(t)
			reg.Lock(credtest.Private)
			t.Setenv("DOCKER_AUTH_CONFIG", credtest.Auths(reg.Host, credtest.User, credtest.StalePass)+credtest.Pass)
			credtest.WriteConfig(t, dc, credtest.Auths(reg.Host, credtest.User, credtest.Pass))
			got, code := cmd.run(t, ref)
			if code != 0 {
				t.Errorf("exit %d, want 0", code)
			}
			if n := strings.Count(got["stderr"], "warning: the DOCKER_AUTH_CONFIG variable was passed over"); n != 1 {
				t.Errorf("%d warnings of the variable, want 1:\n%s", n, got["stderr"])
			}
			credtest.NoneLeaked(t, got)
		})
		for _, source := range []string{"the DOCKER_AUTH_CONFIG variable", "the docker config", "the environment"} {
			t.Run("login refused from "+source+"/"+cmd.name, func(t *testing.T) {
				dc := credtest.Isolate(t)
				reg, ref := signedRegistry(t)
				reg.Lock(credtest.PublicButStale)
				login := credtest.Auths(reg.Host, credtest.User, credtest.StalePass)
				switch source {
				case "the environment":
					t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", credtest.User)
					t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", credtest.StalePass)
				case "the docker config":
					credtest.WriteConfig(t, dc, login)
				default:
					t.Setenv("DOCKER_AUTH_CONFIG", login)
				}
				got, code := cmd.run(t, ref)
				if code != 2 {
					t.Errorf("exit %d, want 2", code)
				}
				if want := "registry " + reg.Host + " answered 401 Unauthorized to the credentials offered from " + source; !strings.Contains(got["stderr"], want) {
					t.Errorf("stderr lacks %q:\n%s", want, got["stderr"])
				}
				for _, r := range reg.Seen() {
					if r.Path != "/v2/" && r.Authorization == "" {
						t.Errorf("%s %s was sent without the login", r.Method, r.Path)
					}
				}
				credtest.NoneLeaked(t, got)
			})
		}
	}
}

// A user and password written into the reference are not printed back.
func TestRegistryCommands_UserinfoInTheReference(t *testing.T) {
	for _, cmd := range registryCommands() {
		for _, ref := range []string{
			"https://" + credtest.URLUser + ":" + credtest.URLPass + "@registry.example/assay-db:v9?t=" + credtest.Signature,
			credtest.URLUser + ":" + credtest.URLPass + "@registry.example/assay-db:v9",
		} {
			credtest.Isolate(t)
			got, code := cmd.run(t, ref)
			if code != 2 || !strings.Contains(got["stderr"], "registry.example/assay-db:v9") {
				t.Errorf("%s: exit %d, want 2 naming the reference:\n%s", cmd.name, code, got["stderr"])
			}
			credtest.NoneLeaked(t, got)
		}
	}
}

// rerouted sends every request to srv, whatever host it names, and records
// the Authorization headers.
type rerouted struct {
	srv  *httptest.Server
	mu   sync.Mutex
	auth []string
}

func (r *rerouted) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.auth = append(r.auth, req.Header.Get("Authorization"))
	r.mu.Unlock()
	out := req.Clone(req.Context())
	out.URL.Scheme, out.URL.Host = "http", strings.TrimPrefix(r.srv.URL, "http://")
	return http.DefaultTransport.RoundTrip(out)
}

// `assay db update` with no --from asks the built-in reference's registry,
// which the job never named: a credential the job set for the registry it
// scans, without saying which that is, must not be sent there.
func TestPull_UnscopedEnvironmentIsNotOfferedToTheDefaultRegistry(t *testing.T) {
	for _, tt := range []struct {
		name, authority string
		offered         bool
	}{
		{"no authority", "", false},
		{"authority names it", "ghcr.io", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			credtest.Isolate(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { credtest.Challenge(w) }))
			t.Cleanup(srv.Close)
			rt := &rerouted{srv: srv}
			old := remote.DefaultTransport
			remote.DefaultTransport = rt
			t.Cleanup(func() { remote.DefaultTransport = old })
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", credtest.User)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", credtest.Pass)
			t.Setenv("ASSAY_REGISTRY_AUTH_AUTHORITY", tt.authority)

			var errOut bytes.Buffer
			if code := Pull(context.Background(), filepath.Join(t.TempDir(), "db"), Ref(DefaultRef), false, io.Discard, &errOut); code != 2 {
				t.Fatalf("exit %d, want 2 from a registry that refuses everything", code)
			}
			offered := false
			for _, a := range rt.auth {
				offered = offered || a != ""
			}
			if len(rt.auth) == 0 || offered != tt.offered {
				t.Errorf("%d requests, credential offered: %v, want %v\n%s", len(rt.auth), offered, tt.offered, errOut.String())
			}
			if said := strings.Contains(errOut.String(), "without ASSAY_REGISTRY_AUTH_AUTHORITY"); said == tt.offered {
				t.Errorf("stderr says the credential was held back: %v, want %v\n%s", said, !tt.offered, errOut.String())
			}
			credtest.NoneLeaked(t, map[string]string{"stderr": errOut.String()})
		})
	}
}
