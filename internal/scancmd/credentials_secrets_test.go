package scancmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// The error paths of D118's chain, each driven through Run with a credential
// generated for the test planted where the path would quote it, and
// DOCKER_AUTH_CONFIG as a link of the chain.

// planted is a generated credential and every piece of it no output may hold.
type planted struct{ user, pass, enc string }

func plant(t *testing.T) planted { return plantLen(t, 12) }

func plantLen(t *testing.T, n int) planted {
	t.Helper()
	b := make([]byte, 5+n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	p := planted{user: "Usr" + hex.EncodeToString(b[:5]), pass: "Pwd" + hex.EncodeToString(b[5:])}
	p.enc = base64.StdEncoding.EncodeToString([]byte(p.user + ":" + p.pass))
	return p
}

// absent fails the test when any stream holds the user, the password, the
// encoded pair, or the first or last eight characters of one of them.
func (p planted) absent(t *testing.T, streams map[string]string) {
	t.Helper()
	for _, v := range []string{p.user, p.pass, p.enc} {
		for _, piece := range []string{v, v[:8], v[len(v)-8:]} {
			for name, s := range streams {
				if strings.Contains(s, piece) {
					t.Errorf("%s holds %q, a piece of a credential:\n%s", name, piece, s)
				}
			}
		}
	}
}

// scanStreams is runScan with the sidecar, and with the process's own stderr
// caught as well: docker/cli printed there, past the writer Run is given.
func scanStreams(t *testing.T, target string) (streams map[string]string, code int) {
	t.Helper()
	side := filepath.Join(t.TempDir(), "prov.json")
	caught, err := os.Create(filepath.Join(t.TempDir(), "os-stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer caught.Close()
	real := os.Stderr
	os.Stderr = caught
	defer func() { os.Stderr = real }()

	var out, errOut bytes.Buffer
	code = Run(context.Background(), testDB(t), target, Options{ProvenanceFile: side}, &out, &errOut)
	os.Stderr = real
	raw, err := os.ReadFile(caught.Name())
	if err != nil {
		t.Fatal(err)
	}
	sc, err := os.ReadFile(side)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"stdout": out.String(), "stderr": errOut.String(),
		"the process's stderr": string(raw), "the sidecar": string(sc)}, code
}

// installHelper puts a docker credential helper called zz first on PATH. It
// prints output and exits with code, or exits 9 when it can see
// DOCKER_AUTH_CONFIG: a helper is started by the library, so what it sees is
// what the library was given.
func installHelper(t *testing.T, output string, code int) {
	t.Helper()
	dir := t.TempDir()
	payload := filepath.Join(dir, "payload")
	if err := os.WriteFile(payload, []byte(output), 0o600); err != nil {
		t.Fatal(err)
	}
	file := "docker-credential-zz"
	script := fmt.Sprintf("#!/bin/sh\n[ -z \"$DOCKER_AUTH_CONFIG\" ] || exit 9\ncat '%s'\nexit %d\n", payload, code)
	if runtime.GOOS == "windows" {
		file += ".cmd"
		script = fmt.Sprintf("@if defined DOCKER_AUTH_CONFIG exit /b 9\r\n@type \"%s\"\r\n@exit /b %d\r\n", payload, code)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func writeSecretFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func authsJSON(host, enc string) string {
	return fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, host, enc)
}

// A broken credential source stops the scan before any request, says which
// source and what kind of failure, and quotes none of it (D118).
func TestRun_RegistryCredentialErrorsHoldNoValue(t *testing.T) {
	type env struct{ dockerConfig, home, host string }
	helper := func(output string, code int) func(*testing.T, env, planted) {
		return func(t *testing.T, e env, p planted) {
			writeSecretFile(t, filepath.Join(e.dockerConfig, "config.json"), `{"credHelpers":{"`+e.host+`":"zz"}}`)
			r := strings.NewReplacer("USER", p.user, "PASS", p.pass)
			installHelper(t, r.Replace(output), code)
		}
	}
	config := func(value string) func(*testing.T, env, planted) {
		return func(t *testing.T, e env, p planted) {
			r := strings.NewReplacer("HOST", e.host, "USER", p.user, "PASS", p.pass, "ENC", p.enc)
			writeSecretFile(t, filepath.Join(e.dockerConfig, "config.json"), r.Replace(value))
		}
	}
	const badHelper = "read docker config: the credential helper it names "

	for _, tt := range []struct {
		name  string
		setup func(*testing.T, env, planted)
		want  []string
	}{
		{"authority is a URL with userinfo", func(t *testing.T, e env, p planted) {
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", p.user)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", p.pass)
			t.Setenv("ASSAY_REGISTRY_AUTH_AUTHORITY", "https://"+p.user+":"+p.pass+"@"+e.host)
		}, []string{"ASSAY_REGISTRY_AUTH_AUTHORITY is not a registry host"}},

		{"helper prints the credential and fails", helper(`{"Username":"USER","Secret":"PASS"}`, 3),
			[]string{badHelper + "failed: exit status 3 (what the helper printed is not shown"}},
		{"helper output holds the library's separator", helper("PASS, out: `USER, out: `", 3),
			[]string{badHelper + "failed: exit status 3 (what"}},
		{"helper prints the bare password", helper("PASS", 0), []string{badHelper + "did not answer in the helper protocol"}},
		{"helper answers with another shape", helper(`{"Username":["USER","PASS"]}`, 0),
			[]string{badHelper + "did not answer in the helper protocol"}},
		{"helper answer is cut short", helper(`{"Username":"USER","Secret":"PASS`, 0),
			[]string{badHelper + "did not answer in the helper protocol"}},
		{"helper prints nothing", helper("", 0), []string{badHelper + "did not answer in the helper protocol"}},
		{"helper is not installed", func(t *testing.T, e env, p planted) {
			writeSecretFile(t, filepath.Join(e.dockerConfig, "config.json"),
				`{"credsStore":"absent-from-path","auths":{"other.example":{"auth":"`+p.enc+`"}}}`)
		}, []string{badHelper + "failed: ", `"docker-credential-absent-from-path": executable file not found`}},

		{"config: stray quote in auth", config(`{"auths":{"HOST":{"auth":"ENC"PASS"}}}`),
			[]string{"read docker config: not valid JSON at byte "}},
		{"config: auths is a string", config(`{"auths":"ENC"}`),
			[]string{"read docker config: not docker's config format at byte "}},
		{"config: cut short", config(`{"auths":{"HOST":{"auth":"ENC`),
			[]string{"read docker config: not valid JSON: the file ends too early"}},
		{"config: auth not base64", config(`{"auths":{"HOST":{"auth":"PASS!"}}}`),
			[]string{"read docker config: the auth of an entry is not base64 at byte "}},
		{"config: auth without a colon", func(t *testing.T, e env, p planted) {
			writeSecretFile(t, filepath.Join(e.dockerConfig, "config.json"),
				authsJSON(e.host, base64.StdEncoding.EncodeToString([]byte(p.pass))))
		}, []string{"read docker config: the auth of an entry is not user:password"}},

		// Only the host of a URL key is matched, so its tail is anything.
		{"podman: the entry's key ends in the password", func(t *testing.T, e env, p planted) {
			auth := filepath.Join(t.TempDir(), "auth.json")
			writeSecretFile(t, auth, authsJSON("https://"+e.host+"/v1/?token="+p.pass, "not base64"))
			t.Setenv("REGISTRY_AUTH_FILE", auth)
		}, []string{"parse podman auth file ", "is not base64"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dc := isolateCredentials(t)
			ar := newAuthRegistry(t, acceptBasic)
			ref := ar.push(t)
			p := plant(t)
			tt.setup(t, env{dockerConfig: dc, home: os.Getenv("HOME"), host: ar.host}, p)
			wantCredentialError(t, ar, ref, p, tt.want...)
		})
	}

	// The two variables that hold a path, holding the config itself. The value
	// is long enough that every system refuses the name instead of calling it
	// missing, which would be no login at all.
	t.Run("REGISTRY_AUTH_FILE holds the JSON", func(t *testing.T) {
		isolateCredentials(t)
		ar := newAuthRegistry(t, acceptBasic)
		ref := ar.push(t)
		p := plantLen(t, 200)
		t.Setenv("REGISTRY_AUTH_FILE", authsJSON(ar.host, p.enc))
		wantCredentialError(t, ar, ref, p, "read podman auth file: the file REGISTRY_AUTH_FILE names: ")
	})
	t.Run("DOCKER_CONFIG holds the JSON", func(t *testing.T) {
		isolateCredentials(t)
		ar := newAuthRegistry(t, acceptBasic)
		ref := ar.push(t)
		p := plantLen(t, 200)
		writeSecretFile(t, filepath.Join(os.Getenv("HOME"), ".docker", "config.json"), `{}`)
		t.Setenv("DOCKER_CONFIG", authsJSON(ar.host, p.enc))
		wantCredentialError(t, ar, ref, p, "read docker config: $DOCKER_CONFIG/config.json: ")
	})
}

func wantCredentialError(t *testing.T, ar *authRegistry, ref string, p planted, want ...string) {
	t.Helper()
	got, code := scanStreams(t, ref)
	if code != 2 {
		t.Errorf("Run = %d, want 2\nstderr: %s", code, got["stderr"])
	}
	for _, w := range want {
		if !strings.Contains(got["stderr"], w) {
			t.Errorf("stderr lacks %q:\n%s", w, got["stderr"])
		}
	}
	// encoding/json's words for the character it stopped at. One byte is
	// shorter than any piece absent looks for, and it can be the password's.
	if strings.Contains(got["stderr"], "invalid character") {
		t.Errorf("the decoder's quoted character was printed: %s", got["stderr"])
	}
	if s := got["the process's stderr"]; s != "" {
		t.Errorf("something was printed past the scan's writer: %s", s)
	}
	if n := ar.requests.Load(); n != 0 {
		t.Errorf("%d request(s) reached the registry; a broken source stops the scan first", n)
	}
	p.absent(t, got)
}

// A token server that answers without a token under a name the library knows
// has its whole answer quoted by the library, and what is in it then is a live
// credential: a refresh token, or a token under another name. The exchange is
// made for the first request and again whenever the registry challenges a
// later one, so it can fail before the manifest, on the config, or on a layer
// after the pull has returned.
func TestRun_RegistryTokenAnswerIsNotPrinted(t *testing.T) {
	for _, tt := range []struct {
		name  string
		grant int64 // token requests answered with a token
		again string
	}{
		{"first exchange", 0, ""},
		{"exchange for the config", 1, "config"},
		{"exchange for a layer", 1, "layer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			isolateCredentials(t)
			p, issued := plant(t), plant(t)
			img := alpineImage(t)
			m, err := img.Manifest()
			if err != nil {
				t.Fatal(err)
			}
			refused := map[string]string{"config": m.Config.Digest.String(), "layer": m.Layers[0].Digest.String()}[tt.again]

			tr := newTokenRegistry(t, tt.grant, issued)
			ref := tr.host + "/team/app:1"
			if err := remote.Write(mustRef(t, ref), img); err != nil {
				t.Fatal(err)
			}
			if refused != "" {
				tr.refused = []string{refused}
			}
			tr.locked.Store(true)
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", p.user)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", p.pass)

			got, code := scanStreams(t, ref)
			if code != 2 || !strings.Contains(got["stderr"], "the registry's token server answered without a token") {
				t.Errorf("Run = %d, want 2 naming the token server\nstderr: %s", code, got["stderr"])
			}
			if n := tr.asked.Load(); n != tt.grant+1 {
				t.Errorf("%d token requests, want %d", n, tt.grant+1)
			}
			p.absent(t, got)
			issued.absent(t, got)
		})
	}
}

// An index entry that states no platform is read to be judged, and one that
// cannot be read is noted in the platform miss instead of returned, so the
// failed exchange travels as a note's text and not as the pull's error.
func TestRun_RegistryTokenAnswerIsNotPrintedInAPlatformMiss(t *testing.T) {
	const note = "the registry's token server answered without a token " +
		"(its answer is not shown, because it can hold a credential))"
	for _, tt := range []struct {
		name    string
		blob    string // what of each platform-less entry is challenged again
		entries []string
		want    string
	}{
		{"an entry's manifest", "manifest", []string{"riscv64"}, " could not be read: "},
		{"an entry's config", "config", []string{"riscv64"}, " could not be read: "},
		{"two entries", "config", []string{"riscv64", "ppc64le"}, "(2 entries could not be read; the first, "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			isolateCredentials(t)
			p, issued := plant(t), plant(t)
			tr := newTokenRegistry(t, 1, issued)

			// s390x is offered and is no host the suite runs on, so the walk
			// ends in a miss.
			adds := []mutate.IndexAddendum{{Add: imageForArch(t, "s390x"),
				Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "s390x"}}}}
			for _, arch := range tt.entries {
				img := imageForArch(t, arch)
				digest, err := img.Digest()
				if tt.blob == "config" {
					digest, err = img.ConfigName()
				}
				if err != nil {
					t.Fatal(err)
				}
				tr.refused = append(tr.refused, digest.String())
				adds = append(adds, mutate.IndexAddendum{Add: img})
			}
			ref := tr.host + "/team/app:1"
			if err := remote.WriteIndex(mustRef(t, ref), mutate.AppendManifests(empty.Index, adds...)); err != nil {
				t.Fatal(err)
			}
			tr.locked.Store(true)
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", p.user)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", p.pass)

			got, code := scanStreams(t, ref)
			if code != 2 {
				t.Errorf("Run = %d, want 2", code)
			}
			// The hint comes after the note: withholding the answer must not
			// take the rest of the miss with it.
			for _, w := range []string{"it offers linux/s390x (", tt.want, note + "; pass --platform to scan one of them"} {
				if !strings.Contains(got["stderr"], w) {
					t.Errorf("stderr lacks %q:\n%s", w, got["stderr"])
				}
			}
			if n := tr.asked.Load(); n != int64(1+len(tt.entries)) {
				t.Errorf("%d token requests, want %d", n, 1+len(tt.entries))
			}
			p.absent(t, got)
			issued.absent(t, got)
		})
	}
}

// tokenRegistry is a registry behind a token server that grants its first
// grant requests and answers the rest with issued under names the library does
// not take a token from. Once locked, it challenges a request without the
// token, and every request for a refused digest.
type tokenRegistry struct {
	host    string
	locked  atomic.Bool
	refused []string // set before locked
	asked   atomic.Int64
}

func newTokenRegistry(t *testing.T, grant int64, issued planted) *tokenRegistry {
	t.Helper()
	tr := &tokenRegistry{}
	inner := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token" && tr.asked.Add(1) <= grant:
			_, _ = io.WriteString(w, `{"token":"granted"}`)
		case r.URL.Path == "/token":
			_, _ = io.WriteString(w, `{"refresh_token":"`+issued.pass+`","jwt":"`+issued.enc+`"}`)
		case tr.locked.Load() && (r.Header.Get("Authorization") != "Bearer granted" ||
			slices.ContainsFunc(tr.refused, func(d string) bool { return strings.HasSuffix(r.URL.Path, d) })):
			w.Header().Set("WWW-Authenticate", `Bearer realm="http://`+r.Host+`/token",service="s"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			inner.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	tr.host = strings.TrimPrefix(srv.URL, "http://")
	return tr
}

// imageForArch is alpineImage for another architecture.
func imageForArch(t *testing.T, arch string) v1.Image {
	t.Helper()
	img := alpineImage(t)
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.Architecture = arch
	img, err = mutate.ConfigFile(img, cf)
	if err != nil {
		t.Fatal(err)
	}
	return img
}

const variableSource = "the DOCKER_AUTH_CONFIG variable"

func encode(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// DOCKER_AUTH_CONFIG is the chain's second link: used whether or not a docker
// config exists, ahead of the config file and podman's, named as itself on
// stderr and in the report's record.
func TestRun_RegistryDockerAuthConfigVariable(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, dockerConfig, host string)
	}{
		{"no config.json", func(*testing.T, string, string) {}},
		{"an empty config.json", func(t *testing.T, dc, _ string) {
			writeSecretFile(t, filepath.Join(dc, "config.json"), `{"auths":{}}`)
		}},
		{"a stale docker login", func(t *testing.T, dc, host string) {
			writeAuthsFile(t, filepath.Join(dc, "config.json"), host, regUser, regWrongPass)
		}},
		{"a broken docker config", func(t *testing.T, dc, _ string) {
			writeSecretFile(t, filepath.Join(dc, "config.json"), `{`)
		}},
		{"a stale podman login", func(t *testing.T, _, host string) {
			auth := filepath.Join(t.TempDir(), "auth.json")
			writeAuthsFile(t, auth, host, regUser, regWrongPass)
			t.Setenv("REGISTRY_AUTH_FILE", auth)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dc := isolateCredentials(t)
			ar := newAuthRegistry(t, acceptBasic)
			ref := ar.push(t)
			tt.setup(t, dc, ar.host)
			value := authsJSON(ar.host, encode(regUser, regPass))
			t.Setenv("DOCKER_AUTH_CONFIG", value)

			got, code := scanStreams(t, ref)
			wantScanned(t, got["stdout"], got["stderr"], code)
			if !strings.Contains(got["stderr"], sourceLine(ar.host, variableSource)) {
				t.Errorf("stderr lacks the variable's source line:\n%s", got["stderr"])
			}
			if !strings.Contains(got["the sidecar"], `"registryCredentials": "docker-auth-config-variable"`) {
				t.Errorf("the record does not name the variable:\n%s", got["the sidecar"])
			}
			if os.Getenv("DOCKER_AUTH_CONFIG") != value {
				t.Error("the scan changed DOCKER_AUTH_CONFIG")
			}
			assertNoSecrets(t, got["stdout"]+got["the sidecar"], got["stderr"]+got["the process's stderr"])
		})
	}
}

// ASSAY_REGISTRY_AUTH_* is what the job states for assay, so it answers before
// the variable is looked at, a broken one included, the same as a broken
// docker config behind it.
func TestRun_RegistryEnvironmentBeatsDockerAuthConfig(t *testing.T) {
	for _, broken := range []bool{false, true} {
		t.Run(fmt.Sprintf("broken=%v", broken), func(t *testing.T) {
			isolateCredentials(t)
			ar := newAuthRegistry(t, acceptBasic)
			ref := ar.push(t)
			value := authsJSON(ar.host, encode(regUser, regWrongPass))
			if broken {
				value = value[:20]
			}
			t.Setenv("DOCKER_AUTH_CONFIG", value)
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", regUser)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", regPass)

			out, errOut, code := runScan(t, ref)
			wantScanned(t, out, errOut, code)
			if !strings.Contains(errOut, sourceLine(ar.host, "the environment")) {
				t.Errorf("stderr lacks the environment source line:\n%s", errOut)
			}
			if strings.Contains(errOut, "DOCKER_AUTH_CONFIG") {
				t.Errorf("the variable was not looked at, and stderr speaks of it:\n%s", errOut)
			}
		})
	}
}

// A registry the variable has no entry for goes on to the next link, and the
// link that answers is the one named. The library is called with the variable
// out of its environment and puts it back.
func TestRun_RegistryDockerAuthConfigFallsThrough(t *testing.T) {
	for _, tt := range []struct {
		name, source string
		setup        func(t *testing.T, dockerConfig, host string)
	}{
		{"docker config", "the docker config", func(t *testing.T, dc, host string) {
			writeAuthsFile(t, filepath.Join(dc, "config.json"), host, regUser, regPass)
		}},
		{"docker credential helper", "the docker config", func(t *testing.T, dc, host string) {
			writeSecretFile(t, filepath.Join(dc, "config.json"), `{"credHelpers":{"`+host+`":"zz"}}`)
			installHelper(t, `{"Username":"`+regUser+`","Secret":"`+regPass+`"}`, 0)
		}},
		{"podman auth file", "the podman auth file", func(t *testing.T, _, host string) {
			auth := filepath.Join(t.TempDir(), "auth.json")
			writeAuthsFile(t, auth, host, regUser, regPass)
			t.Setenv("REGISTRY_AUTH_FILE", auth)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dc := isolateCredentials(t)
			ar := newAuthRegistry(t, acceptBasic)
			ref := ar.push(t)
			tt.setup(t, dc, ar.host)
			value := authsJSON("other.example", encode(regUser, regWrongPass))
			t.Setenv("DOCKER_AUTH_CONFIG", value)

			got, code := scanStreams(t, ref)
			wantScanned(t, got["stdout"], got["stderr"], code)
			if !strings.Contains(got["stderr"], sourceLine(ar.host, tt.source)) {
				t.Errorf("stderr lacks %s's source line:\n%s", tt.source, got["stderr"])
			}
			if strings.Contains(got["stderr"], "DOCKER_AUTH_CONFIG") {
				t.Errorf("a readable value with no entry was reported on:\n%s", got["stderr"])
			}
			if os.Getenv("DOCKER_AUTH_CONFIG") != value {
				t.Error("the scan did not put DOCKER_AUTH_CONFIG back")
			}
		})
	}
}

// A stale entry is a 401 that names the variable, in place of a good docker
// login behind it, and does not send the reader to a docker login that would
// change nothing. With no source answering, the variable is one of those named.
func TestRun_RegistryDockerAuthConfigRefused(t *testing.T) {
	t.Run("stale entry", func(t *testing.T) {
		dc := isolateCredentials(t)
		ar := newAuthRegistry(t, acceptBasic)
		ref := ar.push(t)
		writeAuthsFile(t, filepath.Join(dc, "config.json"), ar.host, regUser, regPass)
		t.Setenv("DOCKER_AUTH_CONFIG", authsJSON(ar.host, encode(regUser, regWrongPass)))

		got, code := scanStreams(t, ref)
		want := "registry " + ar.host + " answered 401 Unauthorized to the credentials offered from " +
			variableSource + "; correct the registry's entry in DOCKER_AUTH_CONFIG, or set ASSAY_REGISTRY_AUTH_USERNAME"
		if code != 2 || !strings.Contains(got["stderr"], want) {
			t.Errorf("Run = %d, want 2 with %q\nstderr: %s", code, want, got["stderr"])
		}
		if !strings.Contains(got["the sidecar"], `"registryCredentials": "docker-auth-config-variable"`) {
			t.Errorf("the record does not name the refused source:\n%s", got["the sidecar"])
		}
		assertNoSecrets(t, got["stdout"]+got["the sidecar"], got["stderr"]+got["the process's stderr"])
	})
	t.Run("no entry anywhere", func(t *testing.T) {
		isolateCredentials(t)
		ar := newAuthRegistry(t, acceptBasic)
		ref := ar.push(t)
		_, errOut, code := runScan(t, ref)
		want := "(the environment, the DOCKER_AUTH_CONFIG variable, the docker config and the podman auth file had none for it)"
		if code != 2 || !strings.Contains(errOut, want) {
			t.Errorf("Run = %d, want 2 with %q\nstderr: %s", code, want, errOut)
		}
	})
}
