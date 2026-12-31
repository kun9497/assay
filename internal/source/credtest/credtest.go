// Package credtest serves the registries that tests of assay's credential
// handling (D118) need, and holds the marker values those tests plant.
// internal/scancmd, internal/dbcmd and cmd/dbstatus resolve credentials
// through one chain and word failures through one function, so their tests
// share one registry and one definition of "nothing leaked".
//
// Every value here is made up. No test reads a real login: Isolate points
// every source of the chain at an empty directory first.
package credtest

import (
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
)

// The markers. Chosen so that no other text of any output contains them.
const (
	User      = "Usr7Zq1Marker"
	Pass      = "Pwd9Kx2Marker"
	StalePass = "Old5Hd3Marker"
	// The parts of an address a registry redirects to.
	URLUser   = "Url4Ub8Marker"
	URLPass   = "Url6Pb9Marker"
	Signature = "Sig8Vn4Marker"
	// Body is what an answer in no registry's format holds.
	Body = "Bod3Wt6Marker"
	// HelperOut and HelperErr are a credential helper's two streams.
	HelperOut = "Hlo2Jc5Marker"
	HelperErr = "Hle1Rf7Marker"
)

// Encoded is the auth field of a login.
func Encoded(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// Basic is the Authorization header of a login.
func Basic(user, pass string) string { return "Basic " + Encoded(user, pass) }

// Auths is a docker config with one login, which is also DOCKER_AUTH_CONFIG's
// and podman's format.
func Auths(host, user, pass string) string {
	return fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, host, Encoded(user, pass))
}

// Isolate points every source of the chain at an empty place and returns the
// docker config directory.
func Isolate(t testing.TB) (dockerConfig string) {
	t.Helper()
	home, dockerConfig := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("DOCKER_CONFIG", dockerConfig)
	for _, v := range []string{"REGISTRY_AUTH_FILE", "XDG_RUNTIME_DIR", "DOCKER_AUTH_CONFIG",
		"ASSAY_REGISTRY_AUTH_USERNAME", "ASSAY_REGISTRY_AUTH_PASSWORD",
		"ASSAY_REGISTRY_AUTH_TOKEN", "ASSAY_REGISTRY_AUTH_AUTHORITY"} {
		t.Setenv(v, "")
	}
	return dockerConfig
}

// WriteConfig writes a config.json into a docker config directory.
func WriteConfig(t testing.TB, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// FailingHelper installs a docker credential helper called zz that writes
// HelperOut to its stdout, HelperErr to its stderr, and fails.
func FailingHelper(t testing.TB) {
	t.Helper()
	dir := t.TempDir()
	file, script := "docker-credential-zz",
		"#!/bin/sh\necho "+HelperErr+" >&2\necho "+HelperOut+"\nexit 3\n"
	if runtime.GOOS == "windows" {
		file += ".cmd"
		script = "@echo " + HelperErr + " 1>&2\r\n@echo " + HelperOut + "\r\n@exit /b 3\r\n"
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// Request is one request a locked registry was asked.
type Request struct{ Method, Path, Authorization string }

// Registry is an in-memory registry. Until Lock it admits everything; from
// then on Gate sees each request first.
type Registry struct {
	Host string
	mu   sync.Mutex
	gate func(http.ResponseWriter, *http.Request) bool
	seen []Request
}

// New starts one.
func New(t testing.TB) *Registry {
	t.Helper()
	reg := &Registry{}
	inner := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reg.mu.Lock()
		gate := reg.gate
		if gate != nil {
			reg.seen = append(reg.seen, Request{r.Method, r.URL.Path, r.Header.Get("Authorization")})
		}
		reg.mu.Unlock()
		if gate != nil && gate(w, r) {
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	reg.Host = strings.TrimPrefix(srv.URL, "http://")
	return reg
}

// Lock puts gate in front of the registry. A gate that answers the request
// itself returns true.
func (reg *Registry) Lock(gate func(http.ResponseWriter, *http.Request) bool) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.gate, reg.seen = gate, nil
}

// Seen is every request since Lock.
func (reg *Registry) Seen() []Request {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return append([]Request(nil), reg.seen...)
}

// Challenge answers a request with a Basic challenge.
func Challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="assay-test"`)
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`)
}

// Private admits only User and Pass.
func Private(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") == Basic(User, Pass) {
		return false
	}
	Challenge(w)
	return true
}

// PublicButStale admits a request without credentials and refuses a wrong
// login, which is what a public repository does to a stale one. /v2/ is
// always challenged, so a client that holds a login sends it.
func PublicButStale(w http.ResponseWriter, r *http.Request) bool {
	a := r.Header.Get("Authorization")
	if a == Basic(User, Pass) || a == "" && r.URL.Path != "/v2/" {
		return false
	}
	Challenge(w)
	return true
}

// Leak is one way an answer can carry a value that no output may hold.
type Leak struct {
	Name string
	// Gate leaks on every request that is not the /v2/ ping.
	Gate func(http.ResponseWriter, *http.Request) bool
}

// Leaks are answers that hold a secret: in the address of a redirect that
// then fails, in the body of a refusal, or in a credential echoed back.
func Leaks(t testing.TB) []Leak {
	t.Helper()
	// Nothing listens here once it is closed.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadHost := strings.TrimPrefix(dead.URL, "http://")
	dead.Close()
	store := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<Error><StringToSign>"+Body+"</StringToSign></Error>")
	}))
	t.Cleanup(store.Close)
	// The registry's own format, quoting the address it was asked for bare.
	typed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, QuotesTheAddress(r))
	}))
	t.Cleanup(typed.Close)
	signed := func(host string) string {
		return "http://" + URLUser + ":" + URLPass + "@" + host + "/blob?X-Sig=" + Signature + "&scope=" + Signature + "#" + Signature
	}
	after := func(answer func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if r.Header.Get("Authorization") == "" {
				Challenge(w)
				return true
			}
			if r.URL.Path == "/v2/" {
				return false
			}
			answer(w, r)
			return true
		}
	}
	redirect := func(to string) func(http.ResponseWriter, *http.Request) bool {
		return after(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
	}
	body := func(status int, text func(*http.Request) string) func(http.ResponseWriter, *http.Request) bool {
		return after(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, text(r))
		})
	}
	return []Leak{
		{"redirected to an address that does not answer", redirect(signed(deadHost))},
		{"redirected to a store that refuses", redirect(signed(strings.TrimPrefix(store.URL, "http://")))},
		{"redirected to a store that refuses in the registry's format", redirect(signed(strings.TrimPrefix(typed.URL, "http://")))},
		{"redirected to no address", redirect("http://" + URLUser + ":" + URLPass + "/" + Signature + "@[::1/?s=" + Signature)},
		{"refused in no registry's format", body(http.StatusForbidden, func(*http.Request) string { return Body })},
		{"refused with the login echoed", body(http.StatusForbidden, func(r *http.Request) string {
			u, p, _ := r.BasicAuth()
			return fmt.Sprintf(`{"errors":[{"code":"DENIED","message":"no access for %s with %s","detail":{"sent":%q,"see":"https://%s@x.example/?t=%s"}}]}`,
				u, p, r.Header.Get("Authorization"), URLUser, Signature)
		})},
		{"failed in no registry's format", body(http.StatusNotImplemented, func(*http.Request) string { return Body })},
	}
}

// QuotesTheAddress is a refusal in the registry's format that repeats the
// signature it was sent and the address, with no scheme to know it by.
func QuotesTheAddress(r *http.Request) string {
	return fmt.Sprintf(`{"errors":[{"code":"DENIED","message":"signature %s expired","detail":%q}]}`,
		Signature, r.URL.RequestURI())
}

// NotFound answers every request but the /v2/ ping as a registry answers for
// a private repository it does not admit to: 404, not 401.
func NotFound(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == "/v2/" {
		return false
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, `{"errors":[{"code":"NAME_UNKNOWN","message":"repository name not known"}]}`)
	return true
}

// OddLocation serves everything, with a Location no client is to follow and
// that is no URL: host:port without a scheme. An upload's own replaces it.
func OddLocation(w http.ResponseWriter, _ *http.Request) bool {
	w.Header().Set("Location", "10.0.0.5:5000/v2/")
	return false
}

// NoneLeaked fails the test when a stream holds a marker, or a login in its
// encoded form.
func NoneLeaked(t testing.TB, streams map[string]string) {
	t.Helper()
	for _, v := range []string{User, Pass, StalePass, URLUser, URLPass, Signature, Body, HelperOut, HelperErr,
		Encoded(User, Pass), Encoded(User, StalePass)} {
		for name, s := range streams {
			if strings.Contains(s, v) {
				t.Errorf("%s holds the marker %q:\n%s", name, v, s)
			}
		}
	}
}

// CatchStderr runs f with the process's own stderr caught and returns what
// was written there past the writers f was given: docker's library and the
// helpers it starts write there.
func CatchStderr(t testing.TB, f func()) string {
	t.Helper()
	caught, err := os.Create(filepath.Join(t.TempDir(), "os-stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer caught.Close()
	real := os.Stderr
	os.Stderr = caught
	defer func() { os.Stderr = real }()
	f()
	os.Stderr = real
	b, err := os.ReadFile(caught.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
