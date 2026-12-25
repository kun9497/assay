package source

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
)

// The caller tests are in internal/scancmd/credentials_secrets_test.go.

// libraryOnVariable is what docker/cli itself makes of DOCKER_AUTH_CONFIG:
// DefaultKeychain with the variable set and an empty config.json beside it.
// A refusal is what the library prints on the process's stderr.
func libraryOnVariable(t *testing.T, r authn.Resource) (a *authn.AuthConfig, refused bool) {
	t.Helper()
	dc := t.TempDir()
	t.Setenv("DOCKER_CONFIG", dc)
	if err := os.WriteFile(filepath.Join(dc, "config.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	caught, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer caught.Close()
	real := os.Stderr
	os.Stderr = caught
	defer func() { os.Stderr = real }()
	auth, err := authn.DefaultKeychain.Resolve(r)
	os.Stderr = real
	if err != nil {
		t.Fatal(err)
	}
	printed, err := os.ReadFile(caught.Name())
	if err != nil {
		t.Fatal(err)
	}
	a, err = auth.Authorization()
	if err != nil {
		t.Fatal(err)
	}
	return a, len(printed) > 0
}

// The variable is read by docker/cli's rules, held to docker/cli itself: what
// it accepts is accepted with the same credential, what it refuses is refused,
// and an entry it does not match is not matched. want states each row's
// outcome too, so that a library change is seen as one.
func TestDockerAuthConfig_AgreesWithDockerCLI(t *testing.T) {
	enc := encAuth("u", "p")
	nul := string(rune(0))
	const none, refused = "none", "refused"
	for _, tt := range []struct{ name, value, resource, want string }{
		{"unset", "", "ghcr.io/x/y", none},
		{"white space", " \n", "ghcr.io/x/y", none},
		{"null", "null", "ghcr.io/x/y", none},
		{"host", `{"auths":{"ghcr.io":{"auth":"` + enc + `"}}}`, "ghcr.io/x/y", "u:p"},
		{"key in another case", `{"AUTHS":{"ghcr.io":{"Auth":"` + enc + `"}}}`, "ghcr.io/x/y", "u:p"},
		{"other host", `{"auths":{"quay.io":{"auth":"` + enc + `"}}}`, "ghcr.io/x/y", none},
		{"host with a port", `{"auths":{"ghcr.io:5000":{"auth":"` + enc + `"}}}`, "ghcr.io:5000/x/y", "u:p"},
		{"the whole repository", `{"auths":{"ghcr.io":{"auth":"` + enc + `"},"ghcr.io/x/y":{"auth":"` +
			encAuth("r", "q") + `"}}}`, "ghcr.io/x/y", "r:q"},
		{"a part of the repository", `{"auths":{"ghcr.io/x":{"auth":"` + enc + `"}}}`, "ghcr.io/x/y", none},
		{"URL", `{"auths":{"https://ghcr.io":{"auth":"` + enc + `"}}}`, "ghcr.io/x/y", none},
		{"Docker Hub's index URL", `{"auths":{"https://index.docker.io/v1/":{"auth":"` + enc + `"}}}`, "alpine", "u:p"},
		{"docker.io", `{"auths":{"docker.io":{"auth":"` + enc + `"}}}`, "alpine", none},
		{"index.docker.io", `{"auths":{"index.docker.io":{"auth":"` + enc + `"}}}`, "alpine", none},
		{"empty password", `{"auths":{"ghcr.io":{"auth":"` + encAuth("u", "") + `"}}}`, "ghcr.io/x/y", "u:"},
		{"colon in the password", `{"auths":{"ghcr.io":{"auth":"` + encAuth("u", "p:q") + `"}}}`, "ghcr.io/x/y", "u:p:q"},
		{"NUL after the password", `{"auths":{"ghcr.io":{"auth":"` + encAuth("u", "p"+nul) + `"}}}`, "ghcr.io/x/y", "u:p"},
		{"closing brace too many", `{"auths":{"ghcr.io":{"auth":"` + enc + `"}}}}`, "ghcr.io/x/y", "u:p"},

		{"empty user", `{"auths":{"ghcr.io":{"auth":"` + encAuth("", "p") + `"}}}`, "ghcr.io/x/y", refused},
		{"no colon", `{"auths":{"ghcr.io":{"auth":"` + base64.StdEncoding.EncodeToString([]byte("up")) + `"}}}`, "ghcr.io/x/y", refused},
		{"unpadded", `{"auths":{"ghcr.io":{"auth":"` + strings.TrimRight(encAuth("us", "p"), "=") + `="}}}`, "ghcr.io/x/y", refused},
		{"no auth", `{"auths":{"ghcr.io":{}}}`, "ghcr.io/x/y", refused},
		{"another registry's entry is broken", `{"auths":{"ghcr.io":{"auth":"` + enc + `"},"quay.io":{}}}`, "ghcr.io/x/y", refused},
		{"username and password", `{"auths":{"ghcr.io":{"username":"u","password":"p"}}}`, "ghcr.io/x/y", refused},
		{"identitytoken", `{"auths":{"ghcr.io":{"auth":"` + enc + `","identitytoken":"t"}}}`, "ghcr.io/x/y", refused},
		{"credsStore", `{"auths":{"ghcr.io":{"auth":"` + enc + `"}},"credsStore":"x"}`, "ghcr.io/x/y", refused},
		{"credHelpers alone", `{"credHelpers":{"ghcr.io":"x"}}`, "ghcr.io/x/y", refused},
		{"two values", `{"auths":{"ghcr.io":{"auth":"` + enc + `"}}}{}`, "ghcr.io/x/y", refused},
		{"cut short", `{"auths":{"ghcr.io"`, "ghcr.io/x/y", refused},
	} {
		t.Run(tt.name, func(t *testing.T) {
			isolateEnv(t)
			t.Setenv(EnvDockerAuthConfig, tt.value)
			r := repo(t, tt.resource)

			lib, libRefused := libraryOnVariable(t, r)
			got := none
			switch {
			case libRefused:
				got = refused
			case lib.Username != "":
				got = lib.Username + ":" + lib.Password
			}
			if got != tt.want {
				t.Fatalf("docker/cli: %q, want %q; its rules for the variable have changed", got, tt.want)
			}

			a, err := dockerAuthConfigCredential(r)
			got = none
			switch {
			case err != nil:
				got = refused
			case a != nil:
				c, err := a.Authorization()
				if err != nil {
					t.Fatal(err)
				}
				got = c.Username + ":" + c.Password
			}
			if got != tt.want {
				t.Errorf("assay: %q (%v), want %q as docker/cli", got, err, tt.want)
			}
		})
	}
}

// The library is asked without the variable, whatever the variable holds, and
// the variable is back afterwards. The chain asks the variable first and stops
// there when it answers, so only this call shows what the library is given.
func TestResolveDockerLogin_LibraryDoesNotSeeTheVariable(t *testing.T) {
	isolateEnv(t)
	dc := os.Getenv("DOCKER_CONFIG")
	if err := os.WriteFile(filepath.Join(dc, "config.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	value := `{"auths":{"ghcr.io":{"auth":"` + encAuth("u", "p") + `"}}}`
	t.Setenv(EnvDockerAuthConfig, value)
	a, err := resolveDockerLogin(repo(t, "ghcr.io/x/y"))
	if err != nil {
		t.Fatal(err)
	}
	if a != authn.Anonymous {
		t.Error("the library answered from DOCKER_AUTH_CONFIG")
	}
	if os.Getenv(EnvDockerAuthConfig) != value {
		t.Error("DOCKER_AUTH_CONFIG was not put back")
	}
}

// A failure docker/cli words in a way this package does not know keeps nothing
// of its text, and neither does a helper failure without the separator.
func TestDockerConfigError_UnknownShapesAreNotQuoted(t *testing.T) {
	const secret = "s3cr3t-Vq8"
	for _, tt := range []struct{ msg, want string }{
		{"something new: " + secret, "read docker config: the docker login could not be read"},
		{dockerHelperFailed + secret, "failed: no reason given"},
	} {
		got := dockerConfigError(errors.New(tt.msg)).Error()
		if strings.Contains(got, secret) || !strings.Contains(got, tt.want) {
			t.Errorf("dockerConfigError(%q) = %q, want %q", tt.msg, got, tt.want)
		}
	}
}

// The docker config that cannot be opened is named as the user set it.
func TestDockerConfigName(t *testing.T) {
	isolateEnv(t)
	if got := dockerConfigName(); got != "$DOCKER_CONFIG/config.json" {
		t.Errorf("dockerConfigName() = %q with DOCKER_CONFIG set", got)
	}
	t.Setenv("DOCKER_CONFIG", "")
	if got := dockerConfigName(); got != "~/.docker/config.json" {
		t.Errorf("dockerConfigName() = %q without DOCKER_CONFIG", got)
	}
}

func TestPodmanAuthName(t *testing.T) {
	isolateEnv(t)
	if got := podmanAuthName(); got != "$XDG_RUNTIME_DIR/containers/auth.json" {
		t.Errorf("podmanAuthName() = %q without REGISTRY_AUTH_FILE", got)
	}
	t.Setenv("REGISTRY_AUTH_FILE", "/etc/auth.json")
	if got := podmanAuthName(); got != "the file REGISTRY_AUTH_FILE names" {
		t.Errorf("podmanAuthName() = %q with REGISTRY_AUTH_FILE", got)
	}
}

// installSlowHelper puts a docker credential helper called zz first on PATH
// that makes the file started, waits for the file release, and then answers.
func installSlowHelper(t *testing.T) (started, release string) {
	t.Helper()
	dir := t.TempDir()
	started, release = filepath.Join(dir, "started"), filepath.Join(dir, "release")
	payload := filepath.Join(dir, "payload")
	if err := os.WriteFile(payload, []byte(`{"Username":"u","Secret":"p"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	file := "docker-credential-zz"
	script := fmt.Sprintf("#!/bin/sh\n: > '%s'\nwhile [ ! -e '%s' ]; do sleep 0.05; done\ncat '%s'\n", started, release, payload)
	if runtime.GOOS == "windows" {
		file += ".cmd"
		script = fmt.Sprintf("@type nul > \"%s\"\r\n:wait\r\n@if not exist \"%s\" goto wait\r\n@type \"%s\"\r\n", started, release, payload)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return started, release
}

// The variable is out of the process's environment while the library is asked
// for the docker login, and a credential helper can hold that call for as long
// as it likes. A lookup made meanwhile has to wait for the variable to come
// back: one that did not would find no entry, go on, and offer nothing. The
// two lookups have a keychain each, as two scans in one process do.
func TestKeychain_VariableIsNotMissedDuringALibraryLookup(t *testing.T) {
	isolateEnv(t)
	started, release := installSlowHelper(t)
	if err := os.WriteFile(filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"),
		[]byte(`{"credHelpers":{"quay.io":"zz"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvDockerAuthConfig, `{"auths":{"ghcr.io":{"auth":"`+encAuth("u", "p")+`"}}}`)

	lookup := func(registry string) <-chan CredentialSource {
		res, done := repo(t, registry+"/x/y"), make(chan CredentialSource, 1)
		go func() {
			_, src, err := (&keychain{target: registry}).resolve(res)
			if err != nil {
				t.Error(err)
			}
			done <- src
		}()
		return done
	}
	let := func() {
		if err := os.WriteFile(release, nil, 0o600); err != nil {
			t.Error(err)
		}
	}
	slow := lookup("quay.io")
	for deadline := time.Now().Add(30 * time.Second); !isFile(started); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			let()
			t.Fatal("the helper was not started")
		}
	}
	other := lookup("ghcr.io")
	select {
	case src := <-other:
		let()
		t.Errorf("a lookup during the library's call answered (%s) before the variable was back", src)
	case <-time.After(300 * time.Millisecond):
		let()
		if src := <-other; src != CredentialsDockerAuthConfig {
			t.Errorf("source = %s, want %s", src, CredentialsDockerAuthConfig)
		}
	}
	if src := <-slow; src != CredentialsDockerConfig {
		t.Errorf("source = %s, want %s", src, CredentialsDockerConfig)
	}
}

// A value broken in two ways reports the same one each run: the entry whose
// address sorts first, wherever it stands in the text and whichever fault it
// has. A map is walked in a random order, so one parse shows nothing.
func TestParseDockerAuthConfig_TwoFaultsReportTheSameOne(t *testing.T) {
	const noAuth, notBase64 = "an entry has no auth", "the auth of an entry is not base64"
	for _, tt := range []struct{ name, value, want string }{
		{"no auth sorts first", `{"auths":{"b.example":{"auth":"!"},"a.example":{}}}`, noAuth},
		{"not base64 sorts first", `{"auths":{"b.example":{},"a.example":{"auth":"!"}}}`, notBase64},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for i := range 500 {
				if _, err := parseDockerAuthConfig(tt.value); err == nil || err.Error() != tt.want {
					t.Fatalf("parse %d: %v, want %q, the fault of a.example", i, err, tt.want)
				}
			}
		})
	}
}
