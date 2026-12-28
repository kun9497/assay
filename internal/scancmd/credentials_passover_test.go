package scancmd

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// passedOver is what is said of a DOCKER_AUTH_CONFIG docker would refuse, on
// the warning line and in a refusal alike.
func passedOver(fault string) string {
	return "the DOCKER_AUTH_CONFIG variable was passed over, as docker's own client passes it over: " + fault
}

// A DOCKER_AUTH_CONFIG docker's client would refuse is passed over whole, as
// that client passes it over: the scan goes on to the next link, says so once,
// and quotes none of the value (D118). GitLab documents credHelpers and
// credsStore in the variable for its runner, so a job that sets them has to
// scan.
func TestRun_RegistryDockerAuthConfigPassedOver(t *testing.T) {
	const (
		badKey   = "it holds a key docker does not accept there; only auths, and auth in each entry, are read"
		badJSON  = "not valid JSON at byte "
		noAuth   = "an entry has no auth"
		notPair  = "the auth of an entry is not user:password"
		endsSoon = "not valid JSON: it ends too early"
	)
	for _, tt := range []struct{ name, value, fault string }{
		{"credHelpers", `{"credHelpers":{"HOST":"PASS"}}`, badKey},
		{"credsStore", `{"credsStore":"PASS"}`, badKey},
		{"credsStore beside a good entry", `{"auths":{"HOST":{"auth":"ENC"}},"credsStore":"x"}`, badKey},
		{"password is a key", `{"auths":{"HOST":{"PASS":"auth"}}}`, badKey},
		{"user and password fields", `{"auths":{"HOST":{"username":"USER","password":"PASS"}}}`, badKey},
		{"stray quote in auth", `{"auths":{"HOST":{"auth":"ENC"PASS"}}}`, badJSON},
		{"cut short", `{"auths":{"HOST":{"auth":"ENC`, endsSoon},
		{"auths is a string", `{"auths":"ENC"}`, "not docker's format at byte "},
		{"not JSON at all", `PASS`, badJSON},
		{"two values", `{"auths":{"HOST":{"auth":"ENC"}}} "PASS"`, "it holds more than one JSON value"},
		{"password is an address", `{"auths":{"PASS":{}}}`, noAuth},
		{"an entry without auth beside a good one", `{"auths":{"HOST":{"auth":"ENC"},"other.example":{}}}`, noAuth},
		{"auth is the bare password", `{"auths":{"HOST":{"auth":"PASS!"}}}`, "the auth of an entry is not base64"},
		{"auth without a colon", `{"auths":{"HOST":{"auth":"BARE"}}}`, notPair},
	} {
		// scan sets the variable and scans. login, when not empty, is the
		// password a config.json holds for the registry. Without one the file
		// is there all the same: docker/cli reads the variable, and prints
		// about it, only on the way to a config file.
		scan := func(t *testing.T, accept func(string) bool, login string) (*authRegistry, map[string]string, int) {
			t.Helper()
			dc := isolateCredentials(t)
			ar := newAuthRegistry(t, accept)
			ref := ar.push(t)
			config := filepath.Join(dc, "config.json")
			writeSecretFile(t, config, `{}`)
			if login != "" {
				writeAuthsFile(t, config, ar.host, regUser, login)
			}
			p := plant(t)
			value := strings.NewReplacer("HOST", ar.host, "USER", p.user, "PASS", p.pass, "ENC", p.enc,
				"BARE", base64.StdEncoding.EncodeToString([]byte(p.pass))).Replace(tt.value)
			t.Setenv("DOCKER_AUTH_CONFIG", value)

			got, code := scanStreams(t, ref)
			if n := strings.Count(got["stderr"], passedOver(tt.fault)); n != 1 {
				t.Errorf("stderr says %d times that the variable was passed over for %q, want once:\n%s",
					n, tt.fault, got["stderr"])
			}
			// encoding/json's words for the character it stopped at. One byte
			// is shorter than any piece absent looks for, and it can be the
			// password's.
			if strings.Contains(got["stderr"], "invalid character") {
				t.Errorf("the decoder's quoted character was printed: %s", got["stderr"])
			}
			if s := got["the process's stderr"]; s != "" {
				t.Errorf("something was printed past the scan's writer: %s", s)
			}
			if os.Getenv("DOCKER_AUTH_CONFIG") != value {
				t.Error("the scan changed DOCKER_AUTH_CONFIG")
			}
			p.absent(t, got)
			assertNoSecrets(t, got["stdout"]+got["the sidecar"], got["stderr"])
			return ar, got, code
		}
		wantRefused := func(t *testing.T, got map[string]string, code int, what, record string) {
			t.Helper()
			if code != 2 || !strings.Contains(got["stderr"], what) {
				t.Errorf("Run = %d, want 2 with %q\nstderr: %s", code, what, got["stderr"])
			}
			if !strings.Contains(got["stderr"], "; run `docker login ") {
				t.Errorf("the refusal lost its advice:\n%s", got["stderr"])
			}
			// The refusal says it, so the line that goes with a pull does not.
			if strings.Contains(got["stderr"], "warning: ") {
				t.Errorf("a refused pull printed the warning as well:\n%s", got["stderr"])
			}
			if !strings.Contains(got["the sidecar"], `"registryCredentials": "`+record+`"`) {
				t.Errorf("the record does not say %q:\n%s", record, got["the sidecar"])
			}
		}

		t.Run(tt.name+"/no login needed", func(t *testing.T) {
			ar, got, code := scan(t, func(a string) bool { return a == "" }, "")
			wantScanned(t, got["stdout"], got["stderr"], code)
			if !strings.Contains("\n"+got["stderr"], "\nwarning: "+passedOver(tt.fault)) {
				t.Errorf("the pass-over is not a warning line of its own:\n%s", got["stderr"])
			}
			if strings.Contains(got["stderr"], "registry credentials for "+ar.host) {
				t.Errorf("an anonymous pull named a source:\n%s", got["stderr"])
			}
		})
		t.Run(tt.name+"/the docker config holds the login", func(t *testing.T) {
			ar, got, code := scan(t, acceptBasic, regPass)
			wantScanned(t, got["stdout"], got["stderr"], code)
			if want := sourceLine(ar.host, "the docker config") + "warning: " + passedOver(tt.fault); !strings.Contains(got["stderr"], want) {
				t.Errorf("stderr lacks %q:\n%s", want, got["stderr"])
			}
		})
		t.Run(tt.name+"/no other credential", func(t *testing.T) {
			ar, got, code := scan(t, acceptBasic, "")
			wantRefused(t, got, code, "registry "+ar.host+" answered 401 Unauthorized and no credentials were offered "+
				"(the environment, the docker config and the podman auth file had none for it); "+passedOver(tt.fault), "none")
		})
		t.Run(tt.name+"/a stale docker login", func(t *testing.T) {
			ar, got, code := scan(t, acceptBasic, regWrongPass)
			wantRefused(t, got, code, "registry "+ar.host+" answered 401 Unauthorized to the credentials offered from "+
				"the docker config; "+passedOver(tt.fault), "docker-config")
		})
	}
}

// Passed over whole: an entry that would have opened the registry is not used
// when another entry of the value is one docker refuses.
func TestRun_RegistryDockerAuthConfigPassedOverWithItsGoodEntries(t *testing.T) {
	isolateCredentials(t)
	ar := newAuthRegistry(t, acceptBasic)
	ref := ar.push(t)
	t.Setenv("DOCKER_AUTH_CONFIG", `{"auths":{"`+ar.host+`":{"auth":"`+encode(regUser, regPass)+`"},"other.example":{}}}`)

	got, code := scanStreams(t, ref)
	want := "had none for it); " + passedOver("an entry has no auth")
	if code != 2 || !strings.Contains(got["stderr"], want) {
		t.Errorf("Run = %d, want 2 with %q\nstderr: %s", code, want, got["stderr"])
	}
	assertNoSecrets(t, got["stdout"]+got["the sidecar"], got["stderr"]+got["the process's stderr"])
}

// The chain goes past the docker config to podman's file, and a credential
// helper the config names is started without the variable: installHelper's
// fails when it can see it.
func TestRun_RegistryDockerAuthConfigPassedOverToLaterLinks(t *testing.T) {
	for _, tt := range []struct {
		name, source string
		setup        func(t *testing.T, dockerConfig, host string)
	}{
		{"podman auth file", "the podman auth file", func(t *testing.T, _, host string) {
			auth := filepath.Join(t.TempDir(), "auth.json")
			writeAuthsFile(t, auth, host, regUser, regPass)
			t.Setenv("REGISTRY_AUTH_FILE", auth)
		}},
		{"docker credential helper", "the docker config", func(t *testing.T, dc, host string) {
			writeSecretFile(t, filepath.Join(dc, "config.json"), `{"credHelpers":{"`+host+`":"zz"}}`)
			installHelper(t, `{"Username":"`+regUser+`","Secret":"`+regPass+`"}`, 0)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dc := isolateCredentials(t)
			ar := newAuthRegistry(t, acceptBasic)
			ref := ar.push(t)
			tt.setup(t, dc, ar.host)
			t.Setenv("DOCKER_AUTH_CONFIG", `{"credsStore":"ecr-login"}`)

			got, code := scanStreams(t, ref)
			wantScanned(t, got["stdout"], got["stderr"], code)
			if want := sourceLine(ar.host, tt.source) + "warning: " + passedOver("it holds a key"); !strings.Contains(got["stderr"], want) {
				t.Errorf("stderr lacks %q:\n%s", want, got["stderr"])
			}
		})
	}
}

// A pull that failed for another reason than a refusal warns of the variable
// too, once (decision B6): a registry hides a private repository behind a 404,
// and the login that was meant for it was never offered.
func TestRun_DockerAuthConfigPassedOverIsSaidOfAnyFailedPull(t *testing.T) {
	warned := func(t *testing.T, target, says string) {
		t.Helper()
		t.Setenv("DOCKER_AUTH_CONFIG", `{"credsStore":"ecr-login"}`)
		got, code := scanStreams(t, target)
		if code != 2 || !strings.Contains(got["stderr"], says) {
			t.Errorf("Run = %d, want 2 with %q\nstderr: %s", code, says, got["stderr"])
		}
		if want := "warning: " + passedOver("it holds a key"); strings.Count(got["stderr"], want) != 1 {
			t.Errorf("stderr does not say %q once:\n%s", want, got["stderr"])
		}
	}
	t.Run("no such image", func(t *testing.T) {
		isolateCredentials(t)
		ar := newAuthRegistry(t, func(string) bool { return true })
		ar.push(t)
		warned(t, ar.host+"/private/alpine:absent", "MANIFEST_UNKNOWN")
	})
	t.Run("a broken docker config", func(t *testing.T) {
		dc := isolateCredentials(t)
		ar := newAuthRegistry(t, func(string) bool { return true })
		ref := ar.push(t)
		writeSecretFile(t, filepath.Join(dc, "config.json"), `{`)
		warned(t, ref, "read docker config: ")
	})
}

// Nothing is said of the variable where it was not asked: a pull
// ASSAY_REGISTRY_AUTH_* answered for, and a target that is no registry's.
func TestRun_DockerAuthConfigPassedOverIsNotMentioned(t *testing.T) {
	const broken = `{"credsStore":"ecr-login"}`
	silent := func(t *testing.T, target string, want int, says string) {
		t.Helper()
		t.Setenv("DOCKER_AUTH_CONFIG", broken)
		got, code := scanStreams(t, target)
		if code != want || !strings.Contains(got["stderr"], says) {
			t.Errorf("Run = %d, want %d with %q\nstderr: %s", code, want, says, got["stderr"])
		}
		for name, s := range got {
			if strings.Contains(s, "DOCKER_AUTH_CONFIG") {
				t.Errorf("%s speaks of the variable:\n%s", name, s)
			}
		}
	}

	t.Run("the environment answered and was refused", func(t *testing.T) {
		isolateCredentials(t)
		ar := newAuthRegistry(t, acceptBasic)
		ref := ar.push(t)
		t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", regUser)
		t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", regWrongPass)
		silent(t, ref, 2, "to the credentials offered from the environment; run `docker login ")
	})
	t.Run("a docker archive", func(t *testing.T) {
		isolateCredentials(t)
		path := filepath.Join(t.TempDir(), "image.tar")
		tag, err := name.ParseReference("scancmd-test:latest")
		if err != nil {
			t.Fatal(err)
		}
		if err := tarball.WriteToFile(path, tag, alpineImage(t)); err != nil {
			t.Fatal(err)
		}
		silent(t, "docker-archive:"+path, 0, "")
	})
	t.Run("an OCI layout", func(t *testing.T) {
		isolateCredentials(t)
		dir := filepath.Join(t.TempDir(), "layout")
		lp, err := layout.Write(dir, empty.Index)
		if err != nil {
			t.Fatal(err)
		}
		if err := lp.AppendImage(alpineImage(t)); err != nil {
			t.Fatal(err)
		}
		silent(t, "oci-dir:"+dir, 0, "")
	})
	t.Run("an SBOM", func(t *testing.T) {
		isolateCredentials(t)
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`+
			`{"type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0"}]}`)
		silent(t, sbom, 0, "")
	})
}

// Only the variable is passed over. A podman auth file behind it that cannot
// be read as JSON still stops the scan before any request, as it does without
// the variable, and neither value is quoted.
func TestRun_RegistryDockerAuthConfigPassedOverThenBrokenPodmanFile(t *testing.T) {
	isolateCredentials(t) // no config.json, so podman's file is the next link
	ar := newAuthRegistry(t, acceptBasic)
	ref := ar.push(t)
	// One credential in both, so that one check covers both values.
	p := plant(t)
	t.Setenv("DOCKER_AUTH_CONFIG", `{"credsStore":"`+p.pass+`","`+p.user+`":"`+p.enc+`"}`)
	auth := filepath.Join(t.TempDir(), "auth.json")
	writeSecretFile(t, auth, p.pass+" "+p.user+" "+p.enc)
	t.Setenv("REGISTRY_AUTH_FILE", auth)

	wantCredentialError(t, ar, ref, p, "parse podman auth file "+auth+": not valid JSON at byte 1")
}

// Two logins the job gave and that were not offered: the environment's, scoped
// to another registry, and the variable's, passed over. The refusal says both.
func TestRun_RegistryRefusalSaysScopeAndPassOver(t *testing.T) {
	isolateCredentials(t)
	ar := newAuthRegistry(t, acceptBasic)
	ref := ar.push(t)
	t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", regUser)
	t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", regPass)
	t.Setenv("ASSAY_REGISTRY_AUTH_AUTHORITY", "registry.example.com")
	t.Setenv("DOCKER_AUTH_CONFIG", `{"auths":{"`+ar.host+`":{}}}`)

	got, code := scanStreams(t, ref)
	want := "registry " + ar.host + " answered 401 Unauthorized and no credentials were offered " +
		"(the environment, the docker config and the podman auth file had none for it); " +
		"the environment credential is scoped by ASSAY_REGISTRY_AUTH_AUTHORITY to registry.example.com; " +
		passedOver("an entry has no auth")
	if code != 2 || !strings.Contains(got["stderr"], want) {
		t.Errorf("Run = %d, want 2 with %q\nstderr: %s", code, want, got["stderr"])
	}
	assertNoSecrets(t, got["stdout"]+got["the sidecar"], got["stderr"]+got["the process's stderr"])
}
