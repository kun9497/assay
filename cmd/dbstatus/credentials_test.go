package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/dbcmd/trust/trusttest"
	"github.com/kun9497/assay/internal/source/credtest"
)

// status.json is published, so what it says of a tag it could not read is
// held to the same rule as stderr (D118, decision B5).

func statusStreams(t *testing.T, ref string) (Status, map[string]string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "status.json")
	var stdout, stderr bytes.Buffer
	past := credtest.CatchStderr(t, func() {
		if code := run([]string{"-ref", ref, "-workflow", "db-publish", "-result", "success", "-out", out}, &stdout, &stderr); code != 0 {
			t.Errorf("run = %d, want 0", code)
		}
	})
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s, map[string]string{"stdout": stdout.String(), "stderr": stderr.String(), "status.json": string(b), "the process's stderr": past}
}

func privateArtifact(t *testing.T) (*credtest.Registry, string) {
	t.Helper()
	reg := credtest.New(t)
	key := trusttest.NewKey(t)
	trustKey(t, key)
	ref := reg.Host + "/team/assay-db:v9"
	pushTo(t, ref, key)
	return reg, ref
}

func TestRun_ReadsAPrivateTagThroughTheScansChain(t *testing.T) {
	for _, tt := range []struct {
		name, source string
		setup        func(t *testing.T, dockerConfig, host string)
	}{
		{"environment, ahead of a stale docker login", "the environment", func(t *testing.T, dc, host string) {
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", credtest.User)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", credtest.Pass)
			credtest.WriteConfig(t, dc, credtest.Auths(host, credtest.User, credtest.StalePass))
		}},
		{"DOCKER_AUTH_CONFIG", "the DOCKER_AUTH_CONFIG variable", func(t *testing.T, _, host string) {
			t.Setenv("DOCKER_AUTH_CONFIG", credtest.Auths(host, credtest.User, credtest.Pass))
		}},
		{"a broken DOCKER_AUTH_CONFIG", "the docker config", func(t *testing.T, dc, host string) {
			t.Setenv("DOCKER_AUTH_CONFIG", credtest.Pass)
			credtest.WriteConfig(t, dc, credtest.Auths(host, credtest.User, credtest.Pass))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dc := credtest.Isolate(t)
			reg, ref := privateArtifact(t)
			reg.Lock(credtest.Private)
			tt.setup(t, dc, reg.Host)
			s, got := statusStreams(t, ref)
			if s.PublishedError != "" || s.Published == nil || !s.Published.Signed {
				t.Errorf("the tag was not read and verified:\n%s", got["status.json"])
			}
			if want := "registry credentials for " + reg.Host + ": from " + tt.source + "\n"; !strings.Contains(got["stderr"], want) {
				t.Errorf("stderr lacks %q:\n%s", want, got["stderr"])
			}
			if warned := strings.Contains(got["stderr"], "warning: the DOCKER_AUTH_CONFIG variable was passed over"); warned != strings.HasPrefix(tt.name, "a broken") {
				t.Errorf("warned of the variable: %v\n%s", warned, got["stderr"])
			}
			credtest.NoneLeaked(t, got)
		})
	}
}

// Decision B6, when the read then fails with something other than a refusal.
func TestRun_ABrokenVariableIsSaidWhenTheTagIsNotRead(t *testing.T) {
	credtest.Isolate(t)
	reg, ref := privateArtifact(t)
	reg.Lock(credtest.NotFound)
	t.Setenv("DOCKER_AUTH_CONFIG", "{"+credtest.Pass)
	s, got := statusStreams(t, ref)
	if n := strings.Count(got["stderr"], "warning: the DOCKER_AUTH_CONFIG variable was passed over"); s.PublishedError == "" || n != 1 {
		t.Errorf("publishedError %q with %d warnings of the variable, want 1:\n%s", s.PublishedError, n, got["stderr"])
	}
	credtest.NoneLeaked(t, got)
}

func TestRun_AnUnreadableTagsSecretsAreNotPublished(t *testing.T) {
	unread := func(t *testing.T, ref string) {
		t.Helper()
		s, got := statusStreams(t, ref)
		if s.PublishedError == "" {
			t.Errorf("no publishedError:\n%s", got["status.json"])
		}
		credtest.NoneLeaked(t, got)
	}
	for _, leak := range credtest.Leaks(t) {
		for _, part := range []string{"", ".sig"} {
			t.Run(leak.Name+part, func(t *testing.T) {
				dc := credtest.Isolate(t)
				reg, ref := privateArtifact(t)
				reg.Lock(func(w http.ResponseWriter, r *http.Request) bool {
					return (r.URL.Path == "/v2/" || strings.Contains(r.URL.Path, part)) && leak.Gate(w, r)
				})
				credtest.WriteConfig(t, dc, credtest.Auths(reg.Host, credtest.User, credtest.Pass))
				unread(t, ref)
			})
		}
	}
	t.Run("a helper that fails", func(t *testing.T) {
		dc := credtest.Isolate(t)
		reg, ref := privateArtifact(t)
		reg.Lock(credtest.Private)
		credtest.FailingHelper(t)
		credtest.WriteConfig(t, dc, `{"credHelpers":{"`+reg.Host+`":"zz"}}`)
		unread(t, ref)
	})
	t.Run("a login the registry refuses", func(t *testing.T) {
		dc := credtest.Isolate(t)
		reg, ref := privateArtifact(t)
		reg.Lock(credtest.PublicButStale)
		credtest.WriteConfig(t, dc, credtest.Auths(reg.Host, credtest.User, credtest.StalePass))
		unread(t, ref)
	})
	t.Run("userinfo in the reference", func(t *testing.T) {
		credtest.Isolate(t)
		unread(t, "https://"+credtest.URLUser+":"+credtest.URLPass+"@registry.example/assay-db:v9")
	})
}
