package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// The commands' tests hold that this file is used (internal/scancmd,
// internal/dbcmd, cmd/dbstatus). These hold the shapes they cannot produce.

func TestWithoutAddressSecrets(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{`Get "https://cdn.example/b?sig=x y&n=1": dial tcp: refused`, `Get "https://cdn.example/b?[not shown]": dial tcp: refused`},
		{`Get "https://cdn.example/b?sig=a\"b": EOF`, `Get "https://cdn.example/b?[not shown]": EOF`},
		{`GET https://cdn.example/b?sig=x: DENIED: no`, `GET https://cdn.example/b?[not shown]: DENIED: no`},
		{`see https://u:p@h.example/x, or https://t@h.example.`, `see https://h.example/x, or https://h.example.`},
		{`parsing realm "https://u:p/w@h.example/t": bad`, `parsing realm "https://h.example/t": bad`},
		{`parsing realm "https://u:p?w@h.example/t": bad`, `parsing realm "https://h.example/t": bad`},
		{`https://h.example/a@b/c#frag`, `https://h.example/a@b/c?[not shown]`},
		{`GET https://h.example/v2/x/blobs/sha256:ab: unexpected status code 404`, `GET https://h.example/v2/x/blobs/sha256:ab: unexpected status code 404`},
		{`pull h.example/x@sha256:ab: no such host`, `pull h.example/x@sha256:ab: no such host`},
	} {
		if got := withoutAddressSecrets(tt.in); got != tt.want {
			t.Errorf("%s\n got %s\nwant %s", tt.in, got, tt.want)
		}
		if got := withoutAddressSecrets(tt.want); got != tt.want {
			t.Errorf("a second pass over\n     %s\n got %s", tt.want, got)
		}
	}
}

func TestShownReference(t *testing.T) {
	digest := "@sha256:" + strings.Repeat("ab", 32)
	for _, tt := range []struct{ in, want string }{
		{"https://u:p@h.example/x:1?t=s#f", "https://h.example/x:1"},
		{"https://t@h.example/x" + digest, "https://h.example/x" + digest},
		{"https://u:p/w@h.example/x", "https://h.example/x"},
		{"u:p@h.example/x:1", "h.example/x:1"},
		{"u:p@q@h.example/x" + digest, "h.example/x" + digest},
		// A password with a ? or a :// in it.
		{"https://u:p?q@h.example/x:1?t=s", "https://h.example/x:1"},
		{"u:p://q@h.example/x:1", "h.example/x:1"},
		// A token alone, and a password with a separator or an @ in it.
		{"token@h.example/x:1", "h.example/x:1"},
		{"token@h.example:5000/x" + digest, "h.example:5000/x" + digest},
		{"u:p/q@h.example/x:1", "h.example/x:1"},
		{`u:p\q@h.example/x:1`, "h.example/x:1"},
		{"u:p@q/r@h.example/x:1", "h.example/x:1"},
		{"u:p@h.example/x@v1", "h.example/x@v1"},
		// No repository, after user:password.
		{"u:p@h.example", "h.example"},
		{"u:p@localhost:5000", "localhost:5000"},
		{"u:p@10.0.0.5", "10.0.0.5"},
		// No scheme: a query, and a login after a leading //.
		{"h.example/x:1?t=s", "h.example/x:1"},
		{"h.example/x?next=https://o.example/", "h.example/x"},
		{"x?next=https://o.example/", "x"},
		{"u:p?q@h.example/x:1?t=s", "h.example/x:1"},
		{"//u:p@h.example/x:1", "//h.example/x:1"},
		{"//t@h.example/x?t=s", "//h.example/x"},
		{"//h.example/x" + digest, "//h.example/x" + digest},
		// A path is printed as typed, and //server/share is no login.
		{"./u:p@h.example/x?t=s", "./u:p@h.example/x?t=s"},
		{"/data/what?.json", "/data/what?.json"},
		{"//server/share/a@b/c.tar", "//server/share/a@b/c.tar"},
		// Without a scheme a # is left.
		{"C#/image.tar", "C#/image.tar"},
		// Printed as typed: no login is written this way.
		{"alpine:3.19@latest", "alpine:3.19@latest"},
		{"alpine:3.19@v1.2", "alpine:3.19@v1.2"},
		{"alpine:3.19@3.20", "alpine:3.19@3.20"},
		{"node_modules/.pnpm/a@1.2.3/b", "node_modules/.pnpm/a@1.2.3/b"},
		{"C:/work@home/image.tar", "C:/work@home/image.tar"},
		{"../a:b@c/d.tar", "../a:b@c/d.tar"},
		{"alpine@3.19", "alpine@3.19"},
		{"h.example:5000/x@v1", "h.example:5000/x@v1"},
		{"alpine:3.19@sha256:short", "alpine:3.19@sha256:short"},
		{"h.example/x:1" + digest, "h.example/x:1" + digest},
		{`C:\work@home\image.tar`, `C:\work@home\image.tar`},
		{"./a:b/c@d.tar", "./a:b/c@d.tar"},
		{"https://h.example/x:1", "https://h.example/x:1"},
	} {
		if got := ShownReference(tt.in); got != tt.want {
			t.Errorf("ShownReference(%s) = %s, want %s", tt.in, got, tt.want)
		}
	}
}

// A refusal in the registry format is still one the callers can test and a
// reader can act on, whatever is in it besides.
func TestRegistryErrors(t *testing.T) {
	k := &keychain{}
	k.remember(&authn.Basic{Username: "someone", Password: "abc"})
	k.remember(&authn.Bearer{Token: "issued-token"})
	for _, tt := range []struct{ name, in, want string }{
		{"typed", `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown","detail":{"Tag":"v9"}}]}`,
			`{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown","detail":{"Tag":"v9"}}]}`},
		{"a second field that does not read", `{"errors":[{"code":"DENIED","message":"no"}],"StatusCode":"x"}`,
			`{"errors":[{"code":"DENIED","message":"no"}]}`},
		{"values sent", `{"errors":[{"code":"DENIED","message":"someone sent issued-token, abc, header-value","detail":["issued-token",{"issued-token":1}]}]}`,
			`{"errors":[{"code":"DENIED","message":"[not shown] sent [not shown], abc, [not shown]","detail":["[not shown]",{"[not shown]":1}]}]}`},
		{"another format", `{"error":"no"}`, ""},
		{"no JSON", `<html>`, ""},
		{"an empty list", `{"errors":[]}`, ""},
	} {
		if got := string(k.registryErrors([]byte(tt.in), "header-value")); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, got, tt.want)
		}
	}
}

func TestSafeErrorKeepsWhatItWraps(t *testing.T) {
	k := &keychain{}
	plain := errors.New("no such host")
	if got := k.safe(plain); got != plain {
		t.Errorf("an error with nothing to take out was replaced: %v", got)
	}
	var into struct{ N string }
	syntax := json.Unmarshal([]byte(`Q`), &into)
	number := json.Unmarshal([]byte(`{"N":12345678}`), &into)
	te := &transport.Error{StatusCode: http.StatusForbidden}
	for _, tt := range []struct {
		err          error
		is           error
		lacks, holds string
	}{
		{fmt.Errorf("token: %w", syntax), syntax, "'Q'", "token: the answer is not valid JSON at byte 1"},
		{fmt.Errorf("token: %w", number), number, "12345678", "token: the answer is not in the format expected at byte "},
		{fmt.Errorf("get https://h.example/?s=x: %w", te), te, "s=x", "403"},
	} {
		got := k.safe(tt.err)
		if !errors.Is(got, tt.is) || strings.Contains(got.Error(), tt.lacks) || !strings.Contains(got.Error(), tt.holds) {
			t.Errorf("safe(%v) = %v", tt.err, got)
		}
	}
	if refusal(k.safe(fmt.Errorf("get https://h.example/?s=x: %w", te))) != te {
		t.Error("a refusal is no longer one")
	}
}

// A terminal keeps the helper's stderr, because a device login prompts there.
func TestWithoutHelperStderr(t *testing.T) {
	real := os.Stderr
	t.Cleanup(func() { os.Stderr = real })
	device, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	file, err := os.CreateTemp(t.TempDir(), "err")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, tt := range []struct {
		name  string
		f     *os.File
		keeps bool
	}{{"a character device", device, true}, {"a file", file, false}} {
		os.Stderr = tt.f
		var seen *os.File
		withoutHelperStderr(func() { seen = os.Stderr })
		if (seen == tt.f) != tt.keeps || os.Stderr != tt.f {
			t.Errorf("%s: kept %v, want %v; put back: %v", tt.name, seen == tt.f, tt.keeps, os.Stderr == tt.f)
		}
	}
}

func TestNewRegistryAuth_BindsTheEnvironment(t *testing.T) {
	for _, tt := range []struct {
		authority string
		named     bool
		want      CredentialSource
	}{
		{"", true, CredentialsEnvironment}, {"", false, CredentialsNone},
		{"h.example", false, CredentialsEnvironment}, {"other.example", true, CredentialsNone},
	} {
		isolateEnv(t)
		t.Setenv(EnvRegistryToken, "tok-value")
		t.Setenv(EnvRegistryAuthority, tt.authority)
		ref, err := name.ParseReference("h.example/app:1")
		if err != nil {
			t.Fatal(err)
		}
		a, err := NewRegistryAuth(ref, tt.named)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.kc.Resolve(ref.Context()); err != nil {
			t.Fatal(err)
		}
		if got := a.kc.source(); got != tt.want {
			t.Errorf("authority %q, named %v: %q answered, want %q", tt.authority, tt.named, got, tt.want)
		}
	}
}
