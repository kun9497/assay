package scancmd

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source/credtest"
)

// Second review of 2026-12-28, item 19: a docker config.json and a podman
// auth.json were replaced by the record of the scan that read them. They are
// kept whatever the target is, since a login is never the record's to replace.
func TestRun_ProvenanceKeepsTheLoginFiles(t *testing.T) {
	const login = `{"auths":{}}`
	db := provDB(t, t.TempDir())
	sbom := filepath.Join(t.TempDir(), "s.cdx.json")
	provSBOM(t, sbom, "1.0.0")
	for name, place := range map[string]func(t *testing.T, dockerConfig string) string{
		"DOCKER_CONFIG": func(_ *testing.T, dc string) string { return filepath.Join(dc, "config.json") },
		"the home login": func(t *testing.T, _ string) string {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			t.Setenv("DOCKER_CONFIG", "")
			return filepath.Join(home, ".docker", "config.json")
		},
		"REGISTRY_AUTH_FILE": func(t *testing.T, _ string) string {
			p := filepath.Join(t.TempDir(), "auth.json")
			t.Setenv("REGISTRY_AUTH_FILE", p)
			return p
		},
		"XDG_RUNTIME_DIR": func(t *testing.T, _ string) string {
			d := t.TempDir()
			t.Setenv("XDG_RUNTIME_DIR", d)
			return filepath.Join(d, "containers", "auth.json")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := place(t, credtest.Isolate(t))
			put(t, p, login)
			for _, target := range []string{"127.0.0.1:1/x/y", sbom} {
				keepsItsBytes(t, db, target, p, p, Options{})
			}
		})
	}
}

// Second review of 2026-12-28, B5: url.Parse takes these for addresses, no
// request can follow them, and net/http put them whole into its error.
func TestRun_ALocationNoRequestCanFollowIsNotPrinted(t *testing.T) {
	for _, loc := range []string{
		"https:?X-Sig=" + credtest.Signature,
		"https:b?X-Sig=" + credtest.Signature,
		"https:///b?X-Sig=" + credtest.Signature,
		"mailto:x?s=" + credtest.Signature,
		credtest.Signature + ":x",
		"ftp://h.example/" + credtest.Signature,
	} {
		t.Run(loc[:4], func(t *testing.T) {
			credtest.Isolate(t)
			reg, ref := scanRegistry(t)
			reg.Lock(func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path == "/v2/" {
					return false
				}
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusTemporaryRedirect)
				return true
			})
			got, code := scanStreams(t, ref)
			if code != 2 || !strings.Contains(got["stderr"], reg.Host+" answered 307 with a Location that is not an http or https address") {
				t.Errorf("Run = %d, want 2 naming the registry and the status:\n%s", code, got["stderr"])
			}
			credtest.NoneLeaked(t, got)
			for name, s := range got { // a scheme is printed in lower case
				if strings.Contains(strings.ToLower(s), strings.ToLower(credtest.Signature)) {
					t.Errorf("%s holds the marker:\n%s", name, s)
				}
			}
		})
	}
}

// Second review of 2026-12-28, B5: the query of a reference typed without a
// scheme, and a login after a leading //, were printed and recorded.
func TestRun_AQueryOrALoginWithoutASchemeIsNotRecorded(t *testing.T) {
	const secret = credtest.URLUser + ":" + credtest.URLPass + "@"
	for _, tt := range []struct{ target, shown string }{
		{"registry.example/app:1?token=" + credtest.Signature, "registry.example/app:1"},
		{"127.0.0.1:1/x?token=" + credtest.Signature, "127.0.0.1:1/x"},
		{"//" + secret + "registry.example/app:1?t=" + credtest.Signature, "//registry.example/app:1"},
		{"//" + credtest.URLPass + "@registry.example/app:1", "//registry.example/app:1"},
	} {
		t.Run(tt.shown, func(t *testing.T) {
			credtest.Isolate(t)
			got, code := scanStreams(t, tt.target)
			if code != 2 || !strings.Contains(got["stderr"], `"`+tt.shown+`" is not a valid reference: a reference holds no `) || !strings.Contains(got["the sidecar"], tt.shown) {
				t.Errorf("Run = %d, want 2 naming %s:\n%s\n%s", code, tt.shown, got["stderr"], got["the sidecar"])
			}
			credtest.NoneLeaked(t, got)
		})
	}
}

// Second review of 2026-12-28, item 3: with no rpm database that holds a
// package, the one that did not read is what the scan reports, whichever of
// the two places it is in. Behind an empty one it was said not to exist.
func TestRun_AnUnreadableRPMDatabaseIsSaidBesideAnEmptyOne(t *testing.T) {
	const sys, vlr, wal = "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite", "-wal"
	main, log := fixtureBytes(t, rpmWALFixture), fixtureBytes(t, rpmWALSidecar)
	empty := fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-no-packages.sqlite")
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0101", "CVE-2031-0101", "no-such-package", "99.0-1"})
	const none = "holds an rpm database"
	for _, tc := range []struct {
		name  string
		files map[string]string
		says  []string
	}{
		{"empty, logged", map[string]string{sys: empty, vlr: main, vlr + wal: log}, []string{vlr, "write-ahead log", "Checkpoint"}},
		{"logged, empty", map[string]string{sys: main, sys + wal: log, vlr: empty}, []string{sys, "write-ahead log", "Checkpoint"}},
		{"empty, cut short", map[string]string{sys: empty, vlr: main[:len(main)/2]}, []string{"unreadable sqlite rpmdb"}},
		{"cut short, empty", map[string]string{sys: main[:len(main)/2], vlr: empty}, []string{"unreadable sqlite rpmdb"}},
		{"empty, empty", map[string]string{sys: empty, vlr: empty}, []string{none}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := []p4Entry{{name: osReleasePath, body: osReleaseRHEL9}}
			for _, n := range sortedNames(tc.files) {
				entries = append(entries, p4Entry{name: n, body: tc.files[n]})
			}
			var out, errOut bytes.Buffer
			code := Run(context.Background(), db, pyLayeredImage(t, entries), Options{Output: "json", FailOnIncomplete: true}, &out, &errOut)
			if code != 2 {
				t.Errorf("exit %d, want 2", code)
			}
			for _, s := range tc.says {
				if !strings.Contains(errOut.String(), s) {
					t.Errorf("stderr lacks %q:\n%s", s, errOut.String())
				}
			}
			if tc.says[0] != none && strings.Contains(errOut.String(), none) {
				t.Errorf("stderr says there is no database:\n%s", errOut.String())
			}
		})
	}
}
