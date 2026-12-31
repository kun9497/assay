package scancmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source/credtest"
)

// Decision B8: schemas 43 and 44 stay classified breaking, for the consumers
// they break. Each test holds the page to that word and then runs the
// consumer: one written for the schema before fails on the new report, and
// the one the page tells it to become does not.

// breakingEntry is the page's list item for a schema.
func breakingEntry(t *testing.T, path, schema, breaking string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	item := regexp.MustCompile(`(?m)^- ` + schema + ` (?:.*\n)(?:  .*\n|\n  .*\n)*`).FindString(text)
	head, _, _ := strings.Cut(item, "):")
	if !strings.Contains(head, "**"+breaking+"**") {
		t.Errorf("%s does not classify %s as %s:\n%s", path, schema, breaking, item)
	}
	return item
}

func TestCompatibility_Schema43CredentialSource(t *testing.T) {
	// What a consumer of schema 42 or older could switch on.
	before := []string{"environment", "docker-config", "podman-auth-file", "none"}
	const added = "docker-auth-config-variable"
	for doc, words := range map[string][2]string{
		"../../docs/compatibility.md":    {"Schema 43", "breaking"},
		"../../docs/compatibility.ko.md": {"스키마 43", "깨짐"},
	} {
		item := breakingEntry(t, doc, words[0], words[1])
		for _, v := range append([]string{added}, before...) {
			if !strings.Contains(item, "`"+v+"`") {
				t.Errorf("%s's entry does not name the value %q", doc, v)
			}
		}
	}

	seen := map[string]bool{}
	for want, setup := range map[string]func(t *testing.T, dockerConfig, host string){
		"none": func(*testing.T, string, string) {},
		"environment": func(t *testing.T, _, _ string) {
			t.Setenv("ASSAY_REGISTRY_AUTH_USERNAME", credtest.User)
			t.Setenv("ASSAY_REGISTRY_AUTH_PASSWORD", credtest.Pass)
		},
		added: func(t *testing.T, _, host string) {
			t.Setenv("DOCKER_AUTH_CONFIG", credtest.Auths(host, credtest.User, credtest.Pass))
		},
		"docker-config": func(t *testing.T, dc, host string) {
			credtest.WriteConfig(t, dc, credtest.Auths(host, credtest.User, credtest.Pass))
		},
		"podman-auth-file": func(t *testing.T, _, host string) {
			p := filepath.Join(t.TempDir(), "auth.json")
			if err := os.WriteFile(p, []byte(credtest.Auths(host, credtest.User, credtest.Pass)), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("REGISTRY_AUTH_FILE", p)
		},
	} {
		t.Run(want, func(t *testing.T) {
			dc := credtest.Isolate(t)
			reg, ref := scanRegistry(t)
			if want != "none" {
				reg.Lock(credtest.Private)
			}
			setup(t, dc, reg.Host)
			got, code := scanStreams(t, ref)
			var side struct {
				Provenance struct {
					Target struct {
						RegistryCredentials string `json:"registryCredentials"`
					} `json:"target"`
				} `json:"provenance"`
			}
			if err := json.Unmarshal([]byte(got["the sidecar"]), &side); err != nil || code != 0 {
				t.Fatalf("Run = %d, %v\n%s", code, err, got["stderr"])
			}
			v := side.Provenance.Target.RegistryCredentials
			if v != want {
				t.Errorf("registryCredentials = %q, want %q", v, want)
			}
			// The closed switch written for schema 42 meets a value it lacks
			// for the variable and for nothing else.
			if known := slices.Contains(before, v); known == (want == added) {
				t.Errorf("a schema 42 consumer knows %q: %v", v, known)
			}
			seen[v] = true
		})
	}
	if len(seen) != len(before)+1 {
		t.Errorf("values seen: %v", seen)
	}
}

func TestCompatibility_Schema44MavenLocation(t *testing.T) {
	for doc, words := range map[string][2]string{
		"../../docs/compatibility.md":    {"Schema 44", "breaking"},
		"../../docs/compatibility.ko.md": {"스키마 44", "깨짐"},
	} {
		item := breakingEntry(t, doc, words[0], words[1])
		for _, v := range []string{"pom.properties", "entryPath", "unidentifiedArchives[]", "archives"} {
			if !strings.Contains(item, v) {
				t.Errorf("%s's entry does not speak of %s", doc, v)
			}
		}
	}

	pomAt, pom := pomProps("org.example", "unpacked", "1.0")
	badAt, _ := pomProps("org.example", "nameless", "")
	_, doc, _, _ := scanUnpacked(t, Options{}, alpineLayer(), []probeLayerEntry{
		{name: "srv/app/" + pomAt, body: pom},
		{name: "srv/bad/" + badAt, body: []byte("groupId=org.example\n")},
		{name: "opt/packed.jar", body: jarWith(t, "org.example", "packed", "1.0", nil)},
	})

	// Before 44 every Maven path was an archive to open; the page's rule is
	// that a path ending in /pom.properties is the file itself.
	archive := func(path string) bool { return !strings.HasSuffix(path, "/pom.properties") }
	got := map[string]bool{}
	for _, m := range doc.maven() {
		_, path, _ := strings.Cut(m, " @ ")
		got[path] = archive(path)
	}
	if len(got) != 2 || got["srv/app/"+pomAt] || !got["opt/packed.jar"] {
		t.Errorf("Maven locations, and whether each is an archive: %v", got)
	}
	if len(doc.UnidentifiedArchives) != 1 || archive(doc.UnidentifiedArchives[0].Path) {
		t.Errorf("unidentifiedArchives = %v, want the plain file alone", doc.keys())
	}
}
