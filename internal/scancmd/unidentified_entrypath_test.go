package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// entryPathOf is the unidentifiedArchives[] list as written, one string per
// unit: the path, the entry, and entryPath as JSON -- or "-" when the key is
// absent, so absence is told from an empty array.
func entryPathOf(t *testing.T, raw []byte) []string {
	t.Helper()
	var doc struct {
		UnidentifiedArchives []map[string]json.RawMessage `json:"unidentifiedArchives"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	out := []string{}
	for _, u := range doc.UnidentifiedArchives {
		var path, entry string
		json.Unmarshal(u["path"], &path)
		json.Unmarshal(u["entry"], &entry)
		levels := "-"
		if b, ok := u["entryPath"]; ok {
			var c bytes.Buffer
			json.Compact(&c, b)
			levels = c.String()
		}
		out = append(out, path+" | "+entry+" | "+levels)
	}
	return out
}

// The nesting levels of an unidentified unit are stated one element per
// level (R5, Codex review of db37d0c3): an entry literally named
// "a.jar!b.jar" and an entry b.jar inside a nested a.jar print the same
// `entry`, and entryPath is what tells them apart. Present exactly when
// `entry` is, through every target kind that lists archives.
func TestRun_UnidentifiedEntryPathTellsNestingFromAName(t *testing.T) {
	plain := jarWith(t, "", "", "", map[string][]byte{"a/B.class": []byte("bytecode")})
	a := jarWith(t, "", "", "", map[string][]byte{"b.jar": plain})
	app := jarWith(t, "com.example", "app", "1.0.0", map[string][]byte{
		"a.jar!b.jar": plain,
		"a.jar":       a,
	})
	nested := []string{
		`a.jar | ["a.jar"]`,
		`a.jar!b.jar | ["a.jar","b.jar"]`,
		`a.jar!b.jar | ["a.jar!b.jar"]`,
	}
	prefixed := func(path string, rows []string) []string {
		out := []string{}
		for _, r := range rows {
			out = append(out, path+" | "+r)
		}
		return out
	}

	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{
		{name: "app/app.jar", body: app},
		{name: "opt/lib/plain.jar", body: plain},
	})
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"app.jar": app, "lib/plain.jar": plain} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	jarPath := filepath.Join(dir, "app.jar")

	for target, want := range map[string][]string{
		"docker-archive:" + tarPath: append(prefixed("app/app.jar", nested), "opt/lib/plain.jar |  | -"),
		"dir:" + dir:                append(prefixed("app.jar", nested), "lib/plain.jar |  | -"),
		jarPath:                     prefixed(jarPath, nested),
	} {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), d193DB(t), target, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut)
		if code != 2 {
			t.Errorf("%s: exit %d, want 2\n%s", target, code, errOut.String())
		}
		if got := entryPathOf(t, out.Bytes()); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: unidentifiedArchives =\n  %s\nwant\n  %s", target, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
	}
}
