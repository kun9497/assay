package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Codex review 2026-12-14, R3, the caller's test: a record of installed
// packages that parses and does not hold the list its format names packages
// in is not an application with no package. Each of these was read as an
// empty inventory: nothing not evaluated, exit 0 under the strict gate.
func TestRun_AManifestWithoutItsPackageListIsNotAnEmptyInstall(t *testing.T) {
	const deps, installed = "app/App.deps.json", "app/vendor/composer/installed.json"
	for name, tc := range map[string]struct {
		path, body string
		notEval    int
	}{
		// What the tools write for an install of nothing stays clean.
		"deps.json of an application with no package": {deps, `{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0"},"targets":{".NETCoreApp,Version=v8.0":{"App/1.0.0":{"runtime":{"App.dll":{}}}}},"libraries":{"App/1.0.0":{"type":"project"}}}`, 0},
		"deps.json with an empty libraries object":    {deps, `{"libraries":{}}`, 0},
		"Composer 2, nothing installed":               {installed, `{"packages":[],"dev":true,"dev-package-names":[]}`, 0},
		"Composer 1, nothing installed":               {installed, `[]`, 0},
		// The same documents without the list.
		"deps.json with targets and no libraries": {deps, `{"runtimeTarget":{"name":"t"},"targets":{"t":{"Newtonsoft.Json/13.0.1":{"runtime":{"lib/x.dll":{}}}}}}`, 1},
		"deps.json with null libraries":           {deps, `{"targets":{},"libraries":null}`, 1},
		"deps.json that is an empty object":       {deps, `{}`, 1},
		"deps.json that is null":                  {deps, `null`, 1},
		"Composer with null packages":             {installed, `{"packages":null}`, 1},
		"Composer that is an empty object":        {installed, `{}`, 1},
		"Composer that is null":                   {installed, `null`, 1},
		"Composer with dev names and no packages": {installed, `{"dev":true,"dev-package-names":["phpunit/phpunit"]}`, 1},
		// A library the runtime target deploys and `libraries` does not
		// list: the document contradicts itself about one thing.
		"deps.json deploying an unlisted library": {deps, `{"runtimeTarget":{"name":"t"},"targets":{"t":{"Newtonsoft.Json/13.0.1":{"runtime":{"lib/x.dll":{}}},"App/1.0.0":{"runtime":{"App.dll":{}}},"Ref.Only/1.0.0":{}}},"libraries":{"App/1.0.0":{"type":"project"}}}`, 1},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: tc.path, body: []byte(tc.body)}})
		var out, errOut bytes.Buffer
		code := Run(context.Background(), d187DB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut)
		var doc struct {
			Summary struct {
				NotEvaluated int `json:"notEvaluated"`
			} `json:"summary"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, errOut.String())
		}
		wantCode := 0
		if tc.notEval > 0 {
			wantCode = 2
		}
		if code != wantCode || doc.Summary.NotEvaluated != tc.notEval {
			t.Errorf("%s: exit %d, %d not evaluated; want %d, %d\n%s", name, code, doc.Summary.NotEvaluated, wantCode, tc.notEval, errOut.String())
		}
	}
}

// The same rule for a composer.lock in a directory scan: one without the
// packages list is a manifest that was not read, listed as such, and not a
// project with no dependency.
func TestRun_AComposerLockWithoutItsPackageListIsNotRead(t *testing.T) {
	for body, want := range map[string]int{
		`{"packages":[],"packages-dev":[]}`: 0,
		`{"packages":[]}`:                   0,
		`{}`:                                2,
		`{"packages":null}`:                 2,
		`{"packages-dev":[]}`:               2,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := Run(context.Background(), d187DB(t), "dir:"+dir, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut)
		if code != want {
			t.Errorf("%s: exit %d, want %d\n%s", body, code, want, errOut.String())
		}
		if listed := strings.Contains(out.String(), `"path": "composer.lock"`) && strings.Contains(out.String(), "the document has no packages list"); listed != (want == 2) {
			t.Errorf("%s: unread lists the lockfile with its reason = %v, want %v\n%s", body, listed, want == 2, out.String())
		}
	}
}
