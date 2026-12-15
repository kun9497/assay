package scancmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// deps.json: a library some target deploys a file of, and `libraries` does
// not list, is counted not evaluated whether or not the runtime target can
// be placed. With runtimeTarget missing, or naming a target the document
// does not hold, the unlisted library had been passed over, exit 0 (review
// after db37d0c3); naming the right target already gave exit 2. No target
// is guessed: every target's deployed keys are held against `libraries`,
// each key counted once.
func TestRun_ADeployedLibraryNoTargetPlacesIsCounted(t *testing.T) {
	const (
		deps = "app/App.deps.json"
		lib  = `"Deployed.Lib/13.0.0"`
		rt   = `{"runtime":{"lib/x.dll":{}}}`
	)
	for name, tc := range map[string]struct {
		body              string
		notEval, findings int
	}{
		"the runtime target, the library listed":    {`{"runtimeTarget":{"name":"main"},"targets":{"main":{` + lib + `:` + rt + `}},"libraries":{` + lib + `:{"type":"package"}}}`, 0, 1},
		"the runtime target, the library missing":   {`{"runtimeTarget":{"name":"main"},"targets":{"main":{` + lib + `:` + rt + `}},"libraries":{}}`, 1, 0},
		"no runtime target, the library missing":    {`{"targets":{"main":{` + lib + `:` + rt + `}},"libraries":{}}`, 1, 0},
		"another target named, the library missing": {`{"runtimeTarget":{"name":"other"},"targets":{"main":{` + lib + `:` + rt + `}},"libraries":{}}`, 1, 0},
		"an empty target name, the library missing": {`{"runtimeTarget":{"name":""},"targets":{"main":{` + lib + `:` + rt + `}},"libraries":{}}`, 1, 0},
		"two targets deploy it, neither placed":     {`{"targets":{"a":{` + lib + `:` + rt + `},"b":{` + lib + `:{"native":{"x.so":{}}}}},"libraries":{}}`, 1, 0},
		"no runtime target, the library listed":     {`{"targets":{"main":{` + lib + `:` + rt + `}},"libraries":{` + lib + `:{"type":"package"}}}`, 0, 1},
		"another target named, the library listed":  {`{"runtimeTarget":{"name":"other"},"targets":{"main":{` + lib + `:` + rt + `}},"libraries":{` + lib + `:{"type":"package"}}}`, 0, 1},
		"no runtime target, compile-only, unlisted": {`{"targets":{"main":{` + lib + `:{"compile":{"ref/x.dll":{}}}}},"libraries":{}}`, 0, 0},
		"no runtime target, a project":              {`{"targets":{"main":{"App/1.0.0":` + rt + `}},"libraries":{"App/1.0.0":{"type":"project"}}}`, 0, 0},
		"the runtime target, another target's lib":  {`{"runtimeTarget":{"name":"main"},"targets":{"main":{},"other":{` + lib + `:` + rt + `}},"libraries":{}}`, 0, 0},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: deps, body: []byte(tc.body)}})
		code, doc, stderr := scanEntries(t, entriesDB(t), "docker-archive:"+tarPath)
		want := 0
		if tc.notEval > 0 {
			want = 2
		}
		if code != want || doc.Summary.NotEvaluated != tc.notEval || doc.Summary.Findings != tc.findings {
			t.Errorf("%s: exit %d, %d not evaluated, %d findings; want %d, %d, %d\n%s", name, code, doc.Summary.NotEvaluated, doc.Summary.Findings, want, tc.notEval, tc.findings, stderr)
		}
	}
}

// Pipfile.lock: pipenv writes each category as an object, empty or not. A
// category that is explicitly null is not an empty one -- nothing pipenv
// writes -- and the file is unread; null beside an empty object had been
// read as an empty category, exit 0 (review after db37d0c3). packages.lock.json:
// a version 3 document is unread with its own reason whether or not it also
// carries a dependencies object; with one it had been read by the version 1
// and 2 rules.
func TestRun_ANullCategoryOrAVersion3LockIsNotRead(t *testing.T) {
	const (
		meta     = `"_meta":{"hash":{"sha256":"x"},"pipfile-spec":6,"requires":{},"sources":[]}`
		requests = `{"requests":{"version":"==2.25.0"}}`
		nugetDep = `{"net8.0":{"Deployed.Lib":{"type":"Direct","resolved":"13.0.0"}}}`
	)
	for name, tc := range map[string]struct {
		file, body string
		unread     bool
		reason     string
	}{
		"Pipfile.lock, both empty":               {"Pipfile.lock", `{` + meta + `,"default":{},"develop":{}}`, false, ""},
		"Pipfile.lock, a package":                {"Pipfile.lock", `{` + meta + `,"default":` + requests + `,"develop":{}}`, false, ""},
		"Pipfile.lock, another category":         {"Pipfile.lock", `{` + meta + `,"default":{},"develop":{},"docs":` + requests + `}`, false, ""},
		"Pipfile.lock, default null":             {"Pipfile.lock", `{` + meta + `,"default":null,"develop":{}}`, true, `"default"`},
		"Pipfile.lock, develop null":             {"Pipfile.lock", `{` + meta + `,"default":` + requests + `,"develop":null}`, true, `"develop"`},
		"Pipfile.lock, another category null":    {"Pipfile.lock", `{` + meta + `,"default":{},"develop":{},"docs":null}`, true, `"docs"`},
		"packages.lock.json, version 1":          {"packages.lock.json", `{"version":1,"dependencies":` + nugetDep + `}`, false, ""},
		"packages.lock.json, version 2":          {"packages.lock.json", `{"version":2,"dependencies":` + nugetDep + `}`, false, ""},
		"packages.lock.json, a null framework":   {"packages.lock.json", `{"version":1,"dependencies":{"net8.0":null}}`, true, `"net8.0"`},
		"packages.lock.json, an empty framework": {"packages.lock.json", `{"version":1,"dependencies":{"net8.0":{}}}`, false, ""},
		"packages.lock.json, v3, no deps":        {"packages.lock.json", `{"version":3,"net8.0":{}}`, true, "version 3"},
		"packages.lock.json, v3, empty deps":     {"packages.lock.json", `{"version":3,"dependencies":{}}`, true, "version 3"},
		"packages.lock.json, v3, deps":           {"packages.lock.json", `{"version":3,"dependencies":` + nugetDep + `}`, true, "version 3"},
		"packages.lock.json, v3, deps and more":  {"packages.lock.json", `{"version":3,"dependencies":{},"net8.0":` + nugetDep + `}`, true, "version 3"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.body), 0o644); err != nil {
			t.Fatal(err)
		}
		code, doc, stderr := scanEntries(t, entriesDB(t), "dir:"+dir)
		listed := len(doc.Unread) == 1 && doc.Unread[0].Path == tc.file && doc.Summary.UnreadManifests == 1
		want := 0
		if tc.unread {
			want = 2
		}
		if code != want || listed != tc.unread || doc.Summary.NotEvaluated != 0 {
			t.Errorf("%s: exit %d, unread %+v, %d not evaluated; want exit %d, listed %v\n%s", name, code, doc.Unread, doc.Summary.NotEvaluated, want, tc.unread, stderr)
			continue
		}
		if tc.unread && !strings.Contains(doc.Unread[0].Reason, tc.reason) {
			t.Errorf("%s: unread reason %q does not name %q", name, doc.Unread[0].Reason, tc.reason)
		}
	}
}
