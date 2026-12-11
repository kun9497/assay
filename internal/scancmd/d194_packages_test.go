package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// D194: --list-all-pkgs makes the JSON report list every package the scan
// cataloged, a finding or not.

type listedPackage struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	PURL      string `json:"purl"`
	Locations []struct {
		Path string `json:"path"`
	} `json:"locations"`
}

// The caller's test: a package with no finding is in the report when the
// flag is given, in a stable order, and the key is absent without it.
func TestRun_D194_ListAllPackages(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{
		{name: "opt/z/zeta.jar", body: jarWith(t, "org.example", "zeta", "1.0", nil)},
		{name: "app/app.jar", body: jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)},
		{name: "opt/a/plain.jar", body: jarWith(t, "", "", "", nil)},
	})
	scan := func(opts Options) (string, string, int) {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, opts, &out, &errOut)
		return out.String(), errOut.String(), code
	}

	plain, _, code := scan(Options{Output: "json"})
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	var without map[string]json.RawMessage
	if err := json.Unmarshal([]byte(plain), &without); err != nil {
		t.Fatal(err)
	}
	if _, ok := without["packages"]; ok {
		t.Error("the report lists packages without the flag")
	}

	listed, _, code := scan(Options{Output: "json", ListPackages: true})
	if code != 0 {
		t.Fatalf("exit = %d with the flag", code)
	}
	var doc struct {
		Packages *[]listedPackage `json:"packages"`
		Summary  struct {
			Components   int `json:"components"`
			NotEvaluated int `json:"notEvaluated"`
		} `json:"summary"`
		Findings []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(listed), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Packages == nil {
		t.Fatal("no packages array with the flag")
	}
	var got []string
	for _, p := range *doc.Packages {
		loc := ""
		if len(p.Locations) > 0 {
			loc = p.Locations[0].Path
		}
		got = append(got, p.Ecosystem+" "+p.Name+"@"+p.Version+" "+p.PURL+" "+loc)
	}
	want := []string{
		"Alpine:v3.19 busybox-binsh@1.36.1-r15 pkg:apk/alpine/busybox-binsh@1.36.1-r15?arch=x86_64&distro=alpine-3.19.9&upstream=busybox /lib/apk/db/installed",
		"Maven org.apache.logging.log4j:log4j-core@2.14.1 pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1 app/app.jar",
		"Maven org.example:zeta@1.0 pkg:maven/org.example/zeta@1.0 opt/z/zeta.jar",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("packages =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	// The archive with no identity is a count, not a package: components
	// is the list plus what the catalogers skipped, here that one archive.
	// (Not "plus notEvaluated" in general: a package the matcher could not
	// compare is listed and not evaluated both.)
	if doc.Summary.Components != len(*doc.Packages)+1 || doc.Summary.NotEvaluated != 1 {
		t.Errorf("summary %+v beside %d listed packages", doc.Summary, len(*doc.Packages))
	}
	// Nothing else in the report moves.
	var with map[string]json.RawMessage
	json.Unmarshal([]byte(listed), &with)
	delete(with, "packages")
	delete(with, "provenance")
	delete(without, "provenance")
	a, _ := json.Marshal(with)
	b, _ := json.Marshal(without)
	if !bytes.Equal(a, b) {
		t.Error("the flag changed something other than the packages array")
	}
	// Twice the same.
	if again, _, _ := scan(Options{Output: "json", ListPackages: true}); again != listed {
		t.Error("two scans with the flag differ")
	}

	// A scan that catalogs nothing it can list still says so with an empty
	// array, not an absent key.
	empty := filepath.Join(t.TempDir(), "empty.tar")
	writeLayeredProbeImage(t, empty, []probeLayerEntry{{name: "opt/a/plain.jar", body: jarWith(t, "", "", "", nil)}})
	out, _, _ := scan2(t, empty, Options{Output: "json", ListPackages: true})
	if !strings.Contains(out, `"packages": []`) {
		t.Errorf("an image with nothing to list does not carry an empty array:\n%s", out)
	}

	// The list is the JSON report's: asked of another format it is refused,
	// not dropped without a word.
	if out, errOut, code := scan(Options{Explain: "CVE-2021-44228", ListPackages: true}); code != 2 || out != "" ||
		!strings.Contains(errOut, "error: --list-all-pkgs cannot be combined with --explain\n") || strings.Contains(errOut, "--output json") {
		t.Errorf("--explain: exit %d, stdout %d bytes, stderr %q", code, len(out), errOut)
	}
	for _, format := range []string{"", "table", "sarif"} {
		out, errOut, code := scan(Options{Output: format, ListPackages: true})
		if code != 2 || out != "" || !strings.Contains(errOut, "error: --list-all-pkgs needs --output json\n") {
			t.Errorf("--output %q: exit %d, stdout %d bytes, stderr %q", format, code, len(out), errOut)
		}
	}
}

func scan2(t *testing.T, tarPath string, opts Options) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath, opts, &out, &errOut)
	return out.String(), errOut.String(), code
}
