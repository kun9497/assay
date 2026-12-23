package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Second review round, language-inventory-3. A build that did not filter its
// pom.properties leaves a Maven expression where a value belongs. Read as a
// version, ${revision} sorts below every number, and log4j-core showed 3 of
// the 8 findings its real version has, nothing counted. It is no identity
// (D70): counted and named as a pom.properties with no version is.
func TestRun_APomPropertiesHoldingAnExpressionIsNoIdentity(t *testing.T) {
	const entry = "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties"
	const group, artifact = "org.apache.logging.log4j", "log4j-core"
	props := func(g, a, v string) []byte {
		return []byte("groupId=" + g + "\nartifactId=" + a + "\nversion=" + v + "\n")
	}
	for name, tc := range map[string]struct {
		body   []byte
		reason string // "" for a file that names a package
	}{
		"a version":                       {props(group, artifact, "2.14.0"), ""},
		"a version with a lone dollar":    {props(group, artifact, "2.14.0-$x"), ""},
		"a version in braces":             {props(group, artifact, "2.14.0-{x}"), ""},
		"${revision}":                     {props(group, artifact, "${revision}"), "pom-properties-incomplete"},
		"an expression inside a version":  {props(group, artifact, "2.14.0-${changelist}"), "pom-properties-incomplete"},
		"a group that is an expression":   {props("${project.groupId}", artifact, "2.14.0"), "pom-properties-incomplete"},
		"an artifact holding one":         {props(group, "log4j-${flavour}", "2.14.0"), "pom-properties-incomplete"},
		"an escaped expression":           {props(group, artifact, `\u0024{revision}`), "pom-properties-incomplete"},
		"no version at all (the control)": {[]byte("groupId=" + group + "\nartifactId=" + artifact + "\n"), "pom-properties-incomplete"},
	} {
		t.Run(name, func(t *testing.T) {
			body := jarOf(t, map[string][]byte{entry: tc.body})
			dir := t.TempDir()
			jarPath, tarPath := filepath.Join(dir, "app.jar"), filepath.Join(t.TempDir(), "image.tar")
			if err := os.WriteFile(jarPath, body, 0o644); err != nil {
				t.Fatal(err)
			}
			// In the image it is inside another archive.
			outer := jarWith(t, "com.example", "app", "1.0.0", map[string][]byte{"BOOT-INF/lib/log4j-core.jar": body})
			writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: "srv/outer.jar", body: outer}})
			for target, named := range map[string]string{
				"dir:" + dir:                "app.jar | " + entry,
				jarPath:                     jarPath + " | " + entry,
				"docker-archive:" + tarPath: "srv/outer.jar | BOOT-INF/lib/log4j-core.jar!" + entry,
			} {
				var out, errOut bytes.Buffer
				code := Run(context.Background(), d193DB(t), target, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut)
				var doc unidDoc
				if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
					t.Fatalf("%s: %v\n%s", target, err, errOut.String())
				}
				findings := bytes.Count(out.Bytes(), []byte(`"id": "GHSA-d193-0000-0001"`))
				wantCode, want := 0, []string{}
				if tc.reason != "" {
					wantCode, want = 2, []string{named + " | " + tc.reason}
				}
				if got := doc.keys(); code != wantCode || !reflect.DeepEqual(got, want) || doc.Summary.NotEvaluated != len(want) || (findings > 0) != (tc.reason == "") {
					t.Errorf("%s: exit %d, %d not evaluated, unidentified %q, advisory shown %d time(s); want %d, %d, %q", target, code, doc.Summary.NotEvaluated, got, findings, wantCode, len(want), want)
				}
			}
		})
	}
}
