package scancmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// launchScript is the head of a Spring Boot fully executable jar: a shell
// script `java -jar` skips because a zip is read from its end.
const launchScript = "#!/bin/bash\n#\n#   :: Spring Boot Startup Script ::\n#\nexec java -jar \"$0\" \"$@\"\nexit 0\n"

// QA 2026-12-03 L6: a jar with a launch script in front is the same jar, by
// bare path as by jar:. Before, the bare path read the four bytes "#!/b",
// found no zip magic, and refused the file as nothing it knew.
func TestRun_ASelfExecutingJarScansByBarePathAsByPrefix(t *testing.T) {
	const mavenName = "com.example.selfexec:launcher-fixture"
	plain := writeJarFixture(t, "plain.jar", "com.example.selfexec", "launcher-fixture", "1.0.0")
	data, err := os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	selfExec := filepath.Join(t.TempDir(), "app.jar")
	if err := os.WriteFile(selfExec, append([]byte(launchScript), data...), 0o755); err != nil {
		t.Fatal(err)
	}
	db := buildMavenDB(t, mavenName)
	for _, target := range []string{selfExec, "jar:" + selfExec} {
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), db, target, Options{Output: "json"}, &out, &errOut); code != 0 {
			t.Fatalf("Run(%s) = %d, want 0; stderr:\n%s", target, code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "as a jar") {
			t.Errorf("Run(%s): not classified as a jar:\n%s", target, errOut.String())
		}
		if !strings.Contains(out.String(), `"id": "GHSA-jar-routing"`) || !strings.Contains(out.String(), `"name": "`+mavenName+`"`) {
			t.Errorf("Run(%s): the component's finding is missing:\n%s", target, out.String())
		}
	}

	// A text file and a damaged archive under the same name stay the input
	// error, exit 2.
	text := filepath.Join(t.TempDir(), "notes.jar")
	if err := os.WriteFile(text, []byte(launchScript), 0o644); err != nil {
		t.Fatal(err)
	}
	cut := filepath.Join(t.TempDir(), "cut.jar")
	whole := append([]byte(launchScript), data...)
	if err := os.WriteFile(cut, whole[:len(whole)-30], 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{text, cut} {
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), db, target, Options{}, &out, &errOut); code != 2 {
			t.Errorf("Run(%s) = %d, want 2", target, code)
		}
		if !strings.Contains(errOut.String(), "and not a jar") {
			t.Errorf("Run(%s): stderr is not the input error:\n%s", target, errOut.String())
		}
	}
}
