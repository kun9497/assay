package scancmd

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/severity"
)

// QA 2026-12-03 L3: a VEX product scoped to one build's hash suppresses that
// build's finding only. Two jars name one Maven coordinate and differ in
// one byte-bearing entry.
func TestRun_AHashScopedVEXProductAppliesToItsBuildOnly(t *testing.T) {
	const group, artifact, ver = "com.example.l3", "hash-scoped", "1.0.0"
	build := func(name, marker string) (string, string) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create("META-INF/maven/" + group + "/" + artifact + "/pom.properties")
		w.Write([]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + ver + "\n"))
		m, _ := zw.Create("BUILD-MARKER")
		m.Write([]byte(marker))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(buf.Bytes())
		return p, hex.EncodeToString(sum[:])
	}
	jarA, hashA := build("a.jar", "A")
	jarB, hashB := build("b.jar", "B")
	db := buildMavenDB(t, group+":"+artifact)
	vexFor := func(hashes string) string {
		p := filepath.Join(t.TempDir(), "doc.vex.json")
		body := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/l3","author":"QA","timestamp":"2026-11-01T00:00:00Z","version":1,` +
			`"statements":[{"vulnerability":{"name":"GHSA-jar-routing"},"products":[{"@id":"pkg:maven/` + group + `/` + artifact + `@` + ver + `"` + hashes + `}],` +
			`"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sha := func(h string) string { return `,"hashes":{"sha-256":"` + strings.ToUpper(h) + `"}` }
	for _, tc := range []struct {
		name   string
		jar    string
		hashes string
		want   int
	}{
		{"A's waiver on A", jarA, sha(hashA), 0},
		{"B's waiver on B", jarB, sha(hashB), 0},
		{"A's waiver on B", jarB, sha(hashA), 1},
		{"B's waiver on A", jarA, sha(hashB), 1},
		{"an algorithm the scan did not compute", jarA, `,"hashes":{"sha-512":"00"}`, 1},
		{"no hashes: the coordinate alone", jarB, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			opts := Options{FailOn: band(severity.High), VEXFiles: []string{vexFor(tc.hashes)}}
			if code := Run(context.Background(), db, tc.jar, opts, &out, &errOut); code != tc.want {
				t.Errorf("Run = %d, want %d; stderr:\n%s", code, tc.want, errOut.String())
			}
		})
	}
}
