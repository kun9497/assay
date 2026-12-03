package jar

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// QA 2026-12-03 L3: the jar's own packages carry the file's SHA-256; a
// nested archive's do not, since their bytes are not the file's.
func TestParse_OwnPackagesCarryTheJarsHash(t *testing.T) {
	pom := func(zw *zip.Writer, g, a string) {
		w, _ := zw.Create("META-INF/maven/" + g + "/" + a + "/pom.properties")
		w.Write([]byte("groupId=" + g + "\nartifactId=" + a + "\nversion=1.0\n"))
	}
	var inner bytes.Buffer
	iz := zip.NewWriter(&inner)
	pom(iz, "g", "inner")
	iz.Close()
	var outer bytes.Buffer
	oz := zip.NewWriter(&outer)
	pom(oz, "g", "outer")
	w, _ := oz.Create("BOOT-INF/lib/inner.jar")
	w.Write(inner.Bytes())
	oz.Close()
	p := filepath.Join(t.TempDir(), "app.jar")
	if err := os.WriteFile(p, outer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(outer.Bytes())
	pkgs, _, err := Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, pk := range pkgs {
		got[pk.Name] = pk.Digests["sha256"]
	}
	if got["g:outer"] != hex.EncodeToString(sum[:]) || got["g:inner"] != "" || len(got) != 2 {
		t.Errorf("digests = %v, want g:outer = the file's sha256 and g:inner none", got)
	}
}
