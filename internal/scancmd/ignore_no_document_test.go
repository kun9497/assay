package scancmd

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// An .assay.yaml that holds no YAML document is a configuration with no
// rules. The file is found by itself, so commenting out its last rule had
// every scan in the directory end with "parse ignore config .assay.yaml: EOF"
// and exit 2 (review 2026-12-23, second round).
func TestRun_AnIgnoreFileWithNoDocumentHasNoRules(t *testing.T) {
	dir := t.TempDir()
	db := provDB(t, dir)
	sbom := filepath.Join(dir, "s.cdx.json")
	provSBOM(t, sbom, "1.0.0") // one finding
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)

	// scan is one scan with body as the discovered file: the exit code, the
	// finding count, stderr, and the record of the ignore file.
	scan := func(body string) (int, int, string, map[string]any) {
		t.Helper()
		if err := os.WriteFile(".assay.yaml", []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		out, stderr, code := provRun(t, db, sbom, Options{Output: "json"})
		if code != 0 {
			return code, 0, stderr, nil
		}
		prov := provenanceOf(t, out)
		rec, ok := at(t, prov, "waivers", "ignoreFile").(map[string]any)
		if !ok {
			t.Fatalf("%q: no record of the ignore file: %v", body, prov["waivers"])
		}
		sum := sha256.Sum256([]byte(body))
		if rec["sha256"] != hex.EncodeToString(sum[:]) {
			t.Errorf("%q: recorded sha256 %v is not the file's", body, rec["sha256"])
		}
		delete(rec, "sha256")
		return code, strings.Count(out, `"id": "`+provAdvID+`"`), stderr, rec
	}
	code, findings, wantStderr, wantRec := scan("ignore: []\n")
	if code != 0 || findings == 0 {
		t.Fatalf("ignore: []: exit %d, %d mentions of the finding\nstderr: %s", code, findings, wantStderr)
	}

	const rule = "# ignore:\n#   - vulnerability: CVE-2031-1\n#     reason: gone\n"
	for name, body := range map[string]string{
		"empty":                        "",
		"a commented-out rule":         rule,
		"blank lines":                  "\n\n  \n",
		"a tab":                        "\t\n",
		"a rule commented after a tab": "\t# ignore:\n \t#   - vulnerability: CVE-2031-1\n",
		"Windows line ends":            "\r\n# nothing\r\n",
		"a byte order mark":            string(rune(0xFEFF)),
		"a byte order mark and a tab":  string(rune(0xFEFF)) + "\t\n",
	} {
		code, got, stderr, rec := scan(body)
		if code != 0 || got != findings || stderr != wantStderr || !reflect.DeepEqual(rec, wantRec) {
			t.Errorf("%s: exit %d mentions %d record %v; want 0 %d %v, as with no rules\nstderr: %s", name, code, got, rec, findings, wantRec, stderr)
		}
	}

	// Refused before, refused still.
	for name, tc := range map[string][2]string{
		"no reason":                     {rule + "ignore:\n  - vulnerability: CVE-2031-1\n", "has no reason"},
		"an unknown key":                {rule + "ignroe: []\n", "field ignroe not found"},
		"a second document":             {rule + "ignore: []\n---\nignore: []\n", "holds more than one YAML document"},
		"a second after an empty first": {"---\n---\nignore: []\n", "holds more than one YAML document"},
		"a tab before a key":            {"\tignore: []\n", "cannot start any token"},
		"a rule after a comment":        {"# x\nignore:\n  - reason: r\n", "names no vulnerability"},
		"not YAML":                      {"ignore: [\n", "did not find expected node content"},
	} {
		if code, _, stderr, _ := scan(tc[0]); code != 2 || !strings.Contains(stderr, tc[1]) {
			t.Errorf("%s: exit %d, want 2 saying %q\nstderr: %s", name, code, tc[1], stderr)
		}
	}
}
