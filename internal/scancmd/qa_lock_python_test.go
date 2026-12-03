package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// pythonLockDB rates qa-req (PyPI) and qa-crate (crates.io) critical below
// 2.0.0, so every fixture's 1.0.0 is one finding when it is read and none
// when it is not.
func pythonLockDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ id, eco, name string }{
		{"QA1203-0001", "PyPI", "qa-req"},
		{"QA1203-0002", "crates.io", "qa-crate"},
	} {
		if err := w.Put(advisory.Advisory{
			ID: r.id, Kind: advisory.KindVulnerability, Database: "GHSA",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			Affected: []advisory.Affected{{Ecosystem: r.eco, Name: r.name, Ranges: []advisory.Range{{
				Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.0.0"}},
			}}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"PyPI", "crates.io"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// utf16File encodes s as UTF-16 in the given byte order, BOM first.
func utf16File(s string, bigEndian bool) []byte {
	units := append([]uint16{0xFEFF}, utf16.Encode([]rune(s))...)
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// QA 2026-12-02/03 (C6, H2, H7, H11, K3, B6, E3): seven ways a Python or
// TOML lockfile that its own tool reads as "qa-req 1.0.0 is installed"
// scanned clean, or a project that installs nothing was judged as a PyPI
// release. Each row is the scan a customer's CI runs: --fail-on critical
// with --fail-on-incomplete=target. want is the exit code and the findings;
// a row whose input this scan cannot read honestly must exit 2, never 0.
func TestRun_QA1203_PythonLockfilesReadAsTheirToolsReadThem(t *testing.T) {
	db := pythonLockDB(t)
	bs := string(rune(92)) // a backslash, assembled (CLAUDE.md)
	pipfile := func(version string) string {
		return `{"_meta": {"pipfile-spec": 6}, "default": {"pycparser": {"version": "==2.22"}, "qa-req": {"version": "` + version + `"}}, "develop": {}}`
	}
	cases := []struct {
		name  string
		files map[string][]byte
		exit  int
		want  []string // findings, name@version
	}{
		// C6: D38 does not follow an include, so both spellings pip accepts
		// are an unread input, not an empty file.
		{"C6 include separated", map[string][]byte{"requirements.txt": []byte("-r deps.in\n"), "deps.in": []byte("qa-req==1.0.0\n")}, 2, nil},
		{"C6 include attached", map[string][]byte{"requirements.txt": []byte("-rdeps.in\n"), "deps.in": []byte("qa-req==1.0.0\n")}, 2, nil},
		{"C6 include abbreviated long option", map[string][]byte{"requirements.txt": []byte("--requirem deps.in\n"), "deps.in": []byte("qa-req==1.0.0\n")}, 2, nil},
		{"C6 constraint attached", map[string][]byte{"requirements.txt": []byte("-cdeps.in\n"), "deps.in": []byte("qa-req==1.0.0\n")}, 2, nil},
		{"C6 attached index url stays an option", map[string][]byte{"requirements.txt": []byte("-ihttps://pypi.org/simple\nqa-req==1.0.0\n")}, 1, []string{"qa-req@1.0.0"}},

		// H2: a comment line ending in a backslash does not continue into
		// the next line (pip's join_lines).
		{"H2 comment ending in a backslash", map[string][]byte{"requirements.txt": []byte("# C:" + bs + "build" + bs + "\nqa-req==1.0.0\n")}, 1, []string{"qa-req@1.0.0"}},
		{"H2 indented comment ending in a backslash", map[string][]byte{"requirements.txt": []byte("   # note" + bs + "\nqa-req==1.0.0\n")}, 1, []string{"qa-req@1.0.0"}},
		{"H2 continued pin", map[string][]byte{"requirements.txt": []byte("qa-req==" + bs + "\n1.0.0\n")}, 1, []string{"qa-req@1.0.0"}},

		// H7: PEP 508's optional parentheses around the specifier set.
		{"H7 parenthesized pin", map[string][]byte{"requirements.txt": []byte("qa-req (==1.0.0)\n")}, 1, []string{"qa-req@1.0.0"}},
		{"H7 parenthesized pin with extras and marker", map[string][]byte{"requirements.txt": []byte("qa-req[security] (==1.0.0) ; python_version >= '3'\n")}, 1, []string{"qa-req@1.0.0"}},
		{"H7 parenthesized range stays unpinned", map[string][]byte{"requirements.txt": []byte("qa-req (>=1.0.0)\n")}, 2, nil},
		{"H7 parenthesized compound stays unpinned", map[string][]byte{"requirements.txt": []byte("qa-req (==1.0.0,!=0.9)\n")}, 2, nil},

		// H11: pip decodes by BOM before it splits lines.
		{"H11 UTF-8 BOM", map[string][]byte{"requirements.txt": append([]byte{0xEF, 0xBB, 0xBF}, "qa-req==1.0.0\n"...)}, 1, []string{"qa-req@1.0.0"}},
		{"H11 UTF-16LE BOM", map[string][]byte{"requirements.txt": utf16File("qa-req==1.0.0\n", false)}, 1, []string{"qa-req@1.0.0"}},
		{"H11 UTF-16BE BOM", map[string][]byte{"requirements.txt": utf16File("qa-req==1.0.0\r\n", true)}, 1, []string{"qa-req@1.0.0"}},
		{"H11 truncated UTF-16", map[string][]byte{"requirements.txt": append(utf16File("qa-req==1.0.0\n", false), 'x')}, 2, nil},
		{"H11 UTF-32 BOM", map[string][]byte{"requirements.txt": {0xFF, 0xFE, 0, 0, 'q', 0, 0, 0}}, 2, nil},

		// K3: a PEP 440 epoch is not the != operator.
		{"K3 zero epoch", map[string][]byte{"Pipfile.lock": []byte(pipfile("==0!1.0.0"))}, 1, []string{"qa-req@0!1.0.0"}},
		{"K3 plain", map[string][]byte{"Pipfile.lock": []byte(pipfile("==1.0.0"))}, 1, []string{"qa-req@1.0.0"}},
		{"K3 epoch one sorts above the fix", map[string][]byte{"Pipfile.lock": []byte(pipfile("==1!1.0.0"))}, 0, nil},
		{"K3 range stays unpinned", map[string][]byte{"Pipfile.lock": []byte(pipfile("==1.0.0,!=0.9"))}, 2, nil},

		// B6: a virtual project is not a PyPI release, whatever it is named.
		{"B6 virtual root alone", map[string][]byte{"uv.lock": []byte("version = 1\nrevision = 3\n\n[[package]]\nname = \"qa-req\"\nversion = \"1.0.0\"\nsource = { virtual = \".\" }\n")}, 0, nil},
		{"B6 virtual root with a registry dependency", map[string][]byte{"uv.lock": []byte("version = 1\n\n[[package]]\nname = \"qa-root\"\nversion = \"1.0.0\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"qa-req\" }]\n\n[[package]]\nname = \"qa-req\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n")}, 1, []string{"qa-req@1.0.0"}},

		// E3: a TOML comment after a table header or a value.
		{"E3 uv header comment", map[string][]byte{"uv.lock": []byte("version = 1\n[[package]] # locked\nname = \"qa-req\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n")}, 1, []string{"qa-req@1.0.0"}},
		{"E3 poetry header comment", map[string][]byte{"poetry.lock": []byte("[[package]] # locked\nname = \"qa-req\"\nversion = \"1.0.0\"\n\n[metadata]\nlock-version = \"2.0\"\n")}, 1, []string{"qa-req@1.0.0"}},
		{"E3 cargo header comment", map[string][]byte{"Cargo.lock": []byte("version = 3\n[[package]] # locked\nname = \"qa-crate\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")}, 1, []string{"qa-crate@1.0.0"}},
		{"E3 poetry value comments", map[string][]byte{"poetry.lock": []byte("[[package]]\nname = \"qa-req\" # n\nversion = \"1.0.0\" # v\n")}, 1, []string{"qa-req@1.0.0"}},
		{"E3 spaced header", map[string][]byte{"uv.lock": []byte("version = 1\n[[ package ]]\nname = \"qa-req\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n")}, 1, []string{"qa-req@1.0.0"}},
		{"E3 unterminated multi-line string", map[string][]byte{"poetry.lock": []byte("[[package]]\nname = \"pycparser\"\nversion = \"2.22\"\ndescription = \"\"\"open\n\n[[package]]\nname = \"qa-req\"\nversion = \"1.0.0\"\n")}, 2, nil},
		{"E3 poetry spaced quoted header", map[string][]byte{"poetry.lock": []byte("[[ \"package\" ]]\nname = \"qa-req\"\nversion = \"1.0.0\"\n")}, 1, []string{"qa-req@1.0.0"}},
		{"E3 uv unclosed array", map[string][]byte{"uv.lock": []byte("version = 1\n[[package]]\nname = \"qa-req\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\ndependencies = [\n")}, 2, nil},
		{"E3 cargo unterminated string", map[string][]byte{"Cargo.lock": []byte("version = 3\n[[package]]\nname = \"qa-crate\"\nversion = \"1.0.0\"\nsource = \"registry+https://x\n")}, 2, nil},
		{"E3 poetry unnamed header", map[string][]byte{"poetry.lock": []byte("[[package]]\nname = \"qa-req\"\nversion = \"1.0.0\"\n[[package]] x\nname = \"b\"\n")}, 2, nil},
	}
	// These rows' exit 2 must be the file reported unread, with its reason -
	// not its lines counted as unpinned components, which also exits 2 but
	// says the file was read.
	unread := map[string]bool{
		"H11 truncated UTF-16": true, "H11 UTF-32 BOM": true,
		"E3 unterminated multi-line string": true, "E3 uv unclosed array": true,
		"E3 cargo unterminated string": true, "E3 poetry unnamed header": true,
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range c.files {
				if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			crit := severity.Critical
			var out, errOut bytes.Buffer
			code := Run(context.Background(), db, "dir:"+dir, Options{
				Output: "json", FailOn: &crit, FailOnIncompleteTarget: true,
			}, &out, &errOut)
			var r struct {
				Summary struct {
					TargetIncomplete int `json:"targetIncomplete"`
					UnreadManifests  int `json:"unreadManifests"`
					Components       int `json:"components"`
				} `json:"summary"`
				Findings []struct {
					Package struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					} `json:"package"`
				} `json:"findings"`
			}
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatalf("decode: %v\nstderr: %s", err, errOut.String())
			}
			var found []string
			for _, f := range r.Findings {
				found = append(found, f.Package.Name+"@"+f.Package.Version)
			}
			slices.Sort(found)
			if code != c.exit || !slices.Equal(found, c.want) {
				t.Errorf("exit %d, findings %v; want exit %d, findings %v\nstderr: %s",
					code, found, c.exit, c.want, strings.TrimSpace(errOut.String()))
			}
			// An exit 2 must come from the input this scan could not read,
			// not from anything else going wrong.
			if c.exit == 2 && r.Summary.TargetIncomplete == 0 {
				t.Errorf("exit 2 with targetIncomplete 0: the unread input was not disclosed")
			}
			if unread[c.name] && (r.Summary.UnreadManifests != 1 || r.Summary.Components != 0) {
				t.Errorf("unreadManifests %d, components %d; want the file reported unread and nothing in it counted",
					r.Summary.UnreadManifests, r.Summary.Components)
			}
		})
	}
}
