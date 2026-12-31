package scancmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// QA 21 (2026-12-23, still there on 2026-12-28). A condition written with no
// value -- `vulnerability:` alone, null, "", blanks -- was read as the
// condition left out, so a rule meant for one advisory of a package waived
// every finding of the package, and an `expires:` with no date never
// expired. A key that is written must carry a value; leaving the key out is
// how a condition is left out, and that still works.
func TestRun_IgnoreRuleWithAnEmptyConditionIsRefusedNotWidened(t *testing.T) {
	db := erratumDB(t)
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), ".assay.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, rule := range map[string]string{
		"vulnerability key alone": "  - vulnerability:\n    package: openssl\n    reason: one advisory\n",
		"vulnerability null":      "  - vulnerability: null\n    package: openssl\n    reason: one advisory\n",
		"vulnerability tilde":     "  - vulnerability: ~\n    package: openssl\n    reason: one advisory\n",
		"vulnerability empty":     "  - vulnerability: \"\"\n    package: openssl\n    reason: one advisory\n",
		"vulnerability blanks":    "  - vulnerability: \"   \"\n    package: openssl\n    reason: one advisory\n",
		"package empty":           "  - vulnerability: " + erratumID + "\n    package: \"\"\n    reason: one advisory\n",
		"ecosystem null":          "  - package: openssl\n    ecosystem: null\n    reason: one distro\n",
		"expires key alone":       "  - package: openssl\n    reason: until fixed\n    expires:\n",
		"expires empty":           "  - package: openssl\n    reason: until fixed\n    expires: \"\"\n",
		// The value arrives through a merge key, and is as empty there.
		"vulnerability empty in a merged map": "  - <<: {vulnerability: }\n    package: openssl\n    reason: one advisory\n",
		"expires empty in a merged list":      "  - <<: [{package: openssl}, {expires: \"\"}]\n    reason: until fixed\n",
		"a list where a value goes":           "  - vulnerability: [" + erratumID + "]\n    package: openssl\n    reason: one advisory\n",
		"the same key twice":                  "  - package: zlib\n    package: openssl\n    reason: twice\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := runBundledRaw(t, db, Options{IgnoreFile: write("ignore:\n" + rule)})
			if r.code != 2 {
				t.Fatalf("exit = %d, want 2: an empty condition must not become a wider waiver\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
			}
			if strings.Contains(r.stdout, `"suppressed"`) {
				t.Errorf("a refused config still produced a report:\n%s", r.stdout)
			}
			// The two shapes the YAML reader refuses by itself say so in its
			// words; the empty ones name the rule and the key.
			if strings.Contains(name, "null") || strings.Contains(name, "empty") || strings.Contains(name, "alone") ||
				strings.Contains(name, "blanks") || strings.Contains(name, "tilde") {
				if !strings.Contains(r.stderr, "ignore rule 1 writes ") || !strings.Contains(r.stderr, " with no value") {
					t.Errorf("stderr does not name the rule and its empty key:\n%s", r.stderr)
				}
			}
		})
	}

	// What a person means by leaving a condition out still holds: the
	// package as a whole (D102), with or without a date.
	for name, rule := range map[string]string{
		"package alone":      "  - package: openssl\n    reason: vendored copy\n",
		"package with a day": "  - package: openssl\n    reason: vendored copy\n    expires: 2099-01-01\n",
		"the advisory":       "  - vulnerability: " + erratumID + "\n    package: openssl\n    reason: reviewed\n",
	} {
		t.Run("kept: "+name, func(t *testing.T) {
			r := runBundledRaw(t, db, Options{IgnoreFile: write("ignore:\n" + rule)})
			if r.code != 0 || !strings.Contains(r.stdout, `"source": "ignore-file"`) {
				t.Errorf("exit = %d, want 0 with the finding suppressed by the rule\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
			}
		})
	}
}
