package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source/credtest"
)

// A reference typed where a command does not take one is quoted back, less a
// login written into it (D118, decision B5).
func TestRun_ArgumentErrorsDoNotQuoteALogin(t *testing.T) {
	ref := "https://" + credtest.URLUser + ":" + credtest.URLPass + "@registry.example/assay-db:v9"
	for _, args := range [][]string{
		{"db", "update", ref}, {"db", "update", "--from", ref}, {"db", "build", ref},
		{"db", "build", "--seed", ref}, {"db", "build", "--seed", "x", ref}, {"db", "push", ref, ref},
		{"db", "ref", ref}, {"db", "status", ref}, {"db", "verify", ref}, {"db", ref}, {ref, "x"},
		{"scan", ref, "extra"}, {"scan", "app:1", ref}, {"scan", "--from=" + ref},
	} {
		credtest.Isolate(t)
		t.Setenv("ASSAY_DB_DIR", t.TempDir())
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "https://registry.example/assay-db:v9") {
			t.Errorf("%v: exit %d, want 2 naming the reference:\n%s", args[:2], code, errOut.String())
		}
		credtest.NoneLeaked(t, map[string]string{"stdout": out.String(), "stderr": errOut.String()})
	}
}
