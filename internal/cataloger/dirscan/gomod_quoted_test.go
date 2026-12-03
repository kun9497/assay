package dirscan

import (
	"strings"
	"testing"
)

// QA 2026-12-02 E1. go.mod's lexer reads "..." and `...` as one token and
// unquotes every require and replace argument, versions included. The scan
// kept the quotes on a version: `require m "v0.1.0"` reached the comparer as
// an unorderable string, and `replace m "v0.58.0" => m v0.1.0` keyed the
// replacement under a version no require carries, so the module scanned as
// itself. Each quoted spelling now means what `go mod edit -json` says it
// means, and a replace naming a different version still applies to nothing.
func TestParse_QA1202_E1_GoModQuotedTokensMeanWhatGoReads(t *testing.T) {
	const head = "module qa.invalid/scan\n\ngo 1.23\n\n"
	bq := "`"
	for _, tt := range []struct {
		name, body, want string
		skipped          int
	}{
		{"require unquoted", "require golang.org/x/crypto v0.1.0\n", "golang.org/x/crypto@v0.1.0", 0},
		{"require quoted version", "require golang.org/x/crypto \"v0.1.0\"\n", "golang.org/x/crypto@v0.1.0", 0},
		{"require raw-quoted path and version", "require " + bq + "golang.org/x/crypto" + bq + " " + bq + "v0.1.0" + bq + "\n", "golang.org/x/crypto@v0.1.0", 0},
		{"replace unquoted", "require golang.org/x/crypto v0.58.0\nreplace golang.org/x/crypto v0.58.0 => golang.org/x/crypto v0.1.0\n", "golang.org/x/crypto@v0.1.0", 0},
		{"replace quoted left version", "require golang.org/x/crypto v0.58.0\nreplace golang.org/x/crypto \"v0.58.0\" => golang.org/x/crypto v0.1.0\n", "golang.org/x/crypto@v0.1.0", 0},
		{"replace quoted right side", "require golang.org/x/crypto v0.58.0\nreplace golang.org/x/crypto v0.58.0 => \"golang.org/x/crypto\" \"v0.1.0\"\n", "golang.org/x/crypto@v0.1.0", 0},
		{"replace quoted, another version", "require golang.org/x/crypto v0.58.0\nreplace golang.org/x/crypto \"v0.57.0\" => golang.org/x/crypto v0.1.0\n", "golang.org/x/crypto@v0.58.0", 0},
		{"replace into a quoted path with a space", "require golang.org/x/crypto v0.58.0\nreplace golang.org/x/crypto => \"../my dir\"\n", "", 1},
		{"require version that cannot be unquoted", "require golang.org/x/crypto \"v0.1.0\n", "", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target, stats, found, err := Parse(writeTree(t, map[string]string{"go.mod": head + tt.body}))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			for _, u := range found.Unread {
				t.Errorf("unexpected unread manifest %s: %s", u.Path, u.Reason)
			}
			var got []string
			for _, p := range target.Packages {
				got = append(got, p.Name+"@"+p.Version)
			}
			if strings.Join(got, " ") != tt.want {
				t.Errorf("packages = %v, want %q", got, tt.want)
			}
			if stats.SkippedNoVersion != tt.skipped {
				t.Errorf("stats = %+v, want %d skipped", stats, tt.skipped)
			}
		})
	}
}
