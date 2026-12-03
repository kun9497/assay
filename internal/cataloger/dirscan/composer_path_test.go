package dirscan

import (
	"strings"
	"testing"
)

// QA 2026-12-02 E14. A Composer path repository installs a directory's own
// composer.json, which may borrow any public name and version: a local
// module named symfony/http-foundation v4.4.0 drew that package's four GHSAs
// and failed --fail-on high. It is disclosed as local and not cataloged; the
// same name and version from Packagist (a git source, a zip dist) still is.
func TestParse_QA1202_E14_ComposerPathRepositoryIsNotAPackagistRelease(t *testing.T) {
	lock := `{"packages": [
  {"name": "symfony/http-foundation", "version": "v4.4.0", "dist": {"type": "path", "url": "./local-module", "reference": null}},
  {"name": "acme/local-src", "version": "1.0.0", "source": {"type": "PATH", "url": "../src"}},
  {"name": "symfony/polyfill-mbstring", "version": "v1.13.0",
   "source": {"type": "git", "url": "https://github.com/symfony/polyfill-mbstring.git"},
   "dist": {"type": "zip", "url": "https://api.github.com/repos/symfony/polyfill-mbstring/zipball/x"}}
], "packages-dev": []}`
	target, stats, found, err := Parse(writeTree(t, map[string]string{"composer.lock": lock}))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var names []string
	for _, p := range target.Packages {
		names = append(names, p.Name+"@"+p.Version)
	}
	if strings.Join(names, " ") != "symfony/polyfill-mbstring@v1.13.0" {
		t.Errorf("packages = %v, want only the Packagist release", names)
	}
	if stats.Components != 1 || stats.Cataloged != 1 {
		t.Errorf("stats = %+v, want the path packages left out of the count like a workspace member", stats)
	}
	var disclosed []string
	for _, u := range found.Unusable {
		if u.Path == "composer.lock" && strings.Contains(u.Reason, "local path repository") {
			disclosed = append(disclosed, u.Line)
		}
	}
	if strings.Join(disclosed, " ") != "symfony/http-foundation@v4.4.0 acme/local-src@1.0.0" {
		t.Errorf("disclosed = %v, want both path packages named", disclosed)
	}
}
