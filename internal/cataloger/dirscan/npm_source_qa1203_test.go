package dirscan

import (
	"fmt"
	"strings"
	"testing"
)

const (
	lodashRegistry = `"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz","integrity":"sha512-x"`
	directURL      = "http://127.0.0.1:59544/builds/private-snapshot.tgz"
)

func npmNames(t *testing.T, files map[string]string) (names []string, stats string, unusable []Unusable) {
	t.Helper()
	target, s, found, err := Parse(writeTree(t, files))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for _, u := range found.Unread {
		t.Errorf("unexpected unread manifest %s: %s", u.Path, u.Reason)
	}
	for _, p := range target.Packages {
		names = append(names, p.Name+"@"+p.Version)
	}
	return names, fmt.Sprintf("components=%d cataloged=%d noversion=%d", s.Components, s.Cataloged, s.SkippedNoVersion), found.Unusable
}

// QA 2026-12-02 B5. A workspace member is a directory of the checkout: npm
// writes it as "packages/local-impl" with the local package.json's name and
// version, beside the node_modules link that points at it. Cataloging it put
// the public lodash's four GHSAs on code that only borrowed the name. The
// registry package installed under the workspace is still evaluated, and the
// same name and version installed from the registry still is too.
func TestParse_QA1203_B5_NPMWorkspaceMemberIsNotARegistryPackage(t *testing.T) {
	names, stats, unusable := npmNames(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{
  "":{"name":"monorepo","workspaces":["packages/*"]},
  "node_modules/lodash":{"resolved":"packages/local-impl","link":true},
  "packages/local-impl":{"name":"lodash","version":"4.17.20","dependencies":{"minimist":"1.2.0"}},
  "packages/local-impl/node_modules/minimist":{"version":"1.2.0","resolved":"https://registry.npmjs.org/minimist/-/minimist-1.2.0.tgz","integrity":"sha512-y"}}}`})
	if strings.Join(names, " ") != "minimist@1.2.0" {
		t.Errorf("packages = %v, want only the registry minimist installed under the workspace", names)
	}
	// The link entry is the one component standing for the workspace; the
	// workspace directory is project code, not a second component.
	if stats != "components=2 cataloged=1 noversion=1" {
		t.Errorf("stats = %s, want components=2 cataloged=1 noversion=1", stats)
	}
	var disclosed bool
	for _, u := range unusable {
		if u.Line == "lodash" && strings.Contains(u.Reason, "workspace") {
			disclosed = true
		}
	}
	if !disclosed {
		t.Errorf("unusable = %+v, want the workspace lodash named as local", unusable)
	}

	names, _, _ = npmNames(t, map[string]string{"package-lock.json": `{"lockfileVersion":3,"packages":{
  "":{"name":"app","dependencies":{"lodash":"4.17.20"}},
  "node_modules/lodash":{` + lodashRegistry + `}}}`})
	if strings.Join(names, " ") != "lodash@4.17.20" {
		t.Errorf("registry control: packages = %v, want lodash@4.17.20", names)
	}
}

// QA 2026-12-03 H6. A dependency asked for by tarball URL is the tarball's
// own package.json version, not a registry release. npm 6 wrote the URL as
// the version and the v1 reader refused it; npm 7+ writes the installed
// version and the URL as "resolved", which looks like any mirror, so only
// the requesting entry's spec tells the two apart. Node resolution decides
// which copy the spec reached: a hoisted copy a nested dependency asked for
// by URL is refused too, while a mirror and an alias are still registry.
func TestParse_QA1203_H6_NPMDependencyRequestedByURLIsNotARegistryRelease(t *testing.T) {
	for _, tt := range []struct {
		name, lock   string
		wantPackages string
		wantSkipped  string
	}{
		{"v1 url spec", `{"lockfileVersion":1,"dependencies":{"lodash":{"version":"` + directURL + `"}}}`, "", "lodash"},
		{"v3 url spec", `{"lockfileVersion":3,"packages":{
  "":{"name":"app","dependencies":{"lodash":"` + directURL + `"}},
  "node_modules/lodash":{"version":"4.17.20","resolved":"` + directURL + `","integrity":"sha512-x"}}}`, "", "lodash"},
		{"v3 hoisted, asked for by a dependency", `{"lockfileVersion":3,"packages":{
  "":{"name":"app","dependencies":{"a":"1.0.0"}},
  "node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-a","dependencies":{"lodash":"` + directURL + `"}},
  "node_modules/lodash":{"version":"4.17.20","resolved":"` + directURL + `","integrity":"sha512-x"}}}`, "a@1.0.0", "lodash"},
		{"v3 nested copy reached, hoisted one not", `{"lockfileVersion":3,"packages":{
  "":{"name":"app","dependencies":{"a":"1.0.0","lodash":"^4.17.0"}},
  "node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"sha512-a","dependencies":{"lodash":"` + directURL + `"}},
  "node_modules/a/node_modules/lodash":{"version":"4.17.20","resolved":"` + directURL + `","integrity":"sha512-x"},
  "node_modules/lodash":{` + lodashRegistry + `}}}`, "a@1.0.0 lodash@4.17.20", "lodash"},
		{"v3 mirror", `{"lockfileVersion":3,"packages":{
  "":{"name":"app","dependencies":{"lodash":"^4.17.0"}},
  "node_modules/lodash":{"version":"4.17.20","resolved":"https://npm.mirror.example/lodash/-/lodash-4.17.20.tgz","integrity":"sha512-x"}}}`, "lodash@4.17.20", ""},
		{"v3 alias", `{"lockfileVersion":3,"packages":{
  "":{"name":"app","dependencies":{"util":"npm:lodash@4.17.20"}},
  "node_modules/util":{"name":"lodash",` + lodashRegistry + `}}}`, "lodash@4.17.20", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names, _, unusable := npmNames(t, map[string]string{"package-lock.json": tt.lock})
			if got := strings.Join(names, " "); got != tt.wantPackages {
				t.Errorf("packages = %q, want %q", got, tt.wantPackages)
			}
			var skipped []string
			for _, u := range unusable {
				skipped = append(skipped, u.Line)
				if strings.Contains(u.Reason, "127.0.0.1") {
					t.Errorf("a disclosure carried the URL: %+v", u)
				}
			}
			if got := strings.Join(skipped, " "); got != tt.wantSkipped {
				t.Errorf("skipped = %q, want %q", got, tt.wantSkipped)
			}
		})
	}
}
