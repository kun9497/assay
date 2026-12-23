package pnpmlock

import "testing"

// A key that begins with a registry host is the package its entry names.
// The first two rows are the shapes pnpm writes for a package resolved from
// another registry than the project's own; cataloged under the key as
// written, lodash 4.17.20 was "registry.npmjs.org/lodash" and matched no
// advisory. The rest are what must NOT be renamed: an entry that states no
// name, a name or a version that is not the key's, and a key whose first
// part is a scope.
func TestParse_AKeyUnderARegistryHostIsThePackageItsEntryNames(t *testing.T) {
	nl := string(rune(0x0a))
	lock := func(version, key, fields string) string {
		body := "lockfileVersion: '" + version + "'" + nl + nl + "packages:" + nl + nl + "  " + key + ":" + nl
		return body + "    resolution: {integrity: sha512-x}" + nl + fields
	}
	field := func(k, v string) string { return "    " + k + ": " + v + nl }
	for _, tc := range []struct {
		name, body  string
		want        string // name@version cataloged, "" when the entry is a counted skip
		wantSkipped int
	}{
		{"v5", lock("5.4", "registry.npmjs.org/lodash/4.17.20", field("name", "lodash")+field("version", "4.17.20")), "lodash@4.17.20", 0},
		{"v5 scoped", lock("5.4", "registry.npmjs.org/@babel/core/7.0.0", field("name", "'@babel/core'")+field("version", "7.0.0")), "@babel/core@7.0.0", 0},
		{"v6 scoped", lock("6.0", "registry.npmjs.org/@babel/core@7.0.0", field("name", "'@babel/core'")+field("version", "7.0.0")), "@babel/core@7.0.0", 0},
		{"v5 with a peer suffix", lock("5.4", "registry.npmjs.org/lodash/4.17.20_react@18.0.0", field("name", "lodash")+field("version", "4.17.20")), "lodash@4.17.20", 0},
		{"a port in the host", lock("5.4", "localhost:4873/lodash/4.17.20", field("name", "lodash")), "lodash@4.17.20", 0},
		{"no name stated", lock("5.4", "registry.npmjs.org/lodash/4.17.20", ""), "", 1},
		{"another name stated", lock("5.4", "registry.npmjs.org/lodash/4.17.20", field("name", "underscore")), "", 1},
		{"another version stated", lock("5.4", "registry.npmjs.org/lodash/4.17.20", field("name", "lodash")+field("version", "4.17.21")), "", 1},
		{"a scope is no host", lock("5.4", "/@babel/core/7.0.0", field("name", "core")), "@babel/core@7.0.0", 0},
		{"a scope with a dot is no host", lock("5.4", "/@my.org/pkg/1.0.0", field("name", "pkg")), "@my.org/pkg@1.0.0", 0},
		{"a path is no host", lock("5.4", "some/lodash/4.17.20", field("name", "lodash")), "", 1},
		{"a stated name that is a path", lock("5.4", "host.example/some/path/1.2.3", field("name", "some/path")), "", 1},
		{"an ordinary key keeps its own name", lock("5.4", "/lodash/4.17.20", field("name", "underscore")), "lodash@4.17.20", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgs, stats, skipped, err := Parse(write(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if len(pkgs) == 1 {
				got = pkgs[0].Name + "@" + pkgs[0].Version
			}
			if got != tc.want || len(pkgs) > 1 || len(skipped) != tc.wantSkipped || stats.Components != 1 {
				t.Fatalf("cataloged %q (%d), skipped %d, components %d; want %q, %d, 1\nskips %+v",
					got, len(pkgs), len(skipped), stats.Components, tc.want, tc.wantSkipped, skipped)
			}
			if tc.want != "" && pkgs[0].PURL != "pkg:npm/"+tc.want {
				t.Errorf("purl %q", pkgs[0].PURL)
			}
		})
	}
}
