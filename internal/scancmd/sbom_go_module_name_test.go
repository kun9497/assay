package scancmd

import (
	"fmt"
	"slices"
	"testing"
)

// The Go module an SBOM component is looked up under (review 2026-12-23,
// second round). Two producers write a purl whose namespace and name are not
// the module's path, and state the path as the component's own name: syft
// from 1.3 to 1.20 keeps three path segments and moves the rest to the
// subpath, and Trivy lower-cases the whole path. Advisories are filed under
// the path as the module spells it, so go-git v5.4.2 showed 5 of 14 findings
// and azidentity v1.5.1 none of 1, both counted evaluated.
//
// Each name the reader could choose has an advisory of its own here, so the
// finding says which one was looked up.
func TestScan_SBOMGoModuleIsTheOneTheDocumentNames(t *testing.T) {
	db := qaDB(t,
		qaRec{"GO-Q-ROOT", "Go", "example.org/team/kit", "99.0.0"},
		qaRec{"GO-Q-MAJOR", "Go", "example.org/team/kit/v5", "99.0.0"},
		qaRec{"GO-Q-DEEP", "Go", "example.org/team/kit/sdk/deep", "99.0.0"},
		qaRec{"GO-Q-CASED", "Go", "example.org/Team/Kit", "99.0.0"},
		qaRec{"GO-Q-OTHER", "Go", "example.org/team/another", "99.0.0"},
		qaRec{"GO-Q-STDLIB", "Go", "stdlib", "99.0.0"},
	)
	for _, tc := range []struct {
		label, group, name, purl, want string
	}{
		// syft 1.3 to 1.20.
		{"major version in the subpath", "", "example.org/team/kit/v5", "pkg:golang/example.org/team/kit@v5.4.2#v5", "GO-Q-MAJOR"},
		{"two segments in the subpath", "", "example.org/team/kit/sdk/deep", "pkg:golang/example.org/team/kit@v1.5.1#sdk/deep", "GO-Q-DEEP"},
		{"with qualifiers", "", "example.org/team/kit/v5", "pkg:golang/example.org/team/kit@v5.4.2?type=module#v5", "GO-Q-MAJOR"},
		// A subpath's outer slashes and its percent-encoding say nothing.
		{"a subpath in slashes", "", "example.org/team/kit/v5", "pkg:golang/example.org/team/kit@v5.4.2#/v5/", "GO-Q-MAJOR"},
		{"an encoded subpath", "", "example.org/team/kit/v5", "pkg:golang/example.org/team/kit@v5.4.2#v%35", "GO-Q-MAJOR"},
		// Trivy.
		{"lower-cased purl", "", "example.org/Team/Kit", "pkg:golang/example.org/team/kit@v1.5.1", "GO-Q-CASED"},

		// The purl specification's subpath is a package inside the module:
		// nothing is read from the subpath alone.
		{"a package's subpath, module's name", "", "example.org/team/kit", "pkg:golang/example.org/team/kit@v1.5.1#v5", "GO-Q-ROOT"},
		{"a package's subpath, short name", "", "kit", "pkg:golang/example.org/team/kit@v1.5.1#sdk/deep", "GO-Q-ROOT"},
		{"a name longer than the subpath says", "", "example.org/team/kit/v5", "pkg:golang/example.org/team/kit@v1.5.1#sdk/deep", "GO-Q-ROOT"},
		{"a longer name and no subpath", "", "example.org/team/kit/v5", "pkg:golang/example.org/team/kit@v1.5.1", "GO-Q-ROOT"},
		// The name is not the purl's module in another spelling.
		{"another module's name", "", "example.org/team/another", "pkg:golang/example.org/team/kit@v1.5.1", "GO-Q-ROOT"},
		{"another module's name of the same length", "", "example.org/team/bit", "pkg:golang/example.org/team/kit@v1.5.1", "GO-Q-ROOT"},
		// KELVIN SIGN folds to k and is another letter, not its capital.
		{"a letter outside ASCII", "", "example.org/team/" + string(rune(0x212a)) + "it", "pkg:golang/example.org/team/kit@v1.5.1", "GO-Q-ROOT"},
		{"the purl's own spelling", "", "example.org/team/kit", "pkg:golang/example.org/team/kit@v1.5.1", "GO-Q-ROOT"},
		// A module path's first element is lower-case, so a purl of one
		// element has no other spelling: the toolchain's is "stdlib".
		{"the standard library", "", "Stdlib", "pkg:golang/stdlib@1.21.0", "GO-Q-STDLIB"},
		{"a package of the standard library", "", "stdlib/net/http", "pkg:golang/stdlib@1.21.0#net/http", "GO-Q-STDLIB"},

		// CycloneDX may split a name into group and name; SPDX cannot.
		{"split, lower-cased purl", "example.org/Team", "Kit", "pkg:golang/example.org/team/kit@v1.5.1", "GO-Q-CASED"},
		{"split, major version in the subpath", "example.org/team/kit", "v5", "pkg:golang/example.org/team/kit@v5.4.2#v5", "GO-Q-MAJOR"},
	} {
		docs := map[string]string{"cyclonedx": fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","group":%q,"name":%q,"purl":%q}]}`,
			tc.group, tc.name, tc.purl)}
		if tc.group == "" {
			docs["spdx"] = fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-m","name":%q,"externalRefs":[%s]}]}`,
				tc.name, spdxRef(tc.purl))
		}
		for format, doc := range docs {
			code, got, stderr := runSBOMJSON(t, db, writeSBOM(t, format, doc))
			var ids []string
			for _, f := range got.Findings {
				ids = append(ids, f.Advisory.ID)
			}
			if code != 0 || !slices.Equal(ids, []string{tc.want}) {
				t.Errorf("%s, %s: exit %d findings %v, want 0 [%s]\nstderr: %s", format, tc.label, code, ids, tc.want, stderr)
			}
		}
	}
}
