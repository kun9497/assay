package scancmd

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A VEX product names a Go module by the path the finding is judged under
// (review 2026-12-23, third round). For a component syft 1.3 to 1.20 wrote,
// the purl's own path is a shorter one -- another module's: a statement
// about containerd, the v1 module, waived the finding on containerd/v2, and
// one about containerd/v2 matched nothing.
//
// The module is the component's name; the paths are under example.org so that
// each spelling is told apart by nothing but itself.
func TestRun_VEXNamesTheGoModuleAFindingIsJudgedUnder(t *testing.T) {
	const (
		major  = "example.org/ctr/ctr/v2"
		majorP = "pkg:golang/example.org/ctr/ctr@v2.0.0#v2"
		cased  = "example.org/Azure/sdk/azidentity"
		casedP = "pkg:golang/example.org/azure/sdk/azidentity@v1.5.1"
	)
	ids := map[string]string{major: "GO-VEX-1", cased: "GO-VEX-2", "example.org/plain/kit": "GO-VEX-3", "lodash": "NPM-VEX-4"}
	db := qaDB(t,
		qaRec{ids[major], "Go", major, "99.0.0"},
		qaRec{ids[cased], "Go", cased, "99.0.0"},
		qaRec{ids["example.org/plain/kit"], "Go", "example.org/plain/kit", "99.0.0"},
		qaRec{ids["lodash"], "npm", "lodash", "99.0.0"},
	)
	for _, tc := range []struct {
		label, name, purl, product string
		suppressed                 bool
	}{
		{"the shorter module", major, majorP, "pkg:golang/example.org/ctr/ctr", false},
		{"the module", major, majorP, "pkg:golang/example.org/ctr/ctr/v2", true},
		{"the module, as a subpath", major, majorP, "pkg:golang/example.org/ctr/ctr#v2", true},
		{"the shorter module at the version", major, majorP, "pkg:golang/example.org/ctr/ctr@v2.0.0", false},
		{"the module at the version", major, majorP, "pkg:golang/example.org/ctr/ctr/v2@v2.0.0", true},
		{"the module, as a subpath, at the version", major, majorP, "pkg:golang/example.org/ctr/ctr@v2.0.0#v2", true},
		{"the shorter module at another version", major, majorP, "pkg:golang/example.org/ctr/ctr@v2.0.1", false},
		{"the module at another version", major, majorP, "pkg:golang/example.org/ctr/ctr/v2@v2.0.1", false},
		{"the module, as a subpath, at another version", major, majorP, "pkg:golang/example.org/ctr/ctr@v2.0.1#v2", false},
		{"another major version", major, majorP, "pkg:golang/example.org/ctr/ctr/v3", false},
		{"another subpath", major, majorP, "pkg:golang/example.org/ctr/ctr#v3", false},
		{"the module and a subpath more", major, majorP, "pkg:golang/example.org/ctr/ctr/v2#v2", false},
		{"the module in another case", major, majorP, "pkg:golang/example.org/Ctr/ctr/v2", false},
		{"the module's path, another type", major, majorP, "pkg:npm/example.org/ctr/ctr/v2", false},
		{"a qualifier the package lacks", major, majorP, "pkg:golang/example.org/ctr/ctr/v2?type=module", false},

		// Trivy lower-cases the purl.
		{"Trivy: the module's own spelling", cased, casedP, "pkg:golang/example.org/Azure/sdk/azidentity", true},
		{"Trivy: the document's purl", cased, casedP, casedP, true},
		{"Trivy: a third spelling", cased, casedP, "pkg:golang/example.org/AZURE/sdk/azidentity", false},
		{"Trivy: the module's spelling at another version", cased, casedP, "pkg:golang/example.org/Azure/sdk/azidentity@v1.5.2", false},

		// Named by its purl's path: as before.
		{"plain: the module", "example.org/plain/kit", "pkg:golang/example.org/plain/kit@v1.0.0", "pkg:golang/example.org/plain/kit", true},
		{"plain: the product's subpath says nothing", "example.org/plain/kit", "pkg:golang/example.org/plain/kit@v1.0.0", "pkg:golang/example.org/plain/kit@v1.0.0#cmd/x", true},
		{"plain: the path split at a subpath", "example.org/plain/kit", "pkg:golang/example.org/plain/kit@v1.0.0", "pkg:golang/example.org/plain#kit", false},
		{"plain: the same path, another type", "example.org/plain/kit", "pkg:golang/example.org/plain/kit@v1.0.0", "pkg:npm/example.org/plain/kit", false},
		{"plain: another case", "example.org/plain/kit", "pkg:golang/example.org/plain/kit@v1.0.0", "pkg:golang/example.org/Plain/kit", false},
		{"plain: a shorter path", "example.org/plain/kit", "pkg:golang/example.org/plain/kit@v1.0.0", "pkg:golang/example.org/plain", false},
		{"plain: a longer path", "example.org/plain/kit", "pkg:golang/example.org/plain/kit@v1.0.0", "pkg:golang/example.org/plain/kit/v2", false},
		{"npm: the package", "lodash", "pkg:npm/lodash@4.0.0", "pkg:npm/lodash@4.0.0", true},
		{"npm: another package", "lodash", "pkg:npm/lodash@4.0.0", "pkg:npm/lodash.merge", false},
	} {
		vex := writeVEX(t, stmt(ids[tc.name], product(tc.product)))
		for format, sbom := range map[string]string{
			"cyclonedx": fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":%q,"purl":%q}]}`, tc.name, tc.purl),
			"spdx": fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-m","name":%q,"externalRefs":[%s]}]}`,
				tc.name, spdxRef(tc.purl)),
		} {
			doc, stderr := scanVEXJSON(t, db, writeSBOM(t, format, sbom), vex)
			var kept, suppressed []string
			for _, f := range doc.Findings {
				kept = append(kept, f.Package.Name)
			}
			for _, s := range doc.Suppressed {
				suppressed = append(suppressed, s.Package.Name)
			}
			wantKept, wantSuppressed, counted := []string{tc.name}, []string(nil), "vex: 1 of 1 statement(s) matched no finding"
			if tc.suppressed {
				wantKept, wantSuppressed, counted = nil, []string{tc.name}, "vex: 0 of 1 statement(s) matched no finding"
			}
			if !slices.Equal(kept, wantKept) || !slices.Equal(suppressed, wantSuppressed) || !strings.Contains(stderr, counted) {
				t.Errorf("%s, %s: kept %v suppressed %v, want %v and %v, and %q\nstderr: %s",
					format, tc.label, kept, suppressed, wantKept, wantSuppressed, counted, stderr)
			}
		}
	}
}
