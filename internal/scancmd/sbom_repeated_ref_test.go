package scancmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// repeatedRefDoc is an SBOM of n packages that all carry the reference
// "shared", and one more, "solo", with its own; rels are parent>child pairs.
func repeatedRefDoc(t *testing.T, format string, n int, rels ...[2]string) string {
	t.Helper()
	var pkgs, edges []string
	add := func(ref, name string) {
		if format == "spdx" {
			pkgs = append(pkgs, fmt.Sprintf(`{"SPDXID":"SPDXRef-%s","name":"%s","versionInfo":"1.0.0","externalRefs":[%s]}`, ref, name, spdxRef("pkg:npm/"+name+"@1.0.0")))
			return
		}
		pkgs = append(pkgs, fmt.Sprintf(`{"type":"library","bom-ref":"%s","name":"%s","version":"1.0.0","purl":"pkg:npm/%s@1.0.0"}`, ref, name, name))
	}
	for i := range n {
		add("shared", fmt.Sprintf("qa-p%d", i))
	}
	add("solo", "qa-solo")
	for _, r := range rels {
		if format == "spdx" {
			edges = append(edges, fmt.Sprintf(`{"spdxElementId":"SPDXRef-%s","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-%s"}`, r[0], r[1]))
			continue
		}
		edges = append(edges, fmt.Sprintf(`{"ref":"%s","dependsOn":["%s"]}`, r[0], r[1]))
	}
	if format == "spdx" {
		return writeSBOM(t, format, `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[`+strings.Join(pkgs, ",")+`],"relationships":[`+strings.Join(edges, ",")+`]}`)
	}
	return writeSBOM(t, format, `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`+strings.Join(pkgs, ",")+`],"dependencies":[`+strings.Join(edges, ",")+`]}`)
}

// A relationship between two repeated references reaches every node on both
// sides, so its edges are the product of the two counts: 1,000 components
// sharing one bom-ref and one dependency entry, 85 KB, were 999,000 edges
// (review 2026-12-23). The expansion is bounded over the document, and a
// document past the bound is an SBOM that could not be read: exit 2, nothing
// on stdout. The bound is lowered here so no test needs a large document;
// both sides of it are asserted, for both formats.
func TestScan_RepeatedSBOMReferencesAreBounded(t *testing.T) {
	db := qaDB(t, qaRec{"GHSA-rep-0001", "npm", "qa-p1", "2.0.0"})
	self, down, up, plain := [2]string{"shared", "shared"}, [2]string{"solo", "shared"}, [2]string{"shared", "solo"}, [2]string{"solo", "absent"}
	for _, tc := range []struct {
		name  string
		rels  [][2]string
		limit int64
		// expansion is the count the refusal states; 0 means it is read.
		expansion int
	}{
		{"four by four, at the bound", [][2]string{self}, 15, 0},
		{"four by four, past it", [][2]string{self}, 14, 15},
		{"summed over the pairs, at the bound", [][2]string{down, self, up}, 21, 0},
		{"summed over the pairs, past it", [][2]string{down, self, up}, 20, 21},
		// One to one adds nothing beyond the edge the document states,
		// however often it is stated.
		{"no repeated reference followed", [][2]string{plain, plain, plain, plain}, 0, 0},
	} {
		for _, format := range []string{"cyclonedx", "spdx"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				defer func(n int64) { pkgmeta.MaxRepeatedRefEdges = n }(pkgmeta.MaxRepeatedRefEdges)
				pkgmeta.MaxRepeatedRefEdges = tc.limit
				v := qaScan(t, db, repeatedRefDoc(t, format, 4, tc.rels...))
				if tc.expansion == 0 {
					if v.exit != 1 || len(v.findings) != 1 || v.components != 5 {
						t.Errorf("exit %d findings %v components %d; want 1, one finding, 5\nstderr: %s", v.exit, v.findings, v.components, v.stderr)
					}
					return
				}
				want := fmt.Sprintf("references are repeated: following its relationships would add %d edges or more beyond the ones it states, and the limit is %d; the document was not read", tc.expansion, tc.limit)
				if v.exit != 2 || v.findings != nil || v.components != 0 || !strings.Contains(v.stderr, want) {
					t.Errorf("exit %d findings %v components %d; want 2, nothing on stdout, and %q\nstderr: %s", v.exit, v.findings, v.components, want, v.stderr)
				}
			})
		}
	}
}
