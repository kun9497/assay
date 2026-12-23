package spdx

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// Every way SPDX states a relationship is held to the bound on repeated
// references: as written, from the child's end, and through
// documentDescribes. Three packages share an SPDXID, so the document's own
// node to them adds 3-1 edges beyond the stated one.
func TestParse_EveryRelationshipSpellingIsBounded(t *testing.T) {
	defer func(n int64) { pkgmeta.MaxRepeatedRefEdges = n }(pkgmeta.MaxRepeatedRefEdges)
	pkg := func(name string) string {
		return `{"SPDXID":"SPDXRef-s","name":"` + name + `","versionInfo":"1.0.0","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/` + name + `@1.0.0"}]}`
	}
	head := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[` + pkg("a") + `,` + pkg("b") + `,` + pkg("c") + `],`
	for name, tail := range map[string]string{
		"as written":           `"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"CONTAINS","relatedSpdxElement":"SPDXRef-s"}]}`,
		"from the child's end": `"relationships":[{"spdxElementId":"SPDXRef-s","relationshipType":"CONTAINED_BY","relatedSpdxElement":"SPDXRef-DOCUMENT"}]}`,
		"documentDescribes":    `"documentDescribes":["SPDXRef-s"]}`,
	} {
		pkgmeta.MaxRepeatedRefEdges = 2
		target, _, err := Parse(strings.NewReader(head + tail))
		if err != nil || len(target.Packages) != 3 || target.Components.Edges() != 3 {
			t.Errorf("%s, at the bound: err %v, %d packages; want none, 3 and 3 edges", name, err, len(target.Packages))
		}
		pkgmeta.MaxRepeatedRefEdges = 1
		target, stats, err := Parse(strings.NewReader(head + tail))
		if err == nil || !strings.Contains(err.Error(), "references are repeated") || len(target.Packages) != 0 || stats.Components != 0 {
			t.Errorf("%s, past the bound: err %v, %d packages, %d components; want a refusal and nothing read", name, err, len(target.Packages), stats.Components)
		}
	}
}
