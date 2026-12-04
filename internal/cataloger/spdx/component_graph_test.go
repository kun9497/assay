package spdx

import (
	"strings"
	"testing"
)

// QA 2026-12-03 K2: each SPDX relationship is read in its own direction --
// CONTAINS, DEPENDS_ON and DESCRIBES from the element, CONTAINED_BY,
// DESCRIBED_BY and every *DEPENDENCY_OF from the related element -- and
// relationships that say nothing about which product holds a package are
// not edges at all.
func TestParse_ComponentGraph(t *testing.T) {
	pkg := func(id string) string {
		return `{"name":"` + id + `","SPDXID":"SPDXRef-` + id + `","versionInfo":"1.0.0","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/` + id + `@1.0.0"}]}`
	}
	rel := func(a, typ, b string) string {
		return `{"spdxElementId":"` + a + `","relationshipType":"` + typ + `","relatedSpdxElement":"` + b + `"}`
	}
	ids := []string{"app", "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"}
	var pkgs []string
	for _, id := range ids {
		pkgs = append(pkgs, pkg(id))
	}
	doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","documentDescribes":["SPDXRef-app"],"packages":[` + strings.Join(pkgs, ",") + `],"relationships":[` +
		strings.Join([]string{
			rel("SPDXRef-app", "CONTAINS", "SPDXRef-c1"),
			rel("SPDXRef-app", "DEPENDS_ON", "SPDXRef-c2"),
			rel("SPDXRef-c3", "CONTAINED_BY", "SPDXRef-app"),
			rel("SPDXRef-c4", "DEPENDENCY_OF", "SPDXRef-app"),
			rel("SPDXRef-c5", "DEV_DEPENDENCY_OF", "SPDXRef-app"),
			rel("SPDXRef-app", "GENERATES", "SPDXRef-c6"),
			rel("SPDXRef-c7", "DEPENDS_ON", "SPDXRef-app"),
			rel("SPDXRef-app", "CONTAINS", "NOASSERTION"),
			rel("SPDXRef-app", "CONTAINS", "DocumentRef-ext:SPDXRef-x"),
		}, ",") + `]}`
	target, _, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	g := target.Components
	if g == nil {
		t.Fatal("no component graph")
	}
	node := func(ref string) []int {
		for i := 0; i < g.Len(); i++ {
			if g.Node(i).Ref == ref {
				return []int{i}
			}
		}
		return nil
	}
	app := node("SPDXRef-app")
	for id, want := range map[string]bool{
		"SPDXRef-c1": true, "SPDXRef-c2": true, "SPDXRef-c3": true, "SPDXRef-c4": true, "SPDXRef-c5": true,
		"SPDXRef-c6": false, "SPDXRef-c7": false, "SPDXRef-c8": false,
		"DocumentRef-ext:SPDXRef-x": true,
	} {
		if got, _ := g.Within(app, node(id)); got != want {
			t.Errorf("within(app, %s) = %v, want %v", id, got, want)
		}
	}
	if node("NOASSERTION") != nil {
		t.Error("NOASSERTION became a node")
	}
	// documentDescribes places the app under the document, but c7 depends
	// on the app from outside it, so c1 is not the document's alone.
	if got, outside := g.Within(node("SPDXRef-DOCUMENT"), node("SPDXRef-c1")); got || outside != node("SPDXRef-c7")[0] {
		t.Errorf("within(document, c1) = %v via %d, want false via c7", got, outside)
	}
	if got, _ := g.Within(node("SPDXRef-DOCUMENT"), app); got {
		t.Error("within(document, app) = true despite c7")
	}
}
