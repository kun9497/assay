package cyclonedx

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

func nodesNamed(g *pkgmeta.ComponentGraph, name string) []int {
	var out []int
	for i := 0; i < g.Len(); i++ {
		n := g.Node(i)
		if n.Name == name || n.Ref == name {
			out = append(out, i)
		}
	}
	return out
}

// QA 2026-12-03 K2: the graph a product-scoped VEX statement is held to.
// Nesting and dependencies[] are both edges parent -> child; a top-level
// component is not made a child of metadata.component.
func TestParse_ComponentGraph(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
	"metadata":{"component":{"type":"application","name":"suite","bom-ref":"suite","purl":"pkg:npm/suite@1.0.0",
		"components":[{"type":"application","name":"nested-app","bom-ref":"nested-app","purl":"pkg:npm/nested-app@1.0.0",
			"components":[{"type":"library","name":"inner","version":"1.0.0","purl":"pkg:npm/inner@1.0.0"}]}]}},
	"components":[
		{"type":"application","name":"a","bom-ref":"a","purl":"pkg:npm/a@1.0.0"},
		{"type":"library","name":"lodash","version":"4.17.20","bom-ref":"lodash","purl":"pkg:npm/lodash@4.17.20"},
		{"type":"library","name":"loose","version":"1.0.0","purl":"pkg:npm/loose@1.0.0"}],
	"dependencies":[{"ref":"a","dependsOn":["lodash","not-listed"]},{"ref":"","dependsOn":["lodash"]}]}`
	target, _, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	g := target.Components
	if g == nil {
		t.Fatal("no component graph")
	}
	within := func(parent, pkg string) bool {
		ok, _ := g.Within(nodesNamed(g, parent), nodesNamed(g, pkg))
		return ok
	}
	for _, tt := range []struct {
		parent, pkg string
		want        bool
	}{
		{"a", "lodash", true},
		{"lodash", "a", false},
		{"suite", "nested-app", true},
		{"suite", "inner", true},
		{"nested-app", "inner", true},
		{"suite", "lodash", false}, // bom.components are not the subject's children
		{"suite", "loose", false},
		{"a", "not-listed", true}, // an unlisted reference is still a node
	} {
		if got := within(tt.parent, tt.pkg); got != tt.want {
			t.Errorf("within(%s, %s) = %v, want %v", tt.parent, tt.pkg, got, tt.want)
		}
	}
	if n := nodesNamed(g, "lodash"); len(n) != 1 || g.Node(n[0]).PURLs[0] != "pkg:npm/lodash@4.17.20" {
		t.Errorf("lodash node = %v, want its purl recorded", n)
	}
}

// A document that states no relationship has no graph.
func TestParse_NoRelationshipNoGraph(t *testing.T) {
	target, _, err := Parse(strings.NewReader(`{"bomFormat":"CycloneDX","components":[{"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if target.Components != nil {
		t.Errorf("graph = %+v, want nil", target.Components)
	}
}
