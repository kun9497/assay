package pkgmeta

import "testing"

// graphOf builds a graph of named nodes from "parent>child" edges.
func graphOf(nodes []string, edges ...[2]string) (*ComponentGraph, map[string]int) {
	g := NewComponentGraph()
	at := map[string]int{}
	for _, n := range nodes {
		at[n] = g.Add(ComponentNode{Ref: n})
	}
	for _, e := range edges {
		g.Link(at[e[0]], at[e[1]])
	}
	return g, at
}

func TestComponentGraphWithin(t *testing.T) {
	nodes := []string{"suite", "a", "b", "lib", "mid", "c1", "c2", "x"}
	for _, tt := range []struct {
		name        string
		edges       [][2]string
		parent      []string
		pkg         []string
		want        bool
		wantOutside string
	}{
		{"direct child", [][2]string{{"a", "lib"}}, []string{"a"}, []string{"lib"}, true, ""},
		{"transitive", [][2]string{{"a", "mid"}, {"mid", "lib"}}, []string{"a"}, []string{"lib"}, true, ""},
		{"shared by a sibling", [][2]string{{"suite", "a"}, {"suite", "b"}, {"a", "lib"}, {"b", "lib"}}, []string{"a"}, []string{"lib"}, false, "b"},
		{"parent reaches it, root reaches it too", [][2]string{{"suite", "a"}, {"suite", "lib"}, {"a", "lib"}}, []string{"a"}, []string{"lib"}, false, "suite"},
		{"inner path through another child of the parent", [][2]string{{"a", "mid"}, {"a", "lib"}, {"mid", "lib"}}, []string{"a"}, []string{"lib"}, true, ""},
		{"middle node reached from outside", [][2]string{{"a", "mid"}, {"mid", "lib"}, {"b", "mid"}}, []string{"a"}, []string{"lib"}, false, "b"},
		{"scoped to the common root", [][2]string{{"suite", "a"}, {"suite", "b"}, {"a", "lib"}, {"b", "lib"}}, []string{"suite"}, []string{"lib"}, true, ""},
		{"not under the parent", [][2]string{{"b", "lib"}}, []string{"a"}, []string{"lib"}, false, ""},
		{"no edge at all", nil, []string{"a"}, []string{"lib"}, false, ""},
		{"edge the wrong way", [][2]string{{"lib", "a"}}, []string{"a"}, []string{"lib"}, false, ""},
		{"rootless cycle outside", [][2]string{{"a", "lib"}, {"c1", "c2"}, {"c2", "c1"}, {"c2", "lib"}}, []string{"a"}, []string{"lib"}, false, "c2"},
		{"a cycle inside the parent", [][2]string{{"a", "c1"}, {"c1", "c2"}, {"c2", "c1"}, {"c2", "lib"}}, []string{"a"}, []string{"lib"}, true, ""},
		{"second listing outside", [][2]string{{"a", "lib"}}, []string{"a"}, []string{"lib", "x"}, false, ""},
		{"second listing inside", [][2]string{{"a", "lib"}, {"a", "x"}}, []string{"a"}, []string{"lib", "x"}, true, ""},
		{"package is the parent", nil, []string{"a"}, []string{"a"}, true, ""},
		{"no parent node", [][2]string{{"a", "lib"}}, nil, []string{"lib"}, false, ""},
		{"no package node", [][2]string{{"a", "lib"}}, []string{"a"}, nil, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g, at := graphOf(nodes, tt.edges...)
			idx := func(ns []string) []int {
				var out []int
				for _, n := range ns {
					out = append(out, at[n])
				}
				return out
			}
			got, outside := g.Within(idx(tt.parent), idx(tt.pkg))
			if got != tt.want {
				t.Fatalf("Within = %v, want %v", got, tt.want)
			}
			wantOutside := -1
			if tt.wantOutside != "" {
				wantOutside = at[tt.wantOutside]
			}
			if outside != wantOutside {
				t.Errorf("outside = %d, want %d (%s)", outside, wantOutside, tt.wantOutside)
			}
		})
	}
}

func TestComponentGraphNil(t *testing.T) {
	var g *ComponentGraph
	if g.Len() != 0 {
		t.Error("nil graph has nodes")
	}
	if ok, _ := g.Within([]int{0}, []int{1}); ok {
		t.Error("nil graph places a package inside a product")
	}
}

// A reference every listing shares reaches them all, and a reference no
// listing carries becomes a node of its own rather than a dropped edge.
func TestComponentGraphRef(t *testing.T) {
	g := NewComponentGraph()
	a1 := g.Add(ComponentNode{Ref: "dup"})
	a2 := g.Add(ComponentNode{Ref: "dup"})
	if got := g.Ref("dup"); len(got) != 2 || got[0] != a1 || got[1] != a2 {
		t.Errorf("Ref(dup) = %v, want both listings", got)
	}
	n := g.Len()
	ext := g.Ref("external")
	if len(ext) != 1 || ext[0] != n || g.Len() != n+1 {
		t.Errorf("Ref(external) = %v (len %d), want one new node", ext, g.Len())
	}
	if again := g.Ref("external"); len(again) != 1 || again[0] != ext[0] {
		t.Errorf("Ref(external) again = %v, want the same node", again)
	}
	g.Link(a1, a1)
	if g.Edges() != 0 {
		t.Error("a self edge was recorded")
	}
}

// LinkAll keeps a repeated reference's meaning -- every node that carries it
// -- and refuses an expansion past the bound before it allocates an edge.
func TestComponentGraphLinkAll(t *testing.T) {
	if MaxRepeatedRefEdges != 1<<20 {
		t.Fatalf("MaxRepeatedRefEdges = %d, want 1048576", MaxRepeatedRefEdges)
	}
	shared := func(n int) (*ComponentGraph, []int) {
		g := NewComponentGraph()
		for range n {
			g.Add(ComponentNode{Ref: "shared"})
		}
		return g, g.Ref("shared")
	}
	// 1,024 by 1,024 is the largest square that is read (1,048,575 beyond
	// the stated edge); one more node on each side is refused.
	g, ns := shared(1025)
	if err := g.LinkAll(ns, ns); err == nil || g.Edges() != 0 {
		t.Errorf("1025 by 1025: err %v with %d edges allocated; want a refusal and none", err, g.Edges())
	}

	defer func(n int64) { MaxRepeatedRefEdges = n }(MaxRepeatedRefEdges)
	MaxRepeatedRefEdges = 8
	g, ns = shared(3)
	if err := g.LinkAll(ns, ns); err != nil || g.Edges() != 6 {
		t.Errorf("3 by 3 at the bound: err %v, %d edges; want none refused and 6 (no node its own child)", err, g.Edges())
	}
	// The sum is the document's: the same pair again passes the bound.
	if err := g.LinkAll(ns, ns); err == nil || g.Edges() != 6 {
		t.Errorf("3 by 3 again: err %v, %d edges; want a refusal and the 6 there were", err, g.Edges())
	}
}
