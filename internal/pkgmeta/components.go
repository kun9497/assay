package pkgmeta

// ComponentGraph is an SBOM's own statement of which component is part of,
// or depends on, which (QA 2026-12-03 K2, D124 revised): CycloneDX nesting
// (components[].components) and dependencies[] (ref -> dependsOn), or SPDX
// CONTAINS / DEPENDS_ON and their *_OF inverses. An edge always runs from
// the parent -- the product, the application, the component that contains
// or depends -- to the child.
//
// It exists for one consumer: an OpenVEX statement that scopes a
// subcomponent to a non-image product ("lodash, inside vendor-console, is
// not affected") applies to a finding only when the scanned SBOM shows the
// finding's package reached through that product and through nothing else.
// Before K2 the subcomponent matched wherever the package appeared, so a
// statement about one application waived the same library in another.
//
// Nodes are the document's component instances, not the inventory's
// packages: the catalogers merge listings into packages, and a component
// that is no package at all -- the application a VEX statement names as its
// product -- is exactly the node the question is about.
type ComponentGraph struct {
	nodes    []ComponentNode
	children [][]int
	parents  [][]int
	byRef    map[string][]int
}

// ComponentNode is one component the document lists, by every identifier a
// VEX product may name it with: its document-local reference (CycloneDX
// bom-ref, SPDX SPDXID), its purls (SPDX allows several), and its name and
// version.
type ComponentNode struct {
	Ref     string
	PURLs   []string
	Name    string
	Version string
}

// NewComponentGraph returns an empty graph.
func NewComponentGraph() *ComponentGraph {
	return &ComponentGraph{byRef: map[string][]int{}}
}

// Add appends a node and returns its index. A reference is not required to
// be unique: a document that reuses one is read as listing every node that
// carries it, so an edge to the reference reaches them all.
func (g *ComponentGraph) Add(n ComponentNode) int {
	i := len(g.nodes)
	g.nodes = append(g.nodes, n)
	g.children = append(g.children, nil)
	g.parents = append(g.parents, nil)
	if n.Ref != "" {
		g.byRef[n.Ref] = append(g.byRef[n.Ref], i)
	}
	return i
}

// Ref returns the nodes that carry ref, adding a reference-only node when
// none does: a dependency entry may name a component the document does not
// otherwise list, and dropping that edge would hide a path into the package.
func (g *ComponentGraph) Ref(ref string) []int {
	if ns, ok := g.byRef[ref]; ok {
		return ns
	}
	return []int{g.Add(ComponentNode{Ref: ref})}
}

// Link records that parent contains or depends on child.
func (g *ComponentGraph) Link(parent, child int) {
	if parent == child {
		return
	}
	g.children[parent] = append(g.children[parent], child)
	g.parents[child] = append(g.parents[child], parent)
}

// Len is the number of nodes.
func (g *ComponentGraph) Len() int {
	if g == nil {
		return 0
	}
	return len(g.nodes)
}

// Node returns node i.
func (g *ComponentGraph) Node(i int) ComponentNode { return g.nodes[i] }

// Edges is the number of parent -> child edges recorded.
func (g *ComponentGraph) Edges() int {
	n := 0
	for _, c := range g.children {
		n += len(c)
	}
	return n
}

// Within reports whether the document places every listing of a package
// (pkg, its nodes) inside the product (parent, the nodes the product names):
// each listing is reachable from the product, and every component through
// which it is reached, on a path that does not pass through the product, is
// itself inside the product. Put the other way: no root of the document, and
// no component outside the product, reaches the package except through it.
//
// outside, when the answer is no, is a node that reaches the package
// without passing through the product -- the evidence a warning names -- or
// -1 when the package is simply not reachable from the product at all.
//
// A listing that IS one of the product's nodes counts as inside it: a
// product that names itself as its own subcomponent says nothing more than
// a statement about the product.
func (g *ComponentGraph) Within(parent, pkg []int) (ok bool, outside int) {
	if g == nil || len(parent) == 0 || len(pkg) == 0 {
		return false, -1
	}
	isParent := make(map[int]bool, len(parent))
	for _, p := range parent {
		isParent[p] = true
	}
	// Everything inside the product: forward from its nodes.
	inside := make(map[int]bool)
	stack := append([]int(nil), parent...)
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, c := range g.children[n] {
			if !inside[c] {
				inside[c] = true
				stack = append(stack, c)
			}
		}
	}
	// Everything that reaches the package without passing through the
	// product: backward from each listing, stopping at the product's nodes.
	// Each must be inside the product, the listing itself included -- a
	// listing no edge reaches is a root of its own, outside every product.
	seen := make(map[int]bool)
	for _, p := range pkg {
		if isParent[p] {
			continue
		}
		if !inside[p] {
			return false, -1
		}
		stack = append(stack[:0], p)
		seen[p] = true
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, a := range g.parents[n] {
				if isParent[a] || seen[a] {
					continue
				}
				if !inside[a] {
					return false, a
				}
				seen[a] = true
				stack = append(stack, a)
			}
		}
	}
	return true, -1
}
