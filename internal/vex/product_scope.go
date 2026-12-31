package vex

import (
	"fmt"
	"strings"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// componentIndex is the scanned SBOM's component graph (pkgmeta.
// ComponentGraph) with each node's purls parsed once per Apply, so neither a
// product nor a finding re-parses the document per comparison. nil-safe: a
// target with no graph -- an image, a directory, a binary, an SBOM that
// states no relationship -- has a nil index, and every product-scoped
// subcomponent then stays unproven (QA 2026-12-03 K2, D124 revised).
type componentIndex struct {
	g      *pkgmeta.ComponentGraph
	parsed [][]pkgmeta.PURL
	raw    map[string][]int
}

func newComponentIndex(g *pkgmeta.ComponentGraph) *componentIndex {
	if g.Len() == 0 {
		return nil
	}
	ix := &componentIndex{g: g, parsed: make([][]pkgmeta.PURL, g.Len()), raw: map[string][]int{}}
	for i := 0; i < g.Len(); i++ {
		for _, raw := range g.Node(i).PURLs {
			ix.raw[raw] = append(ix.raw[raw], i)
			if p, err := pkgmeta.ParsePURL(raw); err == nil {
				ix.parsed[i] = append(ix.parsed[i], p)
			}
		}
	}
	return ix
}

// productNodes is every node a (non-image) product names: by purl as a
// pattern -- type, namespace and name as purlPatternMatches compares them,
// the version when the product states one, each of its qualifiers present
// and equal -- or, for an @id that is no purl, by the node's own document
// reference (bom-ref, SPDXID), one of its purls verbatim, or its
// name@version (D124: how npm, Go and Python spell a package). A bare name
// identifies nothing: two components may share it.
func (ix *componentIndex) productNodes(lp liveProduct) []int {
	if ix == nil {
		return nil
	}
	var out []int
	for i := 0; i < ix.g.Len(); i++ {
		n := ix.g.Node(i)
		switch {
		case lp.isPURL:
			for _, p := range ix.parsed[i] {
				if productPURLNames(lp.purl, p) {
					out = append(out, i)
					break
				}
			}
		case lp.exactID != "":
			if lp.exactID == n.Ref || (n.Version != "" && lp.exactID == n.Name+"@"+n.Version) {
				out = append(out, i)
				continue
			}
			for _, raw := range n.PURLs {
				if raw == lp.exactID {
					out = append(out, i)
					break
				}
			}
		}
	}
	return out
}

func productPURLNames(doc, node pkgmeta.PURL) bool {
	if doc.Type != node.Type || !namespaceEqual(doc.Type, doc.Namespace, node.Namespace) || !nameEqual(doc.Type, doc.Name, node.Name) {
		return false
	}
	if doc.Version != "" && doc.Version != node.Version {
		return false
	}
	for k, v := range doc.Qualifiers {
		if node.Qualifiers[k] != v {
			return false
		}
	}
	return true
}

// packageNodes is every listing of the finding's package in the document:
// its purl verbatim, and every node whose purl names the same package at
// the same version whatever its qualifiers. Reading the listings widely is
// the conservative side -- each one must lie inside the product, so a
// second listing of the package elsewhere keeps the finding.
func (ix *componentIndex) packageNodes(s subject) []int {
	if ix == nil || !s.ok {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, i := range ix.raw[s.raw] {
		seen[i] = true
		out = append(out, i)
	}
	for i := 0; i < ix.g.Len(); i++ {
		if seen[i] {
			continue
		}
		for _, p := range ix.parsed[i] {
			if p.Type == s.parsed.Type && namespaceEqual(p.Type, p.Namespace, s.parsed.Namespace) &&
				nameEqual(p.Type, p.Name, s.parsed.Name) && p.Version == s.parsed.Version {
				out = append(out, i)
				break
			}
		}
	}
	return out
}

// within decides whether a non-image product's subcomponent statement may
// apply to s: the document must place every listing of the package inside
// the product. ok false comes with why, for the warning.
func (lp liveProduct) within(s subject) (ok bool, why string) {
	ix := s.components
	if ix == nil {
		return false, "this scan states no component relationships"
	}
	if len(lp.nodes) == 0 {
		return false, "the product is not a component of this SBOM"
	}
	pkg := s.pkgNodes()
	if len(pkg) == 0 {
		return false, "the package is not a component of this SBOM"
	}
	in, outside := ix.g.Within(lp.nodes, pkg)
	if in {
		return true, ""
	}
	if outside < 0 {
		return false, "the SBOM does not place the package under the product"
	}
	return false, "the package is also reached through " + nodeLabel(ix.g.Node(outside)) + ", outside the product"
}

// nodeLabel names a component for a warning by the identifier a reader can
// find in the document.
func nodeLabel(n pkgmeta.ComponentNode) string {
	switch {
	case len(n.PURLs) > 0:
		return n.PURLs[0]
	case n.Ref != "":
		return n.Ref
	case n.Version != "":
		return n.Name + "@" + n.Version
	case n.Name != "":
		return n.Name
	}
	return "an unnamed component"
}

// productLabel names a product for a warning or a reason.
func productLabel(lp liveProduct) string {
	if lp.isPURL {
		return lp.purl.String()
	}
	return lp.exactID
}

// scopeMiss is a product-scoped subcomponent that named the finding's
// package but could not be held to its product (K2), or, with no product, one
// whose hashes are not all this package's.
type scopeMiss struct {
	product string
	why     string
}

func (m scopeMiss) message(label, pkgPURL string) string {
	if m.product == "" {
		return fmt.Sprintf("vex statement %s names %s, but %s; it is not applied to that package", label, pkgPURL, m.why)
	}
	return fmt.Sprintf("vex statement %s names %s as a subcomponent of %s, but %s; it is not applied to that package",
		label, pkgPURL, m.product, strings.TrimSpace(m.why))
}
