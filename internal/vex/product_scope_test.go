package vex

import (
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// QA 2026-12-03 K2 (D124 revised): the vex side of the product-scope rule.
// Run's own tests (scancmd) hold that an SBOM's relationships reach here;
// these hold the branches a scan's input cannot easily isolate.

const k2LodashPURL = "pkg:npm/lodash@4.17.20"

func k2Finding() matcher.Finding {
	return matcher.Finding{
		Package:     pkgmeta.Package{Name: "lodash", Version: "4.17.20", PURL: k2LodashPURL},
		Advisory:    advisory.Advisory{ID: "GHSA-k2k2-0001-0001"},
		Identifiers: []string{"GHSA-k2k2-0001-0001", "CVE-2031-4800"},
	}
}

func k2Doc(products ...Product) *Document {
	return &Document{Timestamp: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), HasTimestamp: true, Statements: []Statement{{
		Vulnerability: Vulnerability{Name: "CVE-2031-4800"},
		Status:        "not_affected", Justification: "vulnerable_code_not_in_execute_path",
		Products: products,
	}}}
}

// k2Graph: app (bom-ref "app-ref", purl vendor-console) -> lodash, plus
// any extra listings of lodash given as the parents they hang under ("" for
// a root).
func k2Graph(extra ...string) *pkgmeta.ComponentGraph {
	g := pkgmeta.NewComponentGraph()
	app := g.Add(pkgmeta.ComponentNode{Ref: "app-ref", Name: "vendor-console", Version: "1.0.0", PURLs: []string{"pkg:npm/vendor-console@1.0.0"}})
	g.Link(app, g.Add(pkgmeta.ComponentNode{Ref: "lodash-ref", PURLs: []string{k2LodashPURL}}))
	for _, parent := range extra {
		n := g.Add(pkgmeta.ComponentNode{PURLs: []string{"pkg:npm/lodash@4.17.20?vcs_url=elsewhere"}})
		if parent != "" {
			g.Link(g.Add(pkgmeta.ComponentNode{Ref: parent}), n)
		}
	}
	return g
}

func k2Apply(d *Document, g *pkgmeta.ComponentGraph) (bool, string, []string) {
	var warnings []string
	_, sup, _ := d.Apply([]matcher.Finding{k2Finding()}, Target{Components: g}, func(m string) { warnings = append(warnings, m) })
	if len(sup) == 1 {
		return true, sup[0].Reason, warnings
	}
	return false, "", warnings
}

func TestApply_K2ProductIdentifiers(t *testing.T) {
	sub := []Product{{ID: k2LodashPURL}}
	for _, tt := range []struct {
		name string
		p    Product
		want bool
	}{
		{"purl", Product{ID: "pkg:npm/vendor-console@1.0.0", Subcomponents: sub}, true},
		{"identifiers.purl", Product{PURLAttr: "pkg:npm/vendor-console@1.0.0", Subcomponents: sub}, true},
		{"version-less purl", Product{ID: "pkg:npm/vendor-console", Subcomponents: sub}, true},
		{"other version", Product{ID: "pkg:npm/vendor-console@2.0.0", Subcomponents: sub}, false},
		{"qualifier the node lacks", Product{ID: "pkg:npm/vendor-console@1.0.0?arch=x", Subcomponents: sub}, false},
		{"bom-ref", Product{ID: "app-ref", Subcomponents: sub}, true},
		{"name@version", Product{ID: "vendor-console@1.0.0", Subcomponents: sub}, true},
		{"bare name", Product{ID: "vendor-console", Subcomponents: sub}, false},
		{"another product", Product{ID: "pkg:npm/other-console@1.0.0", Subcomponents: sub}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, reason, warnings := k2Apply(k2Doc(tt.p), k2Graph())
			if got != tt.want {
				t.Fatalf("suppressed = %v, want %v (warnings %q)", got, tt.want, warnings)
			}
			if got && !strings.Contains(reason, "per this SBOM's component relationships") {
				t.Errorf("reason %q does not name the product it was held to", reason)
			}
			if !got && len(warnings) != 1 {
				t.Errorf("warnings = %q, want one saying why", warnings)
			}
		})
	}
}

// Every listing of the package must lie inside the product: a second
// listing of the same lodash under another component, or at the root,
// keeps the finding.
func TestApply_K2SecondListingOutsideKeeps(t *testing.T) {
	d := k2Doc(Product{ID: "pkg:npm/vendor-console@1.0.0", Subcomponents: []Product{{ID: k2LodashPURL}}})
	for name, g := range map[string]*pkgmeta.ComponentGraph{
		"under another app": k2Graph("other-app"),
		"at the root":       k2Graph(""),
	} {
		t.Run(name, func(t *testing.T) {
			if got, _, warnings := k2Apply(d, g); got {
				t.Errorf("suppressed with a listing outside the product (warnings %q)", warnings)
			}
		})
	}
}

// A statement whose other product names the package directly still applies,
// and says nothing about the scoped product that did not.
func TestApply_K2DirectProductBesideAScopedOne(t *testing.T) {
	d := k2Doc(
		Product{ID: "pkg:npm/other-console@1.0.0", Subcomponents: []Product{{ID: k2LodashPURL}}},
		Product{ID: k2LodashPURL},
	)
	got, reason, warnings := k2Apply(d, k2Graph())
	if !got || strings.Contains(reason, "inside") {
		t.Errorf("suppressed=%v reason %q, want the direct product's suppression", got, reason)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %q, want none: the statement applied", warnings)
	}
}

// One warning per statement and package, however many findings it carries.
func TestApply_K2WarnsOncePerPackage(t *testing.T) {
	d := k2Doc(Product{ID: "pkg:npm/other-console@1.0.0", Subcomponents: []Product{{ID: k2LodashPURL}}})
	f1, f2 := k2Finding(), k2Finding()
	f2.Advisory.ID = "GHSA-k2k2-0002-0002"
	f2.Identifiers = []string{"GHSA-k2k2-0002-0002", "CVE-2031-4800"}
	var warnings []string
	kept, _, _ := d.Apply([]matcher.Finding{f1, f2}, Target{Components: k2Graph()}, func(m string) { warnings = append(warnings, m) })
	if len(kept) != 2 || len(warnings) != 1 {
		t.Errorf("kept %d, warnings %q; want 2 kept and one warning", len(kept), warnings)
	}
}

// An image product scopes its statement as before (D121): its
// subcomponents apply on the image whatever the component graph says.
func TestApply_K2ImageProductUnchanged(t *testing.T) {
	d := k2Doc(Product{ID: "pkg:oci/app@sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", Subcomponents: []Product{{ID: k2LodashPURL}}})
	_, sup, _ := d.Apply([]matcher.Finding{k2Finding()}, Target{Image: true, Digests: []string{"sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}}, func(string) {})
	if len(sup) != 1 {
		t.Errorf("suppressed %d, want the image's subcomponent suppressed", len(sup))
	}
}
