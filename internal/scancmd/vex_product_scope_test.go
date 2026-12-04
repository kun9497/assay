package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/report"
)

// QA 2026-12-03 K2, D124 revised. A statement that groups a subcomponent
// under a product that is not an image -- "lodash, inside vendor-console,
// is not affected" -- applies to a finding only when the scanned SBOM shows
// the package reached through that product and through nothing else. These
// drive Run end to end, so the SBOM's relationships have to reach the VEX
// stage for any of them to pass: the cataloger reads them, Run carries them
// on the inventory, vexTarget hands them over.

const k2CVE = "CVE-2031-4800"

func k2DB(t *testing.T) string {
	return vexDB(t, "npm", vexAdv{"GHSA-k2k2-0001-0001", k2CVE, "lodash", "4.17.21"})
}

// k2Scan scans sbom with the given VEX documents under --fail-on-unknown
// (vexDB's advisories carry no rating), and returns the exit code, the
// report and stderr.
func k2Scan(t *testing.T, db, sbom string, vexFiles ...string) (int, report.Document, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, "sbom:"+sbom,
		Options{Output: "json", FailOnUnknown: true, FailOnIncompleteTarget: true, VEXFiles: vexFiles}, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d, stdout is not JSON: %v\nstderr: %s", code, err, errOut.String())
	}
	return code, doc, errOut.String()
}

// k2App is the QA's own input shape (nonimage.py): one application as
// metadata.component, lodash as a component, and a dependencies[] edge from
// the application to lodash.
func k2App(app string) string {
	root := "pkg:npm/" + app + "@1.0.0"
	lp := "pkg:npm/lodash@4.17.20"
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,` +
		`"metadata":{"component":{"type":"application","name":"` + app + `","version":"1.0.0","bom-ref":"` + root + `","purl":"` + root + `"}},` +
		`"components":[{"type":"library","name":"lodash","version":"4.17.20","purl":"` + lp + `","bom-ref":"` + lp + `"}],` +
		`"dependencies":[{"ref":"` + root + `","dependsOn":["` + lp + `"]},{"ref":"` + lp + `","dependsOn":[]}]}`
}

func k2Scoped(t *testing.T, parent, child string) string {
	return writeVEX(t, stmt(k2CVE, product(parent, child)))
}

func TestRun_K2_ProductScopedSubcomponentHeldToItsProduct(t *testing.T) {
	db := k2DB(t)
	vendor := writeSBOM(t, "cyclonedx", k2App("vendor-console"))
	other := writeSBOM(t, "cyclonedx", k2App("other-console"))
	scoped := k2Scoped(t, "pkg:npm/vendor-console@1.0.0", "pkg:npm/lodash@4.17.20")
	otherChild := k2Scoped(t, "pkg:npm/vendor-console@1.0.0", "pkg:npm/express@4.0.0")
	direct := writeVEX(t, stmt(k2CVE, product("pkg:npm/lodash@4.17.20")))
	lodash := pair{"lodash", k2CVE}

	for _, tt := range []struct {
		name, sbom, vex string
		wantSuppressed  bool
	}{
		{"vendor-console scoped", vendor, scoped, true},
		{"other-console scoped", other, scoped, false},
		{"vendor-console other-child", vendor, otherChild, false},
		{"other-console other-child", other, otherChild, false},
		{"vendor-console direct", vendor, direct, true},
		{"other-console direct", other, direct, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, doc, stderr := k2Scan(t, db, tt.sbom, tt.vex)
			sup, kept := suppressedPairs(doc)[lodash], pairsOf(doc.Findings)[lodash]
			if sup != tt.wantSuppressed || kept == tt.wantSuppressed {
				t.Fatalf("suppressed=%v kept=%v, want suppressed=%v\nstderr: %s", sup, kept, tt.wantSuppressed, stderr)
			}
			wantCode := 1
			if tt.wantSuppressed {
				wantCode = 0
			}
			if code != wantCode {
				t.Errorf("exit %d, want %d\nstderr: %s", code, wantCode, stderr)
			}
		})
	}

	t.Run("the kept finding says why the statement did not apply", func(t *testing.T) {
		_, _, stderr := k2Scan(t, db, other, scoped)
		if !strings.Contains(stderr, "names pkg:npm/lodash@4.17.20 as a subcomponent of pkg:npm/vendor-console@1.0.0, but the product is not a component of this SBOM") {
			t.Errorf("stderr does not explain the unapplied statement:\n%s", stderr)
		}
	})

	t.Run("the suppression names the product it was held to", func(t *testing.T) {
		_, doc, _ := k2Scan(t, db, vendor, scoped)
		if len(doc.Suppressed) != 1 || !strings.Contains(doc.Suppressed[0].Reason, "(inside pkg:npm/vendor-console@1.0.0 per this SBOM's component relationships)") {
			t.Errorf("suppressed = %+v, want the reason to name vendor-console", doc.Suppressed)
		}
	})
}

// The QA's added control: one SBOM holding apps A and B that both depend on
// the same lodash. A statement scoped to A must not take B's finding with
// it. The package is ONE finding reached two ways; it stays reported, with a
// warning naming B as the path the statement does not cover.
func TestRun_K2_SharedPackageOfTwoAppsStaysReported(t *testing.T) {
	db := k2DB(t)
	const (
		suite = "pkg:npm/suite@1.0.0"
		a     = "pkg:npm/app-a@1.0.0"
		b     = "pkg:npm/app-b@1.0.0"
		lp    = "pkg:npm/lodash@4.17.20"
	)
	comp := func(name, purl string) string {
		return `{"type":"application","name":"` + name + `","version":"1.0.0","purl":"` + purl + `","bom-ref":"` + purl + `"}`
	}
	doc := func(deps string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,` +
			`"metadata":{"component":{"type":"application","name":"suite","version":"1.0.0","bom-ref":"` + suite + `","purl":"` + suite + `"}},` +
			`"components":[` + comp("app-a", a) + `,` + comp("app-b", b) + `,` +
			`{"type":"library","name":"lodash","version":"4.17.20","purl":"` + lp + `","bom-ref":"` + lp + `"}],` +
			`"dependencies":[` + deps + `]}`
	}
	both := writeSBOM(t, "cyclonedx", doc(
		`{"ref":"`+suite+`","dependsOn":["`+a+`","`+b+`"]},{"ref":"`+a+`","dependsOn":["`+lp+`"]},{"ref":"`+b+`","dependsOn":["`+lp+`"]}`))
	onlyA := writeSBOM(t, "cyclonedx", doc(
		`{"ref":"`+suite+`","dependsOn":["`+a+`","`+b+`"]},{"ref":"`+a+`","dependsOn":["`+lp+`"]}`))
	lodash := pair{"lodash", k2CVE}

	scopedA := k2Scoped(t, a, lp)
	code, rep, stderr := k2Scan(t, db, both, scopedA)
	if !pairsOf(rep.Findings)[lodash] || code != 1 {
		t.Errorf("shared lodash: kept=%v exit %d, want kept and exit 1\nstderr: %s", pairsOf(rep.Findings)[lodash], code, stderr)
	}
	if !strings.Contains(stderr, "the package is also reached through "+b+", outside the product") {
		t.Errorf("stderr does not name app-b as the uncovered path:\n%s", stderr)
	}

	// Reached through A alone, the same statement applies.
	code, rep, stderr = k2Scan(t, db, onlyA, scopedA)
	if !suppressedPairs(rep)[lodash] || code != 0 {
		t.Errorf("lodash under A only: suppressed=%v exit %d, want suppressed and exit 0\nstderr: %s", suppressedPairs(rep)[lodash], code, stderr)
	}

	// Scoped to the suite, which both apps are part of, it applies too.
	code, rep, stderr = k2Scan(t, db, both, k2Scoped(t, suite, lp))
	if !suppressedPairs(rep)[lodash] || code != 0 {
		t.Errorf("scoped to the suite: suppressed=%v exit %d, want suppressed and exit 0\nstderr: %s", suppressedPairs(rep)[lodash], code, stderr)
	}
}

// An SBOM that names the product but states no relationship from it to the
// package cannot prove the package is inside it: the finding stays.
func TestRun_K2_UnprovableParentKeepsTheFinding(t *testing.T) {
	db := k2DB(t)
	const lp = "pkg:npm/lodash@4.17.20"
	scoped := k2Scoped(t, "pkg:npm/vendor-console@1.0.0", lp)
	lodash := pair{"lodash", k2CVE}
	for name, sbom := range map[string]string{
		// The product is the subject, but no dependencies[] and no nesting.
		"no relationship": `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,` +
			`"metadata":{"component":{"type":"application","name":"vendor-console","version":"1.0.0","purl":"pkg:npm/vendor-console@1.0.0"}},` +
			`"components":[{"type":"library","name":"lodash","version":"4.17.20","purl":"` + lp + `"}]}`,
		// The edge runs the other way: lodash depends on the product.
		"reversed edge": `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,` +
			`"metadata":{"component":{"type":"application","name":"vendor-console","version":"1.0.0","bom-ref":"app","purl":"pkg:npm/vendor-console@1.0.0"}},` +
			`"components":[{"type":"library","name":"lodash","version":"4.17.20","bom-ref":"lib","purl":"` + lp + `"}],` +
			`"dependencies":[{"ref":"lib","dependsOn":["app"]}]}`,
		// SPDX with the product described but nothing relating it to lodash.
		"spdx unrelated": `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[` +
			`{"name":"vendor-console","SPDXID":"SPDXRef-app","versionInfo":"1.0.0","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/vendor-console@1.0.0"}]},` +
			`{"name":"lodash","SPDXID":"SPDXRef-lodash","versionInfo":"4.17.20","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + lp + `"}]}],` +
			`"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-app"},` +
			`{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-lodash"}]}`,
		// The app contains lodash, but the document also describes lodash
		// on its own: a second path that does not pass through the app.
		"spdx described beside the product": `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[` +
			`{"name":"vendor-console","SPDXID":"SPDXRef-app","versionInfo":"1.0.0","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/vendor-console@1.0.0"}]},` +
			`{"name":"lodash","SPDXID":"SPDXRef-lodash","versionInfo":"4.17.20","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + lp + `"}]}],` +
			`"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-app"},` +
			`{"spdxElementId":"SPDXRef-app","relationshipType":"CONTAINS","relatedSpdxElement":"SPDXRef-lodash"},` +
			`{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-lodash"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			format := "cyclonedx"
			if strings.HasPrefix(name, "spdx") {
				format = "spdx"
			}
			code, rep, stderr := k2Scan(t, db, writeSBOM(t, format, sbom), scoped)
			if !pairsOf(rep.Findings)[lodash] || code != 1 {
				t.Errorf("kept=%v exit %d, want kept and exit 1\nstderr: %s", pairsOf(rep.Findings)[lodash], code, stderr)
			}
		})
	}
}

// SPDX states the same relationship two ways, and each direction is read
// as written: `APP CONTAINS LIB` / `APP DEPENDS_ON LIB` from the product's
// end, `LIB CONTAINED_BY APP` / `LIB DEPENDENCY_OF APP` from the package's.
// Every spelling applies the statement in the product's own SBOM; a nested
// CycloneDX component does the same.
func TestRun_K2_RelationshipSpellingsReachTheVEXStage(t *testing.T) {
	db := k2DB(t)
	const lp = "pkg:npm/lodash@4.17.20"
	scoped := k2Scoped(t, "pkg:npm/vendor-console@1.0.0", lp)
	lodash := pair{"lodash", k2CVE}
	spdx := func(rel string) string {
		return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[` +
			`{"name":"vendor-console","SPDXID":"SPDXRef-app","versionInfo":"1.0.0","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/vendor-console@1.0.0"}]},` +
			`{"name":"lodash","SPDXID":"SPDXRef-lodash","versionInfo":"4.17.20","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + lp + `"}]}],` +
			`"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-app"},` + rel + `]}`
	}
	for name, tt := range map[string]struct{ format, doc string }{
		"spdx CONTAINS":      {"spdx", spdx(`{"spdxElementId":"SPDXRef-app","relationshipType":"CONTAINS","relatedSpdxElement":"SPDXRef-lodash"}`)},
		"spdx DEPENDS_ON":    {"spdx", spdx(`{"spdxElementId":"SPDXRef-app","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-lodash"}`)},
		"spdx CONTAINED_BY":  {"spdx", spdx(`{"spdxElementId":"SPDXRef-lodash","relationshipType":"CONTAINED_BY","relatedSpdxElement":"SPDXRef-app"}`)},
		"spdx DEPENDENCY_OF": {"spdx", spdx(`{"spdxElementId":"SPDXRef-lodash","relationshipType":"DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-app"}`)},
		"cyclonedx nested": {"cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,` +
			`"components":[{"type":"application","name":"vendor-console","version":"1.0.0","purl":"pkg:npm/vendor-console@1.0.0",` +
			`"components":[{"type":"library","name":"lodash","version":"4.17.20","purl":"` + lp + `"}]}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			code, rep, stderr := k2Scan(t, db, writeSBOM(t, tt.format, tt.doc), scoped)
			if !suppressedPairs(rep)[lodash] || code != 0 {
				t.Errorf("suppressed=%v exit %d, want suppressed and exit 0\nstderr: %s", suppressedPairs(rep)[lodash], code, stderr)
			}
		})
	}
	// The SPDX edge the wrong way round proves nothing.
	t.Run("spdx DEPENDS_ON reversed", func(t *testing.T) {
		code, rep, stderr := k2Scan(t, db, writeSBOM(t, "spdx",
			spdx(`{"spdxElementId":"SPDXRef-lodash","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-app"}`)), scoped)
		if !pairsOf(rep.Findings)[lodash] || code != 1 {
			t.Errorf("kept=%v exit %d, want kept and exit 1\nstderr: %s", pairsOf(rep.Findings)[lodash], code, stderr)
		}
	})
}
