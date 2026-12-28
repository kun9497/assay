package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// Caller tests for the SBOM-reader defects of QA 2026-12-01..03 (A2, B7, C3,
// C11, F2, F3, G3, J5). Each drives Run on a document and asserts the verdict
// the scan returns -- findings, the target-cause skip and its reason, and the
// exit code -- so deleting the reader's call to the fix turns it red.

// qaRec is one advisory of a fixture database: name in eco, fixed at fixed.
type qaRec struct{ id, eco, name, fixed string }

func qaDB(t *testing.T, recs ...qaRec) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ecos := map[string]bool{}
	for _, r := range recs {
		ecos[r.eco] = true
		if err := w.Put(advisory.Advisory{
			ID: r.id, Kind: advisory.KindVulnerability, Database: "fixture",
			Affected: []advisory.Affected{{Ecosystem: r.eco, Name: r.name, Ranges: []advisory.Range{{
				Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: r.fixed}},
			}}}},
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	var list []string
	for e := range ecos {
		list = append(list, e)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"p": {Ecosystems: list}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// qaVerdict is what one strict scan returned.
type qaVerdict struct {
	exit             int
	findings         []string // "package@version advisory"
	targetIncomplete int
	components       int
	evaluated        int
	reasons          []string
	stderr           string
}

func qaScan(t *testing.T, db, target string) qaVerdict {
	t.Helper()
	high := severity.High
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, target, Options{Output: "json", FailOn: &high, FailOnIncompleteTarget: true, IgnoreFile: IgnoreNone}, &out, &errOut)
	v := qaVerdict{exit: code, stderr: errOut.String()}
	if out.Len() == 0 {
		return v
	}
	var r struct {
		Findings []struct {
			Package struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"package"`
			Advisory struct {
				ID string `json:"id"`
			} `json:"advisory"`
		} `json:"findings"`
		Skipped []struct {
			Reason string `json:"reason"`
		} `json:"skipped"`
		Summary struct {
			Components       int `json:"components"`
			Evaluated        int `json:"evaluated"`
			TargetIncomplete int `json:"targetIncomplete"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("decode: %v\nstderr: %s", err, errOut.String())
	}
	for _, f := range r.Findings {
		v.findings = append(v.findings, f.Package.Name+"@"+f.Package.Version+" "+f.Advisory.ID)
	}
	for _, s := range r.Skipped {
		v.reasons = append(v.reasons, s.Reason)
	}
	v.targetIncomplete = r.Summary.TargetIncomplete
	v.components = r.Summary.Components
	v.evaluated = r.Summary.Evaluated
	return v
}

func spdxRef(purl string) string {
	return `{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + purl + `"}`
}

// A2: one SPDX package's two purls of one installed libssl3, only one of
// them naming the source. Either order is judged on openssl.
func TestScan_SPDXSourceOnEitherPURLOfAPackage(t *testing.T) {
	const eco = "Ubuntu:22.04:LTS"
	db := qaDB(t, qaRec{"UBUNTU-2031-0001", eco, "openssl", "3.0.2-0ubuntu1.10"})
	base := "pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.9?arch=amd64&distro=ubuntu-22.04"
	doc := func(refs ...string) string {
		return writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-x","name":"libssl3","externalRefs":[`+strings.Join(refs, ",")+`]}]}`)
	}
	for name, refs := range map[string][]string{
		"enriched second": {spdxRef(base), spdxRef(base + "&upstream=openssl")},
		"enriched first":  {spdxRef(base + "&upstream=openssl"), spdxRef(base)},
	} {
		v := qaScan(t, db, doc(refs...))
		if v.exit != 1 || len(v.findings) != 1 || v.findings[0] != "libssl3@3.0.2-0ubuntu1.9 UBUNTU-2031-0001" || v.targetIncomplete != 0 {
			t.Errorf("%s: exit %d findings %v targetIncomplete %d; want the openssl advisory, exit 1", name, v.exit, v.findings, v.targetIncomplete)
		}
	}

	// Two purls naming two different sources: not judged, the same reason
	// both ways round, exit 2 under =target.
	var reasons []string
	for _, refs := range [][]string{
		{spdxRef(base + "&upstream=openssl"), spdxRef(base + "&upstream=qa-other")},
		{spdxRef(base + "&upstream=qa-other"), spdxRef(base + "&upstream=openssl")},
	} {
		v := qaScan(t, db, doc(refs...))
		if v.exit != 2 || len(v.findings) != 0 || v.targetIncomplete != 1 || len(v.reasons) != 1 {
			t.Fatalf("conflict: exit %d findings %v targetIncomplete %d reasons %v; want not evaluated, exit 2", v.exit, v.findings, v.targetIncomplete, v.reasons)
		}
		reasons = append(reasons, v.reasons[0])
	}
	if reasons[0] != reasons[1] || !strings.Contains(reasons[0], "openssl and qa-other") {
		t.Errorf("conflict reasons %q; want one reason naming both sources", reasons)
	}

	// A source named without a version on one purl takes the version the
	// other purl states: deb's upstream=openssl@3.0.2-0ubuntu1.9 below the
	// fix is a finding whichever purl came first.
	for _, refs := range [][]string{
		{spdxRef(base + "&upstream=openssl"), spdxRef(base + "&upstream=openssl%403.0.2-0ubuntu1.11")},
		{spdxRef(base + "&upstream=openssl%403.0.2-0ubuntu1.11"), spdxRef(base + "&upstream=openssl")},
	} {
		if v := qaScan(t, db, doc(refs...)); v.exit != 0 || len(v.findings) != 0 {
			t.Errorf("versioned source on one purl: exit %d findings %v; want the source version 1.11 (fixed) used, exit 0", v.exit, v.findings)
		}
	}
	// One source at two versions contradicts as two names do.
	for _, refs := range [][]string{
		{spdxRef(base + "&upstream=openssl%403.0.2-0ubuntu1.9"), spdxRef(base + "&upstream=openssl%403.0.2-0ubuntu1.11")},
		{spdxRef(base + "&upstream=openssl%403.0.2-0ubuntu1.11"), spdxRef(base + "&upstream=openssl%403.0.2-0ubuntu1.9")},
	} {
		if v := qaScan(t, db, doc(refs...)); v.exit != 2 || v.targetIncomplete != 1 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], "3.0.2-0ubuntu1.11 and 3.0.2-0ubuntu1.9") {
			t.Errorf("two source versions: exit %d targetIncomplete %d reasons %v; want not evaluated, exit 2", v.exit, v.targetIncomplete, v.reasons)
		}
	}
}

// C3: a binary rpm two GENERATES edges give two different source rpms.
func TestScan_SPDXTwoSourceRPMEdgesContradict(t *testing.T) {
	eco, err := pkgmeta.Distro{ID: "rocky", VersionID: "8"}.Ecosystem()
	if err != nil {
		t.Fatal(err)
	}
	db := qaDB(t, qaRec{"RLSA-2031:0001", eco, "openssl", "1:1.1.1k-9.el8"})
	pkgEntry := func(id, name, purl string) string {
		return fmt.Sprintf(`{"SPDXID":%q,"name":%q,"externalRefs":[%s]}`, id, name, spdxRef(purl))
	}
	bin := pkgEntry("SPDXRef-bin", "qa-bin", "pkg:rpm/rocky/qa-bin@1.1.1k-1.el8?arch=x86_64&distro=rocky-8")
	ssl := pkgEntry("SPDXRef-ssl", "openssl", "pkg:rpm/rocky/openssl@1.1.1k-1.el8?arch=src&distro=rocky-8")
	ssl2 := pkgEntry("SPDXRef-ssl2", "openssl", "pkg:rpm/rocky/openssl@1.1.1k-1.el8?arch=src&distro=rocky-8")
	other := pkgEntry("SPDXRef-other", "qa-other", "pkg:rpm/rocky/qa-other@1.1.1k-1.el8?arch=src&distro=rocky-8")
	edge := func(src string) string {
		return `{"spdxElementId":"` + src + `","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-bin"}`
	}
	doc := func(pkgs []string, edges ...string) string {
		return writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[`+strings.Join(pkgs, ",")+`],"relationships":[`+strings.Join(edges, ",")+`]}`)
	}

	if v := qaScan(t, db, doc([]string{bin, ssl}, edge("SPDXRef-ssl"))); v.exit != 1 || len(v.findings) != 1 {
		t.Fatalf("single source: exit %d findings %v; want the openssl advisory, exit 1", v.exit, v.findings)
	}
	// Two edges naming the same source rpm are one statement.
	if v := qaScan(t, db, doc([]string{bin, ssl, ssl2}, edge("SPDXRef-ssl2"), edge("SPDXRef-ssl"))); v.exit != 1 || len(v.findings) != 1 {
		t.Errorf("agreeing edges: exit %d findings %v reasons %v; want the openssl advisory, exit 1", v.exit, v.findings, v.reasons)
	}
	var reasons []string
	for _, edges := range [][]string{
		{edge("SPDXRef-ssl"), edge("SPDXRef-other")},
		{edge("SPDXRef-other"), edge("SPDXRef-ssl")},
	} {
		v := qaScan(t, db, doc([]string{bin, ssl, other}, edges...))
		if v.exit != 2 || len(v.findings) != 0 || v.targetIncomplete != 1 || len(v.reasons) != 1 {
			t.Fatalf("contradicting edges: exit %d findings %v targetIncomplete %d reasons %v; want not evaluated, exit 2", v.exit, v.findings, v.targetIncomplete, v.reasons)
		}
		reasons = append(reasons, v.reasons[0])
	}
	if reasons[0] != reasons[1] || !strings.Contains(reasons[0], "openssl 1.1.1k-1.el8 and qa-other 1.1.1k-1.el8") {
		t.Errorf("reasons %q; want one reason naming both source rpms", reasons)
	}
	// A NoSource source rpm (arch=nosrc) generates its binary as a .src one
	// does (F2).
	nosrc := pkgEntry("SPDXRef-ssl", "openssl", "pkg:rpm/rocky/openssl@1.1.1k-1.el8?arch=nosrc&distro=rocky-8")
	if v := qaScan(t, db, doc([]string{bin, nosrc}, edge("SPDXRef-ssl"))); v.exit != 1 || len(v.findings) != 1 || v.evaluated != 1 {
		t.Errorf("nosrc source: exit %d findings %v evaluated %d; want the openssl advisory and the source package not judged, exit 1", v.exit, v.findings, v.evaluated)
	}
	// A purl's own upstream qualifier does not settle it: one of the edges
	// contradicts the qualifier too (policy A, D143 revised).
	pinned := pkgEntry("SPDXRef-bin", "qa-bin", "pkg:rpm/rocky/qa-bin@1.1.1k-1.el8?arch=x86_64&distro=rocky-8&upstream=openssl-1.1.1k-1.el8.src.rpm")
	if v := qaScan(t, db, doc([]string{pinned, ssl, other}, edge("SPDXRef-other"), edge("SPDXRef-ssl"))); v.exit != 2 || len(v.findings) != 0 || !slices.Equal(v.reasons, reasons[:1]) {
		t.Errorf("upstream qualifier beside contradicting edges: exit %d findings %v reasons %v; want not evaluated for %q, exit 2", v.exit, v.findings, v.reasons, reasons[0])
	}
}

// C11: `root DESCRIBED_BY document` is `document DESCRIBES root`.
func TestScan_SPDXDescribedByIsDescribes(t *testing.T) {
	db := qaDB(t, qaRec{"GHSA-qa11-0000-0000", "npm", "qa-unrelated", "9.9.9"})
	pkgs := `[{"SPDXID":"SPDXRef-root","name":"image-root"},{"SPDXID":"SPDXRef-real","name":"qa-control","externalRefs":[` + spdxRef("pkg:npm/qa-control@1.0.0") + `]}]`
	forward := `{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-root"}`
	inverse := `{"spdxElementId":"SPDXRef-root","relationshipType":"DESCRIBED_BY","relatedSpdxElement":"SPDXRef-DOCUMENT"}`
	for name, rels := range map[string]string{"forward": forward, "inverse": inverse, "both": forward + "," + inverse} {
		v := qaScan(t, db, writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":`+pkgs+`,"relationships":[`+rels+`]}`))
		if v.exit != 0 || v.components != 1 || v.evaluated != 1 || v.targetIncomplete != 0 {
			t.Errorf("%s: exit %d components %d evaluated %d targetIncomplete %d; want 1/1, exit 0", name, v.exit, v.components, v.evaluated, v.targetIncomplete)
		}
	}
	// A package described by some other element is not the document root.
	other := `{"spdxElementId":"SPDXRef-root","relationshipType":"DESCRIBED_BY","relatedSpdxElement":"SPDXRef-real"}`
	if v := qaScan(t, db, writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":`+pkgs+`,"relationships":[`+other+`]}`)); v.components != 2 || v.exit != 2 {
		t.Errorf("DESCRIBED_BY a package: components %d exit %d; want the purl-less root counted, 2 components, exit 2", v.components, v.exit)
	}
}

// F3: one CycloneDX component stating two Trivy source names.
func TestScan_CycloneDXContradictingTrivySourceNames(t *testing.T) {
	db := qaDB(t, qaRec{"DEBIAN-2031-0001", "Debian:12", "apt", "2.6.2"})
	doc := func(props ...[2]string) string {
		var ps []string
		for _, p := range props {
			ps = append(ps, fmt.Sprintf(`{"name":%q,"value":%q}`, p[0], p[1]))
		}
		return writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"qa-binary","version":"2.6.1","purl":"pkg:deb/debian/qa-binary@2.6.1?distro=debian-12","properties":[`+strings.Join(ps, ",")+`]}]}`)
	}
	const n, ver = "aquasecurity:trivy:SrcName", "aquasecurity:trivy:SrcVersion"
	for name, props := range map[string][][2]string{
		"apt only":     {{n, "apt"}, {ver, "2.6.1"}},
		"apt repeated": {{n, "apt"}, {n, "apt"}, {ver, "2.6.1"}},
	} {
		if v := qaScan(t, db, doc(props...)); v.exit != 1 || len(v.findings) != 1 {
			t.Errorf("%s: exit %d findings %v; want the apt advisory, exit 1", name, v.exit, v.findings)
		}
	}
	var reasons []string
	for _, props := range [][][2]string{
		{{n, "apt"}, {n, "qa-image"}, {ver, "2.6.1"}},
		{{n, "qa-image"}, {n, "apt"}, {ver, "2.6.1"}},
	} {
		v := qaScan(t, db, doc(props...))
		if v.exit != 2 || len(v.findings) != 0 || v.targetIncomplete != 1 || len(v.reasons) != 1 {
			t.Fatalf("contradiction: exit %d findings %v targetIncomplete %d reasons %v; want not evaluated, exit 2", v.exit, v.findings, v.targetIncomplete, v.reasons)
		}
		reasons = append(reasons, v.reasons[0])
	}
	if reasons[0] != reasons[1] || !strings.Contains(reasons[0], "apt and qa-image") {
		t.Errorf("reasons %q; want one reason naming both values", reasons)
	}
	// The same package listed twice -- as the document's subject and as a
	// component, which the reader merges into one -- once plainly and once
	// contradicting itself, stays unjudged whichever of the two is torn.
	plain := `{"type":"library","name":"qa-binary","version":"2.6.1","purl":"pkg:deb/debian/qa-binary@2.6.1?distro=debian-12"}`
	torn := `{"type":"library","name":"qa-binary","version":"2.6.1","purl":"pkg:deb/debian/qa-binary@2.6.1?distro=debian-12","properties":[{"name":"` + n + `","value":"apt"},{"name":"` + n + `","value":"qa-image"}]}`
	for name, pair := range map[string][2]string{"torn subject": {torn, plain}, "torn component": {plain, torn}} {
		v := qaScan(t, db, writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":`+pair[0]+`},"components":[`+pair[1]+`]}`))
		if v.exit != 2 || v.targetIncomplete != 1 || v.components != 1 {
			t.Errorf("subject and component, %s: exit %d components %d targetIncomplete %d reasons %v; want one package, not evaluated, exit 2", name, v.exit, v.components, v.targetIncomplete, v.reasons)
		}
	}
	// Every part of the source version is held: two SrcVersion, SrcRelease
	// or SrcEpoch values contradict as two names do.
	for _, props := range [][][2]string{
		{{n, "apt"}, {ver, "2.6.1"}, {ver, "2.6.3"}},
		{{n, "apt"}, {ver, "2.6.1"}, {"aquasecurity:trivy:SrcRelease", "1"}, {"aquasecurity:trivy:SrcRelease", "2"}},
		{{n, "apt"}, {ver, "2.6.1"}, {"aquasecurity:trivy:SrcEpoch", "1"}, {"aquasecurity:trivy:SrcEpoch", "2"}},
	} {
		if v := qaScan(t, db, doc(props...)); v.exit != 2 || v.targetIncomplete != 1 {
			t.Errorf("%v: exit %d targetIncomplete %d; want not evaluated, exit 2", props, v.exit, v.targetIncomplete)
		}
	}
	// An empty value states nothing: beside SrcName apt it is no second name.
	if v := qaScan(t, db, doc([2]string{n, ""}, [2]string{n, "apt"}, [2]string{ver, "2.6.1"})); v.exit != 1 || len(v.findings) != 1 {
		t.Errorf("empty SrcName beside apt: exit %d findings %v reasons %v; want the apt advisory, exit 1", v.exit, v.findings, v.reasons)
	}
}

// F2: a source rpm built with NoSource is named .nosrc.rpm, and arch=nosrc
// is a source package like arch=src.
func TestScan_NoSrcRPMIsASourceRPM(t *testing.T) {
	db := qaDB(t, qaRec{"RHSA-2031:0001", "Red Hat:9", "openssl", "1:3.0.7-30.el9"})
	comp := func(name, purl string) string {
		return fmt.Sprintf(`{"type":"library","name":%q,"version":"3.0.7-27.el9","purl":%q}`, name, purl)
	}
	doc := func(comps ...string) string {
		return writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+strings.Join(comps, ",")+`]}`)
	}
	const libs = "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rhel-9&epoch=1&upstream="
	for _, up := range []string{"openssl-3.0.7-27.el9.src.rpm", "openssl-3.0.7-27.el9.nosrc.rpm"} {
		if v := qaScan(t, db, doc(comp("openssl-libs", libs+up))); v.exit != 1 || len(v.findings) != 1 {
			t.Errorf("upstream=%s: exit %d findings %v; want the openssl advisory through the source, exit 1", up, v.exit, v.findings)
		}
	}
	// A binary rpm file name is not a source rpm name.
	if v := qaScan(t, db, doc(comp("openssl-libs", libs+"openssl-3.0.7-27.el9.x86_64.rpm"))); len(v.findings) != 0 {
		t.Errorf("upstream=.x86_64.rpm: findings %v; want no source taken from a binary rpm name", v.findings)
	}
	// The source package itself, arch=src or arch=nosrc, is not an installed
	// package: skipped, never judged as the binary.
	for _, arch := range []string{"src", "nosrc"} {
		v := qaScan(t, db, doc(comp("openssl", "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch="+arch+"&distro=rhel-9&epoch=1")))
		if len(v.findings) != 0 || v.evaluated != 0 || v.components != 1 {
			t.Errorf("arch=%s: findings %v evaluated %d components %d; want the source package skipped", arch, v.findings, v.evaluated, v.components)
		}
	}
	if v := qaScan(t, db, doc(comp("openssl", "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=x86_64&distro=rhel-9&epoch=1"))); len(v.findings) != 1 {
		t.Errorf("arch=x86_64: findings %v; want the binary judged", v.findings)
	}
}

// B7: a purl with an epoch qualifier and no @version, whose version-release
// sits in component.version.
func TestScan_CycloneDXEpochQualifierOnComponentVersion(t *testing.T) {
	db := qaDB(t, qaRec{"RHSA-2031:0002", "Red Hat:9", "mod_ssl", "1:2.4.62-1.el9"})
	doc := func(version, purl string) string {
		return writeSBOM(t, "cyclonedx", fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"mod_ssl","version":%q,"purl":%q}]}`, version, purl))
	}
	const p = "pkg:rpm/redhat/mod_ssl?arch=x86_64&distro=rhel-9"
	for _, c := range []struct {
		name, version, purl string
		want                int
	}{
		{"@version given", "2.4.62-1.el9", "pkg:rpm/redhat/mod_ssl@2.4.62-1.el9?arch=x86_64&distro=rhel-9&epoch=1", 0},
		{"component.version only", "2.4.62-1.el9", p + "&epoch=1", 0},
		{"component.version already has the epoch", "1:2.4.62-1.el9", p + "&epoch=1", 0},
		{"unpatched, component.version only", "2.4.61-1.el9", p + "&epoch=1", 1},
		{"no epoch stated anywhere", "2.4.62-1.el9", p, 1},
	} {
		if v := qaScan(t, db, doc(c.version, c.purl)); v.exit != c.want {
			t.Errorf("%s: exit %d findings %v reasons %v; want %d", c.name, v.exit, v.findings, v.reasons, c.want)
		}
	}
}

// G3: a CycloneDX document whose top-level properties name "spdxVersion"
// inside the first 512 bytes is still CycloneDX.
func TestScan_PropertyNamedSpdxVersionIsNotSPDX(t *testing.T) {
	db := qaDB(t, qaRec{"GHSA-qa33-0000-0000", "npm", "qa-pkg", "1.0.1"})
	body := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"properties":[{"name":"spdxVersion","value":"SPDX-2.3"}],"components":[{"type":"library","name":"qa-pkg","version":"1.0.0","purl":"pkg:npm/qa-pkg@1.0.0"}]}`
	for name, text := range map[string]string{"near the front": body, "past 512 bytes": strings.Repeat(" ", 600) + body} {
		path := writeSBOM(t, "cyclonedx", text)
		for _, target := range []string{path, "sbom:" + path} {
			if v := qaScan(t, db, target); v.exit != 1 || len(v.findings) != 1 {
				t.Errorf("%s, %s: exit %d findings %v stderr %s; want the CycloneDX finding, exit 1", name, target, v.exit, v.findings, v.stderr)
			}
		}
	}
	// A real SPDX document is still read as SPDX.
	spdxDoc := writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-p","name":"qa-pkg","externalRefs":[`+spdxRef("pkg:npm/qa-pkg@1.0.0")+`]}]}`)
	for _, target := range []string{spdxDoc, "sbom:" + spdxDoc} {
		if v := qaScan(t, db, target); v.exit != 1 || len(v.findings) != 1 {
			t.Errorf("SPDX control %s: exit %d findings %v stderr %s; want the finding, exit 1", target, v.exit, v.findings, v.stderr)
		}
	}
}

// J5: syft's pkg:golang/stdlib@1.21rc1 is the toolchain go1.21rc1, judged as
// the binary reader judges it.
func TestScan_SBOMGoStdlibReleaseCandidate(t *testing.T) {
	db := qaDB(t, qaRec{"GO-2031-0001", "Go", "stdlib", "1.21.0"}, qaRec{"GO-2031-0002", "Go", "example.com/mod", "1.21.0"})
	cdx := func(purl string) string {
		return writeSBOM(t, "cyclonedx", fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"x","version":"go1.21rc1","purl":%q}]}`, purl))
	}
	spdxDoc := func(purl string) string {
		return writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-p","name":"x","externalRefs":[`+spdxRef(purl)+`]}]}`)
	}
	for name, path := range map[string]string{
		"cyclonedx":                    cdx("pkg:golang/stdlib@1.21rc1"),
		"spdx":                         spdxDoc("pkg:golang/stdlib@1.21rc1"),
		"cyclonedx, component.version": cdx("pkg:golang/stdlib"),
		"cyclonedx, release":           cdx("pkg:golang/stdlib@1.20"),
		"spdx, release with go prefix": spdxDoc("pkg:golang/stdlib@go1.20.1"),
	} {
		v := qaScan(t, db, path)
		if v.exit != 1 || len(v.findings) != 1 || v.targetIncomplete != 0 {
			t.Errorf("%s: exit %d findings %v targetIncomplete %d reasons %v; want the stdlib advisory, exit 1", name, v.exit, v.findings, v.targetIncomplete, v.reasons)
		}
	}
	if v := qaScan(t, db, cdx("pkg:golang/stdlib@1.21.0")); v.exit != 0 || len(v.findings) != 0 {
		t.Errorf("fixed toolchain: exit %d findings %v; want clean", v.exit, v.findings)
	}
	// Only the stdlib is renamed: a module's 1.21rc1 is not Go's toolchain
	// spelling, stays as written, and is counted unreadable.
	if v := qaScan(t, db, cdx("pkg:golang/example.com/mod@1.21rc1")); v.exit != 2 || len(v.findings) != 0 || v.targetIncomplete == 0 {
		t.Errorf("module at 1.21rc1: exit %d findings %v targetIncomplete %d; want the unreadable version counted, exit 2", v.exit, v.findings, v.targetIncomplete)
	}
}
