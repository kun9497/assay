package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-07 (crosscheck 4, source-qa/purl-results.json). Oracle LibRaw
// 0.19.5-3.el8 carries two ELSAs gated on "Oracle Linux arch is x86_64". A
// purl naming the architecture twice with different values was read
// first-value-wins: aarch64 first judged it clean (exit 0), x86_64 first
// judged it vulnerable (exit 1), both counted as evaluated. Both orders are
// now not evaluated with one reason and exit 2 under the target gate.

func purlConflictDB(t *testing.T) string {
	t.Helper()
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"ELSA-2024-2994", "ELSA-2026-13284"} {
		if err := w.Put(advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "ELSA",
			Affected: []advisory.Affected{{Ecosystem: "Oracle Linux:8", Name: "LibRaw", Arches: []string{"x86_64"},
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0.19.5-6.el8_10"}}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"oracle": {Ecosystems: []string{"Oracle Linux:8"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return db
}

type purlConflictScan struct {
	code   int
	doc    report.Document
	stderr string
}

func purlConflictRun(t *testing.T, db, name, body string) purlConflictScan {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, p, Options{FailOn: &bandLow, FailOnUnknown: true, FailOnIncomplete: true, FailOnIncompleteTarget: true, Output: "json"}, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, errOut.String())
	}
	return purlConflictScan{code, doc, errOut.String()}
}

func libRawCDX(purls ...string) string {
	var comps []string
	for _, p := range purls {
		comps = append(comps, `{"type":"library","name":"LibRaw","version":"0.19.5-3.el8","purl":"`+p+`"}`)
	}
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` +
		`{"type":"operating-system","name":"ol","version":"8","properties":[{"name":"syft:distro:id","value":"ol"},{"name":"syft:distro:versionID","value":"8"}]},` +
		strings.Join(comps, ",") + `]}`
}

func libRawSPDX(purlSets ...[]string) string {
	var pkgs []string
	for i, set := range purlSets {
		var refs []string
		for _, p := range set {
			refs = append(refs, `{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"`+p+`"}`)
		}
		pkgs = append(pkgs, `{"SPDXID":"SPDXRef-LibRaw-`+string(rune('a'+i))+`","name":"LibRaw","versionInfo":"0.19.5-3.el8","externalRefs":[`+strings.Join(refs, ",")+`]}`)
	}
	return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[` + strings.Join(pkgs, ",") + `]}`
}

const (
	libRawX86    = "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=x86_64&distro=ol-8"
	libRawArm    = "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=aarch64&distro=ol-8"
	libRawArmX86 = "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=aarch64&arch=x86_64&distro=ol-8"
	libRawX86Arm = "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=x86_64&arch=aarch64&distro=ol-8"
	libRawX86X86 = "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=x86_64&arch=x86_64&distro=ol-8"
	libRawNoArch = "pkg:rpm/ol/LibRaw@0.19.5-3.el8?distro=ol-8"
	libRawArmArm = "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=aarch64&distro=ol-8&arch=aarch64"
)

func TestRun_PURLConflictingArchIsNotJudgedInEitherOrder_CycloneDX(t *testing.T) {
	db := purlConflictDB(t)
	for _, tc := range []struct {
		name     string
		purl     string
		code     int
		findings int
		skipped  int
	}{
		{"x86_64", libRawX86, 1, 2, 0},
		{"aarch64", libRawArm, 0, 0, 0},
		{"aarch64 then x86_64", libRawArmX86, 2, 0, 1},
		{"x86_64 then aarch64", libRawX86Arm, 2, 0, 1},
		{"x86_64 repeated", libRawX86X86, 1, 2, 0},
		{"aarch64 repeated", libRawArmArm, 0, 0, 0},
	} {
		r := purlConflictRun(t, db, "sbom.cdx.json", libRawCDX(tc.purl))
		if r.code != tc.code || len(r.doc.Findings) != tc.findings || len(r.doc.Skipped) != tc.skipped {
			t.Errorf("%s: exit=%d findings=%d skipped=%d; want %d, %d, %d\n%s", tc.name, r.code, len(r.doc.Findings), len(r.doc.Skipped), tc.code, tc.findings, tc.skipped, r.stderr)
			continue
		}
		if tc.skipped == 1 {
			if s := r.doc.Skipped[0]; !strings.Contains(s.Reason, "qualifier arch more than once") || r.doc.Summary.TargetIncomplete != 1 {
				t.Errorf("%s: skip %q, targetIncomplete %d; want the repeated-arch reason, 1", tc.name, s.Reason, r.doc.Summary.TargetIncomplete)
			}
		}
	}
	// A conflicting purl beside a sound component: only the conflicting one
	// is set aside, and the sound one is still judged.
	mixed := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` +
		`{"type":"operating-system","name":"ol","version":"8","properties":[{"name":"syft:distro:id","value":"ol"},{"name":"syft:distro:versionID","value":"8"}]},` +
		`{"type":"library","name":"LibRaw","version":"0.19.5-3.el8","purl":"` + libRawX86Arm + `"},` +
		`{"type":"library","name":"LibRaw","version":"0.19.5-3.el8","purl":"` + libRawX86 + `","properties":[{"name":"syft:location:0:path","value":"/other/var/lib/rpm"}]}]}`
	r := purlConflictRun(t, db, "sbom.cdx.json", mixed)
	if r.code != 2 || len(r.doc.Findings) != 2 || len(r.doc.Skipped) != 1 {
		t.Errorf("mixed: exit=%d findings=%d skipped=%d; want 2 (target gate), the sound x86_64 install's 2 findings, 1 skipped\n%s", r.code, len(r.doc.Findings), len(r.doc.Skipped), r.stderr)
	}
}

func TestRun_PURLConflictingArchIsNotJudgedInEitherOrder_SPDX(t *testing.T) {
	db := purlConflictDB(t)
	for _, tc := range []struct {
		name     string
		purls    []string
		code     int
		findings int
		skipped  int
		reason   string
	}{
		{"x86_64", []string{libRawX86}, 1, 2, 0, ""},
		{"aarch64", []string{libRawArm}, 0, 0, 0, ""},
		{"one purl, aarch64 then x86_64", []string{libRawArmX86}, 2, 0, 1, "qualifier arch more than once"},
		{"one purl, x86_64 then aarch64", []string{libRawX86Arm}, 2, 0, 1, "qualifier arch more than once"},
		{"two purls, aarch64 then x86_64", []string{libRawArm, libRawX86}, 2, 0, 1, "two architecture values, aarch64 and x86_64"},
		{"two purls, x86_64 then aarch64", []string{libRawX86, libRawArm}, 2, 0, 1, "two architecture values, aarch64 and x86_64"},
		{"two purls, the same arch", []string{libRawX86, libRawX86X86}, 1, 2, 0, ""},
		// The second purl agrees on its first arch but repeats it with
		// another: the package is set aside for that purl's own reason.
		{"two purls, the second repeats arch", []string{libRawX86, libRawX86Arm}, 2, 0, 1, "qualifier arch more than once"},
		// An arch-less purl first and an aarch64 one second: the package is
		// aarch64, so the x86_64-only ELSAs do not apply.
		{"two purls, only the second states aarch64", []string{libRawNoArch, libRawArm}, 0, 0, 0, ""},
	} {
		r := purlConflictRun(t, db, "sbom.spdx.json", libRawSPDX(tc.purls))
		if r.code != tc.code || len(r.doc.Findings) != tc.findings || len(r.doc.Skipped) != tc.skipped {
			t.Errorf("%s: exit=%d findings=%d skipped=%d; want %d, %d, %d\n%s", tc.name, r.code, len(r.doc.Findings), len(r.doc.Skipped), tc.code, tc.findings, tc.skipped, r.stderr)
			continue
		}
		if tc.reason != "" && !strings.Contains(r.doc.Skipped[0].Reason, tc.reason) {
			t.Errorf("%s: skip reason %q; want it to name %q", tc.name, r.doc.Skipped[0].Reason, tc.reason)
		}
	}
}
