package scancmd

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// vendorDB holds one critical record for a package named "pkg" under each of
// these keys, every range open below 9, so the key a package was judged
// under is read off its one finding, and a refused package has none.
var vendorKeys = []string{
	"Alpine:v3.19", "Wolfi", "Chainguard", "Alpaquita:stream", "BellSoft Hardened Containers:stream",
	"Red Hat:9", "Oracle Linux:9", "Rocky Linux:9", "AlmaLinux:9", "Debian:12", "Ubuntu:22.04:LTS",
	"SLES:15.SP6", "openSUSE Leap:15.6", "CleanStart",
}

func vendorDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, eco := range vendorKeys {
		if err := w.Put(advisory.Advisory{ID: fmt.Sprintf("TEST-V%d", i), Kind: advisory.KindVulnerability, Database: "TEST",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: eco, Name: "pkg",
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "9"}}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-vend-0000-0001", Kind: advisory.KindVulnerability, Database: "GHSA",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "lodash",
			Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "9.0.0"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: append(append([]string{}, vendorKeys...), "npm")}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// D202, the caller's test. A distro
// package beside an operating-system declaration of its own format, whose
// own distro qualifier names another distribution assay keys: keyed to the
// declaration when the pair is in the stated relation, else one thing not
// evaluated with both named. Each case is run with the declaration before
// the package and after it, under both strict gates and none.
func TestRun_D202_AQualifierNamingAnotherDistribution(t *testing.T) {
	db := vendorDB(t)
	high := severity.High
	type tc struct {
		osID, osVersion string
		purl            string
		want            string // the key pkg is judged under; "" for not evaluated
		reason          []string
	}
	cases := map[string]tc{
		// Conflicts: the declaration's advisories are not stated to describe
		// the qualifier's builds.
		"a Wolfi package under Alpine": {"alpine", "3.19.1", "pkg:apk/wolfi/pkg@1?arch=x86_64&distro=wolfi-20230201", "",
			[]string{"its own distribution, Wolfi (its distro qualifier wolfi-20230201)", "places it under Alpine:v3.19", "Alpine's advisories are not known to describe Wolfi's builds"}},
		"an Ubuntu package under Debian": {"debian", "12", "pkg:deb/ubuntu/pkg@1?arch=amd64&distro=ubuntu-22.04", "",
			[]string{"Ubuntu:22.04:LTS (its distro qualifier ubuntu-22.04)", "places it under Debian:12", "Debian's advisories are not known to describe Ubuntu's builds"}},
		"an Alpine package under Wolfi": {"wolfi", "20230201", "pkg:apk/alpine/pkg@1?arch=x86_64&distro=alpine-3.19.1", "",
			[]string{"Alpine:v3.19", "places it under Wolfi"}},
		// The relation is directional: Chainguard's key holds Wolfi's
		// records, Wolfi's does not hold Chainguard's.
		"a Chainguard package under Wolfi": {"wolfi", "20230201", "pkg:apk/chainguard/pkg@1?arch=x86_64&distro=chainguard-20230214", "",
			[]string{"Chainguard", "places it under Wolfi"}},
		"an Alpaquita package under BellSoft Hardened Containers": {"bellsoft-hardened-containers", "stream", "pkg:apk/alpaquita/pkg@1?arch=x86_64&distro=alpaquita-stream", "",
			[]string{"Alpaquita:stream", "places it under BellSoft Hardened Containers:stream"}},
		"a Red Hat package under Oracle Linux": {"ol", "9.3", "pkg:rpm/redhat/pkg@1?arch=x86_64&distro=rhel-9.3", "",
			[]string{"Red Hat:9", "places it under Oracle Linux:9"}},
		// A codename names its release here as everywhere
		// (CanonicalDistroQualifier).
		"an Ubuntu codename under Debian": {"debian", "12", "pkg:deb/ubuntu/pkg@1?arch=amd64&distro=jammy", "",
			[]string{"Ubuntu:22.04:LTS (its distro qualifier jammy)", "places it under Debian:12"}},

		"a Red Hat package under Rocky": {"rocky", "9.3", "pkg:rpm/redhat/pkg@1?arch=x86_64&distro=rhel-9.3", "",
			[]string{"Red Hat:9", "places it under Rocky Linux:9"}},
		"an Alpine package under CleanStart": {"cleanstart", "3.20", "pkg:apk/alpine/pkg@1?arch=x86_64&distro=alpine-3.19.1", "",
			[]string{"Alpine:v3.19", "places it under CleanStart"}},

		// The relation's entries.
		"a Rocky package under RHEL":      {"rhel", "9.3", "pkg:rpm/rocky/pkg@1?arch=x86_64&distro=rocky-9.3", "Red Hat:9", nil},
		"an AlmaLinux package under RHEL": {"rhel", "9.3", "pkg:rpm/almalinux/pkg@1?arch=x86_64&distro=almalinux-9.3", "Red Hat:9", nil},
		"a Leap package under SLES":       {"sles", "15.6", "pkg:rpm/opensuse/pkg@1?arch=x86_64&distro=opensuse-leap-15.6", "SLES:15.SP6", nil},
		"a SLES package under Leap":       {"opensuse-leap", "15.6", "pkg:rpm/suse/pkg@1?arch=x86_64&distro=sles-15.6", "openSUSE Leap:15.6", nil},
		// D83's own case until 2026-12-16: the real Oracle Linux 9 set loses
		// 10.5% of its findings under Red Hat's advisories.
		"an Oracle package under RHEL": {"rhel", "9.8", "pkg:rpm/oracle/pkg@1?arch=x86_64&distro=ol-9.8", "",
			[]string{"Oracle Linux:9", "places it under Red Hat:9"}},
		"a Wolfi package under Chainguard": {"chainguard", "20230214", "pkg:apk/wolfi/pkg@1?arch=x86_64&distro=wolfi-20230201", "Chainguard", nil},
		"a BellSoft Hardened Containers package under Alpaquita": {"alpaquita", "stream",
			"pkg:apk/bellsoft-hardened-containers/pkg@1?arch=x86_64&distro=bellsoft-hardened-containers-stream", "Alpaquita:stream", nil},

		// Nothing explicit contradicts the declaration: D83 as before.
		"no qualifier":                       {"alpine", "3.19.1", "pkg:apk/wolfi/pkg@1?arch=x86_64", "Alpine:v3.19", nil},
		"a qualifier with no release":        {"alpine", "3.19.1", "pkg:apk/wolfi/pkg@1?arch=x86_64&distro=wolfi", "Alpine:v3.19", nil},
		"a release no key is built from":     {"wolfi", "20230201", "pkg:apk/alpine/pkg@1?arch=x86_64&distro=alpine-edge", "Wolfi", nil},
		"a distribution assay does not key":  {"rhel", "9.3", "pkg:rpm/centos/pkg@1?arch=x86_64&distro=centos-9", "Red Hat:9", nil},
		"another release of the same family": {"alpine", "3.19.1", "pkg:apk/alpine/pkg@1?arch=x86_64&distro=alpine-3.20.3", "Alpine:v3.19", nil},
		"Trivy's bare version qualifier":     {"alpine", "3.19.9", "pkg:apk/alpine/pkg@1?arch=x86_64&distro=3.19.9", "Alpine:v3.19", nil},
		"the namespace alone":                {"debian", "12", "pkg:deb/ubuntu/pkg@1?arch=amd64&distro=debian-12", "Debian:12", nil},
	}
	for name, c := range cases {
		osc := fmt.Sprintf(`{"type":"operating-system","name":%q,"version":%q}`, c.osID, c.osVersion)
		pkg := fmt.Sprintf(`{"type":"library","name":"pkg","version":"1","purl":%q}`, c.purl)
		app := `{"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}`
		for order, comps := range map[string]string{"declaration first": osc + "," + pkg + "," + app, "declaration last": pkg + "," + app + "," + osc} {
			sbom := writeSBOM(t, "cdx", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`+comps+`]}`)
			for _, opts := range []Options{{FailOn: &high, FailOnIncomplete: true}, {FailOn: &high, FailOnIncompleteTarget: true}, {FailOn: &high}} {
				got, code := d198Scan(t, db, sbom, opts)
				var found []string
				for _, f := range got.Findings {
					found = append(found, f.Package.Name+" "+f.Package.Ecosystem)
				}
				sort.Strings(found)
				label := fmt.Sprintf("%s, %s, %+v", name, order, opts)
				if c.want != "" {
					want := []string{"lodash npm", "pkg " + c.want}
					if code != 1 || strings.Join(found, ",") != strings.Join(want, ",") || got.Summary.NotEvaluated != 0 || len(got.Skipped) != 0 {
						t.Errorf("%s: exit %d, findings %v, skipped %+v; want 1 and %v", label, code, found, got.Skipped, want)
					}
					continue
				}
				wantCode := 2
				if !opts.FailOnIncomplete && !opts.FailOnIncompleteTarget {
					wantCode = 1
				}
				if code != wantCode || strings.Join(found, ",") != "lodash npm" {
					t.Errorf("%s: exit %d, findings %v; want %d and lodash alone", label, code, found, wantCode)
				}
				if got.Summary.Evaluated != 1 || got.Summary.NotEvaluated != 1 || got.Summary.TargetIncomplete != 1 {
					t.Errorf("%s: summary %+v; want 1 evaluated, 1 not evaluated, 1 target incomplete", label, got.Summary)
				}
				if len(got.Skipped) != 1 || got.Skipped[0].Package.Name != "pkg" || got.Skipped[0].Cause != "target" {
					t.Fatalf("%s: skipped %+v; want pkg alone, cause target", label, got.Skipped)
				}
				for _, r := range c.reason {
					if !strings.Contains(got.Skipped[0].Reason, r) {
						t.Errorf("%s: the reason %q does not say %q", label, got.Skipped[0].Reason, r)
					}
				}
			}
		}
	}
}

// D202. With no operating-system declaration the qualifier is the only
// statement and keys the package (D83/D84), in CycloneDX and SPDX alike:
// nothing contradicts it.
func TestRun_D202_NoDeclarationKeysByTheQualifier(t *testing.T) {
	db := vendorDB(t)
	high := severity.High
	for _, format := range []string{"cdx", "spdx"} {
		doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"type":"library","name":"pkg","version":"1","purl":"pkg:apk/alpine/pkg@1?arch=x86_64&distro=wolfi-20230201"}]}`
		if format == "spdx" {
			doc = `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"d","packages":[
 {"SPDXID":"SPDXRef-a","name":"pkg","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:apk/alpine/pkg@1?arch=x86_64&distro=wolfi-20230201"}]}]}`
		}
		got, code := d198Scan(t, db, writeSBOM(t, format, doc), Options{FailOn: &high, FailOnIncomplete: true})
		if code != 1 || len(got.Findings) != 1 || got.Findings[0].Package.Ecosystem != "Wolfi" || len(got.Skipped) != 0 {
			t.Errorf("%s: exit %d, findings %+v, skipped %+v; want one finding under Wolfi", format, code, got.Findings, got.Skipped)
		}
	}
}

// D202. A declaration whose release builds no key keys nothing, so there
// is no key for the qualifier to contradict: the package is reported as
// D168's uncovered release (cause coverage), as before, not as a vendor
// conflict.
func TestRun_D202_AnUnkeyedDeclarationIsNotContradicted(t *testing.T) {
	db := vendorDB(t)
	high := severity.High
	sbom := writeSBOM(t, "cdx", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"type":"operating-system","name":"alpine","version":"edge"},
 {"type":"library","name":"pkg","version":"1","purl":"pkg:apk/wolfi/pkg@1?arch=x86_64&distro=wolfi-20230201"}]}`)
	got, code := d198Scan(t, db, sbom, Options{FailOn: &high, FailOnIncomplete: true})
	if code != 2 || len(got.Findings) != 0 || len(got.Skipped) != 1 || got.Skipped[0].Cause != "coverage" ||
		strings.Contains(got.Skipped[0].Reason, "states its own distribution") {
		t.Errorf("exit %d, findings %+v, skipped %+v; want exit 2 and pkg skipped for coverage, not as a vendor conflict", code, got.Findings, got.Skipped)
	}
}
