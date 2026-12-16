package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// d198DB holds one critical record for a package named "pkg" under each of
// four distribution keys, one per package format, and one npm record. Every
// range is open below 9, so a package keyed to any of them is a finding:
// a wrong key is seen as a finding under the wrong distribution, and a
// refused one as no finding and one thing not evaluated.
func d198DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ecos := []string{"Alpine:v3.19", "Debian:12", "Red Hat:9", "Arch:rolling", "Oracle Linux:9"}
	for i, eco := range ecos {
		if err := w.Put(advisory.Advisory{ID: fmt.Sprintf("TEST-%d", i), Kind: advisory.KindVulnerability, Database: "TEST",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: eco, Name: "pkg",
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "9"}}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-d198-0000-0001", Kind: advisory.KindVulnerability, Database: "GHSA",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "lodash",
			Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "9.0.0"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: append(ecos, "npm")}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

type d198Doc struct {
	Findings []struct {
		Package struct{ Name, Ecosystem, PURL string } `json:"package"`
	} `json:"findings"`
	Skipped []struct {
		Package struct{ Name, PURL string } `json:"package"`
		Reason  string                      `json:"reason"`
		Cause   string                      `json:"cause"`
	} `json:"skipped"`
	Summary struct {
		Components       int `json:"components"`
		Evaluated        int `json:"evaluated"`
		NotEvaluated     int `json:"notEvaluated"`
		TargetIncomplete int `json:"targetIncomplete"`
	} `json:"summary"`
}

func d198Scan(t *testing.T, db, sbom string, opts Options) (d198Doc, int) {
	t.Helper()
	opts.Output = "json"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, sbom, opts, &out, &errOut)
	var doc d198Doc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	return doc, code
}

var d198OS = map[string][2]string{
	"apk": {"alpine", "3.19"}, "deb": {"debian", "12"}, "rpm": {"rhel", "9"}, "alpm": {"arch", "rolling"},
}
var d198Key = map[string]string{"apk": "Alpine:v3.19", "deb": "Debian:12", "rpm": "Red Hat:9", "alpm": "Arch:rolling"}
var d198Qualifier = map[string]string{"apk": "alpine-3.19", "deb": "debian-12", "rpm": "rhel-9", "alpm": "arch-rolling"}

// D198, the caller's test, over every pairing of the four package formats
// with the four kinds of distribution, each stated two ways: by an
// operating-system component, and by the purl's own distro qualifier with
// no such component. A package of the distribution's own format is keyed
// and judged. Any other is one thing not evaluated, with the reason, under
// both strict gates, where it had been keyed to the named release, compared
// with another format's comparer against another distribution's records and
// counted evaluated: a Debian libc6 with 20 findings had none and exit 0.
func TestRun_D198_APackageIsNotJudgedUnderAnotherFormatsDistribution(t *testing.T) {
	db := d198DB(t)
	high := severity.High
	formats := []string{"apk", "deb", "rpm", "alpm"}
	for _, purlType := range formats {
		for _, osFormat := range formats {
			for _, how := range []string{"os component", "qualifier"} {
				name := fmt.Sprintf("%s purl, %s release by %s", purlType, osFormat, how)
				var doc string
				if how == "os component" {
					o := d198OS[osFormat]
					doc = fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"type":"operating-system","name":%q,"version":%q},
 {"type":"library","name":"pkg","version":"1","purl":"pkg:%s/x/pkg@1"},
 {"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}`, o[0], o[1], purlType)
				} else {
					doc = fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"type":"library","name":"pkg","version":"1","purl":"pkg:%s/x/pkg@1?distro=%s"},
 {"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]}`, purlType, d198Qualifier[osFormat])
				}
				for _, format := range []string{"cdx", "spdx"} {
					sbom := writeSBOM(t, "cdx", doc)
					if format == "spdx" {
						if how == "os component" {
							continue // SPDX has no operating-system entity (D84)
						}
						sbom = writeSBOM(t, "spdx", fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"d","packages":[
 {"SPDXID":"SPDXRef-a","name":"pkg","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:%s/x/pkg@1?distro=%s"}]},
 {"SPDXID":"SPDXRef-b","name":"lodash","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/lodash@4.17.20"}]}]}`, purlType, d198Qualifier[osFormat]))
					}
					for _, opts := range []Options{{FailOn: &high, FailOnIncomplete: true}, {FailOn: &high, FailOnIncompleteTarget: true}, {FailOn: &high}} {
						got, code := d198Scan(t, db, sbom, opts)
						var found []string
						for _, f := range got.Findings {
							found = append(found, f.Package.Name+" "+f.Package.Ecosystem)
						}
						sort.Strings(found)
						if purlType == osFormat {
							want := []string{"lodash npm", "pkg " + d198Key[osFormat]}
							if code != 1 || strings.Join(found, ",") != strings.Join(want, ",") || got.Summary.NotEvaluated != 0 || len(got.Skipped) != 0 {
								t.Errorf("%s (%s): exit %d, findings %v, %d not evaluated; want 1 and %v", name, format, code, found, got.Summary.NotEvaluated, want)
							}
							continue
						}
						// The application package beside it is judged all the
						// same, and the gate's order holds (D11): 2 over 1
						// under a strict gate, 1 without one.
						wantCode := 2
						if !opts.FailOnIncomplete && !opts.FailOnIncompleteTarget {
							wantCode = 1
						}
						if code != wantCode || strings.Join(found, ",") != "lodash npm" {
							t.Errorf("%s (%s): exit %d, findings %v; want %d and lodash alone", name, format, code, found, wantCode)
						}
						if got.Summary.Components != 2 || got.Summary.Evaluated != 1 || got.Summary.NotEvaluated != 1 || got.Summary.TargetIncomplete != 1 {
							t.Errorf("%s (%s): summary %+v; want 2 components, 1 evaluated, 1 not evaluated, 1 target incomplete", name, format, got.Summary)
						}
						if len(got.Skipped) != 1 || got.Skipped[0].Package.Name != "pkg" || got.Skipped[0].Cause != "target" ||
							!strings.Contains(got.Skipped[0].Reason, "pkg is "+map[string]string{"deb": "a deb", "apk": "an apk", "rpm": "an rpm", "alpm": "an alpm"}[purlType]+" package") ||
							!strings.Contains(got.Skipped[0].Reason, "places it under "+d198Key[osFormat]+", whose advisories are written for "+osFormat+" packages") ||
							!strings.Contains(got.Skipped[0].Package.PURL, "pkg:"+purlType+"/x/pkg@1") {
							t.Errorf("%s (%s): skipped = %+v; want pkg, cause target, the format, the release and the purl", name, format, got.Skipped)
						}
						from := "the SBOM's operating-system declaration"
						if how == "qualifier" {
							from = "its own distro qualifier " + d198Qualifier[osFormat]
						}
						if len(got.Skipped) == 1 && !strings.Contains(got.Skipped[0].Reason, from) {
							t.Errorf("%s (%s): the reason does not say where the release came from (%s): %s", name, format, from, got.Skipped[0].Reason)
						}
					}
				}
			}
		}
	}
}

// What D198 leaves as it was. Red Hat's repository_id names a RHEL major for
// an rpm and for nothing else, so it cannot place a package under another
// format's distribution. An operating system of the same format but another
// vendor still decides the key (D83) where D202's relation lists the pair:
// Rocky's purl under a RHEL declaration is keyed Red Hat:9. A distro purl with nothing naming a release is unkeyed
// and reported as before, not as a conflict.
func TestRun_D198_WhatIsNotAConflict(t *testing.T) {
	db := d198DB(t)
	for name, tc := range map[string]struct {
		doc, format string
		eco         string // the finding's key, "" for none
		reason      string // a word the skip's reason must not carry
	}{
		"an rpm keyed by repository_id": {`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"d","packages":[
 {"SPDXID":"SPDXRef-a","name":"pkg","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:rpm/redhat/pkg@1?repository_id=rhel-9-for-x86_64-baseos-rpms"}]}]}`, "spdx", "Red Hat:9", ""},
		"another vendor of the same format under the OS": {`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"type":"operating-system","name":"rhel","version":"9"},
 {"type":"library","name":"pkg","version":"1","purl":"pkg:rpm/rocky/pkg@1?distro=rocky-9"}]}`, "cdx", "Red Hat:9", ""},
		"a distro purl with no release named": {`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"type":"library","name":"pkg","version":"1","purl":"pkg:deb/x/pkg@1"}]}`, "cdx", "", "contradict"},
	} {
		got, _ := d198Scan(t, db, writeSBOM(t, tc.format, tc.doc), Options{})
		if tc.eco != "" {
			if len(got.Findings) != 1 || got.Findings[0].Package.Ecosystem != tc.eco || len(got.Skipped) != 0 {
				t.Errorf("%s: findings %+v, skipped %+v; want one finding under %s", name, got.Findings, got.Skipped, tc.eco)
			}
			continue
		}
		if len(got.Findings) != 0 || len(got.Skipped) != 1 || strings.Contains(got.Skipped[0].Reason, tc.reason) {
			t.Errorf("%s: findings %+v, skipped %+v; want it reported unkeyed, and not as a contradiction", name, got.Findings, got.Skipped)
		}
	}
}

// D195 revised, the caller's test: two operating-system components are two
// systems, whatever release each declares. The CPU a package under one
// states is not the CPU of a package under the other. With the ecosystem
// key alone as the system, an aarch64 bash under a second Oracle Linux 9
// node made the first node's noarch package an aarch64 system's, and its
// x86_64-scoped record was skipped: 105 findings, then none, exit 0.
func TestRun_D195_TwoOperatingSystemNodesAreTwoSystems(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "ELSA-2026-0001", Kind: advisory.KindVulnerability, Database: "ELSA",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "Oracle Linux:9", Name: "kernel-doc", Arches: []string{"x86_64"},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:9-1.el9"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"oracle": {Ecosystems: []string{"Oracle Linux:9", "Debian:12"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	const doc = `pkg:rpm/oracle/kernel-doc@5.14.0-70.el9?arch=noarch&distro=ol-9`
	node := func(ref, os, ver string, purls ...string) string {
		var cs []string
		for i, p := range purls {
			cs = append(cs, fmt.Sprintf(`{"type":"library","name":"c%d","version":"1","purl":%q}`, i, p))
		}
		return fmt.Sprintf(`{"type":"operating-system","bom-ref":%q,"name":%q,"version":%q,"components":[%s]}`, ref, os, ver, strings.Join(cs, ","))
	}
	const bashArm = `pkg:rpm/oracle/bash@5.1.8-9.el9?arch=aarch64&distro=ol-9`
	const bashX86 = `pkg:rpm/oracle/bash@5.1.8-9.el9?arch=x86_64&distro=ol-9`
	const hello = `pkg:deb/debian/hello@2.10-3?arch=amd64&distro=debian-12`
	a, b, c := node("os-a", "ol", "9", doc), node("os-b", "ol", "9", bashArm), node("os-c", "debian", "12", hello)
	high := severity.High
	for name, tc := range map[string]struct {
		nodes []string
		want  int
	}{
		"alone":                          {[]string{a}, 1},
		"beside another Oracle 9 system": {[]string{a, b}, 1},
		"the other system first":         {[]string{b, a}, 1},
		"beside a Debian system":         {[]string{a, c}, 1},
		"all three":                      {[]string{a, b, c}, 1},
		"all three, reversed":            {[]string{c, b, a}, 1},
		// One system stating its CPU still scopes its own noarch package.
		"its own system is aarch64": {[]string{node("os-a", "ol", "9", doc, bashArm)}, 0},
		"its own system is x86_64":  {[]string{node("os-a", "ol", "9", doc, bashX86), b}, 1},
		// The same package listed under two systems is on neither for
		// certain, and takes no system's CPU.
		"listed under both systems": {[]string{node("os-a", "ol", "9", doc, bashArm), node("os-b", "ol", "9", doc, bashX86)}, 1},
	} {
		sbom := writeSBOM(t, "cdx", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`+strings.Join(tc.nodes, ",")+`]}`)
		got, code := d198Scan(t, path, sbom, Options{FailOn: &high, FailOnIncomplete: true})
		if len(got.Findings) != tc.want || code != tc.want {
			t.Errorf("%s: %d finding(s), exit %d; want %d and exit %d (skipped %+v)", name, len(got.Findings), code, tc.want, tc.want, got.Skipped)
		}
	}
}
