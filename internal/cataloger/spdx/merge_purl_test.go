package spdx

import (
	"strings"
	"testing"
)

// A2 (QA 2026-12-01): what any purl of one installed package states is
// kept, whichever purl the document lists first, and two different values
// leave the package unjudged with one reason. The source merge is held by
// scancmd's TestScan_SPDXSourceOnEitherPURLOfAPackage; this holds the rpm
// fields that caller cannot reach on a deb: the SRPM file name and the
// module stream.
func TestParse_PurlsOfOnePackageMergeTheirRPMEvidence(t *testing.T) {
	ref := func(p string) string {
		return `{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + p + `"}`
	}
	parse := func(refs ...string) (upstream, stream, unevaluable string) {
		t.Helper()
		doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-a","name":"nodejs","externalRefs":[` + strings.Join(refs, ",") + `]}]}`
		target, _, err := Parse(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		if len(target.Packages) != 1 {
			t.Fatalf("%d packages; want the two purls as one", len(target.Packages))
		}
		p := target.Packages[0]
		return p.Upstream, p.ModuleStream, p.Unevaluable
	}
	const base = "pkg:rpm/redhat/nodejs@16.19.1-1.el9?arch=x86_64&repository_id=rhel-9-for-x86_64-appstream-rpms"
	const up = "&upstream=nodejs-16.19.1-1.el9.src.rpm"
	const mod = "&rpmmod=nodejs:16:9000:abc"
	for _, refs := range [][]string{{ref(base), ref(base + up + mod)}, {ref(base + up + mod), ref(base)}} {
		if u, s, why := parse(refs...); u != "nodejs-16.19.1-1.el9.src.rpm" || s != "nodejs:16" || why != "" {
			t.Errorf("upstream %q stream %q unevaluable %q; want both kept from whichever purl states them", u, s, why)
		}
	}
	var reasons []string
	for _, refs := range [][]string{{ref(base + mod), ref(base + "&rpmmod=nodejs:18:9000:abc")}, {ref(base + "&rpmmod=nodejs:18:9000:abc"), ref(base + mod)}} {
		_, _, why := parse(refs...)
		reasons = append(reasons, why)
	}
	if reasons[0] == "" || reasons[0] != reasons[1] || !strings.Contains(reasons[0], "nodejs:16 and nodejs:18") {
		t.Errorf("two module streams: reasons %q; want one reason naming both", reasons)
	}
	var upReasons []string
	for _, refs := range [][]string{{ref(base + up), ref(base + "&upstream=nodejs-16.19.1-2.el9.src.rpm")}, {ref(base + "&upstream=nodejs-16.19.1-2.el9.src.rpm"), ref(base + up)}} {
		_, _, why := parse(refs...)
		upReasons = append(upReasons, why)
	}
	if upReasons[0] == "" || upReasons[0] != upReasons[1] {
		t.Errorf("two SRPM builds: reasons %q; want one reason, either order", upReasons)
	}
}
