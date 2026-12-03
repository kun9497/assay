package vex

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Helper-level rows for the QA 2026-12-02 VEX matching fixes; each one's
// caller test, through scancmd.Run, is in internal/scancmd's
// vex_match_review_test.go. These hold the branches Run's fixtures do not
// reach.

// B2: an image product that is not the target contributes nothing -- its
// subcomponents neither match nor, through another image's statement,
// leak; a bare top-level product beside a matching image still applies.
func TestApply_OtherImagesSubcomponentsDoNotApply(t *testing.T) {
	f := osFinding("CVE-2031-7001", "pkg:apk/alpine/libssl3@3.1.4-r5?arch=x86_64&distro=alpine-3.19",
		"libssl3", "3.1.4-r5", "openssl", "3.1.4-r5")
	target := Target{Image: true, Digests: []string{"sha256:" + strings.Repeat("a", 64)}}
	imgA := Product{PURLAttr: "pkg:oci/alpine@sha256:" + strings.Repeat("a", 64),
		Subcomponents: []Product{{PURLAttr: "pkg:apk/alpine/busybox"}}}
	imgB := Product{PURLAttr: "pkg:oci/alpine@sha256:" + strings.Repeat("b", 64),
		Subcomponents: []Product{{PURLAttr: "pkg:apk/alpine/libssl3"}}}
	bare := Product{PURLAttr: "pkg:apk/alpine/libssl3"}
	for _, tt := range []struct {
		name  string
		prods []Product
		want  bool
	}{
		{"A then B", []Product{imgA, imgB}, false},
		{"B then A", []Product{imgB, imgA}, false},
		{"B alone: out of scope", []Product{imgB}, false},
		{"A with a bare top-level duplicate", []Product{imgA, imgB, bare}, true},
		{"A naming libssl3 itself", []Product{{PURLAttr: imgA.PURLAttr, Subcomponents: []Product{{PURLAttr: "pkg:apk/alpine/libssl3"}}}, imgB}, true},
	} {
		_, sup, st := doc1(tt.prods...).Apply([]matcher.Finding{f}, target, func(string) {})
		if got := len(sup) == 1; got != tt.want {
			t.Errorf("%s: suppressed = %v, want %v", tt.name, got, tt.want)
		}
		if st.OutOfScope != 0 && tt.name != "B alone: out of scope" {
			t.Errorf("%s: stats %+v, want the statement in scope", tt.name, st)
		}
	}
}

// B3: the source epoch is the resolved Source.Version's when that is the
// SRPM's version-release; on an epoch-less feed's key (whose source version
// carries no epoch by design) and where the resolver did not run, the
// binary's epoch is what remains.
func TestApply_RPMSourceEpochIsTheResolvedSources(t *testing.T) {
	const purl = "pkg:rpm/redhat/mod_ssl@2.4.62-1.el9?arch=x86_64&distro=rhel-9&epoch=1&upstream=httpd-2.4.62-1.el9.src.rpm"
	resolved := osFinding("CVE-2031-7001", purl, "mod_ssl", "1:2.4.62-1.el9", "httpd", "2.4.62-1.el9")
	resolved.Package.Upstream = "httpd-2.4.62-1.el9.src.rpm"
	resolvedEpoch2 := resolved
	resolvedEpoch2.Package.Source = &pkgmeta.SourcePackage{Name: "httpd", Version: "2:2.4.62-1.el9"}
	unresolved := resolved
	unresolved.Package.Source = &pkgmeta.SourcePackage{Name: "httpd", Version: "1:2.4.62-1.el9"} // the binary's EVR, not the SRPM's VR
	unresolved.Package.Source.Version = "1:2.4.63-9.el9"
	azure := resolved
	azure.Package.Ecosystem = "Azure Linux:3"
	for _, tt := range []struct {
		name  string
		f     matcher.Finding
		epoch string
		want  bool
	}{
		{"resolved 0, statement 0", resolved, "&epoch=0", true},
		{"resolved 0, statement without epoch", resolved, "", true},
		{"resolved 0, statement 1 (the binary's)", resolved, "&epoch=1", false},
		{"resolved 2, statement 2", resolvedEpoch2, "&epoch=2", true},
		{"resolved 2, statement 1", resolvedEpoch2, "&epoch=1", false},
		{"not resolved: the binary's epoch", unresolved, "&epoch=1", true},
		{"not resolved: not 0", unresolved, "&epoch=0", false},
		{"epoch-less feed: the binary's epoch", azure, "&epoch=1", true},
		{"epoch-less feed: not 0", azure, "&epoch=0", false},
	} {
		prod := "pkg:rpm/redhat/httpd@2.4.62-1.el9?arch=src" + tt.epoch
		_, sup, _ := doc1(Product{PURLAttr: prod}).Apply([]matcher.Finding{tt.f}, Target{}, func(string) {})
		if got := len(sup) == 1; got != tt.want {
			t.Errorf("%s: suppressed = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// C4: names compare by their registry's rule -- folded for PyPI (PEP 503),
// NuGet, Packagist and crates.io, exact for the case-sensitive ones.
func TestApply_PURLNameComparesByTheRegistrysRule(t *testing.T) {
	for _, tt := range []struct {
		name, doc, pkg string
		want           bool
	}{
		{"pypi case", "pkg:pypi/jinja2@2.11.2", "pkg:pypi/Jinja2@2.11.2", true},
		{"pypi separators", "pkg:pypi/zope-interface@5.0", "pkg:pypi/Zope.Interface@5.0", true},
		{"pypi underscore", "pkg:pypi/typing_extensions@4.0", "pkg:pypi/typing-extensions@4.0", true},
		{"pypi another package", "pkg:pypi/jinja@2.11.2", "pkg:pypi/Jinja2@2.11.2", false},
		{"nuget case", "pkg:nuget/newtonsoft.json@12.0.1", "pkg:nuget/Newtonsoft.Json@12.0.1", true},
		{"npm is case-sensitive", "pkg:npm/jsonstream@1.3.5", "pkg:npm/JSONStream@1.3.5", false},
		{"gem is case-sensitive", "pkg:gem/Rack@2.0.0", "pkg:gem/rack@2.0.0", false},
		{"maven is case-sensitive", "pkg:maven/org.example/Lib@1.0", "pkg:maven/org.example/lib@1.0", false},
		{"deb stays exact", "pkg:deb/debian/LibSSL3@3.0.11", "pkg:deb/debian/libssl3@3.0.11", false},
	} {
		sup, _, _ := applyOne(doc1(Product{PURLAttr: tt.doc}), finding("CVE-2031-7001", tt.pkg))
		if sup != tt.want {
			t.Errorf("%s: suppressed = %v, want %v", tt.name, sup, tt.want)
		}
	}
}

// C5: a version-less package purl stands for the inventory's version, spelled
// as the purl spells it; an rpm epoch the qualifier contradicts, or no
// version at all, leaves nothing for a versioned statement to match.
func TestApply_VersionlessPackagePURLReadsTheInventoryVersion(t *testing.T) {
	pkg := func(purl, version string) matcher.Finding {
		f := finding("CVE-2031-7001", purl)
		f.Package.Version = version
		return f
	}
	for _, tt := range []struct {
		name, doc string
		f         matcher.Finding
		want      bool
	}{
		{"pypi at the inventory version", "pkg:pypi/requests@2.20.0", pkg("pkg:pypi/requests", "2.20.0"), true},
		{"pypi at another version", "pkg:pypi/requests@2.19.0", pkg("pkg:pypi/requests", "2.20.0"), false},
		{"no version anywhere", "pkg:pypi/requests@2.20.0", pkg("pkg:pypi/requests", ""), false},
		{"the purl's own version wins", "pkg:pypi/requests@2.20.0", pkg("pkg:pypi/requests@2.19.0", "2.20.0"), false},
		{"rpm, epoch folded out", "pkg:rpm/redhat/mod_ssl@2.4.62-1.el9?epoch=1", pkg("pkg:rpm/redhat/mod_ssl?arch=x86_64&epoch=1", "1:2.4.62-1.el9"), true},
		{"rpm, no epoch", "pkg:rpm/redhat/zlib@1.2.11-40.el9", pkg("pkg:rpm/redhat/zlib?arch=x86_64", "1.2.11-40.el9"), true},
		{"rpm, an epoch the qualifier contradicts", "pkg:rpm/redhat/mod_ssl@2.4.62-1.el9", pkg("pkg:rpm/redhat/mod_ssl?arch=x86_64", "1:2.4.62-1.el9"), false},
		{"deb keeps its epoch in the version", "pkg:deb/debian/bsdutils@1:2.38.1-5", pkg("pkg:deb/debian/bsdutils?arch=amd64", "1:2.38.1-5"), true},
	} {
		sup, _, _ := applyOne(doc1(Product{PURLAttr: tt.doc}), tt.f)
		if sup != tt.want {
			t.Errorf("%s: suppressed = %v, want %v", tt.name, sup, tt.want)
		}
	}
}

// E10: the reason a suppression carries is the trimmed one that was judged,
// and a blank justification beside a real impact_statement does not stand in
// for it.
func TestApply_ReasonIsTrimmed(t *testing.T) {
	d := &Document{Statements: []Statement{{
		Vulnerability: Vulnerability{Name: "CVE-2031-7001"},
		Status:        "not_affected", Justification: "  ", ImpactStatement: "  the parser is never reached  ",
		Products: []Product{{PURLAttr: "pkg:pypi/requests@2.20.0"}},
	}}}
	sup, reason, w := applyOne(d, finding("CVE-2031-7001", "pkg:pypi/requests@2.20.0"))
	if !sup {
		t.Fatalf("not suppressed; warnings %v", w.msgs)
	}
	if !strings.Contains(reason, `"the parser is never reached"`) {
		t.Errorf("reason = %q, want the trimmed impact statement, quoted", reason)
	}
	for _, m := range w.msgs {
		if strings.Contains(m, "justification") {
			t.Errorf("warned %q: a blank justification is no justification", m)
		}
	}
}
