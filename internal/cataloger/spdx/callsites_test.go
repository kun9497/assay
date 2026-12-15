package spdx

import (
	"strings"
	"testing"
)

// QA 2026-11-20: call sites whose helpers are tested and which nothing called
// under test.
func TestParse_PurlHelpersAreCalled(t *testing.T) {
	for _, tc := range []struct{ purl, name, version, eco string }{
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "org.apache.logging.log4j:log4j-core", "2.14.1", "Maven"},
		{"pkg:deb/debian/bsdutils@2.33.1-0.1?arch=amd64&distro=debian-10&epoch=1", "bsdutils", "1:2.33.1-0.1", "Debian:10"},
		{"pkg:deb/debian/bsdutils@2.33.1-0.1?ARCH=amd64&DISTRO=debian-10&Epoch=1", "bsdutils", "1:2.33.1-0.1", "Debian:10"},
	} {
		doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-a","name":"a","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + tc.purl + `"}]}]}`
		target, _, err := Parse(strings.NewReader(doc))
		if err != nil || len(target.Packages) != 1 {
			t.Errorf("%s: %d packages, %v", tc.purl, len(target.Packages), err)
			continue
		}
		if p := target.Packages[0]; p.Name != tc.name || p.Version != tc.version || p.Ecosystem != tc.eco {
			t.Errorf("%s: %s %s %s, want %s %s %s", tc.purl, p.Name, p.Version, p.Ecosystem, tc.name, tc.version, tc.eco)
		}
	}
}

// QA 2026-11-20. documentDescribes is SPDX JSON's shorthand for DESCRIBES: a
// root named that way is a container, not a package without a purl.
func TestParse_DocumentDescribesNamesTheRoot(t *testing.T) {
	doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","documentDescribes":["SPDXRef-root"],"packages":[
	 {"SPDXID":"SPDXRef-root","name":"img"},
	 {"SPDXID":"SPDXRef-a","name":"a","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/a@1.0.0"}]}]}`
	target, stats, err := Parse(strings.NewReader(doc))
	if err != nil || len(target.Packages) != 1 || stats.SkippedNoPURL != 0 || stats.Components != 1 {
		t.Errorf("%d packages, %+v, %v; want the root left out", len(target.Packages), stats, err)
	}
}

// D198, branch review. A purl refused for its format is keyed to nothing,
// and so is a purl of the same package that names no release: the reader
// folds the two, and the package stays refused whichever was written
// first (the cause, and the =target exit, had turned on the order).
func TestParse_D198_ARefusedPurlStaysRefusedWhenFolded(t *testing.T) {
	const refused = "pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=alpine-3.19"
	const bare = "pkg:deb/debian/libc6@2.36-9?arch=amd64"
	ref := func(purl string) string {
		return `{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + purl + `"}`
	}
	// A purl of another type for the same package folds too (an rpm purl
	// beside the deb one): the package shown is the refused deb.
	const other = "pkg:rpm/example/libc6@2.36-9"
	for _, order := range [][2]string{{refused, bare}, {bare, refused}, {refused, other}, {other, refused}} {
		doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-a","name":"libc6","externalRefs":[` + ref(order[0]) + `,` + ref(order[1]) + `]}]}`
		target, _, err := Parse(strings.NewReader(doc))
		if err != nil || len(target.Packages) != 1 {
			t.Fatalf("%s first: %d packages, %v", order[0], len(target.Packages), err)
		}
		if p := target.Packages[0]; p.Ecosystem != "" || !strings.Contains(p.OSConflict, "Alpine:v3.19") {
			t.Errorf("%s first: ecosystem %q, conflict %q; want no key and the refusal kept", order[0], p.Ecosystem, p.OSConflict)
		} else if p.PURL != refused || p.Type != "deb" {
			// The reason is about the refused purl, so that is the purl shown.
			t.Errorf("%s first: purl %q (%s), want the refused purl %q whichever was written first", order[0], p.PURL, p.Type, refused)
		}
	}
}
