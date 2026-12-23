package scancmd

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Trivy's SPDX documents state an OS package's source in sourceInfo and
// nowhere else ("built package from: glibc 2.36-9+deb12u4"; measured
// 2026-12-23 on Trivy 0.74.0 documents of eleven images, no purl of which
// has an upstream qualifier). Unread, libc6 was looked up as libc6 alone and
// counted evaluated: debian:12.4-slim had 370 findings from Trivy's
// CycloneDX and 40 from its SPDX.

// spdxOS is one SPDX package with a sourceInfo, "" for none.
func spdxOS(id, purl, sourceInfo string) string {
	info := ""
	if sourceInfo != "" {
		info = fmt.Sprintf(`"sourceInfo":%q,`, sourceInfo)
	}
	return fmt.Sprintf(`{"SPDXID":"SPDXRef-%s","name":%q,%s"externalRefs":[%s]}`, id, id, info, spdxRef(purl))
}

func spdxDoc(relationships string, packages ...string) string {
	return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[` + strings.Join(packages, ",") +
		`],"relationships":[` + relationships + `]}`
}

func TestRun_TrivySPDXIsJudgedThroughItsSourcePackage(t *testing.T) {
	// Trivy's own apk qualifier is a bare release (distro=3.18.2), which keys
	// nothing in a format with no operating-system component; the apk rows
	// name the distribution, so that the source is what they turn on.
	const (
		libssl3 = "pkg:deb/debian/libssl3@9.0-1?arch=amd64&distro=debian-12.4"
		apk     = "pkg:apk/alpine/libssl3@3.1.4-r2?arch=x86_64&distro=alpine-3.19.0"
		sslLibs = "pkg:rpm/rocky/openssl-libs@3.5.1-1.el9?arch=x86_64&distro=rocky-9.9&epoch=1"
		perlIO  = "pkg:rpm/rocky/perl-IO@1.38-423.el9?arch=x86_64&distro=rocky-9.9"
		perlLib = "pkg:rpm/rocky/perl-libs@5.26.3-423.el9?arch=x86_64&distro=rocky-9.9&epoch=4"
		azure   = "pkg:rpm/azurelinux/perl-Errno@1.37-506.azl3?arch=x86_64&distro=azurelinux-3.0&epoch=4"
		from    = "built package from: "
	)
	const (
		deb12, alp, rocky, azl = "Debian:12", "Alpine:v3.19", "Rocky Linux:9", "Azure Linux:3"
	)
	openssl := func(eco, fixed string) qaRec { return qaRec{"TSRC-1", eco, "openssl", fixed} }
	for _, tc := range []struct {
		label    string
		rec      qaRec
		doc      string
		findings []string
	}{
		// The binary's 9.0-1 is above both fixes: the stated version decides.
		{"deb, source below the fix", openssl(deb12, "3.0.13-1"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl 3.0.11-1~deb12u2")), []string{"libssl3"}},
		{"deb, source at the fix", openssl(deb12, "3.0.13-1"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl 3.0.13-1")), nil},
		{"deb, the source's epoch is its own: above", openssl(deb12, "4.0-1"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl 1:3.0.11-1")), nil},
		{"deb, the source's epoch is its own: below", openssl(deb12, "1:3.0.13-1"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl 1:3.0.11-1")), []string{"libssl3"}},
		// An apk is built at its origin's version, so the name alone is taken.
		{"apk, the name alone", openssl(alp, "3.1.4-r5"), spdxDoc("", spdxOS("libssl3", apk, from+"openssl 9.9.9-r0")), []string{"libssl3"}},
		{"rpm, source below the fix", openssl(rocky, "1:3.5.1-2.el9"), spdxDoc("", spdxOS("openssl-libs", sslLibs, from+"openssl 1:3.5.1-1.el9")), []string{"openssl-libs"}},
		{"rpm, source at the fix", openssl(rocky, "1:3.5.1-2.el9"), spdxDoc("", spdxOS("openssl-libs", sslLibs, from+"openssl 1:3.5.1-2.el9")), nil},
		// The epoch written is the binary's, as in CycloneDX.
		{"rpm, the epoch is placed: at the fix", qaRec{"TSRC-1", rocky, "perl", "4:5.26.3-423.el9"},
			spdxDoc("", spdxOS("perl-IO", perlIO, from+"perl 5.26.3-423.el9"), spdxOS("perl-libs", perlLib, from+"perl 4:5.26.3-423.el9")), nil},
		{"rpm, the epoch is placed: below the fix", qaRec{"TSRC-1", rocky, "perl", "4:5.26.3-424.el9"},
			spdxDoc("", spdxOS("perl-IO", perlIO, from+"perl 5.26.3-423.el9"), spdxOS("perl-libs", perlLib, from+"perl 4:5.26.3-423.el9")), []string{"perl-IO", "perl-libs"}},
		{"rpm, a feed whose fixes carry no epoch", qaRec{"TSRC-1", azl, "perl", "5.38.2-510.azl3"},
			spdxDoc("", spdxOS("perl-Errno", azure, from+"perl 4:5.38.0-506.azl3")), []string{"perl-Errno"}},
		// No source rpm's name: the name and version are read, not a name
		// cut at another hyphen.
		{"rpm, a version with no release", qaRec{"TSRC-1", rocky, "my-lib", "2.0-1"},
			spdxDoc("", spdxOS("gadget", "pkg:rpm/rocky/gadget@7.0-1.el9?arch=x86_64&distro=rocky-9.9", from+"my-lib 1.0")), []string{"gadget"}},

		// A source stated the way the reader already knew is kept.
		{"deb, the purl's upstream is kept", openssl(deb12, "3.0.13-1"), spdxDoc("", spdxOS("libssl3", libssl3+"&upstream=zlib", from+"openssl 3.0.11-1")), nil},
		{"apk, the purl's upstream is kept", openssl(alp, "3.1.4-r5"), spdxDoc("", spdxOS("libssl3", apk+"&upstream=zlib", from+"openssl 3.1.4-r2")), nil},
		{"rpm, the purl's upstream is kept", openssl(rocky, "1:3.5.1-2.el9"),
			spdxDoc("", spdxOS("openssl-libs", sslLibs+"&upstream=zlib-1.2.11-40.el9.src.rpm", from+"openssl 1:3.5.1-1.el9")), nil},
		{"rpm, the relationship's source is kept", openssl(rocky, "1:3.5.1-2.el9"),
			spdxDoc(`{"spdxElementId":"SPDXRef-zlib-src","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-openssl-libs"}`,
				spdxOS("openssl-libs", sslLibs, from+"openssl 1:3.5.1-1.el9"),
				spdxOS("zlib-src", "pkg:rpm/rocky/zlib@1.2.11-1.el9?arch=src", "")), nil},

		// Another package type states nothing by it.
		{"an npm package", qaRec{"TSRC-1", "npm", "openssl", "9.9.9"}, spdxDoc("", spdxOS("gadget", "pkg:npm/gadget@1.0.0", from+"openssl 1.0.0")), nil},
		{"an Arch package", qaRec{"TSRC-1", "Arch:rolling", "openssl", "9.9.9-1"},
			spdxDoc("", spdxOS("gadget", "pkg:alpm/arch/gadget@1.0.0-1?arch=x86_64&distro=arch-rolling", from+"openssl 1.0.0-1")), nil},

		// Any other wording is not read.
		{"no version", openssl(deb12, "99"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl")), nil},
		{"no version, the space", openssl(deb12, "99"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl ")), nil},
		{"words after it", openssl(deb12, "99"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl 3.0.11-1 (patched)")), nil},
		{"words before it", openssl(deb12, "99"), spdxDoc("", spdxOS("libssl3", libssl3, "a "+from+"openssl 3.0.11-1")), nil},
		{"a line after it", openssl(deb12, "99"), spdxDoc("", spdxOS("libssl3", libssl3, from+"openssl 3.0.11-1\nx")), nil},
		{"another sentence", openssl(deb12, "99"), spdxDoc("", spdxOS("libssl3", libssl3, "built from: openssl 3.0.11-1")), nil},
		{"another case", openssl(deb12, "99"), spdxDoc("", spdxOS("libssl3", libssl3, "Built package from: openssl 3.0.11-1")), nil},
	} {
		_, got, stderr := runSBOMJSON(t, qaDB(t, tc.rec), writeSBOM(t, "spdx", tc.doc))
		var names []string
		for _, f := range got.Findings {
			names = append(names, f.Package.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, tc.findings) || len(got.Skipped) != 0 || got.Summary.Evaluated == 0 {
			t.Errorf("%s: findings %v evaluated %d skipped %+v, want %v and none skipped\nstderr: %s",
				tc.label, names, got.Summary.Evaluated, got.Skipped, tc.findings, stderr)
		}
	}
}

// Two source rpms claiming one binary stay a contradiction: sourceInfo does
// not settle it.
func TestRun_TrivySPDXSourceInfoDoesNotSettleAContradiction(t *testing.T) {
	const bin = "pkg:rpm/rocky/openssl-libs@3.5.1-1.el9?arch=x86_64&distro=rocky-9.9"
	edge := func(src string) string {
		return `{"spdxElementId":"SPDXRef-` + src + `","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-openssl-libs"}`
	}
	doc := spdxDoc(edge("zlib")+","+edge("bzip2"),
		spdxOS("openssl-libs", bin, "built package from: openssl 3.5.1-1.el9"),
		spdxOS("zlib", "pkg:rpm/rocky/zlib@1.2.11-1.el9?arch=src", ""),
		spdxOS("bzip2", "pkg:rpm/rocky/bzip2@1.0.8-1.el9?arch=src", ""))
	_, got, stderr := runSBOMJSON(t, qaDB(t, qaRec{"TSRC-2", "Rocky Linux:9", "openssl", "9.9-1"}), writeSBOM(t, "spdx", doc))
	// The report's package names no source either: the document states two.
	if len(got.Findings) != 0 || len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0].Reason, "two source rpms") || got.Skipped[0].Package.Source != nil {
		t.Errorf("findings %d skipped %+v, want none and one naming the two source rpms\nstderr: %s", len(got.Findings), got.Skipped, stderr)
	}
}
