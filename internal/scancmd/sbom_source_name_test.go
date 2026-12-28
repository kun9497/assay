package scancmd

import (
	"slices"
	"strings"
	"testing"
)

// Review of the 2026-12-28 cross-check fixes: a source stated in a form that
// names none, and an epoch one statement gives and another leaves out.

// A source rpm's file name is held to being a name in every field that gives
// one. Cut at its last two hyphens and used as it was, " openssl" was a
// source no advisory is filed under: the package was judged under its own
// name alone, counted evaluated, exit 0, 12 openssl findings gone.
func TestRun_ASourceRPMFileThatNamesNoPackageIsNotJudged(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:8", "openssl", "1:1.1.1k-9.el8"})
	const libs = "pkg:rpm/rocky/openssl-libs@1.1.1k-1.el8?distro=rocky-8&arch=x86_64&epoch=1"
	for _, tc := range []struct {
		name, qualifier, stated string
		judged                  bool
	}{
		{"sound", "openssl-1.1.1k-1.el8.src.rpm", "openssl-1.1.1k-1.el8.src.rpm", true},
		{"sound, nosrc", "openssl-1.1.1k-1.el8.nosrc.rpm", "openssl-1.1.1k-1.el8.nosrc.rpm", true},
		{"a leading blank", "%20openssl-1.1.1k-1.el8.src.rpm", " openssl-1.1.1k-1.el8.src.rpm", false},
		{"a leading tab", "%09openssl-1.1.1k-1.el8.src.rpm", `\topenssl-1.1.1k-1.el8.src.rpm`, false},
		{"a blank inside", "open%20ssl-1.1.1k-1.el8.src.rpm", "open ssl-1.1.1k-1.el8.src.rpm", false},
		{"a path", "x/openssl-1.1.1k-1.el8.src.rpm", "x/openssl-1.1.1k-1.el8.src.rpm", false},
		{"a path, nosrc", "x/openssl-1.1.1k-1.el8.nosrc.rpm", "x/openssl-1.1.1k-1.el8.nosrc.rpm", false},
		{"a trailing blank", "openssl-1.1.1k-1.el8.src.rpm%20", "openssl-1.1.1k-1.el8.src.rpm ", false},
		{"a blank in the release", "openssl-1.1.1k-%201.el8.src.rpm", "1.1.1k- 1.el8", false},
	} {
		docs := map[string]string{
			"cyclonedx": rpmDoc(t, "cyclonedx", libs+"&upstream="+tc.qualifier),
			"spdx":      rpmDoc(t, "spdx", libs+"&upstream="+tc.qualifier),
		}
		// A property's value is trimmed at its ends, so a blank there is none.
		if tc.judged || strings.Trim(tc.stated, ` \t`) == tc.stated {
			for _, prop := range []string{"cdx:rpm:sourceRpm", "syft:metadata:sourceRpm"} {
				value := strings.ReplaceAll(tc.qualifier, "%20", " ")
				docs[prop] = writeSBOM(t, "cyclonedx", obom(`{"type":"library","name":"openssl-libs","purl":"`+libs+`","properties":[{"name":"`+prop+`","value":"`+value+`"}]}`))
			}
		}
		for field, doc := range docs {
			v := qaScan(t, db, doc)
			if tc.judged {
				if v.exit != 1 || v.evaluated != 1 || !slices.Equal(v.findings, []string{"openssl-libs@1:1.1.1k-1.el8 ROCKY-X"}) {
					t.Errorf("%s, %s: exit %d evaluated %d findings %v reasons %q; want the openssl finding, exit 1", tc.name, field, v.exit, v.evaluated, v.findings, v.reasons)
				}
				continue
			}
			if v.exit != 2 || v.evaluated != 0 || len(v.findings) != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], `"`+tc.stated+`"`) {
				t.Errorf("%s, %s: exit %d evaluated %d findings %v reasons %q; want not evaluated for %q, exit 2", tc.name, field, v.exit, v.evaluated, v.findings, v.reasons, tc.stated)
			}
		}
	}
}

// Trivy states a source in its SPDX's sourceInfo and in its CycloneDX's
// SrcName: one that can be no package's name gets one verdict in both.
func TestRun_TrivysImpossibleSourceNameIsNotJudgedInEitherFormat(t *testing.T) {
	db := qaDB(t, qaRec{"DEBIAN-X", "Debian:12", "openssl", "3.0.13-1"}, qaRec{"ALPINE-X", "Alpine:v3.19", "openssl", "3.0.13-r1"},
		qaRec{"ROCKY-X", "Rocky Linux:8", "openssl", "3.0.13-1"})
	for _, purl := range []string{
		"pkg:deb/debian/libssl3@3.0.9-1?arch=amd64&distro=debian-12",
		"pkg:apk/alpine/libssl3@3.0.9-r1?arch=x86_64&distro=alpine-3.19.0",
		"pkg:rpm/rocky/libssl3@3.0.9-1?arch=x86_64&distro=rocky-8",
	} {
		for source, judged := range map[string]bool{"openssl": true, "open/ssl": false, "(openssl)": false} {
			for format, doc := range map[string]string{
				"spdx": spdxDoc("", spdxOS("libssl3", purl, "built package from: "+source+" 3.0.9-1")),
				"cyclonedx": obom(`{"type":"library","name":"libssl3","purl":"` + purl + `","properties":[{"name":"aquasecurity:trivy:SrcName","value":"` + source +
					`"},{"name":"aquasecurity:trivy:SrcVersion","value":"3.0.9"},{"name":"aquasecurity:trivy:SrcRelease","value":"1"}]}`),
			} {
				v := qaScan(t, db, writeSBOM(t, format, doc))
				if judged && (v.exit != 1 || v.evaluated != 1 || len(v.findings) != 1) {
					t.Errorf("%s, %s, %s: exit %d evaluated %d findings %v reasons %q; want the openssl finding", purl, source, format, v.exit, v.evaluated, v.findings, v.reasons)
				}
				if !judged && (v.exit != 2 || v.evaluated != 0 || len(v.findings) != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], `"`+source+`"`)) {
					t.Errorf("%s, %s, %s: exit %d evaluated %d findings %v reasons %q; want not evaluated for its source, exit 2", purl, source, format, v.exit, v.evaluated, v.findings, v.reasons)
				}
			}
		}
	}
}

// The epoch the arch=src package of an edge states is the source's, whether
// or not the purl names the same source rpm: with the qualifier added,
// mod_ssl's own epoch 1 was read as httpd's and hid every httpd fix (11
// findings became 1, evaluated, nothing said).
func TestRun_SPDXTheEdgesEpochHoldsBesideTheQualifier(t *testing.T) {
	const (
		up    = "&upstream=httpd-2.4.57-5.el9.src.rpm"
		q     = "?distro=rocky-9&arch=x86_64"
		ssl   = "pkg:rpm/rocky/mod_ssl@2.4.57-5.el9" + q + "&epoch=1"
		tools = "pkg:rpm/rocky/httpd-tools@2.4.57-5.el9" + q + up + "&epoch=1"
		httpd = "pkg:rpm/rocky/httpd@2.4.57-5.el9" + q + up
		src   = "pkg:rpm/rocky/httpd@2.4.57-5.el9?arch=src"
	)
	scan := func(fixed, sslPURL, source string, others ...string) qaVerdict {
		t.Helper()
		pkgs := []string{spdxOS("bin", sslPURL, ""), spdxOS("src", source, "")}
		for i, o := range others {
			pkgs = append(pkgs, spdxOS([]string{"x", "y", "z"}[i], o, ""))
		}
		return qaScan(t, qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:9", "httpd", fixed}), writeSBOM(t, "spdx",
			spdxDoc(`{"spdxElementId":"SPDXRef-src","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-bin"}`, pkgs...)))
	}
	ofSSL := func(v qaVerdict) bool {
		return slices.ContainsFunc(v.findings, func(f string) bool { return strings.HasPrefix(f, "mod_ssl@") })
	}
	for _, tc := range []struct {
		name, fixed, source string
		others              []string
		found, refused      bool
	}{
		{"an explicit 0", "2.4.57-9.el9", src + "&epoch=0", nil, true, false},
		{"00 is 0", "2.4.57-9.el9", src + "&epoch=00", nil, true, false},
		{"2, below a fix at 2", "2:2.4.57-9.el9", src + "&epoch=2", nil, true, false},
		{"2, above a fix at 1", "1:2.4.57-9.el9", src + "&epoch=2", nil, false, false},
		{"it outranks the siblings' vote", "2.4.57-9.el9", src + "&epoch=0", []string{tools}, true, false},
		{"the main package agrees", "2.4.57-9.el9", src + "&epoch=0", []string{httpd}, true, false},
		{"the main package differs", "2.4.57-9.el9", src + "&epoch=2", []string{httpd + "&epoch=1"}, false, true},
		// A main package that writes no epoch states none (policy A): read
		// as epoch 0 it "contradicted" the edge, and the subpackage was not
		// evaluated where it had been (review of the repair, 2026-12-28).
		{"the main package omits its epoch", "1:2.4.57-9.el9", src + "&epoch=1", []string{httpd}, true, false},
		{"an unjudged main package differs", "2.4.57-9.el9", src + "&epoch=2", []string{httpd + "&arch=aarch64"}, false, true},
	} {
		v := scan(tc.fixed, ssl+up, tc.source, tc.others...)
		refused := slices.ContainsFunc(v.reasons, func(r string) bool { return strings.Contains(r, "the source of mod_ssl") })
		if ofSSL(v) != tc.found || refused != tc.refused {
			t.Errorf("%s: exit %d findings %v reasons %q; want mod_ssl found %v, refused %v", tc.name, v.exit, v.findings, v.reasons, tc.found, tc.refused)
		}
		// The qualifier adds nothing the edge did not say.
		if len(tc.others) == 0 {
			if alone := scan(tc.fixed, ssl, tc.source); alone.exit != v.exit || !slices.Equal(alone.findings, v.findings) {
				t.Errorf("%s: exit %d findings %v with the qualifier, %d %v without", tc.name, v.exit, v.findings, alone.exit, alone.findings)
			}
		}
	}
	// A feed that writes no epoch is compared without one, stated or not.
	az := qaDB(t, qaRec{"AZL-X", "Azure Linux:3", "perl", "5.38.2-509.azl3"})
	v := qaScan(t, az, writeSBOM(t, "spdx", spdxDoc(`{"spdxElementId":"SPDXRef-src","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-bin"}`,
		spdxOS("bin", "pkg:rpm/azurelinux/perl-Errno@1.37-507.azl3?arch=x86_64&distro=azurelinux-3.0&upstream=perl-5.38.2-507.azl3.src.rpm", ""),
		spdxOS("src", "pkg:rpm/azurelinux/perl@5.38.2-507.azl3?arch=src&epoch=4", ""))))
	if v.exit != 1 || len(v.findings) != 1 {
		t.Errorf("Azure Linux: exit %d findings %v reasons %q; want the perl finding", v.exit, v.findings, v.reasons)
	}
}
