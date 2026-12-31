package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
)

// Crosscheck of main 216a3788 (2026-12-28), items 1, 2 and 8 and policies A
// and B: what a document's own statements about one package may decide. Every
// test drives Run and asserts the verdict.

// highScan is one scan under --fail-on high alone, the gate an
// incompleteness does not move.
func highScan(t *testing.T, db, target string) (int, report.Document) {
	t.Helper()
	high := severity.High
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, target, Options{Output: "json", FailOn: &high, IgnoreFile: IgnoreNone}, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, errOut.String())
	}
	return code, doc
}

// rpmDoc is a document of rpm purls in either format, in the order given.
func rpmDoc(t *testing.T, format string, purls ...string) string {
	t.Helper()
	var rows []string
	for i, p := range purls {
		name, _, _ := strings.Cut(strings.TrimPrefix(p, "pkg:rpm/rocky/"), "@")
		if format == "spdx" {
			rows = append(rows, fmt.Sprintf(`{"SPDXID":"SPDXRef-%d","name":%q,"externalRefs":[%s]}`, i, name, spdxRef(p)))
		} else {
			rows = append(rows, fmt.Sprintf(`{"type":"library","name":%q,"purl":%q}`, name, p))
		}
	}
	body := strings.Join(rows, ",")
	if format == "spdx" {
		return writeSBOM(t, format, `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[`+body+`]}`)
	}
	return writeSBOM(t, format, `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+body+`]}`)
}

// Item 1. A main package whose own listing is not evaluated says nothing its
// subpackage may be judged on: openssl listed with epoch=2&epoch=1 lent its
// first value to openssl-libs, whose source then sorted above every fix.
func TestRun_ANotEvaluatedRPMLendsNoEpoch(t *testing.T) {
	db := qaDB(t, qaRec{"RLSA-2031:0101", "Rocky Linux:8", "openssl", "1:1.1.1k-9.el8"})
	const (
		q    = "?distro=rocky-8&arch=x86_64&upstream=openssl-1.1.1k-1.el8.src.rpm"
		libs = "pkg:rpm/rocky/openssl-libs@1.1.1k-1.el8" + q + "&epoch=1"
		main = "pkg:rpm/rocky/openssl@1.1.1k-1.el8" + q
	)
	for _, tc := range []struct{ name, main string }{
		{"epoch 1 then 2", main + "&epoch=1&epoch=2"},
		{"epoch 2 then 1", main + "&epoch=2&epoch=1"},
		{"version against qualifier", "pkg:rpm/rocky/openssl@2:1.1.1k-1.el8" + q + "&epoch=1"},
		{"contradictory about something else", main + "&epoch=1&arch=aarch64"},
		{"an epoch spelled another way", main + "&epoch=01&arch=aarch64"},
	} {
		for _, format := range []string{"cyclonedx", "spdx"} {
			for order, purls := range [][]string{{libs, tc.main}, {tc.main, libs}} {
				sbom := rpmDoc(t, format, purls...)
				v := qaScan(t, db, sbom)
				if want := []string{"openssl-libs@1:1.1.1k-1.el8 RLSA-2031:0101"}; !slices.Equal(v.findings, want) || v.exit != 2 || v.targetIncomplete != 1 {
					t.Errorf("%s, %s, order %d: exit %d findings %v incomplete %d reasons %v; want %v, one not evaluated, exit 2",
						tc.name, format, order, v.exit, v.findings, v.targetIncomplete, v.reasons, want)
				}
				if code, _ := highScan(t, db, sbom); code != 1 {
					t.Errorf("%s, %s, order %d: --fail-on high alone exits %d, want 1", tc.name, format, order, code)
				}
			}
		}
	}
	// Control: a sound main package still supplies the epoch its subpackage's
	// source has, whatever the subpackage's own is.
	perl := qaDB(t, qaRec{"RLSA-2031:0102", "Rocky Linux:8", "perl", "4:5.26.3-9.el8"})
	const pq = "?distro=rocky-8&arch=x86_64&upstream=perl-5.26.3-9.el8.src.rpm"
	if v := qaScan(t, perl, rpmDoc(t, "cyclonedx", "pkg:rpm/rocky/perl-IO@1.38-9.el8"+pq, "pkg:rpm/rocky/perl@5.26.3-9.el8"+pq+"&epoch=4")); v.exit != 0 || len(v.findings) != 0 || v.evaluated != 2 {
		t.Errorf("sound main package: exit %d findings %v evaluated %d; want clean, 2 evaluated", v.exit, v.findings, v.evaluated)
	}
}

// One epoch spelled "1" and "01" by two siblings is counted once: split, two
// siblings at epoch 1 tied one another and lost to two at 0.
func TestRun_SiblingEpochSpellingsAreOneEpoch(t *testing.T) {
	db := qaDB(t, qaRec{"RLSA-2031:0103", "Rocky Linux:8", "gadget", "1:1.0-1.el8"})
	const q = "?distro=rocky-8&arch=x86_64&upstream=gadget-1.0-1.el8.src.rpm"
	v := qaScan(t, db, rpmDoc(t, "cyclonedx",
		"pkg:rpm/rocky/gadget-a@1.0-1.el8"+q+"&epoch=1", "pkg:rpm/rocky/gadget-b@1.0-1.el8"+q+"&epoch=01", "pkg:rpm/rocky/gadget-e@1.0-1.el8"+q+"&epoch=1",
		"pkg:rpm/rocky/gadget-c@1.0-1.el8"+q, "pkg:rpm/rocky/gadget-d@1.0-1.el8"+q))
	if v.exit != 0 || len(v.findings) != 0 || v.evaluated != 5 {
		t.Errorf("exit %d findings %v evaluated %d; want epoch 1 for all five, clean", v.exit, v.findings, v.evaluated)
	}
}

// Item 2. dpkg's Source field and cdxgen's copy of it are one grammar:
// blanks and tabs separate the name from the version, and a field that is
// neither form leaves the package not evaluated, in an image and in an SBOM.
func TestRun_DebianSourceFieldIsReadAlikeInImageAndSBOM(t *testing.T) {
	// The binary is a rebuild past the fix; the source version is below it.
	db := qaDB(t, qaRec{"DEBIAN-2031-0201", "Debian:12", "openssl", "3.0.13-1"})
	const (
		found   = "libssl3@3.0.13-1+b1 DEBIAN-2031-0201"
		version = "3.0.13-1+b1"
	)
	for _, tc := range []struct {
		name, field string
		findings    []string
		damaged     bool
	}{
		{"a blank", "openssl (3.0.11-1)", []string{found}, false},
		{"a tab", "openssl\t(3.0.11-1)", []string{found}, false},
		{"blanks and tabs", "openssl \t  (3.0.11-1)", []string{found}, false},
		{"padding inside", "openssl (\t3.0.11-1 )", []string{found}, false},
		{"at the fix", "openssl\t(3.0.13-1)", nil, false},
		{"a bare name", "openssl", nil, false}, // the binary's own version
		{"an open parenthesis", "openssl (", nil, true},
		{"a parenthesis never closed", "openssl (3.0.11-1", nil, true},
		{"nothing in the parentheses", "openssl ()", nil, true},
		{"no separator", "openssl(3.0.11-1)", nil, true},
		{"no parentheses", "openssl 3.0.11-1", nil, true},
		{"a slash for a separator", "openssl/3.0.11-1", nil, true},
		{"two versions", "openssl (3.0.11-1) (3.0.12-1)", nil, true},
		{"no name", "(3.0.11-1)", nil, true},
		{"another space", "openssl\u00a0(3.0.11-1)", nil, true},
		{"a version that is none", "openssl (abc)", nil, true},
		{"a character no version has", "openssl (3.0.11_1)", nil, true},
	} {
		field, _ := json.Marshal(tc.field)
		targets := map[string]string{
			"image": p4Archive(t, p4Tar(t, p4Entry{name: osReleasePath, body: osReleaseDebian12},
				p4Entry{name: dpkgDBPath, body: "Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nVersion: " + version + "\nSource: " + tc.field + "\n\n"})),
			"cyclonedx": writeSBOM(t, "cyclonedx", obom(`{"type":"library","name":"libssl3","purl":"pkg:deb/debian/libssl3@3.0.13-1%2Bb1?arch=amd64&distro=debian-12","properties":[{"name":"cdx:deb:source","value":`+string(field)+`}]}`)),
		}
		for kind, target := range targets {
			v := qaScan(t, db, target)
			if tc.damaged {
				if v.exit != 2 || v.evaluated != 0 || len(v.findings) != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], "source package") {
					t.Errorf("%s, %s: exit %d evaluated %d findings %v reasons %q; want not evaluated for its source field, exit 2", tc.name, kind, v.exit, v.evaluated, v.findings, v.reasons)
				}
				continue
			}
			wantExit := 0
			if len(tc.findings) > 0 {
				wantExit = 1
			}
			if v.exit != wantExit || v.evaluated != 1 || !slices.Equal(v.findings, tc.findings) {
				t.Errorf("%s, %s: exit %d evaluated %d findings %v reasons %q; want %d, 1, %v", tc.name, kind, v.exit, v.evaluated, v.findings, v.reasons, wantExit, tc.findings)
			}
		}
	}
}

// propCase is one property that decides a verdict, with two values that
// contradict each other.
type propCase struct {
	name, purl, prop string
	x, same, y       string // same is x spelled another way
	wantX            string // the one advisory x reaches; y reaches none
	hidden           bool   // with no value at all the package is judged, and x's finding is gone
}

// Item 8. Every repeated property a verdict turns on: order never chooses,
// a blank states nothing, an equal value repeated is one statement, and two
// that differ leave the package not evaluated.
func TestRun_RepeatedPropertiesAreNotChosenByOrder(t *testing.T) {
	db := qaDB(t,
		qaRec{"ALPINE-X", "Alpine:v3.19", "openssl", "3.1.8-r0"},
		qaRec{"DEBIAN-X", "Debian:12", "openssl", "1:3.0.13-1"},
		qaRec{"ROCKY-X", "Rocky Linux:8", "openssl", "1:1.1.1k-9.el8"})
	const (
		apk = "pkg:apk/alpine/libssl3@3.1.4-r0?distro=alpine-3.19&arch=x86_64"
		deb = "pkg:deb/debian/libssl3@1:3.0.13-1%2Bb1?distro=debian-12&arch=amd64"
		rpm = "pkg:rpm/rocky/openssl-libs@1.1.1k-1.el8?distro=rocky-8&arch=x86_64&epoch=1"
	)
	for _, tc := range []propCase{
		{"syft origin", apk, "syft:metadata:originPackage", "openssl", " openssl ", "libssl3", "ALPINE-X", true},
		{"trivy apk source", apk, "aquasecurity:trivy:SrcName", "openssl", "openssl\t", "libssl3", "ALPINE-X", true},
		{"syft source version", deb + "&upstream=openssl", "syft:metadata:sourceVersion", "1:3.0.9-1", "01:3.0.9-1", "1:3.0.13-1", "DEBIAN-X", true},
		{"syft source", deb + "&x=y", "syft:metadata:source", "openssl-old", "openssl-old", "openssl", "", false},
		{"cdxgen deb source", deb, "cdx:deb:source", "openssl (1:3.0.9-1)", "openssl\t(01:3.0.9-1)", "openssl (1:3.0.13-1)", "DEBIAN-X", true},
		{"cdxgen deb source, bare", deb, "cdx:deb:source", "openssl (1:3.0.9-1)", "openssl (1:3.0.9-1) ", "openssl", "DEBIAN-X", true},
		{"cdxgen source rpm", rpm, "cdx:rpm:sourceRpm", "openssl-1.1.1k-1.el8.src.rpm", "openssl-1.1.1k-1.el8.nosrc.rpm", "openssl-libs-1.1.1k-1.el8.src.rpm", "ROCKY-X", true},
		{"syft source rpm", rpm, "syft:metadata:sourceRpm", "openssl-1.1.1k-1.el8.src.rpm", "openssl-1.1.1k-1.el8.src.rpm ", "openssl-libs-1.1.1k-1.el8.src.rpm", "ROCKY-X", true},
	} {
		scan := func(values ...string) qaVerdict {
			var props []string
			for _, v := range values {
				props = append(props, tc.prop, v)
			}
			return qaScan(t, db, writeSBOM(t, "cyclonedx", obom(obomPkg(tc.purl, props...))))
		}
		ids := func(v qaVerdict) string {
			var out []string
			for _, f := range v.findings {
				out = append(out, f[strings.LastIndexByte(f, ' ')+1:])
			}
			return strings.Join(out, ",")
		}
		for _, values := range [][]string{{tc.x}, {tc.x, tc.x}, {tc.x, tc.same}, {tc.same, tc.x}, {"", tc.x}, {tc.x, ""}, {" \t", tc.x}, {tc.x, " "}} {
			if v := scan(values...); ids(v) != tc.wantX || v.evaluated != 1 || v.targetIncomplete != 0 {
				t.Errorf("%s %q: exit %d findings %v evaluated %d reasons %q; want %q", tc.name, values, v.exit, v.findings, v.evaluated, v.reasons, tc.wantX)
			}
		}
		if v := scan("", " "); tc.hidden && (v.exit != 0 || v.evaluated != 1) {
			t.Errorf("%s, blanks alone: exit %d evaluated %d reasons %q; want what no property gives, judged", tc.name, v.exit, v.evaluated, v.reasons)
		}
		var reasons []string
		for _, values := range [][]string{{tc.x, tc.y}, {tc.y, tc.x}, {"", tc.y, tc.x}, {tc.x, tc.x, tc.y}} {
			v := scan(values...)
			if v.exit != 2 || v.evaluated != 0 || len(v.findings) != 0 || len(v.reasons) != 1 {
				t.Errorf("%s %q: exit %d findings %v evaluated %d reasons %q; want not evaluated, exit 2", tc.name, values, v.exit, v.findings, v.evaluated, v.reasons)
				continue
			}
			reasons = append(reasons, v.reasons[0])
		}
		if len(slices.Compact(reasons)) != 1 || !strings.Contains(reasons[0], tc.prop) {
			t.Errorf("%s: reasons %q; want one reason, whatever the order, naming %s", tc.name, reasons, tc.prop)
		}
	}
}

// Item 8, the module label: a stream decides which advisories apply.
func TestRun_RepeatedModuleLabelsAreNotChosenByOrder(t *testing.T) {
	db := moduleStreamDB(t)
	const (
		purl = "pkg:rpm/redhat/gadget@1.0-1.module%2Bel8.10.0%2B1%2Baa?arch=x86_64&distro=rhel-8.10"
		a    = "gadget:18:8100020250506132245:489197e6"
		b    = "gadget:20:8100020250506132245:489197e6"
		prop = "syft:metadata:modularityLabel"
	)
	for _, tc := range []struct {
		values   []string
		advisory string
	}{
		{[]string{a}, "RHSA-STREAM-A"}, {[]string{a, a}, "RHSA-STREAM-A"}, {[]string{"", a}, "RHSA-STREAM-A"}, {[]string{a, ""}, "RHSA-STREAM-A"},
		{[]string{" ", b}, "RHSA-STREAM-B"}, {[]string{b, "\t"}, "RHSA-STREAM-B"}, {[]string{b, " " + b}, "RHSA-STREAM-B"},
		{[]string{a, b}, ""}, {[]string{b, a}, ""},
	} {
		var props []string
		for _, v := range tc.values {
			props = append(props, prop, v)
		}
		v := qaScan(t, db, writeSBOM(t, "cyclonedx", obom(obomPkg(purl, props...))))
		if tc.advisory != "" {
			if len(v.findings) != 1 || !strings.HasSuffix(v.findings[0], tc.advisory) {
				t.Errorf("%q: findings %v reasons %q, want %s", tc.values, v.findings, v.reasons, tc.advisory)
			}
			continue
		}
		if v.exit != 2 || len(v.findings) != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], a+" and "+b) {
			t.Errorf("%q: exit %d findings %v reasons %q, want not evaluated and both labels named", tc.values, v.exit, v.findings, v.reasons)
		}
	}
}

// Policy A. A purl's upstream qualifier and a separate statement of the
// source that names another one leave the package not evaluated; one that is
// silent, or says less, or says the same another way, does not.
func TestRun_TwoFieldsNamingTwoSourcesAreNotJudged(t *testing.T) {
	db := qaDB(t,
		qaRec{"ALPINE-X", "Alpine:v3.19", "openssl", "3.1.8-r0"},
		qaRec{"DEBIAN-X", "Debian:12", "openssl", "3.0.13-1"},
		qaRec{"ROCKY-X", "Rocky Linux:8", "openssl", "1:1.1.1k-9.el8"})
	const (
		apk = "pkg:apk/alpine/libssl3@3.1.4-r0?distro=alpine-3.19&arch=x86_64&upstream="
		deb = "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12&arch=amd64&upstream="
		rpm = "pkg:rpm/rocky/openssl-libs@1.1.1k-1.el8?distro=rocky-8&arch=x86_64&epoch=1&upstream="
		syV = "syft:metadata:sourceVersion"
		tvN = "aquasecurity:trivy:SrcName"
		tvV = "aquasecurity:trivy:SrcVersion"
		tvR = "aquasecurity:trivy:SrcRelease"
		tvE = "aquasecurity:trivy:SrcEpoch"
	)
	for _, tc := range []struct {
		name, purl string
		props      []string
		judged     bool
	}{
		{"deb: another name", deb + "wrong", []string{"cdx:deb:source", "openssl (3.0.9-1)"}, false},
		{"deb: another version", deb + "openssl%40300.0.1", []string{"cdx:deb:source", "openssl (3.0.9-1)"}, false},
		{"deb: syft's version differs from the purl's", deb + "openssl%403.0.9-1", []string{syV, "300.0.1"}, false},
		{"deb: Trivy names another", deb + "openssl", []string{tvN, "wrong"}, false},
		{"deb: Trivy against cdxgen", "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12&arch=amd64", []string{tvN, "wrong", "cdx:deb:source", "openssl"}, false},
		{"deb: a purl version that is none", deb + "openssl%40abc", nil, false},
		{"deb: syft's version is none", deb + "openssl", []string{syV, "not a version"}, false},
		{"deb: Trivy's version is none", "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12&arch=amd64", []string{tvN, "openssl", tvV, "abc"}, false},
		{"deb: a damaged second statement", deb + "openssl", []string{"cdx:deb:source", "openssl ("}, false},
		{"deb: a qualifier that is no name", deb + "openssl%20(3.0.9-1)", nil, false},
		{"apk: the origin differs", apk + "wrong", []string{"syft:metadata:originPackage", "openssl"}, false},
		{"rpm: another source rpm", rpm + "wrong-1.1.1k-1.el8.src.rpm", []string{"cdx:rpm:sourceRpm", "openssl-1.1.1k-1.el8.src.rpm"}, false},
		{"rpm: another build", rpm + "openssl-1.1.1k-1.el8.src.rpm", []string{"syft:metadata:sourceRpm", "openssl-1.1.1k-2.el8.src.rpm"}, false},
		{"rpm: a qualifier that is another rpm's file name", rpm + "openssl-1.1.1k-1.el8.x86_64.rpm", nil, false},
		{"rpm: a file name with no version", rpm + "openssl.src.rpm", nil, false},
		{"rpm: a file name less its suffix", rpm + "openssl-1.1.1k-1.el8", nil, false},
		{"rpm: a bare name against a source rpm", rpm + "wrong", []string{"cdx:rpm:sourceRpm", "openssl-1.1.1k-1.el8.src.rpm"}, false},

		{"deb: the purl alone", deb + "openssl", nil, true},
		{"deb: the property alone", "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12&arch=amd64", []string{"cdx:deb:source", "openssl (3.0.9-1)"}, true},
		{"deb: syft's two properties alone", "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12&arch=amd64", []string{"syft:metadata:source", "openssl", syV, "3.0.8-1"}, true},
		{"deb: the version from the other field", deb + "openssl", []string{"cdx:deb:source", "openssl (3.0.9-1)"}, true},
		{"deb: an epoch of zero", deb + "openssl%403.0.9-1", []string{"cdx:deb:source", "openssl (0:3.0.9-1)"}, true},
		{"deb: every producer agreeing", deb + "openssl%403.0.9-1", []string{"syft:metadata:source", "openssl", syV, "3.0.9-1", tvN, "openssl", tvV, "3.0.9", tvR, "1", tvE, "00", "cdx:deb:source", "openssl"}, true},
		{"apk: the origin agrees", apk + "openssl", []string{"syft:metadata:originPackage", "openssl"}, true},
		{"rpm: the same source, sources not shipped", rpm + "openssl-1.1.1k-1.el8.src.rpm", []string{"cdx:rpm:sourceRpm", "openssl-1.1.1k-1.el8.nosrc.rpm"}, true},
		{"rpm: a bare name", rpm + "openssl", nil, true},
		{"rpm: a bare name beside the source rpm", rpm + "openssl", []string{"cdx:rpm:sourceRpm", "openssl-1.1.1k-1.el8.src.rpm"}, true},
		{"rpm: Trivy's agrees", rpm + "openssl-1.1.1k-1.el8.src.rpm", []string{tvN, "openssl", tvV, "1.1.1k", tvR, "1.el8", tvE, "7"}, true},
		{"rpm: no source rpm recorded", rpm + "openssl-1.1.1k-1.el8.src.rpm", []string{"cdx:rpm:sourceRpm", "(none)"}, true},
	} {
		v := qaScan(t, db, writeSBOM(t, "cyclonedx", obom(obomPkg(tc.purl, tc.props...))))
		if tc.judged && (v.exit != 1 || len(v.findings) != 1 || v.targetIncomplete != 0) {
			t.Errorf("%s: exit %d findings %v reasons %q, want the openssl finding, exit 1", tc.name, v.exit, v.findings, v.reasons)
		}
		if !tc.judged && (v.exit != 2 || len(v.findings) != 0 || v.evaluated != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], "source")) {
			t.Errorf("%s: exit %d findings %v evaluated %d reasons %q, want not evaluated for its source, exit 2", tc.name, v.exit, v.findings, v.evaluated, v.reasons)
		}
	}
}

// Policy A in SPDX, whose separate statements are the GENERATES edge and
// Trivy's sourceInfo.
func TestRun_SPDXTwoFieldsNamingTwoSourcesAreNotJudged(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:8", "openssl", "1:1.1.1k-9.el8"}, qaRec{"DEBIAN-X", "Debian:12", "openssl", "3.0.13-1"})
	const (
		rpm = "pkg:rpm/rocky/openssl-libs@1.1.1k-1.el8?distro=rocky-8&arch=x86_64&epoch=1"
		deb = "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12&arch=amd64"
	)
	generated := func(src, bin string) string {
		return spdxDoc(`{"spdxElementId":"SPDXRef-src","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-bin"}`,
			spdxOS("bin", bin, ""), spdxOS("src", src, ""))
	}
	const src = "pkg:rpm/rocky/openssl@1.1.1k-1.el8?arch=src&epoch=1"
	// Two source packages, each with an edge to the binary.
	edges := func(a, b, bin string) string {
		return spdxDoc(`{"spdxElementId":"SPDXRef-a","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-bin"},{"spdxElementId":"SPDXRef-b","relationshipType":"GENERATES","relatedSpdxElement":"SPDXRef-bin"}`,
			spdxOS("bin", bin, ""), spdxOS("a", a, ""), spdxOS("b", b, ""))
	}
	const bare, upstream = "pkg:rpm/rocky/openssl@1.1.1k-1.el8?arch=src", "&upstream=openssl-1.1.1k-1.el8.src.rpm"
	for _, tc := range []struct {
		name, doc string
		judged    bool
	}{
		{"edge against upstream", generated(src, rpm+"&upstream=wrong-1.1.1k-1.el8.src.rpm"), false},
		{"edge agrees with upstream", generated(src, rpm+"&upstream=openssl-1.1.1k-1.el8.src.rpm"), true},
		{"edge alone", generated(src, rpm), true},
		{"edges, one with no epoch", edges(src, bare, rpm+upstream), true},
		{"edges, the first with no epoch", edges(bare, src, rpm+upstream), true},
		{"edges, one with no epoch, no upstream", edges(bare, src, rpm), true},
		{"edges at 1 and 01", edges(src, bare+"&epoch=01", rpm+upstream), true},
		{"edges at 1 and 2", edges(src, bare+"&epoch=2", rpm+upstream), false},
		{"edges at 1 and an explicit 0", edges(src, bare+"&epoch=0", rpm), false},
		{"edges at two versions", edges(src, "pkg:rpm/rocky/openssl@1.1.1k-2.el8?arch=src&epoch=1", rpm), false},
		{"a source that states its epoch twice", generated(src+"&epoch=2", rpm), false},
		{"a source that states its epoch in two places", generated("pkg:rpm/rocky/openssl@2:1.1.1k-1.el8?arch=src&epoch=1", rpm), false},
		{"two purls, one naming the source bare", spdxDoc("", `{"SPDXID":"SPDXRef-bin","name":"openssl-libs","externalRefs":[`+spdxRef(rpm+upstream)+`,`+spdxRef(rpm+"&upstream=openssl")+`]}`), true},
		{"sourceInfo's version is none", spdxDoc("", spdxOS("bin", deb, "built package from: openssl 3.0.9_1")), false},
		{"sourceInfo against upstream", spdxDoc("", spdxOS("bin", deb+"&upstream=wrong", "built package from: openssl 3.0.9-1")), false},
		{"sourceInfo gives another version", spdxDoc("", spdxOS("bin", deb+"&upstream=openssl%40300.0.1", "built package from: openssl 3.0.9-1")), false},
		{"sourceInfo agrees", spdxDoc("", spdxOS("bin", deb+"&upstream=openssl%403.0.9-1", "built package from: openssl 0:3.0.9-1")), true},
		{"a qualifier that is no name", spdxDoc("", spdxOS("bin", deb+"&upstream=openssl%09(3.0.9-1)", "")), false},
	} {
		v := qaScan(t, db, writeSBOM(t, "spdx", tc.doc))
		if tc.judged && (v.exit != 1 || len(v.findings) != 1 || v.targetIncomplete != 0) {
			t.Errorf("%s: exit %d findings %v reasons %q, want the openssl finding, exit 1", tc.name, v.exit, v.findings, v.reasons)
		}
		if !tc.judged && (v.exit != 2 || len(v.findings) != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], "source")) {
			t.Errorf("%s: exit %d findings %v reasons %q, want not evaluated for its source, exit 2", tc.name, v.exit, v.findings, v.reasons)
		}
	}
}

// Policy B. component.version's explicit epoch against the purl's, whichever
// of its two places the purl writes it in and with or without a version of
// its own.
func TestRun_ComponentEpochAgainstThePURLs(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:8", "dbus", "1:1.12.8-99.el8"}, qaRec{"DEBIAN-X", "Debian:12", "dbus", "1:1.12.8-99.el8"})
	for _, tc := range []struct {
		name, version, purlVersion, epoch string
		judged                            bool
	}{
		{"qualifier", "1:1.12.8-1.el8", "@1.12.8-1.el8", "2", false},
		{"inline", "1:1.12.8-1.el8", "@2:1.12.8-1.el8", "", false},
		{"no purl version", "1:1.12.8-1.el8", "", "2", false},
		{"an explicit zero", "0:1.12.8-1.el8", "@1.12.8-1.el8", "1", false},
		{"padded", " 1:1.12.8-1.el8", "@1.12.8-1.el8", "2", false},

		{"the same", "1:1.12.8-1.el8", "@1.12.8-1.el8", "1", true},
		{"zero-padded qualifier", "1:1.12.8-1.el8", "@1.12.8-1.el8", "01", true},
		{"zero-padded component", "01:1.12.8-1.el8", "@1:1.12.8-1.el8", "", true},
		{"the component silent", "1.12.8-1.el8", "@1.12.8-1.el8", "1", true},
		{"the purl silent", "1:1.12.8-1.el8", "@1.12.8-1.el8", "", true},
	} {
		for _, base := range []struct{ purl, distro string }{{"pkg:rpm/rocky/dbus", "rocky-8"}, {"pkg:deb/debian/dbus", "debian-12"}} {
			purl := base.purl + tc.purlVersion + "?arch=x86_64&distro=" + base.distro
			if tc.epoch != "" {
				purl += "&epoch=" + tc.epoch
			}
			v := qaScan(t, db, writeSBOM(t, "cyclonedx", obom(fmt.Sprintf(`{"type":"library","name":"dbus","version":%q,"purl":%q}`, tc.version, purl))))
			if tc.judged && (v.exit != 1 || len(v.findings) != 1) {
				t.Errorf("%s (%s): exit %d findings %v reasons %q, want the finding, exit 1", tc.name, base.distro, v.exit, v.findings, v.reasons)
			}
			if !tc.judged && (v.exit != 2 || len(v.findings) != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], "epoch")) {
				t.Errorf("%s (%s): exit %d findings %v reasons %q, want not evaluated naming the epochs, exit 2", tc.name, base.distro, v.exit, v.findings, v.reasons)
			}
		}
	}
}

// The same on Arch, whose versions carry an epoch in the version alone.
func TestRun_ComponentEpochAgainstAnArchPURLs(t *testing.T) {
	db := qaDB(t, qaRec{"ARCH-X", "Arch:rolling", "openssl", "9:1-1"})
	for _, tc := range []struct {
		component, purl string
		judged          bool
	}{
		{"1:3.0.0-1", "2:3.0.0-1", false}, {"2:3.0.0-1", "1:3.0.0-1", false}, {"0:3.0.0-1", "1:3.0.0-1", false},
		{"1:3.0.0-1", "1:3.0.0-1", true}, {"01:3.0.0-1", "1:3.0.0-1", true}, {"3.0.0-1", "1:3.0.0-1", true}, {"1:3.0.0-1", "3.0.0-1", true}, {"1:3.0.0-1", "", true},
	} {
		purl := "pkg:alpm/arch/openssl?arch=x86_64&distro=arch-rolling"
		if tc.purl != "" {
			purl = "pkg:alpm/arch/openssl@" + tc.purl + "?arch=x86_64&distro=arch-rolling"
		}
		v := qaScan(t, db, writeSBOM(t, "cyclonedx", obom(fmt.Sprintf(`{"type":"library","name":"openssl","version":%q,"purl":%q}`, tc.component, purl))))
		if tc.judged && (v.exit != 1 || len(v.findings) != 1) {
			t.Errorf("%s against %q: exit %d findings %v reasons %q, want the finding, exit 1", tc.component, tc.purl, v.exit, v.findings, v.reasons)
		}
		if !tc.judged && (v.exit != 2 || len(v.findings) != 0 || len(v.reasons) != 1 || !strings.Contains(v.reasons[0], "epoch")) {
			t.Errorf("%s against %q: exit %d findings %v reasons %q, want not evaluated naming the epochs", tc.component, tc.purl, v.exit, v.findings, v.reasons)
		}
	}
}

// Item 1, the other half. A main package that is not judged still states an
// epoch, and a subpackage with an Epoch of its own may not be read past it:
// mod_ssl, epoch 1, beside an httpd at epoch 0 whose purl repeated arch had
// its source placed at epoch 1, above every httpd fix, 13 findings gone and
// nothing said. It is judged only where the epoch the rest of the document
// gives is one the unjudged listing states, and it states none lower.
func TestRun_AnEpochAnUnjudgedMainPackageDisputesIsNotUsed(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:9", "httpd", "2.4.57-5.el9"})
	const (
		q     = "distro=rocky-9&arch=x86_64&upstream=httpd-2.4.53-7.el9.src.rpm"
		httpd = "pkg:rpm/rocky/httpd@2.4.53-7.el9?" + q
		tools = "pkg:rpm/rocky/httpd-tools@2.4.53-7.el9?" + q
	)
	// Trailing siblings outvote mod_ssl's own epoch.
	for _, tc := range []struct {
		name, main string
		siblings   int
		judged     bool
	}{
		{"arch twice", obomPkg(httpd + "&arch=aarch64"), 0, false},
		{"epoch 0 then 1", obomPkg(httpd + "&epoch=0&epoch=1"), 0, false},
		{"epoch 1 then 0", obomPkg(httpd + "&epoch=1&epoch=0"), 0, false},
		{"another source rpm", obomPkg(httpd, "cdx:rpm:sourceRpm", "other-1-1.src.rpm"), 0, false},
		{"component epoch 1 against 0", `{"type":"library","name":"httpd","version":"1:2.4.53-7.el9","purl":"` + httpd + `&epoch=0"}`, 0, false},
		{"component epoch 0 against 1", `{"type":"library","name":"httpd","version":"0:2.4.53-7.el9","purl":"` + httpd + `&epoch=1"}`, 0, false},
		{"an epoch that is no number", obomPkg(httpd + "&epoch=two"), 0, false},
		{"an epoch in the version that is no number", obomPkg("pkg:rpm/rocky/httpd@two:2.4.53-7.el9?" + q), 0, false},
		{"another build", obomPkg("pkg:rpm/rocky/httpd@2.4.51-1.el9?distro=rocky-9&arch=x86_64&arch=aarch64&epoch=1&upstream=httpd-2.4.51-1.el9.src.rpm"), 2, true},
		{"siblings that agree with it", obomPkg(httpd + "&arch=aarch64"), 2, true},
		{"epoch 1 against a sibling majority of 0", obomPkg(httpd + "&epoch=1&arch=aarch64"), 2, false},
		{"sound", obomPkg(httpd), 0, true},
	} {
		// mod_ssl's own epoch, and mod_lua the same at a version of its own,
		// so that no sibling step places its source.
		for _, sub := range []string{"pkg:rpm/rocky/mod_ssl@2.4.53-7.el9?" + q + "&epoch=1", "pkg:rpm/rocky/mod_lua@7.0-1.el9?" + q + "&epoch=1"} {
			comps := []string{obomPkg(sub), tc.main}
			for i := range tc.siblings {
				comps = append(comps, obomPkg(strings.Replace(tools, "httpd-tools@", fmt.Sprintf("httpd-tools%d@", i), 1)))
			}
			for order := range 2 {
				v := qaScan(t, db, writeSBOM(t, "cyclonedx", obom(comps...)))
				name, _, _ := strings.Cut(strings.TrimPrefix(sub, "pkg:rpm/rocky/"), "@")
				found := slices.ContainsFunc(v.findings, func(f string) bool { return strings.HasPrefix(f, name+"@") })
				disputed := slices.ContainsFunc(v.reasons, func(r string) bool { return strings.Contains(r, "the source of "+name) })
				if found != tc.judged || disputed == tc.judged {
					t.Errorf("%s, %s, order %d: exit %d findings %v reasons %q; want judged %v", tc.name, name, order, v.exit, v.findings, v.reasons, tc.judged)
				}
				slices.Reverse(comps)
			}
		}
	}
}

// A package listed under the subject and at the top level is one install, and
// every epoch either listing states is that install's.
func TestRun_AFoldedListingKeepsEveryEpochStated(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:9", "httpd", "2.4.57-5.el9"})
	const q = "distro=rocky-9&arch=x86_64&upstream=httpd-2.4.53-7.el9.src.rpm&epoch=1"
	one := obomPkg("pkg:rpm/rocky/httpd@2.4.53-7.el9?" + q)
	two := obomPkg("pkg:rpm/rocky/httpd@2.4.53-7.el9?" + q + "&epoch=0")
	ssl := obomPkg("pkg:rpm/rocky/mod_ssl@2.4.53-7.el9?" + q)
	for _, l := range [][2]string{{one, two}, {two, one}} {
		v := qaScan(t, db, writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"container","name":"app","components":[`+l[0]+`]}},"components":[`+l[1]+`,`+ssl+`]}`))
		if v.evaluated != 0 || !slices.ContainsFunc(v.reasons, func(r string) bool { return strings.Contains(r, "the source of mod_ssl") }) {
			t.Errorf("exit %d evaluated %d findings %v reasons %q; want neither judged", v.exit, v.evaluated, v.findings, v.reasons)
		}
	}
}

// The same in SPDX, whose reader builds its packages on its own.
func TestRun_SPDXAnEpochAnUnjudgedMainPackageDisputesIsNotUsed(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:9", "httpd", "2.4.57-5.el9"})
	const (
		q     = "distro=rocky-9&arch=x86_64&upstream=httpd-2.4.53-7.el9.src.rpm"
		httpd = "pkg:rpm/rocky/httpd@2.4.53-7.el9?" + q + "&epoch=1"
		ssl   = "pkg:rpm/rocky/mod_ssl@2.4.53-7.el9?" + q + "&epoch=1"
	)
	for name, refs := range map[string]string{
		"one purl":                     spdxRef(httpd + "&epoch=0"),
		"two purls, the second at two": spdxRef(httpd) + "," + spdxRef(httpd+"&epoch=0"),
		"two purls, the first at two":  spdxRef(httpd+"&epoch=0") + "," + spdxRef(httpd),
	} {
		v := qaScan(t, db, writeSBOM(t, "spdx", spdxDoc("", spdxOS("mod_ssl", ssl, ""), `{"SPDXID":"SPDXRef-httpd","name":"httpd","externalRefs":[`+refs+`]}`)))
		if v.exit != 2 || v.evaluated != 0 || !slices.ContainsFunc(v.reasons, func(r string) bool { return strings.Contains(r, "the source of mod_ssl") }) {
			t.Errorf("%s: exit %d evaluated %d findings %v reasons %q; want neither judged", name, v.exit, v.evaluated, v.findings, v.reasons)
		}
	}
}

// A sound main package of the build settles the epoch, whatever a second,
// unjudged listing of it says.
func TestRun_ASoundMainPackageOutranksAnUnjudgedOne(t *testing.T) {
	db := qaDB(t, qaRec{"RLSA-2031:0101", "Rocky Linux:8", "openssl", "1:1.1.1k-9.el8"})
	const q = "@1.1.1k-1.el8?distro=rocky-8&upstream=openssl-1.1.1k-1.el8.src.rpm&arch="
	v := qaScan(t, db, rpmDoc(t, "cyclonedx",
		"pkg:rpm/rocky/openssl"+q+"i686&epoch=2&epoch=0", "pkg:rpm/rocky/openssl-libs"+q+"x86_64&epoch=1", "pkg:rpm/rocky/openssl"+q+"x86_64&epoch=1"))
	if len(v.findings) != 2 || v.evaluated != 2 || v.targetIncomplete != 1 {
		t.Errorf("findings %v evaluated %d reasons %q; want both sound packages found", v.findings, v.evaluated, v.reasons)
	}
}

// An epoch qualifier repeated as 1 and 01 states one epoch.
func TestRun_ARepeatedEpochSpelledTwoWaysIsOne(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:8", "dbus", "1:1.12.8-99.el8"})
	const purl = "pkg:rpm/rocky/dbus@1.12.8-1.el8?distro=rocky-8&arch=x86_64"
	for _, q := range []string{"&epoch=1&epoch=01", "&epoch=01&epoch=1"} {
		for _, format := range []string{"cyclonedx", "spdx"} {
			if v := qaScan(t, db, rpmDoc(t, format, purl+q)); v.exit != 1 || len(v.findings) != 1 {
				t.Errorf("%s, %s: exit %d findings %v reasons %q, want the finding, exit 1", q, format, v.exit, v.findings, v.reasons)
			}
		}
	}
}

// What states nothing leaves a package as it is with nothing there: a blank
// epoch qualifier, rpm's own "(none)" for no source rpm, and a blank
// os-release property, at the top level and in the subject.
func TestRun_WhatStatesNothingChangesNoVerdict(t *testing.T) {
	db := qaDB(t, qaRec{"ROCKY-X", "Rocky Linux:8", "dbus", "1.12.8-99.el8"}, qaRec{"DEBIAN-X", "Debian:12", "apt", "2.6.99"},
		qaRec{"ARCH-X", "Arch:rolling", "dbus", "9-1"})
	const dbus = "pkg:rpm/rocky/dbus@1.12.8-1.el8?distro=rocky-8&arch=x86_64"
	osBlank := `{"type":"operating-system","name":"debian","version":"12","properties":[{"name":"syft:distro:id","value":"debian"},{"name":"syft:distro:id","value":" "},{"name":"syft:distro:versionID","value":"\t"}]`
	apt := obomPkg("pkg:deb/debian/apt@2.6.1?arch=amd64")
	for name, doc := range map[string]string{
		"a blank epoch qualifier":          obom(obomPkg(dbus + "&epoch=%20")),
		"no source rpm in the qualifier":   obom(obomPkg(dbus + "&upstream=(none)")),
		"a blank deb source qualifier":     obom(obomPkg("pkg:deb/debian/apt@2.6.1?arch=amd64&distro=debian-12&upstream=%20")),
		"a blank apk or alpm qualifier":    obom(obomPkg("pkg:alpm/arch/dbus@1-1?arch=x86_64&distro=arch-rolling&upstream=%20")),
		"blank os properties":              obom(osBlank+"}", apt),
		"blank os properties, the subject": `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":` + osBlank + `,"components":[` + apt + `]}},"components":[]}`,
	} {
		if v := qaScan(t, db, writeSBOM(t, "cyclonedx", doc)); v.exit != 1 || len(v.findings) != 1 || v.targetIncomplete != 0 {
			t.Errorf("%s: exit %d findings %v reasons %q, want the finding, exit 1", name, v.exit, v.findings, v.reasons)
		}
	}
	// A qualifier that is there and is no source name is not silence.
	if v := qaScan(t, db, writeSBOM(t, "cyclonedx", obom(obomPkg("pkg:alpm/arch/libdbus@1-1?arch=x86_64&distro=arch-rolling&upstream=dbus%20(1-1)")))); v.exit != 2 || v.evaluated != 0 {
		t.Errorf("an alpm qualifier that is no name: exit %d evaluated %d, want not evaluated, exit 2", v.exit, v.evaluated)
	}
}

// Two purls of one SPDX package that spell one source version two ways agree.
func TestRun_SPDXTwoPURLsSpellOneSourceVersionTwoWays(t *testing.T) {
	db := qaDB(t, qaRec{"DEBIAN-X", "Debian:12", "openssl", "3.0.13-1"})
	const deb = "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-12&arch=amd64&upstream=openssl%40"
	for _, refs := range []string{spdxRef(deb+"3.0.8-1") + "," + spdxRef(deb+"0:3.0.8-1"), spdxRef(deb+"0:3.0.8-1") + "," + spdxRef(deb+"3.0.8-1")} {
		v := qaScan(t, db, writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-x","name":"libssl3","externalRefs":[`+refs+`]}]}`))
		if v.exit != 1 || len(v.findings) != 1 {
			t.Errorf("exit %d findings %v reasons %q, want the openssl finding, exit 1", v.exit, v.findings, v.reasons)
		}
	}
}
