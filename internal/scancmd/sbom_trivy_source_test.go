package scancmd

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// QA 2026-11-20. Trivy writes an OS package's source in its own properties
// (aquasecurity:trivy:SrcName / SrcVersion / SrcRelease / SrcEpoch) and never
// in the purl's upstream qualifier, which was the only spelling the SBOM
// readers knew. A Trivy document's libssl3 was keyed to its release, looked up
// under the binary name alone, judged clean and counted as evaluated: on
// Trivy's own Debian 10.2 golden 70 of 99 Debian findings were missing, with
// exit 0 under every incompleteness gate.

// trivyProps renders Trivy's source properties; an empty value is a property
// Trivy would not have written.
func trivyProps(srcName, srcVersion, srcRelease, srcEpoch string) string {
	var props []string
	for _, p := range [][2]string{
		{"aquasecurity:trivy:PkgType", "debian"},
		{"aquasecurity:trivy:SrcEpoch", srcEpoch},
		{"aquasecurity:trivy:SrcName", srcName},
		{"aquasecurity:trivy:SrcRelease", srcRelease},
		{"aquasecurity:trivy:SrcVersion", srcVersion},
	} {
		if p[1] != "" {
			props = append(props, fmt.Sprintf(`{"name":%q,"value":%q}`, p[0], p[1]))
		}
	}
	return strings.Join(props, ",")
}

// trivyBOM is one OS package under an operating-system component, the shape
// Trivy emits: the release is on the OS component, the purl has no upstream.
func trivyBOM(osName, osVersion, purl, name, version, props string) string {
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
 "metadata":{"tools":{"components":[{"type":"application","group":"aquasecurity","name":"trivy","version":"dev"}]}},
 "components":[
  {"type":"operating-system","name":%q,"version":%q},
  {"type":"library","name":%q,"version":%q,"purl":%q,"properties":[%s]}]}`,
		osName, osVersion, name, version, purl, props)
}

// libssl3 is built from openssl and Debian's advisory names openssl. The
// source below the fix must be found; the same document with the source AT
// the fix must be clean, so reading the name while dropping the version (or
// matching unconditionally) cannot pass both rows.
func TestRun_TrivySBOMDebIsJudgedThroughItsSourcePackage(t *testing.T) {
	db := vexDB(t, "Debian:12", vexAdv{"DEBIAN-2031-7", "CVE-2031-9007", "openssl", "3.0.13-1~deb12u1"})
	const purl = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12.4"

	below := writeSBOM(t, "cyclonedx", trivyBOM("debian", "12.4", purl, "libssl3", "3.0.11-1~deb12u2",
		trivyProps("openssl", "3.0.11", "1~deb12u2", "")))
	code, doc, stderr := runSBOMJSON(t, db, below)
	if code != 1 || len(doc.Findings) != 1 || len(doc.Skipped) != 0 {
		t.Fatalf("source below the fix: exit=%d findings=%d skips=%d, want 1/1/0 (stderr=%s)",
			code, len(doc.Findings), len(doc.Skipped), stderr)
	}
	if got := doc.Findings[0].Package.Name; got != "libssl3" {
		t.Errorf("finding is on %q, want the installed binary libssl3", got)
	}

	at := writeSBOM(t, "cyclonedx", trivyBOM("debian", "12.4", purl, "libssl3", "3.0.11-1~deb12u2",
		trivyProps("openssl", "3.0.13", "1~deb12u1", "")))
	code, doc, stderr = runSBOMJSON(t, db, at)
	if code != 0 || len(doc.Findings) != 0 || len(doc.Skipped) != 0 {
		t.Fatalf("source at the fix: exit=%d findings=%d skips=%d, want 0/0/0 (stderr=%s)",
			code, len(doc.Findings), len(doc.Skipped), stderr)
	}
}

// The epoch is a property of its own. login 1:4.5-1.1 is built from shadow
// 1:4.5-1.1, which sorts ABOVE an epoch-less fix of 4.6-1; with SrcEpoch
// dropped the source reads 4.5-1.1 and the package is reported. The second
// row is the same package against a fix its epoch does not clear.
func TestRun_TrivySBOMDebSourceCarriesItsEpoch(t *testing.T) {
	const purl = "pkg:deb/debian/login@4.5-1.1?arch=amd64&distro=debian-10.2&epoch=1"
	sbom := writeSBOM(t, "cyclonedx", trivyBOM("debian", "10.2", purl, "login", "1:4.5-1.1",
		trivyProps("shadow", "4.5", "1.1", "1")))

	db := vexDB(t, "Debian:10", vexAdv{"DEBIAN-2031-8", "CVE-2031-9008", "shadow", "4.6-1"})
	code, doc, stderr := runSBOMJSON(t, db, sbom)
	if code != 0 || len(doc.Findings) != 0 || len(doc.Skipped) != 0 {
		t.Fatalf("epoch-less fix: exit=%d findings=%d skips=%d, want 0/0/0: shadow 1:4.5-1.1 is above 4.6-1 (stderr=%s)",
			code, len(doc.Findings), len(doc.Skipped), stderr)
	}

	db = vexDB(t, "Debian:10", vexAdv{"DEBIAN-2031-9", "CVE-2031-9009", "shadow", "1:4.5-2"})
	code, doc, stderr = runSBOMJSON(t, db, sbom)
	if code != 1 || len(doc.Findings) != 1 {
		t.Fatalf("fix under the same epoch: exit=%d findings=%d, want 1/1 (stderr=%s)", code, len(doc.Findings), stderr)
	}
}

// Alpine advisories are source-keyed too; an apk source carries no version
// because the binary's own is the source's.
func TestRun_TrivySBOMApkIsJudgedThroughItsOriginPackage(t *testing.T) {
	db := vexDB(t, "Alpine:v3.19", vexAdv{"ALPINE-2031-7", "CVE-2031-9017", "openssl", "3.1.4-r5"})
	const purl = "pkg:apk/alpine/libssl3@3.1.4-r2?arch=x86_64&distro=3.19.0"
	sbom := writeSBOM(t, "cyclonedx", trivyBOM("alpine", "3.19.0", purl, "libssl3", "3.1.4-r2",
		trivyProps("openssl", "3.1.4-r2", "", "")))
	code, doc, stderr := runSBOMJSON(t, db, sbom)
	if code != 1 || len(doc.Findings) != 1 || len(doc.Skipped) != 0 {
		t.Fatalf("exit=%d findings=%d skips=%d, want 1/1/0 (stderr=%s)", code, len(doc.Findings), len(doc.Skipped), stderr)
	}
}

// A document carrying both spellings must not contradict itself: the purl's
// had been kept and Trivy's left unread (policy A).
func TestRun_TrivySourcePropertyAgainstThePurl(t *testing.T) {
	db := vexDB(t, "Debian:12", vexAdv{"DEBIAN-2031-7", "CVE-2031-9007", "openssl", "3.0.13-1~deb12u1"})
	const purl = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12.4&upstream=openssl"
	for props, want := range map[string][3]int{ // exit, findings, skips
		trivyProps("not-openssl", "9.9", "9", ""):         {2, 0, 1},
		trivyProps("openssl", "3.0.11", "1~deb12u2", ""):  {1, 1, 0},
		trivyProps("openssl", "3.0.11", "1~deb12u2", "0"): {1, 1, 0},
	} {
		sbom := writeSBOM(t, "cyclonedx", trivyBOM("debian", "12.4", purl, "libssl3", "3.0.11-1~deb12u2", props))
		code, doc, stderr := runSBOMJSON(t, db, sbom)
		if got := [3]int{code, len(doc.Findings), len(doc.Skipped)}; got != want {
			t.Errorf("%s: exit, findings, skips = %v, want %v (stderr=%s)", props, got, want, stderr)
		}
	}
}

// An rpm states its source in the same properties (measured 2026-12-23 on a
// real `trivy vm` document of Rocky 9: 421 of 421 rpm packages carry
// SrcName, 221 of them a name other than their own). openssl-libs is built
// from openssl and the advisory names openssl: the source below the fix is
// found, the same document with the source AT the fix is clean, and the
// purl's own upstream qualifier, where there is one, must agree.
func TestRun_TrivySBOMRPMIsJudgedThroughItsSourcePackage(t *testing.T) {
	db := vexDB(t, "Rocky Linux:9", vexAdv{"RLSA-2031:0051", "CVE-2031-9051", "openssl", "1:3.5.1-2.el9"})
	const purl = "pkg:rpm/rocky/openssl-libs@3.5.1-1.el9?arch=x86_64&distro=rocky-9.9&epoch=1"
	for _, tc := range []struct {
		name, purl, props string
		exit, findings    int
	}{
		{"source below the fix", purl, trivyProps("openssl", "3.5.1", "1.el9", "1"), 1, 1},
		{"source at the fix", purl, trivyProps("openssl", "3.5.1", "2.el9", "1"), 0, 0},
		{"no source stated: its own name", purl, "", 0, 0},
		{"the purl's upstream agrees", purl + "&upstream=openssl-3.5.1-1.el9.src.rpm", trivyProps("openssl", "3.5.1", "1.el9", "1"), 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sbom := writeSBOM(t, "cyclonedx", trivyBOM("rocky", "9.9", tc.purl, "openssl-libs", "3.5.1-1.el9", tc.props))
			code, doc, stderr := runSBOMJSON(t, db, sbom)
			if code != tc.exit || len(doc.Findings) != tc.findings || len(doc.Skipped) != 0 {
				t.Fatalf("exit=%d findings=%d skips=%d, want %d/%d/0 (stderr=%s)",
					code, len(doc.Findings), len(doc.Skipped), tc.exit, tc.findings, stderr)
			}
		})
	}
}

// Trivy's SrcEpoch is the epoch of the BINARY (rpm.go of 0.74.0: "use epoch
// of binary package as epoch of src package"), so it says nothing about the
// source, whose epoch is placed from the document's other packages as a syft
// upstream qualifier's is (D153). Measured on ubi8/php-74: perl-IO and
// perl-Errno, at epoch 0, are built from perl at epoch 4, and were reported
// for the five fixes that installed perl carries.
//
// Each case is scanned twice: from Trivy's properties and with the same
// source as an upstream qualifier. The two must agree.
func TestRun_TrivySBOMRPMSourceEpochIsPlacedNotRead(t *testing.T) {
	type rpm struct{ name, version, epoch, src, srcVersion, srcRelease string }
	perlIO := rpm{"perl-IO", "1.38-423.el9", "", "perl", "5.26.3", "423.el9"}
	perlLibs := rpm{"perl-libs", "5.26.3-423.el9", "4", "perl", "5.26.3", "423.el9"}
	modSSL := rpm{"mod_ssl", "2.4.62-1.el9", "1", "httpd", "2.4.62", "1.el9"}
	httpd := rpm{"httpd", "2.4.62-1.el9", "", "httpd", "2.4.62", "1.el9"}
	dbusLibs := rpm{"dbus-libs", "1.12.20-10.el9", "1", "dbus", "1.12.20", "10.el9"}
	for _, tc := range []struct {
		label       string
		adv         vexAdv
		rpms        []rpm
		findings    []string
		unevaluated string
	}{
		{"the source's epoch, from a sibling: at the fix",
			vexAdv{"RLSA-2031:0052", "CVE-2031-9052", "perl", "4:5.26.3-423.el9"}, []rpm{perlIO, perlLibs}, nil, ""},
		{"the source's epoch, from a sibling: below the fix",
			vexAdv{"RLSA-2031:0053", "CVE-2031-9053", "perl", "4:5.26.3-424.el9"}, []rpm{perlIO, perlLibs}, []string{"perl-IO", "perl-libs"}, ""},
		{"an epoch of the binary's own is not the source's",
			vexAdv{"RLSA-2031:0054", "CVE-2031-9054", "httpd", "2.4.62-5.el9"}, []rpm{modSSL, httpd}, []string{"httpd", "mod_ssl"}, ""},
		{"no other package of the source: the binary's own, below the fix",
			vexAdv{"RLSA-2031:0055", "CVE-2031-9055", "dbus", "1:1.12.20-11.el9"}, []rpm{dbusLibs}, []string{"dbus-libs"}, ""},
		{"no other package of the source: the binary's own, above the fix",
			vexAdv{"RLSA-2031:0056", "CVE-2031-9056", "dbus", "99.0-1.el9"}, []rpm{dbusLibs}, nil, ""},
		{"the source listed at two epochs is not chosen between",
			vexAdv{"RLSA-2031:0057", "CVE-2031-9057", "httpd", "9:1-1.el9"},
			[]rpm{modSSL, httpd, {"httpd", "2.4.62-1.el9", "3", "httpd", "2.4.62", "1.el9"}}, []string{"httpd", "httpd"}, "with epoch 0 and with epoch 3"},
	} {
		db := vexDB(t, "Rocky Linux:9", tc.adv)
		for _, spelling := range []string{"properties", "upstream"} {
			var comps []string
			for _, r := range tc.rpms {
				purl := "pkg:rpm/rocky/" + r.name + "@" + r.version + "?arch=x86_64&distro=rocky-9.9"
				if r.epoch != "" {
					purl += "&epoch=" + r.epoch
				}
				props := ""
				if spelling == "upstream" {
					purl += "&upstream=" + r.src + "-" + r.srcVersion + "-" + r.srcRelease + ".src.rpm"
				} else {
					props = trivyProps(r.src, r.srcVersion, r.srcRelease, r.epoch)
				}
				comps = append(comps, fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":%q,"properties":[%s]}`, r.name, r.version, purl, props))
			}
			_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`+
				`{"type":"operating-system","name":"rocky","version":"9.9"},`+strings.Join(comps, ",")+`]}`))
			var got []string
			for _, f := range doc.Findings {
				got = append(got, f.Package.Name)
			}
			slices.Sort(got)
			skipped := ""
			if len(doc.Skipped) > 0 {
				skipped = doc.Skipped[0].Reason
			}
			if !slices.Equal(got, tc.findings) || (tc.unevaluated == "") != (len(doc.Skipped) == 0) || !strings.Contains(skipped, tc.unevaluated) {
				t.Errorf("%s, %s: findings %v skipped %q, want %v and %q\nstderr: %s", tc.label, spelling, got, skipped, tc.findings, tc.unevaluated, stderr)
			}
		}
	}
}

// SrcEpoch is not read at all for an rpm, so two of them are no
// contradiction, and a source with no release -- no source rpm has such a
// name -- lends its name and version and takes no part in the epoch pass.
func TestRun_TrivySBOMRPMSourceEpochIsNoStatement(t *testing.T) {
	db := vexDB(t, "Rocky Linux:9", vexAdv{"RLSA-2031:0058", "CVE-2031-9058", "my-lib", "2.0-1.el9"})
	const purl = "pkg:rpm/rocky/gadget@7.0-1.el9?arch=x86_64&distro=rocky-9.9&epoch=3"
	for label, props := range map[string]string{
		"two epochs": trivyProps("my-lib", "1.0", "1.el9", "3") + `,{"name":"aquasecurity:trivy:SrcEpoch","value":"4"}`,
		"no release": trivyProps("my-lib", "1.0", "", "3"),
	} {
		// The binary's own epoch 3 would sort above the fix; only its
		// two-epoch row reaches the pass, and there nothing else is
		// installed, so the epoch is the binary's and the package is clean.
		want := map[string]int{"two epochs": 0, "no release": 1}[label]
		_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", trivyBOM("rocky", "9.9", purl, "gadget", "7.0-1.el9", props)))
		if len(doc.Findings) != want || len(doc.Skipped) != 0 {
			t.Errorf("%s: findings %d skipped %+v, want %d and none\nstderr: %s", label, len(doc.Findings), doc.Skipped, want, stderr)
		}
	}
}

// Azure Linux writes no usable epoch in its fixed versions, so a source
// version carries none there (D153): perl-Errno is built from perl at epoch
// 4, and with the epoch kept 4:5.38.0-506.azl3 sorts above the fix and the
// package is judged clean.
func TestRun_TrivySBOMRPMSourceHasNoEpochOnAnEpochlessFeed(t *testing.T) {
	db := vexDB(t, "Azure Linux:3", vexAdv{"AZL-2031-54", "CVE-2031-9054", "perl", "5.38.2-510.azl3"})
	const purl = "pkg:rpm/azurelinux/perl-Errno@1.37-506.azl3?arch=x86_64&distro=azurelinux-3.0"
	sbom := writeSBOM(t, "cyclonedx", trivyBOM("azurelinux", "3.0", purl, "perl-Errno", "1.37-506.azl3",
		trivyProps("perl", "5.38.0", "506.azl3", "4")))
	code, doc, stderr := runSBOMJSON(t, db, sbom)
	if code != 1 || len(doc.Findings) != 1 || len(doc.Skipped) != 0 {
		t.Fatalf("exit=%d findings=%d skips=%d, want 1/1/0 (stderr=%s)", code, len(doc.Findings), len(doc.Skipped), stderr)
	}
}
