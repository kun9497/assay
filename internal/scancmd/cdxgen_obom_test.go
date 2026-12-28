package scancmd

import (
	"fmt"
	"strings"
	"testing"
)

// cdxgen's `-t os` document (an OBOM), measured 2026-12-18 on cdxgen 13.10.1
// inside Debian 12 and RHEL 9 UBI containers. Four things about it were read
// wrong or not at all, and each left OS packages unjudged or misjudged:
//
//   - the running kernel image is listed as an operating-system component
//     named os-image, version 5.15.0-203-generic, beside the packages. Read
//     as the document's operating system it switched every package's own
//     distro qualifier off: 413 deb packages not evaluated, exit 0 ungated;
//   - an rpm's qualifier says distro=redhat-9.9, where os-release says rhel;
//   - an epoch is written twice, in the version and in the epoch qualifier
//     (dbus@1:1.12.20-10.el9_9.1?epoch=1), which read 1:1:1.12.20-10.el9_9.1;
//   - the source package is in a property (cdx:deb:source,
//     cdx:rpm:sourceRpm), never in the purl.
//
// With all four read, both documents agree package for package with a scan
// of the image they were taken in (390 of 390 deb, 295 of 301 rpm; the other
// six are module builds whose stream the document does not state, counted
// not evaluated).

// obom is a CycloneDX document of the given top-level components.
func obom(components ...string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + strings.Join(components, ",") + `]}`
}

// obomPkg is one package component with its properties as name, value pairs.
func obomPkg(purl string, props ...string) string {
	var ps []string
	for i := 0; i+1 < len(props); i += 2 {
		ps = append(ps, fmt.Sprintf(`{"name":%q,"value":%q}`, props[i], props[i+1]))
	}
	return fmt.Sprintf(`{"type":"library","purl":%q,"properties":[%s]}`, purl, strings.Join(ps, ","))
}

// osImage is cdxgen's kernel image component as it writes it.
const osImage = `{"type":"operating-system","name":"os-image","version":"5.15.0-203-generic","purl":"pkg:swid/os-image@5.15.0-203-generic?tag_id=os-image#vmlinuz-5.15.0-203-generic","properties":[{"name":"cdx:osquery:category","value":"os-image"}]}`

// scanOBOM scans doc under the strict gates (unknown severity and any
// incompleteness) and returns exit code, evaluated count, findings and the
// skip reasons.
func scanOBOM(t *testing.T, db, doc string) (code, evaluated, findings int, skips []string) {
	t.Helper()
	c, rep, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", doc))
	for _, s := range rep.Skipped {
		skips = append(skips, s.Reason)
	}
	if t.Failed() {
		t.Log(stderr)
	}
	return c, rep.Summary.Evaluated, len(rep.Findings), skips
}

func TestRun_OBOMADisplayNameIsNotTheOperatingSystem(t *testing.T) {
	db := vexDB(t, "Debian:12", vexAdv{"DEBIAN-2031-31", "CVE-2031-9031", "apt", "2.6.99"})
	const apt = "pkg:deb/debian/apt@2.6.1?arch=amd64&distro=debian-12"
	const realDebian = `{"type":"operating-system","name":"debian","version":"12"}` // the real declaration
	const displayOther = `{"type":"operating-system","name":"Devuan GNU/Linux","version":"5"}`
	const bare = "pkg:deb/debian/apt@2.6.1?arch=amd64"
	statedID := `{"type":"operating-system","name":"os-image","version":"5.15.0-203-generic","properties":[{"name":"syft:distro:id","value":"os-image"}]}`
	subjectOf := func(os, purl string) string {
		// The operating system as the subject, its packages nested in it.
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":` +
			strings.TrimSuffix(os, "}") + `,"components":[` + obomPkg(purl) + `]}},"components":[]}`
	}
	subject := func(os string) string { return subjectOf(os, apt) }
	for _, tc := range []struct {
		name, doc                 string
		exit, evaluated, findings int
	}{
		// The kernel image names no distribution: the package's own
		// qualifier keys it.
		{"cdxgen's kernel image beside the package", obom(osImage, obomPkg(apt)), 1, 1, 1},
		{"the package first", obom(obomPkg(apt), osImage), 1, 1, 1},
		// A subject written as a display name, as cdxgen writes it.
		{"a display name as the subject", subject(`{"type":"operating-system","name":"Debian GNU/Linux","version":"12 (bookworm)"}`), 1, 1, 1},
		// Controls, unchanged. An ID syft states is os-release's own and is
		// the document's identity though this build keys nothing from it;
		// and a distribution this build knows, at a release it has no key
		// for, is one too. Neither may be contradicted by the purl.
		{"an id syft states is still the identity", obom(statedID, obomPkg(apt)), 2, 0, 0},
		{"a stated id as the subject", subject(statedID), 2, 0, 0},
		{"a known distribution's uncovered release", obom(`{"type":"operating-system","name":"debian","version":"sid"}`, obomPkg(apt)), 2, 0, 0},
		{"an uncovered release as the subject", subject(`{"type":"operating-system","name":"debian","version":"sid"}`), 2, 0, 0},
		// A display name is still a statement that something else is here
		// (review of 4598344f). Beside a real declaration the level holds
		// two systems and a package that names neither is ambiguous, in
		// either order; a branch under one takes no outer key. Read as
		// nothing at all, the Debian build was keyed Ubuntu and judged
		// clean.
		{"a display name beside a real declaration", obom(realDebian, displayOther, obomPkg(bare)), 2, 0, 0},
		{"the real declaration second", obom(displayOther, realDebian, obomPkg(bare)), 2, 0, 0},
		{"a display name beside a version-less family", obom(`{"type":"operating-system","name":"ubuntu"}`, displayOther, obomPkg(bare)), 2, 0, 0},
		{"a display-named branch takes no outer key", obom(realDebian, strings.TrimSuffix(displayOther, "}")+`,"components":[`+obomPkg(bare)+`]}`), 2, 0, 0},
		{"a display name among a branch's children", obom(realDebian, `{"type":"application","name":"rootfs","components":[`+displayOther+`,`+obomPkg(bare)+`]}`), 2, 0, 0},
		// The subject is the one parent that inherits a context it is not
		// itself a sibling in: the top level's.
		{"a display-named subject under a top-level declaration", strings.Replace(subjectOf(displayOther, bare), `"components":[]}`, `"components":[`+realDebian+`]}`, 1), 2, 0, 0},
		// Control: the same package under the real declaration alone is
		// D83's, keyed and judged.
		{"control: the real declaration alone", obom(realDebian, obomPkg(bare)), 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, evaluated, findings, skips := scanOBOM(t, db, tc.doc)
			if code != tc.exit || evaluated != tc.evaluated || findings != tc.findings {
				t.Fatalf("exit %d, evaluated %d, findings %d; want %d, %d, %d\nskips %q",
					code, evaluated, findings, tc.exit, tc.evaluated, tc.findings, skips)
			}
		})
	}

	// Beside a real declaration, or a version-less family, the package is
	// reported as ambiguous between two systems, the reason it had before:
	// with no context at all it would be a package of no ecosystem, which
	// names no cause the document's author can act on.
	const ambiguous = "the SBOM declares multiple OS families or releases in the context of apt 2.6.1"
	for name, doc := range map[string]string{
		"beside a real declaration":    obom(realDebian, displayOther, obomPkg(bare)),
		"beside a version-less family": obom(`{"type":"operating-system","name":"ubuntu"}`, displayOther, obomPkg(bare)),
	} {
		if _, _, _, skips := scanOBOM(t, db, doc); len(skips) != 1 || !strings.HasPrefix(skips[0], ambiguous) {
			t.Errorf("%s: skips %q, want the ambiguity named", name, skips)
		}
	}
	// Alone at its level it is no second system, and the package is simply
	// one no release was named for.
	if _, _, _, skips := scanOBOM(t, db, obom(displayOther, obomPkg(bare))); len(skips) != 1 || strings.HasPrefix(skips[0], ambiguous) {
		t.Errorf("alone: skips %q, want no ambiguity", skips)
	}
}

// distro=redhat-9.9 is RHEL 9.9. The second row is the build at the fix, so
// keying the package and matching unconditionally cannot pass both.
func TestRun_OBOMRedHatQualifierIsRHEL(t *testing.T) {
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0032", "CVE-2031-9032", "bash", "5.1.8-10.el9"})
	code, evaluated, findings, skips := scanOBOM(t, db, obom(osImage,
		obomPkg("pkg:rpm/redhat/bash@5.1.8-9.el9?arch=x86_64&distro=redhat-9.9&distro_name=rhel-9")))
	if code != 1 || evaluated != 1 || findings != 1 {
		t.Fatalf("below the fix: exit %d, evaluated %d, findings %d; want 1, 1, 1\nskips %q", code, evaluated, findings, skips)
	}
	code, evaluated, findings, skips = scanOBOM(t, db, obom(osImage,
		obomPkg("pkg:rpm/redhat/bash@5.1.8-10.el9?arch=x86_64&distro=redhat-9.9&distro_name=rhel-9")))
	if code != 0 || evaluated != 1 || findings != 0 {
		t.Fatalf("at the fix: exit %d, evaluated %d, findings %d; want 0, 1, 0\nskips %q", code, evaluated, findings, skips)
	}
}

// Read as RHEL, the qualifier is held to D202 as rhel-9.9 is: beside a Rocky
// Linux declaration it names another distribution, and Rocky's advisories
// are not known to describe Red Hat's builds.
func TestRun_OBOMRedHatQualifierUnderAnotherDeclaration(t *testing.T) {
	db := vexDB(t, "Rocky Linux:9", vexAdv{"RLSA-2031:0033", "CVE-2031-9033", "bash", "5.1.8-10.el9"})
	const rocky = `{"type":"operating-system","name":"rocky","version":"9.9"}`
	for _, q := range []string{"rhel-9.9", "redhat-9.9"} {
		code, evaluated, findings, skips := scanOBOM(t, db, obom(rocky,
			obomPkg("pkg:rpm/redhat/bash@5.1.8-9.el9?arch=x86_64&distro="+q)))
		if code != 2 || evaluated != 0 || findings != 0 || len(skips) != 1 || !strings.Contains(skips[0], "Red Hat:9 (its distro qualifier "+q+")") {
			t.Errorf("%s: exit %d, evaluated %d, findings %d, skips %q; want 2, 0, 0 and the contradiction named", q, code, evaluated, findings, skips)
		}
	}
}

// An epoch written in the version and again in the qualifier is one epoch.
// dbus 1:1.12.20-11.el9 is AT the fix: prefixed twice it read
// 1:1:1.12.20-11.el9, which is no version.
func TestRun_OBOMEpochWrittenTwiceIsOneEpoch(t *testing.T) {
	rh := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0034", "CVE-2031-9034", "dbus", "1:1.12.20-11.el9"})
	deb := vexDB(t, "Debian:12", vexAdv{"DEBIAN-2031-35", "CVE-2031-9035", "automake", "1:1.16.5-1.4"})
	for _, tc := range []struct {
		name, db, purl            string
		exit, evaluated, findings int
	}{
		{"rpm at the fix", rh, "pkg:rpm/redhat/dbus@1:1.12.20-11.el9?arch=x86_64&distro=rhel-9.9&epoch=1", 0, 1, 0},
		{"rpm below the fix", rh, "pkg:rpm/redhat/dbus@1:1.12.20-10.el9?arch=x86_64&distro=rhel-9.9&epoch=1", 1, 1, 1},
		{"deb at the fix", deb, "pkg:deb/debian/automake@1:1.16.5-1.4?arch=all&distro=debian-12&epoch=1", 0, 1, 0},
		{"deb below the fix", deb, "pkg:deb/debian/automake@1:1.16.5-1.3?arch=all&distro=debian-12&epoch=1", 1, 1, 1},
		// One number spelled two ways is still one epoch.
		{"a zero-padded qualifier", rh, "pkg:rpm/redhat/dbus@1:1.12.20-11.el9?arch=x86_64&distro=rhel-9.9&epoch=01", 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, evaluated, findings, skips := scanOBOM(t, tc.db, obom(obomPkg(tc.purl)))
			if code != tc.exit || evaluated != tc.evaluated || findings != tc.findings {
				t.Fatalf("exit %d, evaluated %d, findings %d; want %d, %d, %d\nskips %q",
					code, evaluated, findings, tc.exit, tc.evaluated, tc.findings, skips)
			}
		})
	}
}

// The same contradiction when the version is the component's and the purl
// has none: the component says epoch 2, the qualifier 1.
func TestRun_OBOMTwoEpochsInTheComponentVersion(t *testing.T) {
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0041", "CVE-2031-9041", "dbus", "1:1.12.20-11.el9"})
	comp := func(version, epoch string) string {
		return fmt.Sprintf(`{"type":"library","name":"dbus","version":%q,"purl":"pkg:rpm/redhat/dbus?arch=x86_64&distro=rhel-9.9&epoch=%s"}`, version, epoch)
	}
	code, evaluated, findings, skips := scanOBOM(t, db, obom(comp("2:1.12.20-10.el9", "1")))
	if code != 2 || evaluated != 0 || findings != 0 || len(skips) != 1 || !strings.Contains(skips[0], "epoch 2 in its version 2:1.12.20-10.el9 and epoch 1 in its purl's epoch qualifier") {
		t.Fatalf("two epochs: exit %d, evaluated %d, findings %d, skips %q; want 2, 0, 0 and both named", code, evaluated, findings, skips)
	}
	// Control: one epoch said twice is judged, below the fix.
	code, evaluated, findings, skips = scanOBOM(t, db, obom(comp("1:1.12.20-10.el9", "1")))
	if code != 1 || evaluated != 1 || findings != 1 {
		t.Fatalf("one epoch: exit %d, evaluated %d, findings %d; want 1, 1, 1\nskips %q", code, evaluated, findings, skips)
	}
}

// Two different epochs contradict each other. Neither is picked: at epoch 1
// the build is at the fix, at epoch 2 above it, at epoch 0 below.
func TestRun_OBOMTwoEpochsAreNotJudged(t *testing.T) {
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0036", "CVE-2031-9036", "dbus", "1:1.12.20-11.el9"})
	for _, format := range []string{"cyclonedx", "spdx"} {
		for _, q := range []string{"2", "0"} {
			purl := "pkg:rpm/redhat/dbus@1:1.12.20-11.el9?arch=x86_64&distro=rhel-9.9&epoch=" + q
			doc := obom(obomPkg(purl))
			if format == "spdx" {
				doc = fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-dbus","name":"dbus",
 "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":%q}]}]}`, purl)
			}
			code, rep, stderr := runSBOMJSON(t, db, writeSBOM(t, format, doc))
			want := "states epoch 1 in its version 1:1.12.20-11.el9 and epoch " + q + " in its purl's epoch qualifier"
			if code != 2 || rep.Summary.Evaluated != 0 || len(rep.Findings) != 0 || len(rep.Skipped) != 1 || !strings.Contains(rep.Skipped[0].Reason, want) {
				t.Errorf("%s epoch=%s: exit %d, evaluated %d, findings %d, skips %+v; want 2, 0, 0 and %q\n%s",
					format, q, code, rep.Summary.Evaluated, len(rep.Findings), rep.Skipped, want, stderr)
			}
		}
	}
}

// libssl3 is built from openssl and Debian's advisory names openssl. The
// parenthesised form carries the source version: bash 5.2.15-2+b13 is a
// rebuild of source 5.2.15-2, and a fix at 5.2.15-3~a sorts between them, so
// the binary's own version clears it and the source's does not (D41).
func TestRun_OBOMDebIsJudgedThroughItsSourceProperty(t *testing.T) {
	db := vexDB(t, "Debian:12",
		vexAdv{"DEBIAN-2031-37", "CVE-2031-9037", "openssl", "3.0.13-1~deb12u1"},
		vexAdv{"DEBIAN-2031-38", "CVE-2031-9038", "bash", "5.2.15-2+b5"})
	const libssl3 = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&distro_name=bookworm"
	const fixedSSL = "pkg:deb/debian/libssl3@3.0.13-1~deb12u1?arch=amd64&distro=debian-12&distro_name=bookworm"
	const bash = "pkg:deb/debian/bash@5.2.15-2%2Bb13?arch=amd64&distro=debian-12&distro_name=bookworm"
	for _, tc := range []struct {
		name, pkg                 string
		exit, evaluated, findings int
	}{
		{"a bare source name", obomPkg(libssl3, "cdx:deb:source", "openssl"), 1, 1, 1},
		{"the same build at the fix", obomPkg(fixedSSL, "cdx:deb:source", "openssl"), 0, 1, 0},
		{"no source stated: its own name", obomPkg(libssl3), 0, 1, 0},
		{"a source version below the fix", obomPkg(bash, "cdx:deb:source", "bash (5.2.15-2)"), 1, 1, 1},
		{"a source version at the fix", obomPkg(bash, "cdx:deb:source", "bash (5.2.15-2+b5)"), 0, 1, 0},
		{"a bare name is the binary's version", obomPkg(bash, "cdx:deb:source", "bash"), 0, 1, 0},
		{"the value repeated is one statement", obomPkg(libssl3, "cdx:deb:source", "openssl", "cdx:deb:source", "openssl"), 1, 1, 1},
		// Not dpkg's field: a name followed by something that is no
		// parenthesised version. Half of it is not taken, and the package is
		// not counted evaluated on the source it was not read from.
		{"a malformed value", obomPkg(libssl3, "cdx:deb:source", "openssl 3.0.11"), 2, 0, 0},
		{"an empty version", obomPkg(libssl3, "cdx:deb:source", "openssl ()"), 2, 0, 0},
		// The purl names another source: judged on neither (policy A).
		{"the purl's upstream differs", obomPkg(libssl3+"&upstream=zlib", "cdx:deb:source", "openssl"), 2, 0, 0},
		// Two sources: judged on neither.
		{"two different sources", obomPkg(libssl3, "cdx:deb:source", "openssl", "cdx:deb:source", "zlib"), 2, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, evaluated, findings, skips := scanOBOM(t, db, obom(osImage, tc.pkg))
			if code != tc.exit || evaluated != tc.evaluated || findings != tc.findings {
				t.Fatalf("exit %d, evaluated %d, findings %d; want %d, %d, %d\nskips %q",
					code, evaluated, findings, tc.exit, tc.evaluated, tc.findings, skips)
			}
		})
	}
}

// openssl-libs is built from openssl and Red Hat's record names openssl. The
// source's version-release is read from the file name: the row at the fix
// is clean, so keying the name and matching unconditionally cannot pass.
func TestRun_OBOMRPMIsJudgedThroughItsSourceProperty(t *testing.T) {
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0039", "CVE-2031-9039", "openssl", "3.5.1-2.el9"})
	libs := func(release string) string {
		return "pkg:rpm/redhat/openssl-libs@3.5.1-" + release + "?arch=x86_64&distro=redhat-9.9&distro_name=rhel-9"
	}
	for _, tc := range []struct {
		name, pkg                 string
		exit, evaluated, findings int
	}{
		{"source below the fix", obomPkg(libs("1.el9"), "cdx:rpm:sourceRpm", "openssl-3.5.1-1.el9.src.rpm"), 1, 1, 1},
		{"source at the fix", obomPkg(libs("2.el9"), "cdx:rpm:sourceRpm", "openssl-3.5.1-2.el9.src.rpm"), 0, 1, 0},
		{"no source stated: its own name", obomPkg(libs("1.el9")), 0, 1, 0},
		{"a bare name leaves the version out", obomPkg(libs("1.el9"), "cdx:rpm:sourceRpm", "openssl"), 1, 1, 1},
		{"a value that is no source rpm", obomPkg(libs("1.el9"), "cdx:rpm:sourceRpm", "openssl-3.5.1-1.el9"), 2, 0, 0},
		{"the purl's upstream differs", obomPkg(libs("1.el9")+"&upstream=zlib-1.2.11-40.el9.src.rpm", "cdx:rpm:sourceRpm", "openssl-3.5.1-1.el9.src.rpm"), 2, 0, 0},
		{"two different sources", obomPkg(libs("1.el9"), "cdx:rpm:sourceRpm", "openssl-3.5.1-1.el9.src.rpm", "cdx:rpm:sourceRpm", "zlib-1.2.11-40.el9.src.rpm"), 2, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, evaluated, findings, skips := scanOBOM(t, db, obom(osImage, tc.pkg))
			if code != tc.exit || evaluated != tc.evaluated || findings != tc.findings {
				t.Fatalf("exit %d, evaluated %d, findings %d; want %d, %d, %d\nskips %q",
					code, evaluated, findings, tc.exit, tc.evaluated, tc.findings, skips)
			}
		})
	}
}

// The source rpm's file name carries no epoch, and the document's main
// package supplies it (D153): dbus-libs is built from dbus, which the
// document lists at epoch 1, so the source is 1:1.12.20-10.el9 and clears an
// epoch-less fix of 99.0-1.el9. Read without the file name kept for that
// pass, the source is 1.12.20-10.el9 and both packages are reported.
func TestRun_OBOMRPMSourceTakesItsEpochFromTheDocument(t *testing.T) {
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0040", "CVE-2031-9040", "dbus", "99.0-1.el9"})
	const q = "?arch=x86_64&distro=redhat-9.9&distro_name=rhel-9&epoch=1"
	code, evaluated, findings, skips := scanOBOM(t, db, obom(osImage,
		obomPkg("pkg:rpm/redhat/dbus@1:1.12.20-10.el9"+q, "cdx:rpm:sourceRpm", "dbus-1.12.20-10.el9.src.rpm"),
		obomPkg("pkg:rpm/redhat/dbus-libs@1:1.12.20-10.el9"+q, "cdx:rpm:sourceRpm", "dbus-1.12.20-10.el9.src.rpm")))
	if code != 0 || evaluated != 2 || findings != 0 {
		t.Fatalf("exit %d, evaluated %d, findings %d; want 0, 2, 0\nskips %q", code, evaluated, findings, skips)
	}
}
