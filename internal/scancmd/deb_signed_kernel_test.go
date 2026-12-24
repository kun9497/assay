package scancmd

import (
	"sort"
	"strings"
	"testing"
)

// The kernel image a Debian or Ubuntu host installs is built from a signing
// template: Debian's linux-image-6.1.0-18-amd64 states the source
// linux-signed-amd64 (6.1.76+1), Ubuntu's linux-image-5.15.0-91-generic the
// source linux-signed. The advisories are written against the unsigned
// source -- 16,973 records under Debian:12's linux, none under any of the
// 100 signing templates of four releases (measured 2026-12-24) -- so the
// installed kernel was looked up under two names that reach nothing, counted
// as evaluated, and reported clean.
//
// The template is read as the source it signs, and the package's own version
// is compared: of 2,640 kernel binaries measured, 2,625 carry a version of
// the unsigned source and 15 that version with the +N of a re-signed image,
// while the template's own version is another string (Debian writes
// 6.1.76+1 for 6.1.76-1).
func TestRun_ASignedKernelIsJudgedByTheSourceItSigns(t *testing.T) {
	for _, tc := range []struct {
		name     string
		eco      string
		unsigned string // the source the records are written against
		fixed    string
		purl     string
		version  string
		affected bool
	}{
		{"debian: below the fix", "Debian:12", "linux", "6.1.90-1",
			"pkg:deb/debian/linux-image-6.1.0-18-amd64@6.1.76-1?arch=amd64&distro=debian-12&upstream=linux-signed-amd64%406.1.76%2B1", "6.1.76-1", true},
		{"debian: at the fix", "Debian:12", "linux", "6.1.76-1",
			"pkg:deb/debian/linux-image-6.1.0-18-amd64@6.1.76-1?arch=amd64&distro=debian-12&upstream=linux-signed-amd64%406.1.76%2B1", "6.1.76-1", false},
		// The template's own version, 6.1.76+1, sorts above 6.1.76-2: read
		// in place of the binary's it would call this kernel fixed.
		{"debian: one revision below the fix", "Debian:12", "linux", "6.1.76-2",
			"pkg:deb/debian/linux-image-6.1.0-18-amd64@6.1.76-1?arch=amd64&distro=debian-12&upstream=linux-signed-amd64%406.1.76%2B1", "6.1.76-1", true},
		// A second kernel line of one release has a template of its own.
		{"debian: the 6.12 line", "Debian:12", "linux-6.12", "6.12.130-1~deb12u1",
			"pkg:deb/debian/linux-image-6.12-amd64@6.12.122-1~deb12u1?arch=amd64&distro=debian-12&upstream=linux-signed-6.12-amd64%406.12.122%2B1~deb12u1", "6.12.122-1~deb12u1", true},
		{"debian: the 6.12 line is not the main one", "Debian:12", "linux", "6.12.130-1~deb12u1",
			"pkg:deb/debian/linux-image-6.12-amd64@6.12.122-1~deb12u1?arch=amd64&distro=debian-12&upstream=linux-signed-6.12-amd64%406.12.122%2B1~deb12u1", "6.12.122-1~deb12u1", false},

		{"ubuntu: below the fix", "Ubuntu:22.04:LTS", "linux", "5.15.0-92.102",
			"pkg:deb/ubuntu/linux-image-5.15.0-91-generic@5.15.0-91.101?arch=amd64&distro=ubuntu-22.04&upstream=linux-signed", "5.15.0-91.101", true},
		{"ubuntu: at the fix", "Ubuntu:22.04:LTS", "linux", "5.15.0-91.101",
			"pkg:deb/ubuntu/linux-image-5.15.0-91-generic@5.15.0-91.101?arch=amd64&distro=ubuntu-22.04&upstream=linux-signed", "5.15.0-91.101", false},
		// A flavour's template signs the flavour's own source.
		{"ubuntu: a flavour", "Ubuntu:22.04:LTS", "linux-hwe-6.8", "6.8.0-101.101~22.04.1",
			"pkg:deb/ubuntu/linux-image-6.8.0-100-generic@6.8.0-100.100~22.04.1?arch=amd64&distro=ubuntu-22.04&upstream=linux-signed-hwe-6.8", "6.8.0-100.100~22.04.1", true},
		{"ubuntu: a flavour is not the main line", "Ubuntu:22.04:LTS", "linux", "6.8.0-101.101~22.04.1",
			"pkg:deb/ubuntu/linux-image-6.8.0-100-generic@6.8.0-100.100~22.04.1?arch=amd64&distro=ubuntu-22.04&upstream=linux-signed-hwe-6.8", "6.8.0-100.100~22.04.1", false},
		// A re-signed image carries +N after the kernel's version (15 of the
		// 2,487 Ubuntu binaries measured) and is still that kernel.
		{"ubuntu: a re-signed image at the fix", "Ubuntu:22.04:LTS", "linux", "5.15.0-91.101",
			"pkg:deb/ubuntu/linux-image-5.15.0-91-generic@5.15.0-91.101%2B1?arch=amd64&distro=ubuntu-22.04&upstream=linux-signed", "5.15.0-91.101+1", false},
		{"ubuntu: a re-signed image below the fix", "Ubuntu:22.04:LTS", "linux", "5.15.0-92.102",
			"pkg:deb/ubuntu/linux-image-5.15.0-91-generic@5.15.0-91.101%2B1?arch=amd64&distro=ubuntu-22.04&upstream=linux-signed", "5.15.0-91.101+1", true},
	} {
		db := rangeDB(t, tc.eco, rangeAdv{"KERNEL-RECORD", tc.unsigned, tc.fixed})
		name := tc.purl[strings.LastIndex(tc.purl[:strings.Index(tc.purl, "@")], "/")+1 : strings.Index(tc.purl, "@")]
		for _, format := range []string{"cyclonedx", "spdx"} {
			code, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, format, onePurl(format, name, tc.version, tc.purl)))
			if len(doc.Skipped) != 0 || doc.Summary.Evaluated != 1 {
				t.Errorf("%s, %s: skipped %+v evaluated %d, want the package judged\nstderr: %s", tc.name, format, doc.Skipped, doc.Summary.Evaluated, stderr)
				continue
			}
			if !tc.affected {
				if code != 0 || len(doc.Findings) != 0 {
					t.Errorf("%s, %s: exit %d findings %d, want clean", tc.name, format, code, len(doc.Findings))
				}
				continue
			}
			if code != 1 || len(doc.Findings) != 1 {
				t.Errorf("%s, %s: exit %d findings %d, want the kernel record reported\nstderr: %s", tc.name, format, code, len(doc.Findings), stderr)
				continue
			}
			f := doc.Findings[0]
			if f.MatchedName != tc.unsigned {
				t.Errorf("%s, %s: reached under %q, want the unsigned source %q", tc.name, format, f.MatchedName, tc.unsigned)
			}
			// D10: the package line shows the template as the source, so the
			// evidence has to say why a record of another name applies, and
			// that the version compared is the package's own.
			template := f.Package.Source
			if template == nil || !strings.Contains(f.Evidence.Reason, `the signing template "`+template.Name+`"`) ||
				!strings.Contains(f.Evidence.Reason, `stands for the source package "`+tc.unsigned+`"`) {
				t.Errorf("%s, %s: reason %q, want it to name the template and the source it stands for", tc.name, format, f.Evidence.Reason)
			}
			if strings.Contains(f.Evidence.Reason, "compared the source package") {
				t.Errorf("%s, %s: reason %q claims the source's version was compared; the package's own was", tc.name, format, f.Evidence.Reason)
			}
		}
	}
}

// What the rule does not reach. Each row holds a record under every name a
// wrong reading would look up, so the findings say which names were tried.
func TestRun_OnlyAKernelSigningTemplateIsReadAsAnotherSource(t *testing.T) {
	for _, tc := range []struct {
		name string
		eco  string
		purl string
		want []string
	}{
		// Another signed package: its own records are what the feed gives
		// (Ubuntu's tracker lists grub2-signed and shim-signed themselves).
		{"ubuntu: grub2-signed keeps its own name", "Ubuntu:22.04:LTS",
			"pkg:deb/ubuntu/grub-efi-amd64-signed@1.187.6%2B2.06-2ubuntu14.4?arch=amd64&distro=ubuntu-22.04&upstream=grub2-signed%401.187.6", []string{"grub2-signed"}},
		// A name that only begins like the template's.
		{"ubuntu: linux-signedness is no template", "Ubuntu:22.04:LTS",
			"pkg:deb/ubuntu/gadget@1.0-1?arch=amd64&distro=ubuntu-22.04&upstream=linux-signedness", []string{"linux-signedness"}},
		// Debian's template always ends in the architecture; with nothing
		// after "linux-signed" it is not Debian's spelling.
		{"debian: a bare linux-signed is not Debian's template", "Debian:12",
			"pkg:deb/debian/gadget@1.0-1?arch=amd64&distro=debian-12&upstream=linux-signed", []string{"linux-signed"}},
		// Other families have no such convention measured.
		{"alpine: no template rule", "Alpine:v3.19",
			"pkg:apk/alpine/gadget@1.0-r1?arch=x86_64&distro=alpine-3.19&upstream=linux-signed-amd64", []string{"gadget", "linux-signed-amd64"}},
	} {
		version := tc.purl[strings.Index(tc.purl, "@")+1 : strings.Index(tc.purl, "?")]
		version = strings.ReplaceAll(version, "%2B", "+")
		name := tc.purl[strings.LastIndex(tc.purl[:strings.Index(tc.purl, "@")], "/")+1 : strings.Index(tc.purl, "@")]
		// One open record under each name in play; the id is the name.
		var advs []rangeAdv
		for _, n := range []string{name, "linux", "linux-signed", "linux-signedness", "linux-signed-amd64", "grub2-signed", "grub2", "ness", "linuxness"} {
			advs = append(advs, rangeAdv{n, n, ""})
		}
		db := rangeDB(t, tc.eco, advs...)
		_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", onePurl("cyclonedx", name, version, tc.purl)))
		var got []string
		for _, f := range doc.Findings {
			got = append(got, f.Advisory.ID)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: looked up %v, want %v\nstderr: %s", tc.name, got, tc.want, stderr)
		}
	}
}
