package scancmd

import (
	"fmt"
	"strings"
	"testing"
)

// Trivy names a distribution by its own family word, in the operating-system
// component and in the vendor half of the purl's distro qualifier. Measured
// 2026-12-23 on Trivy 0.74.0 documents of the public images: alma, oracle,
// amazon, cbl-mariner and redhat where os-release says almalinux, ol, amzn,
// mariner and rhel, and for Amazon Linux a release no os-release writes
// ("2023.12.20261217 (Amazon Linux)", "2 (Karoo)"). Every OS package of the
// first four was keyed to nothing: 159 of 159 of almalinux:9's.
//
// name, version and qualifier are what those documents hold.
var trivyFamilyRows = []struct {
	name, version, qualifier string
	id, versionID, key       string
}{
	{"alma", "9.9", "alma-9.9", "almalinux", "9.9", "AlmaLinux:9"},
	{"oracle", "9.9", "oracle-9.9", "ol", "9.9", "Oracle Linux:9"},
	{"amazon", "2023.12.20261217 (Amazon Linux)", "amazon-2023.12.20261217%20%28Amazon%20Linux%29", "amzn", "2023", "Amazon Linux:2023"},
	// The images before 2023.4 (2023.0.20230315.0 and 2023.3.20240108.0).
	{"amazon", "2023 (Amazon Linux)", "amazon-2023%20%28Amazon%20Linux%29", "amzn", "2023", "Amazon Linux:2023"},
	{"amazon", "2023 (AMAZON linux)", "amazon-2023%20%28AMAZON%20linux%29", "amzn", "2023", "Amazon Linux:2023"},
	{"amazon", "2 (Karoo)", "amazon-2%20%28Karoo%29", "amzn", "2", "Amazon Linux:2"},
	{"cbl-mariner", "2.0", "cbl-mariner-2.0", "mariner", "2.0", "Azure Linux:2"},
	{"redhat", "8.10", "redhat-8.10", "rhel", "8.10", "Red Hat:8"},
}

func TestRun_TrivyFamilyNamesKeyTheirDistribution(t *testing.T) {
	for _, tc := range trivyFamilyRows {
		db := qaDB(t, qaRec{"TFAM-0001", tc.key, "gadget", "9.0-1"})
		bare := "pkg:rpm/" + tc.name + "/gadget@1.0-1?arch=x86_64"
		qualified := bare + "&distro=" + tc.qualifier
		osComponent := fmt.Sprintf(`{"type":"operating-system","name":%q,"version":%q},`, tc.name, tc.version)
		cdx := func(os, purl string) string {
			return writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`+os+
				`{"type":"library","name":"gadget","version":"1.0-1","purl":"`+purl+`"}]}`)
		}
		for shape, sbom := range map[string]string{
			"component and qualifier": cdx(osComponent, qualified),
			"component alone":         cdx(osComponent, bare),
			"qualifier alone":         cdx("", qualified),
			"SPDX, qualifier": writeSBOM(t, "spdx", `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[`+
				`{"SPDXID":"SPDXRef-g","name":"gadget","externalRefs":[`+spdxRef(qualified)+`]}]}`),
		} {
			code, doc, stderr := runSBOMJSON(t, db, sbom)
			if code != 0 || len(doc.Findings) != 1 || doc.Findings[0].Package.Ecosystem != tc.key {
				t.Errorf("%s %s, %s: exit %d findings %+v, want one under %s\nstderr: %s", tc.name, tc.version, shape, code, doc.Findings, tc.key, stderr)
			}
			if !strings.HasPrefix(shape, "component") {
				continue
			}
			if d := doc.Distro; d == nil || d.ID != tc.id || d.VersionID != tc.versionID {
				t.Errorf("%s %s, %s: distro %+v, want %s %s", tc.name, tc.version, shape, d, tc.id, tc.versionID)
			}
		}
	}
}

// What holds for an os-release ID holds for Trivy's word for it, and a word
// or a release that was not measured is read as nothing.
func TestRun_TrivyFamilyNamesAreHeldToTheSameChecks(t *testing.T) {
	db := qaDB(t,
		qaRec{"TFAM-0001", "AlmaLinux:9", "gadget", "9.0-1"},
		qaRec{"TFAM-0002", "Oracle Linux:9", "gadget", "9.0-1"},
		qaRec{"TFAM-0003", "Red Hat:9", "gadget", "9.0-1"},
		qaRec{"TFAM-0004", "Amazon Linux:2023", "gadget", "9.0-1"},
		qaRec{"TFAM-0007", "Amazon Linux:2", "gadget", "9.0-1"},
		qaRec{"TFAM-0005", "Debian:12", "gadget", "9.0-1"},
		qaRec{"TFAM-0006", "AlmaLinux:2", "gadget", "9.0-1"},
	)
	for _, tc := range []struct {
		label, osName, osVersion, purl string
		key                            string // the finding's, "" for not evaluated
		reason                         string
	}{
		// D198: a package of another format.
		{"a deb under alma", "alma", "9.9", "pkg:deb/debian/gadget@1.0-1?arch=amd64", "", "whose advisories are written for rpm packages"},
		// D202: a package of another distribution, by either spelling.
		{"oracle's qualifier under alma", "alma", "9.9", "pkg:rpm/oracle/gadget@1.0-1?arch=x86_64&distro=oracle-9.9", "", "Oracle Linux:9"},
		{"alma's qualifier under os-release's ol", "ol", "9.9", "pkg:rpm/alma/gadget@1.0-1?arch=x86_64&distro=alma-9.9", "", "AlmaLinux:9"},
		{"alma's qualifier under redhat", "redhat", "9.9", "pkg:rpm/alma/gadget@1.0-1?arch=x86_64&distro=alma-9.9", "Red Hat:9", ""},
		// D166: a name that is no known distribution declares nothing, and
		// the package's own qualifier keys it.
		{"a name that only starts with a family", "alma-tools", "9.9", "pkg:rpm/oracle/gadget@1.0-1?arch=x86_64&distro=oracle-9.9", "Oracle Linux:9", ""},
		{"a family Trivy was not measured to write", "amazonlinux", "2023", "pkg:rpm/oracle/gadget@1.0-1?arch=x86_64&distro=oracle-9.9", "Oracle Linux:9", ""},
		// A release text that was not measured names no release.
		{"amazon, an unmeasured release", "amazon", "2023 (something else)", "pkg:rpm/amazon/gadget@1.0-1?arch=x86_64", "", ""},
		{"amazon, half of the dated release", "amazon", "2023.3 (Amazon Linux)", "pkg:rpm/amazon/gadget@1.0-1?arch=x86_64", "", ""},
		{"amazon, the generation alone, unkeyed", "amazon", "2022 (Amazon Linux)", "pkg:rpm/amazon/gadget@1.0-1?arch=x86_64", "", ""},
		{"amazon, the other generation's words", "amazon", "2023 (Karoo)", "pkg:rpm/amazon/gadget@1.0-1?arch=x86_64", "", ""},
		{"amazon, words after it", "amazon", "2023 (Amazon Linux) x", "pkg:rpm/amazon/gadget@1.0-1?arch=x86_64", "", ""},
		{"amazon, an unkeyed generation", "amazon", "2022.0.20230118 (Amazon Linux)", "pkg:rpm/amazon/gadget@1.0-1?arch=x86_64", "", ""},
		{"a bare family qualifier", "os-image", "5.15", "pkg:rpm/alma/gadget@1.0-1?arch=x86_64&distro=alma-", "", ""},
		// Amazon's release text is Amazon's alone.
		{"alma, Amazon's release text", "alma", "2 (Karoo)", "pkg:rpm/alma/gadget@1.0-1?arch=x86_64", "", ""},
	} {
		_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", trivyBOM(tc.osName, tc.osVersion, tc.purl, "gadget", "1.0-1", "")))
		if tc.key != "" {
			if len(doc.Findings) != 1 || doc.Findings[0].Package.Ecosystem != tc.key {
				t.Errorf("%s: findings %+v, want one under %s\nstderr: %s", tc.label, doc.Findings, tc.key, stderr)
			}
			continue
		}
		if len(doc.Findings) != 0 || len(doc.Skipped) != 1 || doc.Summary.Evaluated != 0 || !strings.Contains(doc.Skipped[0].Reason, tc.reason) {
			t.Errorf("%s: findings %d evaluated %d skipped %+v, want one not evaluated naming %q\nstderr: %s",
				tc.label, len(doc.Findings), doc.Summary.Evaluated, doc.Skipped, tc.reason, stderr)
		}
	}
}

// A generation of Amazon Linux that is not read is reported as the document
// writes it: Amazon Linux 2022 has no advisory key by either spelling, so the
// verdict alone does not show whether its text was read.
func TestRun_TrivyAmazonTextOfAnotherGenerationIsLeftAsWritten(t *testing.T) {
	db := qaDB(t, qaRec{"TFAM-0001", "Amazon Linux:2023", "gadget", "9.0-1"})
	for _, text := range []string{"2022 (Amazon Linux)", "2022.0.20230118 (Amazon Linux)"} {
		_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", trivyBOM("amazon", text, "pkg:rpm/amazon/gadget@1.0-1?arch=x86_64", "gadget", "1.0-1", "")))
		if d := doc.Distro; d == nil || d.VersionID != text {
			t.Errorf("%s: distro %+v, want the release as written\nstderr: %s", text, d, stderr)
		}
	}
}

// syft's properties beside Trivy's names state the same release, not two.
func TestRun_TrivyFamilyNamesAgreeWithOSReleaseProperties(t *testing.T) {
	for _, tc := range trivyFamilyRows {
		db := qaDB(t, qaRec{"TFAM-0001", tc.key, "gadget", "9.0-1"})
		_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`+
			`{"type":"operating-system","name":%q,"version":%q,"properties":[{"name":"syft:distro:id","value":%q},{"name":"syft:distro:versionID","value":%q}]},`+
			`{"type":"library","name":"gadget","purl":"pkg:rpm/x/gadget@1.0-1?arch=x86_64"}]}`, tc.name, tc.version, tc.id, tc.versionID)))
		if len(doc.Findings) != 1 || doc.Findings[0].Package.Ecosystem != tc.key {
			t.Errorf("%s %s: findings %+v, want one under %s\nstderr: %s", tc.name, tc.version, doc.Findings, tc.key, stderr)
		}
	}
}
