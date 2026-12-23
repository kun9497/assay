package scancmd

import (
	"strings"
	"testing"
)

// Two installs of one package at one version that differ only in
// architecture, one of them waived: the active result and the suppressed one
// carried one fingerprint, so a consumer that merges by it could show the
// waived state for the install that is still affected (review 2026-12-23;
// QA 2026-12-02 E13 had closed the same collision for two versions).
func TestRun_SARIFInstallsOfTwoArchitecturesAreTwoAlerts(t *testing.T) {
	db := qaDB(t, qaRec{"DEBIAN-CVE-2031-7101", "Debian:12", "libgadget", "3.0.9-1"})
	purl := func(arch string) string {
		return "pkg:deb/debian/libgadget@3.0.1-1?arch=" + arch + "&distro=debian-12"
	}
	scan := func(t *testing.T, vex []string, purls ...string) (active, waived []string) {
		t.Helper()
		var comps []string
		for _, p := range purls {
			comps = append(comps, `{"type":"library","name":"libgadget","version":"3.0.1-1","purl":"`+p+`"}`)
		}
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+strings.Join(comps, ",")+`]}`)
		s, _ := runSARIF(t, db, sbom, Options{VEXFiles: vex})
		for _, r := range s.Runs[0].Results {
			if !strings.HasPrefix(r.RuleID, "DEBIAN-CVE-2031-7101") {
				continue
			}
			fp := r.PartialFingerprints["assay/pkg-advisory/v1"]
			if fp == "" || fp != r.PartialFingerprints["primaryLocationLineHash"] {
				t.Errorf("fingerprints %v; want one value under both keys", r.PartialFingerprints)
			}
			if r.Suppressions != nil && len(*r.Suppressions) > 0 {
				waived = append(waived, fp)
			} else {
				active = append(active, fp)
			}
		}
		return active, waived
	}

	i386 := writeVEX(t, stmt("DEBIAN-CVE-2031-7101", product(purl("i386"))))
	active, waived := scan(t, []string{i386}, purl("amd64"), purl("i386"))
	if len(active) != 1 || len(waived) != 1 {
		t.Fatalf("%d active and %d waived results; want one of each", len(active), len(waived))
	}
	if active[0] == waived[0] {
		t.Errorf("the active and the waived install share the fingerprint %s", active[0])
	}
	// The document's order does not decide which fingerprint an install has.
	if a, w := scan(t, []string{i386}, purl("i386"), purl("amd64")); len(a) != 1 || len(w) != 1 || a[0] != active[0] || w[0] != waived[0] {
		t.Errorf("listed the other way round: active %v waived %v; want %v and %v", a, w, active, waived)
	}
	// The control: one install keeps the fingerprint it had, whichever
	// architecture it is.
	amd, _ := scan(t, nil, purl("amd64"))
	x86, _ := scan(t, nil, purl("i386"))
	if len(amd) != 1 || len(x86) != 1 || amd[0] != x86[0] {
		t.Errorf("one install alone: %v on amd64, %v on i386; want one value for both", amd, x86)
	}
}
