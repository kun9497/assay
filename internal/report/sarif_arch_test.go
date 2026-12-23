package report

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
)

// What tells apart installs that share a version and a path: the
// architecture, then the purl, and each only where the fingerprint is still
// shared. want is each result's fingerprint as the rehashes of D55's base, so
// a fingerprint that was distinct before the two steps existed is held to the
// value it had.
func TestSARIF_InstallsStillSharedAreSeparatedByArchThenPURL(t *testing.T) {
	type install struct{ version, arch, purl string }
	finding := func(in install) matcher.Finding {
		return matcher.Finding{
			Package: pkgmeta.Package{Name: "libgadget", Version: in.version, Ecosystem: "Debian:12", Arch: in.arch, PURL: in.purl,
				Locations: []pkgmeta.Location{{Path: "var/lib/dpkg/status"}}},
			Advisory: advisory.Advisory{ID: "CVE-2031-7102"},
			Severity: severity.High,
		}
	}
	base := fingerprint(finding(install{}))
	byVersion := func(v string) string { return hash(base, v+"\x00var/lib/dpkg/status") }
	for _, tc := range []struct {
		name     string
		installs []install
		want     []string
	}{
		{"one install", []install{{"1.0", "amd64", "p:a"}}, []string{base}},
		{"two versions, already apart", []install{{"1.0", "amd64", "p:a"}, {"2.0", "i386", "p:b"}}, []string{byVersion("1.0"), byVersion("2.0")}},
		{"two architectures", []install{{"1.0", "amd64", "p:a"}, {"1.0", "i386", "p:b"}}, []string{hash(base, "amd64"), hash(base, "i386")}},
		{"one of them states no architecture", []install{{"1.0", "", "p:a"}, {"1.0", "i386", "p:b"}}, []string{base, hash(base, "i386")}},
		{"one architecture, two purls", []install{{"1.0", "amd64", "p:a"}, {"1.0", "amd64", "p:b"}}, []string{hash(base, "p:a"), hash(base, "p:b")}},
		{"only the pair the architecture leaves goes to the purl",
			[]install{{"1.0", "amd64", "p:a"}, {"1.0", "amd64", "p:b"}, {"1.0", "i386", "p:c"}},
			[]string{hash(hash(base, "amd64"), "p:a"), hash(hash(base, "amd64"), "p:b"), hash(base, "i386")}},
		{"alike in everything", []install{{"1.0", "amd64", "p:a"}, {"1.0", "amd64", "p:a"}}, []string{base, base}},
	} {
		// Once with every install active and once with the last one waived:
		// a suppressed result is separated by the same properties.
		for _, waive := range []bool{false, true} {
			var res matcher.Result
			for i, in := range tc.installs {
				if waive && i == len(tc.installs)-1 {
					res.Suppressed = append(res.Suppressed, matcher.Suppressed{Finding: finding(in), Reason: "r", Source: "vex"})
					continue
				}
				res.Findings = append(res.Findings, finding(in))
			}
			rs := resultsOf(t, run0(t, sarifOf(t, res, cyclonedx.Stats{})))
			if len(rs) != len(tc.want) {
				t.Fatalf("%s: %d results, want %d", tc.name, len(rs), len(tc.want))
			}
			for i, want := range tc.want {
				if got := rs[i]["partialFingerprints"].(map[string]any)[fingerprintKey]; got != want {
					t.Errorf("%s (last waived %v): result %d's fingerprint = %v, want %s", tc.name, waive, i, got, want)
				}
			}
		}
	}
}
