package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/version"
)

// The tail Rocky's cloud kernel adds (D71 revised). The callers' tests are in
// internal/scancmd (rocky_cloud_kernel_test.go); these are the spellings.
func TestRockyCloudBuild(t *testing.T) {
	for v, want := range map[string]bool{
		"4.18.0-425.10.1.el8_7.cloud":         true,
		"0:4.18.0-553.180.1.el8_10.cloud.0.1": true,
		"5.14.0-427.24.1.el9_4.cloud.3.0":     true,
		"5.14.0-362.24.1.el9_3.cloud.0.6":     true,
		// A mainline build, and Rocky's own rebuild suffix.
		"4.18.0-553.180.1.el8_10":   false,
		"5.14.0-162.12.1.el9_1.0.2": false,
		"":                          false,
		// The word anywhere but at the end of the release, or followed by
		// anything but numbers.
		"1.0-1.cloud.el8":    false,
		"1.0-1.el8.cloudy":   false,
		"1.0-1.el8.cloud.x":  false,
		"1.0-1.el8.cloud.1a": false,
		"1.0-1.el8cloud":     false,
		"cloud-init-23.4-7":  false,
	} {
		if got := rockyCloudBuild(v); got != want {
			t.Errorf("rockyCloudBuild(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestRockyMainlineComparer(t *testing.T) {
	c := rockyMainlineComparer{inner: version.RPM{}}
	for _, tc := range []struct {
		a, b string
		want int
	}{
		// A mainline build against the cloud rebuild of the same build.
		{"4.18.0-553.180.1.el8_10", "0:4.18.0-553.180.1.el8_10.cloud.0.1", 0},
		{"4.18.0-553.123.1.el8_10", "0:4.18.0-553.180.1.el8_10.cloud.0.1", -1},
		{"4.18.0-553.181.1.el8_10", "0:4.18.0-553.180.1.el8_10.cloud.0.1", 1},
		{"4.18.0-425.13.1.el8_7", "0:4.18.0-425.13.1.el8_7.cloud", 0},
		// Two records' bounds are ordered by the builds they were rebuilt
		// from.
		{"0:4.18.0-553.123.1.el8_10.cloud.0.1", "0:4.18.0-553.180.1.el8_10", -1},
		// Rocky's own rebuild suffix is not the tail, and stays.
		{"5.14.0-162.12.1.el9_1.0.2", "0:5.14.0-162.12.1.el9_1.cloud.0.1", 1},
		// Nothing to cut: the inner order.
		{"1.0-1.el8", "1.0-2.el8", -1},
	} {
		got, err := c.Compare(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tc.a, tc.b, got, err, tc.want)
		}
	}
}

// The advice (D197) holds a version against every entry of the record with
// the comparer the entry was judged with. A record's second entry is judged
// for advice alone, and has to be read at the mainline build too: left as
// written, the mainline fix of the first entry would be said not to clear
// the record, and the cloud build advised to a package that cannot install
// it.
func TestMatch_AdviceReadsACloudEntryAtItsMainlineBuildToo(t *testing.T) {
	entry := func(fixed string, arch string) advisory.Affected {
		return advisory.Affected{Ecosystem: "Rocky Linux:8", Name: "kernel", Arches: []string{arch},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}
	}
	// The two entries are scoped differently, so they are not merged into
	// one (coalesceAffected) and the second is held against the advice alone.
	second := entry("0:4.18.0-553.180.1.el8_10.cloud.0.1", "")
	second.Arches = nil
	adv := advisory.Advisory{ID: "RXSA-TWO-ENTRIES", Kind: advisory.KindVulnerability,
		Affected: []advisory.Affected{entry("0:4.18.0-553.180.1.el8_10", "x86_64"), second}}
	s := fakeStore{byKey: map[string][]advisory.Advisory{"Rocky Linux:8\x00kernel": {adv}}}
	p := pkg("kernel", "4.18.0-553.123.1.el8_10", "Rocky Linux:8")
	p.Arch = "x86_64"
	res, err := New(s).Match(pkgmeta.Target{Packages: []pkgmeta.Package{p}})
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("Findings = %d (skipped %+v), want 1", len(res.Findings), res.Skipped)
	}
	f := res.Findings[0]
	if f.Evidence.Fixed != "0:4.18.0-553.180.1.el8_10" || f.AdvisedFix != "" || f.FixUnverified {
		t.Errorf("fix %q, advised %q, unverified %v; want the mainline build to stand as the fix that clears the record",
			f.Evidence.Fixed, f.AdvisedFix, f.FixUnverified)
	}
}
