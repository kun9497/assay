package azurelinux

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// N-DB-5. Each file's advisories are keyed by the release configured for
// its URL, and before this nothing read what the file says: the Azure
// Linux 3 OVAL served at the CBL-Mariner 2.0 URL was stored a second time
// under Azure Linux:2, fixed at 0:1.8.11-1.azl3, at exit 0. Every <evr> in
// both live files ends in its release's dist tag (2026-12-14: 11,302 of
// 11,302 .azl3, 5,535 of 5,535 .cm2), so a file one of whose values names
// another release is refused, named by its URL.
func TestFetch_AnOVALFileThatNamesAnotherReleaseIsRefused(t *testing.T) {
	azl3 := func() string {
		b := &ovalBuilder{}
		return b.doc("2026-12-13T13:07:20.077787034Z",
			definitionXML("97575", "python-webob fix", "CVE-2026-54770", "", "Medium",
				b.fixedCriterion("python-webob", "0:1.8.11-1.azl3")))
	}
	mariner := func(extra ...string) string {
		b := &ovalBuilder{}
		defs := []string{definitionXML("81615", "terraform fix", "CVE-2026-32287", "", "High",
			b.fixedCriterion("terraform", "0:1.3.2-30.cm2"))}
		for i, evr := range extra {
			defs = append(defs, definitionXML("8170"+string(rune('0'+i)), "stray", "CVE-2026-3229"+string(rune('0'+i)), "", "High",
				b.fixedCriterion("stray", evr)))
		}
		return b.doc("2026-05-06T13:07:20.548723963Z", defs...)
	}
	for _, tt := range []struct {
		name, azl3Body, m2Body string
		wantURL                string // "azl3" or "m2"
		want                   string
	}{
		{"Azure Linux 3's file at the CBL-Mariner 2.0 URL", azl3(), azl3(), "m2",
			"0:1.8.11-1.azl3 names Azure Linux 3"},
		{"CBL-Mariner 2.0's file at the Azure Linux 3 URL", mariner(), mariner(), "azl3",
			"0:1.3.2-30.cm2 names Azure Linux 2"},
		// One stray value in an otherwise-own file is enough.
		{"one Azure Linux 3 value in the CBL-Mariner 2.0 file", azl3(), mariner("0:2.0-1.azl3"), "m2",
			"0:2.0-1.azl3 names Azure Linux 3"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			azl3Srv := serveDoc(t, tt.azl3Body)
			defer azl3Srv.Close()
			m2Srv := serveDoc(t, tt.m2Body)
			defer m2Srv.Close()
			url := azl3Srv.URL
			key := "Azure Linux:3"
			if tt.wantURL == "m2" {
				url, key = m2Srv.URL, "Azure Linux:2"
			}
			var under []string
			_, err := New(Options{AZL3URL: azl3Srv.URL, Mariner2URL: m2Srv.URL}).
				Fetch(context.Background(), func(a advisory.Advisory) error {
					if a.Affected[0].Ecosystem == key {
						under = append(under, a.ID)
					}
					return nil
				})
			if err == nil {
				t.Fatal("Fetch accepted a file naming another release")
			}
			for _, w := range []string{"azurelinux: " + url + ": ", tt.want} {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %q, want it to contain %q", err, w)
				}
			}
			// Azure Linux 3 is fetched first and may have been emitted
			// already, as a failure of the second file's zero guard leaves
			// it; nothing reaches the key the refused file was asked for.
			if len(under) != 0 {
				t.Errorf("emitted %v under %s, the key of the refused file", under, key)
			}
		})
	}
}

// The real shapes the rule must accept: a dist tag inside the version that
// is not the trailing one (kata-containers 0:3.2.0.azl4-1.azl3 and
// 0:3.2.0.azl2-1.cm2), a release carrying both (0:2023.05.07-1.cm2.azl3), a
// value with no release segment (0:29.3.azl3, 0:1.22.3.cm2) and the
// 0:0.0.0.azl3 introduced sentinel. A value with no tag at all states no
// release and is counted (none measured).
func TestFetch_RealDistTagShapesAreAccepted(t *testing.T) {
	a := &ovalBuilder{}
	azl3 := a.doc("2026-12-13T13:07:20.077787034Z",
		definitionXML("35658", "kata", "CVE-2026-40001", "", "High", a.fixedCriterion("kata-containers", "0:3.2.0.azl4-1.azl3")),
		definitionXML("35126", "certifi", "CVE-2026-40002", "", "High", a.fixedCriterion("python-certifi", "0:2023.05.07-1.cm2.azl3")),
		definitionXML("45000", "nodash", "CVE-2026-40003", "", "High", a.fixedCriterion("demo", "0:29.3.azl3")),
		definitionXML("45001", "sentinel", "CVE-2026-40004", "", "High",
			a.introducedCriterion("golang", "0:0.0.0.azl3")+a.fixedCriterion("golang", "0:1.26.5-1.azl3")),
		definitionXML("45002", "untagged", "CVE-2026-40005", "", "High", a.fixedCriterion("other", "0:1.0-1")))
	m := &ovalBuilder{}
	m2 := m.doc("2026-05-06T13:07:20.548723963Z",
		definitionXML("34015", "kata", "CVE-2026-40011", "", "High", m.fixedCriterion("kata-containers-cc", "0:3.2.0.azl2-1.cm2")),
		definitionXML("34016", "nodash", "CVE-2026-40012", "", "High", m.fixedCriterion("golang", "0:1.22.3.cm2")))
	azl3Srv := serveDoc(t, azl3)
	defer azl3Srv.Close()
	m2Srv := serveDoc(t, m2)
	defer m2Srv.Close()

	var progress bytes.Buffer
	n := 0
	if _, err := New(Options{AZL3URL: azl3Srv.URL, Mariner2URL: m2Srv.URL, Progress: &progress}).
		Fetch(context.Background(), func(advisory.Advisory) error { n++; return nil }); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if n != 7 {
		t.Errorf("emitted %d advisories, want 7", n)
	}
	if want := "1 <evr> value(s) carried no .cmN/.azlN dist tag"; !strings.Contains(progress.String(), want) {
		t.Errorf("progress = %q, want it to contain %q", progress.String(), want)
	}
}

// Review after db37d0c3 (2026-12-15), item 7, the third check. An <evr> is
// already read without the white space around it, by the check and by the
// conversion: a padded value of another release is refused, and a padded
// value of the file's own release is stored as it would be unpadded. None of
// the 16,837 <evr> values of the two live files of 2026-12-14 carries any.
func TestFetch_WhiteSpaceAroundAnEVRDoesNotHideAnotherReleasesTag(t *testing.T) {
	for _, evr := range []string{"0:2.0-1.azl3 ", " 0:2.0-1.azl3", "\n\t0:2.0-1.azl3\n"} {
		b := &ovalBuilder{}
		m2 := b.doc("2026-05-06T13:07:20.548723963Z",
			definitionXML("81615", "terraform fix", "CVE-2026-32287", "", "High", b.fixedCriterion("terraform", "0:1.3.2-30.cm2")),
			definitionXML("81616", "stray", "CVE-2026-32288", "", "High", b.fixedCriterion("stray", evr)))
		a := &ovalBuilder{}
		azl3 := a.doc("2026-12-13T13:07:20.077787034Z",
			definitionXML("97575", "python-webob fix", "CVE-2026-54770", "", "Medium", a.fixedCriterion("python-webob", "0:1.8.11-1.azl3")))
		azl3Srv, m2Srv := serveDoc(t, azl3), serveDoc(t, m2)
		var under []string
		_, err := New(Options{AZL3URL: azl3Srv.URL, Mariner2URL: m2Srv.URL}).
			Fetch(context.Background(), func(a advisory.Advisory) error {
				if a.Affected[0].Ecosystem == "Azure Linux:2" {
					under = append(under, a.ID)
				}
				return nil
			})
		azl3Srv.Close()
		m2Srv.Close()
		if err == nil || !strings.Contains(err.Error(), "(first: 0:2.0-1.azl3 names Azure Linux 3)") {
			t.Errorf("evr %q: err = %v, want it refused as Azure Linux 3's", evr, err)
		}
		if len(under) != 0 {
			t.Errorf("evr %q: emitted %v under Azure Linux:2", evr, under)
		}
	}

	a := &ovalBuilder{}
	azl3 := a.doc("2026-12-13T13:07:20.077787034Z",
		definitionXML("97575", "python-webob fix", "CVE-2026-54770", "", "Medium", a.fixedCriterion("python-webob", "\n  0:1.8.11-1.azl3 ")))
	m := &ovalBuilder{}
	m2 := m.doc("2026-05-06T13:07:20.548723963Z",
		definitionXML("81615", "terraform fix", "CVE-2026-32287", "", "High", m.fixedCriterion("terraform", "0:1.3.2-30.cm2")))
	azl3Srv, m2Srv := serveDoc(t, azl3), serveDoc(t, m2)
	defer azl3Srv.Close()
	defer m2Srv.Close()
	var fixed []string
	if _, err := New(Options{AZL3URL: azl3Srv.URL, Mariner2URL: m2Srv.URL}).
		Fetch(context.Background(), func(a advisory.Advisory) error {
			if a.Affected[0].Name == "python-webob" {
				for _, e := range a.Affected[0].Ranges[0].Events {
					if e.Fixed != "" {
						fixed = append(fixed, e.Fixed)
					}
				}
			}
			return nil
		}); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(fixed) != 1 || fixed[0] != "0:1.8.11-1.azl3" {
		t.Errorf("python-webob fixed at %q, want [0:1.8.11-1.azl3]", fixed)
	}
}
