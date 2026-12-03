package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-03 A1, K1, A4, I6: a waiver of one CVE a notice bundles waives
// that CVE alone, whichever way the CVE is spelled and however the provider
// lists it, and the waived CVE's signals stop speaking for the notice.

func oneRecordDB(t *testing.T, eco, pkg, fixed string, a advisory.Advisory, ratings ...advisory.Rating) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	a.Kind = advisory.KindVulnerability
	a.Affected = []advisory.Affected{{Ecosystem: eco, Name: pkg, Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}}
	if err := w.Put(a); err != nil {
		t.Fatal(err)
	}
	for _, r := range ratings {
		if err := w.PutRating(r); err != nil {
			t.Fatal(err)
		}
	}
	meta := store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}
	if len(ratings) > 0 {
		meta.Ratings = map[string]store.Provenance{"KEV": {}, "EPSS": {}}
	}
	if err := w.SetMeta(meta); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

type qaRun struct {
	code int
	doc  report.Document
	out  string
}

func runQA(t *testing.T, db, sbom string, opts Options) qaRun {
	t.Helper()
	if opts.Output == "" {
		opts.Output = "json"
	}
	if opts.IgnoreFile == "" {
		opts.IgnoreFile = IgnoreNone
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, sbom, opts, &out, &errOut)
	r := qaRun{code: code, out: out.String()}
	if opts.Output == "json" {
		if err := json.Unmarshal(out.Bytes(), &r.doc); err != nil {
			t.Fatalf("decode: %v (stderr: %s)", err, errOut.String())
		}
	}
	return r
}

func vexOn(t *testing.T, purl, cve string) string {
	t.Helper()
	return writeVEX(t, strings.Replace(vexStatus(cve, "not_affected", "2026-01-01T00:00:00Z"), "pkg:apk/alpine/openssl", purl, 1))
}

// A1: a USN's upstream spells each CVE twice, CVE-... and UBUNTU-CVE-....
func TestRun_A1_OneCVEOfAUSNIsWaivedWhicheverWayItIsSpelled(t *testing.T) {
	const eco, purl = "Ubuntu:22.04:LTS", "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.9?arch=amd64&distro=ubuntu-22.04"
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"openssl","version":"3.0.2-0ubuntu1.9","purl":"`+purl+`"}]}`)
	for _, upstream := range [][]string{
		{cveA, cveB, "UBUNTU-" + cveA, "UBUNTU-" + cveB},
		{"UBUNTU-" + cveA, "UBUNTU-" + cveB},
	} {
		db := oneRecordDB(t, eco, "openssl", "3.0.2-0ubuntu1.10", advisory.Advisory{ID: "USN-1-1", Database: "USN", Upstream: upstream})
		for _, id := range []string{cveA, "UBUNTU-" + cveA} {
			for _, how := range []string{"ignore", "vex"} {
				opts := Options{FailOnUnknown: true}
				if how == "ignore" {
					opts.IgnoreFile = ignoreRules(t, id)
				} else {
					opts.VEXFiles = []string{vexOn(t, "pkg:deb/ubuntu/openssl", id)}
				}
				r := runQA(t, db, sbom, opts)
				if r.code != 1 || len(r.doc.Findings) != 1 || len(r.doc.Suppressed) != 0 {
					t.Errorf("%v %s %s: exit %d, %d live, %d suppressed; want the sibling CVE live, exit 1", upstream, how, id, r.code, len(r.doc.Findings), len(r.doc.Suppressed))
					continue
				}
				if w := r.doc.Findings[0].Waived; len(w) != 1 || w[0].CVE != cveA {
					t.Errorf("%v %s %s: waived %+v, want %s alone", upstream, how, id, w, cveA)
				}
			}
		}
	}
	db := oneRecordDB(t, eco, "openssl", "3.0.2-0ubuntu1.10", advisory.Advisory{
		ID: "USN-1-1", Database: "USN", Upstream: []string{cveA, cveB, "UBUNTU-" + cveA, "UBUNTU-" + cveB}})
	// The notice's own id still waives the whole notice.
	r := runQA(t, db, sbom, Options{FailOnUnknown: true, IgnoreFile: ignoreRules(t, "USN-1-1")})
	if r.code != 0 || len(r.doc.Findings) != 0 || len(r.doc.Suppressed) != 1 {
		t.Errorf("USN-1-1: exit %d, %d live, %d suppressed; want the notice suppressed", r.code, len(r.doc.Findings), len(r.doc.Suppressed))
	}
}

// K1: Arch's AVG lists the CVEs of its group as aliases.
func TestRun_K1_OneCVEOfAnArchGroupIsWaivedAlone(t *testing.T) {
	const eco, purl = "Arch:rolling", "pkg:alpm/arch/poppler-qt6@22.08.0-1?arch=x86_64&upstream=poppler&distro=arch-rolling"
	db := oneRecordDB(t, eco, "poppler-qt6", "22.08.0-2", advisory.Advisory{
		ID: "AVG-2812", Database: "ASA", Aliases: []string{"CVE-2022-27337", "CVE-2022-38784"}})
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"poppler-qt6","version":"22.08.0-1","purl":"`+purl+`"}]}`)
	for _, how := range []string{"ignore", "vex"} {
		opts := Options{FailOnUnknown: true}
		if how == "ignore" {
			opts.IgnoreFile = ignoreRules(t, "CVE-2022-27337")
		} else {
			opts.VEXFiles = []string{vexOn(t, "pkg:alpm/arch/poppler-qt6", "CVE-2022-27337")}
		}
		r := runQA(t, db, sbom, opts)
		if r.code != 1 || len(r.doc.Findings) != 1 {
			t.Errorf("%s CVE-2022-27337: exit %d, %d live; want AVG-2812 live for CVE-2022-38784, exit 1", how, r.code, len(r.doc.Findings))
		}
	}
	for _, ids := range [][]string{{"AVG-2812"}, {"CVE-2022-27337", "CVE-2022-38784"}} {
		r := runQA(t, db, sbom, Options{FailOnUnknown: true, IgnoreFile: ignoreRules(t, ids...)})
		if r.code != 0 || len(r.doc.Findings) != 0 {
			t.Errorf("%v: exit %d, %d live; want the group suppressed", ids, r.code, len(r.doc.Findings))
		}
	}
}

// A4: the KEV listing and EPSS score of a waived bundled CVE no longer trip
// the gates; the other CVE's waiver leaves them tripping.
func TestRun_A4_AWaivedCVEsKEVAndEPSSDoNotGate(t *testing.T) {
	db := oneRecordDB(t, "Alpine:v3.19", "openssl", "3.1.4-r99", advisory.Advisory{ID: erratumID, Database: "TEST", Related: []string{cveA, cveB}},
		advisory.Rating{CVE: cveA, Source: "KEV", KEV: true},
		advisory.Rating{CVE: cveA, Source: "EPSS", EPSS: 0.95, EPSSModel: "v4"})
	threshold := 0.9
	for _, tc := range []struct {
		waiver   string
		wantKEV  int
		wantCode int
	}{{"", 1, 1}, {cveA, 0, 0}, {cveB, 1, 1}} {
		for _, gate := range []string{"kev", "epss"} {
			opts := Options{FailOnKEV: gate == "kev"}
			if gate == "epss" {
				opts.FailOnEPSS = &threshold
			}
			if tc.waiver != "" {
				opts.IgnoreFile = ignoreRules(t, tc.waiver)
			}
			r := runQA(t, db, bundledSBOM(t), opts)
			if len(r.doc.Findings) != 1 || r.doc.Summary.KnownExploited != tc.wantKEV || r.code != tc.wantCode {
				t.Errorf("waiver %q gate %s: %d live, knownExploited %d, exit %d; want 1 live, %d, exit %d",
					tc.waiver, gate, len(r.doc.Findings), r.doc.Summary.KnownExploited, r.code, tc.wantKEV, tc.wantCode)
			}
		}
	}
}

// I6: the SARIF message says the result stands for other CVEs only when one
// is left.
func TestRun_I6_SARIFSaysOtherCVEsRemainOnlyWhenOneDoes(t *testing.T) {
	db := erratumDB(t)
	for _, tc := range []struct {
		ids       []string
		wantRest  bool
		wantWaive bool
	}{{[]string{cveA}, true, true}, {[]string{cveA, cveB}, false, true}} {
		r := runQA(t, db, bundledSBOM(t), Options{Output: "sarif", IgnoreFile: ignoreRules(t, tc.ids...)})
		rest := strings.Contains(r.out, "reported for the other CVEs it bundles")
		all := strings.Contains(r.out, "every CVE it bundles is waived")
		if rest != tc.wantRest || all == tc.wantRest {
			t.Errorf("%v: 'other CVEs' %v, 'every CVE' %v; want %v, %v", tc.ids, rest, all, tc.wantRest, !tc.wantRest)
		}
	}
}
