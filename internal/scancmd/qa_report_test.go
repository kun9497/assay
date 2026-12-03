package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-02/03 report group (C12, C14, E13, G7, J1, J3, K5, L7), driven
// through Run: each test asserts the document a consumer reads, so removing
// the call that produces the field turns it red.

const (
	qaRptAdv  = "GHSA-qa12-rpt0-0001"
	qaRptCVE  = "CVE-2031-12030"
	qaRptPkg  = "qa-left"
	qaRptPURL = "pkg:npm/qa-left@"
)

func qaRptDB(t *testing.T) string {
	t.Helper()
	return oneRecordDB(t, "npm", qaRptPkg, "9.0.0", advisory.Advisory{
		ID: qaRptAdv, Database: "GHSA", Aliases: []string{qaRptCVE},
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
	})
}

type qaSARIF struct {
	Runs []struct {
		Results []struct {
			RuleID       string             `json:"ruleId"`
			Suppressions *[]json.RawMessage `json:"suppressions"`
			Locations    []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			} `json:"locations"`
			PartialFingerprints map[string]string `json:"partialFingerprints"`
			Message             struct {
				Text string `json:"text"`
			} `json:"message"`
		} `json:"results"`
	} `json:"runs"`
}

func runSARIF(t *testing.T, db, target string, opts Options) (qaSARIF, int) {
	t.Helper()
	opts.Output = "sarif"
	if opts.IgnoreFile == "" {
		opts.IgnoreFile = IgnoreNone
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, target, opts, &out, &errOut)
	var s qaSARIF
	if err := json.Unmarshal(out.Bytes(), &s); err != nil || len(s.Runs) != 1 {
		t.Fatalf("stdout is not one-run SARIF (%v), exit %d:\n%s\nstderr: %s", err, code, out.String(), errOut.String())
	}
	return s, code
}

func npmSBOM(t *testing.T, versions ...string) string {
	t.Helper()
	var comps []string
	for _, v := range versions {
		comps = append(comps, `{"type":"library","name":"`+qaRptPkg+`","version":"`+v+`","purl":"`+qaRptPURL+v+`"}`)
	}
	return writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+strings.Join(comps, ",")+`]}`)
}

// C12: a lockfile under a directory named "#legacy" is pointed at by a URI
// that resolves to that file, not to "services/" plus a fragment; the plain
// path beside it is unchanged, and an unreadable lockfile under a "%" and a
// space is encoded the same way on the not-read result.
func TestRun_QA1202_C12_SARIFPathURIResolvesToTheFile(t *testing.T) {
	db := qaRptDB(t)
	root := t.TempDir()
	lock := `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/` + qaRptPkg + `":{"version":"1.0.0"}}}`
	for _, rel := range []string{"services/#legacy/package-lock.json", "services/plain/package-lock.json"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(lock), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bad := filepath.Join(root, "broken dir %41x", "package-lock.json")
	if err := os.MkdirAll(filepath.Dir(bad), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, _ := runSARIF(t, db, "dir:"+root, Options{})
	got := map[string]bool{}
	for _, r := range s.Runs[0].Results {
		uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		u, err := url.Parse(uri)
		if err != nil {
			t.Errorf("uri %q does not parse: %v", uri, err)
			continue
		}
		if u.Scheme != "" || u.Fragment != "" || u.RawQuery != "" {
			t.Errorf("uri %q parses with scheme %q, query %q, fragment %q; want a path alone", uri, u.Scheme, u.RawQuery, u.Fragment)
		}
		got[r.RuleID+" "+u.Path] = true
	}
	for _, want := range []string{
		qaRptAdv + "-" + qaRptPkg + " services/#legacy/package-lock.json",
		qaRptAdv + "-" + qaRptPkg + " services/plain/package-lock.json",
		"assay/not-read broken dir %41x/package-lock.json",
	} {
		if !got[want] {
			t.Errorf("no result resolving to %q; got %v", want, got)
		}
	}
}

// E13, J3, L7 on one SBOM: requests-style, one package at two versions with
// one advisory, a VEX statement waiving one version. The active and the
// suppressed result carry different fingerprints under both keys, every
// result carries GitHub's primaryLocationLineHash, and the active one carries
// an empty suppressions array beside the suppressed one's entry.
func TestRun_QA1202_E13_J3_L7_TwoInstallsOneWaived(t *testing.T) {
	db := qaRptDB(t)
	sbom := npmSBOM(t, "1.0.0", "2.0.0")
	vex := writeVEX(t, stmt(qaRptCVE, product(qaRptPURL+"2.0.0")))
	s, code := runSARIF(t, db, sbom, Options{VEXFiles: []string{vex}})
	if code != 0 {
		t.Errorf("exit = %d, want 0 (no gate)", code)
	}
	rs := s.Runs[0].Results
	if len(rs) != 2 {
		t.Fatalf("results = %d, want 2 (one active, one waived)", len(rs))
	}
	var active, waived int = -1, -1
	for i, r := range rs {
		if r.Suppressions == nil {
			t.Errorf("result %d (%s) has no suppressions property in a run that records suppressions (SARIF 3.27.23)", i, r.Message.Text)
			continue
		}
		if len(*r.Suppressions) == 0 {
			active = i
		} else {
			waived = i
		}
	}
	if active < 0 || waived < 0 {
		t.Fatalf("want one result with an empty suppressions array and one with an entry: %+v", rs)
	}
	if !strings.Contains(rs[active].Message.Text, " 1.0.0") || !strings.Contains(rs[waived].Message.Text, " 2.0.0") {
		t.Errorf("active %q / waived %q: the waiver landed on the wrong install", rs[active].Message.Text, rs[waived].Message.Text)
	}
	for _, key := range []string{"assay/pkg-advisory/v1", "primaryLocationLineHash"} {
		a, w := rs[active].PartialFingerprints[key], rs[waived].PartialFingerprints[key]
		if a == "" || w == "" || a == w {
			t.Errorf("%s: active %q, waived %q; want two distinct values", key, a, w)
		}
	}
	for _, r := range rs {
		if r.PartialFingerprints["primaryLocationLineHash"] != r.PartialFingerprints["assay/pkg-advisory/v1"] {
			t.Errorf("primaryLocationLineHash %q is not assay's fingerprint %q", r.PartialFingerprints["primaryLocationLineHash"], r.PartialFingerprints["assay/pkg-advisory/v1"])
		}
	}
	again, _ := runSARIF(t, db, sbom, Options{VEXFiles: []string{vex}})
	for i := range rs {
		if a, b := rs[i].PartialFingerprints, again.Runs[0].Results[i].PartialFingerprints; a["primaryLocationLineHash"] != b["primaryLocationLineHash"] {
			t.Errorf("result %d's fingerprint moved between two runs of one input: %q then %q", i, a["primaryLocationLineHash"], b["primaryLocationLineHash"])
		}
	}
}

// The controls: a package installed once keeps D55's version-free
// fingerprint, the same at 1.0.0 and 2.0.0 (an upgrade keeps the alert),
// carries primaryLocationLineHash, and in a run with nothing waived no result
// carries a suppressions property at all.
func TestRun_QA1202_E13_L7_OneInstallControls(t *testing.T) {
	db := qaRptDB(t)
	var prints []string
	for _, v := range []string{"1.0.0", "2.0.0"} {
		s, _ := runSARIF(t, db, npmSBOM(t, v), Options{})
		rs := s.Runs[0].Results
		if len(rs) != 1 {
			t.Fatalf("results = %d, want 1", len(rs))
		}
		if rs[0].Suppressions != nil {
			t.Errorf("a run with nothing waived carries suppressions %v; want the property absent", *rs[0].Suppressions)
		}
		if rs[0].PartialFingerprints["primaryLocationLineHash"] == "" {
			t.Errorf("no primaryLocationLineHash on %+v", rs[0])
		}
		prints = append(prints, rs[0].PartialFingerprints["assay/pkg-advisory/v1"])
	}
	if prints[0] != prints[1] {
		t.Errorf("one install's fingerprint moved with its version: %q then %q (D55)", prints[0], prints[1])
	}
}

func osSBOM(t *testing.T, id, version string) string {
	t.Helper()
	return writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
		`{"type":"operating-system","name":"`+id+`","version":"`+version+`","properties":[`+
		`{"name":"syft:distro:id","value":"`+id+`"},{"name":"syft:distro:versionID","value":"`+version+`"}]},`+
		`{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`)
}

// J1: Amazon Linux 1 and Ubuntu 9.10 have no advisory key, and their
// end-of-life rows were never read: EOL unknown, exit 0 under --fail-on-eol.
// The rows are read now; a release with no row stays unknown, a supported
// one passes.
func TestRun_QA1203_J1_AReleaseWithNoAdvisoryKeyIsJudgedByItsEOLRow(t *testing.T) {
	db := testDBWithEOLAsOf(t, []store.EOLRelease{
		{DistroID: "amzn", Release: "2018.03", EOLFrom: "2023-12-31", EOLLabel: "Security Support"},
		{DistroID: "amzn", Release: "2023", EOLFrom: "2029-06-30", EOLLabel: "Security Support", IsMaintained: true},
		{DistroID: "ubuntu", Release: "9.10", EOLFrom: "2011-04-30", EOLLabel: "Maintenance & Security Support"},
	}, time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC))
	pinClock(t, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	for _, tc := range []struct {
		id, version string
		code        int
		known       bool
	}{
		{"amzn", "2018.03", 1, true},
		{"ubuntu", "9.10", 1, true},
		{"amzn", "2023", 0, true},
		{"ubuntu", "4.04", 0, false},
	} {
		t.Run(tc.id+"-"+tc.version, func(t *testing.T) {
			r := runQA(t, db, "sbom:"+osSBOM(t, tc.id, tc.version), Options{FailOnEOL: true})
			if r.code != tc.code {
				t.Errorf("exit = %d, want %d", r.code, tc.code)
			}
			if (r.doc.EOL != nil) != tc.known {
				t.Fatalf("eol = %+v, want known %v", r.doc.EOL, tc.known)
			}
			if tc.known && r.doc.EOL.Release != tc.version {
				t.Errorf("eol release = %q, want %q", r.doc.EOL.Release, tc.version)
			}
		})
	}
}

// C14: a catalogue current on 2026-11-17 said Fedora 43 was maintained; on
// 2026-12-02, a day past its 2026-12-01 end, that is not extended support.
// The same row in a catalogue taken after the end date is the provider saying
// so, and is believed; a stated, unexpired extended-support date is believed
// whenever the catalogue was taken; a release still in support keeps it.
func TestRun_QA1202_C14_AMaintainedFlagFromBeforeTheEndIsNotExtendedSupport(t *testing.T) {
	fedora := []store.EOLRelease{
		{DistroID: "fedora", Release: "43", EOLFrom: "2026-12-01", EOLLabel: "Security Support", IsMaintained: true},
		{DistroID: "fedora", Release: "44", EOLFrom: "2027-06-02", EOLLabel: "Security Support", IsMaintained: true},
		{DistroID: "debian", Release: "11", EOLFrom: "2026-08-31", EOLLabel: "Debian LTS", EOESFrom: "2031-06-30", EOESLabel: "ELTS"},
	}
	pinClock(t, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	for _, tc := range []struct {
		name, id, version string
		asOf              time.Time
		code              int
		still             bool
	}{
		{"snapshot before the end", "fedora", "43", time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC), 1, false},
		{"snapshot after the end", "fedora", "43", time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), 1, true},
		{"still supported", "fedora", "44", time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC), 0, true},
		{"stated extended support", "debian", "11", time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDBWithEOLAsOf(t, fedora, tc.asOf)
			sbom := "sbom:" + osSBOM(t, tc.id, tc.version)
			r := runQA(t, db, sbom, Options{FailOnEOL: true})
			if r.code != tc.code || r.doc.EOL == nil || r.doc.EOL.StillMaintained != tc.still {
				t.Fatalf("exit %d eol %+v; want exit %d stillMaintained %v", r.code, r.doc.EOL, tc.code, tc.still)
			}
			table := runQA(t, db, sbom, Options{FailOnEOL: true, Output: "table"})
			if got := strings.Contains(table.out, "; still under"); got != (tc.still && tc.code == 1) {
				t.Errorf("table says still under extended support = %v, want %v:\n%s", got, tc.still && tc.code == 1, table.out)
			}
		})
	}
}

// G7 and K5: --verify-db is recorded in the report's policy and the
// sidecar's, and every sidecar names the report schema its provenance
// follows -- a JSON, table or SARIF run, and a run refused before it began.
func TestRun_QA1202_G7_K5_SidecarAndPolicyRecordWhatTheRunWas(t *testing.T) {
	dir := t.TempDir()
	db := provDB(t, dir)
	sbom := filepath.Join(dir, "app.cdx.json")
	provSBOM(t, sbom, "1.0.0")
	read := func(path string) map[string]any {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, verify := range []bool{false, true} {
		side := filepath.Join(dir, "side.json")
		out, errOut, code := provRun(t, db, sbom, Options{Output: "json", IgnoreFile: IgnoreNone, VerifyDB: verify, ProvenanceFile: side})
		if code == 2 {
			t.Fatalf("verify %v: exit 2: %s", verify, errOut)
		}
		if got := at(t, provenanceOf(t, out), "policy", "verifyDb"); got != verify {
			t.Errorf("report policy.verifyDb = %v, want %v", got, verify)
		}
		if got := at(t, read(side), "provenance", "policy", "verifyDb"); got != verify {
			t.Errorf("sidecar policy.verifyDb = %v, want %v", got, verify)
		}
	}
	for _, output := range []string{"json", "table", "sarif"} {
		side := filepath.Join(dir, output+".side.json")
		provRun(t, db, sbom, Options{Output: output, IgnoreFile: IgnoreNone, ProvenanceFile: side})
		m := read(side)
		if got := m["reportSchemaVersion"]; got != float64(report.SchemaVersion) {
			t.Errorf("%s sidecar reportSchemaVersion = %v, want %d", output, got, report.SchemaVersion)
		}
		if got := m["schemaVersion"]; got != float64(sidecarSchemaVersion) {
			t.Errorf("%s sidecar schemaVersion = %v, want %d", output, got, sidecarSchemaVersion)
		}
	}
	side := filepath.Join(dir, "refused.side.json")
	if code := Refuse("sbom:absent.cdx.json", Options{ProvenanceFile: side}, errors.New("no target"), io.Discard); code != 2 {
		t.Errorf("Refuse = %d, want 2", code)
	}
	if got := read(side)["reportSchemaVersion"]; got != float64(report.SchemaVersion) {
		t.Errorf("refused run's sidecar reportSchemaVersion = %v, want %d", got, report.SchemaVersion)
	}
}

// J1's guard: the unkeyed release is read only through a row of its own
// distro. Another distro's row of the same name leaves it unrecognized, with
// the reason that says so, not "no end-of-life data".
func TestLookupEOL_QA1203_J1_AnotherDistrosRowDoesNotKeyTheRelease(t *testing.T) {
	rows := []store.EOLRelease{{DistroID: "fedora", Release: "9.10", EOLFrom: "2011-01-01"}}
	st := lookupEOL(&pkgmeta.Distro{ID: "ubuntu", VersionID: "9.10"}, rows, time.Time{}, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	if st.Known || !strings.Contains(st.Reason, "not one this build recognizes") {
		t.Errorf("lookupEOL = %+v, want unknown as an unrecognized release", st)
	}
}

// C14 with no catalogue date at all: a maintained flag says nothing past the
// end, and an unexpired extended-support date still does.
func TestLookupEOL_QA1202_C14_UnrecordedAsOf(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		row  store.EOLRelease
		want bool
	}{
		{store.EOLRelease{DistroID: "fedora", Release: "43", EOLFrom: "2026-12-01", IsMaintained: true}, false},
		{store.EOLRelease{DistroID: "fedora", Release: "43", EOLFrom: "2026-12-01", EOESFrom: "2027-01-01"}, true},
	} {
		st := lookupEOL(&pkgmeta.Distro{ID: "fedora", VersionID: "43"}, []store.EOLRelease{tc.row}, time.Time{}, now)
		if !st.EOL || st.StillMaintained != tc.want {
			t.Errorf("%+v: %+v, want EOL and stillMaintained %v", tc.row, st, tc.want)
		}
	}
}
