package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// foldDB is a 20.04 database (and Debian's 12 beside it) with, for source
// linux: 30 CVEs closed as wont-fix (12 low, 12 medium, 5 high, 1 critical),
// 2 with no state, 2 with a fix and 1 unrated; for source krb5, 3 with no
// state; for source solo, 1. Only the critical one is known exploited, and
// only the first low one has an EPSS score.
func foldDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	add := func(eco, src, word, fixed string, state advisory.FixState) string {
		n++
		id := fmt.Sprintf("UBUNTU-CVE-2026-%04d", 7000+n)
		if strings.HasPrefix(eco, "Debian") {
			id = fmt.Sprintf("DEBIAN-CVE-2026-%04d", 7000+n)
		}
		ev := []advisory.Event{{Introduced: "0"}}
		if fixed != "" {
			ev = append(ev, advisory.Event{Fixed: fixed})
		}
		a := advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "UBUNTU", Upstream: []string{id[strings.Index(id, "CVE-"):]},
			Affected: []advisory.Affected{{Ecosystem: eco, Name: src,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: ev, FixState: state}}}}}
		if word != "" {
			a.Severity = []advisory.Severity{{Type: "Ubuntu", Score: word}}
		}
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
		return a.Upstream[0]
	}
	const focal = "Ubuntu:20.04:LTS"
	var low, critical string
	for _, g := range []struct {
		word string
		n    int
	}{{"low", 12}, {"medium", 12}, {"high", 5}, {"critical", 1}} {
		for i := 0; i < g.n; i++ {
			cve := add(focal, "linux", g.word, "", advisory.FixStateWontFix)
			if low == "" {
				low = cve
			}
			critical = cve
		}
	}
	add(focal, "linux", "medium", "", "")
	add(focal, "linux", "medium", "", "")
	add(focal, "linux", "high", "5.4.0-300.1", "")
	add(focal, "linux", "medium", "5.4.0-301.1", "")
	add(focal, "linux", "", "", advisory.FixStateWontFix)
	for i := 0; i < 3; i++ {
		add(focal, "krb5", "medium", "", "")
		add("Debian:12", "krb5", "medium", "", "")
	}
	add(focal, "solo", "low", "", "")
	if err := w.SetMeta(store.Meta{
		Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{focal, "Debian:12"}}},
		Ratings:   map[string]store.Provenance{"KEV": {}, "EPSS": {}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	putRating(t, path, advisory.Rating{CVE: critical, Source: "KEV", KEV: true})
	putRating(t, path, advisory.Rating{CVE: low, Source: "EPSS", EPSS: 0.9, EPSSModel: "v4"})
	return path
}

// foldScan scans header package linux-libc-dev, two binaries of krb5 and
// solo, and returns the table and the exit code.
func foldScan(t *testing.T, db, distro string, opts Options) (string, int) {
	t.Helper()
	return foldScanSBOM(t, db, foldSBOM(t, distro, [][3]string{
		{"linux-libc-dev", "5.4.0-176.196", "linux"},
		{"libkrb5-3", "1.17-6", "krb5"}, {"libgssapi-krb5-2", "1.17-6", "krb5"},
		{"solo", "1-1", "solo"}}), opts)
}

// foldSBOM is a document of deb packages, each a name, a version and an
// upstream qualifier.
func foldSBOM(t *testing.T, distro string, pkgs [][3]string) string {
	t.Helper()
	var comps []string
	for _, p := range pkgs {
		comps = append(comps, fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":"pkg:deb/%s/%s@%s?arch=amd64&distro=%s&upstream=%s"}`,
			p[0], p[1], strings.Split(distro, "-")[0], p[0], p[1], distro, url.QueryEscape(p[2])))
	}
	sbom := filepath.Join(t.TempDir(), "s.cdx.json")
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[` + strings.Join(comps, ",") + `]}`
	if err := os.WriteFile(sbom, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return sbom
}

func foldScanSBOM(t *testing.T, db, sbom string, opts Options) (string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, sbom, opts, &out, &errOut)
	if out.Len() == 0 {
		t.Fatalf("no report, exit %d: %s", code, errOut.String())
	}
	return out.String(), code
}

// tableLines are the findings table's rows with each run of spaces between
// columns replaced by " | ".
func tableLines(out string) []string {
	_, rest, _ := strings.Cut(out, "ALIASES\n")
	var rows []string
	gap := regexp.MustCompile(` {2,}`)
	for _, l := range strings.Split(rest, "\n") {
		if !strings.Contains(l, "Ubuntu:20.04:LTS") && !strings.Contains(l, "Debian:12") || !gap.MatchString(l) {
			break
		}
		rows = append(rows, gap.ReplaceAllString(l, " | "))
	}
	return rows
}

func countPrefix(rows []string, prefix string) int {
	n := 0
	for _, r := range rows {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

// The table prints the Ubuntu findings with no fix as one line per source
// package and fix state; the JSON keeps each.
func TestRun_TableFoldsUbuntuFindingsWithNoFix(t *testing.T) {
	db := foldDB(t)
	out, code := foldScan(t, db, "ubuntu-20.04", Options{})
	if code != 0 {
		t.Errorf("exit %d, want 0", code)
	}
	rows := tableLines(out)
	if len(rows) != 7 {
		t.Fatalf("%d rows, want 7 (three folded, solo, two fixed, one unrated):\n%s", len(rows), out)
	}
	for _, want := range []string{
		"linux-libc-dev (linux) | 5.4.0-176.196 | won't fix | Ubuntu:20.04:LTS | 30 findings | up to critical (",
		"linux-libc-dev (linux) | 5.4.0-176.196 | none | Ubuntu:20.04:LTS | 2 findings | up to medium (",
		"linux-libc-dev (linux) | 5.4.0-176.196 | 5.4.0-300.1 | ",
		"linux-libc-dev (linux) | 5.4.0-176.196 | 5.4.0-301.1 | ",
		"linux-libc-dev (linux) | 5.4.0-176.196 | won't fix | Ubuntu:20.04:LTS | UBUNTU-CVE-2026-7035 | unknown | ",
		"libgssapi-krb5-2 and 1 more (krb5) | 1.17-6 | none | Ubuntu:20.04:LTS | 6 findings | up to medium (",
		"solo | 1-1 | none | Ubuntu:20.04:LTS | UBUNTU-CVE-2026-7042 | low (",
	} {
		if countPrefix(rows, want) != 1 {
			t.Errorf("want one row starting %q, got\n%s", want, strings.Join(rows, "\n"))
		}
	}
	// A folded line names the worst advisories, and all of them when they
	// are few.
	for _, want := range []string{
		"| UBUNTU-CVE-2026-7030,UBUNTU-CVE-2026-7025,UBUNTU-CVE-2026-7026,UBUNTU-CVE-2026-7027,UBUNTU-CVE-2026-7028,UBUNTU-CVE-2026-7029," +
			"UBUNTU-CVE-2026-7013,UBUNTU-CVE-2026-7014,UBUNTU-CVE-2026-7015,UBUNTU-CVE-2026-7016 and 20 more",
		"| UBUNTU-CVE-2026-7031,UBUNTU-CVE-2026-7032",
	} {
		found := false
		for _, r := range rows {
			found = found || strings.HasSuffix(r, want)
		}
		if !found {
			t.Errorf("no row ends %q:\n%s", want, strings.Join(rows, "\n"))
		}
	}
	for _, want := range []string{
		"38 findings with no fix are shown as 3 lines, one per Ubuntu source package and fix state",
		"does not say that a kernel or service of that name runs here",
		"42 finding(s)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the table lacks %q:\n%s", want, out)
		}
	}

	js, _ := foldScan(t, db, "ubuntu-20.04", Options{Output: "json"})
	var rep struct{ Findings []json.RawMessage }
	if err := json.Unmarshal([]byte(js), &rep); err != nil || len(rep.Findings) != 42 {
		t.Errorf("the JSON has %d findings (%v), want 42", len(rep.Findings), err)
	}
}

// Another distribution's table is as it was.
func TestRun_TableFoldsUbuntuAlone(t *testing.T) {
	out, _ := foldScan(t, foldDB(t), "debian-12", Options{})
	if rows := tableLines(out); len(rows) != 6 || strings.Contains(out, "are shown as") {
		t.Errorf("%d rows, want 6, one per finding:\n%s", len(rows), out)
	}
}

// A finding a --fail-on option counts has a row of its own, whichever option
// it is, so the reader sees what the exit code is about.
func TestRun_TableNeverFoldsAFindingThatGates(t *testing.T) {
	db := foldDB(t)
	high, critical, epss := severity.High, severity.Critical, 0.5
	const cveRow = `| Ubuntu:20.04:LTS | UBUNTU-CVE-`
	for _, tc := range []struct {
		name string
		opts Options
		rows int      // finding rows of their own; 4 with no option
		fold []string // the ADVISORY cells of folded lines
	}{
		{"none", Options{}, 4, []string{"30 findings", "2 findings", "6 findings"}},
		{"--fail-on critical", Options{FailOn: &critical}, 5, []string{"29 findings", "2 findings", "6 findings"}},
		{"--fail-on high", Options{FailOn: &high}, 10, []string{"24 findings", "2 findings", "6 findings"}},
		{"--fail-on-unfixable", Options{FailOnUnfixable: true}, 42, nil},
		{"--fail-on-unfixable=wont-fix", Options{FailOnUnfixableWontFix: true}, 34, []string{"2 findings", "6 findings"}},
		{"--fail-on-kev", Options{FailOnKEV: true}, 5, []string{"29 findings", "2 findings", "6 findings"}},
		{"--fail-on-epss", Options{FailOnEPSS: &epss}, 5, []string{"29 findings", "2 findings", "6 findings"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, code := foldScan(t, db, "ubuntu-20.04", tc.opts)
			if want := min(tc.rows-4, 1); code != want {
				t.Errorf("exit %d, want %d", code, want)
			}
			rows := tableLines(out)
			own := 0
			for _, r := range rows {
				if strings.Contains(r, cveRow) {
					own++
				}
			}
			if own != tc.rows || len(rows) != tc.rows+len(tc.fold) {
				t.Errorf("%d finding rows of %d, want %d of %d:\n%s", own, len(rows), tc.rows, tc.rows+len(tc.fold), strings.Join(rows, "\n"))
			}
			for _, f := range tc.fold {
				if !strings.Contains(strings.Join(rows, "\n"), "| "+f+" |") {
					t.Errorf("no line folds %s:\n%s", f, strings.Join(rows, "\n"))
				}
			}
		})
	}
}

// gatesFinding is asked of one finding what verdict decides over all of
// them. For a scan of that finding alone the two must agree, whatever the
// option: a gate added to one and not the other would hide what failed.
func TestGatesFinding_AgreesWithVerdict(t *testing.T) {
	bands := []severity.Band{severity.None, severity.Low, severity.Medium, severity.High, severity.Critical, severity.Unknown}
	var findings []matcher.Finding
	for _, b := range bands {
		for _, r := range []matcher.Rating{
			{Fixed: "2"}, {FixState: advisory.FixStateWontFix}, {FixState: advisory.FixStateNotFixed},
			{FixState: advisory.FixStateUnknown}, {FixState: advisory.FixStateUndetermined},
			{FixState: advisory.FixStateNotFixed, KEV: true}, {FixState: advisory.FixStateNotFixed, EPSS: 0.5, EPSSModel: "v4"},
		} {
			findings = append(findings, matcher.Finding{Severity: b, Ratings: []matcher.Rating{r}})
		}
	}
	epss := 0.5
	opts := []Options{{}, {FailOnUnknown: true}, {FailOnUnfixable: true}, {FailOnUnfixableWontFix: true}, {FailOnKEV: true}, {FailOnEPSS: &epss}}
	for i := range bands[:5] {
		opts = append(opts, Options{FailOn: &bands[i]})
	}
	for _, o := range opts {
		for _, f := range findings {
			sum := report.Summarize(matcher.Result{Findings: []matcher.Finding{f}}, cyclonedx.Stats{}, nil, report.Coverage{})
			if got, want := gatesFinding(o, f), verdict(o, sum, []matcher.Finding{f}, report.EOLStatus{}) == 1; got != want {
				t.Errorf("gatesFinding = %v, verdict says %v: options %+v, severity %s, rating %+v", got, want, o, f.Severity, f.Ratings[0])
			}
		}
	}
}
