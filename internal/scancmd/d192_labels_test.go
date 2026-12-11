package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// D192: a rating says whose score it shows. Through the store, the matcher
// and the renderers.

// d192DB holds four records for four packages and one NVD rating stored the
// way every rating was before scorers were recorded.
func d192DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	fixless := []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}}}}
	for _, a := range []advisory.Advisory{
		// Ubuntu's shape: a vector it labels NVD's, and its own priority.
		{ID: "UBUNTU-CVE-2026-31789", Database: "UBUNTU", Kind: advisory.KindVulnerability, Aliases: []string{"CVE-2026-31789"},
			Severity: []advisory.Severity{
				{Type: "CVSS_V3", Score: vecCritical, Source: "NVD"},
				{Type: "CVSS_V3", Score: vecMedium},
				{Type: "Ubuntu", Score: "low", Source: "SELF"}},
			Affected: []advisory.Affected{{Ecosystem: "Go", Name: "example.com/labelled", Ranges: fixless}}},
		// A vendor's word above its own vector.
		{ID: "REDHAT-CVE-2026-114406", Database: "REDHAT", Kind: advisory.KindVulnerability,
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecMedium}, {Type: "VENDOR_WORD", Score: "Critical"}},
			Affected: []advisory.Affected{{Ecosystem: "Go", Name: "example.com/worded", Ranges: fixless}}},
		// The vector above the word: the score is a real one.
		{ID: "REDHAT-CVE-2026-0002", Database: "REDHAT", Kind: advisory.KindVulnerability,
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}, {Type: "VENDOR_WORD", Score: "Moderate"}},
			Affected: []advisory.Affected{{Ecosystem: "Go", Name: "example.com/scored", Ranges: fixless}}},
		// Nothing labelled, nothing worded: as before.
		{ID: "GHSA-plain-0000-0001", Database: "GHSA", Kind: advisory.KindVulnerability,
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: "Go", Name: "example.com/plain", Ranges: fixless}}},
	} {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.PutRating(advisory.Rating{CVE: "CVE-2026-31789", Source: "NVD",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Go"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRun_D192_ARatingSaysWhoseScoreItShows(t *testing.T) {
	db := d192DB(t)
	sbom := buildMatrixSBOM(t, []matrixPkg{{name: "labelled", purlType: "golang"}, {name: "worded", purlType: "golang"},
		{name: "scored", purlType: "golang"}, {name: "plain", purlType: "golang"}})
	var out, errOut bytes.Buffer
	Run(context.Background(), db, sbom, Options{Output: "json"}, &out, &errOut)
	var doc struct {
		Findings []struct {
			Package struct{ Name string } `json:"package"`
			Ratings []struct {
				Database    string  `json:"database"`
				Severity    string  `json:"severity"`
				Score       float64 `json:"score"`
				VendorWord  string  `json:"vendorWord"`
				Assessments []struct {
					Scorer, Type, Version, Vector, Severity string
					Score                                   float64
				} `json:"assessments"`
			} `json:"ratings"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	if len(doc.Findings) != 4 {
		t.Fatalf("%d findings, want 4\n%s", len(doc.Findings), errOut.String())
	}
	for _, f := range doc.Findings {
		for _, r := range f.Ratings {
			var as []string
			for _, a := range r.Assessments {
				as = append(as, fmt.Sprintf("%s/%s/%s/%s/%.1f", a.Scorer, a.Type, a.Version, a.Severity, a.Score))
			}
			got := r.Database + " " + r.Severity + " word=" + r.VendorWord + " " + strings.Join(as, ",")
			want, ok := map[string]string{
				// The record's own labels, as written; the band is still
				// the highest of its entries (D25).
				// The word is a band with no score; the entry the record
				// left unlabelled has no scorer.
				"example.com/labelled UBUNTU": "UBUNTU critical word= NVD//3.1/critical/9.8,//3.1/medium/6.5,SELF///low/0.0",
				// A rating stored before scorers were: nothing to attribute.
				"example.com/labelled NVD":  "NVD critical word= ",
				"example.com/worded REDHAT": "REDHAT critical word=Critical ",
				"example.com/scored REDHAT": "REDHAT critical word= ",
				"example.com/plain GHSA":    "GHSA critical word= ",
			}[f.Package.Name+" "+r.Database]
			if !ok || got != want {
				t.Errorf("%s: rating %q, want %q", f.Package.Name, got, want)
			}
			if r.VendorWord != "" && r.Score != 9.0 {
				t.Errorf("%s: a word-derived rating scores %.1f, want the band's 9.0", f.Package.Name, r.Score)
			}
		}
	}

	explain := func(id string) string {
		var o, e bytes.Buffer
		Run(context.Background(), db, sbom, Options{Explain: id}, &o, &e)
		return o.String()
	}
	ubuntu := explain("UBUNTU-CVE-2026-31789")
	for _, want := range []string{
		"    scored by NVD (-, CVSS 3.1): critical (9.8)\n",
		"    scored by a scorer the record does not name (-, CVSS 3.1): medium (6.5)\n",
		// Canonical's priority is a word: stated, not scored, no number.
		"    stated by SELF: low\n",
		// The NVD rating beside it was stored with no scorer.
		"    scorer not recorded: NVD distributed this score; whether NIST or another scorer wrote it was not stored\n",
	} {
		if !strings.Contains(ubuntu, want) {
			t.Errorf("--explain lacks %q:\n%s", want, ubuntu)
		}
	}
	if got := explain("REDHAT-CVE-2026-114406"); !strings.Contains(got, "critical (9.0)") ||
		!strings.Contains(got, "(the vendor's word, Critical; the score stands for the band)") {
		t.Errorf("--explain does not say the score is the word's:\n%s", got)
	}
	for _, id := range []string{"REDHAT-CVE-2026-0002", "GHSA-plain-0000-0001"} {
		if got := explain(id); strings.Contains(got, "the vendor's word") || strings.Contains(got, "scored by") || strings.Contains(got, "scorer not recorded") {
			t.Errorf("--explain %s says something of a word or a scorer:\n%s", id, got)
		}
	}
}

// SARIF's rule help lists a finding's sources when there is more than one,
// and says of an NVD rating with no scorer what --explain says.
func TestRun_D192_SARIFSaysTheScorerIsNotRecorded(t *testing.T) {
	db := d192DB(t)
	sbom := buildMatrixSBOM(t, []matrixPkg{{name: "labelled", purlType: "golang"}, {name: "plain", purlType: "golang"}})
	var out, errOut bytes.Buffer
	Run(context.Background(), db, sbom, Options{Output: "sarif"}, &out, &errOut)
	s := out.String()
	for _, want := range []string{
		"scorer not recorded: NVD distributed this score; whether NIST or another scorer wrote it was not stored",
		"scored by NVD (-): critical (9.8)",
		"scored by a scorer the record does not name (-): medium (6.5)",
		"stated by SELF: low",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("SARIF lacks %q", want)
		}
	}
	// Once for each place the one finding's sources are rendered, and never
	// for the GHSA finding, which has one source and no NVD rating.
	if n, m := strings.Count(s, "scorer not recorded"), strings.Count(s, "stated by SELF: low"); n != m {
		t.Errorf("%d lines say the scorer is not recorded against %d renderings of the finding that has the NVD rating", n, m)
	}
}

// D192 review: a finding with ONE rating whose record names its scorers
// shows them in SARIF too. The Sources block was printed only for two or
// more ratings, so a labelled record alone showed no label.
func TestRun_D192_SARIFNamesTheScorersOfALoneRating(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "UBUNTU-CVE-2026-0001", Database: "UBUNTU", Kind: advisory.KindVulnerability,
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical, Source: "CNA"}, {Type: "Ubuntu", Score: "medium", Source: "SELF"}},
		Affected: []advisory.Affected{{Ecosystem: "Go", Name: "example.com/alone",
			Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Go"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	Run(context.Background(), path, buildMatrixSBOM(t, []matrixPkg{{name: "alone", purlType: "golang"}}), Options{Output: "sarif"}, &out, &errOut)
	for _, want := range []string{"scored by CNA (-): critical (9.8)", "stated by SELF: medium"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("SARIF lacks %q for a finding with one rating", want)
		}
	}
	if strings.Contains(out.String(), "scorer not recorded") {
		t.Error("a record's rating was called an unattributed NVD rating")
	}
}
