package vex

import (
	"testing"
	"time"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Each document's counts are its own when several are applied as one set.
func TestApplyAll_CountsBelongToTheDocumentThatEarnedThem(t *testing.T) {
	const purl = "pkg:rpm/amzn/openssl@3.0.8-1"
	doc := func(day int, cves ...string) *Document {
		d := &Document{Timestamp: time.Date(2026, 1, day, 0, 0, 0, 0, time.UTC), HasTimestamp: true}
		for i, c := range cves {
			d.Statements = append(d.Statements, Statement{
				Order: i, Vulnerability: Vulnerability{Name: c}, Products: []Product{{ID: purl}},
				Status: "not_affected", Justification: "component_not_present",
			})
		}
		return d
	}
	f := matcher.Finding{
		Package:     pkgmeta.Package{Name: "openssl", Version: "3.0.8-1", Type: "rpm", PURL: purl},
		Identifiers: []string{"ALAS-1", "CVE-2026-1", "CVE-2026-2"},
		Bundled:     []string{"CVE-2026-1", "CVE-2026-2"},
	}
	f.Advisory.ID = "ALAS-1"
	docs := []*Document{doc(1, "CVE-2026-9", "CVE-2026-8"), doc(2, "CVE-2026-1"), doc(3, "CVE-2026-2", "CVE-2026-7")}
	kept, suppressed, stats := ApplyAll(docs, []matcher.Finding{f}, Target{}, func(m string) { t.Log(m) })
	if len(kept) != 0 || len(suppressed) != 1 {
		t.Fatalf("%d kept, %d suppressed; want the fully waived bundle suppressed", len(kept), len(suppressed))
	}
	for i, want := range []Stats{
		{Statements: 2, Unmatched: 2},
		{Statements: 1, Waived: 1},
		{Statements: 2, Unmatched: 1, Waived: 1, Applied: 1},
	} {
		if stats[i] != want {
			t.Errorf("document %d: %+v, want %+v", i, stats[i], want)
		}
	}
}

// QA 2026-12-03 L2: of two revisions of one document, the newer is applied
// whichever order they are given in.
func TestApplyAll_TheNewerRevisionOfADocumentWins(t *testing.T) {
	const purl = "pkg:maven/org.apache.commons/commons-text@1.9"
	issued := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	rev := func(id, author, sha, status string, version int, updated int) *Document {
		d := &Document{Path: sha + ".json", SHA256: sha, ID: id, Author: author, Timestamp: issued, HasTimestamp: true}
		if version > 0 {
			d.Version, d.HasVersion = version, true
		}
		if updated > 0 {
			d.LastUpdated, d.HasLastUpdated = issued.AddDate(0, 0, updated), true
		}
		s := Statement{Vulnerability: Vulnerability{Name: "CVE-2022-42889"}, Products: []Product{{ID: purl}}, Status: status}
		if status == "fixed" || status == "not_affected" {
			s.Justification = "component_not_present"
		}
		d.Statements = []Statement{s}
		return d
	}
	finding := func() matcher.Finding {
		f := matcher.Finding{
			Package:     pkgmeta.Package{Name: "commons-text", Version: "1.9", Type: "maven", PURL: purl},
			Identifiers: []string{"GHSA-599f-7c49-w659", "CVE-2022-42889"},
		}
		f.Advisory.ID = "GHSA-599f-7c49-w659"
		return f
	}
	const doc = "https://example.org/qa/commons-text-build"
	for _, tc := range []struct {
		name       string
		a, b       *Document
		suppressed bool
		superseded int // index of the document reported superseded, -1 none
	}{
		{"version", rev(doc, "QA", "v1", "fixed", 1, 1), rev(doc, "QA", "v2", "affected", 2, 3), false, 0},
		{"version decides over last_updated", rev(doc, "QA", "v1", "affected", 1, 9), rev(doc, "QA", "v2", "fixed", 2, 3), true, 0},
		{"last_updated when no version", rev(doc, "QA", "v1", "fixed", 0, 1), rev(doc, "QA", "v2", "affected", 0, 3), false, 0},
		{"a conflict never suppresses", rev(doc, "QA", "x", "fixed", 1, 1), rev(doc, "QA", "y", "affected", 1, 1), false, -1},
		{"a conflict of two waivers never suppresses", rev(doc, "QA", "x", "fixed", 1, 1), rev(doc, "QA", "y", "not_affected", 1, 1), false, -1},
		{"one document given twice", rev(doc, "QA", "same", "fixed", 1, 1), rev(doc, "QA", "same", "fixed", 1, 1), true, -1},
	} {
		for _, flip := range []bool{false, true} {
			docs := []*Document{tc.a, tc.b}
			if flip {
				docs = []*Document{tc.b, tc.a}
			}
			kept, suppressed, stats := ApplyAll(docs, []matcher.Finding{finding()}, Target{}, func(m string) { t.Log(m) })
			if got := len(suppressed) == 1; got != tc.suppressed || len(kept)+len(suppressed) != 1 {
				t.Errorf("%s (flipped %v): %d kept, %d suppressed; want suppressed %v", tc.name, flip, len(kept), len(suppressed), tc.suppressed)
			}
			want := tc.superseded
			if flip && want >= 0 {
				want = 1 - want
			}
			for i, st := range stats {
				if st.Superseded != (i == want) {
					t.Errorf("%s (flipped %v): document %d superseded %v", tc.name, flip, i, st.Superseded)
				}
			}
		}
	}

	// Independent documents keep D104's rule: equal timestamps, the last
	// document given decides.
	for _, tc := range []struct {
		name string
		a, b *Document
	}{
		{"another author is another document", rev(doc, "QA", "v1", "fixed", 1, 1), rev(doc, "Other", "v2", "affected", 2, 1)},
		{"no @id is no revision", rev("", "QA", "v1", "fixed", 1, 1), rev("", "QA", "v2", "affected", 2, 1)},
	} {
		for _, docs := range [][]*Document{{tc.a, tc.b}, {tc.b, tc.a}} {
			_, suppressed, stats := ApplyAll(docs, []matcher.Finding{finding()}, Target{}, func(m string) { t.Log(m) })
			want := docs[1].Statements[0].Status == "fixed"
			if got := len(suppressed) == 1; got != want {
				t.Errorf("%s (last %s): suppressed %v, want %v", tc.name, docs[1].SHA256, got, want)
			}
			if stats[0].Superseded || stats[1].Superseded {
				t.Errorf("%s: an independent document reported superseded", tc.name)
			}
		}
	}
}
