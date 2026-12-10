package matcher

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

const tempo = "github.com/grafana/tempo"

func window(introduced, fixed string) advisory.Range {
	return advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: introduced}, {Fixed: fixed}}}
}

// tempoRecords is GO-2026-5528 and its GHSA twin as the two databases write
// them: the GHSA record in the product's versions, one entry per window; the
// Go record with the product windows kept apart and the fix restated as a
// module pseudo-version.
func tempoRecords() (goRec, ghsa advisory.Advisory) {
	goRec = advisory.Advisory{ID: "GO-2026-5528", Database: "GO", Aliases: []string{"CVE-2026-21728", "GHSA-p4r4-xvrq-gvmc"},
		Affected: []advisory.Affected{{Ecosystem: "Go", Name: tempo,
			Ranges: []advisory.Range{window("1.3.0", "1.5.1-0.20260220174128-650eb1985a07")},
			GoProductRanges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{
				{Introduced: "0"}, {Fixed: "2.8.4"}, {Introduced: "2.9.0"}, {Fixed: "2.9.2"}, {Introduced: "2.10.0"}, {Fixed: "2.10.2"}}}},
		}}}
	ghsa = advisory.Advisory{ID: "GHSA-p4r4-xvrq-gvmc", Database: "GHSA", Aliases: []string{"CVE-2026-21728"},
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}},
		Affected: []advisory.Affected{
			{Ecosystem: "Go", Name: tempo, Ranges: []advisory.Range{window("1.3.0", "2.8.4")}},
			{Ecosystem: "Go", Name: tempo, Ranges: []advisory.Range{window("2.9.0", "2.9.2")}},
			{Ecosystem: "Go", Name: tempo, Ranges: []advisory.Range{window("2.10.0", "2.10.2")}},
		}}
	return goRec, ghsa
}

func tempoAt(v string) pkgmeta.Package {
	return pkgmeta.Package{Name: tempo, Version: v, Type: "golang", Ecosystem: "Go"}
}

func tempoStore(recs ...advisory.Advisory) fakeStore {
	return fakeStore{covers: []string{"Go"}, byKey: map[string][]advisory.Advisory{"Go\x00" + tempo: recs}}
}

// D182, the caller first. The module build Grafana 13.4.0 ships is past the
// fix the Go database states and inside the GHSA record's range, which is
// written in product versions. It is not a finding, whichever record the
// store returns first. A build before the module fix is one finding that
// both records rate, advised the module fix.
func TestMatch_GoProductVersions_Tempo(t *testing.T) {
	goRec, ghsa := tempoRecords()
	for name, recs := range map[string][]advisory.Advisory{"GO first": {goRec, ghsa}, "GHSA first": {ghsa, goRec}} {
		s := tempoStore(recs...)
		if res := matchOne(t, s, tempoAt("v1.5.1-0.20260910130453-bcfe9f230c1d")); len(res.Findings)+len(res.Skipped)+len(res.NotApplicable) != 0 {
			t.Errorf("%s, past the module fix: %d findings, %d skipped, %d not applicable; want nothing",
				name, len(res.Findings), len(res.Skipped), len(res.NotApplicable))
		}

		res := matchOne(t, s, tempoAt("v1.5.1-0.20260101000000-000000000000"))
		if len(res.Findings) != 1 {
			t.Fatalf("%s, before the module fix: findings = %d, want 1", name, len(res.Findings))
		}
		f := res.Findings[0]
		var dbs []string
		for _, r := range f.Ratings {
			dbs = append(dbs, r.Database+" "+r.Fixed)
		}
		const fix = "1.5.1-0.20260220174128-650eb1985a07"
		if strings.Join(dbs, ", ") != "GHSA "+fix+", GO "+fix && strings.Join(dbs, ", ") != "GO "+fix+", GHSA "+fix {
			t.Errorf("%s: ratings = %v, want both records at the module fix", name, dbs)
		}
		// The GHSA record is the rated one, so it is the one displayed; its
		// evidence is the module range, and says whose.
		if f.Advisory.ID != "GHSA-p4r4-xvrq-gvmc" || f.Evidence.Fixed != fix {
			t.Errorf("%s: displayed %s fixed %q, want the GHSA record at %s", name, f.Advisory.ID, f.Evidence.Fixed, fix)
		}
		const said = "(GHSA-p4r4-xvrq-gvmc states its range up to 2.8.4, which GO-2026-5528 records as a version of the product and not of the Go module; read on GO-2026-5528's module versions)"
		if !strings.HasSuffix(f.Evidence.Reason, said) {
			t.Errorf("%s: reason = %q\n  want it to end %q", name, f.Evidence.Reason, said)
		}
	}
	// Without the Go record the GHSA range is all there is, and it is
	// judged as written.
	_, ghsaOnly := tempoRecords()
	if res := matchOne(t, tempoStore(ghsaOnly), tempoAt("v1.5.1-0.20260910130453-bcfe9f230c1d")); len(res.Findings) != 1 {
		t.Errorf("GHSA alone: findings = %d, want 1", len(res.Findings))
	}
}

// What the rule leaves alone, each a way it could have reached too far.
func TestMatch_GoProductVersions_LeftAsWritten(t *testing.T) {
	const installed = "v1.5.1-0.20260910130453-bcfe9f230c1d"
	for _, c := range []struct {
		name string
		edit func(goRec, ghsa *advisory.Advisory)
	}{
		// The Go record translated no fix: its module range is open. There
		// is nothing to read the product window on, and the Go record
		// reports the version itself.
		{"the Go record's module range is open", func(g, _ *advisory.Advisory) {
			g.Affected[0].Ranges = []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}}}}
		}},
		// The two records are of different vulnerabilities.
		{"no shared identifier", func(g, h *advisory.Advisory) {
			g.Aliases = []string{"CVE-2026-00001"}
		}},
		// The Go record keeps no product window apart.
		{"no product ranges", func(g, _ *advisory.Advisory) { g.Affected[0].GoProductRanges = nil }},
		// A window of the other record the Go record does not name is the
		// other record's own statement about module versions.
		{"a window the Go record does not name", func(_, h *advisory.Advisory) {
			h.Affected = append(h.Affected, advisory.Affected{Ecosystem: "Go", Name: tempo, Ranges: []advisory.Range{window("1.4.0", "1.6.0")}})
		}},
		// The product windows are another module's.
		{"product ranges on another module's entry", func(g, _ *advisory.Advisory) {
			g.Affected = append(g.Affected, advisory.Affected{Ecosystem: "Go", Name: "example.com/other",
				Ranges: g.Affected[0].Ranges, GoProductRanges: g.Affected[0].GoProductRanges})
			g.Affected[0].GoProductRanges = nil
		}},
	} {
		goRec, ghsa := tempoRecords()
		c.edit(&goRec, &ghsa)
		res := matchOne(t, tempoStore(goRec, ghsa), tempoAt(installed))
		if len(res.Findings) == 0 {
			t.Errorf("%s: no finding; the range must be judged as written", c.name)
			continue
		}
		for _, f := range res.Findings {
			if strings.Contains(f.Evidence.Reason, "version of the product") {
				t.Errorf("%s: reason says a product window was read through: %q", c.name, f.Evidence.Reason)
			}
		}
	}
}

// One range holding two windows, one the Go record names and one it does
// not, is judged as written: the whole range, or none of it.
func TestProductUpper(t *testing.T) {
	uppers := []string{"2.8.4", "2.9.2"}
	for _, c := range []struct {
		name string
		r    advisory.Range
		want string
	}{
		{"one named window", window("1.3.0", "2.8.4"), "2.8.4"},
		{"a leading v", window("1.3.0", "v2.8.4"), "2.8.4"},
		{"last_affected", advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {LastAffected: "2.9.2"}}}, "2.9.2"},
		{"two named windows", advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.8.4"}, {Introduced: "2.9.0"}, {Fixed: "2.9.2"}}}, "2.9.2"},
		{"one window not named", advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.8.4"}, {Introduced: "3.0.0"}, {Fixed: "3.0.1"}}}, ""},
		{"not named", window("0", "2.8.5"), ""},
		{"open", advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}}}, ""},
		{"named, then reopened", advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.8.4"}, {Introduced: "2.9.0"}}}, ""},
		{"a commit range", advisory.Range{Type: advisory.RangeGit, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2.8.4"}}}, ""},
	} {
		if got := productUpper(c.r, uppers); got != c.want {
			t.Errorf("%s: productUpper = %q, want %q", c.name, got, c.want)
		}
	}
}

// A Go record that lists its module versions one by one, or keeps a commit
// range, has not restated the product windows as a bounded module range.
func TestGoTranslations_OnlyBoundedModuleRanges(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*advisory.Affected)
		want int
	}{
		{"as written", func(*advisory.Affected) {}, 1},
		{"enumerated versions", func(a *advisory.Affected) { a.Versions = []string{"1.4.0"} }, 0},
		{"a commit range beside it", func(a *advisory.Affected) {
			a.Ranges = append(a.Ranges, advisory.Range{Type: advisory.RangeGit, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "abc"}}})
		}, 0},
		{"no module range", func(a *advisory.Affected) { a.Ranges = nil }, 0},
	} {
		goRec, _ := tempoRecords()
		c.edit(&goRec.Affected[0])
		if got := goTranslations([]advisory.Advisory{goRec}, tempo); len(got) != c.want {
			t.Errorf("%s: translations = %d, want %d", c.name, len(got), c.want)
		}
	}
}

// The Go record is not read through itself. Where a module's version is the
// product's (the range ends at a version the record also lists as a product
// window), its finding is its own and says nothing of product versions.
func TestMatch_GoProductVersions_TheGoRecordIsNotReadThroughItself(t *testing.T) {
	goRec, _ := tempoRecords()
	goRec.Affected[0].Ranges = []advisory.Range{window("0", "2.8.4")}
	res := matchOne(t, tempoStore(goRec), tempoAt("v1.5.1"))
	if len(res.Findings) != 1 || strings.Contains(res.Findings[0].Evidence.Reason, "version of the product") {
		t.Errorf("findings = %+v; want the Go record's own finding with its own reason", res.Findings)
	}
}

// A window the other record states for the module itself is still read
// beside the translated ones: one whose bound cannot be read is a reported
// skip, not a statement that quietly disappears with the product windows.
func TestMatch_GoProductVersions_TheRecordsOwnWindowsAreStillRead(t *testing.T) {
	goRec, ghsa := tempoRecords()
	ghsa.Affected = append(ghsa.Affected, advisory.Affected{Ecosystem: "Go", Name: tempo,
		Ranges: []advisory.Range{window("0", "not-a-version")}})
	res := matchOne(t, tempoStore(goRec, ghsa), tempoAt("v1.5.1-0.20260910130453-bcfe9f230c1d"))
	if len(res.Skipped) != 1 || res.Skipped[0].AdvisoryID != "GHSA-p4r4-xvrq-gvmc" {
		t.Errorf("skipped = %+v; want the GHSA record's unreadable window reported", res.Skipped)
	}
}
