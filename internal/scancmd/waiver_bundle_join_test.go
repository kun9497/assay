package scancmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// joinDB holds the given records, each affecting example.com/m below 1.2.0.
func joinDB(t *testing.T, recs ...advisory.Advisory) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		r.Kind = advisory.KindVulnerability
		r.Affected = []advisory.Affected{{Ecosystem: "Go", Name: "example.com/m", Ranges: []advisory.Range{{
			Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.2.0"}}}}}}
		if err := w.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Go"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// D171 says a waiver naming one bundled CVE waives that CVE alone. It did,
// until a record that IS one of those CVEs joined the same finding: grouping
// is on any shared identifier, so a per-CVE record and the record that
// bundles its CVE are one finding, the per-CVE record made its CVE a name of
// the finding's own, and the bundle lost it. A waiver of that one CVE then
// suppressed the finding and every sibling with it (review of 2026-12-23;
// in the published database Arch's openssl does this, AVG-154 beside AVG-67).
//
// The group record here is the shape K1 reads as a bundle: no CVE itself,
// two CVEs aliased. one is the record that is CVE ...7101 and two the one
// that is CVE ...7102, the critical one a waiver of 7101 must not take out.
func TestRun_AWaiverOfOneCVEDoesNotTakeAJoinedRecordsSiblings(t *testing.T) {
	const (
		cve1, cve2 = "CVE-2031-7101", "CVE-2031-7102"
		purl       = "pkg:golang/example.com/m@v1.0.0"
	)
	low := []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}}
	crit := []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	one := advisory.Advisory{ID: "GHSA-jjjj-0001-oooo", Database: "GHSA", Aliases: []string{cve1}, Severity: low}
	two := advisory.Advisory{ID: "GHSA-jjjj-0002-tttt", Database: "GHSA", Aliases: []string{cve2}, Severity: crit}
	group := advisory.Advisory{ID: "GRP-2031-71", Database: "GO", Aliases: []string{cve1, cve2}, Severity: crit}
	// Two groups that share no CVE, and a third record that bundles one CVE
	// of each: the first two are findings of their own until the third joins
	// them, and the bundle of the finding folded in must come with it.
	const cve3, cve4 = "CVE-2031-7103", "CVE-2031-7104"
	groupB := advisory.Advisory{ID: "GRP-2031-72", Database: "GO", Aliases: []string{cve3, cve4}, Severity: crit}
	link := advisory.Advisory{ID: "ZLINK-2031-73", Database: "GO", Aliases: []string{cve2, cve3}, Severity: low}
	// Two records that are two different CVEs and both carry one other
	// name: that name is neither CVE's alone.
	// A record that is a CVE no joined record bundles, joined to a group by
	// a name that is no CVE. That CVE is a name of the finding's own, and so
	// is the record's id: D171 reads a waiver against those first and
	// suppresses the finding, which this change leaves as it was.
	groupNamed := advisory.Advisory{ID: "GRP-2031-74", Database: "GO", Aliases: []string{cve1, cve2, "NAMED-2031-7"}, Severity: crit}
	apart := advisory.Advisory{ID: "GHSA-jjjj-0009-aaaa", Database: "GHSA", Aliases: []string{"CVE-2031-7109", "NAMED-2031-7"}, Severity: low}
	// One record that carries a CVE as an alias of its own and lists it
	// again among the CVEs it relates to: D171 takes that CVE out of the
	// record's bundle, so it stays a name of the record.
	ownAndRelated := advisory.Advisory{ID: "ERR-2031-75", Database: "GO", Aliases: []string{cve1}, Related: []string{cve1, cve2}, Severity: crit}
	// OSV writes the CVEs of an AlmaLinux or Rocky Linux errata in `upstream`
	// (AlmaLinux repeats them in `related`). Read as names of the record's
	// own, a waiver of one of them named the errata and took the others with
	// it: in the published database a rule for CVE-2022-4203 suppressed
	// ALSA-2023:0946 and the seven other CVEs it fixes (review of 2026-12-23,
	// third round). One CVE in upstream is still the record's own.
	errataUp := advisory.Advisory{ID: "ALSA-2031:7106", Database: "ALSA", Upstream: []string{cve1, cve2}, Severity: crit}
	errataUpRel := advisory.Advisory{ID: "ALSA-2031:7107", Database: "ALSA", Upstream: []string{cve1, cve2}, Related: []string{cve1, cve2}, Severity: crit}
	oneUp := advisory.Advisory{ID: "RLSA-2031:7108", Database: "RLSA", Upstream: []string{cve1}, Severity: crit}
	aliasAndUp := advisory.Advisory{ID: "ERR-2031-76", Database: "GO", Aliases: []string{cve1}, Upstream: []string{cve2}, Severity: crit}
	upOther := advisory.Advisory{ID: "ERR-2031-77", Database: "GO", Upstream: []string{cve1, cve2, "RHSA-2031:7"}, Severity: crit}
	oneShared := advisory.Advisory{ID: one.ID, Database: "GHSA", Aliases: []string{cve1, "SHARED-2031-7"}, Severity: low}
	twoShared := advisory.Advisory{ID: two.ID, Database: "GHSA", Aliases: []string{cve2, "SHARED-2031-7"}, Severity: crit}
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"example.com/m","version":"v1.0.0","purl":"`+purl+`"}]}`)

	for _, tc := range []struct {
		name   string
		recs   []advisory.Advisory
		waive  []string
		live   int    // findings still reported
		waived string // the CVEs waived on the one still reported, joined
		code   int
	}{
		{"the group beside both of its CVEs' own records", []advisory.Advisory{one, two, group}, []string{cve1}, 1, cve1, 1},
		{"the group beside one CVE's own record", []advisory.Advisory{one, group}, []string{cve1}, 1, cve1, 1},
		{"named by the per-CVE record's own id", []advisory.Advisory{one, two, group}, []string{one.ID}, 1, cve1, 1},
		// The second per-CVE record's finding is the one folded into the
		// first when the group joins them: its names must come with it.
		{"named by the other per-CVE record's own id", []advisory.Advisory{one, two, group}, []string{two.ID}, 1, cve2, 1},
		{"the sibling named instead", []advisory.Advisory{one, two, group}, []string{cve2}, 1, cve2, 1},
		{"every CVE waived", []advisory.Advisory{one, two, group}, []string{cve1, cve2}, 0, "", 0},
		{"two groups folded into one by a third", []advisory.Advisory{group, groupB, link}, []string{cve4}, 1, cve4, 1},
		{"the same, the other group's CVE", []advisory.Advisory{group, groupB, link}, []string{cve1}, 1, cve1, 1},
		{"a name two records give two CVEs names the finding", []advisory.Advisory{oneShared, twoShared, group}, []string{"SHARED-2031-7"}, 0, "", 0},
		{"a joined record whose CVE nothing bundles, by its id", []advisory.Advisory{groupNamed, apart}, []string{apart.ID}, 0, "", 0},
		{"that CVE itself", []advisory.Advisory{groupNamed, apart}, []string{"CVE-2031-7109"}, 0, "", 0},
		{"and a bundled CVE of that finding", []advisory.Advisory{groupNamed, apart}, []string{cve2}, 1, cve2, 1},
		{"an errata whose CVEs are in upstream", []advisory.Advisory{errataUp}, []string{cve1}, 1, cve1, 1},
		{"the same, its CVEs in related as well", []advisory.Advisory{errataUpRel}, []string{cve2}, 1, cve2, 1},
		{"every CVE of that errata waived", []advisory.Advisory{errataUp}, []string{cve1, cve2}, 0, "", 0},
		{"that errata named by its own id", []advisory.Advisory{errataUp}, []string{errataUp.ID}, 0, "", 0},
		// Upstream is "derived from", not identity, so the errata and the
		// record that is one of its CVEs are two findings: the CVE's waiver
		// suppresses the one and waives that CVE on the other, and the
		// record's own id is no name the errata's finding knows.
		{"that errata beside the record that is one of its CVEs, by the CVE", []advisory.Advisory{errataUp, one}, []string{cve1}, 1, cve1, 1},
		{"and by that record's own id", []advisory.Advisory{errataUp, one}, []string{one.ID}, 1, "", 1},
		{"one CVE aliased and another in upstream are two", []advisory.Advisory{aliasAndUp}, []string{cve1}, 1, cve1, 1},
		{"a name in upstream that is no CVE stays the record's", []advisory.Advisory{upOther}, []string{"RHSA-2031:7"}, 0, "", 0},
		{"an errata with one CVE in upstream is that CVE", []advisory.Advisory{oneUp}, []string{cve1}, 0, "", 0},
		// Controls: what was right before and must stay.
		{"the group alone (K1)", []advisory.Advisory{group}, []string{cve1}, 1, cve1, 1},
		{"the group named by its own id", []advisory.Advisory{one, two, group}, []string{group.ID}, 0, "", 0},
		{"a record that is one CVE, alone", []advisory.Advisory{one}, []string{cve1}, 0, "", 0},
		{"that record by its own id", []advisory.Advisory{one}, []string{one.ID}, 0, "", 0},
		{"two unrelated records, one waived", []advisory.Advisory{one, two}, []string{cve1}, 1, "", 1},
		{"a record's own CVE that it also relates to names the record", []advisory.Advisory{ownAndRelated}, []string{cve1}, 0, "", 0},
		{"and the other CVE it relates to is bundled", []advisory.Advisory{ownAndRelated}, []string{cve2}, 1, cve2, 1},
	} {
		for _, how := range []string{"ignore", "vex"} {
			t.Run(tc.name+" by "+how, func(t *testing.T) {
				band := severity.High
				opts := Options{FailOnUnknown: true, FailOn: &band}
				if how == "ignore" {
					opts.IgnoreFile = ignoreRules(t, tc.waive...)
				} else {
					// One document, a statement for each id: two documents
					// of one @id are two revisions, and the newer replaces
					// the older.
					var stmts []string
					for _, id := range tc.waive {
						stmts = append(stmts, stmt(id, product("pkg:golang/example.com/m")))
					}
					opts.VEXFiles = []string{writeVEX(t, stmts...)}
				}
				r := runQA(t, joinDB(t, tc.recs...), sbom, opts)
				var waived []string
				if len(r.doc.Findings) == 1 {
					for _, w := range r.doc.Findings[0].Waived {
						waived = append(waived, w.CVE)
					}
				}
				if r.code != tc.code || len(r.doc.Findings) != tc.live || strings.Join(waived, ",") != tc.waived {
					t.Errorf("exit %d, %d finding(s) reported, waived %v, %d suppressed; want exit %d, %d, waived [%s]",
						r.code, len(r.doc.Findings), waived, len(r.doc.Suppressed), tc.code, tc.live, tc.waived)
				}
			})
		}
	}
}
