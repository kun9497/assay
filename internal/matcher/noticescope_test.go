package matcher

import (
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
)

const vecCrit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

// scopedUSN is a USN whose upstream is every release's CVEs and whose entry
// for this release states its own list, as Canonical's records do.
func scopedUSN(id, fixed string, forThisRelease []string, upstream ...string) advisory.Advisory {
	a := rollRec(id, fixed, upstream...)
	a.Affected[0].NoticeScoped = true
	a.Affected[0].NoticeCVEs = forThisRelease
	return a
}

func matchOpenSSL(t *testing.T, st fakeStore) []Finding {
	t.Helper()
	res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "openssl", Version: "1.0", Type: "deb", Ecosystem: rollEco}}})
	if err != nil {
		t.Fatal(err)
	}
	return res.Findings
}

// D172 revised, the caller first. A USN lists CVE-2023-1 for this release
// and CVE-2023-9 for another. CVE-2023-9 has no record for this release, so
// it is not reported, and read by the union the notice could never fold and
// took CVE-2023-9's critical rating. Scoped to its own release it folds into
// the finding it announces, and nothing in the report is rated by a CVE that
// does not apply.
func TestMatch_ANoticeIsScopedToItsRelease(t *testing.T) {
	a := rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1")
	ratings := map[string][]advisory.Rating{"CVE-2023-9": {{Source: "NVD", CVE: "CVE-2023-9",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCrit}}}}}
	upstream := []string{"CVE-2023-1", "CVE-2023-9", "UBUNTU-CVE-2023-1", "UBUNTU-CVE-2023-9"}

	// Read by the union (a database built before the field): kept, critical.
	fs := matchOpenSSL(t, fakeStore{byKey: keyed([]advisory.Advisory{rollRec("USN-1-1", "2.0", upstream...), a}), ratings: ratings})
	if len(fs) != 2 {
		t.Fatalf("unscoped: %d findings, want the notice kept beside the CVE", len(fs))
	}

	fs = matchOpenSSL(t, fakeStore{byKey: keyed([]advisory.Advisory{scopedUSN("USN-1-1", "2.0", []string{"CVE-2023-1"}, upstream...), a}), ratings: ratings})
	if len(fs) != 1 || fs[0].Advisory.ID != "UBUNTU-CVE-2023-1" || strings.Join(fs[0].Notices, " ") != "USN-1-1" {
		t.Fatalf("scoped: findings %v; want the CVE's finding alone, naming the notice", findingIDs(fs))
	}
	if fs[0].Severity == severity.Critical {
		t.Errorf("the finding is critical through CVE-2023-9, which is not this release's")
	}
}

// A notice that stays is the notice for this release in everything the
// report reads: its identifiers, and the ratings joined by CVE.
func TestMatch_AKeptNoticeCarriesOnlyItsReleasesCVEs(t *testing.T) {
	ratings := map[string][]advisory.Rating{
		"CVE-2023-9": {{Source: "NVD", CVE: "CVE-2023-9", Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCrit}}}},
		"CVE-2023-2": {{Source: "NVD", CVE: "CVE-2023-2", Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecHigh}}}},
	}
	// CVE-2023-2 is this release's and has no record of its own, so the
	// notice is the only place it appears and must stay.
	usn := scopedUSN("USN-1-1", "2.0", []string{"CVE-2023-2"}, "CVE-2023-2", "CVE-2023-9", "UBUNTU-CVE-2023-2", "UBUNTU-CVE-2023-9")
	fs := matchOpenSSL(t, fakeStore{byKey: keyed([]advisory.Advisory{usn}), ratings: ratings})
	if len(fs) != 1 || fs[0].Advisory.ID != "USN-1-1" {
		t.Fatalf("findings %v, want the notice", findingIDs(fs))
	}
	f := fs[0]
	if f.Severity != severity.High {
		t.Errorf("severity %v, want high from CVE-2023-2; critical would be CVE-2023-9's, another release's", f.Severity)
	}
	if slices.Contains(f.Identifiers, "CVE-2023-9") || slices.Contains(f.Identifiers, "UBUNTU-CVE-2023-9") ||
		!slices.Contains(f.Identifiers, "CVE-2023-2") || !slices.Contains(f.Identifiers, "UBUNTU-CVE-2023-2") {
		t.Errorf("identifiers %v, want this release's CVE in both spellings and not the other's", f.Identifiers)
	}
	if slices.Contains(f.Advisory.Upstream, "CVE-2023-9") {
		t.Errorf("advisory.upstream %v still names another release's CVE", f.Advisory.Upstream)
	}
	// The record the store handed out is not narrowed: another package, or
	// another release's scan, reads the same one.
	if strings.Join(usn.Upstream, " ") != "CVE-2023-2 CVE-2023-9 UBUNTU-CVE-2023-2 UBUNTU-CVE-2023-9" {
		t.Errorf("the stored record's upstream was edited in place: %v", usn.Upstream)
	}
}

// A list that is stated and empty is a notice that names no CVE for this
// release: kept, as every no-CVE notice is (D172), and unrated.
func TestMatch_ANoticeWithAnEmptyListForTheReleaseIsKept(t *testing.T) {
	ratings := map[string][]advisory.Rating{"CVE-2023-9": {{Source: "NVD", CVE: "CVE-2023-9",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCrit}}}}}
	fs := matchOpenSSL(t, fakeStore{byKey: keyed([]advisory.Advisory{scopedUSN("USN-1-1", "2.0", nil, "CVE-2023-9")}), ratings: ratings})
	if len(fs) != 1 || fs[0].Advisory.ID != "USN-1-1" || fs[0].Severity == severity.Critical {
		t.Errorf("findings %v (severity %v); want the notice kept and not rated by another release's CVE", findingIDs(fs), fs[0].Severity)
	}
}

func findingIDs(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Advisory.ID)
	}
	return out
}

// An identifier that names no CVE is not the map's to remove: a notice that
// names a bug beside its CVE still says something no CVE finding does, and
// stays (D172).
func TestMatch_AScopedNoticeKeepsWhatIsNotACVE(t *testing.T) {
	a := rollRec("UBUNTU-CVE-2023-1", "2.0", "CVE-2023-1")
	usn := scopedUSN("USN-4-1", "2.0", []string{"CVE-2023-1"}, "CVE-2023-1", "LP-1")
	fs := matchOpenSSL(t, fakeStore{byKey: keyed([]advisory.Advisory{usn, a})})
	if got := strings.Join(dedupSorted(findingIDs(fs)), " "); got != "UBUNTU-CVE-2023-1 USN-4-1" {
		t.Errorf("findings %s, want the notice kept beside the CVE", got)
	}
}

// The narrowing reaches related as it does upstream: a real USN names its
// CVEs there too, and another release's would otherwise still be an
// identifier of this release's row.
func TestMatch_AKeptNoticeNarrowsRelatedToo(t *testing.T) {
	usn := scopedUSN("USN-1-1", "2.0", []string{"CVE-2023-2"}, "CVE-2023-2", "CVE-2023-9")
	usn.Related = []string{"UBUNTU-CVE-2023-2", "UBUNTU-CVE-2023-9"}
	fs := matchOpenSSL(t, fakeStore{byKey: keyed([]advisory.Advisory{usn})})
	if len(fs) != 1 {
		t.Fatalf("findings %v, want the notice", findingIDs(fs))
	}
	if got := strings.Join(fs[0].Advisory.Related, " "); got != "UBUNTU-CVE-2023-2" {
		t.Errorf("advisory.related = %q, want this release's CVE alone", got)
	}
	if slices.Contains(fs[0].Identifiers, "UBUNTU-CVE-2023-9") {
		t.Errorf("identifiers %v still name another release's CVE", fs[0].Identifiers)
	}
	if strings.Join(usn.Related, " ") != "UBUNTU-CVE-2023-2 UBUNTU-CVE-2023-9" {
		t.Errorf("the stored record's related was edited in place: %v", usn.Related)
	}
}

// Codex review 2026-12-14, R6. Two rows of one notice for one package, as a
// record that names the package twice under one key would carry them: the
// notice's CVEs for the release are both rows', whichever is stored first.
// The first row's list had been kept and the other dropped, so the
// identifiers, the rating joined on them and the band all turned on the
// order (D25). No published USN has two such rows; this holds it if one
// ever does.
func TestMatch_ANoticesRowsAreMergedWhateverTheirOrder(t *testing.T) {
	ratings := map[string][]advisory.Rating{"CVE-2023-9": {{Source: "NVD", CVE: "CVE-2023-9",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCrit}}}}}
	upstream := []string{"CVE-2023-1", "CVE-2023-9"}
	row := func(scoped bool, cves ...string) advisory.Affected {
		r := rollRec("USN-1-1", "2.0", upstream...).Affected[0]
		r.NoticeScoped, r.NoticeCVEs = scoped, cves
		return r
	}
	for name, tc := range map[string]struct {
		rows []advisory.Affected
		ids  string
		sev  severity.Band
	}{
		// Both rows scoped: the notice is scoped to the two lists together.
		"two scoped rows": {[]advisory.Affected{row(true, "CVE-2023-1"), row(true, "CVE-2023-9")}, "CVE-2023-1 CVE-2023-9 USN-1-1", severity.Critical},
		// One row states no list: the notice is not scoped for the
		// release, and every CVE of the record is its own.
		"a scoped row and one with no list": {[]advisory.Affected{row(true, "CVE-2023-1"), row(false)}, "CVE-2023-1 CVE-2023-9 USN-1-1", severity.Critical},
		// The same list twice is that list.
		"the same list twice": {[]advisory.Affected{row(true, "CVE-2023-1"), row(true, "CVE-2023-1")}, "CVE-2023-1 USN-1-1", severity.Unknown},
	} {
		for _, reversed := range []bool{false, true} {
			a := rollRec("USN-1-1", "2.0", upstream...)
			a.Affected = append([]advisory.Affected{}, tc.rows...)
			if reversed {
				slices.Reverse(a.Affected)
			}
			fs := matchOpenSSL(t, fakeStore{byKey: keyed([]advisory.Advisory{a}), ratings: ratings})
			if len(fs) != 1 {
				t.Fatalf("%s (reversed %v): %d findings, want one", name, reversed, len(fs))
			}
			ids := append([]string{}, fs[0].Identifiers...)
			slices.Sort(ids)
			ids = slices.Compact(ids)
			if got := strings.Join(ids, " "); got != tc.ids || fs[0].Severity != tc.sev {
				t.Errorf("%s (reversed %v): identifiers %q, band %s; want %q, %s", name, reversed, got, fs[0].Severity, tc.ids, tc.sev)
			}
		}
	}
}
