package dbcmd

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// lossDB is a database holding counts[eco] advisories per ecosystem and
// ratings[source] ratings per source, each source's window ending at
// until[source] when it has one. providers cover no ecosystem of their own;
// "osv", which covers them all, is always there.
type lossDB struct {
	counts, ratings map[string]int
	until           map[string]time.Time
	providers       []string
	renamed         map[string]string
	shared          int // advisories that each affect every key in counts
}

func (l lossDB) build(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var as []advisory.Advisory
	for _, eco := range sortedKeys(l.counts) {
		for i := range l.counts[eco] {
			as = append(as, advisory.Advisory{ID: fmt.Sprintf("%s-%04d", strings.ReplaceAll(eco, ":", "-"), i),
				Affected: []advisory.Affected{{Ecosystem: eco, Name: "p"}}})
		}
	}
	for i := range l.shared {
		a := advisory.Advisory{ID: fmt.Sprintf("shared-%04d", i)}
		for _, eco := range sortedKeys(l.counts) {
			a.Affected = append(a.Affected, advisory.Affected{Ecosystem: eco, Name: "p"})
		}
		as = append(as, a)
	}
	if err := w.PutMany(as); err != nil {
		t.Fatal(err)
	}
	m := store.Meta{
		BuiltAt:   nov(20),
		Providers: map[string]store.Provenance{"osv": {Ecosystems: sortedKeys(l.counts), Renamed: l.renamed}},
		Ratings:   map[string]store.Provenance{},
	}
	for _, p := range l.providers {
		m.Providers[p] = store.Provenance{}
	}
	var rs []advisory.Rating
	for _, source := range sortedKeys(l.ratings) {
		for i := range l.ratings[source] {
			rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2026-%d", 10000+i), Source: source})
		}
		m.Ratings[source] = store.Provenance{CoversUntil: l.until[source], CoversUntilKnown: !l.until[source].IsZero()}
	}
	if err := w.PutRatings(rs); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(m); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// Review of c68ec056. "Every check that fails is named" was true of the
// checks and not inside three of them: advisoryRegression,
// ratingCountRegression and ratingsUntilRegression each returned at the
// first loss, so an operator read "Aaa:1 is missing", passed --force for
// that, and published Bbb:1 at a tenth of its records unseen.
//
// The whole line is compared, in the refusal and in the --force warning: a
// single loss must read as it always did, which a fragment could not show.
func TestPush_NamesEveryLossOfACheck(t *testing.T) {
	type counts = map[string]int
	// big keeps the total inside its own 20% when a small key is lost.
	const big = "Zzz:1"
	for _, tc := range []struct {
		name          string
		before, after lossDB
		want          string // "" publishes
	}{
		{"providers, ecosystems and counts together",
			lossDB{counts: counts{"Ddd:1": 10, "Aaa:1": 10, "Ccc:1": 10, "Bbb:1": 10, "Kept:1": 10, big: 400}, providers: []string{"yak", "ant"}},
			lossDB{counts: counts{"Ddd:1": 1, "Bbb:1": 7, "Kept:1": 8, big: 400}},
			`published provider "ant" is missing; published provider "yak" is missing; ` +
				`published ecosystem "Aaa:1" is missing; published ecosystem "Ccc:1" is missing; ` +
				`Bbb:1 advisories dropped from 10 to 7 (more than 20%); Ddd:1 advisories dropped from 10 to 1 (more than 20%)`},
		{"the total no longer hides which keys it lost",
			lossDB{counts: counts{"Aaa:1": 10, "Bbb:1": 10}},
			lossDB{counts: counts{"Bbb:1": 1}},
			`advisories dropped from 20 to 1 (more than 20%); published ecosystem "Aaa:1" is missing; Bbb:1 advisories dropped from 10 to 1 (more than 20%)`},
		{"a failed rename beside a missing key",
			lossDB{counts: counts{"Aaa:1": 10, "Bbb:1": 10, big: 400}},
			lossDB{counts: counts{big: 400}, renamed: map[string]string{"Aaa:1": "Gone:1"}},
			`published ecosystem "Aaa:1" is missing; the candidate declares it renamed to "Gone:1", which the candidate does not cover; published ecosystem "Bbb:1" is missing`},
		{"three rating sources",
			lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 10, "KEV": 7, "EPSS": 30}},
			lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 9, "EPSS": 3}},
			`the published artifact holds 30 rating(s) and this one holds 3 from EPSS, more than a 5% fall in a snapshot that has grown at every measured publish; ` +
				`the published artifact holds 7 rating(s) and this one holds 0 from KEV; the published artifact holds 10 rating(s) and this one holds 9 from NVD`},
		{"two rating windows",
			lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 5, "GHSA": 5, "RHSA": 5}, until: map[string]time.Time{"NVD": nov(19), "GHSA": nov(18), "RHSA": nov(17)}},
			lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 5, "GHSA": 5, "RHSA": 5}, until: map[string]time.Time{"NVD": nov(9), "GHSA": nov(8), "RHSA": nov(17)}},
			`the published artifact's GHSA ratings run to 2026-11-18 and this one's only to 2026-11-08; the published artifact's NVD ratings run to 2026-11-19 and this one's only to 2026-11-09`},
		{"the only key fell further than the total", lossDB{counts: counts{"Aaa:1": 10}}, lossDB{counts: counts{"Aaa:1": 1, "New:1": 2}},
			`advisories dropped from 10 to 3 (more than 20%); Aaa:1 advisories dropped from 10 to 1 (more than 20%)`},
		// Every record touches every key, so each key's numbers are the
		// total's and still not the total's to say.
		{"two keys that both hold every record", lossDB{shared: 10, counts: counts{"Aaa:1": 0, "Bbb:1": 0}}, lossDB{shared: 1, counts: counts{"Aaa:1": 0, "Bbb:1": 0}},
			`advisories dropped from 10 to 1 (more than 20%); Aaa:1 advisories dropped from 10 to 1 (more than 20%); Bbb:1 advisories dropped from 10 to 1 (more than 20%)`},

		// One loss: today's text, to the byte.
		{"one provider", lossDB{counts: counts{big: 5}, providers: []string{"yak"}}, lossDB{counts: counts{big: 5}}, `published provider "yak" is missing`},
		{"one ecosystem", lossDB{counts: counts{"Aaa:1": 10, big: 400}}, lossDB{counts: counts{big: 400}}, `published ecosystem "Aaa:1" is missing`},
		{"one key's count", lossDB{counts: counts{"Aaa:1": 10, big: 400}}, lossDB{counts: counts{"Aaa:1": 1, big: 400}}, `Aaa:1 advisories dropped from 10 to 1 (more than 20%)`},
		{"the only key's count is the total's", lossDB{counts: counts{"Aaa:1": 10}}, lossDB{counts: counts{"Aaa:1": 1}}, `advisories dropped from 10 to 1 (more than 20%)`},
		// The published artifact's keys are the ones counted: a key the
		// candidate gained does not make the only published one news.
		{"the only key, in a candidate with a second one", lossDB{counts: counts{"Aaa:1": 10}}, lossDB{shared: 1, counts: counts{"Aaa:1": 0, "New:1": 0}}, `advisories dropped from 10 to 1 (more than 20%)`},
		{"one rating source", lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 10, "KEV": 7}}, lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 9, "KEV": 7}},
			`the published artifact holds 10 rating(s) and this one holds 9 from NVD`},
		{"one rating window", lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 5}, until: map[string]time.Time{"NVD": nov(19)}},
			lossDB{counts: counts{big: 5}, ratings: counts{"NVD": 5}, until: map[string]time.Time{"NVD": nov(9)}},
			`the published artifact's NVD ratings run to 2026-11-19 and this one's only to 2026-11-09`},
		// No loss beyond a tolerance.
		{"inside every tolerance", lossDB{counts: counts{"Aaa:1": 10, big: 400}, ratings: counts{"NVD": 10}}, lossDB{counts: counts{"Aaa:1": 8, big: 390}, ratings: counts{"NVD": 11}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := liveRegistry(t)
			if code, msg := pushTo(t, tc.before.build(t), ref, false); code != 0 {
				t.Fatalf("baseline push = %d: %s", code, msg)
			}
			candidate := tc.after.build(t)
			code, msg := pushTo(t, candidate, ref, false)
			if tc.want == "" {
				if code != 0 {
					t.Fatalf("push = %d, want 0: %s", code, msg)
				}
				return
			}
			line := "error: this would narrow published coverage against " + ref + ": " + tc.want
			if code != 2 || !strings.HasPrefix(msg, line+"\n  a narrower artifact") {
				t.Errorf("push = %d, want 2 and\n%s\ngot\n%s", code, line, msg)
			}
			code, msg = pushTo(t, candidate, ref, true)
			line = "warning: " + tc.want + "; publishing anyway because --force was given"
			if code != 0 || !strings.HasPrefix(msg, line+"\n") {
				t.Errorf("push --force = %d, want 0 and\n%s\ngot\n%s", code, line, msg)
			}
		})
	}
}
