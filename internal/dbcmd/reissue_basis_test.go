package dbcmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-04, crosscheck 3 (P2): an advisory withdrawn under a frozen key
// and then published again by the upstream under the SAME key leaves the
// basis. The cross-check's long-reversal series re-issued the only withdrawn
// id with a new fix; the scan read the fix, but the basis kept that id as
// withdrawn 1, kept 1, uncertain, for fourteen nights, because the other
// advisories were frozen. Each night below is judged on the stored ids, the
// text and JSON status, and a scan -- together, so none can drift from the
// others -- and the reason on the build log is the one the database stores.

// reRecord is wdRecord with its own withdrawal date and fix.
func reRecord(id, pkg, withdrawn, fixed string, ecos ...string) map[string]any {
	r := wdRecord(id, pkg, false, ecos...)
	for _, aff := range r["affected"].([]map[string]any) {
		aff["ranges"] = []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": fixed}}}}
	}
	if withdrawn != "" {
		r["modified"], r["withdrawn"] = withdrawn, withdrawn
	}
	return r
}

func TestCarryForward_AReissuedAdvisoryLeavesTheBasis(t *testing.T) {
	pinCarryClock(t)
	const key = "Debian:6.0"
	other := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")
	rec := func(n, withdrawn, fixed string) map[string]any {
		return reRecord("DEBIAN-CVE-2026-7000"+n, "qa-"+n, withdrawn, fixed, key)
	}
	const wdA, wdB = "2026-11-30T00:00:00Z", "2026-12-01T00:00:00Z"
	all := func(fixed string) []map[string]any {
		// Six, so two re-issued records stay a remnant (under half the
		// seed's records, D110) and the key stays frozen while they return.
		return []map[string]any{rec("1", "", fixed), rec("2", "", fixed), rec("3", "", fixed), rec("4", "", fixed), rec("5", "", fixed), rec("6", "", fixed), other}
	}

	type night struct {
		name   string
		feed   []map[string]any
		frozen bool     // the key is frozen tonight
		ids    []string // the basis's withdrawn ids
		kept   int
		unsure bool
		reason []string // fragments the stored reason holds
		absent []string // fragments it must not
		scans  map[string]int
	}
	nights := []night{
		{name: "day 1: served", feed: all("2.0"), scans: map[string]int{"qa-1": 1}},
		{name: "day 2: the key goes quiet", feed: []map[string]any{other}, frozen: true,
			reason: []string{"withdrew none of the advisories carried"}, scans: map[string]int{"qa-1": 1}},
		{name: "day 3: one withdrawn under the frozen key", feed: []map[string]any{rec("1", wdA, "2.0"), other}, frozen: true,
			ids: []string{"DEBIAN-CVE-2026-70001"}, kept: 1, unsure: true,
			reason: []string{"1 of the carried advisories were then withdrawn upstream on 2026-11-30", "kept because the key was already frozen (since "},
			absent: []string{"kept by the"}, scans: map[string]int{"qa-1": 1}},
		{
			// The feed no longer lists the first withdrawal -- the shape the
			// cross-check's changed-withdrawals series had -- so this run
			// names one and the basis two: the reason says which is which.
			name: "day 4: a second withdrawn, on another date", feed: []map[string]any{rec("2", wdB, "2.0"), other}, frozen: true,
			ids: []string{"DEBIAN-CVE-2026-70001", "DEBIAN-CVE-2026-70002"}, kept: 2, unsure: true,
			reason: []string{"1 of the carried advisories were then withdrawn upstream on 2026-12-01", "1 more withdrawn on 2026-11-30, recorded by an earlier build"},
			scans:  map[string]int{"qa-1": 1, "qa-2": 1}},
		{
			// Nothing withdrawn in the feed at all: the stored basis is the
			// seed's, still uncertain, and the log must say so too.
			name: "day 5: quiet", feed: []map[string]any{other}, frozen: true,
			ids: []string{"DEBIAN-CVE-2026-70001", "DEBIAN-CVE-2026-70002"}, kept: 2, unsure: true,
			reason: []string{"1 more withdrawn on 2026-11-30, recorded by an earlier build"}, scans: map[string]int{"qa-2": 1}},
		{name: "day 6: the first re-issued under the key with a new fix", feed: []map[string]any{rec("1", "", "0.5"), other}, frozen: true,
			ids: []string{"DEBIAN-CVE-2026-70002"}, kept: 1, unsure: true,
			reason: []string{"DEBIAN-CVE-2026-70001 re-issued upstream under the key (seen " + carryToday.Format("2006-01-02") + ")", "still uncertain from earlier builds: 1 withdrawn advisor(ies) kept"},
			scans:  map[string]int{"qa-1": 0, "qa-2": 1, "qa-3": 1}},
		{name: "day 7: quiet after the re-issue", feed: []map[string]any{rec("1", "", "0.5"), other}, frozen: true,
			ids: []string{"DEBIAN-CVE-2026-70002"}, kept: 1, unsure: true,
			scans: map[string]int{"qa-1": 0, "qa-2": 1}},
		{name: "day 8: the second re-issued too", feed: []map[string]any{rec("1", "", "0.5"), rec("2", "", "0.5"), other}, frozen: true,
			reason: []string{"DEBIAN-CVE-2026-70002 re-issued upstream under the key (seen " + carryToday.Format("2006-01-02") + ")"},
			absent: []string{"still uncertain"},
			scans:  map[string]int{"qa-1": 0, "qa-2": 0, "qa-3": 1}},
		{name: "day 9: the whole key served again", feed: all("2.0"), scans: map[string]int{"qa-1": 1, "qa-3": 1}},
		{name: "day 10: then a plain omission", feed: []map[string]any{other}, frozen: true,
			reason: []string{"withdrew none of the advisories carried"}, absent: []string{"re-issued", "uncertain"},
			scans: map[string]int{"qa-1": 1}},
	}
	db := ""
	for _, n := range nights {
		var log string
		db, log = wdNight(t, db, wdArchive(t, n.feed...))
		prov, _ := wdMeta(t, db)
		_, frozen := prov.Frozen[key]
		if frozen != n.frozen {
			t.Fatalf("%s: frozen = %v, want %v\n%s", n.name, frozen, n.frozen, log)
		}
		for pkg, want := range n.scans {
			if rc, _ := wdScan(t, db, pkg); rc != want {
				t.Fatalf("%s: scan %s = %d, want %d\n%s", n.name, pkg, rc, want, log)
			}
		}
		if !n.frozen {
			if _, ok := prov.FrozenBasis[key]; ok {
				t.Fatalf("%s: a live key keeps a basis: %+v", n.name, prov.FrozenBasis[key])
			}
			continue
		}
		b := prov.FrozenBasis[key]
		var ids []string
		kept := 0
		for _, wd := range b.Withdrawn {
			ids = append(ids, wd.ID)
			if wd.Kept {
				kept++
			}
		}
		if strings.Join(ids, ",") != strings.Join(n.ids, ",") || kept != n.kept || b.Uncertain != n.unsure {
			t.Fatalf("%s: basis ids %v kept %d uncertain %v, want %v %d %v\n%s", n.name, ids, kept, b.Uncertain, n.ids, n.kept, n.unsure, b.Reason)
		}
		for _, f := range n.reason {
			if !strings.Contains(b.Reason, f) {
				t.Fatalf("%s: reason %q lacks %q", n.name, b.Reason, f)
			}
		}
		for _, f := range n.absent {
			if strings.Contains(b.Reason, f) {
				t.Fatalf("%s: reason %q holds %q", n.name, b.Reason, f)
			}
		}
		// The build log carries the stored basis whenever it is uncertain.
		if got := strings.Contains(log, "basis uncertain: "+b.Reason); got != b.Uncertain {
			t.Fatalf("%s: log states the stored uncertain basis = %v, want %v\n%s", n.name, got, b.Uncertain, log)
		}
		// The JSON status counts what the database stores.
		var out bytes.Buffer
		if code := StatusJSON(db, &out, &bytes.Buffer{}); code != 0 {
			t.Fatalf("%s: status = %d", n.name, code)
		}
		var doc struct {
			Providers []struct {
				Name   string `json:"name"`
				Frozen []struct {
					Key   string       `json:"key"`
					Basis *statusBasis `json:"basis"`
				} `json:"frozen"`
			} `json:"providers"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, p := range doc.Providers {
			for _, f := range p.Frozen {
				if p.Name == "osv" && f.Key == key {
					found = true
					if f.Basis == nil || f.Basis.Withdrawn != len(n.ids) || f.Basis.Kept != n.kept || f.Basis.Uncertain != n.unsure || f.Basis.Reason != b.Reason {
						t.Fatalf("%s: status basis %+v, want withdrawn %d kept %d uncertain %v", n.name, f.Basis, len(n.ids), n.kept, n.unsure)
					}
				}
			}
		}
		if !found {
			t.Fatalf("%s: status lists no frozen %s", n.name, key)
		}
		// The text status shows the same basis on its line when it is
		// uncertain or records a withdrawal, and nothing when it is plain.
		var text bytes.Buffer
		if code := Status(db, &text, &bytes.Buffer{}); code != 0 {
			t.Fatalf("%s: status = %d", n.name, code)
		}
		hasLine := strings.Contains(text.String(), "basis:      "+key+" (osv)")
		if want := b.Uncertain || len(n.ids) > 0; hasLine != want {
			t.Fatalf("%s: text basis line = %v, want %v:\n%s", n.name, hasLine, want, text.String())
		}
		if hasLine && !strings.Contains(text.String(), b.Reason) {
			t.Fatalf("%s: text status lacks the stored reason:\n%s", n.name, text.String())
		}
	}
}

// A vanished advisory -- gone from a key the provider still serves, with no
// withdrawal -- that the upstream later publishes again under the frozen key
// leaves the basis the same way a withdrawn one does.
func TestCarryForward_AReissuedVanishedAdvisoryLeavesTheBasis(t *testing.T) {
	pinCarryClock(t)
	const key = "Debian:6.0"
	other := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")
	gone := reRecord("DEBIAN-CVE-2026-71000", "qa-gone", "", "2.0", key, "Debian:12")
	kept := func(n string) map[string]any { return reRecord("DEBIAN-CVE-2026-7100"+n, "qa-"+n, "", "2.0", key) }
	db, _ := wdNight(t, "", wdArchive(t, gone, kept("1"), kept("2"), kept("3"), other))
	db, _ = wdNight(t, db, wdArchive(t, other))
	prov, _ := wdMeta(t, db)
	if b := prov.FrozenBasis[key]; len(b.Vanished) != 1 || !b.Uncertain {
		t.Fatalf("night 2: basis %+v, want one vanished, uncertain", b)
	}
	db, log := wdNight(t, db, wdArchive(t, reRecord("DEBIAN-CVE-2026-71000", "qa-gone", "", "0.5", key, "Debian:12"), other))
	prov, _ = wdMeta(t, db)
	b, ok := prov.FrozenBasis[key]
	if _, frozen := prov.Frozen[key]; !frozen || !ok {
		t.Fatalf("night 3: frozen %v basis %v, want both\n%s", frozen, ok, log)
	}
	if len(b.Vanished) != 0 || b.Uncertain || !strings.Contains(b.Reason, "DEBIAN-CVE-2026-71000, which an earlier build recorded as vanished with no withdrawal, re-issued upstream under the key (seen "+carryToday.Format("2006-01-02")+"), so it no longer counts as gone") || strings.Contains(b.Reason, "withdrawal an earlier build recorded") {
		t.Fatalf("night 3: basis %+v, want the re-issued id gone and the basis certain\n%s", b, log)
	}
	if rc, _ := wdScan(t, db, "qa-gone"); rc != 0 {
		t.Fatalf("night 3: scan of the re-issued package = %d, want 0 (its new fix)", rc)
	}
	if rc, _ := wdScan(t, db, "qa-1"); rc != 1 {
		t.Fatalf("night 3: scan of a frozen package = %d, want 1", rc)
	}
}

// Review of the crosscheck-3 fix: on a re-issue night, the earlier evidence
// restated is only what an earlier build alone recorded. A seed withdrawal
// that tonight's run withdraws again and, the key being served, leaves out
// as a retraction is no longer kept, and must not keep the basis uncertain
// with a reason that claims a kept advisory.
func TestCarryForward_AReissueNightCountsOnlyTheEarlierKeptWithdrawals(t *testing.T) {
	pinCarryClock(t)
	const key = "Debian:6.0"
	other := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")
	rec := func(n, withdrawn, fixed string, ecos ...string) map[string]any {
		return reRecord("DEBIAN-CVE-2026-7200"+n, "qa-"+n, withdrawn, fixed, ecos...)
	}
	const wdA, wdB = "2026-11-30T00:00:00Z", "2026-12-01T00:00:00Z"
	db, _ := wdNight(t, "", wdArchive(t, rec("1", "", "2.0", key), rec("2", "", "2.0", key), rec("3", "", "2.0", key),
		rec("4", "", "2.0", key), rec("5", "", "2.0", key), rec("6", "", "2.0", key), other))
	db, _ = wdNight(t, db, wdArchive(t, other))
	db, _ = wdNight(t, db, wdArchive(t, rec("1", wdA, "2.0", key), other))
	db, _ = wdNight(t, db, wdArchive(t, rec("1", wdA, "2.0", key), rec("2", wdB, "2.0", key), other))
	prov, _ := wdMeta(t, db)
	if b := prov.FrozenBasis[key]; len(b.Withdrawn) != 2 || !b.Uncertain {
		t.Fatalf("night 4: basis %+v, want two kept withdrawals, uncertain", b)
	}
	// Night 5: 72001 re-issued, 72002 still withdrawn, 72003 re-emitted under
	// Debian:12 only, 72004-72006 served: four of six, so the key is served
	// and 72002 is a retraction tonight.
	db, log := wdNight(t, db, wdArchive(t, rec("1", "", "0.5", key), rec("2", wdB, "2.0", key), rec("3", "", "2.0", "Debian:12"),
		rec("4", "", "2.0", key), rec("5", "", "2.0", key), rec("6", "", "2.0", key), other))
	prov, _ = wdMeta(t, db)
	b := prov.FrozenBasis[key]
	if len(b.Withdrawn) != 1 || b.Withdrawn[0].ID != "DEBIAN-CVE-2026-72002" || b.Withdrawn[0].Kept {
		t.Fatalf("night 5: withdrawn %+v, want 72002 left out: %+v %v\n%s", b.Withdrawn, b, prov.Frozen, log)
	}
	if b.Uncertain || strings.Contains(b.Reason, "still uncertain") {
		t.Fatalf("night 5: basis uncertain=%v %q, want certain: no kept withdrawal is left\n%s", b.Uncertain, b.Reason, log)
	}
}

// When tonight's run is uncertain on its own evidence and withdrew nothing,
// the earlier build's withdrawals it still carries are named in the reason
// with their date, not only counted.
func TestCarryForward_AnUncertainNightNamesTheEarlierWithdrawals(t *testing.T) {
	pinCarryClock(t)
	at := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	seed := carrySeed(t, map[string]store.Provenance{
		"osv": {
			Ecosystems: []string{"Debian:11", "Debian:12"}, DataAsOf: seedFreezeTime,
			Frozen: map[string]time.Time{"Debian:11": frozenEarlier},
			FrozenBasis: map[string]store.FreezeBasis{"Debian:11": {
				Reason: "an earlier night's reason", Uncertain: true,
				Withdrawn: []store.Withdrawal{{ID: "REC-OLD", At: at, Kept: true}},
			}},
		},
	}, adv("REC-ONLY", affects("Debian:11", "gpac")), adv("REC-LIVE", affects("Debian:12", "gpac")))
	dst, code, log := buildWithEOL(t, seed, catalog(debian11Sep, debian12),
		fakeProvider{name: "osv", covers: []string{"Debian:12"}, advs: []advisory.Advisory{adv("REC-LIVE", affects("Debian:12", "gpac"))}})
	if code != 0 {
		t.Fatalf("Update = %d:\n%s", code, log)
	}
	_, m := openOut(t, dst)
	b := m.Providers["osv"].FrozenBasis["Debian:11"]
	if !b.Uncertain || len(b.Withdrawn) != 1 || !strings.Contains(b.Reason, "1 more withdrawn on 2026-11-30, recorded by an earlier build") {
		t.Fatalf("basis %+v\n%s", b, log)
	}
}
