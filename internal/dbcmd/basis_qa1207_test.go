package dbcmd

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-07 (crosscheck 4, boundaries/series and
// boundaries/upgrade-untracked-vanished): four places where the stored basis,
// the log and the evidence disagreed.

// rewriteSeed copies db into a new database whose meta fn has edited: the
// shape of a seed an older build wrote, or one carrying a basis this build's
// rules would not produce from the fixture alone.
func rewriteSeed(t *testing.T, db string, fn func(*store.Meta)) string {
	t.Helper()
	src, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	m, err := src.Meta()
	if err != nil {
		t.Fatal(err)
	}
	var all []advisory.Advisory
	if err := src.EachAdvisory(func(a advisory.Advisory) error { all = append(all, a); return nil }); err != nil {
		t.Fatal(err)
	}
	src.Close()
	fn(&m)
	out := strings.TrimSuffix(db, ".db") + "-rewritten.db"
	w, err := store.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range all {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(m); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func basisOf(t *testing.T, db, key string) (store.FreezeBasis, bool, store.FreezeBasis, bool) {
	t.Helper()
	prov, b := wdMeta(t, db)
	_ = b
	f, frozen := prov.FrozenBasis[key]
	r, retired := prov.Retired[key]
	return f, frozen, r, retired
}

func wdIDs(wds []store.Withdrawal) []string {
	var out []string
	for _, wd := range wds {
		out = append(out, wd.ID)
	}
	return out
}

// An older seed recorded explicit withdrawal A and, only in its reason, an
// advisory that vanished with no withdrawal. When A is re-issued, nothing in
// that seed shows the doubt was A's alone, so it stands -- as it does when
// the same nights are built by this build from the start (B recorded by id).
func TestCarryForward_QA1207_AnOlderSeedsUnnamedDoubtSurvivesAReissue(t *testing.T) {
	pinCarryClock(t)
	const key = "Debian:6.0"
	const wdAt = "2026-09-27T00:00:00Z"
	other := wdRecord("DEBIAN-CVE-2026-80900", "qa-other", false, "Debian:12")
	a := func(withdrawn string) map[string]any {
		return reRecord("DEBIAN-CVE-2026-80800", "qa-a", withdrawn, "2.0", key, "Debian:12")
	}
	b := reRecord("DEBIAN-CVE-2026-80801", "qa-b", "", "2.0", key, "Debian:12")
	var ks []map[string]any
	for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
		ks = append(ks, reRecord("DEBIAN-CVE-2026-8081"+n, "qa-k"+n, "", "2.0", key))
	}
	night1 := append([]map[string]any{a(""), b, other}, ks...)
	db, _ := wdNight(t, "", wdArchive(t, night1...))
	// Night 2: the key is not served; A is withdrawn, B is gone.
	night2 := append([]map[string]any{a(wdAt), other}, ks...)
	for i := range night2[2:] {
		night2[2+i] = reRecord("DEBIAN-CVE-2026-8081"+string(rune('1'+i)), "qa-k"+string(rune('1'+i)), "", "2.0", "Debian:12")
	}
	db, log := wdNight(t, db, wdArchive(t, night2...))
	f, frozen, _, _ := basisOf(t, db, key)
	if !frozen || !f.Uncertain || len(f.Vanished) != 1 || !slices.Equal(wdIDs(f.Withdrawn), []string{"DEBIAN-CVE-2026-80800"}) {
		t.Fatalf("night 2: basis %+v frozen %v; want A withdrawn, B vanished, uncertain\n%s", f, frozen, log)
	}
	// The older seed: no Vanished field, the vanishing only in the reason.
	old := rewriteSeed(t, db, func(m *store.Meta) {
		p := m.Providers["osv"]
		fb := p.FrozenBasis[key]
		fb.Vanished = nil
		fb.Reason = "the upstream stopped serving the key; 1 advisor(ies) also left keys it still serves with no withdrawal to say why"
		p.FrozenBasis = withBasis(p.FrozenBasis, key, fb)
		m.Providers["osv"] = p
	})
	// Night 3: A is re-issued under the key.
	night3 := append([]map[string]any{a(""), other}, night2[2:]...)
	for _, seed := range []struct{ name, db string }{{"older seed", old}, {"this build's seed", db}} {
		out, log := wdNight(t, seed.db, wdArchive(t, night3...))
		f, frozen, _, _ := basisOf(t, out, key)
		if !frozen || !f.Uncertain || len(f.Withdrawn) != 0 {
			t.Errorf("%s, night 3: basis %+v frozen %v; want uncertain still, A gone from Withdrawn\n%s", seed.name, f, frozen, log)
		}
		if seed.name == "older seed" && !strings.Contains(f.Reason, "names none of the advisories behind its doubt") {
			t.Errorf("older seed, night 3: reason %q; want the unnamed doubt said", f.Reason)
		}
	}
}

// An advisory an earlier build recorded as vanished with no withdrawal, then
// withdrawn upstream with a date: the basis moves it to Withdrawn with that
// date, on a frozen key and on a retired one, and the doubt it caused goes.
func TestCarryForward_QA1207_AVanishedAdvisorysLaterWithdrawalIsRecorded(t *testing.T) {
	pinCarryClock(t)
	const key = "Debian:6.0"
	const wdAt = "2026-09-28T00:00:00Z"
	other := wdRecord("DEBIAN-CVE-2026-95900", "qa-other", false, "Debian:12")
	x := func(withdrawn string) map[string]any {
		return reRecord("DEBIAN-CVE-2026-95000", "qa-x", withdrawn, "2.0", key, "Debian:12")
	}
	k := func(n string) map[string]any { return reRecord("DEBIAN-CVE-2026-9500"+n, "qa-k"+n, "", "2.0", key) }

	t.Run("frozen", func(t *testing.T) {
		db, _ := wdNight(t, "", wdArchive(t, x(""), k("1"), k("2"), k("3"), other))
		db, _ = wdNight(t, db, wdArchive(t, other))
		f, frozen, _, _ := basisOf(t, db, key)
		if !frozen || !f.Uncertain || !slices.Equal(f.Vanished, []string{"DEBIAN-CVE-2026-95000"}) {
			t.Fatalf("night 2: basis %+v; want X vanished, uncertain", f)
		}
		db, log := wdNight(t, db, wdArchive(t, x(wdAt), other))
		f, frozen, _, _ = basisOf(t, db, key)
		if !frozen || f.Uncertain || len(f.Vanished) != 0 || len(f.Withdrawn) != 1 || f.Withdrawn[0].ID != "DEBIAN-CVE-2026-95000" ||
			!f.Withdrawn[0].At.Equal(time.Date(2026, 9, 28, 0, 0, 0, 0, time.UTC)) ||
			!strings.Contains(f.Reason, "DEBIAN-CVE-2026-95000 withdrawn 2026-09-28, which an earlier build recorded as vanished with no withdrawal, withdrawn upstream on 2026-09-28") {
			t.Fatalf("night 3: basis %+v; want X withdrawn on 2026-09-28, nothing vanished, certain\n%s", f, log)
		}
		if rc, _ := wdScan(t, db, "qa-k1"); rc != 1 {
			t.Errorf("night 3: scan of a carried package = %d, want 1", rc)
		}
	})
	t.Run("retired", func(t *testing.T) {
		db, _ := wdNight(t, "", wdArchive(t, x(""), other))
		db, _ = wdNight(t, db, wdArchive(t, other))
		_, _, r, retired := basisOf(t, db, key)
		if !retired || !r.Uncertain || len(r.Vanished) != 1 {
			t.Fatalf("night 2: retired %v basis %+v; want X vanished, uncertain", retired, r)
		}
		db, log := wdNight(t, db, wdArchive(t, x(wdAt), other))
		_, _, r, retired = basisOf(t, db, key)
		if !retired || r.Uncertain || len(r.Vanished) != 0 || len(r.Withdrawn) != 1 ||
			!strings.HasPrefix(r.Reason, "every advisory the seed held under it (1) was withdrawn upstream") ||
			!strings.Contains(r.Reason, "withdrawn upstream on 2026-09-28") {
			t.Fatalf("night 3: retired %v basis %+v; want X withdrawn, certain, the reason restated\n%s", retired, r, log)
		}
		// Night 4, quiet: the basis stands as night 3 left it.
		db, _ = wdNight(t, db, wdArchive(t, other))
		if _, _, r4, _ := basisOf(t, db, key); r4.Reason != r.Reason || r4.Uncertain || len(r4.Withdrawn) != 1 {
			t.Errorf("night 4: basis %+v; want night 3's", r4)
		}
		if rc, _ := wdScan(t, db, "qa-x"); rc != 2 {
			t.Errorf("night 4: scan under the retired key = %d, want 2 (not covered)", rc)
		}
	})
}

// A partial freeze whose night also dropped an advisory with no withdrawal:
// the log said it was left out, and the stored basis said nothing vanished
// and nothing was uncertain. Both now say the same.
func TestCarryForward_QA1207_APartialFreezeRecordsWhatItLeftOut(t *testing.T) {
	pinCarryClock(t)
	const key = "Debian:6.0"
	r := func(ecos ...string) map[string]any {
		return reRecord("DEBIAN-CVE-2026-96000", "qa-r", "", "2.0", ecos...)
	}
	xr := reRecord("DEBIAN-CVE-2026-96001", "qa-x", "", "2.0", key, "Debian:12")
	live := reRecord("DEBIAN-CVE-2026-96002", "qa-live", "", "2.0", key)
	db, _ := wdNight(t, "", wdArchive(t, r(key, "Debian:12"), xr, live))
	db, log := wdNight(t, db, wdArchive(t, r("Debian:12"), live))
	f, frozen, _, _ := basisOf(t, db, key)
	if !frozen || !f.Uncertain || !slices.Equal(f.Vanished, []string{"DEBIAN-CVE-2026-96001"}) || !strings.Contains(f.Reason, "1 left the key with no withdrawal to say why, read as withdrawn (D16)") {
		t.Fatalf("basis %+v frozen %v; want X vanished, uncertain, said\n%s", f, frozen, log)
	}
	if !strings.Contains(log, "1 not re-emitted at all, left withdrawn (D16)") {
		t.Errorf("log does not say X was left out:\n%s", log)
	}
	if rc, _ := wdScan(t, db, "qa-r"); rc != 1 {
		t.Errorf("scan of the restored package = %d, want 1", rc)
	}
}

// A retirement whose seed basis already held an earlier night's withdrawal
// and vanishing: the log counts and names tonight's, and says the earlier
// ones apart; the stored basis holds both.
func TestCarryForward_QA1207_ARetirementLogNamesTonightsIDs(t *testing.T) {
	pinCarryClock(t)
	const key = "Debian:6.0"
	const wdAt = "2026-09-28T00:00:00Z"
	other := wdRecord("DEBIAN-CVE-2026-97900", "qa-other", false, "Debian:12")
	a := func(withdrawn string) map[string]any {
		return reRecord("DEBIAN-CVE-2026-97000", "qa-a", withdrawn, "2.0", key, "Debian:12")
	}
	b := reRecord("DEBIAN-CVE-2026-97001", "qa-b", "", "2.0", key, "Debian:12")
	db, _ := wdNight(t, "", wdArchive(t, a(""), b, other))
	seeded := rewriteSeed(t, db, func(m *store.Meta) {
		p := m.Providers["osv"]
		p.FrozenBasis = withBasis(p.FrozenBasis, key, store.FreezeBasis{
			Reason:    "an earlier night's",
			Uncertain: true,
			Withdrawn: []store.Withdrawal{{ID: "DEBIAN-CVE-2026-97002", Keys: []string{key}, At: time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC)}},
			Vanished:  []string{"DEBIAN-CVE-2026-97003"},
		})
		m.Providers["osv"] = p
	})
	out, log := wdNight(t, seeded, wdArchive(t, a(wdAt), other))
	_, _, r, retired := basisOf(t, out, key)
	if !retired || !slices.Equal(wdIDs(r.Withdrawn), []string{"DEBIAN-CVE-2026-97000", "DEBIAN-CVE-2026-97002"}) || !slices.Equal(r.Vanished, []string{"DEBIAN-CVE-2026-97001", "DEBIAN-CVE-2026-97003"}) {
		t.Fatalf("retired %v basis %+v; want both nights' ids", retired, r)
	}
	line := ""
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "is no longer covered") {
			line = l
		}
	}
	if !strings.Contains(line, "withdrew 1 (DEBIAN-CVE-2026-97000 withdrawn 2026-09-28)") ||
		!strings.Contains(line, "dropped 1 with no withdrawal while still serving another key they affect (DEBIAN-CVE-2026-97001)") ||
		!strings.Contains(line, "an earlier build had recorded 1 more withdrawn and 1 more vanished with no withdrawal") ||
		strings.Contains(line, "97002") || strings.Contains(line, "97003") {
		t.Errorf("retirement log line %q; want tonight's one and one by id, the earlier ones counted apart", line)
	}
}
