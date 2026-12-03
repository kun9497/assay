package dbcmd

import (
	"slices"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// QA 2026-12-01 A3, through Update: a provider that emits one ID twice in a
// build -- the archive's revision naming Debian:11, then the delta's
// correction naming Debian:12 only -- must leave the same database as one that
// emitted the correction alone. The stale index entry the first revision left
// made Debian:11 look live to carry-forward, so the three frozen advisories
// and the freeze were gone with exit 0.
func TestUpdate_ReplacedRecordLeavesNoIndexBehind(t *testing.T) {
	pinCarryClock(t)
	seed := erosionSeed(t)
	old := adv("REC-CORRECTION", affects("Debian:11", "demo"))
	newer := adv("REC-CORRECTION", affects("Debian:12", "demo"))

	type outcome struct {
		retained []string
		under    []string
		frozen   bool
	}
	build := func(advs ...advisory.Advisory) outcome {
		t.Helper()
		p := eroded()
		p.advs = append(slices.Clone(p.advs), advs...)
		dst, code, logs := buildWithEOL(t, seed, catalog(debian11Sep, debian12), p)
		if code != 0 {
			t.Fatalf("Update = %d, want 0:\n%s", code, logs)
		}
		db, meta := openOut(t, dst)
		under, err := db.IDsUnder("Debian:11")
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(under)
		_, frozen := meta.Providers["osv"].Frozen["Debian:11"]
		return outcome{lookupIDs(t, db, "Debian:11", "libfoo"), under, frozen}
	}

	final := build(newer)
	replayed := build(old, newer)
	for _, o := range []outcome{final, replayed} {
		if len(o.retained) != 3 || !o.frozen {
			t.Errorf("Debian:11 libfoo = %v, frozen %v; want REC-R1..R3 restored and the key frozen", o.retained, o.frozen)
		}
		if slices.Contains(o.under, "REC-CORRECTION") {
			t.Errorf("Debian:11 index still names REC-CORRECTION, which its final record does not: %v", o.under)
		}
	}
	if !slices.Equal(final.under, replayed.under) || !slices.Equal(final.retained, replayed.retained) {
		t.Errorf("archive-then-delta build differs from final-only build:\n final    %+v\n replayed %+v", final, replayed)
	}
	// The same input processed again gives the same counts.
	if again := build(old, newer); !slices.Equal(again.under, replayed.under) || !slices.Equal(again.retained, replayed.retained) {
		t.Errorf("reprocessing changed the result: %+v then %+v", replayed, again)
	}
}
