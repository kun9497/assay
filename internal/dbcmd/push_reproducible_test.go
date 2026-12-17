package dbcmd

import (
	"testing"
)

// Review of main 19a5dacb, 2026-12-16, through Push: one unchanged database
// pushed twelve times reached the registry under three layer digests, so a
// republish could need a new signature for the same content. The compaction
// let bbolt place two buckets in map order. The same database is the same
// digest now, on every push.
func TestPush_TheSameDatabaseIsTheSameDigest(t *testing.T) {
	path := publishDBBearing(t, map[string]int{"v3.25/main": 304}, map[string]int{"v3.25/main": 298})
	var first string
	for run := 0; run < 24; run++ {
		ref := liveRegistry(t)
		if code, errOut := pushTo(t, path, ref, false); code != 0 {
			t.Fatalf("run %d: Push = %d\n%s", run, code, errOut)
		}
		got := manifestDigest(t, ref)
		if run == 0 {
			first = got
		} else if got != first {
			t.Fatalf("run %d published %s, run 0 published %s", run, got, first)
		}
	}
}
