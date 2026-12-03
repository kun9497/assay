package osv

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
)

// revisions keeps one revision per OSV id across every archive one Fetch
// reads (QA 2026-12-03 I2).
//
// OSV ships a record in every archive whose ecosystem it names, so a GHSA that
// covers npm and PyPI arrives twice, and the store's by-id bucket is
// last-writer-wins. When the two archives were exported at different moments
// they can hold different revisions of the record, and whichever archive came
// last in Ecosystems decided the stored fix: an older revision read after the
// newer one put back a fixed version of 1.0.0 over 2.0.0, and an installed
// 1.5.0 went from Critical to clean on archive order alone. OSV's own rule is
// that `modified` orders revisions, so the newest is kept whatever the order.
//
// Two different contents under one `modified` have no order OSV defines. One
// is kept by its content digest, so the build is the same whichever archive
// comes first, and the id is named on the build log as a conflict, because a
// reader cannot otherwise tell that the stored record was one of two.
type revisions struct {
	seen       map[string]revision
	superseded int
	duplicates int
	conflicts  []string
}

type revision struct {
	modified int64
	digest   [16]byte
}

func newRevisions() *revisions { return &revisions{seen: map[string]revision{}} }

// admit reports whether a should be emitted: true for the first revision of
// its id and for one newer than every revision emitted before it.
func (r *revisions) admit(a advisory.Advisory) (bool, error) {
	blob, err := json.Marshal(a)
	if err != nil {
		return false, fmt.Errorf("digest %s: %w", a.ID, err)
	}
	sum := sha256.Sum256(blob)
	cur := revision{modified: a.Modified.UnixNano()}
	copy(cur.digest[:], sum[:])
	prev, ok := r.seen[a.ID]
	switch {
	case !ok, cur.modified > prev.modified:
		r.seen[a.ID] = cur
		return true, nil
	case cur.modified < prev.modified:
		r.superseded++
		return false, nil
	case cur.digest == prev.digest:
		r.duplicates++
		return false, nil
	}
	r.conflicts = append(r.conflicts, a.ID)
	// Greater digest wins. The direction is arbitrary and a mutation that
	// flips it survives by design: either direction keeps the same revision
	// whichever archive arrives first, which is the property held.
	if bytes.Compare(cur.digest[:], prev.digest[:]) > 0 {
		r.seen[a.ID] = cur
		return true, nil
	}
	return false, nil
}

// conflictLine names the ids two archives disagreed on under one modified
// time, or "" when there were none.
func (r *revisions) conflictLine() string {
	if len(r.conflicts) == 0 {
		return ""
	}
	ids := slices.Compact(slices.Sorted(slices.Values(r.conflicts)))
	shown := ids
	if len(shown) > 10 {
		shown = shown[:10]
	}
	more := ""
	if len(ids) > len(shown) {
		more = fmt.Sprintf(" and %d more", len(ids)-len(shown))
	}
	return fmt.Sprintf("osv: warning: %d record id(s) arrived in two archives with different content under one "+
		"modified time; one was kept by content digest, the same whichever archive is read first: %s%s",
		len(ids), strings.Join(shown, ", "), more)
}

func (r *revisions) String() string {
	return fmt.Sprintf("osv: revisions across archives: %d older revision(s) not stored over a newer one, "+
		"%d identical copy(ies) skipped", r.superseded, r.duplicates)
}
