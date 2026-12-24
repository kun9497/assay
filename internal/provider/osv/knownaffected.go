package osv

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/version"
)

// boundKnownAffected closes an entry's open ranges at the upper bound GitHub
// states for it (review of 2026-12-24, fourth round).
//
// GitHub writes an advisory's affected versions as a range and a first
// patched version. For "affected: >= 3.0.0, < 4.0.0; patched: none" OSV has
// no event: a `fixed` would name a fix nobody stated. The export is a range
// with `introduced` alone, and the bound goes to the entry's
// database_specific.last_known_affected_version_range ("< 4.0.0"). Stored
// as exported, the range held every later version for ever: nuxt 4, xlsx
// 0.20.3, Keycloak 26.7.3, Undertow 2.4.3 and Mautic 7.2.0 were reported
// with no fix, and nothing a user could upgrade to cleared them. 256 entries
// of the eight language archives had the shape on 2026-12-23, every one of
// them a single range with one `introduced` and a bound written "< X"; 255
// of them are closed here.
//
// The bound is written as the range's `limit` event: OSV's own exclusive end
// that is no fix, read by every walk through version.InRange, so a version
// below it is still reported with no fix and one at or above it is not held.
//
// OSV's `versions` list for such an entry is enumerated from the range as
// exported, the open one, and runs past the bound (Undertow's names
// 2.4.3.Final under "< 2.4.0.Beta1"). The list is consulted when no range
// holds a version, so it is held to the bound here too: a listed version at
// or above it is dropped. This is the one place a stored entry is not the
// record's own list (D13); D35's repair and D92's sentinel are the
// precedents for deciding at ingestion what every reader would otherwise
// have to remember.
//
// Read only for what was measured. A bound beside a `fixed` or a
// `last_affected` changes nothing, because the record closes its own
// window. An open range is left open, and counted, when its bound is not
// "< X", when X is no version of the ecosystem, or when X is not above the
// version the range opens at. No entry has the first shape; one has the
// second (zencart/zencart, "< 1.5.5e", which Composer's order does not
// read); and the third would leave a window that holds nothing, which is a
// silence no record asked for. An entry of an ecosystem assay has no
// comparer for is passed over without a count, since nothing is ever
// matched against it.
//
// The listed versions are compared in the ecosystem's own order, the order
// the scan matches the list in, whatever the type of the range beside them.
//
// counted is false for an entry of another ecosystem than the archive being
// read: a record naming two ecosystems ships in both archives, and each of
// its entries is counted in its own.
const knownAffectedKey = "last_known_affected_version_range"

func boundKnownAffected(aff *advisory.Affected, raw json.RawMessage, counted bool, st *stats) {
	var open []int
	for i, r := range aff.Ranges {
		if openRange(r) {
			open = append(open, i)
		}
	}
	// The key is looked for before anything is decoded: most entries with an
	// open range are a distribution's, and carry no such field.
	if len(open) == 0 || !bytes.Contains(raw, []byte(knownAffectedKey)) {
		return
	}
	var ds struct {
		Bound json.RawMessage `json:"last_known_affected_version_range"`
	}
	if json.Unmarshal(raw, &ds) != nil || len(ds.Bound) == 0 {
		return
	}
	tally := counted && st != nil
	unread := func() {
		if tally {
			st.KnownAffectedUnread++
		}
	}
	cmp, ok := version.For(aff.Ecosystem)
	if !ok {
		return // nothing is ever matched against this entry
	}
	var stated string
	if json.Unmarshal(ds.Bound, &stated) != nil {
		unread()
		return
	}
	if strings.TrimSpace(stated) == "" {
		return // a null or a blank states no bound
	}
	bound, ok := exclusiveBound(stated)
	if !ok {
		unread()
		return
	}
	for _, i := range open {
		rc := version.RangeComparer(cmp, aff.Ranges[i].Type)
		if _, err := rc.Compare(bound, bound); err != nil {
			unread()
			return
		}
		for _, e := range aff.Ranges[i].Events {
			if e.Introduced == "0" {
				continue
			}
			if n, err := rc.Compare(e.Introduced, bound); err != nil || n >= 0 {
				unread()
				return
			}
		}
	}
	for _, i := range open {
		aff.Ranges[i].Events = append(aff.Ranges[i].Events, advisory.Event{Limit: bound})
	}
	var kept []string
	for _, v := range aff.Versions {
		// A listed version the comparer cannot place is kept: it cannot be
		// shown to be past the bound, and the scan reports it as unread.
		if n, err := cmp.Compare(v, bound); err == nil && n >= 0 {
			continue
		}
		kept = append(kept, v)
	}
	if tally {
		st.KnownAffectedBounded++
		st.KnownAffectedVersions += len(aff.Versions) - len(kept)
	}
	aff.Versions = kept
}

// openRange reports whether a range states where it opens and nothing else:
// no fix, no last affected version, no limit. (A range with no event at all
// does not reach here: convert stores none.)
func openRange(r advisory.Range) bool {
	if len(r.Events) == 0 {
		return false
	}
	for _, e := range r.Events {
		if e.Introduced == "" || e != (advisory.Event{Introduced: e.Introduced}) {
			return false
		}
	}
	return true
}

// exclusiveBound reads "< X" and returns X. GitHub's other spelling, "<= X",
// is not read: on an open range it would be a last affected version, and no
// entry has one (GitHub exports those as `last_affected` itself).
func exclusiveBound(s string) (string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "<")
	if !ok {
		return "", false
	}
	bound := strings.TrimSpace(rest)
	if bound == "" || strings.ContainsAny(bound, " \t\r\n,<>=") {
		return "", false
	}
	return bound, true
}
