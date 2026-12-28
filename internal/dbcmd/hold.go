package dbcmd

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/store"
)

// heldProvider is a provider whose feed was not found and whose keys this
// build carries from the seed (D110 revised 2026-12-28).
type heldProvider struct {
	name string
	err  error
}

// confirmHold holds h to what carry-forward put in w: every key the seed
// declares for it, by its records, after the carry. It writes what is held,
// or returns why the hold is refused.
//
// The seed's metadata declares keys and does not vouch for a record under
// them, and the warning used to be written from it before anything was
// carried: a seed declaring two keys and storing nothing said two were held
// (cross-check of 2026-12-28). A held key is one whose every seed record is
// in w. One that is not held is another provider's this run, with records of
// its own under the key -- said, and left to `db push`, whose per-key count
// judges what the new owner holds -- or it is a loss, which stops the build.
func confirmHold(w *store.Bolt, h heldProvider, seed store.Provenance, carry carryResult, running map[string]store.Provenance, stderr io.Writer) (refused string, err error) {
	owner := map[string]string{}
	for _, name := range sortedKeys(running) {
		if name == h.name {
			continue
		}
		for _, eco := range running[name].Ecosystems {
			owner[eco] = name
		}
	}
	var held, moved, lost []string
	for _, key := range sortedOrEmpty(seed.Ecosystems) {
		ids, err := w.IDsUnder(key)
		if err != nil {
			return "", fmt.Errorf("count %s: %w", key, err)
		}
		was, now := carry.seedCounts[key], len(ids)
		by := owner[key]
		switch {
		case by != "" && now == 0:
			lost = append(lost, fmt.Sprintf("%s declares %s this run and stored no advisory under it, where the seed held %d", by, key, was))
		case by != "":
			moved = append(moved, fmt.Sprintf("%s is not held: %s declares it this run with %d advisories (the seed held %d)", key, by, now, was))
		case was == 0:
			lost = append(lost, fmt.Sprintf("the seed declares %s and holds no advisory under it", key))
		case now < was || !slices.Contains(running[h.name].Ecosystems, key):
			// Not reachable by the whole-key rule as it stands: a held
			// provider reports no withdrawal and declares no other key, the
			// two things that leave a record out. Kept, because the promise
			// is about what w holds and not about that rule.
			lost = append(lost, fmt.Sprintf("%d of the seed's %d advisories under %s were carried", now, was, key))
		default:
			held = append(held, fmt.Sprintf("%s: %d advisories", key, now))
		}
	}
	// What the seed's own build fetched, where it recorded that: zero on a
	// seed that was itself held. A provider that says its feed is gone counts
	// one record per advisory (Photon's Fetch), so fewer is a loss inside a
	// key, which no key's own count shows.
	if had := carry.heldRecords[h.name]; had < seed.Records {
		lost = append(lost, fmt.Sprintf("the seed's build recorded %d advisories and the seed holds %d", seed.Records, had))
	}
	if len(lost) > 0 {
		return strings.Join(lost, "; "), nil
	}
	if len(held) == 0 {
		return "nothing is left to hold: every key the seed declares for it is another provider's this run", nil
	}
	// The line the nightly's annotation and its summary read.
	fmt.Fprintf(stderr, "warning: %s: feed not found; holding the seed's %d key(s) frozen instead of failing the build (%s): %v\n",
		h.name, len(held), strings.Join(held, ", "), h.err)
	for _, m := range moved {
		fmt.Fprintf(stderr, "warning: %s: %s\n", h.name, m)
	}
	return "", nil
}
