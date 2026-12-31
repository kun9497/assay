package dbcmd

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// carryNow is the seam for "today" in the entry-level rule's past-EOL
// judgement (D110), the same shape as scancmd's clockNow (D87): EOL is derived
// by comparing a catalog row's EOLFrom against the moment the build runs, so
// a test pins it to drive both sides of the boundary.
var carryNow = time.Now

// mergeAffected is the one write carry-forward makes, held in a variable so a
// test can observe the batch sizes it is called with -- "merges are batched"
// (D57) is otherwise invisible from the outside, since one big transaction
// stores exactly the same records.
var mergeAffected = (*store.Bolt).MergeAffected

// carryResult is what carryForward did, for the lines Update prints after it.
type carryResult struct {
	// ran is whether the seed's records were read at all. They are read on
	// every seeded, non-ratings-only build, even with nothing to carry,
	// because the per-key count lines take their old counts from that pass;
	// without it there are no seed counts to print against.
	ran bool
	// records is how many records carry-forward wrote (inserted or merged
	// into); added is how many of those this run had not emitted at all.
	records, added int
	// seedCounts is the seed's advisory count per key, once per record per
	// key -- AdvisoryCounts' rule, gathered in the same pass.
	seedCounts map[string]int
	// renamed is every seed key carry-forward left behind because its
	// provider declared it renamed to a key it serves this run (D115), for
	// printKeyCounts' line in place of the count line that would otherwise
	// read as the key losing everything.
	renamed map[string]renamedKey
	// heldRecords is, per provider held from the seed, how many of the
	// seed's records hold an entry under a key the seed declares for it,
	// whoever serves the key now (confirmHold).
	heldRecords map[string]int
}

// renamedKey is one applied D115 declaration: the successor, the provider
// that declared it, and how many of the seed's records under the old key
// this run also stored under the successor by the same ID -- the measure of
// how much of the old key the new one already holds, so a reader of the
// nightly log can see the rename was a respelling and not a loss.
type renamedKey struct {
	to, by  string
	overlap int
}

// sharedKeys names every ecosystem key more than one provider declared this
// run, one message per key, sorted so the refusal reads the same every night.
func sharedKeys(providers map[string]store.Provenance) []string {
	owners := map[string][]string{}
	for _, name := range sortedKeys(providers) {
		for _, eco := range providers[name].Ecosystems {
			// A provider that lists a key twice is not two providers.
			if o := owners[eco]; len(o) > 0 && o[len(o)-1] == name {
				continue
			}
			owners[eco] = append(owners[eco], name)
		}
	}
	var out []string
	for _, eco := range sortedKeys(owners) {
		names := owners[eco]
		if len(names) < 2 {
			continue
		}
		list := strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
		out = append(out, fmt.Sprintf("providers %s both declare %s", list, eco))
	}
	return out
}

// pastEOLKeys builds the set of ecosystem keys whose release is past its
// EOLFrom as of now, from this build's D87 catalog rows, each mapped to that
// date. Each row is turned into a key through pkgmeta.Distro.Ecosystem() --
// the function a scan keys its own packages with -- and never by string
// surgery on key names: a key spelled here any other way could drift from
// the one advisories are stored under (SLES's ".SP" fold, Ubuntu's ":LTS",
// Alpine's "v") and silently restore nothing, or restore the wrong release.
//
// Past EOLFrom is only the first half of the entry-level rule's test, and on
// purpose the half the catalog answers: EOLFrom is the earliest "the distro
// itself stopped" in every shape the catalog has published, while which
// LATER phase a provider's feed keeps publishing through is not something
// any column says. endoflife.date reshaped the Debian product between the
// 2026-08-30 and 09-20 artifacts -- bullseye's EOLFrom moved from the end of
// security support (2024-08-14) to the end of LTS (2026-08-31), and EOESFrom
// from the end of LTS to Freexian's ELTS (2031) -- so a rule pinning meaning
// to a column or label per distro breaks on the next reshape; D110 first
// shipped gating on the latest of the three dates, which put Debian:11 out
// of reach until 2031. The second half, whether the provider is still
// adding records to the key, is asked of the data (see newUnder).
// EOASFrom, EOESFrom and IsMaintained are not consulted; IsMaintained is set
// under a third party's extended support too (see store.EOLRelease).
//
// A row Ecosystem() rejects is skipped and counted, not guessed at. An
// EOLFrom that is empty or does not parse leaves the row not past EOL: an
// unpublished date is not evidence the release ended, and a live key's
// entries are never restored. "Past" begins the day after EOLFrom (UTC),
// endoflife.date's own isEol semantics and the same comparison
// scancmd.eolStatusFromRow makes. Both were now.After(EOLFrom at midnight),
// which put the EOLFrom day itself past EOL (audit A9).
func pastEOLKeys(rows []store.EOLRelease, now time.Time) (map[string]string, int) {
	past := map[string]string{}
	rejected := 0
	for _, row := range rows {
		key, err := pkgmeta.Distro{ID: row.DistroID, VersionID: row.Release}.Ecosystem()
		if err != nil {
			rejected++
			continue
		}
		d, err := time.Parse("2006-01-02", row.EOLFrom)
		if err != nil || now.Before(d.AddDate(0, 0, 1)) {
			continue
		}
		past[key] = row.EOLFrom
	}
	return past, rejected
}

// newUnder reports whether this run stored, under key, any record the seed
// did not already hold under key -- a record new to the seed, or one the seed
// held only under other keys. Either is the provider still adding to the
// release, which makes the key live whatever the catalog's dates say: its
// narrowings are the upstream correcting itself, and the entry-level rule
// must leave them alone.
//
// It is the half of the rule the data answers, measured on the first
// recovery build (run 36541185015, 2026-09-29): Debian:11 was flat at 2,562
// records, while Amazon Linux:2 (+119), Ubuntu:16.04:LTS (+2,526), Red Hat:6
// (+752), SLES:15.SP3 (+1,799) and openSUSE Leap:15.6 (+14,963) all kept
// growing past their EOLFrom -- and a dates-only rule "restored" the
// corrections on every one of them.
//
// This run's side comes from w's index (IDsUnder), read before carry-forward
// writes anything; the seed's side from its by-id records (seed.Advisory),
// never its index, which may be a schema behind. It stops at the first new
// record, so a live key costs little and only a flat key is read in full.
func newUnder(w, seed *store.Bolt, key string) (bool, error) {
	ids, err := w.IDsUnder(key)
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		held, found, err := seed.Advisory(id)
		if err != nil {
			return false, err
		}
		if !found || !slices.ContainsFunc(held.Affected, func(x advisory.Affected) bool { return x.Ecosystem == key }) {
			return true, nil
		}
	}
	return false, nil
}

// freezeSince is the freeze time for key: the seed's existing Frozen[key] if
// it had one -- the FIRST night the key's data stopped arriving, carried
// unchanged on every later night rather than refreshed (D12) -- otherwise the
// key's own date in the seed provider's KeyAsOf when it recorded one (D113
// revised 2026-11-09: Debian:11 had been dated 2026-08-19 by osv's
// provider-wide minimum, which was the CleanStart archive's Last-Modified and
// not Debian's), otherwise the seed provider's DataAsOf, when the data being
// carried was last current.
func freezeSince(seedMeta store.Meta, name, key string) time.Time {
	if p, ok := seedMeta.Providers[name]; ok && slices.Contains(p.Ecosystems, key) {
		return keyFreezeDate(p, key)
	}
	// The key's seed owner under another name: a provider rename between two
	// builds. Its provenance is still the truest date there is.
	for _, n := range sortedKeys(seedMeta.Providers) {
		p := seedMeta.Providers[n]
		if slices.Contains(p.Ecosystems, key) {
			return keyFreezeDate(p, key)
		}
	}
	// No seed provider declared it at all. The seed's build time is an upper
	// bound on how fresh its data can be, which errs old, never fresh.
	return seedMeta.BuiltAt
}

// keyFreezeDate is freezeSince's per-provider half: an existing freeze first,
// then the key's own archive date, then the provider's. The IsZero guard on
// KeyAsOf is belt and braces -- no provider writes a zero entry (osv and
// amazon skip an undated archive instead), so a mutation dropping it survives
// as a true equivalent, not a gap.
func keyFreezeDate(p store.Provenance, key string) time.Time {
	if since, ok := p.Frozen[key]; ok {
		return since
	}
	if at, ok := p.KeyAsOf[key]; ok && !at.IsZero() {
		return at
	}
	return p.DataAsOf
}

// carryForward is D110. Two rules, one read of the seed's records:
//
//   - Whole-key. A key a provider that RAN declared in the seed and did not
//     declare this run is copied from the seed -- each seed record cut down
//     to its entries under that key, so a record the provider stopped
//     emitting under a live key does not come back there (D16) -- and stays
//     declared, marked Frozen. A seed record that ALSO affects a key the same
//     provider still serves, and that this run did not re-emit, is not
//     copied: the provider would have emitted it for that live key, so its
//     absence is a withdrawal the provider made observable (D16), not the
//     key going quiet. A record under the frozen key alone is carried --
//     nothing tonight tells its withdrawal from the key's retirement. A
//     provider that did not run, or whose fetch failed (that aborted the
//     build before this, R1), carries nothing: the publish guard's refusal
//     is the right answer to a broken run.
//     The one exception (revised 2026-12-28): a provider whose feed was not
//     found, and that the operator asked to have held, arrives here as one
//     that ran and declared nothing (Provenance.HeldFromSeed, set by Update),
//     so every key the seed holds for it is carried and frozen by this rule.
//
//   - Entry-level, past EOL and flat only. For a key this run's provider
//     still declares whose release is past EOLFrom in THIS build's D87
//     catalog (pastEOLKeys) AND under which this run stored no record the
//     seed did not already hold there (newUnder), a seed record carrying an
//     entry under it that this run re-emitted WITHOUT one gets the seed's
//     entries for that key back. A seed record this run did not re-emit at
//     all is a withdrawal (D16) and is not inserted, unless the seed already
//     had the key frozen (below). Every other live key is
//     left alone: a record narrowing on a release the provider still serves
//     is the upstream correcting itself (Canonical's tracker, D85), measured
//     as every live-key entry removal but Debian:11's in 28 days.
//
//     A key that DID gain a record is restored all the same when this run
//     holds fewer than half the seed's records under it (revised
//     2026-11-23, at the judgement below): a remnant the upstream is not
//     serving, whatever it added that night.
//
//     Known limit, accepted: a live key that gains no record on some night
//     and narrows a record that same night reads as flat, so that narrowing
//     is restored and the key marked Frozen for the night. The next night it
//     gains a record the key is judged live again, the restored entry is not
//     carried, and the provider's fresh provenance holds no Frozen for it --
//     the same healing T2 holds for a key that reappears.
//
// Under a release past its EOLFrom that the seed ALREADY held frozen, and
// under which this run holds less than half the seed's records, a record not
// re-emitted is carried by both rules (revised 2026-11-24). The
// upstream stopped speaking for that release on an earlier night, so what it
// withdraws since is not a word about it: on 2026-11-24 OSV withdrew 1,360
// records holding a Debian:11 entry, 1,172 of them with no other, because
// Debian's tracker lists bullseye no more. The CVEs stand. Only the frozen
// key's entries come back, never a live key's (D16).
//
// Frozen alone would not do: one restored entry freezes a key, and Ubuntu:25.10
// has stayed so on that since 2026-10-07 while the upstream serves all 13,500
// of its records and withdraws some (45 on 2026-10-22).
//
// A whole-key key the provider declares renamed (Provenance.Renamed, D115)
// to a key the SAME provider declares this run is neither: it is not
// carried, not frozen and no longer declared, and printKeyCounts says so in
// place of its count line. A declaration whose successor is not live under
// that provider is inert -- the key is carried and frozen as above.
//
// The seed is read by its by-id records, never its index (store.EachAdvisory,
// store.Advisory), so a seed one schema behind is carried from like a current
// one. It is read
// on every call, even when no key needs carrying, because the per-key count
// lines take their old counts from this pass; a 1.5M-record pass costs
// ~18.6 s, accepted for a signal that must not go silent. Writes go
// through MergeAffected in batches of putBatchSize (D57) -- the largest key
// in the database cannot be merged in one transaction.
//
// running is updated in place: a whole-key key is appended to its provider's
// Ecosystems, and every key carry-forward wrote to gets Frozen[key].
func carryForward(seedPath, label string, w *store.Bolt, running map[string]store.Provenance, seedMeta store.Meta, eolRows []store.EOLRelease, stderr io.Writer) (carryResult, error) {
	// owner is who declared each key this run; unique, because Update refused
	// a shared key before calling this.
	owner := map[string]string{}
	for name, prov := range running {
		for _, eco := range prov.Ecosystems {
			owner[eco] = name
		}
	}

	whole := map[string]string{} // key -> the provider that ran and stopped emitting it
	for _, name := range sortedKeys(running) {
		seedProv, ok := seedMeta.Providers[name]
		if !ok {
			continue
		}
		for _, eco := range seedProv.Ecosystems {
			if _, live := owner[eco]; !live {
				whole[eco] = name
			}
		}
	}

	// D115: a whole-key key its provider declares renamed is a respelling,
	// not a stopped feed, so it is neither carried nor frozen -- but only
	// when the successor is live under that SAME provider this run. The
	// declaration says where the provider's own data went; a successor
	// nobody serves tonight, or one another provider serves, is not that
	// data, and dropping the old key on its word would be a retirement with
	// a label. Such a declaration is inert, said so, and the key is carried
	// and frozen exactly as D110 would without it.
	renamed := map[string]renamedKey{}
	for _, key := range sortedKeys(whole) {
		name := whole[key]
		to, ok := running[name].Renamed[key]
		if !ok {
			continue
		}
		if owner[to] != name {
			fmt.Fprintf(stderr, "%s declares %s renamed to %s, which %s does not declare this run; carried and frozen as a stopped key instead (D115)\n",
				name, key, to, name)
			// Dropped, not kept for the record: a declaration this build did
			// not apply would otherwise be written into the provenance, the
			// annotation and `db status`, where "renamed" beside "frozen" for
			// one key reads as both and means neither.
			delete(running[name].Renamed, key)
			continue
		}
		renamed[key] = renamedKey{to: to, by: name}
		delete(whole, key)
	}

	// Opened before the entry-level judgement, which reads it (newUnder).
	src, err := store.OpenSeedRecords(seedPath)
	if err != nil {
		return carryResult{}, fmt.Errorf("open seed %s: %w", label, err)
	}
	defer src.Close()

	entry := map[string]string{} // live, past-EOL, flat or remnant key -> its EOLFrom
	// remnant is why a key that grew is restored anyway, for its stderr
	// line; grown is the keys still to be judged that way.
	remnant := map[string]string{}
	var grown []string
	past := map[string]string{}
	// stopped is the past-EOL keys the seed held frozen and this run holds
	// less than half of.
	stopped := map[string]bool{}
	frozenBefore := func(name, key string) bool {
		_, frozen := seedMeta.Providers[name].Frozen[key]
		_, ended := past[key]
		return frozen && ended
	}
	if len(eolRows) == 0 {
		// EOL_ENABLE=0 (a failed EOL fetch aborts the build, D87, so it never
		// reaches here). Without a catalog no key can be judged past EOL, and
		// guessing would restore narrowings on live keys.
		fmt.Fprintln(stderr, "entry-level carry-forward skipped: this build has no end-of-life rows (EOL_ENABLE=0), so no key can be judged past EOL; whole-key carry-forward still runs")
	} else {
		var rejected int
		past, rejected = pastEOLKeys(eolRows, carryNow())
		if rejected > 0 {
			fmt.Fprintf(stderr, "entry-level carry-forward: %d end-of-life row(s) name no ecosystem key this build can derive; skipped\n", rejected)
		}
		// Judged before the pass below writes anything: newUnder reads this
		// run's records under the key, and a restored entry is not one.
		for _, key := range sortedKeys(past) {
			if _, live := owner[key]; !live {
				continue
			}
			grew, err := newUnder(w, src, key)
			if err != nil {
				return carryResult{}, fmt.Errorf("compare %s with seed %s: %w", key, label, err)
			}
			if !grew {
				entry[key] = past[key]
				continue
			}
			grown = append(grown, key)
		}
		// D110 revised 2026-11-23. "Gained a record" was read as "the
		// upstream still serves this key", and on 2026-11-20 it stopped
		// being true: OSV rewrote its Debian export and 202 DLA records from
		// before bullseye's end of life gained a Debian:11 entry they had
		// been missing. The key therefore counted as live, none of the
		// 43,600 entries the export has withheld since August was restored,
		// and the publish gate refused the result -- every night, because
		// the seed it is compared with cannot move while the publish fails.
		// A key under which this run holds fewer than half the records the
		// seed holds is a remnant: whatever was added tonight, the upstream
		// is not serving it, and the seed's entries are restored as on a
		// flat night. Counted from the seed's records, never its index, in
		// one extra pass that is paid only on a night a past-EOL key grew.
		// The same measure says which frozen keys the upstream has stopped
		// serving, for what it withdraws (below), and is asked of those too.
		measured := slices.Clone(grown)
		for _, key := range sortedKeys(entry) {
			if frozenBefore(owner[key], key) {
				measured = append(measured, key)
			}
		}
		if len(measured) > 0 {
			held, err := seedRecordsUnder(src, measured)
			if err != nil {
				return carryResult{}, fmt.Errorf("count seed %s: %w", label, err)
			}
			for _, key := range measured {
				ids, err := w.IDsUnder(key)
				if err != nil {
					return carryResult{}, fmt.Errorf("count %s: %w", key, err)
				}
				if len(ids)*2 >= held[key] {
					continue
				}
				stopped[key] = frozenBefore(owner[key], key)
				if _, flat := entry[key]; !flat {
					entry[key] = past[key]
					remnant[key] = fmt.Sprintf("this run holds %d of the seed's %d records under it", len(ids), held[key])
				}
			}
		}
	}

	// No early return when nothing needs carrying: the same pass gathers the
	// seed counts printKeyCounts reports against, and those lines are the
	// nightly's erosion signal on every seeded build, not only on one that
	// carried.
	// QA 2026-12-02 I4: each provider's explicit withdrawals this run, by
	// advisory id. A seed advisory the upstream withdrew is never restored
	// -- not under a key it stopped serving (whole-key), nor under a stopped
	// past-EOL key (entry-level) -- whatever the counts say: a key whose last
	// advisory was withdrawn is a 100% loss by count and still no
	// end-of-support cleanup.
	withdrawnBy := map[string]map[string]store.Withdrawal{}
	for name, prov := range running {
		for _, wd := range prov.Withdrawals {
			if withdrawnBy[name] == nil {
				withdrawnBy[name] = map[string]store.Withdrawal{}
			}
			withdrawnBy[name][wd.ID] = wd
		}
	}
	// OSV's withdrawn retracts the record as a whole, so it answers for every
	// key the seed holds the record under -- the bulk rule below counts it the
	// same way, by the seed's keys, never by the withdrawn record's own.
	explicitly := func(name, id, _ string) (store.Withdrawal, bool) {
		wd, ok := withdrawnBy[name][id]
		return wd, ok
	}
	excluded := map[string][]store.Withdrawal{}
	// keptWithdrawn are explicit withdrawals read as end-of-support cleanup
	// and kept (D110 revised 2026-11-24): their basis is marked uncertain,
	// since a genuine retraction among them cannot be told apart.
	keptWithdrawn := map[string][]store.Withdrawal{}
	// An explicit withdrawal is an end-of-support cleanup, not a retraction,
	// when the upstream had already stopped serving the release (the key was
	// frozen in the seed and is past EOL -- OSV withdrew 1,360 Debian:11
	// records three months after it stopped serving bullseye), or when it
	// withdraws in bulk under a release past its EOL: at least
	// eosBulkWithdrawals records under the key in one run, and at least half
	// of what the seed held there. A count alone never decides it: a key's
	// last advisory withdrawn is a 100% loss and one record, and that is a
	// retraction (QA I4).
	//
	// Both sides of the bulk measure are the seed's advisories under the key
	// (QA 2026-12-04): the withdrawals counted are the ones that name a
	// record the seed held there, out of all the seed held there. A
	// withdrawn id the seed never held under the key -- a record the upstream
	// withdrew before it ever reached a build -- retracts nothing this build
	// could carry, and counting it let nine such ids lift one real
	// retraction into a "cleanup" that kept it.
	eosCleanup := map[string]bool{}
	bulkCount := map[string][2]int{} // key -> {seed advisories withdrawn, seed advisories held}
	{
		providerOf := func(key string) string {
			if name := owner[key]; name != "" {
				return name
			}
			return whole[key]
		}
		// A key can reach the floor only if its provider withdrew that many
		// in all, which leaves the seed read out of most builds.
		var candidates []string
		for _, key := range sortedKeys(past) {
			if len(withdrawnBy[providerOf(key)]) >= eosBulkWithdrawals {
				candidates = append(candidates, key)
			}
		}
		if len(candidates) > 0 {
			held, gone, err := seedWithdrawnUnder(src, candidates, func(key, id string) bool {
				_, ok := withdrawnBy[providerOf(key)][id]
				return ok
			})
			if err != nil {
				return carryResult{}, fmt.Errorf("count seed %s: %w", label, err)
			}
			for _, key := range candidates {
				if gone[key] >= eosBulkWithdrawals && gone[key]*2 >= held[key] {
					eosCleanup[key] = true
					bulkCount[key] = [2]int{gone[key], held[key]}
				}
			}
		}
	}
	cleanup := func(name, key string) bool { return eosCleanup[key] || frozenBefore(name, key) }
	// cleanupWhy names the rule that read a key's withdrawals as an
	// end-of-support cleanup, for the basis a reader is shown: a bulk count
	// and a freeze that predates the withdrawal are different evidence, and
	// the second keeps a single withdrawal that may be a real retraction.
	cleanupWhy := func(name, key string) string {
		if c, ok := bulkCount[key]; ok {
			return fmt.Sprintf("because it was a bulk withdrawal after the release ended (%d of the %d advisories the seed held under it)", c[0], c[1])
		}
		if frozenBefore(name, key) {
			return fmt.Sprintf("because the key was already frozen (since %s), and a withdrawal under a frozen key is read as cleanup however few", freezeSince(seedMeta, name, key).Format("2006-01-02"))
		}
		return ""
	}

	res := carryResult{ran: true, seedCounts: map[string]int{}, renamed: renamed, heldRecords: map[string]int{}}
	// heldKeys is, per provider held from the seed, the keys declared for it.
	heldKeys := map[string][]string{}
	for name, prov := range running {
		if prov.HeldFromSeed {
			heldKeys[name] = seedMeta.Providers[name].Ecosystems
		}
	}
	wholeN := map[string]int{}
	// wholeWithdrawn are, per whole-key, the seed advisories that also left
	// a key their provider still serves with no withdrawal to say why: read
	// as withdrawn (D16), not carried, and recorded by id as Vanished.
	wholeWithdrawn := map[string][]string{}
	restored := map[string]int{}
	withdrawn := map[string]int{}
	// entryVanished are, per entry-level key, the seed advisories dropped
	// with no withdrawal (D16), by id: the basis records them as the
	// whole-key basis does, so a log that says one was left out and a
	// stored basis that says none was are not two accounts of one build
	// (QA 2026-12-07).
	entryVanished := map[string][]string{}
	kept := map[string]int{}
	pending := make([]advisory.Advisory, 0, putBatchSize)
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		added, err := mergeAffected(w, pending)
		res.added += added
		res.records += len(pending)
		pending = pending[:0]
		return err
	}

	// reissued are, per key, the ids an earlier build's basis recorded as
	// withdrawn or vanished there that the key's provider emits under the
	// SAME key tonight (QA 2026-12-04, crosscheck 3): the upstream has
	// published the advisory again, so the earlier withdrawal no longer
	// stands, and a basis that kept naming it -- withdrawn 1, kept 1,
	// uncertain, for fourteen nights -- was stale. Read before carry-forward
	// writes anything, so a record is tonight's upstream one, never a
	// carried copy of the seed's: a kept withdrawal is itself carried back
	// under the key and would otherwise look re-issued.
	reissued := map[string]map[string]bool{}
	for _, name := range sortedKeys(seedMeta.Providers) {
		for _, key := range sortedKeys(seedMeta.Providers[name].FrozenBasis) {
			if owner[key] != name {
				continue
			}
			b := seedMeta.Providers[name].FrozenBasis[key]
			ids := slices.Clone(b.Vanished)
			for _, wd := range b.Withdrawn {
				ids = append(ids, wd.ID)
			}
			for _, id := range ids {
				cur, ok, err := w.Advisory(id)
				if err != nil {
					return carryResult{}, fmt.Errorf("read %s: %w", id, err)
				}
				if ok && slices.ContainsFunc(cur.Affected, func(x advisory.Affected) bool { return x.Ecosystem == key }) {
					if reissued[key] == nil {
						reissued[key] = map[string]bool{}
					}
					reissued[key][id] = true
				}
			}
		}
	}

	var supplement []advisory.Advisory
	err = src.EachAdvisory(func(a advisory.Advisory) error {
		if strings.HasPrefix(a.ID, secdbSupplementPrefix) {
			supplement = append(supplement, a)
		}
		// The record's keys in first-appearance order, so the entries a merge
		// appends land in the order the seed held them, not map order.
		var keys []string
		for _, aff := range a.Affected {
			if !slices.Contains(keys, aff.Ecosystem) {
				keys = append(keys, aff.Ecosystem)
			}
		}
		for name, declared := range heldKeys {
			if slices.ContainsFunc(keys, func(k string) bool { return slices.Contains(declared, k) }) {
				res.heldRecords[name]++
			}
		}
		// cur is this run's record under a's ID, read at most once and only
		// when a rule asks whether the record was re-emitted.
		var cur advisory.Advisory
		looked, found := false, false
		reEmitted := func() (bool, error) {
			if !looked {
				var err error
				if cur, found, err = w.Advisory(a.ID); err != nil {
					return false, err
				}
				looked = true
			}
			return found, nil
		}
		var carried []advisory.Affected
		for _, key := range keys {
			res.seedCounts[key]++
			if r, ok := res.renamed[key]; ok {
				// Read from this run's record by ID, the same lookup the
				// whole-key rule makes, so "also under" means what the new
				// database holds rather than what the seed did.
				if ok, err := reEmitted(); err != nil {
					return err
				} else if ok && slices.ContainsFunc(cur.Affected, func(x advisory.Affected) bool { return x.Ecosystem == r.to }) {
					r.overlap++
					res.renamed[key] = r
				}
				continue
			}
			name, ok := whole[key]
			if !ok {
				continue
			}
			if wd, ok := explicitly(name, a.ID, key); ok {
				if !cleanup(name, key) {
					excluded[key] = append(excluded[key], wd)
					continue
				}
				keptWithdrawn[key] = append(keptWithdrawn[key], wd)
				wholeN[key]++
				carried = append(carried, entriesUnder(a, key)...)
				continue
			}
			// Observable only by the provider that ran: a live key of ANOTHER
			// provider was never this provider's record to re-emit, so it says
			// nothing about whether this one was withdrawn.
			if slices.ContainsFunc(keys, func(k string) bool { return owner[k] == name }) {
				ok, err := reEmitted()
				if err != nil {
					return err
				}
				if !ok && !frozenBefore(name, key) {
					wholeWithdrawn[key] = append(wholeWithdrawn[key], a.ID)
					continue
				}
			}
			wholeN[key]++
			carried = append(carried, entriesUnder(a, key)...)
		}
		for _, key := range keys {
			if _, ok := entry[key]; !ok {
				continue
			}
			ok, err := reEmitted()
			if err != nil {
				return err
			}
			wd, gone := explicitly(owner[key], a.ID, key)
			switch {
			case !ok && gone && !stopped[key] && !eosCleanup[key]:
				// Withdrawn upstream under a release it still served: a
				// retraction, never restored (QA I4).
				withdrawn[key]++
				excluded[key] = append(excluded[key], wd)
			case !ok && (stopped[key] || (gone && eosCleanup[key])):
				if gone {
					keptWithdrawn[key] = append(keptWithdrawn[key], wd)
				}
				kept[key]++
				carried = append(carried, entriesUnder(a, key)...)
			case !ok:
				withdrawn[key]++
				entryVanished[key] = append(entryVanished[key], a.ID)
			case slices.ContainsFunc(cur.Affected, func(x advisory.Affected) bool { return x.Ecosystem == key }):
				// Re-emitted with the key: the fresh entry wins.
			default:
				restored[key]++
				carried = append(carried, entriesUnder(a, key)...)
			}
		}
		if len(carried) == 0 {
			return nil
		}
		c := a
		c.Affected = carried
		pending = append(pending, c)
		if len(pending) < putBatchSize {
			return nil
		}
		return flush()
	})
	if err == nil {
		err = flush()
	}
	if err == nil {
		err = recordSecDBRowsLost(w, supplement, owner, running, stderr)
	}
	if err != nil {
		return res, err
	}

	setFrozen := func(name, key string, basis store.FreezeBasis) (time.Time, store.FreezeBasis) {
		prov := running[name]
		frozen := make(map[string]time.Time, len(prov.Frozen)+1)
		for k, v := range prov.Frozen {
			frozen[k] = v
		}
		since := freezeSince(seedMeta, name, key)
		frozen[key] = since
		prov.Frozen = frozen
		final := carriedBasis(seedMeta.Providers[name].FrozenBasis[key], basis, reissued[key], withdrawnBy[name])
		prov.FrozenBasis = withBasis(prov.FrozenBasis, key, final)
		running[name] = prov
		return since, final
	}
	for _, key := range sortedKeys(whole) {
		name := whole[key]
		if wholeN[key] == 0 {
			// Nothing is left to carry under a key the upstream stopped
			// serving: every seed advisory under it was explicitly withdrawn
			// (QA I4), or left with the advisories that also vanished from a
			// key the provider still serves (D16), or some of each. Not
			// frozen, not covered: a scan reports its packages not evaluated,
			// exactly as a build with no seed would. Covering it would claim
			// the provider examined the release and found nothing, and a
			// strict CI gate passed on that claim (QA 2026-12-04, crosscheck
			// 3: two packages, evaluated, exit 0).
			prov := running[name]
			basis := store.FreezeBasis{
				Withdrawn: sortedWithdrawals(excluded[key]),
				Vanished:  sortedIDs(wholeWithdrawn[key]),
			}
			nw, nv := len(basis.Withdrawn), len(basis.Vanished)
			basis.Reason, basis.Uncertain = retiredReason(nw, nv, name)
			tonight := store.FreezeBasis{Withdrawn: slices.Clone(basis.Withdrawn), Vanished: slices.Clone(basis.Vanished)}
			// The seed's own basis for the key -- an earlier night's
			// withdrawals and vanished advisories, and its uncertainty --
			// is evidence about the same release and carries in, as it
			// does for a key that stays frozen (review of the crosscheck-3
			// fix: a retirement had recorded only tonight's).
			basis = carriedBasis(seedMeta.Providers[name].FrozenBasis[key], basis, nil, withdrawnBy[name])
			prov.Retired = withBasis(prov.Retired, key, basis)
			running[name] = prov
			// Tonight's counts name tonight's ids; what earlier builds
			// recorded is counted apart (QA 2026-12-07: "withdrew 1" was
			// followed by two ids, one of them an earlier night's).
			var why []string
			if nw == 0 && nv == 0 {
				why = append(why, "the seed held no advisory under it")
			}
			if nw > 0 {
				why = append(why, fmt.Sprintf("withdrew %d (%s)", nw, withdrawalIDs(tonight.Withdrawn)))
			}
			if nv > 0 {
				why = append(why, fmt.Sprintf("dropped %d with no withdrawal while still serving another key they affect (%s)", nv, idList(tonight.Vanished)))
			}
			if ew, ev := len(basis.Withdrawn)-nw, len(basis.Vanished)-nv; ew > 0 || ev > 0 {
				why = append(why, fmt.Sprintf("an earlier build had recorded %d more withdrawn and %d more vanished with no withdrawal", ew, ev))
			}
			fmt.Fprintf(stderr, "%s emitted nothing for %s and nothing seed %s held under it is left: %s; not carried, not frozen -- %s is no longer covered\n",
				name, key, label, strings.Join(why, "; "), key)
			continue
		}
		prov := running[name]
		ecos := append(slices.Clone(prov.Ecosystems), key)
		slices.Sort(ecos)
		prov.Ecosystems = ecos
		// The key's records are the seed's, so what was withdrawn beside
		// them is too (D184 revised 2026-12-28).
		for _, w := range seedMeta.Providers[name].WithdrawnArches {
			if w.Ecosystem == key {
				prov.WithdrawnArches = append(slices.Clone(prov.WithdrawnArches), w)
			}
		}
		running[name] = prov
		basis := store.FreezeBasis{Withdrawn: sortedWithdrawals(excluded[key]), Vanished: sortedIDs(wholeWithdrawn[key])}
		switch {
		case running[name].HeldFromSeed && frozenForGood(seedMeta.Providers[name], key):
			// It was not waiting for this feed: its reason stays the one it
			// was frozen for (setFrozen carries the seed's), and its old date
			// is not the hold's.
			if seedMeta.Providers[name].FrozenBasis[key].Reason == "" {
				basis.Reason, basis.Uncertain = "frozen by an earlier build, which recorded no reason", true
			}
		case running[name].HeldFromSeed:
			basis.Reason = fmt.Sprintf("%s%s; what the upstream withdrew or fixed since is not in them", name, heldReason)
			basis.Uncertain = true
			basis.Held = true
		case !running[name].WithdrawalsReported:
			basis.Reason = fmt.Sprintf("the upstream stopped serving the key; %s reports no withdrawals, so a retraction cannot be ruled out", name)
			basis.Uncertain = true
		case len(keptWithdrawn[key]) > 0:
			basis.Reason = fmt.Sprintf("the upstream stopped serving the key; %d of the carried advisories were then withdrawn upstream %s, read as end-of-support cleanup and kept %s -- a genuine retraction among them cannot be told apart", len(keptWithdrawn[key]), withdrawnWhen(keptWithdrawn[key]), cleanupWhy(name, key))
			basis.Uncertain = true
			basis.Withdrawn = sortedWithdrawals(append(slices.Clone(basis.Withdrawn), keptMarked(keptWithdrawn[key])...))
		case len(wholeWithdrawn[key]) > 0:
			basis.Reason = fmt.Sprintf("the upstream stopped serving the key; %d advisor(ies) also left keys it still serves with no withdrawal to say why", len(wholeWithdrawn[key]))
			basis.Uncertain = true
		case len(excluded[key]) > 0:
			basis.Reason = fmt.Sprintf("the upstream stopped serving the key; %d advisor(ies) under it withdrawn upstream were left out as retractions (not a bulk withdrawal, and the key was not frozen before), and none of those carried was withdrawn", len(excluded[key]))
		default:
			basis.Reason = "the upstream stopped serving the key and withdrew none of the advisories carried"
		}
		// The log states the basis the database stores, not this run's
		// alone: on a night with nothing new the stored basis is the seed's,
		// still uncertain, and a log that dropped it disagreed with db
		// status for the same build (QA 2026-12-04, crosscheck 3).
		since, final := setFrozen(name, key, basis)
		// The carried key is dated by its freeze, in KeyAsOf as well as in
		// Frozen: the provider did not fetch it this run, so this run's
		// KeyAsOf has no entry for it, and a reader falling back to the
		// provider's DataAsOf would date the key by the provider's stalest
		// LIVE archive -- older than the freeze when one archive lags (the
		// CleanStart shape), so the age gate would refuse the key by a date
		// that is not its own and with the live-key remedy. The entry-level
		// loop below leaves KeyAsOf alone: those keys are live and the
		// provider dated them itself.
		prov = running[name]
		keyAsOf := make(map[string]time.Time, len(prov.KeyAsOf)+1)
		for k, v := range prov.KeyAsOf {
			keyAsOf[k] = v
		}
		keyAsOf[key] = since
		prov.KeyAsOf = keyAsOf
		running[name] = prov
		line := fmt.Sprintf("%s emitted nothing for %s; carried %d advisories from seed %s, frozen since %s",
			name, key, wholeN[key], label, since.Format("2006-01-02"))
		if n := len(wholeWithdrawn[key]); n > 0 {
			line += fmt.Sprintf("; %d not re-emitted despite affecting a key %s still serves, left withdrawn (D16)", n, name)
		}
		if n := len(excluded[key]); n > 0 {
			line += fmt.Sprintf("; %d withdrawn upstream, not carried (%s)", n, withdrawalIDs(basis.Withdrawn))
		}
		if final.Uncertain {
			line += "; basis uncertain: " + final.Reason
		}
		fmt.Fprintln(stderr, line)
	}
	// A key retired by withdrawal stays recorded as such while nothing
	// serves it again, so the next seeded build still says why it is gone.
	for _, name := range sortedKeys(running) {
		for _, key := range sortedKeys(seedMeta.Providers[name].Retired) {
			if _, live := owner[key]; live {
				continue
			}
			if _, now := running[name].Retired[key]; now {
				continue
			}
			prov := running[name]
			prov.Retired = withBasis(prov.Retired, key, laterRetired(seedMeta.Providers[name].Retired[key], withdrawnBy[name], name))
			running[name] = prov
		}
	}
	for _, key := range sortedKeys(entry) {
		if restored[key] == 0 && withdrawn[key] == 0 && kept[key] == 0 {
			continue
		}
		var parts []string
		var final store.FreezeBasis
		if restored[key] > 0 || kept[key] > 0 {
			basis := store.FreezeBasis{
				Reason:    "past end of life; entries the upstream dropped from records it still publishes, or records it stopped serving, restored from the seed",
				Withdrawn: sortedWithdrawals(excluded[key]),
				Vanished:  sortedIDs(entryVanished[key]),
			}
			if n := len(entryVanished[key]); n > 0 {
				basis.Uncertain = true
				basis.Reason += fmt.Sprintf("; %d left the key with no withdrawal to say why, read as withdrawn (D16) and not restored", n)
			}
			switch {
			case len(keptWithdrawn[key]) > 0:
				basis.Uncertain = true
				basis.Reason += fmt.Sprintf("; %d withdrawn upstream %s, after the release ended, read as end-of-support cleanup and kept %s -- a genuine retraction among them cannot be told apart", len(keptWithdrawn[key]), withdrawnWhen(keptWithdrawn[key]), cleanupWhy(owner[key], key))
				basis.Withdrawn = sortedWithdrawals(append(slices.Clone(basis.Withdrawn), keptMarked(keptWithdrawn[key])...))
			case !running[owner[key]].WithdrawalsReported && kept[key] > 0:
				basis.Uncertain = true
				basis.Reason += fmt.Sprintf("; %s reports no withdrawals, so a retraction cannot be ruled out", owner[key])
			}
			var since time.Time
			since, final = setFrozen(owner[key], key, basis)
			if restored[key] > 0 {
				parts = append(parts, fmt.Sprintf("restored its entry on %d advisories re-emitted without it, frozen since %s", restored[key], since.Format("2006-01-02")))
			} else {
				parts = append(parts, "frozen since "+since.Format("2006-01-02"))
			}
		}
		if kept[key] > 0 {
			// The key may be live tonight -- a remnant, or a record re-issued
			// under it -- so this says what happened to these records, not
			// that the key is served no more.
			parts = append(parts, fmt.Sprintf("%d not re-emitted at all, kept: the key is frozen past its end of life and the upstream emitted none of them this run", kept[key]))
		}
		if withdrawn[key] > 0 {
			parts = append(parts, fmt.Sprintf("%d not re-emitted at all, left withdrawn (D16)", withdrawn[key]))
		}
		if n := len(excluded[key]); n > 0 {
			parts = append(parts, fmt.Sprintf("%d of them withdrawn upstream (%s)", n, withdrawalIDs(sortedWithdrawals(excluded[key]))))
		}
		if final.Uncertain {
			parts = append(parts, "basis uncertain: "+final.Reason)
		}
		why := "no record new to it this run"
		if r, ok := remnant[key]; ok {
			why = r
		}
		fmt.Fprintf(stderr, "%s (past EOL since %s, %s): %s\n", key, entry[key], why, strings.Join(parts, "; "))
	}
	return res, nil
}

// heldReason is in the basis of every key held because its feed was not found.
const heldReason = "'s feed was not found, so the seed's advisories are held"

// frozenForGood reports whether p, a seed's provider, already held key frozen
// for a reason other than a missing feed: an upstream that stopped serving
// the key, or a release past its end of life. Such a key is carried through a
// hold like any other and is not one of the held keys the alert follows.
//
// The reason's text is read beside Held for one kind of seed: a build between
// 2026-12-28's first hold and the Held field, whose keys were held and say so
// in the text alone.
func frozenForGood(p store.Provenance, key string) bool {
	if _, frozen := p.Frozen[key]; !frozen {
		return false
	}
	b := p.FrozenBasis[key]
	return !b.Held && !strings.Contains(b.Reason, heldReason)
}

// eosBulkWithdrawals is the fewest explicit withdrawals under one past-EOL
// key in one run that can read as an end-of-support cleanup rather than
// retractions (QA I4). The one measured cleanup withdrew 1,360; a retraction
// is one record, or a handful. Ten keeps a small release's cleanup in reach
// while no single retraction, nor a few, can trip it.
const eosBulkWithdrawals = 10

// withBasis returns m with key set to b, copied so a seed's map is never
// written through.
func withBasis(m map[string]store.FreezeBasis, key string, b store.FreezeBasis) map[string]store.FreezeBasis {
	out := make(map[string]store.FreezeBasis, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	out[key] = b
	return out
}

// carriedBasis is this run's basis plus the withdrawals the seed's basis for
// the same key recorded (QA I4): an upstream that later stops publishing the
// withdrawn record must not erase the evidence of why it is absent.
//
// The seed's reason and uncertainty stand until this run brings evidence
// of its own (QA 2026-12-04). A night on which the upstream withdraws
// nothing more says nothing about the advisories an earlier night kept or
// left out, and reading it as "withdrew none of the advisories carried"
// turned a basis that said "a retraction among these cannot be told apart"
// into a clean one while the same advisories, and the same record of their
// withdrawal, were still carried. A run that withdraws more, or is itself
// uncertain, states the newer evidence; an uncertain seed basis still keeps
// it uncertain, with the earlier reason after the new one.
func carriedBasis(seed, now store.FreezeBasis, reissued map[string]bool, withdrawnNow map[string]store.Withdrawal) store.FreezeBasis {
	// An id the upstream re-issued under the key tonight leaves the seed's
	// evidence: its withdrawal no longer stands. Every other id -- another
	// advisory still withdrawn, or this one under another key, whose basis
	// is that key's -- stays (QA 2026-12-04, crosscheck 3).
	var backWd, backGone []string
	var seedWd []store.Withdrawal
	for _, wd := range seed.Withdrawn {
		if reissued[wd.ID] {
			backWd = append(backWd, wd.ID)
			continue
		}
		seedWd = append(seedWd, wd)
	}
	// An id an earlier build recorded as vanished with no withdrawal that
	// the upstream withdraws tonight has its reason now, and its date: it
	// moves from Vanished to Withdrawn (QA 2026-12-07: the explicit
	// withdrawal arrived and the basis kept saying "no withdrawal to say
	// why").
	var seedGone []string
	var explained []store.Withdrawal
	for _, id := range seed.Vanished {
		if reissued[id] {
			backGone = append(backGone, id)
			continue
		}
		if wd, ok := withdrawnNow[id]; ok {
			explained = append(explained, wd)
			continue
		}
		seedGone = append(seedGone, id)
	}
	backWd, backGone = sortedIDs(backWd), sortedIDs(backGone)
	// untracked: the seed was uncertain and recorded nothing that could be
	// why -- no withdrawal it kept, no advisory that vanished. A database
	// built before Vanished existed recorded a vanished advisory only in its
	// reason, so nothing tonight resolves can be shown to be the cause, and
	// its doubt stands (QA 2026-12-07: an older seed's withdrawal re-issued
	// cleared a doubt that was about another advisory).
	untracked := seed.Uncertain && len(seed.Vanished) == 0 &&
		!slices.ContainsFunc(seed.Withdrawn, func(wd store.Withdrawal) bool { return wd.Kept })
	seen := map[string]bool{}
	for _, wd := range now.Withdrawn {
		seen[wd.ID] = true
	}
	var earlier []store.Withdrawal
	for _, wd := range seedWd {
		if !seen[wd.ID] {
			seen[wd.ID] = true
			earlier = append(earlier, wd)
		}
	}
	for _, wd := range explained {
		if !seen[wd.ID] {
			seen[wd.ID] = true
			now.Withdrawn = append(now.Withdrawn, wd)
		}
	}
	inherited := false
	switch {
	case len(backWd)+len(backGone)+len(explained) > 0:
		// The seed's reason described evidence the upstream has since
		// reversed in part, so it is not inherited; what is left of that
		// evidence is restated from the ids themselves -- the ones only an
		// earlier build recorded, since tonight's run has re-judged any it
		// withdraws again (a seed "kept" that tonight leaves out as a
		// retraction is no longer kept).
		keptLeft := 0
		for _, wd := range earlier {
			if wd.Kept {
				keptLeft++
			}
		}
		switch {
		case !seed.Uncertain || now.Uncertain:
		case untracked:
			now.Uncertain = true
			now.Reason += "; still uncertain from an earlier build whose record names none of the advisories behind its doubt: " + seed.Reason
		case keptLeft > 0 || len(seedGone) > 0:
			now.Uncertain = true
			now.Reason += fmt.Sprintf("; still uncertain from earlier builds: %d withdrawn advisor(ies) kept as end-of-support cleanup and %d vanished with no withdrawal, none of them re-issued or since withdrawn", keptLeft, len(seedGone))
		}
		// Dated, not "this run": a quiet night inherits the reason word for
		// word, and a date stays true. A withdrawal and a vanishing are told
		// apart: an id that never had a withdrawal is not said to have one.
		day := carryNow().UTC().Format("2006-01-02")
		if len(backWd) > 0 {
			now.Reason += fmt.Sprintf("; %s re-issued upstream under the key (seen %s), so the withdrawal an earlier build recorded against it no longer stands", idList(backWd), day)
		}
		if len(backGone) > 0 {
			now.Reason += fmt.Sprintf("; %s, which an earlier build recorded as vanished with no withdrawal, re-issued upstream under the key (seen %s), so it no longer counts as gone", idList(backGone), day)
		}
		if len(explained) > 0 {
			now.Reason += fmt.Sprintf("; %s, which an earlier build recorded as vanished with no withdrawal, withdrawn upstream %s", withdrawalIDs(sortedWithdrawals(explained)), withdrawnWhen(explained))
		}
	case seed.Reason == "":
	case len(now.Withdrawn) == 0 && len(now.Vanished) == 0 && !now.Uncertain:
		now.Reason, now.Uncertain = seed.Reason, seed.Uncertain
		inherited = true
	case seed.Uncertain && !now.Uncertain:
		now.Uncertain = true
		now.Reason += "; still uncertain from an earlier build: " + seed.Reason
		inherited = true
	}
	// This run's reason counts this run's withdrawals, dated; the ones an
	// earlier build recorded are counted apart, so a cumulative "withdrawn
	// 2" never stands beside a sentence that names one and no period. A
	// reason taken from the seed already says them.
	if len(earlier) > 0 && !inherited {
		now.Reason += fmt.Sprintf("; %d more withdrawn %s, recorded by an earlier build", len(earlier), withdrawnWhen(earlier))
	}
	if len(seedGone) > 0 && !inherited {
		var fresh []string
		for _, id := range seedGone {
			if !slices.Contains(now.Vanished, id) {
				fresh = append(fresh, id)
			}
		}
		if len(fresh) > 0 {
			now.Reason += fmt.Sprintf("; %d more vanished with no withdrawal, recorded by an earlier build", len(fresh))
		}
	}
	now.Withdrawn = sortedWithdrawals(append(now.Withdrawn, earlier...))
	now.Vanished = sortedIDs(append(slices.Clone(now.Vanished), seedGone...))
	return now
}

// retiredReason is a retired key's reason and uncertainty from how many of
// the advisories the seed held under it were withdrawn (nw) and how many
// vanished with no withdrawal (nv).
func retiredReason(nw, nv int, name string) (string, bool) {
	switch {
	case nw == 0 && nv == 0:
		// The seed already held the key with nothing under it -- a database
		// built before this rule froze it empty -- so this run has no
		// evidence of its own about why.
		return "the seed held no advisory under it, so there is nothing to carry (an earlier build froze it empty)", true
	case nv == 0:
		return fmt.Sprintf("every advisory the seed held under it (%d) was withdrawn upstream", nw), false
	case nw == 0:
		return fmt.Sprintf("none of the %d advisories the seed held under it is left: each also left a key %s still serves with no withdrawal to say why (D16), so nothing was carried", nv, name), true
	default:
		return fmt.Sprintf("none of the %d advisories the seed held under it is left: %d withdrawn upstream, and %d also left a key %s still serves with no withdrawal to say why (D16), so nothing was carried", nw+nv, nw, nv, name), true
	}
}

// laterRetired is a retired key's basis on a later night: the seed's, unless
// the upstream withdraws tonight an advisory the basis recorded as vanished
// with no withdrawal. That one moves to Withdrawn with its date, and the
// reason is restated from the counts (QA 2026-12-07: the retired basis had
// kept "no withdrawal to say why" after the withdrawal arrived).
func laterRetired(seed store.FreezeBasis, withdrawnNow map[string]store.Withdrawal, name string) store.FreezeBasis {
	var gone []string
	var explained []store.Withdrawal
	for _, id := range seed.Vanished {
		if wd, ok := withdrawnNow[id]; ok {
			explained = append(explained, wd)
			continue
		}
		gone = append(gone, id)
	}
	if len(explained) == 0 {
		return seed
	}
	out := store.FreezeBasis{
		Withdrawn: sortedWithdrawals(append(slices.Clone(seed.Withdrawn), explained...)),
		Vanished:  sortedIDs(gone),
	}
	out.Reason, out.Uncertain = retiredReason(len(out.Withdrawn), len(out.Vanished), name)
	out.Reason += fmt.Sprintf("; %s, which an earlier build recorded as vanished with no withdrawal, withdrawn upstream %s", withdrawalIDs(sortedWithdrawals(explained)), withdrawnWhen(explained))
	return out
}

// withdrawnWhen dates a set of withdrawals for a reason a later build
// inherits word for word: "on 2026-12-01", or "between 2026-11-30 and
// 2026-12-01" -- a date stays true where "this run" would not.
func withdrawnWhen(wds []store.Withdrawal) string {
	var first, last time.Time
	for _, wd := range wds {
		if wd.At.IsZero() {
			continue
		}
		if first.IsZero() || wd.At.Before(first) {
			first = wd.At
		}
		if wd.At.After(last) {
			last = wd.At
		}
	}
	switch {
	case first.IsZero():
		return "on an unrecorded date"
	case first.Format("2006-01-02") == last.Format("2006-01-02"):
		return "on " + first.Format("2006-01-02")
	default:
		return "between " + first.Format("2006-01-02") + " and " + last.Format("2006-01-02")
	}
}

// keptMarked is in with each withdrawal marked kept: carried as
// end-of-support cleanup rather than left out, so a basis that lists both
// says which is which.
func keptMarked(in []store.Withdrawal) []store.Withdrawal {
	out := make([]store.Withdrawal, len(in))
	for i, wd := range in {
		wd.Kept = true
		out[i] = wd
	}
	return out
}

func sortedWithdrawals(in []store.Withdrawal) []store.Withdrawal {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b store.Withdrawal) int { return strings.Compare(a.ID, b.ID) })
	return slices.CompactFunc(out, func(a, b store.Withdrawal) bool { return a.ID == b.ID })
}

// sortedIDs is in sorted and deduplicated, nil when empty.
func sortedIDs(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// idList renders up to five ids, then a count.
func idList(ids []string) string {
	if len(ids) <= 5 {
		return strings.Join(ids, ", ")
	}
	return strings.Join(ids[:5], ", ") + fmt.Sprintf(", and %d more", len(ids)-5)
}

// withdrawalIDs renders up to five ids, then a count.
func withdrawalIDs(wds []store.Withdrawal) string {
	var ids []string
	for i, wd := range wds {
		if i == 5 {
			ids = append(ids, fmt.Sprintf("and %d more", len(wds)-5))
			break
		}
		ids = append(ids, wd.ID+" withdrawn "+wd.At.Format("2006-01-02"))
	}
	return strings.Join(ids, ", ")
}

// seedWithdrawnUnder counts, for each of keys, the seed's records carrying an
// entry under it (held) and how many of those withdrawn reports withdrawn
// (gone) -- both sides of the bulk-withdrawal measure from the one set.
func seedWithdrawnUnder(seed *store.Bolt, keys []string, withdrawn func(key, id string) bool) (held, gone map[string]int, err error) {
	held = make(map[string]int, len(keys))
	gone = make(map[string]int, len(keys))
	err = seed.EachAdvisory(func(a advisory.Advisory) error {
		for _, key := range keys {
			if slices.ContainsFunc(a.Affected, func(x advisory.Affected) bool { return x.Ecosystem == key }) {
				held[key]++
				if withdrawn(key, a.ID) {
					gone[key]++
				}
			}
		}
		return nil
	})
	return held, gone, err
}

// seedRecordsUnder counts the seed's records carrying an entry under each of
// keys, the measure printKeyCounts reports as a key's old count.
func seedRecordsUnder(seed *store.Bolt, keys []string) (map[string]int, error) {
	counts := make(map[string]int, len(keys))
	err := seed.EachAdvisory(func(a advisory.Advisory) error {
		for _, key := range keys {
			if slices.ContainsFunc(a.Affected, func(x advisory.Affected) bool { return x.Ecosystem == key }) {
				counts[key]++
			}
		}
		return nil
	})
	return counts, err
}

// entriesUnder is a's Affected entries under key, in their stored order.
func entriesUnder(a advisory.Advisory, key string) []advisory.Affected {
	var out []advisory.Affected
	for _, aff := range a.Affected {
		if aff.Ecosystem == key {
			out = append(out, aff)
		}
	}
	return out
}

// printKeyCounts prints one line per seed key whose advisory count this build
// differs from the seed's -- the nightly log is the consumer. It is how erosion
// on a LIVE key stays visible although D110 deliberately does not reverse it:
// Debian:11's 94% loss would have read "Debian:11: 46365 -> 2562".
//
// The old counts come from carry-forward's own read of the seed rather than
// a second 18-second read, which is why that read happens on every seeded
// build. carry.ran is false only when there was no seed to read.
func printKeyCounts(w *store.Bolt, carry carryResult, providers map[string]store.Provenance, stderr io.Writer) error {
	if !carry.ran {
		return nil
	}
	_, counts, err := w.AdvisoryCounts()
	if err != nil {
		return err
	}
	// The renamed keys join the seed's: a declared key the seed held no
	// record under still leaves the declared coverage tonight, and that must
	// not happen without a line.
	keys := sortedKeys(carry.seedCounts)
	for key := range carry.renamed {
		if _, ok := carry.seedCounts[key]; !ok {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		// A renamed key's count line would read "N -> 0", a key losing
		// everything, which is the misreading D115 exists to end. It says
		// what happened instead, once per key, whatever the counts.
		if r, ok := carry.renamed[key]; ok {
			fmt.Fprintf(stderr, "%s: renamed to %s by %s, not carried (%d seed records, %d also under %s) (D115)\n",
				key, r.to, r.by, carry.seedCounts[key], r.overlap, r.to)
			continue
		}
		old, now := carry.seedCounts[key], counts[key]
		if old == now {
			continue
		}
		suffix := ""
		for _, name := range sortedKeys(providers) {
			if since, ok := providers[name].Frozen[key]; ok {
				suffix = ", frozen since " + since.Format("2006-01-02")
				break
			}
		}
		fmt.Fprintf(stderr, "%s: %d -> %d advisories (%+d%s)\n", key, old, now, now-old, suffix)
	}
	return nil
}
