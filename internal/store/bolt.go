package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

var (
	bucketAdvisories = []byte("advisories") // "<ecosystem>\x00<name>\x00<advisory ID>" -> nil
	bucketByID       = []byte("by-id")      // "<advisory ID>"           -> the record, once
	bucketMeta       = []byte("meta")
	bucketRatings    = []byte("ratings")    // "<CVE>\x00<Source>" -> the Rating record, once
	bucketEnrichment = []byte("enrichment") // "<CVE>\x00<Source>" -> the Enrichment record, once
)

var allBuckets = [][]byte{bucketAdvisories, bucketByID, bucketMeta, bucketRatings, bucketEnrichment}

// keySep is NUL because no real ecosystem or package identifier can contain
// one. A printable separator would collide: distro ecosystem keys already
// carry a colon internally (Alpine:v3.19).
const keySep = "\x00"

type Bolt struct {
	db *bolt.DB
}

// Drift in either interface should fail the build here, not at the first
// caller that happens to assign one.
var (
	_ Store  = (*Bolt)(nil)
	_ Writer = (*Bolt)(nil)
)

// openReadOnly does the file-existence check, read-only bolt.Open and the
// incomplete-build check every read-only entry point needs, leaving the
// schema comparison itself to the caller: Open and OpenSeedRatings apply two
// different rules over the same three steps, and folding them into one
// function is what keeps the two from drifting out of sync by accident the
// way duplicating this block would invite.
func openReadOnly(path string) (*Bolt, Meta, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, Meta{}, fmt.Errorf("%w at %s", ErrNotFound, path)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		return nil, Meta{}, fmt.Errorf("open %s: %w", path, err)
	}
	if err := refuseTruncated(db, path); err != nil {
		db.Close()
		return nil, Meta{}, err
	}
	b := &Bolt{db: db}
	var m Meta
	// Guarded: with the root page damaged this first read panics (D173).
	if err := guarded(func() (err error) { m, err = b.Meta(); return err }); err != nil {
		db.Close()
		return nil, Meta{}, err
	}
	// The metadata record is written once, last, by SetMeta. Its absence means
	// the build did not finish — and an unfinished database is the dangerous
	// case, because its buckets exist and its lookups succeed with empty
	// results. Requiring the record makes "complete" structural rather than
	// something an external temp-file-and-rename discipline has to guarantee.
	if m.Schema == 0 {
		db.Close()
		return nil, Meta{}, fmt.Errorf("%w at %s: no metadata record, so the last `assay db build` or `assay db update` did not finish", ErrIncomplete, path)
	}
	return b, m, nil
}

// refuseTruncated compares the file with the extent its own meta page records.
// bbolt reads through a memory map and checks nothing but the two meta pages,
// so touching a page past the end of a short file is a fault the Go runtime
// cannot recover from: the process died inside Open with a goroutine dump, no
// "error:" line and no provenance sidecar (D120), and exit 2 only because that
// is the runtime's own crash code (QA 2026-11-20). It must run before anything
// reads a bucket. Beginning a transaction reads only the meta already checked.
func refuseTruncated(db *bolt.DB, path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	return db.View(func(tx *bolt.Tx) error {
		if want := tx.Size(); fi.Size() < want {
			return fmt.Errorf("%w at %s: the file is truncated, %d bytes of the %d its own header records",
				ErrIncomplete, path, fi.Size(), want)
		}
		return nil
	})
}

// Open opens an existing database read-only. A missing or schema-mismatched
// database is an error, never an empty result: the scan path must exit 2 with
// instructions rather than reporting a clean scan it did not perform (D14).
func Open(path string) (*Bolt, error) {
	b, m, err := openReadOnly(path)
	if err != nil {
		return nil, err
	}
	if m.Schema != SchemaVersion {
		b.Close()
		return nil, fmt.Errorf("%w: found v%d, want v%d", ErrSchemaMismatch, m.Schema, SchemaVersion)
	}
	return b, nil
}

// OpenSeedRatings opens path for reading its RATINGS bucket and metadata
// only, accepting a database one schema behind this binary's in addition to
// an exact match -- Open's exact-match rule, loosened narrowly for exactly
// one caller's exactly one use.
//
// It exists for the D67 bootstrap hazard: the tag `db ref` names moves to
// :v9 the moment this binary ships, so the nightly `db build --seed` run
// that has always pointed there suddenly has nothing to pull -- no v9
// artifact exists until the first build after this lands publishes one. The
// operator bootstrapping that first build has to point --seed at the last
// PUBLISHED artifact, v8, and that has to be readable for its ratings or the
// D60 bootstrap loss (352,000 ratings, paid once already) happens again in
// the opposite direction.
//
// Ratings, and only ratings, is why v8 is safe to accept here: the ratings
// bucket's key and value shape did not move in the bump to 9 (only the
// advisories index did -- see SchemaVersion's own doc comment), so a v8
// artifact's EachRating and Meta reads are exactly as trustworthy as a v9's.
// Its ADVISORIES are not: a v8 index bucket is still JSON-array-of-IDs
// shaped, and this binary's Lookup would silently find nothing against it.
// That is why dbcmd.Update's ratings-only path (D66), which carries a
// seed's advisories forward as a byte-for-byte file copy, must keep using
// Open rather than this function -- this function widens what a
// RATINGS-only reader accepts, it does not certify a whole database as
// current, and nothing stops a caller from misusing the *Bolt it returns to
// read advisories anyway. The contract is enforced by this doc comment, not
// by the type system: read this function's callers before changing what it
// returns.
//
// Two schemas behind (N-2) is refused exactly like Open refuses it -- v7's
// ratings bucket may well be identical in shape too, but nothing here
// tracks how far back that is actually guaranteed, and a hazard this
// function exists to bound should not grow its own tolerance without a
// reason to.
func OpenSeedRatings(path string) (*Bolt, error) {
	b, m, err := openReadOnly(path)
	if err != nil {
		return nil, err
	}
	if m.Schema != SchemaVersion && m.Schema != SchemaVersion-1 {
		b.Close()
		return nil, fmt.Errorf("%w: found v%d, want v%d (ratings) or v%d",
			ErrSchemaMismatch, m.Schema, SchemaVersion-1, SchemaVersion)
	}
	return b, nil
}

// OpenSeedRecords opens a seed for carry-forward (D110): its metadata and its
// advisory RECORDS through EachAdvisory and Advisory, never its index, never
// Lookup or IDsUnder. It
// accepts the current schema or the one before it, OpenSeedRatings' N-1 rule,
// and for the parallel reason: the bump to 9 moved the index and nothing in a
// record's JSON, so a v8 seed's by-id bucket is exactly as readable as a v9's.
// Refusing it would drop every frozen key the night a schema bump ships, the
// one night the operator bootstraps from the last published artifact anyway.
//
// Lookup, Covers and anything else that walks the index is NOT safe on what
// this returns when the seed is one schema behind -- the same "enforced by
// this doc comment, not by the type system" contract OpenSeedRatings states.
// And the N-1 acceptance holds only while record JSON stays put: see the note
// beside SchemaVersion for the bump that would need a converter here.
func OpenSeedRecords(path string) (*Bolt, error) {
	b, m, err := openReadOnly(path)
	if err != nil {
		return nil, err
	}
	if m.Schema != SchemaVersion && m.Schema != SchemaVersion-1 {
		b.Close()
		return nil, fmt.Errorf("%w: found v%d, want v%d (records) or v%d",
			ErrSchemaMismatch, m.Schema, SchemaVersion-1, SchemaVersion)
	}
	return b, nil
}

// Create makes a fresh database for writing. Callers build into a temporary
// path and rename over the live database so a concurrent scan never observes a
// partial write.
func Create(path string) (*Bolt, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	// Only the bucket structure is created here. The schema is deliberately
	// NOT stamped now: it is written by SetMeta, so its presence is proof the
	// build ran to completion rather than proof that Create was called.
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range allBuckets {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Bolt{db: db}, nil
}

func (b *Bolt) Close() error { return b.db.Close() }

// Covers reports the ecosystem keys this database holds (D20).
//
// It reads the persisted set rather than scanning the index, because "has at
// least one record" is not the question: records keep affected entries for
// ecosystems that were never fetched, so an index scan says yes for archives
// nobody downloaded.
func (b *Bolt) Covers() (map[string]bool, error) {
	m, err := b.Meta()
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(m.Ecosystems))
	for _, e := range m.Ecosystems {
		out[e] = true
	}
	return out, nil
}

// advisoryIndexPrefix is the composite key's non-ID portion, shared between
// every index write (Put, PutMany) and Lookup's prefix scan so the two can
// never independently disagree about where one package's keys begin (D67).
// It always ends in keySep -- an ID appended without that trailing separator
// would let a Lookup for "openssl" prefix-match "openssl-foo"'s keys too,
// the substring collision CLAUDE.md documents.
func advisoryIndexPrefix(ecosystem, name string) string {
	return ecosystem + keySep + pkgmeta.NormalizeName(ecosystem, name) + keySep
}

// Put stores one advisory once in by-id and adds one composite-key entry to
// the index for every package it affects. Storing IDs rather than records is
// what keeps the database from growing by the 1.44x measured duplication
// factor.
// PutMany stores a batch of advisories in ONE transaction (D57).
//
// Put opens a write transaction per advisory, and a full build makes about
// 150,000 of them. bolt fsyncs on every commit, so that cost is paid in disk
// round trips regardless of how the index itself is written -- batching pays
// it once per BATCH instead of once per advisory, which is the whole saving
// PutMany exists for.
//
// The index write itself is one blind Put per (package, advisory) pair --
// key "<eco>\x00<name>\x00<advisoryID>", nil value (D67) -- not the
// read-modify-write a JSON-array index used to require: appendID (deleted in
// D67) unmarshalled the existing ID list for a key, scanned it for the ID
// being added, appended and re-marshalled the whole thing, which made a hot
// key's cost grow with how many advisories name it -- quadratic overall for
// a package like the kernel or openssl. A blind Put is O(1) per advisory and
// inherently dedup-free: writing the same key twice overwrites the same nil
// value rather than duplicating an entry, so nothing here has to check
// whether an ID is already indexed.
//
// ALL OR NOTHING, deliberately. A partial batch would leave a database that
// looks complete and holds less, which is the failure this project ranks
// worst — so the transaction rolls back whole and the caller fails the build.
// Put's per-advisory granularity is the thing being traded away, and that is
// the right trade only because a build that loses records is not a build
// anyone should publish.
//
// The batch is bounded by the caller, not here: bolt holds a transaction's
// dirty pages in memory until commit, so an unbounded one would grow with
// the corpus.
func (b *Bolt) PutMany(as []advisory.Advisory) error {
	if len(as) == 0 {
		return nil
	}
	// Marshalled before the transaction opens. A write transaction blocks
	// every other writer for as long as it is held, and JSON encoding is
	// not work that needs the lock.
	blobs := make([][]byte, len(as))
	for i, a := range as {
		blob, err := json.Marshal(a)
		if err != nil {
			return fmt.Errorf("marshal %s: %w", a.ID, err)
		}
		blobs[i] = blob
	}
	return b.db.Update(func(tx *bolt.Tx) error {
		byID := tx.Bucket(bucketByID)
		idx := tx.Bucket(bucketAdvisories)
		for i, a := range as {
			if err := putRecord(byID, idx, a, blobs[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

// putRecord replaces the record stored under a.ID and makes the index say
// what the new record says: an entry the previous record under the same ID
// held and this one does not is deleted, in the same transaction as the
// write, before the new entries go in.
//
// A blind Put left them behind (QA 2026-12-01 A3). A provider that emits one
// ID twice in a build -- an archive's revision, then the delta's correction,
// which both CSAF providers and osv's family archives do -- stored the final
// record and kept the first one's index entries, so IDsUnder still found a
// record under Debian:11 that no longer named it. Carry-forward read the key
// as live, did not restore it, and three frozen advisories and the freeze
// itself were gone with exit 0. Only replacement reads the old record; a
// first write costs one Get. Skipping the delete of a key the new record
// keeps is a saving, not a guard: deleting it too would be undone by the Put
// below in the same transaction, so a mutation that drops the skip survives
// as an equivalent.
func putRecord(byID, idx *bolt.Bucket, a advisory.Advisory, blob []byte) error {
	keys := indexKeys(a)
	if prev := byID.Get([]byte(a.ID)); prev != nil {
		var old struct {
			Affected []advisory.Affected `json:"affected"`
		}
		if err := json.Unmarshal(prev, &old); err != nil {
			return fmt.Errorf("decode stored advisory %q: %w", a.ID, err)
		}
		for _, key := range indexKeys(advisory.Advisory{ID: a.ID, Affected: old.Affected}) {
			if slices.Contains(keys, key) {
				continue
			}
			if err := idx.Delete([]byte(key)); err != nil {
				return err
			}
		}
	}
	if err := byID.Put([]byte(a.ID), blob); err != nil {
		return err
	}
	for _, key := range keys {
		if err := idx.Put([]byte(key), nil); err != nil {
			return err
		}
	}
	return nil
}

// indexKeys is every composite index key a record owns, one per affected
// (ecosystem, name) it names.
func indexKeys(a advisory.Advisory) []string {
	var keys []string
	for _, aff := range a.Affected {
		if aff.Ecosystem == "" || aff.Name == "" {
			continue
		}
		keys = append(keys, advisoryIndexPrefix(aff.Ecosystem, aff.Name)+a.ID)
	}
	return keys
}

func (b *Bolt) Put(a advisory.Advisory) error {
	blob, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", a.ID, err)
	}
	return b.db.Update(func(tx *bolt.Tx) error {
		return putRecord(tx.Bucket(bucketByID), tx.Bucket(bucketAdvisories), a, blob)
	})
}

// PutRating stores one authority's opinion about a CVE, keyed on (CVE,
// Source) so several authorities can rate the same CVE and a re-Put of the
// same source replaces its record rather than duplicating it. Severity is
// stored exactly as given -- a CVSS vector, never a computed band (D13) -- so
// a scoring fix later is a code change, not a database rebuild.
// PutRatings writes the whole batch under one bbolt Update -- one fsync
// instead of len(rs) of them. See the Writer interface's own comment for the
// measured cost this removes (D89).
func (b *Bolt) PutRatings(rs []advisory.Rating) error {
	if len(rs) == 0 {
		return nil
	}
	return b.db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketRatings)
		for _, r := range rs {
			blob, err := json.Marshal(r)
			if err != nil {
				return fmt.Errorf("marshal rating %s/%s: %w", r.CVE, r.Source, err)
			}
			if err := bk.Put([]byte(r.CVE+keySep+r.Source), blob); err != nil {
				return err
			}
		}
		return nil
	})
}

func (b *Bolt) PutRating(r advisory.Rating) error {
	blob, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("marshal rating %s/%s: %w", r.CVE, r.Source, err)
	}
	key := r.CVE + keySep + r.Source
	return b.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketRatings).Put([]byte(key), blob)
	})
}

// DeleteRatings removes a snapshot source before reloading it in a build's
// temporary database. Upserts alone cannot notice withdrawn KEV/EPSS rows.
// WithdrawRating implements Writer. The exact key, not a prefix scan:
// "CVE-2026-1" + sep + source must not reach "CVE-2026-10"'s row.
func (b *Bolt) WithdrawRating(cve, source string) (bool, error) {
	key := []byte(cve + keySep + source)
	existed := false
	err := b.db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketRatings)
		if bk.Get(key) == nil {
			return nil
		}
		existed = true
		return bk.Delete(key)
	})
	return existed, err
}

func (b *Bolt) DeleteRatings(source string) error {
	return b.db.Update(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketRatings).Cursor()
		suffix := []byte(keySep + source)
		for k, _ := c.First(); k != nil; k, _ = c.Next() {
			if bytes.HasSuffix(k, suffix) {
				if err := c.Delete(); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// AdvisoryCounts counts records actually present, once per ecosystem per
// advisory. It also works for older seeds that predate manifest counts.
func (b *Bolt) AdvisoryCounts() (int, map[string]int, error) {
	total := 0
	counts := map[string]int{}
	err := b.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketByID).ForEach(func(id, blob []byte) error {
			var a advisory.Advisory
			if err := json.Unmarshal(blob, &a); err != nil {
				return fmt.Errorf("decode advisory %q: %w", id, err)
			}
			total++
			seen := map[string]bool{}
			for _, aff := range a.Affected {
				if !seen[aff.Ecosystem] {
					counts[aff.Ecosystem]++
					seen[aff.Ecosystem] = true
				}
			}
			return nil
		})
	})
	return total, counts, err
}

// PutEnrichment stores one authority's prose about a CVE, keyed on (CVE,
// Source) exactly like PutRating -- so several authorities can describe the
// same CVE and a re-Put of the same source replaces its record rather than
// duplicating it.
func (b *Bolt) PutEnrichment(e advisory.Enrichment) error {
	blob, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("marshal enrichment %s/%s: %w", e.CVE, e.Source, err)
	}
	key := e.CVE + keySep + e.Source
	return b.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketEnrichment).Put([]byte(key), blob)
	})
}

func (b *Bolt) SetMeta(m Meta) error {
	m.Schema = SchemaVersion
	// Coverage is the union of what each provider reported (D20). It is not
	// derived from what Put indexed: records keep affected entries for
	// ecosystems that were never fetched, so that set over-claims.
	seen := map[string]struct{}{}
	for _, prov := range m.Providers {
		for _, e := range prov.Ecosystems {
			seen[e] = struct{}{}
		}
	}
	m.Ecosystems = slices.Sorted(maps.Keys(seen))

	return b.db.Update(func(tx *bolt.Tx) error {
		// Databases (D25) is read from what this build actually stored, not
		// from provider self-report: each record names only its own
		// authoring database, so there is nothing to over-claim the way a
		// stored ecosystem entry can.
		//
		// This scan adds a new way for SetMeta to fail: a record that will
		// not decode aborts an otherwise-finished build (the temp-file build
		// in dbcmd.Update discards it and leaves the live database
		// untouched). That is deliberate, not incidental — a build that
		// cannot read back what it just wrote is not one a scan should ever
		// see, and refusing here is the same "fail loudly" rule Lookup
		// applies to a dangling index entry.
		dbs := map[string]struct{}{}
		if err := tx.Bucket(bucketByID).ForEach(func(id, blob []byte) error {
			var a advisory.Advisory
			if err := json.Unmarshal(blob, &a); err != nil {
				return fmt.Errorf("decode advisory %q: %w", id, err)
			}
			// Database is empty here only if it was never set. In practice
			// that cannot happen today: databaseOf returns "" only for an ID
			// with no dash (or one starting with a dash), and Convert
			// rejects an empty ID before Database is ever computed, so every
			// record osv/record.go emits has a non-empty Database. Guarded
			// explicitly anyway because this scan does not know how a
			// record was built — a future provider that leaves Database
			// unset would otherwise pollute this set with an unlabelled ""
			// entry. If that happens, the fix is a skip counter next to the
			// one D20 already keeps for coverage, not a silent drop here.
			if a.Database != "" {
				dbs[a.Database] = struct{}{}
			}
			return nil
		}); err != nil {
			return err
		}
		m.Databases = slices.Sorted(maps.Keys(dbs))
		if err := recordDigests(tx, &m); err != nil {
			return err
		}

		// RatingCounts (D27) is read from the ratings bucket actually
		// stored, not from annotator self-report, exactly the reasoning
		// above for Databases: a rating's Source is the tail of its own key
		// ("<CVE>\x00<Source>"), so trusting a self-reported count would let
		// an annotator that ran and rated nothing (or fewer than it claims)
		// still make db status assert a source that rated something — the
		// same over-claim D20 refuses to let a stored ecosystem entry make.
		//
		// Derived from the key alone, never by decoding each stored blob —
		// see countBySource, which both this and the enrichment count below
		// go through.
		counts, err := countBySource(tx.Bucket(bucketRatings))
		if err != nil {
			return err
		}
		m.RatingCounts = counts

		// EnrichmentCounts (D3) is derived exactly as RatingCounts is, and for
		// exactly the reason above: a third source kind arriving next to the
		// one that already over-claimed gets the derived treatment from the
		// start rather than after the same review finds it again.
		enriched, err := countBySource(tx.Bucket(bucketEnrichment))
		if err != nil {
			return err
		}
		m.EnrichmentCounts = enriched

		blob, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketMeta).Put([]byte("meta"), blob)
	})
}

// countBySource counts a bucket's entries per authoring source, reading the
// source out of the key ("<CVE>\x00<Source>") rather than decoding each
// stored blob: PutRating and PutEnrichment both build the key that way, so
// there is nothing in the value this scan needs.
//
// Shared by the ratings and enrichment buckets because they are keyed
// identically and the rule is the same one (counts are derived, never
// self-reported). This is not the shared-comparer mistake D9 forbids —
// nothing here is per-ecosystem, and there is no upstream disagreement for a
// single implementation to paper over.
//
// An entry whose key carries no separator, or an empty source, is skipped
// rather than counted under "": a key that shape cannot have been written by
// either Put method, and inventing an unnamed source for it would put a
// nameless row in `db status`.
func countBySource(bk *bolt.Bucket) (map[string]int, error) {
	counts := map[string]int{}
	err := bk.ForEach(func(k, _ []byte) error {
		_, source, ok := bytes.Cut(k, []byte(keySep))
		if ok && len(source) > 0 {
			counts[string(source)]++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

// StripEnrichment empties the enrichment bucket of the database at path, and
// removes the metadata describing it (D29).
//
// KISA's site is all-rights-reserved with no 공공누리 mark. That does not
// restrict scanning with the data; it restricts REDISTRIBUTING it, and
// `db push` redistributes. So `db build` fills this bucket, `db push` strips
// it from the copy it packs, and `db update` therefore never delivers it.
//
// It lives here rather than in dbcmd because the bucket names are this
// package's, and a caller reaching for bbolt directly to delete one would put
// the on-disk shape in two places.
//
// The bucket is recreated EMPTY rather than left absent. EnrichmentFor and
// EachEnrichment dereference it directly, so a database with no enrichment
// bucket at all would panic on the first lookup instead of answering
// "nothing" — and the artifact this produces is what every `db update` user
// then scans with.
//
// The metadata goes with it. Leaving Meta.Enrichment behind would publish an
// artifact naming a source and a count for a bucket it deliberately does not
// carry, which is the same over-claim `db status` has already been fixed for
// twice, arriving this time through the publish path.
//
// THIS IS NOT ENOUGH ON ITS OWN TO MAKE A FILE PUBLISHABLE. Deleting a bucket
// frees its pages; it does not zero them, and the records stay legible in the
// file's bytes. Every caller that publishes must follow this with CompactInto,
// which copies the live data out into a fresh file -- see its doc comment for
// the measurement.
func StripEnrichment(path string) error {
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		return fmt.Errorf("open %s for stripping: %w", path, err)
	}
	defer db.Close()
	return db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketEnrichment) != nil {
			if err := tx.DeleteBucket(bucketEnrichment); err != nil {
				return fmt.Errorf("delete enrichment bucket: %w", err)
			}
		}
		if _, err := tx.CreateBucketIfNotExists(bucketEnrichment); err != nil {
			return fmt.Errorf("recreate enrichment bucket: %w", err)
		}
		bk := tx.Bucket(bucketMeta)
		if bk == nil {
			return ErrNotFound
		}
		raw := bk.Get([]byte("meta"))
		if raw == nil {
			// No metadata record means the build never finished, and Open
			// refuses such a database anyway. Nothing to un-claim.
			return nil
		}
		var m Meta
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("decode metadata: %w", err)
		}
		m.Enrichment, m.EnrichmentCounts = nil, nil
		// The contents just changed, so what they are recorded as must
		// (D173). Only a record that has digests: one that has none was
		// never checked, and digests taken now would vouch for it.
		if len(m.Digests) > 0 {
			d, _, err := bucketDigest(tx.Bucket(bucketEnrichment))
			if err != nil {
				return err
			}
			m.Digests[string(bucketEnrichment)] = d
		}
		// D127: a database that was itself pulled carries the record of
		// THAT pull. Published, it would name the upstream artifact inside
		// a layer that is a different artifact, and a pre-D127 binary's
		// `db update` installs the layer without touching Meta, so a later
		// D127 scan would report the mirror's upstream rather than what it
		// pulled. The published database names no artifact; the pull that
		// installs it writes the right one.
		m.Artifact = nil
		blob, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return bk.Put([]byte("meta"), blob)
	})
}

// compactTxMaxSize bounds one write transaction during CompactInto, so a
// multi-gigabyte database does not have to fit in a single transaction's memory.
// bbolt commits and reopens whenever the running total would exceed it.
const compactTxMaxSize = 64 << 10

// CompactInto writes a fresh database at dst holding the LIVE data of the
// database at src, and nothing else. dst must not already exist -- bbolt's
// Compact creates each bucket as it walks, which fails against a file that
// already has them.
//
// This exists because StripEnrichment alone does not make a file publishable
// (D29). DeleteBucket FREES the pages that held those records; it does not
// zero them, and dbartifact.Pack gzips the whole file, freed pages included.
// A final review measured it against this tree: a database with 200
// enrichment records, stripped in place, still yielded 546 occurrences of
// their text in the 131,072-byte result -- recoverable from the published
// layer with `gunzip` and `strings`. Reading the stripped file back through
// EnrichmentFor said "nothing", because the bucket API is the level above
// where the data survives.
//
// Copying live data OUT is what fixes that: Compact walks src's live pages
// into a new file, and a page freed by the strip is not a live page. So the
// order is load-bearing -- strip src first, compact second. Compacting before
// the strip would faithfully copy the records across.
func CompactInto(dst, src string) error {
	// Read-only: the source here is the caller's staged copy, but nothing
	// about producing a publishable file should be able to write to it.
	srcDB, err := bolt.Open(src, 0o600, &bolt.Options{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("open %s to compact: %w", src, err)
	}
	defer srcDB.Close()
	if _, err := os.Stat(dst); err == nil {
		return fmt.Errorf("compact into %s: file already exists", dst)
	}
	dstDB, err := bolt.Open(dst, 0o600, nil)
	if err != nil {
		return fmt.Errorf("create %s to compact into: %w", dst, err)
	}
	if err := compactFlat(dstDB, srcDB, compactTxMaxSize); err != nil {
		dstDB.Close()
		return fmt.Errorf("compact %s into %s: %w", src, dst, err)
	}
	// Closed explicitly rather than deferred, and its error returned: this is
	// the point the publishable bytes reach the disk, and a caller that packs
	// a file whose last commit failed publishes a truncated database.
	if err := dstDB.Close(); err != nil {
		return fmt.Errorf("close %s after compacting: %w", dst, err)
	}
	return nil
}

// compactFlat is bolt.Compact with one change: a write transaction never
// holds two top-level buckets. bbolt spills the buckets a transaction
// touched by ranging over a map (Bucket.spill, `for name, child := range
// b.buckets`), so when one transaction ends bucket A and starts bucket B the
// order their pages are allocated in -- and so the bytes of the file --
// varies from run to run. bolt.Compact commits only on size, so every bucket
// boundary inside a transaction was a coin toss, and the same database
// published under differing layer digests (2026-12-16: 2 of 12 pushes).
// Committing before each bucket leaves one dirty bucket per transaction,
// whose spill order is a sorted walk.
//
// Flat buckets only: the store has no nested bucket, and one appearing is
// refused rather than copied under a rule this function does not apply to it.
func compactFlat(dst, src *bolt.DB, txMaxSize int64) error {
	tx, err := dst.Begin(true)
	if err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			tx.Rollback() // ErrTxClosed after a commit; nothing to undo then
		}
	}()
	var size int64
	next := func() error {
		if err := tx.Commit(); err != nil {
			return err
		}
		var err error
		tx, err = dst.Begin(true)
		size = 0
		return err
	}
	first := true
	if err := src.View(func(stx *bolt.Tx) error {
		return stx.ForEach(func(name []byte, sb *bolt.Bucket) error {
			if !first {
				if err := next(); err != nil {
					return err
				}
			}
			first = false
			b, err := tx.CreateBucket(name)
			if err != nil {
				return err
			}
			if err := b.SetSequence(sb.Sequence()); err != nil {
				return err
			}
			b.FillPercent = 1.0
			return sb.ForEach(func(k, v []byte) error {
				if v == nil {
					return fmt.Errorf("bucket %q holds a nested bucket %q, which compaction does not copy", name, k)
				}
				if sz := int64(len(k) + len(v)); size+sz > txMaxSize && size > 0 {
					if err := next(); err != nil {
						return err
					}
					b = tx.Bucket(name)
					b.FillPercent = 1.0
				}
				size += int64(len(k) + len(v))
				return b.Put(k, v)
			})
		})
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (b *Bolt) setSchemaForTest(v int) error {
	return b.db.Update(func(tx *bolt.Tx) error {
		blob, err := json.Marshal(Meta{Schema: v})
		if err != nil {
			return err
		}
		return tx.Bucket(bucketMeta).Put([]byte("meta"), blob)
	})
}

// Lookup answers for one name. A caller matching a distro package calls this
// twice -- once with the binary name, once with the source name (D8) -- because
// OSV writes the source name into Affected[].Name, which Put already indexes.
//
// Walks bucketAdvisories with a cursor rather than decoding one JSON-array
// value (D67): the index key IS "<eco>\x00<name>\x00<advisoryID>" now, so
// every key under this package's prefix names one advisory directly, and
// the ID is read off the key itself rather than out of the value. The Seek
// prefix ends in keySep -- via advisoryIndexPrefix, the same helper every
// writer builds its keys from -- because without that trailing separator a
// lookup for "openssl" would also match "openssl-foo"'s keys (CLAUDE.md's
// substring-collision class, moved into the key space). bytes.HasPrefix on
// every step is what stops the walk at the end of this package's own run of
// keys instead of continuing into the next package's.
//
// Each advisory is returned with only the affected entries of the key asked
// for (decodeForKey). The record is stored whole, once (D13, D67), and one
// kernel CVE of Ubuntu's holds an entry for every kernel flavour of every
// release, each listing its versions: decoded whole, a lookup of "linux"
// under Ubuntu:24.04:LTS built 1,897,954 entries and 43,631,920 version
// strings to use 12,341 of the entries, and one kernel package cost a scan
// 4.5 GiB (2026-12-16, on the database of 2026-12-14). The matcher reads no
// other entry: it keeps the ones whose ecosystem and normalized name are
// the key's, which is this function's own test.
func (b *Bolt) Lookup(ecosystem, name string) ([]advisory.Advisory, error) {
	prefix := []byte(advisoryIndexPrefix(ecosystem, name))
	want := pkgmeta.NormalizeName(ecosystem, name)
	var out []advisory.Advisory
	err := b.db.View(func(tx *bolt.Tx) error {
		byID := tx.Bucket(bucketByID)
		c := tx.Bucket(bucketAdvisories).Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			id := k[len(prefix):]
			blob := byID.Get(id)
			if blob == nil {
				// A dangling index entry means the database is inconsistent.
				// Fail loudly rather than returning a short list that reads as
				// "fewer vulnerabilities".
				return fmt.Errorf("index %q references missing advisory %q", k, id)
			}
			a, err := decodeForKey(blob, ecosystem, want)
			if err != nil {
				return fmt.Errorf("decode advisory %q: %w", id, err)
			}
			out = append(out, a)
		}
		return nil
	})
	return out, err
}

// decodeForKey decodes a stored advisory, keeping of its affected entries
// only those of ecosystem and the normalized name want, in their stored
// order. Every other field is decoded as json.Unmarshal decodes it.
//
// The entries are first split without being decoded. One that Marshal wrote
// (ecosystem is Affected's first field) is passed over on its opening bytes
// when it names another ecosystem; any other spelling is read for its two
// names, and only an entry of the key is decoded in full.
func decodeForKey(blob []byte, ecosystem, want string) (advisory.Advisory, error) {
	// The outer Affected shadows the embedded one: encoding/json gives a
	// name to the shallowest field that claims it.
	type bare advisory.Advisory
	var doc struct {
		*bare
		Affected []json.RawMessage `json:"affected"`
	}
	doc.bare = new(bare)
	if err := json.Unmarshal(blob, &doc); err != nil {
		return advisory.Advisory{}, err
	}
	a := advisory.Advisory(*doc.bare)
	a.Affected = nil
	ecoJSON, err := json.Marshal(ecosystem)
	if err != nil {
		return advisory.Advisory{}, err
	}
	// The opening of an entry whose ecosystem is a string. One that is
	// not is no entry at all, and is decoded so that it fails as it did.
	const opening = `{"ecosystem":"`
	mine := append(append([]byte(`{"ecosystem":`), ecoJSON...), `,"name":`...)
	for _, raw := range doc.Affected {
		if bytes.HasPrefix(raw, []byte(opening)) && !bytes.HasPrefix(raw, mine) {
			continue
		}
		var key struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		}
		if err := json.Unmarshal(raw, &key); err != nil {
			return advisory.Advisory{}, err
		}
		if key.Ecosystem != ecosystem || pkgmeta.NormalizeName(key.Ecosystem, key.Name) != want {
			continue
		}
		var aff advisory.Affected
		if err := json.Unmarshal(raw, &aff); err != nil {
			return advisory.Advisory{}, err
		}
		a.Affected = append(a.Affected, aff)
	}
	return a, nil
}

// RatingsFor answers every authority's opinion about one CVE, sorted by
// Source so two runs against the same database agree. An unrated CVE is a
// normal answer -- the matcher asks this for every finding -- so it returns
// an empty slice and a nil error rather than treating a miss as a failure.
func (b *Bolt) RatingsFor(cve string) ([]advisory.Rating, error) {
	prefix := []byte(cve + keySep)
	var out []advisory.Rating
	err := b.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketRatings).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var r advisory.Rating
			if err := json.Unmarshal(v, &r); err != nil {
				return fmt.Errorf("decode rating %q: %w", k, err)
			}
			out = append(out, r)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// The explicit sort is redundant against a bbolt cursor today -- keys are
	// stored in byte order and Source is the tail of "<CVE>\x00<Source>", so a
	// Seek over one CVE's prefix already yields entries ordered by Source.
	// Kept anyway: it makes the guarantee a property of RatingsFor's contract
	// rather than an accident of the key layout, so a future change to the key
	// shape (or to how entries are collected) cannot silently reintroduce
	// nondeterminism.
	slices.SortFunc(out, func(a, b advisory.Rating) int {
		return strings.Compare(a.Source, b.Source)
	})
	return out, nil
}

// EachRating walks every stored rating in key order, which is what a
// seeded build copies forward. Key order is bbolt's own byte order, so
// two runs over the same database visit the same sequence -- this adds no
// nondeterminism to a build (see Meta's own sorted fields for why that
// matters).
func (b *Bolt) EachRating(fn func(advisory.Rating) error) error {
	return b.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketRatings).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var r advisory.Rating
			if err := json.Unmarshal(v, &r); err != nil {
				return fmt.Errorf("decode rating %q: %w", k, err)
			}
			if err := fn(r); err != nil {
				return err
			}
		}
		return nil
	})
}

// EnrichmentFor answers every authority's prose about one CVE, sorted by
// Source so two runs against the same database agree. An un-enriched CVE is a
// normal answer -- the matcher asks this for every finding, and most CVEs
// have no Korean notice -- so it returns an empty slice and a nil error
// rather than treating a miss as a failure.
func (b *Bolt) EnrichmentFor(cve string) ([]advisory.Enrichment, error) {
	prefix := []byte(cve + keySep)
	var out []advisory.Enrichment
	err := b.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketEnrichment).Cursor()
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var e advisory.Enrichment
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("decode enrichment %q: %w", k, err)
			}
			out = append(out, e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Redundant against bbolt's byte-ordered keys today -- Source is the tail
	// of "<CVE>\x00<Source>", so a Seek over one CVE's prefix already yields
	// entries in Source order -- kept for the same reason RatingsFor keeps
	// its own: the guarantee belongs to EnrichmentFor's contract, not to an
	// accident of the key layout that a future change could undo silently.
	slices.SortFunc(out, func(a, b advisory.Enrichment) int {
		return strings.Compare(a.Source, b.Source)
	})
	return out, nil
}

// EachEnrichment walks every stored enrichment in key order, which is what a
// seeded build copies forward -- the same reasoning as EachRating, one bucket
// over.
func (b *Bolt) EachEnrichment(fn func(advisory.Enrichment) error) error {
	return b.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketEnrichment).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var e advisory.Enrichment
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("decode enrichment %q: %w", k, err)
			}
			if err := fn(e); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetArtifactAt records the artifact the database at path was pulled from
// (D127) in its Meta blob, leaving every other field as SetMeta wrote it, and
// refuses a record naming no digest. It opens path read-write for this one
// write and closes it -- Open is read-only by design, and this is the only
// write a database ever takes after its build, so it is kept to one function
// rather than a writable Open that every reader could reach. A read-modify-
// write in one transaction rather than a SetMeta call: SetMeta re-derives
// Databases by decoding every stored advisory, a build's cost to pay once, not
// a pull's. The database must be a finished one (its metadata record present,
// the same rule openReadOnly applies). The open carries a timeout: bolt waits
// for the file lock indefinitely by default, and a database some reader holds
// open would hang the pull rather than fail it -- found when a mutation of
// this function blocked a test for its full 600 s.
func SetArtifactAt(path string, rec ArtifactRecord) error {
	if rec.Digest == "" {
		return fmt.Errorf("artifact record names no digest")
	}
	// Stat first, as openReadOnly does: a read-write bolt.Open CREATES a
	// missing file, and a typo'd path would otherwise leave an empty database
	// behind with an error that says "no metadata record".
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("%w at %s", ErrNotFound, path)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: setArtifactLockWait})
	if err != nil {
		return fmt.Errorf("open %s for the artifact record: %w", path, err)
	}
	defer db.Close()
	return db.Update(func(tx *bolt.Tx) error {
		// One check for both "no bucket" and "no record": Create always makes
		// the bucket, so the bucket-less case is unreachable from any file
		// this project writes, and a separate branch for it would be an
		// untested one.
		var raw []byte
		if bk := tx.Bucket(bucketMeta); bk != nil {
			raw = bk.Get([]byte("meta"))
		}
		if raw == nil {
			return fmt.Errorf("%w at %s: no metadata record", ErrIncomplete, path)
		}
		bk := tx.Bucket(bucketMeta)
		var m Meta
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("decode meta: %w", err)
		}
		m.Artifact = &rec
		blob, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return bk.Put([]byte("meta"), blob)
	})
}

// setArtifactLockWait bounds SetArtifactAt's wait for bolt's file lock. The
// file it writes is the pull's own temp database, which nothing else opens,
// so any wait at all is a bug being reported, not contention being ridden
// out.
const setArtifactLockWait = 2 * time.Second

func (b *Bolt) Meta() (Meta, error) {
	var m Meta
	err := b.db.View(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bucketMeta)
		if bk == nil {
			return ErrNotFound
		}
		// A zero Meta when the record is absent is the signal Open relies on:
		// there is deliberately no fallback that could report a schema for a
		// database that never finished building.
		if raw := bk.Get([]byte("meta")); raw != nil {
			return json.Unmarshal(raw, &m)
		}
		return nil
	})
	return m, err
}

// EachAdvisory walks every stored advisory once, in ID order, decoded whole.
// It reads the by-id bucket and never the advisories index, and that is the
// point: it exists for carry-forward out of a seed (D110), and a seed may be
// one schema behind this binary (OpenSeedRecords). The index is what schema
// bumps reshape -- the bump to 9 turned "<eco>\x00<name>" -> [IDs] into
// "<eco>\x00<name>\x00<id>" -> nil, and a prefix walk of the new shape over
// an old-shaped index takes a package name for an advisory ID -- while the
// record's own JSON has not moved since Database was added (v5). Reading the
// records makes a frozen key survive an index change for free.
//
// One pass over every record rather than a walk per key: the caller collects
// what both carry rules need in a single read (measured ~18.6 s for 1.5M
// records on SSD), instead of one index walk per key it might carry.
func (b *Bolt) EachAdvisory(fn func(advisory.Advisory) error) error {
	return b.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketByID).ForEach(func(id, blob []byte) error {
			var a advisory.Advisory
			if err := json.Unmarshal(blob, &a); err != nil {
				return fmt.Errorf("decode advisory %q: %w", id, err)
			}
			return fn(a)
		})
	})
}

// Advisory returns the stored record with this ID, and false when there is
// none. Carry-forward (D110) asks it of the database being built -- did this
// run re-emit the record at all? A record it did not is a withdrawal (D16)
// and must not come back -- and of the seed: did the seed already hold this
// run's record under the key? It reads the by-id bucket only, so it is safe
// on a seed one schema behind (OpenSeedRecords).
func (b *Bolt) Advisory(id string) (advisory.Advisory, bool, error) {
	var a advisory.Advisory
	found := false
	err := b.db.View(func(tx *bolt.Tx) error {
		blob := tx.Bucket(bucketByID).Get([]byte(id))
		if blob == nil {
			return nil
		}
		found = true
		if err := json.Unmarshal(blob, &a); err != nil {
			return fmt.Errorf("decode advisory %q: %w", id, err)
		}
		return nil
	})
	return a, found, err
}

// IDsUnder returns the ID of every advisory the index holds under ecosystem,
// each once however many of its packages that key names, in index order.
// Entry-level carry-forward (D110) asks it what THIS run stored under a key,
// to tell a key the provider is still adding to from one it has stopped
// serving.
//
// It walks the index, so it holds the same contract OpenSeedRecords states
// in reverse: call it on the database being built, never on a seed, whose
// index may be one schema behind. The walk reads keys only -- no record is
// decoded -- and the prefix ends in keySep, so "Debian:1" does not run on
// into "Debian:11"'s keys (the substring class Lookup's own prefix guards).
func (b *Bolt) IDsUnder(ecosystem string) ([]string, error) {
	prefix := []byte(ecosystem + keySep)
	seen := map[string]bool{}
	var out []string
	err := b.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketAdvisories).Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			_, id, ok := bytes.Cut(k[len(prefix):], []byte(keySep))
			if !ok {
				return fmt.Errorf("index key %q names no advisory", k)
			}
			if s := string(id); !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		return nil
	})
	return out, err
}

// MergeAffected stores a batch like PutMany, except that a record whose ID is
// already stored is not replaced: the incoming Affected entries not already
// present on it are appended, and everything else about the stored record
// (this build's fresh summary, severity, aliases) is kept.
//
// That is the only difference, and it is why this exists beside PutMany
// rather than as a flag on it. A carried-forward entry must land on the SAME
// record the provider just re-emitted for its live keys — Put would replace
// that fresh record with the seed's stale copy, reintroducing exactly the
// withdrawn live-key entries D16 forbids. One transaction per call, all or
// nothing, for PutMany's reason -- and so the CALLER batches (D57): a whole
// key in one call is a transaction the size of the key, and the largest key
// in the database (Chainguard, 1.02M records) cannot be merged that way.
//
// It returns how many records it ADDED -- IDs not stored before the call --
// so a build's advisory total can count carried records that are new to it
// without counting a merged-into record twice.
func (b *Bolt) MergeAffected(as []advisory.Advisory) (int, error) {
	if len(as) == 0 {
		return 0, nil
	}
	added := 0
	err := b.db.Update(func(tx *bolt.Tx) error {
		added = 0
		byID := tx.Bucket(bucketByID)
		idx := tx.Bucket(bucketAdvisories)
		for _, in := range as {
			merged := in
			blob := byID.Get([]byte(in.ID))
			if blob == nil {
				added++
			} else {
				// Decoded into a FRESH value, never into merged while it still
				// aliases in: json.Unmarshal reuses a non-nil slice's backing
				// array, so decoding over a copy of in overwrote in.Affected
				// with the stored entries and the carried ones vanished. The
				// first run of the D110 prototype's T1 caught exactly that.
				merged = advisory.Advisory{}
				if err := json.Unmarshal(blob, &merged); err != nil {
					return fmt.Errorf("decode advisory %q: %w", in.ID, err)
				}
				for _, aff := range in.Affected {
					if !slices.ContainsFunc(merged.Affected, func(x advisory.Affected) bool {
						return reflect.DeepEqual(x, aff)
					}) {
						merged.Affected = append(merged.Affected, aff)
					}
				}
			}
			out, err := json.Marshal(merged)
			if err != nil {
				return fmt.Errorf("marshal %s: %w", in.ID, err)
			}
			if err := byID.Put([]byte(in.ID), out); err != nil {
				return err
			}
			for _, aff := range in.Affected {
				if aff.Ecosystem == "" || aff.Name == "" {
					continue
				}
				key := advisoryIndexPrefix(aff.Ecosystem, aff.Name) + in.ID
				if err := idx.Put([]byte(key), nil); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return added, err
}

// RecordCount reports how many advisories are stored, independent of how many
// index entries point at them.
func (b *Bolt) RecordCount() int {
	var n int
	_ = b.db.View(func(tx *bolt.Tx) error {
		n = tx.Bucket(bucketByID).Stats().KeyN
		return nil
	})
	return n
}
