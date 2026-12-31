// Package store holds the local advisory database.
//
// The database is orthogonal to a scan (D14): `assay db build` populates it
// from upstream sources, `assay db update` downloads one someone else built
// (D28), and a scan only ever reads. That is what makes offline operation the
// default rather than a flag.
package store

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// SchemaVersion is part of the on-disk path (D5). A schema change rebuilds
// into a new directory rather than migrating in place, because migration code
// is a liability for a project with one user.
//
// Bumped to 2 in slice 2a: the by-source bucket was removed once measurement
// showed OSV writes the source package name straight into Affected[].Name.
// The bucket set is the on-disk shape, so that is a schema change even though
// no record's encoding moved — and without the bump a database built before
// Alpine support is accepted unchanged, evaluates every Alpine package against
// data it never ingested, and reports "no known vulnerabilities found" at exit
// 0. That is the silent false negative, arriving through a stale cache rather
// than a bug.
//
// Bumped to 3 to add Meta.Ecosystems (D20), and to 4 immediately after: the
// first version of that field was derived from what Put indexed, which
// over-claims, so a v3 database built by that revision declares coverage of
// ecosystems it never fetched. Reading such a database is exactly the failure
// D20 closes, and nothing else would prompt a rebuild — the field is present
// and well-formed, only wrong. A schema change is the only signal that reaches
// a database already on disk.
//
// Bumped to 5 to add Advisory.Database (D25): a database built before this
// field has it empty on every record, and an empty Database renders as a
// rating from a source with no name rather than failing loudly.
//
// Bumped to 6 to add the ratings bucket (an authority's CVSS opinion about a
// CVE, stored separately from any advisory — see internal/advisory.Rating).
// A schema-5 database has no such bucket, and reading a missing bucket would
// silently return zero ratings for every CVE rather than failing, which is a
// scan that quietly loses every NVD score while looking healthy.
//
// Bumped to 7 to add the enrichment bucket (an authority's prose about a CVE
// — title, summary, link — stored separately from any advisory or rating;
// see internal/advisory.Enrichment). Same reasoning as the bump to 6: a
// schema-6 database has no such bucket, and a missing bucket read as "nothing
// enriched" is indistinguishable from a scan that ran before KISA prose
// existed at all.
//
// Bumped to 8 to add Range.FixState (D52) — Red Hat's own statement that a
// package will never be fixed, which no shape the store had could express. A
// schema-7 database carries the field empty on every range, and empty means
// "the source did not say": the whole feed would read as unknown, so the
// distinction would be silently absent from a database that otherwise looks
// current. That is the same failure the bump to 4 exists for — a field present
// and well-formed, only wrong — and a schema change is the only signal that
// reaches a database already on disk.
//
// Bumped to 9 for the composite-key advisory index (D67): the "advisories"
// bucket's key changed from "<eco>\x00<name>" (value: a JSON array of
// advisory IDs) to "<eco>\x00<name>\x00<advisoryID>" (value: nil). A
// schema-8 database still has the old shape, and Lookup's cursor prefix scan
// against it would not error -- Seek would simply never land on a schema-8
// key, because every one of them is shorter than the shortest prefix the new
// scan looks for. That is a silent false negative on every package in an old
// database, not a crash, which is exactly the failure a schema bump exists
// to turn into a loud one. Ratings and enrichment are unaffected -- neither
// bucket's shape moved -- which is what lets a schema-8 seed's RATINGS still
// be read forward by this version (see store.OpenSeedRatings).
//
// Frozen keys (D110) ride on this too. A seeded build carries a retired or
// past-EOL key forward by reading the seed's by-id RECORDS (OpenSeedRecords,
// EachAdvisory), never its index, and accepts a seed one schema behind. So the
// index may change freely in a bump; a bump that changes the advisory
// RECORD's JSON (advisory.Advisory's encoding, not the index or a bucket's
// key) needs a converter in OpenSeedRecords' caller before frozen keys
// survive it -- otherwise the first build under the new schema decodes the
// seed's frozen records wrongly or not at all, and every key held only by
// the seed is lost at once.
const SchemaVersion = 9

var (
	ErrNotFound       = errors.New("vulnerability database not found")
	ErrSchemaMismatch = errors.New("vulnerability database schema mismatch")
	// ErrIncomplete marks a database whose build was interrupted. It exists
	// because the alternative is worse than an error: a half-built database
	// answers lookups with empty results and no error, which is
	// indistinguishable from a clean scan.
	ErrIncomplete = errors.New("vulnerability database is incomplete")
)

type Store interface {
	// Lookup answers for a package name. Source-package advisories (D8) need
	// no separate method: OSV writes the source name into Affected[].Name, so
	// the caller queries this with the source name as a second key.
	//
	// An advisory comes back with the affected entries of the key asked
	// for; an implementation may return the others too (a test fake does),
	// and a caller must not read them as this package's.
	Lookup(ecosystem, name string) ([]advisory.Advisory, error)
	// RatingsFor answers a third-party severity opinion for one CVE, sorted by
	// Source so two runs against the same database agree. An unrated CVE
	// returns an empty slice and a nil error — the matcher calls this for
	// every finding, so "nobody rated this" is a normal answer, not a failure.
	RatingsFor(cve string) ([]advisory.Rating, error)
	// EachRating walks every stored rating, in key order, so a caller
	// (a seeded `db build`, D-seed) can copy the whole ratings bucket forward
	// without knowing which CVEs it holds ahead of time. Key order is the
	// store's own byte order, not an incidental one — see Bolt.EachRating's
	// doc comment for why that determinism matters here specifically.
	EachRating(fn func(advisory.Rating) error) error
	// EnrichmentFor answers a third-party's prose about one CVE -- title,
	// summary, link -- sorted by Source so two runs against the same
	// database agree. An un-enriched CVE returns an empty slice and a nil
	// error, mirroring RatingsFor: most CVEs have no Korean notice, and that
	// is a normal answer, not a failure.
	EnrichmentFor(cve string) ([]advisory.Enrichment, error)
	// EachEnrichment walks every stored enrichment, in key order, mirroring
	// EachRating -- a seeded `db build` can copy the whole bucket forward
	// without knowing which CVEs it holds ahead of time.
	EachEnrichment(fn func(advisory.Enrichment) error) error
	// Covers reports which ecosystem keys this database actually holds (D20).
	// A caller that skips this cannot distinguish "no advisories for this
	// package" from "this ecosystem was never ingested".
	Covers() (map[string]bool, error)
	Meta() (Meta, error)
	Close() error
}

// Writer is the build-side half. Separate from Store so a scan cannot be
// handed something it could write through.
type Writer interface {
	Put(a advisory.Advisory) error
	// PutMany stores a batch in one transaction (D57). Semantically Put in
	// a loop, with one difference the caller has to accept: it is ALL OR
	// NOTHING, so an error means none of the batch landed. A build that
	// loses records is not one anyone should publish, which is what makes
	// that the right trade.
	PutMany(as []advisory.Advisory) error
	// PutRatings stores a batch of ratings in ONE transaction. Semantically
	// identical to calling PutRating per record in order (same key replaces,
	// last write in the batch wins) -- it exists because a bbolt Update
	// fsyncs per transaction, and the D86 feeds emit hundreds of thousands
	// of records: written one-per-transaction they cost ~11 minutes of a
	// build that otherwise takes three (D89, measured on EPSS's 362,881).
	PutRatings(rs []advisory.Rating) error
	// PutRating stores one authority's CVSS opinion about a CVE, keyed on
	// (CVE, Source) so re-putting the same source replaces rather than
	// duplicates.
	PutRating(r advisory.Rating) error
	// WithdrawRating removes one authority's opinion about a CVE -- the
	// (CVE, Source) key PutRating writes -- and reports whether there was
	// one to remove (D136). Other sources' ratings on the CVE are untouched;
	// a CVE with nothing stored is a no-op, not an error.
	WithdrawRating(cve, source string) (bool, error)
	// PutEnrichment stores one authority's prose about a CVE, keyed on (CVE,
	// Source) exactly like PutRating, for the same replace-not-duplicate
	// reason.
	PutEnrichment(e advisory.Enrichment) error
	SetMeta(m Meta) error
	Close() error
}

type Meta struct {
	Schema    int                   `json:"schema"`
	BuiltAt   time.Time             `json:"built_at"` // when this database was assembled locally
	Providers map[string]Provenance `json:"providers"`
	// AdvisoriesBuiltAt is when the advisories were built, where that is not
	// BuiltAt: a --ratings-only build carries its seed's. Zero otherwise.
	AdvisoriesBuiltAt time.Time `json:"advisories_built_at,omitzero"`
	// Artifact is the published artifact this database was pulled from, or
	// nil for one built locally (D127). Written by `db update` into the
	// unpacked database before it is installed (Bolt.SetArtifact), so the
	// record and the database it names are one file and one rename: a scan
	// can never pair one pull's database with another pull's record, which
	// the former sidecar allowed between its two renames and after an
	// interrupted pull. Not written by SetMeta, which a build calls with a
	// fresh Meta — a built database therefore never carries one, even when
	// its advisories were file-copied from a pulled seed (D66).
	Artifact *ArtifactRecord `json:"artifact,omitempty"`
	// Digests is the sha256 of each data bucket's entries as the build left
	// them, by bucket name (D173, Verify). Empty on a database built before
	// it. Additive Meta JSON, so no schema bump (the D87 precedent).
	Digests map[string]string `json:"digests,omitempty"`
	// Ecosystems is the union of every provider's coverage, sorted (D20).
	//
	// It exists so a lookup that finds nothing can be told apart from a lookup
	// in an ecosystem this database never held. Both return zero advisories,
	// and without this the second reads as a clean scan.
	Ecosystems []string `json:"ecosystems"`
	// Databases is the set of authoring databases (Advisory.Database, D25)
	// among the records actually stored, sorted.
	//
	// Unlike Ecosystems this is read from the stored records themselves, not
	// from provider self-report: a record's Database describes only that one
	// record, so there is no foreign-ecosystem-style over-claim to guard
	// against the way D20 requires for Ecosystems.
	Databases []string `json:"databases"`
	// Ratings is per-authority provenance for CVE ratings (D27): the DataAsOf
	// and fetch Source URL an Annotator self-reports about its own run,
	// written directly by dbcmd.Update from each Annotator's return value,
	// mirroring Providers. Self-report is the only source for these two
	// fields specifically — a stored advisory.Rating records neither when
	// NVD's data was current nor which URL fetched it (D12) — unlike
	// Advisory.Database, which every stored Advisory record carries and
	// Databases below reads directly.
	//
	// Records on an entry here is NOT authoritative and must never be read
	// for "did this authority rate anything" or "how many": an annotator
	// that runs and emits nothing (or fewer than it claims) would otherwise
	// let this map assert a rating count the stored data does not back up —
	// exactly the over-claim D20 refuses to let Ecosystems make, one bucket
	// over. RatingCounts below is the derived, trustworthy answer to that
	// question; consult it, not this, for anything db status states as fact.
	//
	// Deliberately a separate map rather than folded into Providers, even
	// though both hold store.Provenance: Bolt.SetMeta derives Ecosystems by
	// trusting every entry in Providers to describe advisory coverage (D20).
	// An annotator answers a different question — what a CVE is worth, never
	// which package is affected — so mixing it into Providers would make a
	// future annotator's non-empty Provenance.Ecosystems (a bug, but one nothing
	// here should be able to trigger) silently widen Covers(). Keeping the two
	// maps apart makes that impossible by construction rather than by
	// discipline.
	Ratings map[string]Provenance `json:"ratings"`
	// RatingCounts is how many CVEs each authority actually rated, read from
	// the ratings bucket itself (Bolt.SetMeta) — the Databases pattern
	// applied to the ratings bucket instead of the advisories one. A
	// rating's Source is recoverable from its own key
	// ("<CVE>\x00<Source>"), so — unlike Providers/Ecosystems — there is no
	// reason to trust self-report here: this is what db status actually
	// treats as ground truth for which rating sources exist and how many
	// CVEs they rated, never Ratings above.
	RatingCounts map[string]int `json:"ratingCounts"`
	// Enrichment is per-authority provenance for CVE prose (D3): the DataAsOf
	// and fetch Source URL an Enricher self-reports about its own run, written
	// by dbcmd.Update from each Enricher's return value. It is the Ratings
	// pattern one bucket over, and everything Ratings' own doc comment says
	// about self-report applies here verbatim — Records on an entry is NOT
	// authoritative, and EnrichmentCounts below is the derived answer to "did
	// this authority enrich anything, and how much".
	//
	// A source whose run FAILED is here too, with Provenance.Error set and
	// nothing else. That is deliberate and it is the second version of this
	// decision: recording nothing meant a total failure produced no row at
	// all while a PARTIAL failure produced one anyway (its records are in the
	// bucket, so the derived half of the union answers for it) — the same
	// fault rendering as visible or invisible depending on when the feed
	// died. A failure is always visible now, whatever it managed to write
	// first.
	//
	// It is stripped, along with EnrichmentCounts, from any database `db push`
	// publishes (D29): the artifact must not name a source whose records it
	// deliberately does not carry.
	Enrichment map[string]Provenance `json:"enrichment"`
	// EnrichmentCounts is how many CVEs each authority actually enriched, read
	// from the enrichment bucket itself (Bolt.SetMeta) — RatingCounts applied
	// one bucket over, for the same reason: an enrichment's Source is
	// recoverable from its own key ("<CVE>\x00<Source>"), so there is no need
	// to trust a self-report that has already over-claimed once on this
	// branch. This is what `db status` treats as ground truth.
	EnrichmentCounts map[string]int `json:"enrichmentCounts"`
	// EOL is distro end-of-life data from endoflife.date (D87), one row per
	// (DistroID, Release). Meta-carried rather than a schema bump: it needs
	// no bucket, no index and no query path of its own — a scan reads the
	// whole small slice (~200 rows) and looks one up in memory, so it rides
	// the same JSON blob every other Meta field already does. A database
	// built before this field decodes it nil, which is what "no EOL data"
	// means to a scan (see scancmd's own EOL lookup) — never a silent empty
	// answer masquerading as "this release is not EOL".
	//
	// Stored LOSSLESSLY (D13): every field endoflife.date publishes that a
	// scan or `db status` might need, not a pre-computed verdict. In
	// particular isEol itself is deliberately NOT one of these fields — see
	// EOLRelease's own doc comment for why a boolean computed at THEIR
	// generation time cannot ride in a database built once and read for
	// months.
	EOL []EOLRelease `json:"eol"`
	// EOLProvenance is self-reported by the EOLSource exactly as Ratings and
	// Enrichment are by their own sources (D27/D3) — one entry, not a map,
	// because there is exactly one EOL source rather than several competing
	// authorities.
	//
	// A dedicated field rather than riding under Providers["eol"]: an entry
	// there renders in `db status`'s PROVIDER table, which means "this
	// fetched advisory coverage" (D20) — an EOL row has no Ecosystems to
	// report and does not participate in Covers() at all, so folding it in
	// would put a claim of a different kind under a heading that already
	// means something specific. `db status` gives EOL its own line instead
	// (dbcmd.Status).
	//
	// A pointer, not a value: nil is what an old database (built before D87)
	// or a build with EOL_ENABLE=0 decodes to, and that is a DIFFERENT fact
	// from "the source ran and reported a zero-value Provenance" — the same
	// distinction store.Provenance.Error exists to draw for Enrichment,
	// drawn here with the type itself instead of an extra field, since there
	// is only one entry.
	EOLProvenance *Provenance `json:"eol_provenance"`
}

// EOLRelease is one distro release's end-of-life facts from endoflife.date
// (D87), stored losslessly (D13) rather than as a precomputed verdict.
//
// isEol is deliberately NOT a stored field, even though endoflife.date's API
// publishes one. It is computed at THEIR generation time ("is this release
// EOL as of right now") and goes stale the moment it is written into a
// database that then sits on disk for weeks — a scan run today must compare
// TODAY's date against EOLFrom, not answer with a boolean endoflife.date
// computed when `db build` ran. See scancmd's own EOL lookup for where that
// comparison happens.
//
// EOLLabel and EOESLabel are stored per row (rather than once per distro)
// because Meta.EOL is a flat slice with no per-distro grouping struct of its
// own — a few repeated short strings across a release family's rows costs
// nothing against carrying a second, distro-keyed structure just to hold
// two labels. They are what stops an unconditional "EOL implies untrusted"
// misfire: Debian's bookworm is isEol yet IsMaintained under
// "Debian LTS" (EOESLabel), and rendering that fact needs the label text,
// not just a date.
type EOLRelease struct {
	// DistroID is the os-release ID this row applies to ("alpine", "amzn",
	// "rhel", ...), not endoflife.date's own product slug ("alpine-linux",
	// "amazon-linux", "rhel") — the two differ for several products, and a
	// scan looks this up by Target.Distro.ID, never by the upstream slug.
	DistroID string `json:"distro_id"`
	// Release is endoflife.date's release.name field, verbatim — "3.19",
	// "12", "22.04", "9". Never re-derived from VERSION_ID at lookup time;
	// see scancmd's own doc comment on why the ecosystem key's already-
	// truncated suffix is what a lookup parses instead.
	Release string `json:"release"`
	// EOLFrom, EOASFrom and EOESFrom are ISO 8601 date strings ("" when
	// endoflife.date published null for that phase, e.g. no distro publishes
	// EOAS/EOES at all). Kept as the strings endoflife.date sent, not
	// time.Time: a lookup parses the one field it needs (EOLFrom) and the
	// other two are otherwise rendered verbatim in a report line, never
	// compared.
	EOLFrom  string `json:"eol_from"`
	EOASFrom string `json:"eoas_from"`
	EOESFrom string `json:"eoes_from"`
	// IsLTS and IsMaintained are endoflife.date's own booleans, stored as
	// published rather than re-derived — IsMaintained in particular is NOT
	// "not yet past EOLFrom": Debian's LTS phase is a distro maintaining a
	// release past its own security-support EOL, which no date comparison
	// on this row alone can reconstruct.
	IsLTS        bool `json:"is_lts"`
	IsMaintained bool `json:"is_maintained"`
	// EOLLabel and EOESLabel are the product's labels.eol / labels.eoes
	// prose ("Debian Security Support", "Debian LTS") — what a phase is
	// actually CALLED, which is what stops a report line reading as a bare,
	// unexplained "still maintained" (see the type's own doc comment).
	EOLLabel  string `json:"eol_label"`
	EOESLabel string `json:"eoes_label"`
}

// Withdrawal is one advisory its upstream explicitly withdrew (OSV's
// `withdrawn`, D16), as the provider saw it: the record's id, the store keys
// it would have filled, and when the upstream says it was withdrawn (QA
// 2026-12-02 I4).
type Withdrawal struct {
	ID   string    `json:"id"`
	Keys []string  `json:"keys,omitempty"`
	At   time.Time `json:"at"`
	// Kept is set in a FreezeBasis when carry-forward kept the withdrawn
	// advisory as end-of-support cleanup rather than leaving it out
	// (QA 2026-12-04), so a basis listing both says which is which.
	Kept bool `json:"kept,omitempty"`
}

// FreezeBasis is why a key was frozen or retired by carry-forward (D110
// revised by QA I4), so a reader can tell an end-of-support cleanup from a
// retraction and see where the evidence runs out.
type FreezeBasis struct {
	// Reason is the rule that decided, in prose.
	Reason string `json:"reason"`
	// Uncertain is set when the evidence cannot tell the two apart: the
	// provider does not report withdrawals, or a record vanished from a key
	// its provider still serves with no withdrawal to say why.
	Uncertain bool `json:"uncertain,omitempty"`
	// Held is set when the key was carried because its provider's feed was
	// not found at all this build (Provenance.HeldFromSeed, D110 revised
	// 2026-12-28), and not because the upstream stopped serving the key: a
	// state meant to end, which the published artifact names
	// (dbartifact.AnnotationHeld) so an alert can stay open until it does.
	Held bool `json:"held,omitempty"`
	// Withdrawn are the seed's advisories under the key that the upstream
	// explicitly withdrew: left out of the carried data, kept here as the
	// evidence, and carried into the next seeded build's basis.
	Withdrawn []Withdrawal `json:"withdrawn,omitempty"`
	// Vanished are the seed's advisories under the key that left it with no
	// withdrawal to say why: absent from this run although they also affect
	// a key the provider still serves, so read as withdrawn (D16) and not
	// carried. Kept apart from Withdrawn because the two are different
	// evidence -- an explicit retraction against an unexplained absence --
	// and a basis that counted both as withdrawn said more than it knew
	// (QA 2026-12-04, crosscheck 3).
	Vanished []string `json:"vanished,omitempty"`
}

// BuildEpoch is the epoch a distribution's own build record gives a fix its
// advisory feed states with none, or with another (D75 and D97 revised
// 2026-12-28). Low and High are equal when the record settles it, and are the
// two epochs the evidence leaves possible when it does not.
type BuildEpoch struct {
	Low  int `json:"low"`
	High int `json:"high"`
}

// WithdrawnArch is one architecture's withdrawn statements about a package,
// in a feed that writes a record per architecture (D184 revised 2026-12-28).
type WithdrawnArch struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Arch      string `json:"arch"`
	// Vulnerabilities is the aliases and upstream ids of the withdrawn
	// records, upper-cased and sorted: what a record for another
	// architecture shares with them. A record's own id is not here.
	Vulnerabilities []string `json:"vulnerabilities"`
}

type Provenance struct {
	Source string `json:"source"` // the URL actually fetched
	// Withdrawals is this run's explicit upstream withdrawals (QA I4), handed
	// from the provider to carry-forward in memory only: carry-forward keeps
	// a withdrawn advisory out of the data it restores from the seed, and
	// persists the ones it acted on in FrozenBasis / Retired. Not stored --
	// the full list is a few thousand ids the scan never needs.
	Withdrawals []Withdrawal `json:"-"`
	// WithdrawalsReported says the provider reports explicit withdrawals at
	// all (OSV does). Without it, a key that vanished cannot be told from a
	// retracted one, and its freeze is marked uncertain.
	WithdrawalsReported bool `json:"-"`
	// BuildEpochs is the fixes whose epoch this build took from a second
	// record of the same build, by "<package>-<version as the feed wrote
	// it>": why a stored fix differs from the published one, and what the
	// next seeded build falls back on when the record does not answer. An
	// epoch of 0 is a build the record holds without one, as the feed says:
	// kept because the package's other fixes state one, which would be put
	// on this build on a night the record is not there to answer.
	BuildEpochs map[string]BuildEpoch `json:"build_epochs,omitempty"`
	// WithdrawnArches is the withdrawn records of a per-architecture feed
	// whose vulnerability another architecture's record still states. A
	// withdrawn record is not stored (D16); this keeps only that there was
	// one, so the matcher can tell a counterpart the vendor withdrew from
	// one it never wrote, and does not read the record that is left for the
	// architecture it was withdrawn from.
	WithdrawnArches []WithdrawnArch `json:"withdrawn_arches,omitempty"`
	// HeldFromSeed says the provider did not run to the end this build: its
	// feed was not found and its keys are carried from the seed instead
	// (D110 revised 2026-12-28). In memory only, for carry-forward's reason
	// line; what is stored is the freeze itself.
	HeldFromSeed bool `json:"-"`
	// FrozenBasis is why each key in Frozen was frozen (QA I4).
	FrozenBasis map[string]FreezeBasis `json:"frozen_basis,omitempty"`
	// Retired names keys the seed covered whose every advisory the upstream
	// explicitly withdrew: not frozen, no longer covered, and the basis says
	// which withdrawals emptied them (QA I4). A one-record key whose record
	// was withdrawn is a 100% loss by count and is still not an
	// end-of-support cleanup.
	Retired map[string]FreezeBasis `json:"retired,omitempty"`
	// DataAsOf is when the UPSTREAM data was current, which is not the same as
	// BuiltAt (D12). A mirror serving a stale snapshot fetched today has a
	// recent BuiltAt and an old DataAsOf; judging freshness by the former
	// reports quarter-old data as fresh.
	DataAsOf time.Time `json:"data_as_of"`
	Records  int       `json:"records"`
	// Withdrawn is how many of THIS run's rating removals found a stored
	// rating to remove (D136): an annotator said the CVE no longer carries
	// its rating and one was there, so the count went down on the source's
	// word. It is the tolerance `db push` allows a source's count to drop
	// by against the published artifact, which otherwise refuses any drop.
	// Never carried forward from a seed -- it describes one build's
	// removals, and a tolerance that accumulated would excuse losses nobody
	// reported. Zero for advisory providers and for a run that withdrew
	// nothing.
	Withdrawn int `json:"withdrawn,omitempty"`
	// Ecosystems is what this provider actually covers (D20): the keys it
	// fetched, expanded to the release-qualified ones a fetched family
	// contains.
	//
	// The provider reports it because only the provider knows both halves.
	// The store cannot: it sees every ecosystem named in every record, and
	// records deliberately keep entries for ecosystems that were NOT fetched
	// (slice 1's cross-ecosystem fix), so a store-side set silently claims
	// coverage of Maven, NuGet and crates.io on a database that fetched none
	// of them. Nor can a naive caller: db update fetches one archive named
	// "Alpine" whose records carry Alpine:v3.2 through Alpine:v3.24, so the
	// fetch list alone names a key nothing is looked up under and omits the 23
	// that are.
	Ecosystems []string `json:"ecosystems"`
	// Window is what a RATING source actually covered, in its own words
	// ("the whole feed", "modified 2026-07-04..2026-08-03"). Empty for
	// advisory providers, which answer the same question with Ecosystems.
	//
	// It exists because a rating source can be fetched in part (D27's
	// NVD_SINCE_DAYS bounds a sync to CVEs modified recently, since a full
	// NVD pass is about seven hours) and Update rebuilds the database from
	// empty every time. A bounded run's window is therefore the database's
	// ENTIRE coverage from that source, not a delta layered on an earlier
	// pass — so without this, a database holding one day of NVD looks
	// exactly like one holding all of it, and every finding whose CVE fell
	// outside the window silently keeps a lower band (D20).
	//
	// Self-reported, unlike RatingCounts, and that is sound here: the risk
	// D20 guards against is a source claiming MORE coverage than it has,
	// and a declared window only ever claims less. The count beside it is
	// still derived.
	Window string `json:"window,omitempty"`
	// CoversSince is the same fact as Window, in a form a machine can
	// compare: the earliest modification date this source was asked for.
	// Zero means unbounded — the whole feed — and therefore sorts as
	// broader than any date, not narrower.
	//
	// Window stays because it is what a human reads in `db status`. This
	// exists because the publish path has to answer "is the artifact I am
	// about to push narrower than the one already published", and deriving
	// that by parsing "modified 2026-07-05..2026-08-04" would make a
	// coverage guard depend on the wording of a display string.
	CoversSince time.Time `json:"covers_since,omitempty"`
	// CoversSinceKnown separates "unbounded" from "not recorded". Both are
	// a zero CoversSince, and they are opposites: one is the broadest
	// coverage there is, the other is no information at all.
	//
	// Without it the only way to tell them apart is reading Window, and a
	// correctness path that parses a display string is what CoversSince
	// exists to avoid. A database built before this field simply has false
	// here, which is the truthful answer for it.
	CoversSinceKnown bool `json:"covers_since_known,omitempty"`
	// CoversUntil is the other end of the window, and it exists because a
	// backfill asks for an OLDER range than the one already covered (D65).
	// The two ends together are what decide whether a slice EXTENDS the
	// covered range or leaves a hole in it, and a hole is the difference
	// between a database that covers a span and one that merely holds
	// ratings from both sides of it. NVD records the actual request endpoint.
	// Zero on legacy NVD data means "up to when the run happened"; its
	// DataAsOf supplies a migration checkpoint with overlap on the next fetch.
	CoversUntil time.Time `json:"covers_until,omitempty"`
	// CoversUntilKnown separates "ran up to now" from "not recorded", the
	// same distinction CoversSinceKnown draws at the other end.
	CoversUntilKnown bool `json:"covers_until_known,omitempty"`
	// Error is why this source's last run did not finish, empty when it did.
	//
	// Below CoversSince/CoversSinceKnown rather than between them: those two
	// are one fact in two fields, and a reader who meets the second without
	// the first immediately above it has to go looking for what it qualifies.
	//
	// It exists because "ran and produced nothing" and "did not finish" are
	// different facts with different remedies, and every other field renders
	// identically for both: a zero DataAsOf, a zero Records, an empty Source.
	// Without it, `db status` shows a failed enrichment run and a successful
	// but empty one in exactly the same words.
	//
	// Only dbcmd.Update writes it, and only for a source whose failure is not
	// fatal to the build — an Enricher (D3). A failing Provider or Annotator
	// aborts the build outright, so no metadata describing it is ever written
	// at all, which is why this field would have nothing to say for them.
	//
	// A display string, never something to branch on: it is whatever the
	// source's error said, flattened to one line so it cannot break the table
	// it is rendered into.
	Error string `json:"error,omitempty"`
	// Frozen names the ecosystem keys in Ecosystems holding data this
	// provider did NOT emit in the build that wrote this entry, carried
	// forward from the seed instead (D110): either the whole key (the
	// upstream stopped serving it) or entries the upstream dropped from
	// records it still publishes under a past-EOL key. A database must not
	// lose coverage it once had just because the source went quiet -- EOL
	// images still run. The value is when that key's data was last
	// current: the seed's date for that key the first night it went missing
	// -- its KeyAsOf where the seed recorded one, the seed provider's
	// DataAsOf otherwise (dbcmd's keyFreezeDate) -- carried unchanged on
	// every later night rather than refreshed (D12 — a frozen key must not
	// read as fresher than its data).
	//
	// Additive Meta JSON with no schema bump, the D87 EOL precedent: a
	// database built before this field decodes it nil, and nil is the true
	// answer for one — nothing was ever carried before the field existed.
	Frozen map[string]time.Time `json:"frozen,omitempty"`
	// KeyAsOf is DataAsOf per ecosystem key, for a provider that fetches
	// several archives or channels whose dates genuinely differ (D113,
	// revised 2026-11-09): osv's one archive per distro family, Amazon's one
	// repository per release. DataAsOf stays the oldest across them -- the
	// provider is only as fresh as its stalest source -- but that one date
	// attributed to every key misdated two things measured on the 2026-11-09
	// artifact. The scan-time age gate judged Amazon Linux:2023 by the
	// finished AL2 channel's 2025-03-06 and refused every AL2023 image under
	// --db-max-age with the remedy "run `assay db update`", which cannot
	// help; and D110's freeze date for Debian:11, read from osv's DataAsOf,
	// was 2026-08-19 -- the CleanStart archive's stale Last-Modified, not
	// Debian's. A key present here is dated by the archive(s) that declared
	// it, the oldest of them when several did; a key absent here is dated by
	// DataAsOf as before. A key one of whose archives carried no date is
	// left out, so it reads as the provider's (possibly unknown) date rather
	// than as the dated archive's -- the same "unknown, not min(known)" rule
	// DataAsOf itself follows.
	//
	// Additive Meta JSON with no schema bump, Frozen's precedent: nil is the
	// true answer for a database built before the field -- no per-key date
	// was recorded, and every reader falls back to DataAsOf.
	KeyAsOf map[string]time.Time `json:"key_as_of,omitempty"`
	// Closed names the channels inside this provider -- Amazon's AL2 extras
	// topics, today the only ones -- that published nothing for so long they
	// no longer take part in DataAsOf (D113), with each one's newest
	// advisory date. Their advisories are still stored and still matched;
	// only their DATE is left out, because a finished add-on channel would
	// otherwise set the provider's floor (2023-09-25 for the whole artifact,
	// from one topic with a single lifetime advisory) and make every
	// --db-max-age scan that touches the provider fail over a feed that did
	// not die. Listed so `db status` can say what the provider's date leaves
	// out rather than the exclusion being silent.
	//
	// Additive Meta JSON with no schema bump, Frozen's precedent: nil is the
	// true answer for a database built before the field -- nothing was
	// excluded then.
	Closed map[string]time.Time `json:"closed,omitempty"`
	// Renamed maps an ecosystem key this provider used to emit to the key
	// the upstream now publishes the same data under (D115) -- OSV's
	// "Echo:PyPi" -> "Echo:PyPI" first. The provider declares it from a
	// static table in its own code, never from a flag: a rename is a fact
	// about the upstream, written once in the place that knows it, and a
	// flag would make it something an operator types per run.
	//
	// It has effect in exactly two places. The seeded build's carry-forward
	// (D110) does not carry or freeze an old key the seed declared when this
	// map renames it to a key the same provider declares live this run; and
	// the publish guard accepts the old key's absence only when the
	// candidate's advisory-coverage annotation, built from this map, names a
	// successor it holds at least as many records under. A declaration whose
	// successor is not live changes nothing in either.
	//
	// Additive Meta JSON with no schema bump, Frozen's precedent: nil is the
	// true answer for a database built before the field -- nothing had been
	// declared renamed then.
	Renamed map[string]string `json:"renamed,omitempty"`
	// SecDBFiles is, per Alpine secdb file the osv provider read ("v3.25/
	// community"), how many distinct packages it named (D190, revised
	// 2026-12-14). A file served with an empty list is recorded at zero; one
	// that answered 404 is not recorded. It is the baseline the next `db
	// push` holds the same files to (CountFell): a file that stops being
	// served, or names markedly fewer packages, is a lost file and not a
	// quiet night. Packages rather than fix pairs, because secdb trims one
	// large package's history on its own and the pairs fall with it, while
	// the packages named do not. Without it, a 404
	// for a file secdb used to serve read as "not published", the same as a
	// repository a release never had, and v3.25's community file answering
	// 404 took 50 of 192 supplement records out of a build that succeeded.
	//
	// Additive Meta JSON with no schema bump, Frozen's precedent: nil is the
	// true answer for a database built before the field, or with
	// ALPINE_SECDB_ENABLE=0 -- no file was recorded, and nothing is compared.
	SecDBFiles map[string]int `json:"secdb_files,omitempty"`
	// SecDBFixBearing is, per secdb file recorded in SecDBFiles, how many of
	// the packages it named hold at least one CVE fix: a CVE identifier
	// under a version other than "0" that the apk comparer reads (D190,
	// revised 2026-12-16 and 2026-12-28). The
	// package count does not move when a file keeps its packages and loses
	// their fixes -- CVE rows rewritten into other identifiers, versions
	// turned into "0" -- and this does; a trimmed history that leaves each
	// package its newest fix moves neither. 10,293 of the 10,451 packages
	// the 47 files named on 2026-12-14. `db push` holds it as it holds
	// SecDBFiles (CountFell).
	//
	// A field of its own, not a change to SecDBFiles: released binaries and
	// the artifacts already published read that one as file -> int. Additive
	// Meta JSON with no schema bump; nil on a database built before the
	// field, which the push guard reads as nothing to compare.
	SecDBFixBearing map[string]int `json:"secdb_fix_bearing,omitempty"`
	// SecDBRowsLost is, per Alpine key, what became of the rows the seed's
	// secdb supplement held (D190, revised 2026-12-28): present only where
	// some are in no record of this build. It describes one build against
	// its seed, for the `db push` of that build, so like Withdrawn it is
	// never carried into a later one. Additive Meta JSON with no schema bump.
	SecDBRowsLost map[string]SecDBRowsLost `json:"secdb_rows_lost,omitempty"`
	// SecDBPackages is what the secdb files read this run say of each
	// package, handed in memory only to the comparison SecDBRowsLost comes
	// from, which tells by it a fix secdb took back from one a file lost.
	SecDBPackages map[SecDBPackageKey]SecDBPackage `json:"-"`
}

// SecDBPackageKey is one package of one Alpine key.
type SecDBPackageKey struct{ Ecosystem, Name string }

// SecDBPackage is what secdb's files say of one package.
type SecDBPackage struct {
	// Newest is the highest version that reads and names a CVE fix, "" when
	// there is none.
	Newest string
	// NotAffected is the CVEs listed under the version "0".
	NotAffected map[string]bool
}

// SecDBRowsLost counts (package, CVE) rows of one Alpine key.
type SecDBRowsLost struct {
	Held     int    `json:"held"`     // rows the seed's supplement held
	Gone     int    `json:"gone"`     // of those, the ones no record here names
	Packages int    `json:"packages"` // distinct packages among the gone
	First    string `json:"first"`    // one of them, for the message
}

// CountFell reports whether a count that is expected to hold or grow from
// one build to the next fell by more than countTolerance: more than 5% of
// before, rounded up, so a count of any size may lose one. A count that
// falls to zero from anything above it has fallen, whatever before was.
//
// Shared by the two counts it was measured on (2026-12-14). The packages an
// Alpine secdb file names: the 47 files served on 2026-12-14 name 10,451,
// from 304 (v3.25/main) and 523 (v3.25/community) down to v3.3's empty
// community file; in the week from 2026-12-07, v3.25's community file went
// 521 -> 523 and the other three files with a copy from then held, and
// across the 47 files with hours between copies no package left a file.
// Fix pairs, which the record counted first, are not held to this: the
// same week trimmed dotnet11-runtime's history from 11 versions to 1, and
// trimming qt6-qtwebengine, xen or firefox-esr that way takes 6-9% of a
// file's pairs on healthy data. EPSS and KEV rating counts: across the 12
// distinct published artifacts kept locally, 2026-10-29 to 2026-12-14,
// EPSS went 396,966 -> 426,203 and KEV 1,762 -> 1,826 without falling once.
// 5% refuses a feed cut in half, served blank, or answering 404 -- the
// failures it exists for. The one-row floor is what a small file or a small
// fixture needs: KEV losing one entry CISA withdrew is a legitimate shrink
// at any size, and so is a file of a few packages losing one.
func CountFell(before, after int) bool {
	if before <= 0 {
		return false
	}
	if after <= 0 {
		return true
	}
	return before-after > countTolerance(before)
}

// countTolerance is CountFell's allowance for before: ceil(5%).
func countTolerance(before int) int {
	return (before + 19) / 20
}

// DefaultPath returns <user cache>/assay/db/v<schema>/vulnerability.db,
// honouring ASSAY_DB_DIR for CI caching and air-gapped environments.
func DefaultPath() (string, error) {
	if dir := os.Getenv("ASSAY_DB_DIR"); dir != "" {
		return filepath.Join(dir, "vulnerability.db"), nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	// Derived from the constant rather than written out, so the comment above
	// stays true. Hardcoding "v1" here meant a schema bump produced a mismatch
	// error against the old file instead of a clean rebuild into a new
	// directory, which is what D5 actually asks for.
	return filepath.Join(cache, "assay", "db",
		"v"+strconv.Itoa(SchemaVersion), "vulnerability.db"), nil
}
