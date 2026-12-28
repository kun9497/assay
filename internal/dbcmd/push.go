package dbcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
)

// Push publishes the database at dbPath to ref (D28). It is the builder's
// half of the slice: one machine spends the hours, everyone else pulls the
// result in seconds.
//
// The artifact's freshness comes from the database's own recorded
// provenance, never from the clock. Stamping time.Now() here would make
// every re-push of an old database look current, which is the exact
// failure D12 separates DataAsOf from BuiltAt to prevent.
func Push(ctx context.Context, dbPath, ref string, force bool, stdout, stderr io.Writer) int {
	if _, err := os.Stat(dbPath); err != nil {
		fmt.Fprintf(stderr, "error: no database at %s: %v\n", dbPath, err)
		fmt.Fprintln(stderr, "  build one first with `assay db build`")
		return 2
	}
	db, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: open database: %v\n", err)
		return 2
	}
	db.Close()
	// D29: enrichment is built locally and never published.
	//
	// KISA's site is all-rights-reserved with no 공공누리 mark. That does not
	// restrict SCANNING with the data; it restricts REDISTRIBUTING it, and
	// this function redistributes. So `db build` fills the enrichment bucket,
	// the lines below empty it, and `db update` therefore never delivers it —
	// anyone who wants the Korean text runs their own `db build`.
	//
	// REVERSING D29 IS DELETING THE stripEnrichment CALL BELOW (the seam over
	// store.StripEnrichment). Nothing else moves: the compaction that follows
	// it copies whatever is live at that point, so with the strip gone the
	// records simply come across. The data already lives in the same database
	// as everything else precisely so that publishing it, once the licence
	// question resolves, is a deletion rather than a restructure.
	//
	// Packed from a COPY, never from the live database. Stripping in place
	// would take the prose away from the one machine allowed to have it, and
	// would rewrite a file a concurrent scan may be reading.
	staged, cleanup, err := stagedCopy(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: stage database for publishing: %v\n", err)
		return 2
	}
	defer cleanup()
	if err := stripEnrichment(staged); err != nil {
		// Fatal, not a warning. Publishing an artifact whose enrichment could
		// not be removed is the licensing violation this guard exists to
		// prevent, and "we tried" is not a defence.
		fmt.Fprintf(stderr, "error: strip enrichment before publishing: %v\n", err)
		return 2
	}
	// The strip is not the whole of it, and believing it was is how the sixth
	// D29 bypass got this far. The staged copy is byte-identical to the live
	// database, so deleting the bucket only FREES the pages holding KISA's
	// prose — dbartifact.Pack reads the whole file, freed pages and all, and
	// `gunzip | strings` on the published layer recovers the Korean text
	// verbatim. Measured on this tree: 200 records stripped that way left 546
	// occurrences of them in the result.
	//
	// So the file that actually gets packed is built by copying the live data
	// OUT, into a file that never held a record to begin with. The order is
	// load-bearing: compacting before the strip would copy the records across
	// as live data.
	//
	// A second file in the same scratch directory rather than a rewrite of the
	// staged one, because compaction writes into a database it creates.
	packPath := filepath.Join(filepath.Dir(staged), "publishable.db")
	if err := compactInto(packPath, staged); err != nil {
		// Fatal for the same reason the strip's failure is: falling back to
		// the staged copy here would publish exactly the bytes this step
		// exists to leave behind.
		fmt.Fprintf(stderr, "error: compact database for publishing: %v\n", err)
		return 2
	}

	// D173's digests, held against the exact snapshot being published and
	// before anything reaches the registry. A candidate that `db verify`
	// refuses replaced the tag, was signed, and was installed by every
	// client's `db update`, turning a High into a pass (QA 2026-12-02 G1).
	// Not waived by --force: --force accepts a narrower artifact on the
	// operator's word, and no word makes a damaged one what its build
	// recorded.
	if !contentVerifies(packPath, "the candidate", stderr) {
		fmt.Fprintln(stderr, "  refusing to publish it; rebuild it with `assay db build`")
		return 2
	}

	// Read metadata and counts from the exact snapshot being published.
	incoming, err := artifactMetaFromDB(packPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: read staged database metadata: %v\n", err)
		return 2
	}
	img, err := dbartifact.Pack(packPath, incoming)
	if err != nil {
		fmt.Fprintf(stderr, "error: pack database: %v\n", err)
		return 2
	}

	target, err := source.ParseReference(ref)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	auth, err := RegistryAuth(target)
	if err != nil {
		fmt.Fprintf(stderr, "error: push: %v\n", err)
		return 2
	}
	// Checked before writing, against the manifest only -- remote.Image is
	// lazy, so this costs one request rather than the published database.
	//
	// The failure it prevents is real and was going to happen: the daily
	// workflow seeds from this same tag and pushes back to it, so a full
	// build published while a delta run is in flight gets overwritten
	// minutes later by an artifact seeded from the OLD one. Seven hours of
	// coverage disappears, nothing errors, and db status keeps reporting
	// the narrower window truthfully -- it says what the artifact holds,
	// not that it used to hold more.
	if code := refuseCoverageRegression(ctx, auth, target, incoming, force, stderr); code != 0 {
		return code
	}
	fmt.Fprintf(stderr, "pushing to %s…\n", target)
	if err := remote.Write(target, img, auth.Options(ctx, remote.DefaultTransport)...); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", pushError(auth, target, err, stderr))
		return 2
	}
	auth.Say(stderr)
	digest, err := img.Digest()
	if err != nil {
		fmt.Fprintf(stderr, "error: read digest: %v\n", err)
		return 2
	}
	// The digest goes to stdout because it is the result -- a caller
	// pinning this build in a manifest wants to capture it, and stream
	// discipline says a capturable result is not a diagnostic.
	fmt.Fprintf(stdout, "%s@%s\n", target.Context().Name(), digest)
	return 0
}

// pushError words a failed push. A refusal names the push itself
// (source.AuthError); anything else is said to be one.
func pushError(auth *source.RegistryAuth, target name.Reference, err error, stderr io.Writer) error {
	err = auth.Fail(stderr, "push", target.String(), err)
	var refused *source.AuthError
	if errors.As(err, &refused) {
		return err
	}
	return fmt.Errorf("push: %w", err)
}

// stripEnrichment is store.StripEnrichment, and the seam Push calls it
// through, so a test can force the failure branch below.
//
// It is a package variable for the same reason renameFn is one: the failure
// cannot be provoked with a fixture. The path handed to it was created by
// stagedCopy moments earlier, so making bbolt refuse to open it means racing
// the copy or corrupting a file mid-function. And this is an error path whose
// mis-handling is a licensing violation rather than a wrong number — a
// `return 2` downgraded to a warning publishes the unstripped copy — so
// leaving it unreachable by any test was not an option.
var stripEnrichment = store.StripEnrichment

// compactInto is store.CompactInto, and a seam for the same reason
// stripEnrichment is one: its failure cannot be provoked with a fixture (both
// paths it touches were created by this function moments earlier), and
// mis-handling it is the same licensing violation — a `return 2` downgraded
// to a warning would pack the staged copy, whose freed pages still hold every
// record the strip just "removed".
var compactInto = store.CompactInto

// stagedCopy copies the database to a scratch file the caller may modify
// freely, and returns the copy's path with a cleanup that removes the whole
// scratch directory.
//
// It exists so the D29 strip has somewhere to happen that is not the live
// database. A scratch DIRECTORY rather than a sibling temp file, matching how
// `db build --seed` stages its pull: the copy is not a database anyone should
// discover, it must not collide with the "<db>.tmp" name Update and Pull both
// use for a half-installed one, and the directory is also where the
// compaction writes the file that is actually packed.
//
// Streamed rather than read whole: dbartifact.Pack already holds the file and
// its gzip in memory, and the database (about 4 GiB on 2026-12-16, 244 MB
// when this was written) does not need a third copy of itself alongside
// them.
func stagedCopy(dbPath string) (path string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "assay-push-")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { os.RemoveAll(dir) }
	src, err := os.Open(dbPath)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	defer src.Close()
	path = filepath.Join(dir, "vulnerability.db")
	dst, err := os.Create(path)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		cleanup()
		return "", nil, err
	}
	// Closed explicitly, not deferred: the copy is opened again immediately
	// (by StripEnrichment, which takes bbolt's exclusive lock), and on Windows
	// that fails outright while this handle is still open.
	if err := dst.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

// oldestDataAsOf is "the oldest upstream wins" (D12), the same rule the NVD
// provider applies across its own pages: an artifact is only as fresh as its
// stalest component. Taking the newest would let one recently-synced
// provider vouch for a database whose other half is months old.
//
// Both provenance buckets are consulted, not just Providers: Ratings is
// where NVD's own DataAsOf lives, and --seed carries Ratings forward without
// touching Providers (D-seed rebuilds every advisory but layers ratings from
// the seed). A build on 2026-11-01 seeded from an August database and run
// without NVD_ENABLE has fresh Providers and three-month-old Ratings; taking
// only the former would publish DataAsOf = 2026-11-01 while every CVE first
// rated in September silently reads as unknown and stops tripping
// --fail-on. Folding Ratings into the same minimum is what this function's
// own "an artifact is only as fresh as its stalest component" already
// promises — it just was not keeping that promise for half of Meta.
//
// Meta.Enrichment is deliberately NOT consulted, and that is not the same
// oversight in a third place. Freshness describes what the artifact CARRIES,
// and the artifact carries no enrichment at all (D29 — it is stripped just
// below). A stale KISA fetch dragging the published DataAsOf backwards would
// make every puller believe the advisories they did receive are older than
// they are, on the strength of data they did not.
// It also reports WHICH source set the floor (the 2026-08-27 investigation:
// "2023-09-25" was six dead AL2 extras topics inside amazon's own fold, and
// without attribution the line read as "the whole database is three years
// stale"). Iteration is over SORTED keys so a tie between two sources
// resolves to the lexicographically first name every build, not to whichever
// map key Go happened to walk first — a nondeterministic annotation would
// make byte-identical builds publish differing manifests.
func oldestDataAsOf(m store.Meta) (time.Time, string) {
	var oldest time.Time
	var source string
	consider := func(name string, p store.Provenance) {
		if p.DataAsOf.IsZero() {
			return
		}
		if oldest.IsZero() || p.DataAsOf.Before(oldest) {
			oldest = p.DataAsOf
			source = name
		}
	}
	for _, name := range sortedKeys(m.Providers) {
		consider(name, m.Providers[name])
	}
	for _, name := range sortedKeys(m.Ratings) {
		consider(name, m.Ratings[name])
	}
	return oldest, source
}

// sortedKeys is the deterministic-iteration helper oldestDataAsOf needs;
// generic because Providers and Ratings share value type but not identity.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// narrowestRatingBound is the latest bound across rating sources, which is
// the one that limits the artifact. Zero means no rating source was bounded
// -- the whole feed -- and that is broader than any date, so it wins only
// if every source is unbounded.
func ratingBound(m store.Meta) time.Time {
	var narrowest time.Time
	for _, p := range m.Ratings {
		if p.CoversSince.IsZero() {
			continue
		}
		if narrowest.IsZero() || p.CoversSince.After(narrowest) {
			narrowest = p.CoversSince
		}
	}
	return narrowest
}

// totalRatings counts what the database actually holds, from the derived
// counts rather than any self-report (D20).
func totalRatings(m store.Meta) int {
	n := 0
	for _, c := range m.RatingCounts {
		n += c
	}
	return n
}

// refuseCoverageRegression stops a push that would publish less than what is
// already published. Returns 0 to proceed, 2 to stop.
//
// A typed 404 on the target tag -- MANIFEST_UNKNOWN or NAME_UNKNOWN, see
// missingArtifact -- is not by itself a free pass. It says only that this tag
// holds nothing yet (the first push, or the first push after a schema bump),
// so the previous schema's tag is tried; if that one resolves, ITS image is
// the baseline, and every check below runs against it and can still refuse
// the push. Only when there is no comparison target at all -- no predecessor
// ref to derive, or the predecessor answers with a typed 404 too -- does this
// return 0 with the "no published artifact to compare against" note.
//
// The other absence that is not a regression is a published artifact
// predating the advisory-coverage and rating-count annotations. Its layer is
// unpacked once, so even that comparison runs against real bytes rather than
// being skipped over a missing field.
//
// Two different failures exit 2, and they are not the same thing. A check
// that could not be PERFORMED goes through coverageCheckFailed: an
// unreachable registry, an auth or server error, any lookup failure that is
// not a typed 404, a baseline that cannot be unpacked. (An annotation that
// does not read is NOT one of these since 2026-12-17: the comparison runs
// against the layer.) A check that WAS performed and failed -- a detected
// advisory or rating-count regression, or a narrowed rating window -- is
// refused instead by the block at the end of this function, which names the
// artifact compared against and every drop it found. Both honour --force, so
// both exit 2 unless --force was given explicitly. The guard used to proceed on any lookup
// error, which made a registry outage indistinguishable from a first publish
// and let a push through with no check at all.
func refuseCoverageRegression(ctx context.Context, auth *source.RegistryAuth, target name.Reference, incoming dbartifact.Meta, force bool, stderr io.Writer) int {
	opts := auth.Options(ctx, remote.DefaultTransport)
	words := func(err error) error { return auth.Fail(stderr, "pull", target.String(), err) }
	published, err := remote.Image(target, opts...)
	compared := target.String()
	// sameTag is false only when the baseline is the previous schema's tag
	// (D60): its build time orders nothing about this tag's history.
	sameTag := true
	if err != nil {
		if !missingArtifact(err) {
			return coverageCheckFailed(words(err), force, stderr)
		}
		// D60. A schema bump moves the tag, so the FIRST push to :vN has
		// nothing at its own tag to compare against — and every check below
		// is skipped at exactly the moment a bootstrap is most likely to be
		// wrong. That is not hypothetical: the v8 bootstrap was built by
		// hand without NVD_ENABLE and published 0 ratings where :v7 held
		// 355,030, and because :v8 did not exist yet nothing objected.
		//
		// So the previous schema's tag is tried. It holds the same corpus
		// one shape earlier, which is exactly the baseline a bootstrap
		// should not fall below.
		prev, perr := previousSchemaRef(target)
		if perr != nil {
			fmt.Fprintf(stderr, "no published artifact to compare against (%v); publishing\n", words(err))
			return 0
		}
		published, err = remote.Image(prev, opts...)
		if err != nil {
			if !missingArtifact(err) {
				return coverageCheckFailed(words(err), force, stderr)
			}
			fmt.Fprintf(stderr, "no published artifact to compare against (%v); publishing\n", words(err))
			return 0
		}
		compared = prev.String()
		sameTag = false
		fmt.Fprintf(stderr, "%s does not exist yet; comparing against %s, the previous schema\n",
			target, prev)
	}
	cur, err := dbartifact.MetaOf(published)
	switch {
	case err != nil:
		// An annotation that does not read is not a comparison that cannot be
		// made: the layer under the manifest holds everything the annotations
		// were written from. Treated as unperformable, this was refused with
		// no remedy, and under --force it published past every check below
		// with one line naming none of them (review of main 19a5dacb,
		// 2026-12-16: a secdb file's loss went out that way).
		baseline, berr := baselineFromLayer(published)
		if berr != nil {
			return coverageCheckFailed(fmt.Errorf("%v; and its layer gives no baseline either: %w", words(err), words(berr)), force, stderr)
		}
		fmt.Fprintf(stderr, "%s: %v; comparing against a baseline unpacked from its layer (%s)\n",
			compared, words(err), baselineSummary(baseline))
		cur = baseline
		// The layer records a time whether or not the manifest states one,
		// and advisoriesBuiltBefore compares only a stated one.
		if !statesAdvisoriesTime(published) {
			cur.AdvisoriesBuiltAt = time.Time{}
		}
	case cur.Advisories == nil || cur.RatingCounts == nil || cur.UbuntuFixStates == nil || cur.RatingsUntil == nil || cur.EOLReleases == nil:
		// Existing schema tags predate these annotations. Read their bytes
		// once so the first upgraded publisher has a real baseline too.
		baseline, err := baselineFromLayer(published)
		if err != nil {
			return coverageCheckFailed(words(err), force, stderr)
		}
		// Said out loud: this is the one branch a post-merge job log could
		// not otherwise prove ran, and the first publish after the
		// annotations landed is exactly when a reader wants to know the
		// baseline came from real bytes rather than a missing field.
		fmt.Fprintf(stderr, "%s lacks a coverage annotation; comparing against a baseline unpacked from its layer (%s)\n",
			compared, baselineSummary(baseline))
		if cur.Advisories == nil {
			cur.Advisories = baseline.Advisories
		}
		if cur.RatingCounts == nil {
			cur.RatingCounts = baseline.RatingCounts
		}
		if cur.UbuntuFixStates == nil {
			cur.UbuntuFixStates = baseline.UbuntuFixStates
		}
		if cur.RatingsUntil == nil {
			cur.RatingsUntil = baseline.RatingsUntil
		}
		if cur.EOLReleases == nil {
			cur.EOLReleases = baseline.EOLReleases
		}
	}

	// Every check that fails is named, not the first: --force overrides what
	// the operator read, and a refusal that stopped at one check let a forced
	// push go past the others unseen.
	var whys []string
	if sameTag {
		whys = appendIf(whys, builtBefore(cur, incoming))
		whys = appendIf(whys, advisoriesBuiltBefore(cur, incoming))
	}
	whys = appendIf(whys, advisoryRegression(cur.Advisories, incoming.Advisories))
	// Fewer, not merely none. The first version only refused zero, and
	// that hole was found by walking into it: a 2,903-rating artifact
	// replaced a 23,433-rating one on the live registry, during the very
	// run that was demonstrating this guard. Zero is the loudest case,
	// not the only one.
	//
	// A drop is not ambiguous in normal operation. A seeded build
	// carries the published NVD ratings forward and adds to them, so
	// that count only ever grows; a smaller number means the seed was
	// not used, or covered less. Both are exactly what this refuses.
	// The EPSS and KEV snapshots are the one exception
	// ratingCountRegression makes (perishableRatingSources): they are
	// re-fetched whole every build and may legitimately shrink, but a
	// source that vanishes altogether is still refused.
	whys = appendIf(whys, ratingCountRegression(cur, incoming))
	whys = appendIf(whys, ubuntuFixStateRegression(cur, incoming))
	whys = appendIf(whys, eolReleaseRegression(cur, incoming))
	whys = appendIf(whys, secdbFileRegression(cur, incoming))
	whys = appendIf(whys, secdbFixRegression(cur, incoming))
	whys = appendIf(whys, secdbRowsRegression(incoming))
	whys = appendIf(whys, ratingsUntilRegression(cur, incoming))
	whys = appendIf(whys, ratingsSinceRegression(cur, incoming))
	if len(whys) == 0 {
		return 0
	}

	if force {
		if len(whys) == 1 {
			fmt.Fprintf(stderr, "warning: %s; publishing anyway because --force was given\n", whys[0])
			return 0
		}
		for _, why := range whys {
			fmt.Fprintf(stderr, "warning: %s\n", why)
		}
		fmt.Fprintf(stderr, "warning: publishing anyway because --force was given (%d checks against %s overridden)\n", len(whys), compared)
		return 0
	}
	fmt.Fprintf(stderr, "error: this would narrow published coverage against %s: %s\n",
		compared, whys[0])
	for _, why := range whys[1:] {
		fmt.Fprintf(stderr, "  and: %s\n", why)
	}
	fmt.Fprintln(stderr, "  a narrower artifact becomes the seed every later build layers onto,")
	fmt.Fprintln(stderr, "  so what it drops is not recovered by the next run")
	fmt.Fprintln(stderr, "  pass --force if you mean to replace it; it overrides every check named above")
	return 2
}

func appendIf(whys []string, why string) []string {
	if why == "" {
		return whys
	}
	return append(whys, why)
}

// baselineFromLayer is the published artifact's metadata read from the
// database in its layer, not from its manifest.
func baselineFromLayer(published v1.Image) (dbartifact.Meta, error) {
	dir, err := os.MkdirTemp("", "assay-coverage-")
	if err != nil {
		return dbartifact.Meta{}, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "baseline.db")
	if err := dbartifact.Unpack(published, path); err != nil {
		return dbartifact.Meta{}, err
	}
	return artifactMetaFromDB(path)
}

func baselineSummary(m dbartifact.Meta) string {
	total := 0
	if m.Advisories != nil {
		total = m.Advisories.Total
	}
	return fmt.Sprintf("%d advisories, %d rating source(s), %d Ubuntu key(s) with fix states, %d rating window end(s), %d end-of-life release(s), %d Alpine secdb file(s)",
		total, len(m.RatingCounts), len(m.UbuntuFixStates), len(m.RatingsUntil), len(m.EOLReleases), len(m.SecDBFiles))
}

// ratingsSinceRegression refuses a candidate whose rating window opens later
// than the published one's.
func ratingsSinceRegression(cur, incoming dbartifact.Meta) string {
	switch {
	case cur.RatingCount == 0:
		// A published artifact with NO ratings has no coverage window to
		// narrow, whatever its RatingsSince says. Zero means "no lower
		// bound", which reads as whole-feed coverage — and a build that never
		// ran the NVD provider records exactly that while covering nothing at
		// all. This is the same ambiguity RatingsSinceKnown was added for, one
		// field over, and it was found the same way: by walking into it. The
		// v8 artifact was bootstrapped by hand from a build without
		// NVD_ENABLE, and every nightly publish after it was refused for
		// narrowing a window the seed did not have.
		//
		// The rating-count check still applies and is the one that matters
		// here: an incoming artifact cannot hold FEWER than zero, so nothing
		// is being let through that the count would have caught.
		return ""
	case !cur.RatingsSinceKnown || !incoming.RatingsSinceKnown:
		// One side does not record its coverage, so the dates cannot be
		// compared. The rating-count check still applies.
		return ""
	case cur.RatingsSince.IsZero() && !incoming.RatingsSince.IsZero():
		return fmt.Sprintf("the published artifact covers the whole feed and this one starts at %s",
			incoming.RatingsSince.UTC().Format("2006-01-02"))
	// Truncated to the second before comparing, because that is the precision
	// the published annotation carries: dbartifact writes it with time.RFC3339,
	// which has no fractional part, while the local metadata keeps the
	// nanoseconds time.Now() produced. Comparing the two directly makes an
	// artifact with IDENTICAL coverage look later by a fraction of a second,
	// every time — which blocked the 2026-08-13 re-run with a message that
	// contradicted itself: "covers from 2026-08-09 and this one only from
	// 2026-08-09".
	//
	// It stayed hidden until then because the guard short-circuits when either
	// side has no bound, and the artifact it compares against had none until
	// the previous day's push wrote one. Every incremental publish after that
	// would have been refused.
	case !cur.RatingsSince.IsZero() && incoming.RatingsSince.Truncate(time.Second).After(cur.RatingsSince):
		return fmt.Sprintf("the published artifact covers from %s and this one only from %s",
			cur.RatingsSince.UTC().Format("2006-01-02"), incoming.RatingsSince.UTC().Format("2006-01-02"))
	}
	return ""
}

// builtBefore refuses a candidate built before the artifact the tag holds
// (QA 2026-12-02 E7). A tag is followed forward (D169), so a client that
// already has the newer database refuses the older one -- but a first
// install takes it, and the tag now serves it to everyone: the two clients
// disagree, and the newer data is gone from the tag. A republish of the same
// build is not older, and --force is the deliberate rollback. A side that
// records no build time orders nothing, as D169 has it on the pull.
//
// A published side with no build time needs no test of its own: nothing is
// before the zero time. Not truncated to the second, unlike the
// RatingsSince comparison above: that one asks whether the candidate is
// LATER, which the annotation's lost fraction makes every republish look.
// Here the question is EARLIER, and cur.BuiltAt always comes from the
// annotation, which only rounds the published side down -- so truncating
// would change nothing here (a mutation adding it survives as an
// equivalent), and ratingsUntilRegression, whose published side can come
// from an unpacked layer with its nanoseconds, shares the rule.
func builtBefore(cur, incoming dbartifact.Meta) string {
	if incoming.BuiltAt.IsZero() || !incoming.BuiltAt.Before(cur.BuiltAt) {
		return ""
	}
	return fmt.Sprintf("the published artifact was built %s and this one %s, earlier; a first install would take the older database while every client holding the newer one refuses it",
		cur.BuiltAt.UTC().Format(time.RFC3339), incoming.BuiltAt.UTC().Format(time.RFC3339))
}

// advisoriesBuiltBefore refuses a candidate whose advisories were built
// before the published artifact's (review of c68ec056). builtBefore cannot
// see it: a --ratings-only build is new by BuiltAt and holds its seed's
// advisories, so one seeded from an old database replaced the tag's with
// ones ten days older, and every client took it as an update.
//
// Compared only where both state a time. An artifact published before the
// annotation states none, and is held to builtBefore alone. Equal times
// pass, which is every backfill slice: it is seeded from the tag it is
// pushed to. Not truncated, for builtBefore's reason -- the annotation only
// rounds the published side down.
func advisoriesBuiltBefore(cur, incoming dbartifact.Meta) string {
	if incoming.AdvisoriesBuiltAt.IsZero() || !incoming.AdvisoriesBuiltAt.Before(cur.AdvisoriesBuiltAt) {
		return ""
	}
	return fmt.Sprintf("the published artifact's advisories were built %s and this one's %s, earlier; a --ratings-only build carries its seed's advisories, so seed it from the published artifact",
		cur.AdvisoriesBuiltAt.UTC().Format(time.RFC3339), incoming.AdvisoriesBuiltAt.UTC().Format(time.RFC3339))
}

// statesAdvisoriesTime reports whether the manifest carries the annotation
// advisoriesBuiltBefore compares.
func statesAdvisoriesTime(img v1.Image) bool {
	mf, err := img.Manifest()
	if err != nil {
		return false
	}
	_, ok := mf.Annotations[dbartifact.AnnotationAdvisoriesBuiltAt]
	return ok
}

// eolReleaseRegression refuses a candidate whose end-of-life catalog lacks a
// release the published one holds a row for (QA 2026-12-02 G4). The scan
// reads a missing row as "EOL unknown", a warning, so a policy that failed on
// an ended release passes once the row is gone -- whether one release went
// missing or the whole catalog did. A release added, or a row whose dates
// moved, is not a loss. Removing a release on purpose is --force, whose
// warning names what was removed.
func eolReleaseRegression(cur, incoming dbartifact.Meta) string {
	var lost []string
	for _, key := range cur.EOLReleases {
		if !slices.Contains(incoming.EOLReleases, key) {
			lost = append(lost, key)
		}
	}
	if len(lost) == 0 {
		return ""
	}
	if len(incoming.EOLReleases) == 0 {
		return fmt.Sprintf("the published artifact holds end-of-life rows for %d release(s) and this one holds none (built with EOL_ENABLE=0?): %s",
			len(cur.EOLReleases), strings.Join(lost, ", "))
	}
	return fmt.Sprintf("the published artifact holds end-of-life rows this one lacks: %s", strings.Join(lost, ", "))
}

// secdbFileRegression refuses a candidate that lost an Alpine secdb file the
// published artifact's build read (D190, revised 2026-12-14): one the
// candidate's build did not read at all -- a 404, or ALPINE_SECDB_ENABLE=0 --
// or one that names fewer packages by more than store.CountFell allows. The
// supplement is a few hundred records beside an Alpine key's ten thousand
// (Alpine:v3.25: 198 of 10,049 on the 2026-12-14 artifact), so losing all of
// it is inside advisoryRegression's 20% and passed every other guard; the
// per-file record is what moves when it goes. The build does not compare
// its files with its seed's: a build that failed there would leave the
// operator ALPINE_SECDB_ENABLE=0, every supplement record gone for a night,
// as the only remedy, where this refusal has `--force` for an upstream
// change that is real (D157's division: the build fails on what it cannot
// read, the push refuses a loss). A
// published artifact without the record (nil) has nothing to compare. A
// file the candidate read and the published one did not is not a loss.
//
// Packages, not fix pairs, are counted: secdb trims the history of one
// large package on its own (dotnet11-runtime, 11 versions to 1, in the week
// to 2026-12-14), and trimming qt6-qtwebengine, xen or firefox-esr that way
// takes 6-9% of a file's pairs, past the tolerance on healthy data; the
// packages a file names do not move on a trim and fall to none on every
// loss this exists for.
//
// A key the candidate carries frozen (D110) is not excused. A key frozen at
// entry level is still served and its secdb files still asked for, so an
// exemption by key let a lost file through; a release the archive stops
// covering is refused here once, until --force publishes it without that
// release's files.
// A published manifest without the annotation is not unpacked for it, as the
// others are: every database that holds the record was pushed by a binary
// that writes the annotation, so a layer under a manifest without it holds
// no record either.
func secdbFileRegression(cur, incoming dbartifact.Meta) string {
	var lost []string
	for _, file := range sortedKeys(cur.SecDBFiles) {
		before := cur.SecDBFiles[file]
		after, ok := incoming.SecDBFiles[file]
		switch {
		case !ok:
			lost = append(lost, fmt.Sprintf("%s %d -> not read", file, before))
		case store.CountFell(before, after):
			lost = append(lost, fmt.Sprintf("%s %d -> %d", file, before, after))
		}
	}
	if len(lost) == 0 {
		return ""
	}
	return fmt.Sprintf("Alpine secdb files the published artifact's build read name fewer packages here, beyond a 5%% tolerance, "+
		"or were not read (ALPINE_SECDB_ENABLE=0, or a file secdb stopped serving): %s", strings.Join(lost, ", "))
}

// secdbFixRegression refuses a candidate whose secdb files name markedly
// fewer packages that hold a CVE fix than the published artifact's build
// recorded for the same files (D190, revised 2026-12-16), beyond
// store.CountFell's tolerance. secdbFileRegression holds the packages a
// file names, and a file that keeps naming them while its CVE rows are
// rewritten into other identifiers, or its fixed versions turned into "0",
// passed it with the supplement gone. Measured on the 47 files of
// 2026-12-14: 10,293 of 10,451 packages hold a CVE fix; over the week from
// 2026-12-07 the count did not fall on any file with a copy from then
// (v3.25/community 509 -> 512), and a simulated trim of a file's one or
// three longest histories, the shape of secdb's own trims, moved it 0-0.39%.
//
// Compared only where both sides have a record: a published artifact
// without one (every artifact before this record, today's included) has
// nothing to compare, and the package-count guard runs as before. A file
// the candidate did not read is secdbFileRegression's to refuse, and it is
// passed over here so it is not reported twice (the switch above reaches
// this only when that guard passed, so the skip changes no verdict today).
// A file the candidate read and did not count -- a database built by a
// binary before the record -- is refused: the fix it would hold is unknown.
func secdbFixRegression(cur, incoming dbartifact.Meta) string {
	var fell []string
	for _, file := range sortedKeys(cur.SecDBFixBearing) {
		if _, read := incoming.SecDBFiles[file]; !read {
			continue
		}
		before := cur.SecDBFixBearing[file]
		after, ok := incoming.SecDBFixBearing[file]
		switch {
		case !ok:
			fell = append(fell, fmt.Sprintf("%s %d -> not counted", file, before))
		case store.CountFell(before, after):
			fell = append(fell, fmt.Sprintf("%s %d -> %d", file, before, after))
		}
	}
	if len(fell) == 0 {
		return ""
	}
	return fmt.Sprintf("Alpine secdb files the published artifact's build read name fewer packages that name a CVE fix here, "+
		"beyond a 5%% tolerance, while still naming their packages (CVE rows rewritten into other identifiers, or fixed versions "+
		"turned into \"0\" or into something that is no version): %s; --force publishes it if secdb's change is real (a build with ALPINE_SECDB_ENABLE=0 is no way "+
		"past this: its files are refused as not read)", strings.Join(fell, ", "))
}

// ratingsUntilRegression refuses a candidate whose rating window, for any
// source the published artifact recorded an end for, stops earlier than the
// published one did (QA 2026-12-02 B8). RatingsSince guards the start; a
// window that kept its start and lost its last ten days passed it, and the
// ratings those days carried left the tag. A source whose end the candidate
// does not record is not compared: the count check covers losing it, and an
// end not recorded is not a narrower one. Compared untruncated, for
// builtBefore's reason.
func ratingsUntilRegression(cur, incoming dbartifact.Meta) string {
	var lost []string
	for _, name := range sortedKeys(cur.RatingsUntil) {
		before := cur.RatingsUntil[name]
		after, ok := incoming.RatingsUntil[name]
		if !ok || !after.Before(before) {
			continue
		}
		lost = append(lost, fmt.Sprintf("the published artifact's %s ratings run to %s and this one's only to %s",
			name, before.UTC().Format("2006-01-02"), after.UTC().Format("2006-01-02")))
	}
	return joinLosses(lost)
}

func missingArtifact(err error) bool {
	var e *transport.Error
	if !errors.As(err, &e) || e.StatusCode != http.StatusNotFound || len(e.Errors) == 0 {
		return false
	}
	for _, d := range e.Errors {
		if string(d.Code) != "MANIFEST_UNKNOWN" && string(d.Code) != "NAME_UNKNOWN" {
			return false
		}
	}
	return true
}

func coverageCheckFailed(err error, force bool, stderr io.Writer) int {
	if force {
		// Said in as many words: nothing was compared, so --force is not
		// overriding a refusal the operator read but every one there might
		// have been.
		fmt.Fprintf(stderr, "warning: cannot verify published coverage: %v; publishing because --force was given, with NO comparison against the published artifact made\n", err)
		return 0
	}
	fmt.Fprintf(stderr, "error: push: cannot verify published coverage: %v\n", err)
	return 2
}

func artifactMetaFromDB(path string) (dbartifact.Meta, error) {
	db, err := store.OpenSeedRatings(path)
	if err != nil {
		return dbartifact.Meta{}, err
	}
	defer db.Close()
	m, err := db.Meta()
	if err != nil {
		return dbartifact.Meta{}, err
	}
	total, counts, err := db.AdvisoryCounts()
	if err != nil {
		return dbartifact.Meta{}, err
	}
	// Stored records may mention ecosystems not fetched by this build (D20).
	coveredCounts := make(map[string]int, len(m.Ecosystems))
	for _, eco := range m.Ecosystems {
		coveredCounts[eco] = counts[eco]
	}
	ratingCounts := make(map[string]int, len(m.RatingCounts))
	for name := range m.Ratings {
		ratingCounts[name] = 0
	}
	for name, n := range m.RatingCounts {
		ratingCounts[name] = n
	}
	// D136: what this build removed on each source's word, the only drop
	// the guard below will excuse.
	var withdrawals map[string]int
	for name, p := range m.Ratings {
		if p.Withdrawn > 0 {
			if withdrawals == nil {
				withdrawals = map[string]int{}
			}
			withdrawals[name] = p.Withdrawn
		}
	}
	var secdbFiles, secdbFixBearing map[string]int
	secdbRowsLost := map[string]dbartifact.SecDBRowsLost{}
	for _, name := range sortedKeys(m.Providers) {
		for file, n := range m.Providers[name].SecDBFiles {
			if secdbFiles == nil {
				secdbFiles = map[string]int{}
			}
			secdbFiles[file] = n
		}
		for file, n := range m.Providers[name].SecDBFixBearing {
			if secdbFixBearing == nil {
				secdbFixBearing = map[string]int{}
			}
			secdbFixBearing[file] = n
		}
		for key, l := range m.Providers[name].SecDBRowsLost {
			secdbRowsLost[key] = dbartifact.SecDBRowsLost(l)
		}
	}
	held := map[string]time.Time{}
	for _, p := range m.Providers {
		for key, b := range p.FrozenBasis {
			if b.Held {
				held[key] = p.Frozen[key]
			}
		}
	}
	renamed, err := renamedKeys(m.Providers)
	if err != nil {
		return dbartifact.Meta{}, err
	}
	asOf, source := oldestDataAsOf(m)
	advisoriesBuiltAt := m.AdvisoriesBuiltAt
	if advisoriesBuiltAt.IsZero() {
		advisoriesBuiltAt = m.BuiltAt
	}
	fixStates, err := ubuntuFixStates(db, m.Ecosystems)
	if err != nil {
		return dbartifact.Meta{}, err
	}
	return dbartifact.Meta{
		SchemaVersion: m.Schema, BuiltAt: m.BuiltAt, AdvisoriesBuiltAt: advisoriesBuiltAt, DataAsOf: asOf, DataAsOfSource: source,
		RatingsSince: ratingBound(m), RatingsSinceKnown: ratingBoundKnown(m), RatingCount: totalRatings(m), RatingCounts: ratingCounts,
		RatingWithdrawals: withdrawals,
		Advisories:        &dbartifact.AdvisoryCoverage{Total: total, Counts: coveredCounts, Ecosystems: m.Ecosystems, Providers: sortedKeys(m.Providers), Renamed: renamed},
		UbuntuFixStates:   fixStates,
		RatingsUntil:      ratingsUntil(m),
		EOLReleases:       eolReleases(m.EOL),
		SecDBFiles:        secdbFiles,
		SecDBFixBearing:   secdbFixBearing,
		SecDBRowsLost:     secdbRowsLost,
		Held:              held,
	}, nil
}

// ratingsUntil is, per rating source whose window records an end, that end
// (B8). A source with CoversUntilKnown false recorded none, and one with a
// zero end ran to the moment of its build; neither has anything to compare.
func ratingsUntil(m store.Meta) map[string]time.Time {
	out := map[string]time.Time{}
	for name, p := range m.Ratings {
		if p.CoversUntilKnown && !p.CoversUntil.IsZero() {
			out[name] = p.CoversUntil
		}
	}
	return out
}

// eolReleases is the end-of-life catalog's rows as sorted "distro:release"
// keys (G4), never nil.
func eolReleases(rows []store.EOLRelease) []string {
	out := []string{}
	for _, r := range rows {
		key := r.DistroID + ":" + r.Release
		if !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	slices.Sort(out)
	return out
}

// ubuntuFixStates counts, per covered Ubuntu key, the ranges this database
// holds with a wont-fix or not-fixed state (D157) -- read from the records,
// not from what this build's provider reported, so a key D110 carried forward
// from the seed counts with the fix states it carries. Every covered Ubuntu
// key is present, at zero if it holds none; the map is never nil, so the
// annotation is always written and a later push need not unpack this
// artifact to learn it. A full pass over the records: 153 s for the 1.8M of
// the 2026-10-27 database on a workstation, once per push.
func ubuntuFixStates(db *store.Bolt, covered []string) (map[string]int, error) {
	out := map[string]int{}
	for _, eco := range covered {
		if strings.HasPrefix(eco, "Ubuntu:") {
			out[eco] = 0
		}
	}
	if len(out) == 0 {
		return out, nil
	}
	err := db.EachAdvisory(func(a advisory.Advisory) error {
		for _, af := range a.Affected {
			if _, ok := out[af.Ecosystem]; !ok {
				continue
			}
			for _, r := range af.Ranges {
				if r.FixState == advisory.FixStateWontFix || r.FixState == advisory.FixStateNotFixed {
					out[af.Ecosystem]++
				}
			}
		}
		return nil
	})
	return out, err
}

// ubuntuFixStateRegression refuses a candidate in which any Ubuntu key holds
// fewer than 80% of the published artifact's fix states for that key (D157).
// The build already fails on a tracker that yields nothing; a tracker that
// loses part of itself still stamps something, and only a comparison sees
// it. Per key, because a whole-total floor misses losing most single
// releases: on the 2026-10-27 database only 22.04 (712,232) and 20.04
// (551,143) were a fifth of the 2,041,922 total, and a stale codename table
// drops the newest release, the smallest (26.04: 60,628). 80% leaves room for
// a release whose fixes land in a batch. A key the candidate lacks counts as
// zero.
func ubuntuFixStateRegression(cur, incoming dbartifact.Meta) string {
	var lost []string
	for _, key := range sortedKeys(cur.UbuntuFixStates) {
		before, after := cur.UbuntuFixStates[key], incoming.UbuntuFixStates[key]
		if after*5 < before*4 {
			lost = append(lost, fmt.Sprintf("%s %d -> %d", key, before, after))
		}
	}
	if len(lost) == 0 {
		return ""
	}
	return fmt.Sprintf("Ubuntu fix states from Canonical's tracker fall below 80%% of the published count for %s "+
		"(a tracker that stopped parsing, or UBUNTU_TRACKER_ENABLE=0)", strings.Join(lost, ", "))
}

// renamedKeys is the union of every provider's rename declaration (D115),
// for the advisory-coverage annotation the publish guard reads. Nil when no
// provider declared one, so the annotation stays what it was before the
// field. One old key declared by two providers is refused rather than
// resolved: the annotation holds one successor per key, and picking one
// would let the guard accept the old key's absence on the strength of a
// claim the other provider contradicts.
func renamedKeys(providers map[string]store.Provenance) (map[string]string, error) {
	var out map[string]string
	by := map[string]string{}
	for _, name := range sortedKeys(providers) {
		for old, to := range providers[name].Renamed {
			if prev, ok := by[old]; ok {
				return nil, fmt.Errorf("ecosystem key %q is declared renamed by both %s and %s; a key has one successor (D115)", old, prev, name)
			}
			if out == nil {
				out = map[string]string{}
			}
			out[old], by[old] = to, name
		}
	}
	return out, nil
}

// joinLosses is one check's message for everything it found, "" for nothing.
// Every loss is in it, for the reason refuseCoverageRegression names every
// check: --force overrides what the operator read, and a check that stopped
// at its first loss let the others go out unseen (review of c68ec056). One
// loss reads as it does alone.
func joinLosses(lost []string) string {
	return strings.Join(lost, "; ")
}

func ratingCountRegression(cur, incoming dbartifact.Meta) string {
	if cur.RatingCounts == nil || incoming.RatingCounts == nil {
		if incoming.RatingCount < cur.RatingCount {
			return fmt.Sprintf("the published artifact holds %d rating(s) and this one holds %d", cur.RatingCount, incoming.RatingCount)
		}
		return ""
	}
	var lost []string
	for _, name := range sortedKeys(cur.RatingCounts) {
		before := cur.RatingCounts[name]
		after, present := incoming.RatingCounts[name]
		if before == 0 {
			continue
		}
		if perishableRatingSources[name] && present {
			// Current snapshots may legitimately shrink -- CISA withdraws a
			// KEV entry, a rejected CVE leaves EPSS -- but not to almost
			// nothing (N-DB-2: EPSS and KEV of one row each passed). Held
			// to store.CountFell: across the 12 published artifacts kept
			// locally, 2026-10-29 to 2026-12-14, neither count fell once.
			if store.CountFell(before, after) {
				lost = append(lost, fmt.Sprintf("the published artifact holds %d rating(s) and this one holds %d from %s, more than a 5%% fall in a snapshot that has grown at every measured publish", before, after, name))
			}
			continue
		}
		// D136: a drop is excused exactly as far as the build withdrew
		// ratings on the source's own word (a Rejected CVE's score is gone
		// and NVD said so), and no further. Losing the source entirely is
		// refused whatever the withdrawals say -- NVD withdrawing every
		// rating it ever published is not a thing that happens, and a count
		// of zero is the loudest case this guard exists for.
		withdrawn := incoming.RatingWithdrawals[name]
		if after == 0 || after < before-withdrawn {
			why := fmt.Sprintf("the published artifact holds %d rating(s) and this one holds %d from %s", before, after, name)
			if withdrawn > 0 {
				why += fmt.Sprintf(" (%d withdrawn on the source's word, which does not cover the difference)", withdrawn)
			}
			lost = append(lost, why)
		}
	}
	return joinLosses(lost)
}

// Small withdrawals are normal. Losing a source, a release, all records, or
// more than 20% of a corpus requires an explicit --force publish instead.
func advisoryRegression(cur, incoming *dbartifact.AdvisoryCoverage) string {
	if cur == nil || cur.Total == 0 {
		return ""
	}
	if incoming == nil {
		return "incoming artifact has no advisory coverage"
	}
	var lost []string
	if incoming.Total == 0 || float64(incoming.Total) < float64(cur.Total)*0.8 {
		lost = append(lost, fmt.Sprintf("advisories dropped from %d to %d (more than 20%%)", cur.Total, incoming.Total))
	}
	// absent is each published ecosystem the candidate lacks, judged in the
	// first loop: named missing, or accepted as renamed (D115). The per-key
	// count loop skips them, since an absent key's count is always 0 -- the
	// same loss a second time, or a rename whose own count check has already
	// compared the key with its successor.
	absent := map[string]bool{}
	for _, pair := range []struct {
		kind          string
		before, after []string
	}{
		{"provider", cur.Providers, incoming.Providers}, {"ecosystem", cur.Ecosystems, incoming.Ecosystems},
	} {
		present := map[string]bool{}
		for _, name := range pair.after {
			present[name] = true
		}
		for _, name := range pair.before { // sorted by the push that wrote them
			if present[name] {
				continue
			}
			if pair.kind == "ecosystem" {
				lost = appendIf(lost, renameRegression(cur, incoming, name, present))
				absent[name] = true
				continue
			}
			lost = append(lost, fmt.Sprintf("published %s %q is missing", pair.kind, name))
		}
	}
	for _, eco := range sortedKeys(cur.Counts) {
		if absent[eco] {
			continue
		}
		before, after := cur.Counts[eco], incoming.Counts[eco]
		// The published artifact's only key repeats the total's own numbers,
		// said above if they fell. With a second key it is news: records
		// that each touch every key give each of them the total's numbers.
		if len(cur.Counts) == 1 && before == cur.Total && after == incoming.Total {
			continue
		}
		if before > 0 && (after == 0 || float64(after) < float64(before)*0.8) {
			lost = append(lost, fmt.Sprintf("%s advisories dropped from %d to %d (more than 20%%)", eco, before, after))
		}
	}
	return joinLosses(lost)
}

// renameRegression judges one published ecosystem the candidate does not
// cover (D115): "" when the candidate declares it renamed to a key it does
// cover and holds at least as many advisories under, otherwise the refusal.
//
// The condition is narrow on purpose. A declaration naming a key the
// candidate does not hold is a narrowing with a label, and a successor
// holding fewer records than the old key published is a rename that lost
// some -- both are refused like any other narrowing. Each failure names
// both keys, so the nightly log says which half of the declaration failed.
// Without a declaration the message is the guard's original one: the key is
// simply missing.
func renameRegression(cur, incoming *dbartifact.AdvisoryCoverage, old string, present map[string]bool) string {
	to, declared := incoming.Renamed[old]
	if !declared {
		return fmt.Sprintf("published ecosystem %q is missing", old)
	}
	if !present[to] {
		return fmt.Sprintf("published ecosystem %q is missing; the candidate declares it renamed to %q, which the candidate does not cover", old, to)
	}
	if before, after := cur.Counts[old], incoming.Counts[to]; after < before {
		return fmt.Sprintf("published ecosystem %q is missing; the candidate declares it renamed to %q, which holds %d advisories against the %d published under %q",
			old, to, after, before, old)
	}
	return ""
}

// ratingBoundKnown reports whether the bound above can be substantiated.
//
// A rating source with CoversSinceKnown false predates that field, and its
// zero bound means "not recorded", not "unbounded". Publishing
// the difference as unbounded is how a 30-day artifact came to claim the
// whole feed in its own manifest — caught by pushing to the live registry,
// not by any test. An artifact that cannot substantiate a coverage claim
// makes none, and the guard treats a missing claim as uncomparable rather
// than as maximal.
func ratingBoundKnown(m store.Meta) bool {
	for _, p := range m.Ratings {
		if !p.CoversSinceKnown {
			return false
		}
	}
	return true
}

// previousSchemaRef points at the same repository one schema version back.
//
// It exists for the bootstrap case only (D60): the first push to a new schema
// tag would otherwise face no baseline at all, which is when a hand-built
// artifact is most likely to be missing something the published one had.
//
// Schema 1 has no predecessor and reports so rather than constructing :v0,
// which would be a tag nothing has ever published and a 404 dressed as a
// comparison.
func previousSchemaRef(target name.Reference) (name.Reference, error) {
	if store.SchemaVersion <= 1 {
		return nil, fmt.Errorf("schema %d has no predecessor", store.SchemaVersion)
	}
	repo := target.Context().Name()
	return name.NewTag(fmt.Sprintf("%s:v%d", repo, store.SchemaVersion-1))
}
