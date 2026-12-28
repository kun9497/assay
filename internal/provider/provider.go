// Package provider defines how upstream advisory data enters the store.
//
// The abstraction exists from day one (D2) because KISA/KNVD data will not
// arrive in OSV format, so some collection and normalization is unavoidable —
// but committing to hand-rolling every upstream feed is not.
package provider

import (
	"context"
	"errors"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

type Provider interface {
	Name() string
	// Fetch streams advisories to emit rather than returning a slice: the
	// unfiltered OSV download is ~244 MB for slice 1's ecosystems, most of
	// which is discarded, and holding it all in memory buys nothing.
	Fetch(ctx context.Context, emit func(advisory.Advisory) error) (store.Provenance, error)
}

// SeedReader is a Provider that reads its own provenance in the database a
// build is seeded from, before it fetches. For what an earlier build learned
// from a second source that may not answer tonight (store.Provenance's
// BuildEpochs); never for advisories, which only the upstream states.
type SeedReader interface {
	Provider
	ReadSeed(prior store.Provenance)
}

// ErrHoldFromSeed is what a Provider's Fetch wraps when its feed is not
// there at all -- the server answered "not found" for every file the
// provider knows by a fixed address -- AND the operator asked for the published data
// to be held in that case (D110 revised 2026-12-28; Photon's
// PHOTON_HOLD_MISSING is the one switch that makes a provider say it). The
// build then carries that provider's keys from the seed, frozen, where any
// other failure still aborts it. A provider must return it before emitting
// anything, and never for a file that arrived and did not parse: a changed
// shape is a finding, not an absence.
var ErrHoldFromSeed = errors.New("feed not found; hold the seed's data")

// Annotator is an upstream that says what a CVE is worth, rather than which
// package is affected. NVD is the first; KISA is the reason the interface is
// not called "NVDProvider".
type Annotator interface {
	Name() string
	Annotate(ctx context.Context, emit func(advisory.Rating) error) (store.Provenance, error)
}

// WithdrawingAnnotator is an Annotator whose source can also say that a CVE
// it returned no longer carries a rating (D136). NVD answers a delta window
// with every CVE modified in it, and a Rejected CVE -- or one reset to
// Awaiting Analysis -- comes back with metrics={}: an explicit statement
// that the score is gone, not an absence of data. An annotator that merely
// emits nothing for such a record leaves whatever a seeded build carried
// forward standing (2026-10-22 external review, #5), so this shape lets it
// withdraw. The caller removes ONLY that source's rating for the CVE; other
// authorities' opinions are not the source's to withdraw. Annotate stays the
// shape every other annotator has; dbcmd prefers this one when offered.
type WithdrawingAnnotator interface {
	Annotator
	AnnotateWithdrawing(ctx context.Context, emit func(advisory.Rating) error, withdraw func(cve string) error) (store.Provenance, error)
}

// ResumableAnnotator can extend a delta to cover changes since the seed's
// last successful request. Explicit historical backfills retain their bounds.
type ResumableAnnotator interface {
	Annotator
	ResumeFrom(store.Provenance) error
}

// Enricher is an upstream that describes a CVE in prose, rather than saying
// which package is affected or what the CVE is worth. KISA/KNVD is the first
// and the reason the interface exists (D3): much of its corpus names a CVE
// and describes it in Korean with no ecosystem and no package version, so
// treating it as a Provider would invent findings nothing can substantiate
// and treating it as an Annotator would put a band on data that carries no
// score.
//
// A third interface rather than a flag on Provider because the difference is
// what the data may do, not where it came from. Nothing an Enricher emits
// may reach a verdict: a scan against a database with a full enrichment
// bucket and one with none must agree on every exit code.
type Enricher interface {
	Name() string
	Enrich(ctx context.Context, emit func(advisory.Enrichment) error) (store.Provenance, error)
}

// EOLSource is an upstream that says when a distro RELEASE stops being
// supported, rather than which package is affected (Provider) or what a CVE
// is worth (Annotator) or in prose about a CVE (Enricher). None of the three
// fits (D87): end-of-life data is keyed on (distro, release) rather than a
// CVE or a package, it is meant to gate a scan (`--fail-on-eol`) rather than
// stay inert like an Enricher's prose, and — unlike KISA/KNVD (D29) — it IS
// meant to ride the published artifact, so it cannot share Enricher's
// failure-is-not-fatal treatment either: a build that silently shipped
// without EOL data would leave the gate unable to answer at all.
//
// Fetch returns the whole small corpus (~200 rows) as a slice rather than
// streaming through an emit callback the way Provider does — there is no
// multi-hundred-megabyte corpus here to avoid holding in memory.
type EOLSource interface {
	Name() string
	Fetch(ctx context.Context) ([]store.EOLRelease, store.Provenance, error)
}
