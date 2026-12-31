// Package dbartifact packs a built vulnerability database into an OCI image
// and unpacks it again. It is what makes a database something a builder
// publishes once rather than something every user spends seven hours
// rebuilding (D28).
//
// It knows nothing about registries, the CLI, or bolt. Packing is moving
// bytes: a Pack that understood the database format could not round-trip a
// file written by a newer schema, which is exactly the case a client needs
// to detect and refuse rather than misread.
package dbartifact

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	// MediaTypeLayer says the single layer is a gzipped bolt file. The
	// +gzip is not decorative: static.NewLayer stores bytes verbatim, so
	// whatever compression happens is done here and has to be declared.
	MediaTypeLayer = "application/vnd.assay.db.layer.v1+gzip"
	// MediaTypeConfig marks the manifest's config blob. OCI requires a
	// config descriptor even when there is nothing runtime-ish to say, and
	// a distinct type keeps this artifact from being mistaken for a
	// runnable image by anything that inspects it.
	MediaTypeConfig = "application/vnd.assay.db.config.v1+json"

	// SourceRepo is this project's own repository, written into every artifact
	// as AnnotationSource. Hardcoded for the same reason dbcmd.DefaultRef is:
	// there is one assay, it publishes to one place, and deriving this from the
	// push target would be wrong anyway -- the artifact is `assay-db` and the
	// repository is `assay`.
	SourceRepo = "https://github.com/kun9497/assay"

	// Metadata lives in manifest annotations rather than the config blob,
	// because a client can read the manifest without downloading the
	// layer. A schema mismatch is the ordinary case for an out-of-date
	// binary, and finding out after a 60 MB download is the wrong order.
	// AnnotationSource is the OCI standard key for "the repository this came
	// from", and GHCR reads it to link a package to a repository. That linkage
	// is not cosmetic: a workflow's GITHUB_TOKEN can only touch packages linked
	// to its own repository, so an unlinked package makes the scheduled publish
	// fail with DENIED however its permissions are declared -- which is exactly
	// what happened on 2026-08-04 and 2026-08-05, after the first artifact was
	// bootstrapped by hand with a personal token and therefore linked to
	// nothing.
	//
	// Written on every push rather than only the first, because the linkage is
	// a property of the package that a re-bootstrap under a new schema tag has
	// to re-establish.
	AnnotationSource = "org.opencontainers.image.source"

	AnnotationSchema   = "dev.assay.schema-version"
	AnnotationBuiltAt  = "dev.assay.built-at"
	AnnotationDataAsOf = "dev.assay.data-as-of"
	// AnnotationAdvisoriesBuiltAt is when the advisories inside were built,
	// which built-at is not for a `db build --ratings-only`: that build
	// carries its seed's advisories under its own time, and the publish
	// guard has to order the two apart (review of c68ec056). Written
	// whenever the database records a time, so an absent one is an artifact
	// published before the annotation existed.
	AnnotationAdvisoriesBuiltAt = "dev.assay.advisories-built-at"
	// AnnotationDataAsOfSource names the provider whose DataAsOf set the
	// floor above — attribution, not data: absent on artifacts published
	// before it existed, and a reader treats absence as "unattributed", never
	// as an error (the D12 date alone is still the promise).
	AnnotationDataAsOfSource = "dev.assay.data-as-of-source"
	// RatingsSince and RatingCount exist so a publisher can tell, from the
	// manifest alone, whether the artifact it is about to push covers LESS
	// than the one already published. Reading that from the layer would
	// mean downloading the database to decide whether to overwrite it.
	//
	// An absent RatingsSince means unbounded -- the whole feed -- which is
	// broader than any date. That is also what a database built before
	// these annotated looks like, so the guard treats a missing value as
	// "unknown" rather than "unbounded"; see dbcmd.Push.
	AnnotationRatingsSince = "dev.assay.ratings-since"
	AnnotationRatingCount  = "dev.assay.rating-count"
	AnnotationRatingCounts = "dev.assay.rating-counts"
	AnnotationAdvisories   = "dev.assay.advisory-coverage"
	// AnnotationUbuntuFixStates is, per Ubuntu key, how many ranges the
	// database holds with a fix state from Canonical's tracker (D157): the
	// count the publish guard holds a candidate to, release by release.
	AnnotationUbuntuFixStates = "dev.assay.ubuntu-fix-states"
	// AnnotationRatingsUntil is, per rating source whose window records an
	// end, the date that window reached: the other end from RatingsSince,
	// so a candidate whose NVD window stops ten days short of the published
	// one is seen from the manifest (QA 2026-12-02 B8). A JSON object,
	// always written, "{}" when no source records an end.
	AnnotationRatingsUntil = "dev.assay.ratings-until"
	// AnnotationEOLReleases is every distro release the end-of-life catalog
	// holds a row for, as "distro:release" sorted: the set the publish guard
	// holds a candidate to, so a release whose row went missing does not
	// silently turn --fail-on-eol into a warning (QA 2026-12-02 G4). A JSON
	// array, always written, "[]" for a database built without the catalog.
	AnnotationEOLReleases = "dev.assay.eol-releases"
	// AnnotationSecDBFiles is, per Alpine secdb file the build read
	// ("v3.25/community"), the distinct packages it named
	// (store.Provenance.SecDBFiles, D190 revised 2026-12-14): the record the
	// publish guard holds a candidate's files to, so a supplement that lost
	// a file is seen from the manifest. A JSON object of file to package
	// count, always written, "{}" for a database built with
	// ALPINE_SECDB_ENABLE=0 or before the record existed.
	AnnotationSecDBFiles = "dev.assay.secdb-files"
	// AnnotationSecDBFixBearing is, per Alpine secdb file the build read,
	// how many of the packages it named hold a CVE fix
	// (store.Provenance.SecDBFixBearing, D190 revised 2026-12-16): the
	// record the publish guard holds a file to that keeps its packages and
	// loses their fixes. A separate annotation, because released binaries
	// read AnnotationSecDBFiles as file -> package count. A JSON object of
	// file to count, always written, "{}" for a database without the record.
	AnnotationSecDBFixBearing = "dev.assay.secdb-fix-bearing"
	// AnnotationHeld is every ecosystem key whose provider's feed was not
	// found when this artifact was built, and whose advisories are the
	// seed's (store.FreezeBasis.Held, D110 revised 2026-12-28), with the
	// date that data was last current. Not every frozen key: one an upstream
	// stopped serving is frozen for good, and one held is waiting for its
	// feed. status.json and the alert that stays open while a key is held
	// read it. A JSON object of key to RFC 3339 date, always written, "{}"
	// when nothing is held, so an artifact without it does not say.
	AnnotationHeld = "dev.assay.held"
)

// Meta is what a puller can learn before committing to the download.
type Meta struct {
	SchemaVersion int
	// BuiltAt is when this artifact was assembled; DataAsOf is when the
	// UPSTREAM data it holds was current. They are separate for the reason
	// D12 gives: a mirror serving a three-month-old snapshot fetched today
	// has a recent BuiltAt and an old DataAsOf, and judging freshness by
	// the former reports stale data as fresh.
	BuiltAt  time.Time
	DataAsOf time.Time
	// AdvisoriesBuiltAt is when the advisories were built: BuiltAt, except
	// in a ratings-only build, which carries older ones. Zero means the
	// artifact does not say.
	AdvisoriesBuiltAt time.Time
	// DataAsOfSource is which provider's Provenance set DataAsOf ("amazon").
	// Empty on artifacts published before the annotation existed.
	DataAsOfSource string
	// RatingsSince is the narrowest bound across rating sources: the
	// latest date any of them was limited to. Zero WITH RatingsSinceKnown
	// means no rating source was bounded at all.
	RatingsSince time.Time
	// RatingsSinceKnown separates "unbounded" from "not recorded".
	//
	// Collapsing them was a real bug, caught by pushing to the live
	// registry: a database built before CoversSince existed has a zero
	// bound, and publishing that as "the whole feed" made a 30-day
	// artifact claim complete coverage in its own manifest. An artifact
	// that cannot substantiate a coverage claim must make none.
	RatingsSinceKnown bool
	// RatingCount is how many ratings the database holds. Zero is a real,
	// publishable value -- a database with no rating source is legitimate
	// -- but publishing zero OVER a non-zero artifact destroys the seed
	// every later delta builds on.
	RatingCount  int
	RatingCounts map[string]int
	// RatingWithdrawals is, per rating source, how many stored ratings the
	// build that produced this database removed on the source's own word
	// (store.Provenance.Withdrawn, D136). Read by the publish guard as the
	// drop it tolerates in that source's count; it describes the candidate
	// only, so it is derived from the database and never written as an
	// annotation on the published artifact.
	RatingWithdrawals map[string]int
	Advisories        *AdvisoryCoverage
	// UbuntuFixStates is, per covered Ubuntu key, how many ranges the
	// database holds with a wont-fix or not-fixed state (D157) -- however
	// they came to be there, stamped by this build or carried forward from
	// the seed (D110). Empty for a database that covers no Ubuntu key; nil
	// only on an artifact published before the annotation existed.
	UbuntuFixStates map[string]int
	// RatingsUntil is, per rating source whose window records an end
	// (store.Provenance.CoversUntil, known and non-zero), that end. A source
	// that ran to the moment of its build -- EPSS and KEV, which have no
	// window -- has no entry. Nil only on an artifact published before the
	// annotation existed.
	RatingsUntil map[string]time.Time
	// EOLReleases is every "distro:release" the end-of-life catalog holds a
	// row for, sorted. Empty for a database built without it; nil only on an
	// artifact published before the annotation existed.
	EOLReleases []string
	// SecDBFiles is every provider's Provenance.SecDBFiles, merged: each
	// Alpine secdb file the build read and the distinct packages it named.
	// Empty for a database that recorded none; nil only on an artifact
	// published before the annotation existed.
	SecDBFiles map[string]int
	// SecDBFixBearing is every provider's Provenance.SecDBFixBearing,
	// merged: per secdb file, the packages it named that hold a CVE fix.
	// Empty for a database that recorded none; nil only on an artifact
	// published before the annotation existed, which compares nothing.
	SecDBFixBearing map[string]int
	// SecDBRowsLost is every provider's Provenance.SecDBRowsLost, merged.
	// Like RatingWithdrawals it describes the candidate only: derived from
	// the database and never written as an annotation.
	SecDBRowsLost map[string]SecDBRowsLost
	// Held is each key held from the seed because its feed was not found,
	// and the date its data was last current. Empty when none is; nil only on
	// an artifact published before the annotation existed.
	Held map[string]time.Time
}

// SecDBRowsLost is store.SecDBRowsLost, restated because this package does
// not know the store.
type SecDBRowsLost struct {
	Held, Gone, Packages int
	First                string
}

// AdvisoryCoverage separates stored record counts from declared coverage.
// Nil on legacy manifests; publishers derive a baseline from their layer.
type AdvisoryCoverage struct {
	Total      int            `json:"total"`
	Counts     map[string]int `json:"counts"`
	Ecosystems []string       `json:"ecosystems"`
	Providers  []string       `json:"providers"`
	// Renamed is every provider's Provenance.Renamed (D115), old key ->
	// new key. It rides in the annotation because the publish guard reads
	// the artifacts, not the providers' code: a key the published artifact
	// covers and the candidate lacks is accepted only when the CANDIDATE
	// declares it renamed here. Omitted when empty, so an artifact with no
	// declaration annotates byte-identically to one published before the
	// field, and an older artifact reads as nil -- nothing declared.
	Renamed map[string]string `json:"renamed,omitempty"`
}

// Pack reads the database at dbPath and returns a single-layer OCI image.
//
// The layer is written beside the database, at dbPath+".layer.gz", and the
// image reads it from there: the caller keeps that file until the image has
// been written and removes it with the database (Push's scratch directory).
// Streamed, not held: the publishable database is 4 GiB, and reading it whole
// and gzipping it into a buffer was 4.5 GB of heap a push did not need.
func Pack(dbPath string, m Meta) (v1.Image, error) {
	layer, err := gzipLayer(dbPath, dbPath+".layer.gz")
	if err != nil {
		return nil, err
	}

	img := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.MediaType(MediaTypeConfig))
	img, err = mutate.Append(img, mutate.Addendum{
		Layer:     layer,
		MediaType: types.MediaType(MediaTypeLayer),
	})
	if err != nil {
		return nil, fmt.Errorf("append database layer: %w", err)
	}
	anns := map[string]string{
		AnnotationSchema:      strconv.Itoa(m.SchemaVersion),
		AnnotationSource:      SourceRepo,
		AnnotationBuiltAt:     m.BuiltAt.UTC().Format(time.RFC3339),
		AnnotationDataAsOf:    m.DataAsOf.UTC().Format(time.RFC3339),
		AnnotationRatingCount: strconv.Itoa(m.RatingCount),
	}
	if !m.AdvisoriesBuiltAt.IsZero() {
		anns[AnnotationAdvisoriesBuiltAt] = m.AdvisoriesBuiltAt.UTC().Format(time.RFC3339)
	}
	// Attribution rides only when known: an empty value would be
	// indistinguishable from a malformed one to a reader, and the field is
	// optional by design (see its constant's comment).
	if m.DataAsOfSource != "" {
		anns[AnnotationDataAsOfSource] = m.DataAsOfSource
	}
	// Omitted rather than guessed when the database does not record it.
	if m.RatingsSinceKnown {
		anns[AnnotationRatingsSince] = ratingsSinceValue(m.RatingsSince)
	}
	if m.Advisories != nil {
		data, err := json.Marshal(m.Advisories)
		if err != nil {
			return nil, fmt.Errorf("encode advisory coverage: %w", err)
		}
		anns[AnnotationAdvisories] = string(data)
	}
	if m.RatingCounts != nil {
		data, err := json.Marshal(m.RatingCounts)
		if err != nil {
			return nil, err
		}
		anns[AnnotationRatingCounts] = string(data)
	}
	if m.UbuntuFixStates != nil {
		data, err := json.Marshal(m.UbuntuFixStates)
		if err != nil {
			return nil, err
		}
		anns[AnnotationUbuntuFixStates] = string(data)
	}
	until := map[string]string{}
	for name, at := range m.RatingsUntil {
		until[name] = at.UTC().Format(time.RFC3339)
	}
	data, err := json.Marshal(until)
	if err != nil {
		return nil, err
	}
	anns[AnnotationRatingsUntil] = string(data)
	releases := m.EOLReleases
	if releases == nil {
		releases = []string{}
	}
	if data, err = json.Marshal(releases); err != nil {
		return nil, err
	}
	anns[AnnotationEOLReleases] = string(data)
	files := m.SecDBFiles
	if files == nil {
		files = map[string]int{}
	}
	if data, err = json.Marshal(files); err != nil {
		return nil, err
	}
	anns[AnnotationSecDBFiles] = string(data)
	bearing := m.SecDBFixBearing
	if bearing == nil {
		bearing = map[string]int{}
	}
	if data, err = json.Marshal(bearing); err != nil {
		return nil, err
	}
	anns[AnnotationSecDBFixBearing] = string(data)
	held := map[string]string{}
	for key, since := range m.Held {
		held[key] = since.UTC().Format(time.RFC3339)
	}
	if data, err = json.Marshal(held); err != nil {
		return nil, err
	}
	anns[AnnotationHeld] = string(data)
	annotated := mutate.Annotations(img, anns)
	out, ok := annotated.(v1.Image)
	if !ok {
		return nil, fmt.Errorf("annotating produced %T, not a v1.Image", annotated)
	}
	return out, nil
}

// gzipLayer compresses src into dst, hashing the compressed bytes as they are
// written, and returns a layer that reads dst. The bytes are what the
// in-memory Pack produced: compress/gzip at its default level with a zero
// header, whose output does not depend on how the input is chunked.
func gzipLayer(src, dst string) (v1.Layer, error) {
	in, err := os.Open(src)
	if err != nil {
		return nil, fmt.Errorf("read database: %w", err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return nil, fmt.Errorf("create layer: %w", err)
	}
	h := sha256.New()
	// Buffered: flate hands its writer a few hundred bytes at a time, and on
	// Windows each of those was its own WriteFile -- four times slower.
	bw := bufio.NewWriterSize(out, 1<<20)
	cw := &countingWriter{w: io.MultiWriter(bw, h)}
	zw := gzip.NewWriter(cw)
	if _, err := io.Copy(zw, in); err != nil {
		out.Close()
		return nil, fmt.Errorf("compress database: %w", err)
	}
	// Closed before the file, and checked: gzip writes its footer on Close,
	// and a layer missing it fails to decompress only on the puller's machine.
	if err := zw.Close(); err != nil {
		out.Close()
		return nil, fmt.Errorf("compress database: %w", err)
	}
	if err := bw.Flush(); err != nil {
		out.Close()
		return nil, fmt.Errorf("write layer: %w", err)
	}
	if err := out.Close(); err != nil {
		return nil, fmt.Errorf("write layer: %w", err)
	}
	return &fileLayer{
		path:   dst,
		digest: v1.Hash{Algorithm: "sha256", Hex: hex.EncodeToString(h.Sum(nil))},
		size:   cw.n,
	}, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// fileLayer is static.NewLayer's contract over a file: the bytes are the
// layer verbatim, and DiffID is the digest, because the config is not an
// image config and records no diff ids.
type fileLayer struct {
	path   string
	digest v1.Hash
	size   int64
}

func (l *fileLayer) Digest() (v1.Hash, error)             { return l.digest, nil }
func (l *fileLayer) DiffID() (v1.Hash, error)             { return l.digest, nil }
func (l *fileLayer) Compressed() (io.ReadCloser, error)   { return os.Open(l.path) }
func (l *fileLayer) Uncompressed() (io.ReadCloser, error) { return os.Open(l.path) }
func (l *fileLayer) Size() (int64, error)                 { return l.size, nil }
func (l *fileLayer) MediaType() (types.MediaType, error)  { return MediaTypeLayer, nil }

// unboundedRatings is what AnnotationRatingsSince carries when no rating
// source was limited. A word rather than an empty string, because an empty
// annotation is indistinguishable from an absent one, and "unbounded" and
// "this artifact predates the annotation" must not compare equal -- one is
// the broadest possible coverage, the other is unknown.
const unboundedRatings = "unbounded"

func ratingsSinceValue(t time.Time) string {
	if t.IsZero() {
		return unboundedRatings
	}
	return t.UTC().Format(time.RFC3339)
}

// MetaOf reads what Pack recorded, from the manifest alone.
func MetaOf(img v1.Image) (Meta, error) {
	mf, err := img.Manifest()
	if err != nil {
		return Meta{}, fmt.Errorf("read manifest: %w", err)
	}
	raw, ok := mf.Annotations[AnnotationSchema]
	if !ok {
		return Meta{}, fmt.Errorf("manifest has no %s annotation: this is not an assay database artifact", AnnotationSchema)
	}
	schema, err := strconv.Atoi(raw)
	if err != nil {
		return Meta{}, fmt.Errorf("%s is %q, not a number", AnnotationSchema, raw)
	}
	m := Meta{SchemaVersion: schema}
	// Timestamps are best-effort on read: a missing or malformed one is
	// reported as zero rather than failing the pull. The schema version is
	// the field correctness depends on; these two are for display, and
	// refusing a usable database because its BuiltAt was malformed would
	// trade a real capability for a cosmetic guarantee.
	if t, err := time.Parse(time.RFC3339, mf.Annotations[AnnotationBuiltAt]); err == nil {
		m.BuiltAt = t
	}
	if t, err := time.Parse(time.RFC3339, mf.Annotations[AnnotationAdvisoriesBuiltAt]); err == nil {
		m.AdvisoriesBuiltAt = t
	}
	if t, err := time.Parse(time.RFC3339, mf.Annotations[AnnotationDataAsOf]); err == nil {
		m.DataAsOf = t
	}
	m.DataAsOfSource = mf.Annotations[AnnotationDataAsOfSource]
	if raw, ok := mf.Annotations[AnnotationRatingsSince]; ok {
		if raw == unboundedRatings {
			m.RatingsSinceKnown = true
		} else if t, err := time.Parse(time.RFC3339, raw); err == nil {
			m.RatingsSince, m.RatingsSinceKnown = t, true
		}
	}
	if n, err := strconv.Atoi(mf.Annotations[AnnotationRatingCount]); err == nil {
		m.RatingCount = n
	}
	if raw, ok := mf.Annotations[AnnotationUbuntuFixStates]; ok {
		if err := json.Unmarshal([]byte(raw), &m.UbuntuFixStates); err != nil || m.UbuntuFixStates == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationUbuntuFixStates)
		}
		for _, n := range m.UbuntuFixStates {
			if n < 0 {
				return Meta{}, fmt.Errorf("invalid %s annotation: count %d", AnnotationUbuntuFixStates, n)
			}
		}
	}
	if raw, ok := mf.Annotations[AnnotationRatingCounts]; ok {
		if err := json.Unmarshal([]byte(raw), &m.RatingCounts); err != nil || m.RatingCounts == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationRatingCounts)
		}
		for _, n := range m.RatingCounts {
			if n < 0 {
				return Meta{}, fmt.Errorf("invalid %s annotation: count %d", AnnotationRatingCounts, n)
			}
		}
	}
	if raw, ok := mf.Annotations[AnnotationRatingsUntil]; ok {
		var until map[string]string
		if err := json.Unmarshal([]byte(raw), &until); err != nil || until == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationRatingsUntil)
		}
		m.RatingsUntil = make(map[string]time.Time, len(until))
		for name, v := range until {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return Meta{}, fmt.Errorf("invalid %s date %q for %s", AnnotationRatingsUntil, v, name)
			}
			m.RatingsUntil[name] = t
		}
	}
	if raw, ok := mf.Annotations[AnnotationEOLReleases]; ok {
		if err := json.Unmarshal([]byte(raw), &m.EOLReleases); err != nil || m.EOLReleases == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationEOLReleases)
		}
	}
	if raw, ok := mf.Annotations[AnnotationSecDBFiles]; ok {
		if err := json.Unmarshal([]byte(raw), &m.SecDBFiles); err != nil || m.SecDBFiles == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationSecDBFiles)
		}
		for _, n := range m.SecDBFiles {
			if n < 0 {
				return Meta{}, fmt.Errorf("invalid %s annotation: package count %d", AnnotationSecDBFiles, n)
			}
		}
	}
	if raw, ok := mf.Annotations[AnnotationSecDBFixBearing]; ok {
		if err := json.Unmarshal([]byte(raw), &m.SecDBFixBearing); err != nil || m.SecDBFixBearing == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationSecDBFixBearing)
		}
		for _, n := range m.SecDBFixBearing {
			if n < 0 {
				return Meta{}, fmt.Errorf("invalid %s annotation: package count %d", AnnotationSecDBFixBearing, n)
			}
		}
	}
	if raw, ok := mf.Annotations[AnnotationHeld]; ok {
		var held map[string]string
		if err := json.Unmarshal([]byte(raw), &held); err != nil || held == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationHeld)
		}
		m.Held = make(map[string]time.Time, len(held))
		for key, v := range held {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return Meta{}, fmt.Errorf("invalid %s date %q for %s", AnnotationHeld, v, key)
			}
			m.Held[key] = t
		}
	}
	if raw, ok := mf.Annotations[AnnotationAdvisories]; ok {
		if err := json.Unmarshal([]byte(raw), &m.Advisories); err != nil || m.Advisories == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation", AnnotationAdvisories)
		}
		if m.Advisories.Total < 0 || m.Advisories.Counts == nil {
			return Meta{}, fmt.Errorf("invalid %s annotation: negative total or no keys", AnnotationAdvisories)
		}
		for _, n := range m.Advisories.Counts {
			if n < 0 || n > m.Advisories.Total {
				return Meta{}, fmt.Errorf("invalid %s annotation: count %d", AnnotationAdvisories, n)
			}
		}
	}
	return m, nil
}

// Unpack writes the database held by img to destPath.
func Unpack(img v1.Image, destPath string) error {
	layers, err := img.Layers()
	if err != nil {
		return fmt.Errorf("read layers: %w", err)
	}
	for _, l := range layers {
		mt, err := l.MediaType()
		if err != nil {
			return fmt.Errorf("read layer media type: %w", err)
		}
		if string(mt) != MediaTypeLayer {
			continue
		}
		rc, err := l.Compressed()
		if err != nil {
			return fmt.Errorf("open layer: %w", err)
		}
		defer rc.Close()
		zr, err := gzip.NewReader(rc)
		if err != nil {
			return fmt.Errorf("decompress database: %w", err)
		}
		defer zr.Close()
		f, err := os.Create(destPath)
		if err != nil {
			return fmt.Errorf("create %s: %w", destPath, err)
		}
		defer f.Close()
		if _, err := io.Copy(f, zr); err != nil {
			return fmt.Errorf("write database: %w", err)
		}
		return f.Close()
	}
	return fmt.Errorf("no layer of type %s: this is not an assay database artifact", MediaTypeLayer)
}
