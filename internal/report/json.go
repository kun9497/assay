package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/dirscan"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// schemaVersion is part of the JSON document's own contract with whatever
// reads it (a jq script, a CI policy). It changes only when the shape below
// changes, so a consumer can tell "the format I know" apart from "something
// new I have not seen" without having to guess from field presence.
//
// Bumped to 2 when FindingRecord gained `enrichment` (D3), to 3 when
// EnrichmentRecord gained `claims` (D33), and to 4 when SkippedRecord gained
// `cause` and Summary gained `targetIncomplete` (D36), and to 5 when
// FindingRecord gained `unfixable` and Summary gained `unfixable` (D48), and to
// 6 when both gained `fixState` and RatingRecord gained one too (D52), and to
// 7 when RatingRecord gained `epss`/`epssPercentile`/`epssModel`/`kev`/
// `kevDateAdded`/`kevRansomware` and Summary gained `knownExploited` (D86),
// and to 8 when Document gained the target-level `eol` object (D87), and to
// 9 when Document gained the suppressed[] array and summary.suppressed
// (D102's ignore rules), and to 10 when SuppressedRecord gained `source`
// (D104: an OpenVEX document is a second waiver mechanism alongside
// .assay.yaml, and a consumer needs to tell which one suppressed a given
// finding without guessing from the reason text's own wording), and to 11
// when Document gained the unread[] array and Summary gained unreadManifests
// and unread manifests began counting toward targetIncomplete (D109: a
// consumer reading only stdout could not tell a scan that failed to read half
// its manifests from a clean one), and to 12 when Document gained coverage[],
// distro and inventoryScope and Summary gained frozenKeys (D111: a scan whose
// only ecosystem key was frozen and held no finding read as findings 0 on
// current data, an unrouted distro was visible only as skip-reason text, and
// an image scan's silence about application packages had no field at all —
// every one a fact about the target's coverage with nowhere to live), and to
// 13 when Document gained the `image` object (D119: which platform's image an
// image scan read, against which it was asked for, how they matched, and the
// manifest and index digests that identify it — a scan of the wrong
// architecture's image produces a full, plausible report, and nothing in the
// document said which one it was), and to 14 when Document gained
// `provenance` (D120: --fail-on critical and --fail-on low produced
// byte-identical documents with different exit codes, an expired ignore rule
// was indistinguishable from no ignore file, and nothing named the tool, the
// database or the input's content — the report could not say why two runs
// differed), and to 15 when RatingRecord gained `cvssV2` (D156: a band NVD's
// CVSS v2 fallback produced says so, so a reader can tell a rating that rests
// on the older metric from one that does not).
// Two earlier additions should have bumped it and did not — `ratings` (D25)
// and RatingRecord.URL (D27) both changed the shape while this constant
// stayed at 1 — so version 1 in the wild denotes three different documents.
// That is the cost of the misses, and it cannot be repaired retroactively;
// what it does mean is that a consumer reading 2 or later can rely on every
// field below being present, which is the guarantee the constant exists to
// give.
//
// 25: provenance.policy gained `verifyDb` (QA 2026-12-02 G7).
//
// 26: RatingRecord gained `assessments` (QA 2026-12-04 H5, D27 revised):
// who scored each vector an NVD rating carries, and whether it is NIST's
// Primary or a CNA's Secondary. Additive; absent on a database built before
// it.
//
// 27: an image scan reads Python distributions in the standard site
// directories (D178); no new field.
//
// 28: Document gained `assessmentScope` (D179): for a target with Alpine
// packages, what the assessment is made of and where it stops. Additive;
// omitted when the inventory holds no such key.
//
// 42: LocationRecord gained `entryPath` (D201, revised 2026-12-15): a
// package found in a nested Java archive names its nesting levels one
// element per level, because `path` joins them with "!", which an entry's
// name may hold. Additive; absent on every other location.
//
// 43: provenance.target.registryCredentials gained the value
// `docker-auth-config-variable` (D118, revised 2026-12-24); such a pull was
// reported as `docker-config`. No new field. Breaking for a consumer that
// switches on that field.
//
// 44: a changed meaning, no new field (D193, revised 2026-12-24). An image
// scan reads the pom.properties of an application unpacked in the image, so a
// Maven package's location can be that plain file and not an archive,
// unidentifiedArchives[].path can be such a file (with no entry), and the
// Maven record of inventoryScope.applicationScope[] can say `read` with
// archives 0. Breaking for a consumer that takes those paths for archives.
//
// 45: findings[].waived[].cve can hold an advisory's own id and not a CVE,
// where one database gave the finding two or more records and a waiver named
// one of them (D171, revised 2026-12-28). Breaking for a consumer that reads
// it as a CVE. UnidentifiedArchive gained `detail` (D196, revised
// 2026-12-28), the size limit a pom.properties was over; additive.
const schemaVersion = 45

// SchemaVersion is schemaVersion for the provenance sidecar, which names the
// report schema its embedded provenance object follows (QA 2026-12-03 K5).
const SchemaVersion = schemaVersion

// Document is the stable shape of `assay scan --output json` (design goal
// #3). It carries what Table shows plus what Table cannot: the full
// Evidence, the source package (D8), the layer digest a package was found
// at, the raw score alongside the band, and exactly the counts Table's own
// summary line prints — computed through Summarize, the same function Table
// itself now calls, so the two can never silently disagree.
//
// Every field here is a plain struct, never a map: encoding/json preserves
// struct field order exactly as declared, so key order is fixed by this
// type's own source, not by iteration order at runtime. Findings and Skipped
// arrive from matcher.Result already sorted (sortFindings / sortSkipped), and
// this type does not reorder them, so array order is equally deterministic.
type Document struct {
	SchemaVersion int             `json:"schemaVersion"`
	Findings      []FindingRecord `json:"findings"`
	Skipped       []SkippedRecord `json:"skipped"`
	// Suppressed is the findings a user ignore rule waived, each with the
	// reason its rule gave (the VEX/ignore feature). Present and empty
	// rather than omitted when nothing was waived, the same shape
	// discipline Skipped follows: a consumer must be able to tell "no
	// waivers" from "this document predates the field".
	Suppressed []SuppressedRecord `json:"suppressed"`
	// NotApplicable (schema 30, D181) is the matches the advisory's own
	// author limits to a platform the package is not on, each with the
	// reason: never a finding, never gating, and shown rather than dropped.
	// Present and empty when there is none, on Suppressed's reasoning.
	NotApplicable []NotApplicableRecord `json:"notApplicable"`
	// Unread is every manifest a directory scan found and could not read
	// (D109), each with its reason - counted apart and never folded into
	// Findings or Skipped, on Suppressed's own shape: present and empty
	// rather than omitted, so "every manifest was read" and "this document
	// predates the field" do not look alike. Only Failed entries appear; a
	// deliberate parser limit is not the target's incompleteness.
	Unread []UnreadRecord `json:"unread"`
	// UnidentifiedArchives (schema 39, D196) names each Java archive,
	// nested archive or pom.properties that was read and could not be named
	// as a Maven package, with the reason. They are already counted in
	// summary.notEvaluated; this is which ones. Present and empty when
	// there is none, on Unread's shape.
	UnidentifiedArchives []UnidentifiedArchive `json:"unidentifiedArchives"`
	Summary              Summary               `json:"summary"`
	// EOL is the scanned target's distro end-of-life status (D87), nil when
	// there is no answer — see EOLRecord's own doc comment for the three
	// reasons and why nil, not a zero-value object, is what "no answer"
	// must serialize as. omitempty on top of the nil check: an older
	// consumer's `.eol` lookup on a document from before this field existed
	// and one where the target carried no distro identity should not have
	// to distinguish "absent key" from "null value" — both already mean
	// the same thing here.
	EOL *EOLRecord `json:"eol,omitempty"`
	// Coverage is one record per ecosystem key the inventory holds (D111),
	// sorted by key, saying what the database could do for it whether or not
	// a finding sits under it. Present and empty rather than omitted for an
	// empty inventory, on Suppressed's reasoning: "no keys" and "this document
	// predates the field" must not look alike.
	Coverage []CoverageRecord `json:"coverage"`
	// Distro is the target's /etc/os-release identity and whether assay
	// routes it (D111). Omitted, like EOL, when the target carries no distro
	// identity at all — an SPDX SBOM, a directory, a binary.
	Distro *DistroRecord `json:"distro,omitempty"`
	// InventoryScope is which halves of an IMAGE the inventory was read from
	// (D111). Omitted for every other target kind, which has no OS database or
	// /opt/bitnami to have read or not.
	InventoryScope *InventoryScopeRecord `json:"inventoryScope,omitempty"`
	// Packages (schema 38, D194) is every package the scan compared with
	// the database, present only when --list-all-pkgs asked for it: a
	// pointer, so a scan that asked and cataloged nothing says [] and one
	// that did not ask says nothing. A component that could not be
	// cataloged is not here; summary counts it and skipped[] names what the
	// matcher could not compare.
	Packages *[]PackageRecord `json:"packages,omitempty"`
	// AssessmentScope says, per distribution whose data has a known limit,
	// what its packages are assessed against (D179). Omitted when the
	// inventory holds no key of such a distribution. A statement about the
	// data, never about whether this scan evaluated anything.
	AssessmentScope []AssessmentScopeRecord `json:"assessmentScope,omitempty"`
	// Image is which platform's image an image scan read and how it was
	// chosen (D119). Omitted for every other target kind, which has no
	// platform to have chosen.
	Image *ImageRecord `json:"image,omitempty"`
	// Provenance is what produced this verdict (D120): the tool, the
	// database, the target's content identity, every gate and every waiver.
	// Deterministic by construction — no timestamp of the run, no exit code —
	// so two scans of the same inputs stay byte-identical; those live in the
	// --provenance sidecar. Omitted only by a renderer handed none, which a
	// scan never does.
	Provenance *Provenance `json:"provenance,omitempty"`
}

// The four values ImageRecord.Match takes (D119), the same strings
// source.PlatformChoice carries.
const (
	ImageMatchExact      = "exact"
	ImageMatchCompatible = "compatible"
	ImageMatchUnchecked  = "unchecked"
	ImageMatchMismatch   = "mismatch"
)

// ImageRecord is what an image scan chose (D119): the scanned image's platform
// (empty when its config named none, Match "unchecked"), the platform asked
// for — --platform, or the host's — how they matched (exact, compatible: an
// older variant the runtime's compatibility order chose, unchecked, or
// mismatch: a single image that is not the host's, scanned because the
// platform was not asked for), and the digests. IndexDigest is the index the
// manifest was listed in, omitted for a single image.
type ImageRecord struct {
	Platform          string `json:"platform"`
	RequestedPlatform string `json:"requestedPlatform"`
	Match             string `json:"match"`
	ManifestDigest    string `json:"manifestDigest"`
	IndexDigest       string `json:"indexDigest,omitempty"`
}

// FindingRecord is one matcher.Finding, reshaped for stable JSON rather than
// marshaled directly — deliberately not embedding matcher.Finding or
// advisory.Advisory, so a field either of those types gains for an unrelated
// reason (say, a new Advisory.Affected variant, per D1) does not silently
// change this document's shape out from under a consumer relying on it.
type FindingRecord struct {
	Package PackageRecord `json:"package"`
	// AdvisedFix (schema 32, D185) is the version that clears every record
	// grouped into this finding, present only when it is higher than
	// evidence.fixed, the displayed record's own fix. A consumer that wants
	// "what to upgrade to" reads this first and evidence.fixed when it is
	// absent; evidence and ratings[] still say what each record says.
	AdvisedFix string `json:"advisedFix,omitempty"`
	// FixUnverified (schema 40, D197) is true when the finding names a fix
	// and no version its records state clears every record of the
	// vulnerability: scanned again at that fix, another record, or another
	// window of the same one, still reports it. Absent otherwise.
	FixUnverified bool `json:"fixUnverified,omitempty"`
	// MatchedName is always present, never omitted even when it equals
	// Package.Name (a direct match): a field that only appears for the D8
	// indirection case would make its own absence ambiguous between "matched
	// directly" and "this document predates the field".
	MatchedName string `json:"matchedName"`
	// MatchedViaProvides distinguishes the apk provides join (D95) from D8's
	// source-package indirection — both leave matchedName != package.name,
	// and a consumer cannot tell them apart from the names alone (explain.go
	// and sarif.go each carry the same distinction for the same reason). No
	// omitempty, on MatchedName's own reasoning above: an absent bool would
	// be ambiguous between "direct or D8 match" and "this document predates
	// the field".
	MatchedViaProvides bool `json:"matchedViaProvides"`
	// CrossMappedFrom names the ecosystem key this finding was mirrored from
	// (D108), e.g. "SLES:15.SP6", so a consumer sees that the fixed version is
	// the SLE codestream (often LTSS-channel) build a free openSUSE Leap user
	// may not pull directly. omitempty, unlike matchedName above: the
	// overwhelming majority of findings are not cross-mapped, and an empty
	// string on every one of them would be noise a consumer must read nothing
	// into.
	CrossMappedFrom string `json:"crossMappedFrom,omitempty"`
	// FrozenSince is the date (RFC 3339 full-date, YYYY-MM-DD) since which
	// this finding's ecosystem key has been carried forward from an earlier
	// database because the upstream stopped publishing it (D110), so a
	// consumer can tell data that will never be refreshed from live data
	// (D12). omitempty on crossMappedFrom's reasoning: almost no finding is
	// frozen. Additive and optional, so no schemaVersion bump, the D108
	// crossMappedFrom precedent.
	FrozenSince string         `json:"frozenSince,omitempty"`
	Advisory    AdvisoryRecord `json:"advisory"`
	// Waived (schema 23, D171) is the CVEs among advisory.related that a
	// waiver has exonerated on this finding. The finding is reported for the
	// ones not listed: an errata is suppressed only when every CVE it
	// bundles is waived, or when a waiver names the errata itself. Since
	// schema 45 also the ids of records waived one at a time, where one
	// database gave the finding two or more (C1). omitempty: almost no
	// finding carries one.
	Waived []WaivedRecord `json:"waived,omitempty"`
	// Notices (schema 24, D172) is the distributor notices -- USN, DSA, DLA --
	// whose every CVE is reported for this package, this finding's among
	// them. They were findings of their own before.
	Notices []string `json:"notices,omitempty"`
	// Severity is severity.Band's String() form (D17's own
	// none/low/medium/high/critical/unknown), never the numeric iota — a
	// numeric band would make the document depend on Band's declaration
	// order, which is an implementation detail, not part of the schema.
	Severity string `json:"severity"`
	// Score is meaningful only when Severity is a rated band. An unrated
	// finding serializes as {"severity":"unknown","score":0}, and that 0 is
	// an absence, not a rating of zero — a real 0.0 is {"severity":"none"}.
	//
	// The table deliberately prints "unknown" with no parenthetical for the
	// same finding, because "unknown (0.0)" reads as a measured zero and
	// that is D17's coercion arriving through formatting. JSON keeps the
	// field rather than omitting it so the shape does not vary per finding,
	// which is what a schema is for; the band is the authoritative one of
	// the pair, and a consumer that gates on score alone should read
	// severity first.
	Score    float64        `json:"score"`
	Evidence EvidenceRecord `json:"evidence"`
	// Ratings carries every source's own assessment, never collapsed to the
	// one that set Severity/Score above (D25): the sources land on different
	// bands in 5,693 of 8,893 measured multi-record groups, so a
	// consumer building its own policy — e.g. "always take the more
	// conservative fixed version" — needs the whole array, not just the
	// highest band. JSON is the machine-readable view and the one a filter
	// would read from, so nothing here is collapsed the way the table's
	// single SEVERITY cell is.
	//
	// Always a slice, never nil (empty is `[]`, not `null`), matching
	// Document.Findings/Skipped's own convention — a hand-built Finding with
	// no ratings must not turn into a schema-breaking null for a consumer
	// that assumes an array.
	Ratings []RatingRecord `json:"ratings"`
	// Unfixable says no rating above names a version to upgrade to (D48).
	//
	// Derived rather than left for a consumer to compute, and that is the
	// point: "every element of ratings has an empty fixed" is a rule a jq
	// script would have to get right, and getting it wrong in the safe
	// direction means silently treating a will-not-fix vulnerability as
	// remediable. Present on every finding, never omitempty, so `false` is a
	// statement rather than an absence.
	Unfixable bool `json:"unfixable"`
	// FixState says WHY there is no fix, when a source was willing to say
	// (D52): "wont-fix" once any source reports the vendor has closed the
	// matter, "not-fixed" when one says a fix is merely absent, "unknown"
	// when none said, and "fixed" whenever Unfixable above is false.
	//
	// Spelled as grype spells it so the two documents can be diffed field to
	// field (D18). Present on every finding, never omitempty: "unknown" is an
	// answer, and a consumer must not have to tell it apart from a missing key.
	FixState string `json:"fixState"`
	// Enrichment is what another authority wrote about this vulnerability in
	// prose (D3) — KISA's Korean headline, overview and notice link. It is
	// display copy: nothing here contributes to Severity or Score above, and a
	// consumer must not derive a band from it, because the source that wrote
	// it frequently cannot say which package is affected at all.
	//
	// Empty on most findings (the measured KISA overlap is 2.4% of the
	// advisories this tool holds), and — like Ratings above — always a slice,
	// never nil. A shape that varied with whether a Korean notice happened to
	// exist would make `.enrichment | length` a runtime error on most
	// findings, which is exactly what a schema is for preventing.
	Enrichment []EnrichmentRecord `json:"enrichment"`
}

// EnrichmentRecord is one matcher.Enrichment, reshaped for stable JSON on the
// same reasoning as RatingRecord: a plain struct rather than the matcher type
// embedded, so a field that type gains for an unrelated reason cannot silently
// change this document.
//
// Order is not re-derived here either — matcher.Finding.Enrichment arrives
// sorted by source (matcher's own dedupSortedEnrichment) and findingRecord
// copies it element for element.
//
// There is no severity field and there must never be one (D17): enrichment
// carries no band, and a null or zero severity here would be read as a rating
// of none by exactly the consumers this document exists to serve.
type EnrichmentRecord struct {
	// Source is the authority that wrote it — "KISA". No omitempty on any
	// field here, for the reason RatingRecord.Fixed gives: an absent value is
	// a fact about the record ("this notice has no overview"), and a shape
	// that varies per record is not a schema.
	Source  string `json:"source"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	URL     string `json:"url"`
	// Claims is how many vulnerabilities this notice named (D33). A consumer
	// filtering for prose that is actually about the finding wants
	// `.claims == 1`; without it, a monthly bulletin naming a thousand CVEs is
	// indistinguishable from an advisory written about this one. Zero means the
	// source does not report breadth, which is why there is no omitempty: an
	// absent number and an unreported one would otherwise look alike.
	Claims int `json:"claims"`
}

// RatingRecord is one matcher.Rating, reshaped for stable JSON exactly like
// FindingRecord itself: a plain struct rather than matcher.Rating embedded
// directly, so a field matcher.Rating gains for an unrelated reason does not
// silently change this document's shape.
//
// Order matters and is NOT re-derived here: matcher.Finding.Ratings arrives
// already sorted by Database then AdvisoryID (D25's own sortRatings), and
// findingRecord copies it element for element rather than through a map, so
// this array is exactly as deterministic as the rest of the document.
type RatingRecord struct {
	Database   string `json:"database"`
	AdvisoryID string `json:"advisoryId"`
	// Severity is the band this one source gave — severity.Band's own
	// String() form, same as FindingRecord.Severity above — which can
	// legitimately differ from FindingRecord.Severity when this is not the
	// source that set it.
	Severity string  `json:"severity"`
	Score    float64 `json:"score"`
	// Fixed is the fixed version THIS record gives, which is why it lives
	// here and not on FindingRecord: sources disagree on it in 2,210 of the
	// 8,893 measured multi-record groups, and pulling one to the top level
	// would make every source appear to agree about remediation.
	//
	// No omitempty, for the same reason Score above has none: a source that
	// gave no fixed version is exactly the interesting case — and with omitempty
	// a consumer cannot tell "this source said there is no fix yet" apart
	// from "this document predates the field". The shape must not vary per
	// rating, which is what a schema is for.
	Fixed string `json:"fixed"`
	// URL is where a reader can check this rating (D27) — empty for an OSV
	// record, whose AdvisoryID above already names something to look up, and
	// populated for an annotation such as NVD's, which carries no advisory of
	// its own to point at. No omitempty, same reasoning as Fixed above: an
	// OSV rating's empty URL is meaningful ("look up the advisory instead"),
	// not an absent field, and the shape must not vary per rating.
	URL string `json:"url"`
	// FixState is what THIS record says about a fix, on the same reasoning
	// that puts Fixed here (D52): the finding-level value is the strongest
	// claim any source made, and a consumer checking whether Red Hat
	// specifically called something will-not-fix needs the per-source answer.
	// No omitempty, same reasoning as Fixed and URL above.
	FixState string `json:"fixState"`
	// EPSS/KEV fields (D86), copied verbatim from matcher.Rating's own typed
	// fields -- never folded into Severity/Score, on advisory.Rating's own
	// reasoning (its doc comment): an exploit probability is not a severity
	// opinion.
	//
	// omitempty on all six, UNLIKE every other field on this record. Every
	// other field's own comment argues the opposite -- an absent value is a
	// fact worth keeping present in the shape -- but these six are zero on
	// every rating from every OTHER source (GHSA, PYSEC, NVD, and so on),
	// which on a typical finding is most of Ratings. Printing six zero/empty
	// keys on every one of those rows would not be an absence worth keeping
	// visible the way an empty Fixed is; it would be six columns of noise
	// repeated once per rating, on a shape only two sources (EPSS, KEV) ever
	// populate.
	EPSS           float64 `json:"epss,omitempty"`
	EPSSPercentile float64 `json:"epssPercentile,omitempty"`
	EPSSModel      string  `json:"epssModel,omitempty"`
	KEV            bool    `json:"kev,omitempty"`
	KEVDateAdded   string  `json:"kevDateAdded,omitempty"`
	KEVRansomware  string  `json:"kevRansomware,omitempty"`
	// CVSSv2 says Severity and Score came from a CVSS v2 vector, the
	// fallback D156 uses only when nothing else in the record scores.
	// omitempty for the EPSS/KEV fields' reason: false on almost every
	// rating, and printing it on each would be a column of noise.
	CVSSv2 bool `json:"cvssV2,omitempty"`
	// Assessments names who scored each vector this rating carries (schema
	// 26, QA 2026-12-04 H5, D27 revised): Database above is the feed that
	// distributed the rating ("NVD"), which on one CVE carries NIST's own
	// Primary score beside a CNA's Secondary one. Severity and Score above
	// stay the highest across them, so a consumer reading only those sees
	// exactly what schema 25 said.
	//
	// omitempty, for the EPSS/KEV reason: only NVD's rows carry it, and a
	// database built before the field yields none - absent means "not
	// attributed", never "nobody scored this".
	//
	// Since schema 36 (D192) a matched record's rating carries them too,
	// where the record itself says who wrote each entry: Ubuntu's records
	// label a vector "NVD" or "CNA" and their own priority "SELF", as
	// written; an entry the record does not label has an empty `scorer`.
	// On such a row `type` is empty, and for the record's own word
	// `vector` is the word and `score` is 0: a word bands, it is no score.
	Assessments []AssessmentRecord `json:"assessments,omitempty"`
	// VendorWord (schema 36, D192) is the vendor's severity word when that
	// word, and no CVSS vector, set Severity. Score is then the number the
	// band stands at (Critical 9.0, Important 7.0, Moderate 4.0, Low 0.1),
	// which the vendor did not publish.
	VendorWord string `json:"vendorWord,omitempty"`
}

// AssessmentRecord is one scorer's CVSS metric (schema 26). Severity and
// Score are derived from Vector at scan time, like every other band here
// (D13); StatedScore is the score the feed itself published, omitted when
// it published none.
type AssessmentRecord struct {
	Scorer      string  `json:"scorer"`
	Type        string  `json:"type"`
	Version     string  `json:"version"`
	Vector      string  `json:"vector"`
	Severity    string  `json:"severity"`
	Score       float64 `json:"score"`
	StatedScore float64 `json:"statedScore,omitempty"`
}

type PackageRecord struct {
	Name      string           `json:"name"`
	Version   string           `json:"version"`
	Ecosystem string           `json:"ecosystem"`
	PURL      string           `json:"purl,omitempty"`
	Source    *SourceRecord    `json:"source,omitempty"`
	Locations []LocationRecord `json:"locations,omitempty"`
}

type SourceRecord struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type LocationRecord struct {
	Path string `json:"path"`
	// EntryPath (schema 42) is where the package is inside the archive at
	// path's outer file, one element per nesting level, each the entry's name
	// verbatim; see pkgmeta.Location.EntryPath. Absent for a package read from
	// the file itself and for every location that is not a nested archive.
	// path cannot be split back into these: an entry named "a.jar!b.jar" and
	// b.jar inside a nested a.jar have one path.
	EntryPath   []string `json:"entryPath,omitempty"`
	LayerDigest string   `json:"layerDigest,omitempty"`
	// Install is the install path under Path when it is not the package's
	// own name (an npm alias); see pkgmeta.Location.Install.
	Install string `json:"install,omitempty"`
	// OwnedBy is the OS package whose file list names Path (D162, schema
	// 19): present on an image's probed application packages when the
	// distro shipped the file. See pkgmeta.Location.OwnedBy.
	OwnedBy *OwnerRecord `json:"ownedBy,omitempty"`
}

// OwnerRecord names an OS package by its database name and version.
type OwnerRecord struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type AdvisoryRecord struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Upstream []string `json:"upstream,omitempty"`
	// Related is the record's own `related` identifiers (schema 20, D164):
	// where the CVE a finding fixes is named when the record leaves aliases
	// and upstream empty -- Amazon ALAS, Fedora Bodhi and Oracle OVAL through
	// their own providers, and the distro-authored OSV records osv keeps
	// related for (Rocky RLSA, AlmaLinux ALSA/ALBA/ALEA, Chainguard CGA,
	// D71). The matcher looks advisories up through it and --explain prints
	// it; before schema 20 the JSON did not, so a consumer could join those
	// findings to a CVE only through ratings[].advisoryId, and only when an
	// annotation source (NVD, EPSS, KEV) had rated the CVE.
	Related []string `json:"related,omitempty"`
	Summary string   `json:"summary,omitempty"`
}

// EvidenceRecord mirrors version.Evidence field for field (D10): which range
// type matched, the introduced/fixed/lastAffected bounds that decided it, and
// the human-readable Reason the version package already computed.
type EvidenceRecord struct {
	RangeType    string `json:"rangeType,omitempty"`
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"lastAffected,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// SkippedRecord is one matcher.Skipped. AdvisoryID is empty exactly when the
// whole package was skipped (matcher.Skipped's own contract), which is also
// what Table's "Not evaluated:" block relies on to tell the two skip kinds
// apart.
// SuppressedRecord is one waived finding (the VEX/ignore feature): the
// full finding, inlined, plus the reason the waiver gave. Inlined rather
// than nested so a consumer already reading FindingRecord fields finds them
// in the same place here, with two extra keys.
// WaivedRecord is one part of a finding a waiver exonerated while the finding
// is still reported (D171): a CVE it bundles or, since schema 45, the id of one
// of two or more records one database gave it (matcher.Finding.WaivableParts).
// CVE holds either. Source is "ignore-file" or "vex", as on SuppressedRecord.
type WaivedRecord struct {
	CVE    string `json:"cve"`
	Reason string `json:"reason"`
	Source string `json:"source"`
}

type SuppressedRecord struct {
	FindingRecord
	Reason string `json:"reason"`
	// Source is which waiver mechanism suppressed this finding —
	// "ignore-file" or "vex" (matcher.Suppressed.Source's own values, D104).
	// No omitempty: an absent source and an empty one would look alike to a
	// consumer, and every SuppressedRecord this package emits sets it, so
	// there is nothing for omitempty to usefully hide.
	Source string `json:"source"`
}

// NotApplicableRecord is one match set aside because its record does not
// apply to the package's platform (D181): the finding it would have been,
// inlined as in SuppressedRecord, plus the reason and its cause. Cause is
// "platform", the only value there is.
type NotApplicableRecord struct {
	FindingRecord
	Reason string `json:"reason"`
	Cause  string `json:"cause"`
}

type SkippedRecord struct {
	Package    PackageRecord `json:"package"`
	AdvisoryID string        `json:"advisoryId,omitempty"`
	// CVEs (schema 21) are the CVE identifiers the skipped advisory names,
	// so a consumer holding a CVE can tell whether this skip leaves it
	// unjudged when advisoryId is an ALAS or GHSA id (matcher.Skipped.CVEs).
	CVEs   []string `json:"cves,omitempty"`
	Reason string   `json:"reason"`
	// Cause is whose data made this incomplete (D36): "target" for the artifact
	// being scanned, "advisory" for the vulnerability record, "coverage" for an
	// ecosystem this database or this build does not handle. A CI policy that
	// wants to fail only on its own broken input filters on `.cause ==
	// "target"`; matching on the reason text instead would break the first time
	// the wording changed, which it did one decision ago.
	//
	// No omitempty: an absent cause and an unclassified one would look alike,
	// and the shape must not vary per record.
	Cause matcher.SkipCause `json:"cause"`
}

// JSON renders res as the Document above and writes it to w as the only
// thing written — `assay scan ... --output json | jq` must see nothing else
// on stdout, so every byte here is the document itself, nothing appended.
//
// This is an additional renderer, not a rewrite of Table: it never calls
// Table, never reuses its wording, and Table's own tests are untouched by
// this file. The counts come from Summarize, the exact function Table calls
// for the same numbers, so JSON and the table cannot drift apart on what
// "evaluated" means.
func JSON(w io.Writer, res matcher.Result, cat cyclonedx.Stats, unread []dirscan.Unread, eol EOLStatus, cov Coverage) (Summary, error) {
	sum := Summarize(res, cat, unread, cov)

	doc := Document{
		SchemaVersion:        schemaVersion,
		Findings:             make([]FindingRecord, 0, len(res.Findings)),
		Skipped:              make([]SkippedRecord, 0, len(res.Skipped)),
		Suppressed:           make([]SuppressedRecord, 0, len(res.Suppressed)),
		NotApplicable:        make([]NotApplicableRecord, 0, len(res.NotApplicable)),
		Unread:               unreadRecords(unread),
		UnidentifiedArchives: sortedUnidentified(cov.UnidentifiedArchives),
		Summary:              sum,
		EOL:                  eol.Record(),
		Coverage:             cov.records(),
		Distro:               cov.Distro,
		InventoryScope:       cov.InventoryScope,
		Packages:             listIf(cov),
		Image:                cov.Image,
		Provenance:           cov.Provenance,
	}
	doc.AssessmentScope = cov.AssessmentScope()
	for _, f := range res.Findings {
		doc.Findings = append(doc.Findings, findingRecord(f))
	}
	for _, s := range res.Suppressed {
		doc.Suppressed = append(doc.Suppressed, SuppressedRecord{
			FindingRecord: findingRecord(s.Finding),
			Reason:        s.Reason,
			Source:        s.Source,
		})
	}
	for _, na := range res.NotApplicable {
		doc.NotApplicable = append(doc.NotApplicable, NotApplicableRecord{
			FindingRecord: findingRecord(na.Finding),
			Reason:        na.Reason,
			Cause:         na.Cause,
		})
	}
	for _, s := range res.Skipped {
		doc.Skipped = append(doc.Skipped, SkippedRecord{
			Package:    packageRecord(s.Package),
			AdvisoryID: s.AdvisoryID,
			CVEs:       s.CVEs,
			Reason:     s.Reason,
			Cause:      s.Cause,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return Summary{}, fmt.Errorf("encode json report: %w", err)
	}
	return sum, nil
}

func findingRecord(f matcher.Finding) FindingRecord {
	// make(..., 0, len(...)), never a nil append target: an empty result must
	// still encode as "ratings": [], the same reasoning Document.Findings and
	// Document.Skipped already follow (TestJSON_EmptyResultHasEmptyArraysNotNull).
	ratings := make([]RatingRecord, 0, len(f.Ratings))
	for _, r := range f.Ratings {
		ratings = append(ratings, RatingRecord{
			Database:       r.Database,
			AdvisoryID:     r.AdvisoryID,
			Severity:       r.Severity.String(),
			Score:          r.Score,
			Fixed:          r.Fixed,
			URL:            r.URL,
			FixState:       ratingFixState(r),
			EPSS:           r.EPSS,
			EPSSPercentile: r.EPSSPercentile,
			EPSSModel:      r.EPSSModel,
			KEV:            r.KEV,
			KEVDateAdded:   r.KEVDateAdded,
			KEVRansomware:  r.KEVRansomware,
			CVSSv2:         r.FromCVSSv2,
			Assessments:    assessmentRecords(r.Assessments),
			VendorWord:     r.Word,
		})
	}
	// Same reasoning as ratings above: an empty result encodes as
	// "enrichment": [], never null.
	enrichment := make([]EnrichmentRecord, 0, len(f.Enrichment))
	for _, e := range f.Enrichment {
		enrichment = append(enrichment, EnrichmentRecord{
			Source:  e.Source,
			Title:   e.Title,
			Summary: e.Summary,
			URL:     e.URL,
			Claims:  e.Claims,
		})
	}
	var waived []WaivedRecord
	for _, wv := range f.Waived {
		waived = append(waived, WaivedRecord{CVE: wv.CVE, Reason: wv.Reason, Source: wv.Source})
	}
	return FindingRecord{
		Waived:             waived,
		Notices:            f.Notices,
		Package:            packageRecord(f.Package),
		MatchedName:        f.MatchedName,
		MatchedViaProvides: f.MatchedViaProvides,
		CrossMappedFrom:    f.CrossMappedFrom,
		FrozenSince:        frozenDate(f),
		Advisory: AdvisoryRecord{
			ID:       f.Advisory.ID,
			Aliases:  f.Advisory.Aliases,
			Upstream: f.Advisory.Upstream,
			Related:  f.Advisory.Related,
			Summary:  f.Advisory.Summary,
		},
		Severity: f.Severity.String(),
		Score:    f.Score,
		Evidence: EvidenceRecord{
			RangeType:    string(f.Evidence.RangeType),
			Introduced:   f.Evidence.Introduced,
			Fixed:        f.Evidence.Fixed,
			LastAffected: f.Evidence.LastAffected,
			Reason:       f.Evidence.Reason,
		},
		AdvisedFix:    f.AdvisedFix,
		FixUnverified: f.FixUnverified,
		Ratings:       ratings,
		Unfixable:     f.Unfixable(),
		FixState:      f.FixState().String(),
		Enrichment:    enrichment,
	}
}

// packageList is the inventory as records, in an order that depends on
// nothing but the records themselves (D120): ecosystem, name, version, purl,
// then everything else a record says, so two records tie only when they are
// the same record and no cataloger's emission order shows through (D194
// review: matcher.locationKey's reasoning, for the same reason).
func listIf(cov Coverage) *[]PackageRecord {
	if !cov.ListPackages {
		return nil
	}
	return packageList(cov.Packages)
}

func packageList(pkgs []pkgmeta.Package) *[]PackageRecord {
	out := make([]PackageRecord, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, packageRecord(p))
	}
	// rest is every field the first four keys leave out, in one string. A
	// record marshals the same way every time, and what matters here is
	// that equal strings mean equal records, not what the order between
	// two such strings means.
	rest := make([]string, len(out))
	for i, r := range out {
		b, _ := json.Marshal(struct {
			Source    *SourceRecord
			Locations []LocationRecord
		}{r.Source, r.Locations})
		rest[i] = string(b)
	}
	order := make([]int, len(out))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := out[order[i]], out[order[j]]
		switch {
		case a.Ecosystem != b.Ecosystem:
			return a.Ecosystem < b.Ecosystem
		case a.Name != b.Name:
			return a.Name < b.Name
		case a.Version != b.Version:
			return a.Version < b.Version
		case a.PURL != b.PURL:
			return a.PURL < b.PURL
		}
		return rest[order[i]] < rest[order[j]]
	})
	sorted := make([]PackageRecord, len(out))
	for i, at := range order {
		sorted[i] = out[at]
	}
	return &sorted
}

func packageRecord(p pkgmeta.Package) PackageRecord {
	pr := PackageRecord{
		Name:      p.Name,
		Version:   p.Version,
		Ecosystem: p.Ecosystem,
		PURL:      p.PURL,
	}
	if p.Source != nil {
		pr.Source = &SourceRecord{Name: p.Source.Name, Version: p.Source.Version}
	}
	for _, l := range p.Locations {
		lr := LocationRecord{Path: l.Path, EntryPath: l.EntryPath, LayerDigest: l.LayerDigest, Install: l.Install}
		if l.OwnedBy != nil {
			lr.OwnedBy = &OwnerRecord{Name: l.OwnedBy.Name, Version: l.OwnedBy.Version}
		}
		pr.Locations = append(pr.Locations, lr)
	}
	return pr
}

// ratingFixState keeps one rating's two fix columns from contradicting each
// other in the document.
//
// A rating that names a fixed version IS fixed, whatever its FixState field
// happens to hold. Match sets the two together (matcher.fixStateOf), but
// matcher.go explicitly allows a Finding built any other way, and a
// "fixed" of 2.0.0 beside a "fixState" of unknown is not something a consumer
// can act on — it would have to decide which of the two this document meant.
// Derived rather than trusted, which is D13's reason for deriving anything: two
// copies of one fact can disagree, and here the disagreement would be
// published.
// assessmentRecords reshapes matcher.Assessment for the document. nil stays
// nil so omitempty drops the key from every rating that carries none.
func assessmentRecords(as []matcher.Assessment) []AssessmentRecord {
	if len(as) == 0 {
		return nil
	}
	out := make([]AssessmentRecord, 0, len(as))
	for _, a := range as {
		out = append(out, AssessmentRecord{
			Scorer:      a.Scorer,
			Type:        a.Type,
			Version:     a.Version,
			Vector:      a.Vector,
			Severity:    a.Severity.String(),
			Score:       a.Score,
			StatedScore: a.StatedScore,
		})
	}
	return out
}

func ratingFixState(r matcher.Rating) string {
	if r.Fixed != "" {
		return advisory.FixStateFixed.String()
	}
	return r.FixState.String()
}

// frozenDate renders Finding.FrozenSince as a full-date, or "" for a live key
// so omitempty drops it. A date, not a timestamp: the freeze time is a key's
// upstream date (its provider's KeyAsOf, or DataAsOf), and the day is what a
// reader weighs (D110).
func frozenDate(f matcher.Finding) string {
	return dateOnly(f.FrozenSince)
}
