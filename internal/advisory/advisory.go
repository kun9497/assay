// Package advisory holds the normalized vulnerability record. The shape follows
// the OSV schema (D1): every provider converts into this rather than the store
// growing a variant per source, which is what makes a KISA provider possible.
package advisory

import "time"

// Kind separates vulnerability reports from malicious-package reports. Only
// KindVulnerability is ingested today (D15), but the field is stored from the
// start because adding one later means rebuilding the database.
type Kind string

const (
	KindVulnerability Kind = "vulnerability"
	KindMalicious     Kind = "malicious"
)

type Advisory struct {
	ID       string   `json:"id"`       // CVE-… | GHSA-… | GO-… | ALPINE-… | KVE-…
	Database string   `json:"database"` // the record's own namespace: "GHSA" | "PYSEC" | "GO" | "ALPINE" | … (D25)
	Aliases  []string `json:"aliases,omitempty"`
	Upstream []string `json:"upstream,omitempty"` // OSV 1.7 puts the CVE link here, not in Aliases (D3)
	// Related is OSV's `related` field, kept ONLY when the record is
	// distro-authored (D3 revised by D71 decision 1, scoped in
	// osv.distroAuthored). AlmaLinux's ALSA records carry their CVE nowhere
	// else at all -- aliases and upstream are empty on every one measured
	// 2026-08-19 -- so without this an Alma finding would ship with zero
	// ratings, silently. The scope stays narrow on purpose: GHSA and RUSTSEC
	// also populate `related`, but for genuinely different, merely similar
	// advisories, and a global read would fabricate an alias join between two
	// distinct vulnerabilities.
	//
	// Additive, no schema bump: a database built before this field existed
	// simply decodes it as empty, and `assay db update` rebuilds every
	// advisory from its provider on every run, so the next nightly populates
	// it corpus-wide without a migration step.
	Related  []string   `json:"related,omitempty"`
	Source   string     `json:"source"` // "osv" | "kisa"
	Kind     Kind       `json:"kind"`
	Summary  string     `json:"summary,omitempty"`
	Modified time.Time  `json:"modified,omitempty"`
	Affected []Affected `json:"affected"`
	Severity []Severity `json:"severity,omitempty"` // CVSS vectors, banded at query time (D13)
}

type Affected struct {
	Ecosystem string   `json:"ecosystem"` // "Go" | "npm" | "PyPI" | "Alpine:v3.19" (D6)
	Name      string   `json:"name"`
	Ranges    []Range  `json:"ranges,omitempty"`
	Versions  []string `json:"versions,omitempty"` // enumerated; the only data when Ranges is empty
	// ModuleStream scopes this entry to one RPM module stream, as
	// "name:stream" ("nodejs:18", "container-tools:rhel8"), or "" for an
	// ordinary entry (D80). The spelling is distro-local — Red Hat's
	// "container-tools:rhel8" and Oracle's "container-tools:ol8" are
	// different strings on purpose, because their fixed EVRs are different
	// builds and must never judge each other's packages. The matcher applies
	// entries with a stream only to packages installed FROM that stream
	// (Package.ModuleStream, read from RPMTAG_MODULARITYLABEL) and
	// stream-less entries only to non-modular packages: a module build and a
	// mainline build of the same package are on different fix timelines, and
	// ordering one against the other is the unsound comparison D47 refused.
	// Additive like Related (D71) — advisories are rebuilt from providers on
	// every db build, so no schema bump.
	ModuleStream string `json:"module_stream,omitempty"`
	// CrossMappedFrom names the ecosystem key this entry was mirrored from
	// (D108), e.g. "SLES:15.SP6", or "" for an ordinary entry. openSUSE Leap
	// 15.x is built from the SLE 15 SPx binaries on the same 150600
	// codestream with the same EVR numbering, so an SLE codestream advisory
	// answers a Leap query for a shared package; this field discloses that the
	// fixed version named is the SLE (often LTSS-channel) build, which a free
	// openSUSE Leap user may not obtain directly. Additive like
	// ModuleStream/Related — advisories rebuild from providers on every db
	// build, so no schema bump.
	CrossMappedFrom string `json:"cross_mapped_from,omitempty"`
	// Severity is this entry's own rating, for a record that rates its
	// packages separately (OSV's affected[].severity) and nowhere as a
	// whole. It applies to this package alone: read as the record's, a
	// Critical on one package rated every other package the record names
	// Critical too (QA 2026-12-03 C9). The matcher reads it in place of
	// Advisory.Severity for a finding on this entry. Additive like
	// ModuleStream -- advisories rebuild from providers on every db build.
	Severity []Severity `json:"severity,omitempty"`
	// Arches names the platform architectures this entry applies to, or
	// none for every one. Oracle's OVAL gates each fix on the installed
	// system's architecture ("Oracle Linux arch is x86_64"), and a fix it
	// states for x86_64 alone says nothing about an aarch64 system: read
	// arch-blind, ELSA-2026-13284's x86_64-only LibRaw fix was reported on
	// aarch64 too (QA 2026-12-03 L4). The matcher applies the entry to a
	// package whose system architecture is one of these, or is unknown.
	// Additive like ModuleStream.
	Arches []string `json:"arches,omitempty"`
	// Imports names the import paths a Go record writes this entry against
	// (OSV's ecosystem_specific.imports[].path), or none when the record
	// states none or the database predates the field. The Go database splits
	// one module into several entries, one per import path or per release
	// line, each open from version 0, and only these paths tell the two
	// apart: CometBFT's GO-2025-3442 lists [0, 0.38.17) for .../blocksync and
	// [0, 1.0.1) for .../internal/blocksync, a package 0.38 does not have
	// (QA 2026-12-04 C8). The matcher reads them only to say why it cannot
	// advise a version; they never decide a verdict, because the scan does
	// not know which packages of a module a build imports. Additive like
	// ModuleStream.
	Imports []string `json:"imports,omitempty"`
	// GoPlatforms is the platforms a Go record limits this entry to, one
	// element per import the record lists (OSV's
	// ecosystem_specific.imports[].goos / goarch), or none when the entry
	// applies everywhere (D181). It is set only when EVERY import of the
	// entry states a condition: an entry with one unconditioned import
	// applies on every platform through that import, and the scan does not
	// know which imports a build uses. GO-2026-6604 limits both of its
	// imports to windows; read without it, a Windows-only standard-library
	// flaw was reported critical on every Linux binary. The matcher reads it
	// against the platform a Go binary's build info states
	// (pkgmeta.Package.GoOS / GoArch) and applies the entry when that is
	// unknown. Additive like ModuleStream: a database built before the field
	// reads as "applies everywhere", which is what it did.
	GoPlatforms []GoPlatform `json:"go_platforms,omitempty"`
	// NoticeCVEs is the CVEs a security notice states for THIS entry's
	// release (D172 revised 2026-12-11), and NoticeScoped says the notice
	// stated such a list at all, so "the list is empty" and "there is no
	// list" stay different facts. A USN covers several Ubuntu releases and
	// its record's upstream is the union of every release's CVEs;
	// Canonical's record also gives each release its own list
	// (affected[].database_specific.cves_map). Read by the union, a jammy
	// row carried and was rated by CVEs that exist only on 25.10, and was
	// never folded into the findings it duplicates, because a CVE that does
	// not apply to the release is by definition not reported for it. The
	// matcher narrows a scoped notice's identifiers to this list. Additive
	// like ModuleStream.
	NoticeCVEs   []string `json:"notice_cves,omitempty"`
	NoticeScoped bool     `json:"notice_scoped,omitempty"`
}

// GoPlatform is one import's platform condition in a Go record: the GOOS
// values and the GOARCH values it is limited to. An empty list is no limit on
// that axis.
type GoPlatform struct {
	GOOS   []string `json:"goos,omitempty"`
	GOARCH []string `json:"goarch,omitempty"`
}

// RangeType mirrors OSV. GIT ranges carry commit SHAs, not versions, and must
// never reach a Comparer.
type RangeType string

const (
	RangeSemver    RangeType = "SEMVER"
	RangeEcosystem RangeType = "ECOSYSTEM"
	RangeGit       RangeType = "GIT"
)

type Range struct {
	Type   RangeType `json:"type"`
	Events []Event   `json:"events"`
	// FixState says WHY a range carries no `fixed` event (D52). It is stored
	// only on fix-less ranges: a range that has a `fixed` event is fixed by
	// construction, and storing that separately would be a second copy of a
	// fact the events already carry — one that a later ingestion bug could make
	// disagree with them. Derived at query time instead (D13).
	FixState FixState `json:"fix_state,omitempty"`
	// DatabaseSpecific carries what a provider's own range said that OSV's
	// events cannot (QA 2026-12-02 A6, D1 revised 2026-12-04). Nil on every
	// range whose source speaks OSV's semantics, which is all but one.
	DatabaseSpecific *RangeSpecific `json:"database_specific,omitempty"`
}

// RangeSpecific is an Assay extension of OSV's range, kept in the record's own
// database_specific object so an OSV reader that does not know it still reads
// the standard events with their standard meaning.
type RangeSpecific struct {
	// IntroducedOperation is the vendor's operator for the lower bound,
	// verbatim. Azure Linux's OVAL writes "greater than" (strict), which OSV's
	// introduced (always inclusive) cannot say; the event keeps the bound and
	// this keeps the operator, so a build at exactly the bound is not
	// affected. Any other value, or none, is OSV's inclusive introduced.
	IntroducedOperation string `json:"introduced_operation,omitempty"`
}

// IntroducedOperationGreater is the OVAL spelling of a strict lower bound.
const IntroducedOperationGreater = "greater than"

// ExclusiveIntroduced reports whether r's introduced bound excludes the
// version it names. Only a range whose provider recorded a strict operator
// does; nil-safe, so every OSV-sourced range answers false.
func (r Range) ExclusiveIntroduced() bool {
	return r.DatabaseSpecific != nil && r.DatabaseSpecific.IntroducedOperation == IntroducedOperationGreater
}

// FixState distinguishes "the vendor has decided never to fix this" from "no
// fix yet" (D52). The two read alike in a report and mean opposite things to
// whoever has to act: one leaves only mitigation or removal, the other is a
// reason to watch the CVE.
//
// Spellings follow grype (D18) so a differential run compares field to field.
type FixState string

const (
	// FixStateUnknown is a state rather than a default (the discipline D17 sets
	// for severity). A fix-less range from a source that does not publish a
	// reason gets this and keeps it: every provider except Red Hat's and
	// SUSE's CSAF VEX feeds (D52, D77) is in that position today, and coercing
	// them to NotFixed would put words in their mouth — OSV records that no
	// fix is known, not that a vendor intends one.
	//
	// A STORED range spells it as the empty string, which is what the zero
	// value and `omitempty` give for free; unknown is the overwhelmingly common
	// case and a word repeated across a million records is real bytes on a
	// database that already runs 1.07 GB. Readers get the word instead —
	// matcher.fixStateOf resolves it — so nothing outside the store has to know
	// that "" and "unknown" are the same answer.
	FixStateUnknown FixState = "unknown"
	// FixStateNotFixed is affected with no fix available yet.
	FixStateNotFixed FixState = "not-fixed"
	// FixStateWontFix is affected and the vendor has said it will stay that
	// way. Requires positive evidence — nothing derives it.
	FixStateWontFix FixState = "wont-fix"
	// FixStateUndetermined is a range the distribution has not judged
	// (D188): Debian's tracker records the package and the CVE together and
	// says it is not known whether the package is affected. It is not
	// "affected, no fix yet" and not "not affected"; it is the absence of
	// either statement, from a vendor that publishes both. Requires positive
	// evidence, as wont-fix does: the tracker's own word, Red Hat's
	// under_investigation status, or builds a provider can show the feed's
	// fixes do not decide -- Photon's sub-release line above its last stated
	// fix (D96), an Oracle epoch no definition names below another line's
	// fix (D144). Those two close their range with a limit.
	FixStateUndetermined FixState = "undetermined"
	// FixStateFixed is never stored; it is what a range with a `fixed` event
	// resolves to at query time. It exists so the five states a report can show
	// are all named in one place.
	FixStateFixed FixState = "fixed"
)

// String resolves the store's empty spelling of unknown to the word.
//
// Every renderer goes through here rather than converting with string(), so a
// value that reached one without passing matcher.fixStateOf — a Finding built
// by hand, a provider that forgot the field — still comes out as one of the
// four states. The JSON document promises exactly that and no omitempty to
// hide behind, and a promise held only on the paths someone remembered is not
// one a consumer can code against.
func (s FixState) String() string {
	if s == "" {
		return string(FixStateUnknown)
	}
	return string(s)
}

// Event carries exactly one populated field. LastAffected is an inclusive upper
// bound; Fixed is exclusive. Conflating them shifts every boundary by one
// version.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

type Severity struct {
	Type  string `json:"type"`  // CVSS_V2 | CVSS_V3 | CVSS_V4
	Score string `json:"score"` // the vector string
	// Source is who the record says wrote this entry, where it says (D192).
	// Ubuntu's OSV records label each one: "NVD" or "CNA" on a vector it
	// copied, "SELF" on its own priority word. Dropped until now, every
	// vector in a distribution's record was shown as that distribution's
	// score: "UBUNTU critical (9.8)" for NVD's vector, beside Ubuntu's own
	// "low". Kept as written (D13); nothing reads it to decide a band.
	Source string `json:"source,omitempty"`
}

// Rating is one authority's assessment of one CVE, stored independently of
// any advisory record.
type Rating struct {
	CVE      string     // "CVE-2026-39822"
	Source   string     // "NVD"
	Severity []Severity // the same (Type, Score) pairs an Advisory carries
	URL      string     // where a reader can check the claim

	// D86: exploit-likelihood and known-exploitation live in TYPED fields,
	// never in Severity[]. A probability is not a severity opinion: encoded
	// as a Severity.Score it would enter band ordering, the disagreement
	// marker and beats()'s tie-break, and its safety would rest on
	// severity.Of failing to parse it — one vendorSeverityWords entry away
	// from a silent band (the measured hazard). Typed fields are invisible
	// to every band computation by construction. All additive: the ratings
	// bucket stores JSON, so N-1 seeds and v9 databases decode with zero
	// values and no schema bump.

	// EPSS is FIRST.org's exploit-probability for this CVE (0..1), with its
	// population percentile and the model version that scored it — stored
	// losslessly (D13) because scores are only comparable within one model
	// version, and a retrain re-scores the whole corpus at once.
	EPSS           float64 `json:",omitempty"`
	EPSSPercentile float64 `json:",omitempty"`
	EPSSModel      string  `json:",omitempty"`

	// KEV marks membership in CISA's Known Exploited Vulnerabilities
	// catalog. KEVDateAdded is when CISA listed it; KEVRansomware is CISA's
	// "Known"/"Unknown" verbatim (two values measured, stored as-is rather
	// than a bool so a third value arrives as data, not a parse failure).
	// The catalog's dueDate is deliberately NOT stored: it is a US federal
	// compliance deadline (BOD 22-01), not a technical fact about the
	// vulnerability, and surfacing it unlabelled misreads as remediation
	// info.
	KEV           bool   `json:",omitempty"`
	KEVDateAdded  string `json:",omitempty"` // "2021-11-03"
	KEVRansomware string `json:",omitempty"` // "Known" | "Unknown"

	// Assessments says who wrote each vector in Severity (QA 2026-12-04 H5,
	// D27 revised). Source above is the database that DISTRIBUTED the rating
	// ("NVD"); NVD's API also distributes CNA scores beside NIST's own, and
	// each metric names its scorer ("nvd@nist.gov" or a CNA's email/UUID)
	// and whether it is that record's Primary or a Secondary assessment.
	// Without this, CVE-2023-52636 (NIST 5.5, a CNA 8.2) stored as two bare
	// vectors under "NVD" and the report could not say which one NIST wrote
	// - the question D27 promised to answer.
	//
	// Kept BESIDE Severity, never instead of it: Severity is still every
	// vector, and severity.Highest over it is still what sets the band (D25),
	// so the gate reads exactly what it read before. Additive and omitempty
	// for the D86 reason: a database built before this field decodes with
	// none, and every renderer then omits the attribution.
	Assessments []Assessment `json:",omitempty"`
}

// Assessment is one scorer's CVSS metric as the distributing feed carried it,
// stored losslessly (D13): the stated base score and severity are kept even
// though the band shown is re-derived from Vector at query time.
type Assessment struct {
	Scorer       string  `json:"scorer,omitempty"`       // "nvd@nist.gov", a CNA's address or UUID
	Type         string  `json:"type,omitempty"`         // "Primary" | "Secondary", verbatim
	Version      string  `json:"version,omitempty"`      // the CVSS version as stated: "2.0", "3.1", "4.0"
	Vector       string  `json:"vector,omitempty"`       // the vector string, as in Severity
	BaseScore    float64 `json:"baseScore,omitempty"`    // the score the feed stated
	BaseSeverity string  `json:"baseSeverity,omitempty"` // the feed's own word: "MEDIUM"
}
