// Package matcher decides whether an installed package is affected by a stored
// advisory, and records why.
package matcher

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
	"github.com/kun9497/assay/internal/version"
)

type Finding struct {
	Package  pkgmeta.Package
	Advisory advisory.Advisory
	// AdvisedFix is the version that clears every record grouped into this
	// finding, set only when that is higher than the displayed record's own
	// fix (Evidence.Fixed), and "" otherwise (D185). One finding can group
	// two vulnerabilities fixed at different versions: path-to-regexp 0.1.7
	// was one row "fixed 0.1.10" while the second CVE in it is fixed at
	// 0.1.13, so the upgrade the report named left the finding in place.
	// Evidence and Ratings are untouched: each record still says what it
	// says, and this is the remediation for the row as a whole.
	AdvisedFix string
	// FixUnverified (D197) is set when the finding names a fix and no
	// version the grouped records state clears every record that shares an
	// identifier with it: at the fix shown, a re-scan still reports this
	// vulnerability through another record, or through another window of
	// the same one. The fix stays as the displayed record's own statement;
	// this says it is not the whole answer.
	FixUnverified bool
	// Evidence is on the type, not in a log line, because explainability is
	// goal #1 and anything left to logging effectively does not exist (D10).
	Evidence version.Evidence
	// MatchedName is the package name that reached the advisory. It differs
	// from Package.Name when the advisory was written against the source
	// package (D8) — an openssl advisory matching libssl3. Without it the
	// report claims a package is vulnerable and gives the reader no way to
	// check the claim against the advisory they look up.
	//
	// It lives here rather than on version.Evidence because the version package
	// compares versions; which name reached the advisory is a matcher fact.
	MatchedName string
	// MatchedViaProvides reports whether MatchedName was reached through the
	// apk provides bridge (D95) rather than through D8's source-package
	// indirection. Both leave MatchedName != Package.Name, and a renderer
	// that cannot tell them apart mislabels one as the other — explain.go's
	// and sarif.go's own "(source package, D8 ...)" wording would otherwise
	// say so for a Liberica JDK finding whose installed package's own D8
	// origin is itself, not the name that matched.
	//
	// A typed bool rather than inferred from Evidence.Reason's free text:
	// Reason is prose for a human, not a signal a renderer should parse, and
	// grepping it for "provides" would be the exact "helper is covered,
	// nothing calls it" shape one layer further in if the wording ever
	// changed. Match is the only legitimate constructor; the zero value
	// (false) is correct for every finding that is not a provides join.
	MatchedViaProvides bool
	// CrossMappedFrom is the ecosystem key the matched advisory entry was
	// mirrored from (D108), e.g. "SLES:15.SP6", or "" for an ordinary match.
	// A matcher fact like MatchedName: read off the matched Affected at match
	// time so a renderer can disclose that a Leap finding's fixed version is
	// the SLE codestream (often LTSS-channel) build. Match is the only
	// constructor that sets it; the zero value ("") is correct for every
	// non-mirrored finding.
	CrossMappedFrom string
	// FrozenSince is when the matched entry's ecosystem key was last current,
	// if a seeded build carried that key forward from yesterday's database
	// because the upstream stopped serving it (D110), or the zero time for a
	// live key. It is the D108 disclosure again for a different reason: the
	// finding is real, but the data behind it will never be refreshed, and a
	// reader must not take it for as-current as the rest of the report (D12).
	//
	// Unlike CrossMappedFrom it is not on the record. The build writes it to
	// Meta.Providers[*].Frozen keyed by ecosystem, so Match reads it from the
	// store's Meta once and looks the matched entry's key up. Match is the
	// only constructor that sets it.
	FrozenSince time.Time
	// Severity and Score are derived from the advisory's own CVSS vectors at
	// match time (D13), never read from a value baked in when the database
	// was built. A record carrying several vectors is banded by the highest
	// of them (severity.Highest) — a finding is as severe as its worst
	// rating, and taking the first vector would make the result depend on
	// OSV's serialization order rather than on the vulnerability. Advisories
	// with no scorable vector — roughly a quarter of the live database —
	// carry Severity == severity.Unknown, never a coerced low band (D17).
	//
	// Match is the only legitimate constructor of Finding, and it always sets
	// both fields. Building one any other way (tests included) must set them
	// explicitly: the zero value of Band is None, a real rating of 0.0, so an
	// unset Severity silently claims "rated harmless" rather than "unrated" —
	// and unlike Unknown, None sits inside the --fail-on ordering and escapes
	// Summary.UnknownSeverity, so the omission would be invisible to both.
	Severity severity.Band
	Score    float64
	// Ratings is what every database that described this vulnerability said
	// about it (D25). Never empty on a finding Match produced: a single-source
	// finding carries one rating, so no renderer has to tell "no source said
	// anything" apart from "we dropped them".
	//
	// As with Severity above, Match is the only legitimate constructor, and a
	// Finding built any other way — tests included — must populate this. The
	// zero value is an empty slice, which is the one state the renderers are
	// entitled to assume cannot happen.
	//
	// Severity and Score above are the highest across these, and Advisory and
	// Evidence are the record that set it. Keeping the rest is not a display
	// nicety — the sources land on different bands in 5,693 of the 8,893
	// measured multi-record groups, so a report that showed one source's
	// answer would be quietly presenting one authority's opinion as the
	// answer.
	Ratings []Rating
	// Identifiers is every name this finding answers to: the ID, aliases and
	// upstream of every record that joined it, sorted, including the displayed
	// advisory's own ID. A renderer showing "also known as" excludes whichever
	// one it is displaying; a lookup by identifier matches against the lot.
	//
	// It has to live on the finding rather than be read off Advisory, because
	// merging records is what D25 does: the moment two records become one
	// finding, the identifiers of the record that did not win stop being
	// reachable through Advisory. That was a real regression — a PYSEC ID
	// printed in the JSON's own ratings array could not be fed back to
	// --explain, which answered exit 2 for a scan that ran perfectly.
	//
	// Drawn from BOTH aliases and upstream (D3), unlike the grouping key,
	// which deliberately excludes upstream because OSV defines it as "derived
	// from" rather than "the same as". This is display and lookup, not
	// identity: showing a reader one extra identifier is noise, failing to
	// resolve one they were just handed is a defect.
	Identifiers []string
	// Bundled is the CVEs this finding stands for without being any one of
	// them (D171): the CVE ids a joined record lists only in `related`, the
	// shape of an errata -- an ALAS, ELSA, RLSA, ALSA or Bodhi update that
	// fixes several CVEs at once -- less any the finding also carries as its
	// own id, alias or upstream. Sorted, upper-cased. Empty for a record that
	// IS one vulnerability, which is every record outside those feeds.
	//
	// A waiver reads it: a statement about one bundled CVE says nothing
	// about its siblings, so it waives that CVE (Waived) and leaves the
	// finding standing until every bundled CVE is waived. Identifiers alone
	// cannot say this -- it holds the bundled CVEs beside the finding's own
	// names, and a waiver matched against the lot took one CVE's
	// exoneration for the whole update's.
	Bundled []string
	// Waived is the bundled CVEs a waiver has exonerated on a finding that
	// is still reported because others remain (D171), in the order they
	// were waived. Set by the waiver passes in scancmd, never by Match.
	Waived []Waived
	// bundle is the CVEs each joined record bundles, gathered while records
	// join; Bundled is that list, deduplicated and sorted. Cut record by
	// record (bundleOf), not from the finding's names as a whole: see
	// bundleOf. No renderer reads it.
	bundle []string
	// aliases is, while records join, the names each joined record gives
	// the one CVE it is (soleCVE): name, CVE, name, CVE, upper-cased.
	// aliasOf is the map built from it once the finding is whole, and only
	// for a finding that bundles something -- one in ten thousand, so the
	// rest carry no map. Read by BundledCVE and BundledNames. An entry of
	// "" is a name two records give two different CVEs: it names neither.
	// Never written after Match returns.
	aliases []string
	aliasOf map[string]string
	// members is, while records join, the database and id of each joined
	// record and whether it names more than one CVE as what it is
	// (noteMember). siblings is the ids of every record of a database that
	// gave the finding two or more such records (siblingsOf), sorted, set
	// once the finding is whole (C1, 2026-12-28). OSV exports aliases as a
	// closure, so two GitHub advisories one Go report covers name each other
	// and both CVEs and join into one finding; each is still its own
	// advisory, and a waiver naming one says nothing of the other. Read by
	// BundledCVE, WaivableParts and FullyWaived. Empty for every finding in
	// which no database speaks twice.
	members  []string
	siblings []string
	// noticed is, while records join, the notices each joined record lists
	// in `related` (relatedNoticesOf), and selfNoticed the notices a joined
	// record is or names as its own. relatedNotices is the first less the
	// second, set once the finding is whole and read by RelatedNotice. All
	// three are empty outside Ubuntu's per-CVE records.
	noticed        []string
	selfNoticed    []string
	relatedNotices []string
	// pkg is the position in Target.Packages this finding is for.
	pkg int
	// Notices is the distributor notices (USN, DSA, DLA) that announced this
	// finding's fix and said nothing it does not (D172, foldRollups).
	Notices []string
	// Enrichment is what other authorities wrote ABOUT this vulnerability in
	// prose — KISA's Korean headline, overview and notice link — joined on the
	// CVE exactly the way Ratings are (D3).
	//
	// It is display copy and nothing else, and that is the property to hold
	// hardest here: Severity, Score, the report's summary counts and every
	// exit code must be identical to the same scan against a database with no
	// enrichment at all. KISA describes much of its corpus in prose with no
	// ecosystem and no package name, so anything here that could move a gate
	// would be a source that cannot say which package is affected deciding
	// whether CI passes.
	//
	// Empty on most findings — the measured overlap between KISA's corpus and
	// the advisories this tool holds is 413 CVEs, 2.4% — so unlike Ratings,
	// absence is the ordinary case and a renderer must read nothing into it.
	Enrichment []Enrichment
}

// Unfixable reports whether NO source on this finding named a version to
// upgrade to (D48).
//
// It reads Ratings rather than Evidence.Fixed, and that is the whole
// distinction: Evidence carries the bound on the record that set the severity,
// so a finding whose winning record has no fix while another source does would
// look unfixable when it is not. A reader can act on any source's fix.
//
// The name describes the reader's situation, not a claim about the vendor.
// Red Hat's CSAF VEX feed states it outright — 1,278,384 of its affected
// entries are "affected at every version, nothing to upgrade to" (D48) — but
// another source may simply never have recorded one. Either way there is no
// version this report can tell anyone to move to, which is what the gate and
// the FIXED IN column both say.
//
// Ratings is never empty on a Match-produced finding, so the loop cannot
// return true vacuously for one. A Finding built any other way must populate
// it, for the reason the field's own doc gives.
func (f Finding) Unfixable() bool {
	for _, r := range f.Ratings {
		if r.Fixed != "" {
			return false
		}
	}
	return true
}

// Enrichment is one authority's prose about the vulnerability a finding
// describes: a headline, an overview, and somewhere to read the rest.
//
// Deliberately not a Rating. A Rating carries a band and a score and can raise
// Finding.Severity; this carries neither and can raise nothing (D3).
//
// It also drops advisory.Enrichment's own CVE field. A finding is reached
// through any of the identifiers it answers to, and which one of them the
// prose happened to be filed under is not a fact a reader of the report can
// act on — while keeping it would make two records that say exactly the same
// thing (one KISA notice naming several CVEs produces one record per CVE)
// render as two, purely because the finding carried both CVEs.
type Enrichment struct {
	// Source is the authority that wrote it — "KISA" — the same name the store
	// keys the record under, so a report can say who is speaking rather than
	// presenting unattributed prose.
	Source  string
	Title   string
	Summary string
	URL     string
	// Claims is how many vulnerabilities the notice this came from named
	// (D33). Carried through to the report because a notice naming a thousand
	// CVEs and one naming this CVE alone render identically without it, and
	// the first is a monthly bulletin rather than prose about this finding.
	Claims int
}

// Rating is one database's assessment of one vulnerability: what GHSA said, as
// distinct from what PYSEC said about the same CVE.
type Rating struct {
	// Database is the database that authored the record — "GHSA", "PYSEC",
	// "GO", "ALPINE" — not the provider that fetched it. Both exist and they
	// differ: Advisory.Source is "osv" for every record here.
	Database   string
	AdvisoryID string
	Severity   severity.Band
	Score      float64
	// FromCVSSv2 says Severity and Score came from a CVSS v2 vector, the
	// fallback D156 uses when nothing else in this record scores. Carried so
	// a reader can see a band rests on the older metric (D10).
	FromCVSSv2 bool
	// Fixed is the fixed version THIS record gives, which is why the field is
	// on the rating and not on the finding. Taking it from the winning record
	// would make every source appear to agree about remediation when measured
	// disagreement is the common case.
	//
	// Empty on an annotation (D27). NVD was asked what a CVE is worth, not
	// which version fixes this package - filling it from the finding's own
	// evidence would have the report claim NIST published a remediation it
	// never published.
	Fixed string
	// URL is where a reader can check this rating, empty for an OSV record
	// because the advisory is already named. An annotation has no advisory to
	// name, so without this the per-source breakdown asserts what NIST says and
	// offers nowhere to verify it - explainability is goal #1, and it applies
	// to the sources as much as to the match.
	URL string
	// FixState is what THIS record says about a fix existing, on the same
	// reasoning that puts Fixed here rather than on the finding: two databases
	// describing one CVE routinely disagree, and one of them saying "the vendor
	// will never fix this" is a fact about that database's record, not about
	// the vulnerability (D52).
	//
	// FixStateFixed when Fixed is populated. Otherwise whatever the matched
	// range stated, which is FixStateUnknown for every source but Red Hat's
	// CSAF VEX feed — those record that no fix is known without saying why.
	FixState advisory.FixState
	// NoSeverityOpinion marks a source that expressed none — an annotation
	// carrying zero Severity entries (D86: EPSS/KEV). A probability is not a
	// severity opinion, and the disagreement marker must not fire because an
	// opinionless source "differs" from a rated one. Inverted so the zero
	// value is correct for every matched record and every NVD annotation:
	// only the exceptional row sets it.
	NoSeverityOpinion bool
	// D86: typed exploit-likelihood fields, copied verbatim from the stored
	// rating. Never consulted by band ordering — see advisory.Rating's own
	// comment for why they are typed rather than Severity-encoded.
	EPSS           float64
	EPSSPercentile float64
	EPSSModel      string
	KEV            bool
	KEVDateAdded   string
	KEVRansomware  string
	// Assessments attributes this rating's vectors to the scorers that wrote
	// them (QA 2026-12-04 H5, D27 revised): NIST's Primary and a CNA's
	// Secondary arrive under one Database ("NVD"), and Severity/Score above
	// are the highest across them, as before. Display only - nothing reads it
	// to decide a band, so the verdict is exactly what it was without it.
	// Empty for a database built before the field. Since D192 a matched
	// record's rating carries them too, where the record says who wrote each
	// of its entries (Ubuntu's does): the vectors it copied from NVD or the
	// CNA, and its own word.
	Assessments []Assessment
	// Word is the vendor's severity word when that word, and no vector, set
	// Severity (D192): Score is then the band's representative number, which
	// the vendor did not publish.
	Word string
}

// Assessment is one scorer's vector with the band derived from it at query
// time (D13), beside the score the feed itself stated.
type Assessment struct {
	Scorer      string // "nvd@nist.gov", or the CNA's address or UUID
	Type        string // "Primary" | "Secondary", verbatim
	Version     string // "3.1"
	Vector      string
	Severity    severity.Band
	Score       float64
	StatedScore float64 // what the feed said; 0 when it said nothing
	// Word says Vector is a word and no vector (D192): a record's own
	// priority or severity word. Severity is the band it names; Score is 0.
	Word bool
}

// assessmentsOf derives each stored assessment's band from its own vector,
// with the same scorer the rating's band comes from, so a row cannot
// disagree with the aggregate about what one vector is worth. Ordered
// Primary first, then by scorer, newest version and vector, so the report
// does not depend on the order NVD happened to list them in.
func assessmentsOf(as []advisory.Assessment) []Assessment {
	if len(as) == 0 {
		return nil
	}
	out := make([]Assessment, 0, len(as))
	for _, a := range as {
		// HighestDetail over the one vector, not severity.Of: it is the
		// path the rating's own band took, including D156's v2 fallback,
		// which Of alone does not score. Unscorable is (Unknown, 0).
		band, score, _ := severity.HighestDetail([]string{a.Vector})
		out = append(out, Assessment{
			Scorer:      a.Scorer,
			Type:        a.Type,
			Version:     a.Version,
			Vector:      a.Vector,
			Severity:    band,
			Score:       score,
			StatedScore: a.BaseScore,
		})
	}
	rank := func(t string) int {
		switch t {
		case "Primary":
			return 0
		case "Secondary":
			return 1
		}
		return 2
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := rank(a.Type), rank(b.Type); ra != rb {
			return ra < rb
		}
		if a.Scorer != b.Scorer {
			return a.Scorer < b.Scorer
		}
		if a.Version != b.Version {
			return a.Version > b.Version
		}
		return a.Vector < b.Vector
	})
	return out
}

// KnownExploited returns the KEV-carrying rating, if any source attached one
// (D86). One accessor rather than renderers walking Ratings, so the gate and
// every renderer agree on what "on the KEV list" means.
//
// A rating attached for a bundled CVE that a waiver has exonerated is not
// counted (QA 2026-12-03 A4): the errata is still reported for its other
// CVEs, but the waived one's KEV listing no longer speaks for it.
func (f Finding) KnownExploited() (Rating, bool) {
	for _, r := range f.Ratings {
		if r.KEV && !f.waivedRating(r) {
			return r, true
		}
	}
	return Rating{}, false
}

// waivedRating reports whether r was attached for a bundled CVE a waiver
// has exonerated on this finding.
func (f Finding) waivedRating(r Rating) bool {
	c := cveOf(r.AdvisoryID)
	return c != "" && f.IsWaived(c)
}

// MaxEPSS returns the highest EPSS probability any source attached, and
// whether one was attached at all — absent stays absent (D17's shape): a
// finding with no EPSS row must not read as probability zero, which would
// mean "safest possible" rather than "unscored".
func (f Finding) MaxEPSS() (float64, bool) {
	best, ok := 0.0, false
	for _, r := range f.Ratings {
		if r.EPSSModel != "" && !f.waivedRating(r) && (!ok || r.EPSS > best) {
			best, ok = r.EPSS, true
		}
	}
	return best, ok
}

// fixStateOf resolves what one match says about a fix.
//
// The derivation lives here rather than in the range walk because only this
// side knows whether the walk actually reached an upper bound: a stored state
// describes a range with no `fixed` event, and a range that HAS one is fixed
// whatever it stores. Deriving it means the two can never contradict each
// other, which is D13's reason for deriving anything.
// It is also where the store's empty-string spelling of unknown stops: past
// this point every FixState is one of the four words, so no renderer has to
// carry the knowledge that an absent field and "unknown" mean the same thing.
func fixStateOf(ev version.Evidence) advisory.FixState {
	if ev.Fixed != "" {
		return advisory.FixStateFixed
	}
	// Redundant with advisory.FixState.String(), which resolves the same
	// empty string at every render boundary, and a mutation of either one
	// survives — stated here rather than left for someone to find and
	// delete as dead. They guard different things. String() keeps the
	// PUBLISHED document honest whatever reaches it; this keeps
	// matcher.Rating.FixState itself one of the four words, so a future
	// consumer reading the field directly — an --explain renderer, a
	// second gate — does not have to know that the store spells unknown
	// as nothing at all.
	if ev.FixState == "" {
		return advisory.FixStateUnknown
	}
	return ev.FixState
}

// FixState says why an unfixable finding has no fix, across every source that
// described it.
//
// wont-fix outranks not-fixed outranks unknown, and the order is the reader's
// available actions rather than a severity: one source saying the vendor has
// closed the matter is the strongest claim on the table, and hearing it from
// anywhere is enough to act on. As everywhere in D25, the tie is broken by a
// stated rule and never by arrival order.
//
// Ratings that carry a fixed version take no part. A finding where some source
// has a fix is not unfixable at all (Unfixable reads the same field), and
// letting a fixed rating vote here would let one database's silence about a
// version outrank another's explicit "never".
func (f Finding) FixState() advisory.FixState {
	if !f.Unfixable() {
		return advisory.FixStateFixed
	}
	out := advisory.FixStateUnknown
	// D188. A finding is undetermined only when every record matched for
	// the package says so. A matched record that states no reason is still
	// a range that holds the installed version -- "affected, no fix known"
	// is what a fix-less range from OSV means -- and one source's "not yet
	// judged" does not unsay it (branch review: ranked above unknown,
	// undetermined took a finding another record called affected out from
	// under --fail-on). A rating that came from no range, an annotation
	// such as NVD's, carries the empty state and says nothing either way;
	// a record's rating always carries a word (fixStateOf).
	undetermined, affected := false, false
	for _, r := range f.Ratings {
		switch r.FixState {
		case advisory.FixStateWontFix:
			return advisory.FixStateWontFix
		case advisory.FixStateNotFixed:
			out = advisory.FixStateNotFixed
		case advisory.FixStateUndetermined:
			undetermined = true
		case advisory.FixStateUnknown:
			affected = true
		}
	}
	if out == advisory.FixStateUnknown && undetermined && !affected {
		return advisory.FixStateUndetermined
	}
	return out
}

// beats reports whether cand should displace cur as the rating that sets the
// finding's band — and so as the record the report displays.
//
// A rated record always outranks an unrated one, because unknown sits outside
// the ordering rather than below it (D17): a source that rated nothing must
// not be able to present a critical finding as unrated. Among rated records
// the higher score wins.
//
// Equal standing is broken by name rather than left to arrival order. That is
// the whole point of D25 — a tie resolved by "whichever the index listed
// first" is the defect, not a harmless coin flip.
//
// One consequence is deliberate: a record banding this none (a real CVSS 0.0)
// outranks a sibling that rated nothing, so the finding reports none and stops
// counting toward --fail-on-unknown. That is the honest answer. Unknown means
// nobody assessed it, and here somebody did.
func beats(cand, cur Rating) bool {
	candUnrated := cand.Severity == severity.Unknown
	curUnrated := cur.Severity == severity.Unknown
	if candUnrated != curUnrated {
		return curUnrated
	}
	// Band first, then score. Every scorer but one bands through a single
	// score-to-band table, so for them the two orders agree. CVSS v2 does not
	// (D156): 10.0 is High there, 9.0 is Critical under v3 or a vendor word.
	// By score alone an NVD v2-only High outranked another source's Critical
	// and the finding dropped a band (branch review wf_11dec29e-171).
	if !candUnrated && cand.Severity != cur.Severity {
		return cand.Severity > cur.Severity
	}
	if !candUnrated && cand.Score != cur.Score {
		return cand.Score > cur.Score
	}
	if cand.Database != cur.Database {
		return cand.Database < cur.Database
	}
	return cand.AdvisoryID < cur.AdvisoryID
}

// Skipped is something the matcher could not evaluate. It exists so that "we
// could not tell" never renders as "nothing found".
//
// It is per (package, advisory), not per package. A package can produce a
// finding from one advisory and be unevaluable against another, and the second
// fact must survive the first — the unevaluated advisory may carry the higher
// severity or a higher fix floor, which would make the remediation shown next
// to the visible finding actively wrong.
type Skipped struct {
	Package pkgmeta.Package
	// AdvisoryID is empty when the whole package was skipped, e.g. because no
	// comparer is registered for its ecosystem.
	AdvisoryID string
	// CVEs are the CVE identifiers the skipped advisory names -- its ID,
	// aliases, upstream and (for the distro-authored records that carry it)
	// related, deduplicated and sorted -- so a reader holding a CVE can tell
	// whether this skip is about it when AdvisoryID is an ALAS or GHSA id
	// (QA 2026-11-10). Empty for a whole-package skip or an advisory that
	// names no CVE.
	CVEs   []string
	Reason string
	// Cause is who the incompleteness belongs to (D36). D35 put this in the
	// Reason text; a CI policy deciding whether to fail a build cannot match on
	// prose, and the difference matters more than presentation: SkipTarget is
	// something the person running the scan can fix, and the other two are not.
	// A gate that cannot tell them apart stays red forever and gets turned off,
	// which is worse than no gate.
	Cause SkipCause
}

// SkipCause classifies why an evaluation could not be completed.
type SkipCause string

const (
	// SkipTarget: the thing being scanned is at fault — an installed version
	// that will not parse. Actionable by whoever ran the scan.
	SkipTarget SkipCause = "target"
	// SkipAdvisory: the vulnerability data is malformed. Measured on the v7
	// database, 85 range bounds are in this state and no amount of fixing the
	// scanned artifact will change any of them.
	SkipAdvisory SkipCause = "advisory"
	// SkipCoverage: neither side is malformed — this database, or this build of
	// assay, simply does not cover the ecosystem (D20). Distinct from
	// SkipAdvisory because the remedy is different and sometimes exists:
	// `assay db update` fixes a stale database, nothing fixes a bad bound.
	SkipCoverage SkipCause = "coverage"
)

// ubuntuLineageOf names the Ubuntu lineage a package version was built for,
// or "" for a mainline build (D53).
//
// The two markers are the ones Canonical actually stamps into a version
// string. ESM appends ~esmN or +esmN; the same pattern is what syft uses to
// detect ESM, and its own comment calls an installed +esmN package the
// durable signal. FIPS appends +FipsN or +FipsN.M — measured on Canonical's
// own advisory data, where a FIPS fixed version is the identical base plus
// the suffix (3.8.3-1.1ubuntu3.6 against 3.8.3-1.1ubuntu3.6+Fips1.2).
//
// Case-insensitive on the word: Canonical writes Fips in version strings and
// FIPS in ecosystem keys, and a scanner that missed one spelling would report
// a FIPS package clean, which is the whole failure this exists to prevent.
//
// Realtime and Nvidia-BlueField are NOT detectable this way and are not
// claimed to be: those lineages differ by package NAME (linux-realtime,
// linux-bluefield) rather than by a version suffix. A container image ships
// no kernel, so the gap is a host-scan one; it is recorded in
// docs/deferred-decisions.md rather than papered over with a name list this
// project has no measurement behind.
func ubuntuLineageOf(version string) string {
	m := ubuntuLineageMarker.FindString(version)
	if m == "" {
		return ""
	}
	// By the marker's own letters: each alternative spells one lineage.
	if strings.Contains(strings.ToLower(m), "esm") {
		return "ESM"
	}
	return "FIPS"
}

// ubuntuLineageMarker matches the suffix, anchored to a digit so an ordinary
// package whose name or version merely contains the letters cannot trip it.
// (?i) is load-bearing, not tidiness: Canonical writes `+Fips1.2` in a version
// string and `FIPS-updates` in an ecosystem key, so a case-sensitive `fips`
// would match neither and report every FIPS package clean — the exact silent
// miss this detector exists to prevent.
//
// Three FIPS spellings, measured across every version occurrence in the Ubuntu
// OSV dump of 2026-10-23 (95.2M occurrences), none of them tied to a release:
// `+FipsN` (22.04 userspace, and 20.04's own FIPS kernels: 5.4.0-1124.134+fips1),
// `.fips.N` (16.04 to 20.04 userspace, and a few 22.04 builds:
// 1.1.1f-1ubuntu2.fips.20, 1:8.9p1-3ubuntu1.fips.0~ppa3) and `<digit>fipsN`
// with no separator (1.0.3-2fips3). Do not scope an alternative to a release:
// each spans more than one. The last two were missed until the 2026-10-22
// audit (A1), and dpkg orders `fips` above the empty string, so a missed
// `.fips.12` build compared NEWER than the mainline fix and reported clean.
// Adding them matched 4,658 more occurrences (135 distinct versions) in FIPS
// ecosystems and none in the 53.7M mainline or 34.4M Pro (ESM) ones. What
// stays unmatched in FIPS ecosystems is kernels whose version carries no
// marker (4.4.0-1021.26 under linux-fips; the lineage is in the package name,
// which this detector does not read) and libkcapi's 16.04 ~ppa builds.
//
// ESM has a spelling with no separator as well, `<digit>esmN`: python-apt's
// 2.0.1ubuntu0.20.04.2esm2 on 20.04. It was judged as a mainline build, and
// since a Pro-only CVE gives the mainline key an entry (D53 revised
// 2026-12-24) that build, which sorts above the ESM fix 2.0.1ubuntu0.20.04.1+esm1,
// was reported for a CVE it has the fix for. Measured across every version
// occurrence of the Ubuntu OSV archive of 2026-12-24 (124.2M): the spelling
// matches that one version, under a Pro key, and none of the 70.4M mainline
// ones. Two more ESM spellings exist and are left unread: `~esm` with no
// number (lrzip 0.616-1ubuntu0.1~esm on 14.04) and `+actuallyesmN` (amanda on
// 14.04 and 16.04). Every record that names such a build lists it as
// affected and none states it as a fix, so judged as a mainline build it is
// reported for what it has.
var ubuntuLineageMarker = regexp.MustCompile(`(?i)[~+](esm|fips)[0-9]|\.fips\.[0-9]|[0-9]fips[0-9]|[0-9]esm[0-9]`)

// oracleLineageOf names the Oracle Linux lineage a package version was built
// for, or "" for a mainline build (D79) — Ubuntu's rule (D53) with Oracle's
// own two spellings, measured across every fixed EVR in the full ELSA OVAL
// corpus 2026-08-20: Ksplice stamps `.ksplice<N>.` into the release (92
// distinct EVRs with .ksplice1., one with .ksplice2., e.g.
// 2:2.28-251.0.4.ksplice1.el8_10.40) and FIPS ends the release with `_fips`
// (33 distinct EVRs, every one shaped el<major>[_minor]_fips, e.g.
// 10:1.0.2k-22.el7_9_fips). Unlike Ubuntu's, this marker is only consulted
// under an Oracle Linux ecosystem key: `_fips` is anchored to nothing but the
// string's end, and only Oracle's release convention was measured to make it
// unambiguous there.
func oracleLineageOf(version string) string {
	m := oracleLineageMarker.FindString(version)
	if m == "" {
		return ""
	}
	if strings.Contains(strings.ToLower(m), "ksplice") {
		return "Ksplice"
	}
	return "FIPS"
}

// oracleLineageMarker: `.ksplice<N>.` is digit-anchored the way Ubuntu's
// marker is; `_fips` is end-anchored because that is the only position it
// occupies in the measured corpus, and an unanchored match would fire on any
// package whose version merely mentions the letters. (?i) for the same
// silent-miss reason as ubuntuLineageMarker, though every measured Oracle
// spelling is lowercase.
var oracleLineageMarker = regexp.MustCompile(`(?i)\.ksplice[0-9]+\.|_fips$`)

// namesSourcesOnly reports whether every record under ecosystem names a
// source package and never a binary one, so that a binary's own name is no
// lookup key once its source is known (D8 revised).
//
// Debian and Ubuntu alone, by measurement and not by family resemblance:
// OSV's Debian and Ubuntu records, Debian's security tracker and Canonical's
// tracker all key by source. Alpine is NOT listed, though its advisories are
// written against the origin too: 1,520 of its 33,589 OSV entries carry no
// ?arch=source, and the rpm feeds name binary packages.
func namesSourcesOnly(ecosystem string) bool {
	return strings.HasPrefix(ecosystem, "Debian:") || strings.HasPrefix(ecosystem, "Ubuntu:")
}

// unsignedKernelSource reads a kernel signing template's name as the source
// it signs (D8 revised, 2026-12-24).
//
// A Secure Boot kernel image is built twice: the unsigned image from the
// kernel's own source, and the signed one from a template source that only
// wraps it. Debian names the template linux-signed<line>-<arch>
// (linux-signed-amd64, linux-signed-6.12-amd64) and Ubuntu
// linux-signed<flavour> (linux-signed, linux-signed-hwe-6.8,
// linux-signed-aws); the source it signs is linux<line> or linux<flavour>.
// The installed image states the template, the advisories name the unsigned
// source, and the template has no record of its own: over Debian 12 and 13
// and Ubuntu 22.04 and 24.04 the published database held none under any of
// 100 templates, and 12,000 to 20,000 under each release's linux. So the
// installed kernel of an ordinary host was counted as evaluated and clean.
//
// Kernels only. Other signed packages do not share the rule: Ubuntu's
// tracker lists grub2-signed and shim-signed under their own names, and
// Debian's grub-efi-amd64-signed and shim-signed carry versions of their
// own (1+2.06+13+deb12u1) that are not the unsigned source's.
func unsignedKernelSource(ecosystem, source string) (string, bool) {
	rest, ok := strings.CutPrefix(source, "linux-signed")
	if !ok || (rest != "" && rest[0] != '-') {
		return "", false
	}
	switch {
	case strings.HasPrefix(ecosystem, "Ubuntu:"):
		return "linux" + rest, true
	case strings.HasPrefix(ecosystem, "Debian:"):
		// The architecture is the last part, and Debian's template always
		// has one.
		if i := strings.LastIndexByte(rest, '-'); i >= 0 {
			return "linux" + rest[:i], true
		}
	}
	return "", false
}

// rockyCloudTail is what Rocky's SIG/Cloud kernel adds to the release of the
// mainline build it is rebuilt from: 4.18.0-425.10.1.el8_7.cloud,
// 5.14.0-427.24.1.el9_4.cloud.3.0. Every fixed version of the 28 RXSA
// records in the OSV archive ends this way, and no other Rocky record's does
// (measured 2026-12-24).
var rockyCloudTail = regexp.MustCompile(`\.cloud(?:\.[0-9]+)*$`)

// rockyCloudBuild reports whether v is a build of the cloud kernel.
func rockyCloudBuild(v string) bool { return rockyCloudTail.MatchString(v) }

// rockyMainlineComparer judges a build that is NOT the cloud kernel against
// records that may be the cloud kernel's (D71 revised, 2026-12-24).
//
// An RXSA record states its fix as the cloud rebuild,
// 0:4.18.0-553.180.1.el8_10.cloud.0.1, under the plain Rocky key and the
// name kernel. rpm orders the mainline build that carries the same fix just
// below it, so a kernel at 4.18.0-553.180.1.el8_10 -- the fix RLSA-2026:92209
// names for the same four CVEs -- was reported as unfixed. A cloud build is
// its mainline build plus the tail, so for a mainline package the tail is
// cut from every version compared and the record is read at the build it
// was rebuilt from. Nothing else changes: a version below that build is
// below the cloud one too, and is reported as before, which matters for the
// four RXSA records that have no RLSA of their own.
//
// A package that IS a cloud build is compared as written, with both kinds
// of record.
type rockyMainlineComparer struct{ inner version.Comparer }

func (c rockyMainlineComparer) Compare(a, b string) (int, error) {
	return c.inner.Compare(rockyCloudTail.ReplaceAllString(a, ""), rockyCloudTail.ReplaceAllString(b, ""))
}

// rpmModuleBuild reports whether v names a modular RPM build platform tag —
// "module+el" (Red Hat, Rocky) or "module_el" (AlmaLinux), the same two
// spellings csaf.go's isModule matches, for the same reason (D47's own
// comment there).
//
// This is NOT a claim that the RPM comparer cannot order these strings: it
// can, faithfully (D46, TestRPMValidButUnusual — '+' and '_' are ordinary
// separators to rpmvercmp, so nothing here is malformed, and the comparer must
// keep comparing them for that reason alone). What is missing is the STREAM
// the release string does not carry: `nodejs:18` and `nodejs:20` are
// indistinguishable from a module release alone, so an ordering answer exists
// and is not a trustworthy fix boundary. D47 already refused this trade for
// Red Hat's own module builds by dropping them before they are ever stored;
// D71 makes the same refusal for Rocky, whose OSV feed stores them instead.
func rpmModuleBuild(v string) bool {
	return strings.Contains(v, "module+el") || strings.Contains(v, "module_el")
}

// moduleTailSplit cuts a module build's version into the two parts that order
// it within one stream (D80, revised 2026-12-24): what precedes the module
// marker, and what follows the build's own identity.
//
//	2.4.37-51 .module+el8.7.0+18499+2e106f0b .5
//	prefix     tail (not compared)            rebuild
//
// The prefix is the upstream version and packager release, the part a
// stream's successive fixes order on first. The tail -- the marker
// ".module+el" (Red Hat, Rocky, Oracle) or ".module_el" (AlmaLinux), the
// platform the build was made for, the build number and the context hash --
// varies per architecture and per build WITHIN one advisory, and orders
// nothing. What follows the tail does order: a later rebuild of the same
// release appends a number after the hash, and the fix of a later advisory
// is that rebuild.
//
// Until this revision everything from the marker on was cut, the rebuild
// with it, so every rebuild compared equal to the build it replaced: Red
// Hat's CSAF names 2.4.37-51.module+el8.7.0+18499+2e106f0b.5 as the only fix
// of CVE-2023-25690 on RHEL 8.7, and the build before it was judged to be at
// that fix. Measured over the database of 2026-12-13: 8,862 of its 221,102
// module builds carry a rebuild, and of the 6,207 pairs of fixes that one
// release of one stream holds with different rebuilds, the order below
// agrees with the advisories' dates in all but 14.
//
// The tail ends at the LAST '+<build number>+<eight hex digits>', not at a
// platform of a fixed shape: Red Hat writes el8.0.0.z and Oracle
// el8.3.0+el8, and every one of the 221,102 reads this way. A tail that
// does not, or one followed by anything but a dot, is cut whole, as every
// tail was before: what follows it is not known to be a rebuild. v is
// returned unchanged, with no rebuild, when it carries no marker, so the
// comparer below is safe on mixed pairs.
func moduleTailSplit(v string) (prefix, rebuild string) {
	i := strings.Index(v, ".module+el")
	if i < 0 {
		i = strings.Index(v, ".module_el")
	}
	if i < 0 {
		return v, ""
	}
	tail := v[i+len(".module+"):]
	if n := len(moduleBuildIdentity.FindString(tail)); n < len(tail) && tail[n] == '.' {
		rebuild = writtenOnce(tail[n:])
	}
	return v[:i], rebuild
}

// moduleBuildIdentity matches, from the "el" of the marker, everything up to
// the last build number and context hash.
var moduleBuildIdentity = regexp.MustCompile(`^el.*\+[0-9]+\+[0-9a-f]{8}`)

// writtenOnce reads a rebuild that is one vendor label written twice as that
// label once. Rocky's rebranding ran twice over a few builds:
// toolbox 0.0.99.5-2.module+el8.10.0+1815+5fe7415e.rocky.0.2.rocky.0.2 is the
// OLDEST build of that release, and the builds after it end in .rocky.0.2.
// Read as written it would sort above every one of them, and each later,
// patched build would be reported against the first advisory (26 bounds of
// this shape, measured 2026-12-24). Only a label is read this way: ".1.1" is
// two numbers.
func writtenOnce(rebuild string) string {
	if n := len(rebuild); n%2 == 0 && rebuild[:n/2] == rebuild[n/2:] && strings.ContainsFunc(rebuild[:n/2], unicode.IsLetter) {
		return rebuild[:n/2]
	}
	return rebuild
}

// moduleTailComparer orders module-build EVRs by what precedes the module
// tail and then by what follows it. Used ONLY for a stream-matched pairing
// (D80): with both sides known to be the same stream, the tail itself
// carries no ordering information — two builds of one fix differ only there
// — and rpmvercmp on it would decide near-boundary verdicts by MBS hash,
// which is D25's forbidden arrival-order tie-break wearing version clothing.
type moduleTailComparer struct{ inner version.Comparer }

func (c moduleTailComparer) Compare(a, b string) (int, error) {
	ap, ar := moduleTailSplit(a)
	bp, br := moduleTailSplit(b)
	if n, err := c.inner.Compare(ap, bp); err != nil || n != 0 {
		return n, err
	}
	// The prefixes are one release, so what follows the tail decides. It is
	// ordered as the end of a release is -- ".14" above ".5", either above
	// none -- by the same comparer, on a release that is otherwise the same
	// on both sides.
	return c.inner.Compare("0-0"+ar, "0-0"+br)
}

// moduleNamedBuild returns the fixed build among a record's entries for one
// package and stream that IS the installed build, when the record names it
// (D80, revised 2026-12-24).
//
// One record can state several builds of one release as fixed, with
// different rebuilds: AlmaLinux builds each architecture on its own, and
// ALSA-2022:1915 fixes httpd at ...+2872+fe0ff7aa.1.alma on x86_64 and at
// ...+2935+fb177b09.2 on ppc64le, with no architecture on either entry (104
// such groups, 25 of them AlmaLinux's and 79 Rocky's). Held to the highest,
// the patched x86_64 package would be reported until its next update. A
// build the record itself names as fixed is at that record's fix: the
// record says so of the build, whatever it says of the others
// (readAtNamedBuild). It is read where an entry is judged. Entries a record
// does keep apart by architecture are not merged into one
// (coalesceAffected), and one that is only held against the advice after
// another entry matched is left as written.
//
// The comparison is the package's own, on the whole version: the tail is
// what tells one architecture's build from another's.
func moduleNamedBuild(cmp version.Comparer, entries []advisory.Affected, ecosystem, wantName, stream, installed, pkgArch, sysArch string) (string, bool) {
	for _, aff := range entries {
		if aff.Ecosystem != ecosystem || aff.ModuleStream != stream ||
			pkgmeta.NormalizeName(aff.Ecosystem, aff.Name) != wantName || !archApplies(aff.Arches, pkgArch, sysArch) {
			continue
		}
		for _, r := range aff.Ranges {
			for _, e := range r.Events {
				if e.Fixed == "" || !rpmModuleBuild(e.Fixed) {
					continue
				}
				if n, err := cmp.Compare(installed, e.Fixed); err == nil && n == 0 {
					return e.Fixed, true
				}
			}
		}
	}
	return "", false
}

// readAtNamedBuild reads every fix aff states for the release of named -- the
// build of this record the package is -- as named itself, so that another
// architecture's rebuild of the same release does not hold the package below
// it. A fix of another release is left as it is.
func readAtNamedBuild(c moduleTailComparer, aff advisory.Affected, named string) advisory.Affected {
	release, _ := moduleTailSplit(named)
	out := aff
	copied := false
	for i, r := range aff.Ranges {
		for j, e := range r.Events {
			if e.Fixed == "" || e.Fixed == named {
				continue
			}
			other, _ := moduleTailSplit(e.Fixed)
			if n, err := c.inner.Compare(other, release); err != nil || n != 0 {
				continue
			}
			if !copied {
				out.Ranges = make([]advisory.Range, len(aff.Ranges))
				for k, rr := range aff.Ranges {
					out.Ranges[k] = rr
					out.Ranges[k].Events = append([]advisory.Event(nil), rr.Events...)
				}
				copied = true
			}
			out.Ranges[i].Events[j].Fixed = named
		}
	}
	return out
}

// moduleBuildBound returns the first module-tagged range bound in aff, if any.
//
// Checked across Introduced, Fixed and LastAffected — every field
// InRange's walk actually compares against the installed version (D71) — but
// deliberately NOT Versions: an enumerated affected version is matched by
// EQUALITY (AffectsVersion's fallback path), which carries none of the STREAM
// ambiguity a range bound does. Two identical module-build strings still name
// the same build; only ordering one against a version from an unknown stream
// is the unsound step.
func moduleBuildBound(aff advisory.Affected) (string, bool) {
	for _, r := range aff.Ranges {
		for _, e := range r.Events {
			for _, v := range []string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
				if v != "" && rpmModuleBuild(v) {
					return v, true
				}
			}
		}
	}
	return "", false
}

// skipCauseOf maps a comparison failure onto who owns it. An error this package
// cannot classify is reported as SkipAdvisory rather than SkipTarget: the
// conservative direction is the one that does NOT tell a user their input is
// broken when we do not know that, and it also keeps an unclassified error
// inside the default gate rather than quietly outside it.
func skipCauseOf(err error) SkipCause {
	if version.CauseOf(err) == version.CauseTargetVersion {
		return SkipTarget
	}
	return SkipAdvisory
}

type Result struct {
	Findings []Finding
	Skipped  []Skipped
	// Suppressed is findings a user's ignore rules waived (the VEX/ignore
	// feature). Match NEVER populates it — the matcher does not know about
	// user config, and keeping it that way is what lets the matcher stay a
	// pure function of (target, store). The scan path applies the ignore
	// rules to Findings after Match returns, moves the waived ones here, and
	// every renderer shows them as a counted, reasoned block rather than
	// dropping them: a suppressed finding is not the same as no finding, and
	// hiding it silently is exactly the "found nothing" vs "was waived"
	// confusion the exit-code contract (D11) exists to prevent. A suppressed
	// finding does not trip --fail-on precisely because it is no longer in
	// Findings, but it stays visible in the report.
	Suppressed []Suppressed
	// NotApplicable is matches the advisory's own author limits to a
	// platform the package is not on (D181): the version is in the range,
	// and the record says the flaw does not exist where this binary runs.
	// Unlike Suppressed, Match populates it: it is a statement of the data,
	// not of the user. It never gates and is never a finding, and every
	// renderer shows it, for the reason Suppressed is shown. A vulnerability
	// another record still reports for the same package is not listed here:
	// the finding stands and says so itself.
	NotApplicable []NotApplicable
}

// NotApplicable is one match set aside because the record does not apply to
// the package's platform. Finding is what would have been reported, so a
// renderer shows it in a finding's own terms; Reason names both platforms.
type NotApplicable struct {
	Finding Finding
	Reason  string
	// Cause is why the record does not apply. "platform" is the only value:
	// a Go record's GOOS/GOARCH condition against the binary's build info.
	Cause string
}

// NotApplicablePlatform is NotApplicable.Cause for a platform condition.
const NotApplicablePlatform = "platform"

// Suppressed is one finding a user waiver exonerated, paired with the reason
// that waiver gave. The reason is mandatory (an ignore rule with no stated
// reason is refused at load time, D102; a VEX statement with neither
// justification nor impact_statement is skipped rather than suppressing,
// D104), so it is always present here — an auditor reading the report sees
// not just that a finding was waived but why.
type Suppressed struct {
	Finding Finding
	Reason  string
	// Source is which waiver mechanism suppressed this finding —
	// "ignore-file" for a .assay.yaml rule (D102), "vex" for an OpenVEX
	// document statement (D104). Two sources routinely disagree in scope
	// (a VEX statement rarely names a whole ecosystem the way an ignore rule
	// can), so a reader — and the table's own suppressed block — needs to
	// tell them apart rather than reading every suppression as coming from
	// the same file.
	Source string
}

type Matcher struct {
	store store.Store
}

func New(s store.Store) *Matcher { return &Matcher{store: s} }

func (m *Matcher) Match(t pkgmeta.Target) (Result, error) {
	var res Result
	// One severity cache per Match call — memoHighest's own comment carries
	// the measurement and the D13 reasoning for this exact scope.
	sevMemo := make(map[string]sevScore)
	// wordMemo is sevMemo's twin for D192's banding word: every Ubuntu
	// record carries a priority beside its vectors, and re-deriving which
	// of them set the band per matched record undid what sevMemo saved
	// (branch review).
	wordMemo := make(map[string]string)

	// Which ecosystems this database actually holds (D20). Read once, before
	// any lookup, because a lookup cannot answer the question: an ecosystem
	// that was never ingested returns exactly what a package with no advisories
	// returns, and calling that clean is the failure this whole tool exists to
	// avoid. Measured before this check existed — same package, same version,
	// only the Alpine release changed:
	//
	//	3.19.9 -> 1 finding
	//	3.25.0 -> "No known vulnerabilities found", exit 0
	covered, err := m.store.Covers()
	if err != nil {
		return Result{}, fmt.Errorf("read database coverage: %w", err)
	}
	// Frozen keys (D110), read once for the same reason as coverage: Meta is
	// one record, and a per-finding read would decode it once per match.
	meta, err := m.store.Meta()
	if err != nil {
		return Result{}, fmt.Errorf("read database metadata: %w", err)
	}
	frozen := frozenKeys(meta)
	withdrawnArches := withdrawnArchesOf(meta)

	sysArches := inventoryArches(t.Packages)
	for pkgIndex, p := range t.Packages {
		pkgArch := packageArch(p)
		// (A package of pkgmeta.SystemUnknown finds none: inventoryArches
		// keeps no architecture under that key.)
		sysArch := sysArches[systemKey(p)]
		if p.OSConflict != "" {
			res.Skipped = append(res.Skipped, Skipped{Package: p, Cause: SkipTarget,
				Reason: p.OSConflict})
			continue
		}
		if p.AmbiguousOS && p.Ecosystem == "" {
			res.Skipped = append(res.Skipped, Skipped{Package: p, Cause: SkipTarget,
				Reason: fmt.Sprintf("the SBOM declares multiple OS families or releases in the context of %s %s, and its purl does not identify which release it belongs to", p.Name, p.Version)})
			continue
		}
		cmp, ok := version.For(p.Ecosystem)
		if !ok {
			res.Skipped = append(res.Skipped, Skipped{
				Package: p,
				Reason:  fmt.Sprintf("no version comparer for ecosystem %q", p.Ecosystem),
				Cause:   SkipCoverage,
			})
			continue
		}
		if !covered[p.Ecosystem] {
			// A whole-package skip, so the report counts it as not evaluated
			// and a scan where nothing else was checked exits 2 (D11).
			res.Skipped = append(res.Skipped, Skipped{
				Package: p,
				Reason: fmt.Sprintf("ecosystem %q is not in this database; "+
					"run `assay db update`", p.Ecosystem),
				Cause: SkipCoverage,
			})
			continue
		}
		// D165: a cataloger found the package's own evidence contradictory.
		// One skip, the scan target's cause, and no advisory judged on a
		// value it would have had to pick. After the coverage checks, so a
		// package the database could never judge stays a coverage skip and
		// keeps its `assay db update` remedy (D36).
		if p.Unevaluable != "" {
			res.Skipped = append(res.Skipped, Skipped{Package: p, Reason: p.Unevaluable, Cause: SkipTarget})
			continue
		}

		// D53. The package's own version says which Ubuntu lineage built it,
		// and this build ingests only the mainline one.
		//
		// Judging such a package against mainline advisories is a SILENT
		// MISS, not a false alarm, and that direction was measured rather
		// than assumed: Canonical builds a FIPS package by appending
		// +FipsN to the identical base version, dpkg orders a +-suffixed
		// string above the string it extends, so a mainline fixed version
		// is always the lower bar. Every one of the 72 disagreements on a
		// real 22.04 image and 14 on 24.04 ran mainline-says-clean /
		// lineage-says-vulnerable. Zero ran the other way.
		//
		// The version string is the only signal that survives. The config
		// files an attachment writes — the apt source, the credential,
		// machine-token.json — are all deleted by Canonical's own documented
		// way of building a FIPS or ESM image (attach, install, detach,
		// purge the client, one layer), which leaves the patched binaries in
		// place and every trace of the entitlement gone. Reading "no config"
		// as "mainline" would be wrong on exactly the images built the way
		// Canonical says to build them. A version suffix is baked into the
		// dpkg database by the install itself and cannot be purged.
		//
		// Skipped rather than guessed at, which is D47's answer to the same
		// question for RHEL's EUS channel: counted, reported, and reaching
		// exit 2 through --fail-on-incomplete, never folded into a clean
		// verdict.
		//
		// Gated on the ecosystem key, like D79's Oracle rule below, because
		// the marker only MEANS a lineage under Canonical's convention. The
		// version string alone was read for every ecosystem until the
		// 2026-10-22 external review (#2) showed a Go module at
		// `1.0.0+fips1` -- valid semver build metadata -- reported as an
		// Ubuntu FIPS build and skipped as a coverage limit, which
		// `--fail-on-incomplete=target` does not gate: a vulnerable package
		// and exit 0.
		//
		// The source's version is asked where the binary's own carries no
		// marker (the final review, 2026-12-25): it is the version a deb
		// package is judged on below, and a binary numbered apart from an
		// ESM source was a mainline build to this check. No such package
		// was found in the archive, so this closes a shape, not a count.
		if strings.HasPrefix(p.Ecosystem, "Ubuntu:") {
			what, marked, lineage := "version", p.Version, ubuntuLineageOf(p.Version)
			if lineage == "" && p.Source != nil {
				what, marked, lineage = "source version", p.Source.Version, ubuntuLineageOf(p.Source.Version)
			}
			if lineage != "" {
				res.Skipped = append(res.Skipped, Skipped{
					Package: p,
					Reason: fmt.Sprintf(
						"%s %q is an Ubuntu %s build, and this database holds only "+
							"mainline %s advisories; the %s lineage publishes its own fixed "+
							"versions and they are always later than mainline's",
						what, marked, lineage, p.Ecosystem, lineage),
					Cause: SkipCoverage,
				})
				continue
			}
		}

		// D79. The same rule for Oracle Linux's Ksplice and FIPS lineages,
		// with one difference in where the lineage data went: Canonical
		// publishes lineage advisories assay never ingests, while Oracle
		// publishes lineage fixed versions inside the same ELSA definitions
		// as mainline ones — and D79 drops those EVRs at ingestion, because
		// left in they collide with mainline fixes for the same (CVE, major,
		// package) and D74's ambiguity guard then throws BOTH out (a measured
		// 24.4% of everything it dropped, openssl's entire ambiguity among
		// it). So an installed lineage package has nothing sound to be judged
		// against: mainline bounds mis-order against a lineage release in
		// both directions. Skipped with the same accounting as Ubuntu's —
		// counted, reported, exit 2 via --fail-on-incomplete, never a clean
		// verdict. Gated on the ecosystem key because `_fips` was measured
		// unambiguous only under Oracle's release convention.
		if strings.HasPrefix(p.Ecosystem, "Oracle Linux:") {
			if lineage := oracleLineageOf(p.Version); lineage != "" {
				res.Skipped = append(res.Skipped, Skipped{
					Package: p,
					Reason: fmt.Sprintf(
						"version %q is an Oracle Linux %s build; %s fixed versions are "+
							"dropped at ingestion (D79) and mainline bounds do not order "+
							"soundly against a %s release",
						p.Version, lineage, lineage, lineage),
					Cause: SkipCoverage,
				})
				continue
			}
		}

		// D80. A module build whose stream could not be read. The release
		// marker and RPMTAG_MODULARITYLABEL agreed on every measured package
		// (13/13 with both, 0/1,049 with neither), so a module-tagged
		// version arriving with no stream means the label was absent,
		// corrupt, or the target format cannot carry it — and matching would
		// order this build against fixes from an unknowable stream, the
		// comparison D47 refused. Not evaluated, never guessed.
		//
		// Only where the version IS an RPM release: `module+el` is a
		// Modularity marker, and the comparer the ecosystem resolved to is
		// the authority on which versions are RPM ones (version.For). A Go
		// pre-release spelt `1.0.0-module+el9` is a legal semver string
		// that was skipped by this check until the 2026-10-22 external
		// review (#2), the same way as the Ubuntu rule above.
		if _, rpm := cmp.(version.RPM); rpm && p.ModuleStream == "" && rpmModuleBuild(p.Version) {
			res.Skipped = append(res.Skipped, Skipped{
				Package: p,
				Reason: fmt.Sprintf(
					"version %q is a modular RPM build but no module stream could be "+
						"read from the package database; fixes are per-stream and "+
						"cannot be applied to an unknown one",
					p.Version),
				Cause: SkipCoverage,
			})
			continue
		}

		// Distro advisories are written against SOURCE packages while what is
		// installed are binary packages (D8), so the source name is a second
		// lookup key. Both are queried because they coincide for most packages
		// and diverge for the ones that matter: alpine:3.19 has nine of fifteen
		// diverging, with libssl3 and libcrypto3 both sourced from openssl, so a
		// single openssl advisory is unreachable from either without this.
		//
		// No separate by-source index is needed. OSV puts the source name
		// directly in Affected[].Name — 32,069 of 33,589 Alpine affected entries
		// carry ?arch=source — which the ordinary advisory index already covers.
		// Slice 1 reserved a by-source bucket on the assumption it would be
		// required; measuring the data retired it.
		//
		// The version needs no adjustment: an Alpine binary package carries its
		// source package's version, which is what makes indirect matching sound.
		names := []string{p.Name}
		// signedBy is the signing template the package states as its source,
		// when the lookup name is the source that template stands for.
		signedBy := ""
		if p.Source != nil && p.Source.Name != "" && p.Source.Name != p.Name {
			// D8 revised (2026-12-24). Where every record names a source
			// package, the binary's own name can only reach the record of
			// ANOTHER source that happens to be called the same, and that
			// record says nothing about this package: Ubuntu 22.04 builds
			// the binary runc from the source runc-app and keeps a source
			// named runc that builds one -dev package and is never fixed, so
			// the patched runc was reported with no fix. A package that
			// states its source is looked up under the source alone there.
			// One that states none keeps its own name, the only one it has.
			source := p.Source.Name
			if namesSourcesOnly(p.Ecosystem) {
				names = names[:0]
				// A kernel image states its signing template as its source,
				// and the template has no records: the records are the
				// unsigned source's (unsignedKernelSource). The version
				// compared under that name is the package's own, as for
				// any name that is not the stated source's: the binary
				// carries the unsigned source's version, and the template's
				// is another string (Debian writes 6.1.76+1 for 6.1.76-1,
				// which sorts above the next revision's fix).
				if unsigned, ok := unsignedKernelSource(p.Ecosystem, source); ok {
					signedBy, source = source, unsigned
				}
			}
			names = append(names, source)
		}
		// D95: the apk provides bridge. BellSoft's Alpaquita advisories
		// name Liberica JDK packages ("openjdk26-lite-jdk") that are
		// unreachable through either name above — the installed apk
		// package is "liberica26-lite-jdk", and its own D8 origin is
		// "liberica26-lite", neither of which is the string the advisory
		// was written against. The name is reachable ONLY through a
		// sibling package's `p:` provides clause
		// (pkgmeta.Package.Provides' own doc comment carries the
		// measurement). Deduped against the two names already collected
		// — a provide that merely repeats the package's own Name or
		// Source name must not queue a second lookup.
		//
		// viaProvide records which of `names` came from here, because
		// both the version to compare against and the Evidence text
		// depend on it (below).
		viaProvide := make(map[string]bool, len(p.Provides))
		for _, provide := range p.Provides {
			if provide == "" || provide == p.Name || viaProvide[provide] {
				continue
			}
			if p.Source != nil && provide == p.Source.Name {
				continue
			}
			names = append(names, provide)
			viaProvide[provide] = true
		}

		// The dedup maps below are per package, not per lookup name, so an
		// advisory reachable under both names is still one finding.
		seen := make(map[string]bool)
		// Skips are deduplicated separately from findings: `seen` is only set
		// on a hit, and the error path must not rely on it. One advisory can
		// carry several Affected entries for the same package — measured at
		// 145 of 313 real Django records — and the same advisory can appear
		// twice in a lookup result, so without this a single bad bound emits
		// byte-identical skips and buries the rest of the report.
		skipped := make(map[string]bool)
		// One vulnerability commonly has records under several IDs — OSV's Go
		// ecosystem carries both the GHSA and the GO- identifier for the same
		// issue, which doubled every Go finding in a real scan against grype.
		// group maps every identifier a matched record declares to the index of
		// the finding it belongs to, so a later record joins that finding
		// instead of starting a second one.
		//
		// Keyed on ANY shared identifier, not on the record's own ID. Records
		// that name each other are the easy case, and the live GHSA and PYSEC
		// records for one Django CVE do exactly that — each lists the other's
		// ID, checked against OSV. Records sharing only a CVE do not, and
		// keying on the record's own ID missed those entirely: one
		// vulnerability, two findings. It is also the only link a KISA record
		// will have with a GHSA one.
		//
		// A record naming identifiers from two groups merges them, rather than
		// joining the first and leaving the second standing. Attaching to the
		// first is the cheaper code and it looked adequate — a duplicate
		// finding is visible where a dropped one is not — but it leaves the
		// finding COUNT dependent on arrival order, which is the property D25
		// exists to establish. Given A(CVE-1), B(CVE-2), C(CVE-1, CVE-2):
		// arriving A, B, C yields two findings and C, A, B yields one.
		group := make(map[string]int)
		// checks is every entry judged for this package without an error,
		// the ones that did not hold the installed version included: a
		// version advised for a finding is held against each (D197).
		var checks []fixCheck
		// D181: this package's matches set aside by platform, settled once
		// its findings are known (below the lookups).
		var offPlatform []NotApplicable

		// D184 revised (2026-12-24): the vulnerabilities this package's own
		// architecture has a record for, under every name it is looked up
		// by. A Chainguard record written for another architecture is read
		// for the package when it names none of them (loneArchRecord).
		// Looked up once: the loop below reads the same candidates. (An
		// error passed over here would change nothing, since the loop asks
		// again for a name it was not handed and returns the error; a
		// mutation doing so survives.)
		var archCoveredIDs map[string]bool
		var lookedUp map[string][]advisory.Advisory
		if perArchFeed(p.Ecosystem) {
			archCoveredIDs, lookedUp = map[string]bool{}, map[string][]advisory.Advisory{}
			for _, lookupName := range names {
				candidates, err := m.store.Lookup(p.Ecosystem, lookupName)
				if err != nil {
					return Result{}, fmt.Errorf("lookup %s/%s: %w", p.Ecosystem, lookupName, err)
				}
				lookedUp[lookupName] = candidates
				wantName := pkgmeta.NormalizeName(p.Ecosystem, lookupName)
				archCovered(archCoveredIDs, candidates, p.Ecosystem, wantName, pkgArch, sysArch)
				for _, w := range withdrawnArches[p.Ecosystem+"\x00"+wantName] {
					if archApplies([]string{w.Arch}, pkgArch, sysArch) {
						for _, id := range w.Vulnerabilities {
							archCoveredIDs[id] = true
						}
					}
				}
			}
		}

		for _, lookupName := range names {
			wantName := pkgmeta.NormalizeName(p.Ecosystem, lookupName)
			// D41: compare the version that belongs to the NAME which reached
			// the advisory.
			//
			// The comment above says an Alpine binary package carries its
			// source package's version, and that is true — it is why indirect
			// matching needed no version adjustment when D8 was written. Debian
			// breaks it. A binNMU rebuilds a binary without touching the
			// source, so bookworm's bash is binary 5.2.15-2+b13 from source
			// 5.2.15-2, and bsdutils is binary 1:2.38.1-5+deb12u3 from source
			// 2.38.1-5+deb12u3 — the source version drops an epoch the binary
			// carries. 13-15% of Debian packages differ this way.
			//
			// OSV's Debian advisories are written against the source and carry
			// SOURCE fixed versions (every packaged purl in the archive is
			// ?arch=source). Comparing a binary version against one of those is
			// comparing across namespaces: two strings from different counters
			// that happen to look alike.
			//
			// Empty means "the same as the binary version", which is what
			// dpkg-gencontrol omits the field to say and what apk's origin
			// always implies — so Alpine reaches the same answer it did before.
			compareVersion := p.Version
			switch {
			case viaProvide[lookupName]:
				// D95, rule 3: the provide's own "=version" when the p:
				// entry carried one — a real Liberica package carries both
				// a versioned and a bare provide side by side
				// (pkgmeta.Package.ProvidesVersion's own doc comment) — else
				// compareVersion stays p.Version, the package's own
				// installed version, exactly as an apk origin with no
				// version implies for the D8 branch above.
				if v, ok := p.ProvidesVersion[lookupName]; ok && v != "" {
					compareVersion = v
				}
			case p.Source != nil && p.Source.Version != "" && lookupName == p.Source.Name:
				// The lookup under the SOURCE identity compares the source
				// version -- whether or not the binary happens to share
				// the source's name. This was `lookupName != p.Name` until
				// the 2026-10-22 external review (#3): a binary named like
				// its source (util-linux itself, bash, any package that is
				// its own source) took the binary branch, and with dpkg's
				// "Source: util-linux (2.38.1-5+deb12u2)" saying the source
				// was still short of the fix, the binary's epoch sorted it
				// above the fix and the finding vanished -- zero findings,
				// zero skips, exit 0. The names list above dedups a source
				// name equal to the binary's, so when they coincide this one
				// lookup serves both identities, and the advisory it reaches
				// is written against the source (D41).
				compareVersion = p.Source.Version
			}
			// D99 revised (2026-12-24): a Bitnami Java component versioned
			// in Java's old numbering is judged in the new one first, where
			// most of its records are written, and in its own when that
			// finds nothing (bitnamiJavaVersion). "" for every other package.
			newJava, _ := bitnamiJavaVersion(p.Ecosystem, lookupName, compareVersion)
			// D71 revised (2026-12-24): a build that is not Rocky's cloud
			// kernel is held against a cloud record at the build the cloud
			// one was rebuilt from (rockyMainlineComparer).
			entryCmp := cmp
			if strings.HasPrefix(p.Ecosystem, "Rocky Linux:") && !rockyCloudBuild(compareVersion) {
				entryCmp = rockyMainlineComparer{inner: cmp}
			}
			candidates, held := lookedUp[lookupName]
			if !held {
				var err error
				candidates, err = m.store.Lookup(p.Ecosystem, lookupName)
				if err != nil {
					// A store error is not a clean result. Fail the whole scan
					// rather than reporting a subset that reads as "fewer
					// vulnerabilities".
					return Result{}, fmt.Errorf("lookup %s/%s: %w", p.Ecosystem, lookupName, err)
				}
			}

			for _, a := range candidates {
				if seen[a.ID] {
					continue
				}
				// D181: the record's entries for this package that the Go
				// database limits to other platforms than the binary's are
				// taken out before anything reads them. What is left is
				// judged, and advised on, as one union as before (C8): an
				// entry that does not apply here must not hold the version,
				// clear it, or steer the advice.
				entries, offPlatformEntries := a.Affected, []advisory.Affected(nil)
				if p.Ecosystem == goEcosystem {
					entries, offPlatformEntries = splitByGoPlatform(a.Affected, wantName, p.GoOS, p.GoArch)
				}
				// D80 revised: the build of this record the package is, when
				// the record names it (moduleNamedBuild).
				namedBuild, isNamed := "", false
				if p.ModuleStream != "" {
					namedBuild, isNamed = moduleNamedBuild(cmp, entries, p.Ecosystem, wantName, p.ModuleStream, compareVersion, pkgArch, sysArch)
				}
				// recordHit is set once an entry of this record has held the
				// installed version: the record's finding is made from that
				// entry, and the entries after it are kept as checks only.
				recordHit := false
				for _, aff := range coalesceAffected(entries) {
					// The store is keyed on (ecosystem, name), so a returned
					// advisory can still carry entries for sibling packages — a Go
					// advisory naming both github.com/foo/bar and .../bar/v2, for
					// instance. Evaluating a v1 version against a v2 range would be
					// wrong, so entries that are not this package are skipped.
					//
					// This mirrors the store's key equality exactly. If either side
					// ever starts normalizing names, the two must change together
					// or this filter will silently discard real advisories.
					if aff.Ecosystem != p.Ecosystem ||
						pkgmeta.NormalizeName(aff.Ecosystem, aff.Name) != wantName {
						continue
					}
					// D80: entries scoped to a module stream apply only to
					// packages installed FROM that stream, and stream-less
					// entries only to non-modular packages. Inequality covers
					// every unsound pairing at once — module vs mainline,
					// mainline vs module, stream vs different stream — and is
					// silent because a different stream's fix is genuinely
					// inapplicable, not unevaluable: the same reason a
					// different ecosystem's entry is skipped silently above.
					// The one stream-blind pairing that IS unevaluable — a
					// module-tagged bound with no stream, Rocky/Alma's OSV
					// shape until D82 — stays loud through the guard below.
					if aff.ModuleStream != "" && aff.ModuleStream != p.ModuleStream {
						continue
					}
					// QA 2026-12-03 L4: an entry the vendor states for other
					// system architectures says nothing about this one, and is
					// skipped as silently as another stream's (archApplies).
					//
					// D184 revised: unless it is the one record there is
					// for the vulnerability, in a feed whose records are
					// made per architecture, and states where the
					// vulnerability ends (loneArchRecord, statesAnEnd).
					writtenFor := ""
					if !archApplies(aff.Arches, pkgArch, sysArch) {
						if !loneArchRecord(a, archCoveredIDs) || !statesAnEnd(aff) {
							continue
						}
						writtenFor = archWords(aff.Arches)
					}
					streamMatched := aff.ModuleStream != "" && aff.ModuleStream == p.ModuleStream
					if recordHit {
						// D197: an entry after the one that matched is not
						// judged for a finding (one record is one rating),
						// but a version advised for the finding is still
						// held against it. Left out, a record kept apart by
						// architecture advised the fix of whichever entry
						// came first, and the other still reported at it. A
						// stream-blind entry on a module install is not one
						// to hold anything against (the guard below).
						if p.ModuleStream != "" && aff.ModuleStream == "" {
							continue
						}
						c := entryCmp
						if streamMatched {
							c = moduleTailComparer{inner: cmp}
						}
						checks = append(checks, fixCheck{ids: identifiers(a), cmp: c,
							aff: readAtInstalledEpoch(ownMinorOnly(aff, compareVersion), compareVersion), installed: compareVersion})
						continue
					}
					if p.ModuleStream != "" && aff.ModuleStream == "" {
						if _, ok := moduleBuildBound(aff); !ok {
							// A plain mainline entry cannot judge a module
							// install — different build lineage, different
							// fix timeline (D47's refusal, entry-shaped).
							continue
						}
						// Module-tagged and stream-blind: fall through to the
						// guard below, which reports it skipped.
					}
					// D71/D47: a modular RPM build's release string cannot say
					// which STREAM it belongs to, so ordering it against an
					// installed package as a fix boundary answers a question the
					// version alone cannot settle. Rocky's OSV feed stores such
					// bounds (measured 2026-08-19: 74% of its affected entries'
					// fixed versions carry the marker), so the refusal happens
					// at match time, for every RPM-family ecosystem this build
					// recognizes — unless D80 attached the stream and it equals
					// the installed one, which is exactly the knowledge whose
					// absence this guard exists to refuse.
					if _, isRPM := cmp.(version.RPM); isRPM && !streamMatched {
						if bound, ok := moduleBuildBound(aff); ok {
							if !skipped[a.ID] {
								skipped[a.ID] = true
								res.Skipped = append(res.Skipped, Skipped{
									Package:    p,
									AdvisoryID: a.ID,
									CVEs:       advisoryCVEs(a),
									Reason: fmt.Sprintf(
										"advisory range names a modular RPM build %q; "+
											"the fix stream cannot be determined from the "+
											"release string alone, so this entry is skipped "+
											"rather than stream-matched",
										bound),
									Cause: SkipAdvisory,
								})
							}
							continue
						}
					}
					evalCmp := entryCmp
					if streamMatched {
						// Same stream on both sides: the fix bound is sound,
						// but only up to the module tail — the release's
						// "+<platform>+<context>" trailer differs per
						// architecture within ONE advisory (measured: 2,256 of
						// 2,279 multi-EVR Rocky tuples and all 2,364 Alma ones
						// differ only there), so comparison happens with both
						// tails cut at the module marker. The comparer is
						// wrapped rather than the strings rewritten so the
						// Evidence keeps the full EVRs the advisory and the
						// package actually carry (D10) — a report telling
						// someone to upgrade must name the real fix build.
						evalCmp = moduleTailComparer{inner: cmp}
						if isNamed {
							aff = readAtNamedBuild(moduleTailComparer{inner: cmp}, aff, namedBuild)
						}
					}
					aff = readAtInstalledEpoch(ownMinorOnly(aff, compareVersion), compareVersion)
					// judgedAt is the reading of the version the entry's
					// verdict was reached at: the package's own, or a Bitnami
					// Java component's in the new numbering.
					judgedAt := compareVersion
					if newJava != "" {
						judgedAt = newJava
					}
					hit, ev, unreadable, err := version.AffectsVersion(evalCmp, judgedAt, aff)
					if newJava != "" && !hit {
						// In its own numbering. A hit there is the finding. A
						// first reading that found nothing and had no error
						// leaves the verdict to this one, its error included:
						// a record that could not be compared in the
						// component's own numbering is not a clean one. An
						// error of the first reading stands when this one
						// finds nothing, and when both fail the error is this
						// one's, which names the version as it is installed
						// and not one nobody wrote.
						if hit2, ev2, unreadable2, err2 := version.AffectsVersion(evalCmp, compareVersion, aff); hit2 || err == nil || err2 != nil {
							hit, ev, unreadable, err, judgedAt = hit2, ev2, unreadable2, err2, compareVersion
						}
					}
					// D30: the advisory WAS evaluated, and some enumerated
					// version in it was not. That is a third state — neither a
					// clean verdict nor a skipped advisory — and it is recorded
					// against the advisory exactly as a skip is, because a
					// verdict reached over an unread entry is incomplete
					// whether it says "affected" or "not affected".
					if len(unreadable) > 0 && !skipped[a.ID] {
						skipped[a.ID] = true
						res.Skipped = append(res.Skipped, Skipped{
							Package:    p,
							AdvisoryID: a.ID,
							CVEs:       advisoryCVEs(a),
							Reason: fmt.Sprintf("%d of %d listed version(s) could not be compared, starting with %q",
								len(unreadable), len(aff.Versions), unreadable[0]),
							// The unreadable entries are the advisory's own
							// enumerated list; the installed version parsed,
							// or AffectsVersion would have aborted (D30).
							Cause: SkipAdvisory,
						})
					}
					if err != nil {
						// One advisory this package cannot be evaluated against.
						// Recorded against that advisory and the loop continues, so
						// a single malformed bound hides neither the other
						// advisories nor the fact that this one was unevaluable.
						if !skipped[a.ID] {
							skipped[a.ID] = true
							reason := err.Error()
							// D95, rule 5: the compareVersion that failed to parse
							// came from a provides clause, not the package's own
							// V: field — name the provide, or a reader has no way
							// to tell "your installed version is malformed" from
							// "a sibling package's provides metadata is". The
							// underlying error already names the STRING that
							// would not parse (unreadablePackageVersion); this
							// only adds which apk field it was read from.
							if viaProvide[lookupName] {
								reason = fmt.Sprintf(
									"%s (this version was read from apk provides %q on package %q, not %q's own V: field)",
									reason, lookupName, p.Name, p.Name)
							}
							res.Skipped = append(res.Skipped, Skipped{
								Package:    p,
								AdvisoryID: a.ID,
								CVEs:       advisoryCVEs(a),
								// D35: no "comparing <version>:" prefix. The
								// package and its version already head the
								// rendered line, and the error now names which
								// side could not be read — prefixing it with
								// the installed version put that string in
								// front of every message including the ones
								// whose cause is the advisory, which is the
								// confusion being removed.
								Reason: reason,
								Cause:  skipCauseOf(err),
							})
						}
						continue
					}
					checkAt := len(checks)
					checks = append(checks, fixCheck{ids: identifiers(a), cmp: evalCmp, aff: aff, installed: judgedAt})
					if hit {
						// QA 2026-12-04 C8: a Go record's entries judged as
						// one union are cleared only at the last release
						// line's fix; the advice keeps to the installed
						// line's (goReleaseLineAdvice). recordFixed is
						// what the record itself clears at, kept on the
						// Rating so a finding the advice declines to name a
						// version for is not made unfixable by that.
						recordFixed := ev.Fixed
						if p.Ecosystem == goEcosystem {
							applies := a
							applies.Affected = entries
							ev = goReleaseLineAdvice(evalCmp, compareVersion, lookupName,
								goEntriesFor(applies, p.Ecosystem, wantName, pkgmeta.NormalizeName), ev)
							// C8 stands under D197: the union of a Go
							// record's entries still holds the installed
							// line's own fix, by design, and that fix is
							// the advice. The check takes it as clear.
							if ev.Fixed != recordFixed {
								checks[checkAt].lineFix = ev.Fixed
							}
						}
						// D95, rule 3: the Evidence must say the join was via
						// provides and name the provide (D10) — without this a
						// Liberica finding reads exactly like an ordinary direct
						// match, and a reader has no way to check the claim
						// against the apk database's own provides clause.
						if viaProvide[lookupName] {
							ev.Reason = fmt.Sprintf(
								"%s (matched via apk provides %q, declared by installed package %q)",
								ev.Reason, lookupName, p.Name)
						} else if signedBy != "" {
							// D10: the package line shows the template as
							// the source, and the record is another name's.
							ev.Reason = fmt.Sprintf(
								"%s (the signing template %q this package states as its source stands for the source package %q, which the advisory names; the package's own version was compared)",
								ev.Reason, signedBy, lookupName)
						} else if judgedAt != compareVersion {
							// D10: the package line shows 1.8.432 and the
							// record's fix says 8.0.511.
							ev.Reason = fmt.Sprintf(
								"%s (Bitnami versions this Java component in Java's old numbering and writes this advisory in the new one: the installed %q was compared as %q)",
								ev.Reason, compareVersion, judgedAt)
						} else if compareVersion != p.Version {
							// D41/D134: the version the Reason names is the
							// SOURCE package's, which the package line never
							// shows. Said here for the same reason the D95
							// note above is: a util-linux at
							// 1:2.38.1-5+deb12u3 found below a fix at
							// 2.38.1-5+deb12u3 reads as a contradiction unless
							// the Evidence says which version was compared
							// and where it came from (D10).
							ev.Reason = fmt.Sprintf(
								"%s (compared the source package %s's version %q recorded by the package database, not the installed binary's %q)",
								ev.Reason, lookupName, compareVersion, p.Version)
						}
						if writtenFor != "" {
							// D10: the package line shows one architecture
							// and the record's purl another.
							ev.Reason = fmt.Sprintf(
								"%s (the record is written for %s, and no record written for %s names this vulnerability for the package: it is read for this package as well)",
								ev.Reason, writtenFor, systemArchOf(pkgArch, sysArch))
						}
						seen[a.ID] = true
						// D172 revised: a notice that states its CVEs per
						// release is the notice for this release alone, in
						// everything read from here on: the identifiers a
						// fold looks for, the ratings joined by CVE, the
						// report.
						if aff.NoticeScoped {
							a = scopedToNotice(a, aff.NoticeCVEs)
						}
						// QA 2026-12-03 C9: an entry rated on its own is
						// rated for its package alone, and the finding --
						// its band, its displayed record -- carries that
						// rating, not the record's other packages'.
						if len(aff.Severity) > 0 {
							a.Severity = aff.Severity
						}
						ids := identifiers(a)
						band, score, fromV2 := memoHighest(sevMemo, vectorsOf(a))
						ratingEv := ev
						if ratingEv.Fixed == "" {
							ratingEv.Fixed = recordFixed
						}
						r := Rating{
							Database:   a.Database,
							AdvisoryID: a.ID,
							Severity:   band,
							Score:      score,
							FromCVSSv2: fromV2,
							Fixed:      ratingEv.Fixed,
							FixState:   fixStateOf(ratingEv),
						}
						// D192: who wrote each entry, where the record says,
						// and the word a word-derived score stands for.
						r.Assessments, r.Word = recordAttribution(a.Severity, fromV2, sevMemo, wordMemo)
						idx := -1
						for _, g := range groupsOf(group, ids) {
							if idx == -1 {
								idx = g
								continue
							}
							absorb(res.Findings, group, idx, g)
						}
						if idx == -1 {
							idx = len(res.Findings)
							res.Findings = append(res.Findings, Finding{
								Package:            p,
								Advisory:           a,
								Evidence:           ev,
								MatchedName:        lookupName,
								MatchedViaProvides: viaProvide[lookupName],
								CrossMappedFrom:    aff.CrossMappedFrom,
								FrozenSince:        frozen[aff.Ecosystem],
								Severity:           band,
								Score:              score,
								Ratings:            []Rating{r},
								Identifiers:        lookupIDs(a),
								bundle:             bundleOf(a),
								aliases:            noteAliases(nil, a),
								members:            noteMember(nil, a),
								noticed:            relatedNoticesOf(nil, a),
								selfNoticed:        ownNoticesOf(nil, a),
								pkg:                pkgIndex,
							})
						} else {
							f := &res.Findings[idx]
							f.Ratings = append(f.Ratings, r)
							f.Identifiers = append(f.Identifiers, lookupIDs(a)...)
							f.bundle = append(f.bundle[:len(f.bundle):len(f.bundle)], bundleOf(a)...)
							f.aliases = noteAliases(f.aliases, a)
							f.members = noteMember(f.members, a)
							f.noticed = relatedNoticesOf(f.noticed, a)
							f.selfNoticed = ownNoticesOf(f.selfNoticed, a)
							if beats(r, winnerOf(*f)) {
								f.Advisory, f.Evidence = a, ev
								f.MatchedName = lookupName
								f.MatchedViaProvides = viaProvide[lookupName]
								f.CrossMappedFrom = aff.CrossMappedFrom
								// Paired with Advisory like CrossMappedFrom. Today
								// it cannot change here: a finding groups one
								// package's records, and every matched entry's
								// Ecosystem equals the package's (the filter
								// above), so the loser's key is the winner's.
								// Kept so the disclosure follows the displayed
								// record if matching ever crosses keys.
								f.FrozenSince = frozen[aff.Ecosystem]
								f.Severity, f.Score = band, score
							}
						}
						for _, id := range ids {
							group[id] = idx
						}
						recordHit = true
						continue
					}
				}
				// D181: the entries taken out above are judged all the same,
				// so that what is set aside is a match and not every record
				// that names the module. A bound that cannot be read leaves
				// nothing to say about an entry that would not have applied.
				// Entries limited to different platforms that both hold the
				// version are one answer, naming every platform.
				if len(offPlatformEntries) > 0 && !seen[a.ID] {
					var held []advisory.GoPlatform
					var first version.Evidence
					for _, aff := range offPlatformEntries {
						hit, ev, _, err := version.AffectsVersion(cmp, compareVersion, aff)
						if err != nil || !hit {
							continue
						}
						if len(held) == 0 {
							first = ev
						}
						held = append(held, aff.GoPlatforms...)
					}
					if len(held) > 0 {
						band, score, fromV2 := memoHighest(sevMemo, vectorsOf(a))
						offPlatform = append(offPlatform, NotApplicable{
							Finding: Finding{
								Package:     p,
								Advisory:    a,
								Evidence:    first,
								MatchedName: lookupName,
								Severity:    band,
								Score:       score,
								Ratings:     []Rating{notApplicableRating(a, band, score, fromV2, first, sevMemo, wordMemo)},
								Identifiers: lookupIDs(a),
								bundle:      bundleOf(a),
								pkg:         pkgIndex,
							},
							Reason: goPlatformReason(a.ID, held, p.GoOS, p.GoArch),
							Cause:  NotApplicablePlatform,
						})
					}
				}
			}
		}
		// D185: with the package's groups complete, the fix that clears each
		// one. cmp is the package's own comparer; a group whose versions it
		// cannot order keeps the displayed record's fix.
		byFinding := checksByFinding(checks, group)
		for _, idx := range groupIndexes(group) {
			if f := &res.Findings[idx]; len(f.Ratings) > 0 {
				f.AdvisedFix, f.FixUnverified = settleAdvice(cmp, f.Evidence.Fixed, byFinding[idx])
			}
		}
		// D181: a match set aside by platform is reported as not applicable
		// only when nothing else reports the vulnerability for this package.
		// Another record of it that matched (its GHSA twin states no
		// platform), or another entry of the same record that applies here,
		// is a finding, and a finding beside "not applicable" for one
		// vulnerability would be two answers.
		for _, na := range offPlatform {
			a := na.Finding.Advisory
			if seen[a.ID] || len(groupsOf(group, identifiers(a))) > 0 {
				continue
			}
			if slices.ContainsFunc(res.NotApplicable, func(o NotApplicable) bool {
				return o.Finding.pkg == pkgIndex && o.Finding.Advisory.ID == a.ID
			}) {
				continue
			}
			res.NotApplicable = append(res.NotApplicable, na)
		}
	}

	// Drop the entries absorb emptied. Deferred to here because group's values
	// index this slice and stay valid only while it does not shift.
	live := res.Findings[:0]
	for _, f := range res.Findings {
		if len(f.Ratings) > 0 {
			live = append(live, f)
		}
	}
	res.Findings = foldRollups(live)

	for i := range res.Findings {
		res.Findings[i].Identifiers = dedupSorted(res.Findings[i].Identifiers)
		res.Findings[i].Bundled = dedupSorted(res.Findings[i].bundle)
		if len(res.Findings[i].Bundled) > 0 {
			res.Findings[i].aliasOf = aliasMap(res.Findings[i].aliases)
		}
		res.Findings[i].siblings = siblingsOf(res.Findings[i].members)
		res.Findings[i].bundle, res.Findings[i].aliases, res.Findings[i].members = nil, nil, nil
		res.Findings[i].relatedNotices = onlyRelated(res.Findings[i].noticed, res.Findings[i].selfNoticed)
		res.Findings[i].noticed, res.Findings[i].selfNoticed = nil, nil
		if err := m.annotate(&res.Findings[i], sevMemo); err != nil {
			return Result{}, err
		}
		sortRatings(res.Findings[i].Ratings)
	}
	sortFindings(res.Findings)
	sortSkipped(res.Skipped)
	// The record's other authorities are attached as on a finding, so the
	// report shows what was set aside at the severity it would have had.
	for i := range res.NotApplicable {
		f := &res.NotApplicable[i].Finding
		f.Identifiers = dedupSorted(f.Identifiers)
		if err := m.annotate(f, sevMemo); err != nil {
			return Result{}, err
		}
		sortRatings(f.Ratings)
	}
	sort.SliceStable(res.NotApplicable, func(i, j int) bool {
		a, b := res.NotApplicable[i].Finding, res.NotApplicable[j].Finding
		if a.Package.Name != b.Package.Name {
			return a.Package.Name < b.Package.Name
		}
		if a.Package.Version != b.Package.Version {
			return a.Package.Version < b.Package.Version
		}
		if a.Advisory.ID != b.Advisory.ID {
			return a.Advisory.ID < b.Advisory.ID
		}
		return locationKey(a.Package) < locationKey(b.Package)
	})
	return res, nil
}

// frozenKeys flattens every provider's Frozen map (D110) into one lookup by
// ecosystem key. The build refuses two providers declaring one key, so no two
// entries can disagree; if a hand-built database ever did, the earlier date
// is kept, because a disclosure that understates staleness is the one that
// misleads (D12).
func frozenKeys(meta store.Meta) map[string]time.Time {
	out := map[string]time.Time{}
	for _, p := range meta.Providers {
		for key, since := range p.Frozen {
			if cur, ok := out[key]; !ok || since.Before(cur) {
				out[key] = since
			}
		}
	}
	return out
}

// annotate attaches what other authorities said about this finding's CVEs:
// NVD's rating (D27) and KISA's prose (D3). It runs once per finding, after
// every OSV record has joined, because Identifiers is only complete then.
//
// The two are read in the same loop over the same identifiers, and that is the
// whole of what they share. A rating is an assessment and may raise the band; an
// enrichment is display copy and may raise nothing — Severity, Score, Advisory,
// Evidence and Ratings are untouched by the enrichment half below, so a scan
// against a database holding KISA's whole corpus reaches the same verdict as one
// against a database with no enrichment at all.
//
// The band can go up here and the displayed record cannot change. That is D25's
// rule narrowed by one word: the finding shows the *matched* record that set
// its band. An annotation carries a score and nothing else — no Evidence, no
// range we compared against, no fixed version — because the match came from OSV
// and NIST was asked only what the CVE is worth. Displaying it would put an
// advisory on screen with nothing behind it, against goal #1, so Advisory,
// Evidence and MatchedName are deliberately not touched below.
//
// Identifiers is already deduplicated, so one CVE is one store read even when a
// record names it in both aliases and upstream (D3). On a real scan this is one
// read per finding rather than one per alias.
func (m *Matcher) annotate(f *Finding, sevMemo map[string]sevScore) error {
	for _, id := range f.Identifiers {
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		rs, err := m.store.RatingsFor(id)
		if err != nil {
			// Same reasoning as a failed Lookup: a store error is not a clean
			// result. Failing the whole scan beats reporting a finding whose
			// band is lower than the data would have made it.
			return fmt.Errorf("ratings for %s: %w", id, err)
		}
		for _, r := range rs {
			band, score, fromV2 := memoHighest(sevMemo, vectorsOf(advisory.Advisory{Severity: r.Severity}))
			f.Ratings = append(f.Ratings, Rating{
				Database:          r.Source,
				AdvisoryID:        r.CVE,
				Severity:          band,
				Score:             score,
				FromCVSSv2:        fromV2,
				URL:               r.URL,
				NoSeverityOpinion: len(r.Severity) == 0,
				EPSS:              r.EPSS,
				EPSSPercentile:    r.EPSSPercentile,
				EPSSModel:         r.EPSSModel,
				KEV:               r.KEV,
				KEVDateAdded:      r.KEVDateAdded,
				KEVRansomware:     r.KEVRansomware,
				Assessments:       assessmentsOf(r.Assessments),
				// Fixed stays empty on purpose: see Rating.Fixed.
			})
			// An opinionless annotation (D86: EPSS/KEV) has nothing to raise
			// and must not enter beats()'s tie-break either — its Unknown
			// band is an artifact of carrying no vectors, not an assessment.
			if len(r.Severity) == 0 {
				continue
			}
			// The aggregate only, never the display. beats() decides whether
			// this outranks what is there, so unknown still sits outside the
			// ordering (D17) and a source that scored nothing cannot pull a
			// rated finding down.
			// winnerOf reads the DISPLAYED record's name alongside the
			// current band, so once an annotation has raised the band the two
			// halves no longer describe one record. That is deliberate and it
			// is harmless: the name is only consulted to break a tie between
			// equal scores, and a tie leaves Severity and Score unchanged
			// whichever side wins. Nothing downstream reads winnerOf after
			// this point - absorb and the join both run earlier.
			if beats(f.Ratings[len(f.Ratings)-1], winnerOf(*f)) {
				f.Severity, f.Score = band, score
			}
		}

		es, err := m.store.EnrichmentFor(id)
		if err != nil {
			// Fails the scan, like a failed Lookup or RatingsFor, and for a
			// reason that is NOT the one D3 governs. D3 is about what stored
			// enrichment may do to a verdict — nothing — and a read that
			// errored produced no enrichment to have an opinion. What it did
			// produce is evidence that the database this scan is reading is
			// damaged, and a damaged database is exactly what exit 2 means
			// (D11). Swallowing it would also be unreportable: the matcher has
			// no stderr, so "the prose could not be read" would reach nobody.
			return fmt.Errorf("enrichment for %s: %w", id, err)
		}
		for _, e := range es {
			// The band, the score, the displayed advisory and the ratings are
			// all deliberately untouched. Everything this loop may do is append
			// display copy.
			f.Enrichment = append(f.Enrichment, Enrichment{
				Source:  e.Source,
				Title:   e.Title,
				Summary: e.Summary,
				URL:     e.URL,
				Claims:  e.Claims,
			})
		}
	}
	f.Enrichment = dedupSortedEnrichment(f.Enrichment)
	return nil
}

// dedupSortedEnrichment sorts a finding's enrichment by source and drops exact
// repeats.
//
// Sorted because the loop above appends in identifier order, so a finding
// carrying two enriched CVEs would otherwise present its prose in the order its
// identifiers happen to sort in — the same dependence on incidental ordering
// sortRatings exists to remove, one field over. Source is the key the brief
// names; the remaining fields follow it so the comparator is a total order and
// a genuine tie cannot be left to sort.Slice, which is not stable.
//
// Deduplicated because one KISA notice naming several CVEs becomes one stored
// record PER CVE (knvd.convert), all carrying the same title, summary and link.
// A finding that grouped two of those CVEs would print the same Korean
// paragraph twice, which reads as two authorities agreeing when it is one
// notice counted twice. Exact repeats only — two different notices about one
// CVE are two things a reader wants.
func dedupSortedEnrichment(es []Enrichment) []Enrichment {
	sort.SliceStable(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		return a.Summary < b.Summary
	})
	// Compact removes ADJACENT repeats only, which is exactly right after a
	// sort keyed on every field: two equal entries cannot be separated by a
	// third that sorts between them.
	return slices.Compact(es)
}

// groupsOf returns the findings that ids already belong to, lowest index
// first, without repeats. More than one means this record links groups that
// were built separately.
//
// Sorted rather than returned in the order the identifiers happen to be listed
// on the record, so which finding absorbs the others is a property of the scan
// and not of how one advisory ordered its aliases.
func groupsOf(group map[string]int, ids []string) []int {
	var out []int
	for _, id := range ids {
		idx, ok := group[id]
		if !ok || slices.Contains(out, idx) {
			continue
		}
		out = append(out, idx)
	}
	sort.Ints(out)
	return out
}

// absorb folds the finding at src into the one at dst and empties src.
//
// The emptied entry is left in place and dropped after the package loop
// finishes, because every value in group is an index into this slice and
// removing an element here would silently repoint all of them.
func absorb(findings []Finding, group map[string]int, dst, src int) {
	d, s := &findings[dst], &findings[src]
	d.Ratings = append(d.Ratings, s.Ratings...)
	d.Identifiers = append(d.Identifiers, s.Identifiers...)
	d.bundle = append(d.bundle[:len(d.bundle):len(d.bundle)], s.bundle...)
	d.aliases = append(d.aliases[:len(d.aliases):len(d.aliases)], s.aliases...)
	d.members = append(d.members[:len(d.members):len(d.members)], s.members...)
	d.noticed = append(d.noticed[:len(d.noticed):len(d.noticed)], s.noticed...)
	d.selfNoticed = append(d.selfNoticed[:len(d.selfNoticed):len(d.selfNoticed)], s.selfNoticed...)
	if beats(winnerOf(*s), winnerOf(*d)) {
		// Every field that describes the displayed record moves with it, as
		// in Match's own beats() swap: without the join and mirror fields the
		// finding named one record and described another's (audit A13, D10).
		// FrozenSince cannot differ between two groups of one package today
		// (the swap in Match says why), so no test can tell its line from its
		// absence; it is carried for the same pairing.
		d.Advisory, d.Evidence = s.Advisory, s.Evidence
		d.MatchedName = s.MatchedName
		d.MatchedViaProvides = s.MatchedViaProvides
		d.CrossMappedFrom = s.CrossMappedFrom
		d.FrozenSince = s.FrozenSince
		d.Severity, d.Score = s.Severity, s.Score
	}
	s.Ratings = nil
	for id, idx := range group {
		if idx == src {
			group[id] = dst
		}
	}
}

// lookupIDs is every name a record answers to, for display and lookup rather
// than for grouping — so unlike identifiers() it includes upstream (D3) and,
// since D72, related (D71 decision 1).
//
// Which field carries the CVE depends on the ecosystem, and the two measured
// cases are exact mirror images: on the live Go dump all 8,510 records have an
// empty upstream and carry the CVE in aliases, while on the live Alpine dump
// all 4,405 have an empty aliases and carry it in upstream. AlmaLinux is a
// third shape entirely — both aliases and upstream empty, the CVE ONLY in
// related — which Related is safe to append here unconditionally: it is
// populated on the advisory in the first place only for distro-authored
// records (osv.distroAuthored's own comment explains why a global read is
// rejected), so a language-ecosystem record's genuinely-different `related`
// advisories never reach this field at all.
func lookupIDs(a advisory.Advisory) []string {
	out := make([]string, 0, 1+len(a.Aliases)+len(a.Upstream)+len(a.Related))
	out = append(out, a.ID)
	out = append(out, a.Aliases...)
	out = append(out, a.Upstream...)
	return append(out, a.Related...)
}

// selfIDs is the names a record gives the vulnerability it IS: its id, its
// aliases and its upstream. lookupIDs less `related`.
func selfIDs(a advisory.Advisory) []string {
	out := make([]string, 0, 1+len(a.Aliases)+len(a.Upstream))
	out = append(out, a.ID)
	out = append(out, a.Aliases...)
	return append(out, a.Upstream...)
}

// bundledCVEs is Finding.Bundled: the CVE-shaped related ids that are not
// also one of the finding's own names, upper-cased, deduplicated and sorted.
// A related id that is not a CVE (an RHSA an ALSA points back to) is not a
// vulnerability the finding stands for and stays out.
//
// A distributor's per-CVE spelling (UBUNTU-CVE-..., DEBIAN-CVE-...) is the
// CVE it names (QA 2026-12-03 A1): a USN's upstream lists both, and read as
// a name of the notice's own, a waiver of UBUNTU-CVE-A had suppressed the
// notice, its sibling CVE-B included.
func bundledCVEs(self, related []string) []string {
	own := make(map[string]bool, len(self))
	for _, id := range self {
		own[strings.ToUpper(id)] = true
		if c := cveOf(id); c != "" {
			own[c] = true
		}
	}
	var out []string
	for _, id := range related {
		if c := cveOf(id); c != "" && !own[c] {
			out = append(out, c)
		}
	}
	return dedupSorted(out)
}

// SameCVE reports whether a and b name one CVE, reading a distributor's
// per-CVE id (UBUNTU-CVE-..., DEBIAN-CVE-...) as the CVE it names.
func SameCVE(a, b string) bool {
	ca, cb := cveOf(a), cveOf(b)
	return ca != "" && ca == cb
}

// BundledNames is every spelling of the bundled CVE cve the finding carries
// -- the CVE itself and a distributor's per-CVE id for it -- which is what a
// waiver of that one CVE may name (QA 2026-12-03 A1).
func (f Finding) BundledNames(cve string) []string {
	out := []string{cve}
	for _, id := range f.Identifiers {
		if strings.EqualFold(id, cve) {
			continue
		}
		if SameCVE(id, cve) || strings.EqualFold(f.aliasOf[strings.ToUpper(id)], cve) {
			out = append(out, id)
		}
	}
	return out
}

// Waived is one bundled CVE a waiver exonerated on a finding that is still
// reported (D171).
type Waived struct {
	CVE    string
	Reason string
	// Source is "ignore-file" or "vex", Suppressed.Source's own values.
	Source string
}

// BundledCVE returns the bundled CVE id names, in the finding's own
// spelling, or false when id is not one of them -- when it is one of the
// finding's own names, or no name of the finding at all.
//
// A name a joined record gives that one CVE is the CVE too (aliasOf): the
// GHSA id of the record that IS a bundled CVE names that CVE and nothing
// else the finding stands for.
func (f Finding) BundledCVE(id string) (string, bool) {
	for _, c := range f.Bundled {
		if strings.EqualFold(c, id) || SameCVE(c, id) {
			return c, true
		}
	}
	// One of two records a database gave the finding is a part of it, not a
	// name of the whole (siblings).
	for _, s := range f.siblings {
		if strings.EqualFold(s, id) {
			return s, true
		}
	}
	if c := f.aliasOf[strings.ToUpper(id)]; c != "" && slices.Contains(f.Bundled, c) {
		return c, true
	}
	return "", false
}

// WaivableParts is what a waiver may exonerate on the finding one at a time
// while the finding stays reported: the CVEs it bundles (D171) and, where a
// database gave it two or more records, each of those records by its id
// (C1). A finding is suppressed once every bundled CVE, or every one of
// those records, has been waived (FullyWaived).
func (f Finding) WaivableParts() []string {
	if len(f.siblings) == 0 {
		return f.Bundled
	}
	return append(f.Bundled[:len(f.Bundled):len(f.Bundled)], f.siblings...)
}

// IsWaived reports whether the bundled CVE cve has been waived.
func (f Finding) IsWaived(cve string) bool {
	for _, w := range f.Waived {
		if strings.EqualFold(w.CVE, cve) {
			return true
		}
	}
	return false
}

// FullyWaived reports whether every CVE the finding bundles has been waived:
// nothing it stands for is left, and the finding is suppressed. False for a
// finding that bundles none -- that one is waived only by its own name --
// and for one that also carries a CVE AS a name of its own (an alias beside
// the bundle): that CVE is not in Bundled, no bundled waiver speaks for it,
// and only a waiver naming it, which suppresses the finding outright, does.
func (f Finding) FullyWaived() bool {
	// Every advisory of a database that gave the finding several, each
	// waived by its own id, is everything that database says of it
	// (siblings), whatever CVE spelling is left unnamed. Asked first: a
	// sibling that is one CVE makes that CVE a name of the finding, and the
	// rule below would hold the finding to a waiver naming it.
	if len(f.siblings) > 0 && !slices.ContainsFunc(f.siblings, func(s string) bool { return !f.IsWaived(s) }) {
		return true
	}
	if len(f.Bundled) == 0 {
		return false
	}
	for _, id := range f.Identifiers {
		if _, bundled := f.BundledCVE(id); !bundled && strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			return false
		}
	}
	for _, c := range f.Bundled {
		if !f.IsWaived(c) {
			return false
		}
	}
	return true
}

// WithWaived returns f with one more waived CVE. A copy: findings are passed
// by value between the waiver passes and must not share the slice.
func (f Finding) WithWaived(w Waived) Finding {
	f.Waived = append(append([]Waived(nil), f.Waived...), w)
	return f
}

// WaivedReason is the reason a fully waived finding is suppressed for: each
// CVE's own, because two waivers rarely say the same thing.
func (f Finding) WaivedReason() string {
	parts := make([]string, 0, len(f.Waived))
	for _, w := range f.Waived {
		parts = append(parts, w.CVE+": "+w.Reason)
	}
	return strings.Join(parts, "; ")
}

// advisoryCVEs is the CVE-shaped subset of lookupIDs, upper-cased,
// deduplicated and sorted: the CVEs a skip of this advisory leaves unjudged
// (QA 2026-11-10). Related reaches lookupIDs only for the distro-authored
// records that carry it, so a language record's unrelated `related` ids never
// reach this list.
func advisoryCVEs(a advisory.Advisory) []string {
	var out []string
	for _, id := range lookupIDs(a) {
		if u := strings.ToUpper(id); strings.HasPrefix(u, "CVE-") {
			out = append(out, u)
		}
	}
	return dedupSorted(out)
}

// dedupSorted sorts and removes blanks and repeats. Two records describing one
// vulnerability name most of the same identifiers, so the union is mostly
// overlap; sorting keeps the rendered list from depending on arrival order.
func dedupSorted(ids []string) []string {
	sort.Strings(ids)
	out := ids[:0]
	var prev string
	for i, id := range ids {
		if id == "" || (i > 0 && id == prev) {
			continue
		}
		prev = id
		out = append(out, id)
	}
	return out
}

// winnerOf is the rating that set a finding's band — the record it displays.
//
// Reconstructed from the finding rather than tracked beside it: Advisory,
// Severity and Score are only ever assigned together, so this is exact, and it
// leaves Ratings free to be sorted without disturbing anything.
func winnerOf(f Finding) Rating {
	return Rating{
		Database:   f.Advisory.Database,
		AdvisoryID: f.Advisory.ID,
		Severity:   f.Severity,
		Score:      f.Score,
	}
}

// vectorsOf unwraps the severity values carried on an advisory — ordinarily
// CVSS vectors, or (D72) a distro's own severity WORD when a record has no
// CVSS vector at all (severity.Of recognizes both by content). It does no
// picking of its own — severity.Highest already skips what does not score
// and takes the worst of what does — this only exists because Advisory.Severity
// is a slice of (type, value) pairs and Highest wants the values alone.
// sevScore caches one severity.Highest answer for memoHighest below.
type sevScore struct {
	band   severity.Band
	score  float64
	fromV2 bool // D156: the band came from a CVSS v2 vector
}

// memoHighest is severity.Highest with a per-Match cache keyed on the joined
// vector text. Measured 2026-09-01: a 12,742-finding scan called Highest
// 33,305 times over only 3,368 distinct vector sets — 89.9% of the CVSS
// parsing was re-parsing strings already scored in the same scan, ~7% of
// Match's CPU and ~200 MB of its allocation. D13's derive-at-query-time
// discipline is untouched: nothing is stored, the cache lives exactly as
// long as one Match call.
//
// The "|" separator cannot appear in a well-formed CVSS vector, but a
// malformed upstream vector could carry one and make two different vector
// LISTS share a key — so any vector containing the separator bypasses the
// cache entirely rather than risking an aliased answer. Correct-but-slower
// on garbage input beats fast-but-possibly-wrong.
func memoHighest(memo map[string]sevScore, vectors []string) (severity.Band, float64, bool) {
	for _, v := range vectors {
		if strings.ContainsRune(v, '|') {
			return severity.HighestDetail(vectors)
		}
	}
	var key string
	if len(vectors) == 1 {
		key = vectors[0] // the common case: no join allocation
	} else {
		key = strings.Join(vectors, "|")
	}
	if v, ok := memo[key]; ok {
		return v.band, v.score, v.fromV2
	}
	b, s, v2 := severity.HighestDetail(vectors)
	memo[key] = sevScore{band: b, score: s, fromV2: v2}
	return b, s, v2
}

// recordAttribution is D192's two display facts about a matched record's
// rating, read from the record's own severity entries: who wrote each one,
// when the record says so for any of them, and the vendor's word when a word
// set the band. Neither decides anything.
func recordAttribution(sev []advisory.Severity, fromV2 bool, sevMemo map[string]sevScore, wordMemo map[string]string) ([]Assessment, string) {
	labelled, worded := false, false
	for _, s := range sev {
		labelled = labelled || s.Source != ""
		worded = worded || !strings.HasPrefix(s.Score, "CVSS:")
	}
	word := ""
	// (BandingWord says "" for a band a v2 vector set, so the fromV2 test
	// changes no answer and a mutation dropping it survives; it saves the
	// lookup.)
	if worded && !fromV2 {
		vectors := make([]string, 0, len(sev))
		for _, s := range sev {
			vectors = append(vectors, s.Score)
		}
		key := strings.Join(vectors, "|")
		w, ok := wordMemo[key]
		if !ok {
			w = severity.BandingWord(vectors)
			wordMemo[key] = w
		}
		word = w
	}
	if !labelled {
		return nil, word
	}
	out := make([]Assessment, 0, len(sev))
	for _, s := range sev {
		band, score, v2 := memoHighest(sevMemo, []string{s.Score})
		a := Assessment{Scorer: s.Source, Vector: s.Score, Severity: band, Score: score}
		if rest, ok := strings.CutPrefix(s.Score, "CVSS:"); ok {
			a.Version, _, _ = strings.Cut(rest, "/")
		} else if !v2 {
			// A word, not a vector: the record's own priority or severity
			// word. It bands; it is no score, and the number a word stands
			// at is not shown as one (branch review).
			a.Word, a.Score = true, 0
		}
		out = append(out, a)
	}
	return out, word
}

// notApplicableRating is the one rating a NotApplicable finding carries,
// with the attribution a finding's own rating has (D192 review).
func notApplicableRating(a advisory.Advisory, band severity.Band, score float64, fromV2 bool, ev version.Evidence, sevMemo map[string]sevScore, wordMemo map[string]string) Rating {
	r := Rating{Database: a.Database, AdvisoryID: a.ID, Severity: band, Score: score, FromCVSSv2: fromV2,
		Fixed: ev.Fixed, FixState: fixStateOf(ev)}
	r.Assessments, r.Word = recordAttribution(a.Severity, fromV2, sevMemo, wordMemo)
	return r
}

func vectorsOf(a advisory.Advisory) []string {
	vectors := make([]string, 0, len(a.Severity))
	for _, s := range a.Severity {
		vectors = append(vectors, s.Score)
	}
	return vectors
}

// identifiers returns the IDs that denote the same vulnerability as a: its own
// and its aliases.
//
// Upstream is deliberately excluded. OSV defines it as "derived from", not as
// identity, so a record can declare an upstream it is not the same
// vulnerability as.
//
// The reason for excluding it changed when findings started keeping every
// record's rating. It used to be a false-negative argument — a wrongly joined
// record was dropped and its advisory never reported. That is no longer true:
// a joined record contributes a Rating carrying its own severity and fixed
// version, so nothing disappears. What survives is the weaker but still
// sufficient argument that merging two distinct vulnerabilities into one
// finding reports one row where two are owed, and understates the work.
//
// Upstream is still read for the KISA join (D3), which asks a different
// question: which records describe the same CVE, not which are the same
// finding. Measured on the live Go dump, upstream is empty on all 8,510
// records while aliases already carry the CVE, GO- and BIT- identifiers, so
// leaving it out costs nothing today either.
func identifiers(a advisory.Advisory) []string {
	ids := make([]string, 0, 1+len(a.Aliases))
	ids = append(ids, a.ID)
	ids = append(ids, a.Aliases...)
	return ids
}

// Sorting keeps output deterministic and diffable, which is design goal #3.
//
// Both comparators key all the way down to something that distinguishes any
// two distinct entries. A partial key would leave ties to sort.Slice, which is
// not stable, so two runs over identical input could order them differently —
// the exact churn the goal forbids. SliceStable is used as well, so that even
// a genuine tie resolves the same way every time.
func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Package.Ecosystem != b.Package.Ecosystem {
			return a.Package.Ecosystem < b.Package.Ecosystem
		}
		if a.Package.Name != b.Package.Name {
			return a.Package.Name < b.Package.Name
		}
		if a.Package.Version != b.Package.Version {
			return a.Package.Version < b.Package.Version
		}
		if a.Advisory.ID != b.Advisory.ID {
			return a.Advisory.ID < b.Advisory.ID
		}
		if a.Package.PURL != b.Package.PURL {
			return a.Package.PURL < b.Package.PURL
		}
		// Two installs of one package at one version share a purl and differ
		// only in where they were found — nested node_modules produce exactly
		// that. Location is the last thing that tells them apart.
		return locationKey(a.Package) < locationKey(b.Package)
	})
}

// sortRatings orders a finding's ratings by database, then by advisory ID.
//
// Without it they would come out in whichever order the package index listed
// the records — reintroducing, in the output, the exact dependence on
// incidental ordering that D25 removes from the verdict. Two records from one
// database are possible (a database can issue a second record for the same
// CVE), so the ID is needed to make this a total order.
func sortRatings(rs []Rating) {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].Database != rs[j].Database {
			return rs[i].Database < rs[j].Database
		}
		return rs[i].AdvisoryID < rs[j].AdvisoryID
	})
}

func sortSkipped(ss []Skipped) {
	sort.SliceStable(ss, func(i, j int) bool {
		a, b := ss[i], ss[j]
		if a.Package.Ecosystem != b.Package.Ecosystem {
			return a.Package.Ecosystem < b.Package.Ecosystem
		}
		if a.Package.Name != b.Package.Name {
			return a.Package.Name < b.Package.Name
		}
		if a.Package.Version != b.Package.Version {
			return a.Package.Version < b.Package.Version
		}
		if a.AdvisoryID != b.AdvisoryID {
			return a.AdvisoryID < b.AdvisoryID
		}
		if a.Reason != b.Reason {
			return a.Reason < b.Reason
		}
		if a.Package.PURL != b.Package.PURL {
			return a.Package.PURL < b.Package.PURL
		}
		return locationKey(a.Package) < locationKey(b.Package)
	})
}

// locationKey renders every location a package was found at into one
// comparable string, so the comparators above are genuinely total orders.
//
// Reading only Locations[0] would leave two installs that agree on their first
// location but differ later comparing equal, and their order would then depend
// on input order surviving unchanged. LayerDigest is included because image
// scanning will populate it, and two copies of a package in different layers
// are different findings.
//
// EntryPath is included because Path joins a nested archive's levels with a
// character an entry's name may hold: a package in an entry named
// "a.jar!b.jar" and one in b.jar inside a.jar share Path and are two installs
// (D201, revised 2026-12-15). It is written only when set, as its quoted
// spelling, so the key of every location without levels is the string it was.
func locationKey(p pkgmeta.Package) string {
	var b strings.Builder
	for i, l := range p.Locations {
		if i > 0 {
			b.WriteString("\x00")
		}
		b.WriteString(l.Path)
		b.WriteString("\x00")
		b.WriteString(l.LayerDigest)
		b.WriteString("\x00")
		b.WriteString(l.Install)
		if len(l.EntryPath) > 0 {
			b.WriteString("\x00")
			b.WriteString(l.EntrySpelling())
		}
	}
	return b.String()
}

// coalesceAffected merges an advisory's entries for one package into one
// before they are judged (QA 2026-12-03 C8). OSV lets a record list the same
// package in several entries, one per release line or per import path, and
// they are a union like the ranges inside one entry. Judged one entry at a
// time, the first entry holding the version won: two entries [0, 2.0) and
// [0, 3.0) advised 2.0 or 3.0 by the order they were written in, 2.0 was
// still affected, and an open entry listed first turned --fail-on-unfixable
// on. Merged, AffectsVersion walks every range, advises the bound that
// clears them all and checks it (settleFix). Entries are merged only when
// nothing else tells them apart: ecosystem, name, module stream and the
// SLE codestream a Leap entry was mirrored from.
func coalesceAffected(in []advisory.Affected) []advisory.Affected {
	if len(in) < 2 {
		return in
	}
	type key struct{ eco, name, stream, mirrored, arches string }
	at := map[key]int{}
	out := make([]advisory.Affected, 0, len(in))
	for _, aff := range in {
		// Entries of different architecture scopes stay apart: merged, one
		// architecture's fix would judge another's system (L4).
		// Go platform conditions (D181) are not part of the key: an entry
		// that does not apply to the binary is taken out before this, and
		// the ones that do are one union.
		k := key{aff.Ecosystem, pkgmeta.NormalizeName(aff.Ecosystem, aff.Name), aff.ModuleStream, aff.CrossMappedFrom, strings.Join(aff.Arches, ",")}
		i, ok := at[k]
		if !ok {
			at[k] = len(out)
			out = append(out, aff)
			continue
		}
		m := &out[i]
		// Two rows of one notice for one package: the notice's CVEs for
		// the release are every row's, and it is scoped only if each row
		// says so. The first row's list was kept and the rest dropped, so
		// which CVEs the notice carried, the rating joined on them and
		// whether it folded all turned on the order the rows were stored
		// in (D25; Codex review 2026-12-14, R6: no published USN has two
		// such rows today). A row with no list leaves the notice unscoped,
		// the reading that drops nothing.
		m.NoticeScoped = m.NoticeScoped && aff.NoticeScoped
		for _, id := range aff.NoticeCVEs {
			if !slices.Contains(m.NoticeCVEs, id) {
				m.NoticeCVEs = append(m.NoticeCVEs[:len(m.NoticeCVEs):len(m.NoticeCVEs)], id)
			}
		}
		slices.Sort(m.NoticeCVEs)
		m.Ranges = append(m.Ranges[:len(m.Ranges):len(m.Ranges)], aff.Ranges...)
		m.Versions = append(m.Versions[:len(m.Versions):len(m.Versions)], aff.Versions...)
		// Imports are not merged: the merged entry's are never read, because
		// goReleaseLineAdvice reads the record's own entries, one by one.
		// Two entries for one package rate one package: each rating is kept
		// and the highest wins at query time (D25).
		for _, s := range aff.Severity {
			if !slices.Contains(m.Severity, s) {
				m.Severity = append(m.Severity[:len(m.Severity):len(m.Severity)], s)
			}
		}
	}
	return out
}
