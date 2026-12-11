// Package severity turns a stored CVSS vector into a band a verdict can be
// built on. Bands are derived at query time from the vector (D13) rather than
// read from a value baked in at database build time, so a scoring correction
// ships as a code change instead of a rebuild.
package severity

import (
	"errors"
	"fmt"
	"strings"
)

// ErrUnscorable marks a vector this package cannot turn into a score. It is a
// sentinel so a caller can tell "we could not rate this" from a real failure
// and count it, rather than treating an unrated finding as an absent one.
var ErrUnscorable = errors.New("unscorable severity vector")

// Of scores one severity value and returns its band — ordinarily a CVSS
// vector, or (D72) a distro's own severity WORD when the record carries no
// CVSS vector at all.
//
// It takes the value and nothing else. The record's own declared type is not
// a parameter because it is not reliable: one advisory in the live database
// files a `CVSS:3.1/...` vector under `CVSS_V4`. Dispatching on the label
// would hand that vector to the wrong scorer, and there is no arrangement of
// the two scorers under which that produces an error rather than a plausible
// wrong number. The version inside the vector is the only trustworthy source,
// so it is the only one consulted — and a vendor word needs no such label
// either: it cannot collide with a CVSS vector's own "CVSS:3."/"CVSS:4."
// prefix, so content alone still disambiguates.
//
// An unscorable value is (Unknown, 0, error). It is never a band: guessing
// is the same failure as coercing absent severity to low (D17), and the
// caller needs to count it, which it cannot do if the guess looks like data.
func Of(vector string) (Band, float64, error) {
	var (
		score float64
		err   error
	)
	switch {
	case strings.HasPrefix(vector, "CVSS:3."):
		score, err = scoreV3(vector)
	case strings.HasPrefix(vector, "CVSS:4."):
		score, err = scoreV4(vector)
	default:
		// D72: AlmaLinux's ALSA records carry no CVSS vector anywhere in the
		// archive (measured 2026-08-19: 0%) — their only severity signal is
		// the vendor's own word, lifted from the summary's leading
		// "Word:" prefix at ingestion (osv.Convert) into a VENDOR_WORD
		// severity entry whose Score is the bare word rather than a vector.
		if vw, ok := vendorSeverityWords[vector]; ok {
			return vw.band, vw.score, nil
		}
		return Unknown, 0, fmt.Errorf("%w: %q is not a version this scores", ErrUnscorable, vector)
	}
	if err != nil {
		return Unknown, 0, err
	}
	return bandOf(score), score, nil
}

// vendorSeverityWords maps a distro's declared severity WORD to a band and a
// representative score matching bandOf's own boundaries, so a word-derived
// rating sits in the same ordering as a CVSS-derived one (severity.Highest
// compares scores across a mix of both) instead of comparing as a different
// kind of value.
//
// The base mapping is the RHSA convention — Critical, Important, Moderate,
// Low — which AlmaLinux's ALSA summaries inherit byte-for-byte (D72); Amazon
// Linux's own "Medium" (D73) and Fedora's own "Urgent"/"High" (D75) were
// added alongside it rather than folded into it, because each is a
// genuinely different WORD a different vendor writes for the same band, not
// a spelling variant of an existing one — see each entry's own comment for
// why. A word not in this table is left unrecognized rather than guessed
// at: Of's default branch then reports it unscorable, and severity.Highest
// skips it exactly as it skips a garbled CVSS vector, landing on Unknown
// rather than a fabricated band (D17) — coercing an unexpected spelling to
// Low would hide whatever the vendor actually asserted behind a silent
// misclassification.
var vendorSeverityWords = map[string]struct {
	band  Band
	score float64
}{
	"Critical":  {Critical, 9.0},
	"Important": {High, 7.0},
	"Moderate":  {Medium, 4.0},
	// D73: Amazon Linux's ALAS feed spells this same band "Medium" rather
	// than RHSA's "Moderate" (measured 2026-08-19 against both AL2's and
	// AL2023's live core updateinfo.xml: the literal text is
	// "<severity>Medium</severity>" / "<severity>medium</severity>", never
	// "Moderate"). A different vendor, a different word, the same band and
	// the same representative score, so a word-derived rating from either
	// distro sits at the identical point in severity.Highest's ordering --
	// two keys mapping to one value rather than a second Medium a caller
	// would have to know to check for.
	"Medium": {Medium, 4.0},
	"Low":    {Low, 0.1},
	// GHSA's database_specific.severity, upper-case as published. "HIGH" and
	// "CRITICAL" are its own words, not another vendor's in capitals.
	"CRITICAL": {Critical, 9.0},
	"HIGH":     {High, 7.0},
	"MODERATE": {Medium, 4.0},
	"LOW":      {Low, 0.1},
	// D75: Fedora's Bodhi feed has its own five-word ladder --
	// urgent/high/medium/low/unspecified -- and "urgent"/"high" are
	// genuinely different WORDS from RHSA's "Critical"/"Important", not a
	// casing or spelling variant of them (measured 2026-08-19: Bodhi never
	// writes "Critical" or "Important" anywhere). Mapped faithfully rather
	// than renamed: the STORED word stays "Urgent"/"High" -- what the
	// Fedora packager actually wrote -- while banding to the same ordinal
	// place (Critical/High) that severity.Highest compares against a mix of
	// every other source's ratings, the same "two keys, one value" shape
	// the "Medium" entry above set for Amazon Linux's own spelling.
	"Urgent": {Critical, 9.0},
	"High":   {High, 7.0},
}

// Highest returns the worst band across a record's vectors, and that band's
// score.
//
// A finding is as severe as its worst rating. Taking the first vector instead
// would make the band depend on the order OSV happens to serialize them in,
// which is not a property of the vulnerability.
//
// Vectors that cannot be scored are skipped rather than allowed to suppress
// their scorable siblings; only when nothing at all scores is the result
// Unknown. That is a different claim from None — "we could not tell" versus
// "rated zero" — and D17 turns on the difference.
func Highest(vectors []string) (Band, float64) {
	band, score, _ := HighestDetail(vectors)
	return band, score
}

// BandingWord is the vendor's word that set the band HighestDetail returns
// for vectors, or "" when a CVSS vector set it (D192). A word bands through
// a representative score -- Critical is 9.0 -- which the vendor never
// published as a number; a renderer that prints the score owes the reader
// the word it stands for. At equal scores the vector is the answer: it is
// the number someone actually stated.
func BandingWord(vectors []string) string {
	best, bestScore, word := Unknown, 0.0, ""
	for _, v := range vectors {
		band, score, err := Of(v)
		if err != nil {
			continue
		}
		isWord := !strings.HasPrefix(v, "CVSS:")
		if best == Unknown || score > bestScore || (score == bestScore && word != "" && !isWord) {
			best, bestScore = band, score
			word = ""
			if isWord {
				word = v
			}
		}
	}
	if best != Unknown {
		return word
	}
	for _, v := range vectors {
		if _, _, ok := scoreV2(v); ok {
			return ""
		}
	}
	// Canonical's priority, the last fallback: the highest of them.
	for _, v := range vectors {
		if p, ok := ubuntuPriorities[v]; ok && (word == "" || p.score > bestScore) {
			bestScore, word = p.score, v
		}
	}
	return word
}

// HighestDetail is Highest, and also says whether the answer came from a
// CVSS v2 vector (D156).
//
// v2 is a fallback, never a peer. It bands the record only when nothing else
// in it scores -- no v3, no v4, no vendor word -- which is how NVD itself
// presents a CVE it never re-scored (72,405 of its 391,806 ratings in the
// published database of 2026-10-27, all from before 2016 but 215). Taking v2
// into the max instead would raise 2,272 ratings that carry both, on the
// strength of the older, coarser metric. Of still refuses a v2 vector, so no
// other caller can put one beside v3 by accident.
func HighestDetail(vectors []string) (Band, float64, bool) {
	best, bestScore := Unknown, 0.0
	for _, v := range vectors {
		band, score, err := Of(v)
		if err != nil {
			continue
		}
		if best == Unknown || score > bestScore {
			best, bestScore = band, score
		}
	}
	if best != Unknown {
		return best, bestScore, false
	}
	fromV2 := false
	for _, v := range vectors {
		score, band, ok := scoreV2(v)
		if !ok {
			continue
		}
		if !fromV2 || score > bestScore {
			best, bestScore, fromV2 = band, score, true
		}
	}
	if fromV2 {
		return best, bestScore, true
	}
	// Last of all, Canonical's priority word. Canonical says it schedules
	// fixes rather than rates severity, so it never outweighs a vector in the
	// same record; but a record holding nothing else was Unknown, which no
	// --fail-on band counts, whatever Canonical had said (QA 2026-11-20).
	for _, v := range vectors {
		if p, ok := ubuntuPriorities[v]; ok && (best == Unknown || p.score > bestScore) {
			best, bestScore = p.band, p.score
		}
	}
	return best, bestScore, false
}

// ubuntuPriorities bands the words OSV carries under severity type "Ubuntu",
// lower-case as published. Separate from vendorSeverityWords because those
// enter the maximum beside a vector and these only stand in for one.
// "negligible" is Low: there is no band between None and Low, and None would
// say the CVE was rated harmless.
var ubuntuPriorities = map[string]struct {
	band  Band
	score float64
}{
	"critical":   {Critical, 9.0},
	"high":       {High, 7.0},
	"medium":     {Medium, 4.0},
	"low":        {Low, 0.1},
	"negligible": {Low, 0.1},
}

// Band is a severity class. The ordering is None < Low < Medium < High <
// Critical, with Unknown deliberately outside it (D17).
//
// Unknown is declared LAST, above Critical, and that is not cosmetic. If it
// were zero-valued and sorted below None, every accidental bare `>=`
// comparison would quietly agree with AtOrAbove's explicit guard, so deleting
// the guard would leave the suite green — the guard would be decorative.
// Placed above Critical, a bare comparison disagrees loudly: dropping the
// guard makes Unknown clear every threshold and the test goes red.
//
// It also picks the safer direction for any comparison that escapes this
// package. An unrated finding treated as the worst is a false positive
// somebody notices; treated as the least, it is a false negative nobody does.
type Band int

const (
	None Band = iota
	Low
	Medium
	High
	Critical
	Unknown
)

func (b Band) String() string {
	switch b {
	case None:
		return "none"
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	case Unknown:
		return "unknown"
	}
	// Not reachable through ParseBand or Of, but a band rendered as "" reads
	// in a table as "not rated", which is a real and different state.
	return fmt.Sprintf("Band(%d)", int(b))
}

// AtOrAbove reports whether b meets a --fail-on threshold.
//
// Unknown never does, against any threshold including None. Half of all
// advisories carry no severity (D17); if `--fail-on none` swept them in, the
// flag would fire on nearly every scan and be switched off, which is how a
// gate stops gating. `--fail-on-unknown` is the flag for that intent, and it
// is separate so that asking for it has to be deliberate.
func (b Band) AtOrAbove(threshold Band) bool {
	if b == Unknown || threshold == Unknown {
		return false
	}
	return b >= threshold
}

// bandOf maps a base score to its band using the CVSS v3.1/v4.0 qualitative
// ratings, which are the same in both versions.
//
// The boundaries are inclusive at the bottom: 7.0 is High, not Medium. Scores
// arrive already rounded up to one decimal by the scorers, so they land
// exactly on these values often rather than rarely.
func bandOf(score float64) Band {
	switch {
	case score >= 9.0:
		return Critical
	case score >= 7.0:
		return High
	case score >= 4.0:
		return Medium
	case score >= 0.1:
		return Low
	default:
		return None
	}
}

// bandNames is the accepted spelling of each threshold, in ascending order so
// the error message reads as the scale it is.
var bandNames = []struct {
	name string
	band Band
}{
	{"none", None},
	{"low", Low},
	{"medium", Medium},
	{"high", High},
	{"critical", Critical},
}

// ParseBand resolves a --fail-on argument.
//
// "unknown" is rejected on purpose: accepting it would give one flag two
// meanings, since Unknown is not in the ordering and could not act as a
// threshold. Case is folded because which case a band name takes is not
// something a user should have to get right; surrounding whitespace is not,
// because a shell that produced it did something the user did not intend.
func ParseBand(s string) (Band, error) {
	lower := strings.ToLower(s)
	for _, b := range bandNames {
		if lower == b.name {
			return b.band, nil
		}
	}
	names := make([]string, 0, len(bandNames))
	for _, b := range bandNames {
		names = append(names, b.name)
	}
	// The accepted set is spelled out rather than described. grype calls the
	// bottom band `negligible` (D18), so someone arriving from it types a
	// name that does not exist here and needs to be shown the one that does.
	return Unknown, fmt.Errorf("invalid severity band %q: want one of %s",
		s, strings.Join(names, ", "))
}
