// Package nvd converts NVD's CVE 2.0 API into advisory.Rating: an opinion
// about what a CVE is worth, independent of which package is affected. That
// is why it enters through provider.Annotator rather than provider.Provider
// (D27) - NVD never says a package is affected, only how bad the CVE is.
package nvd

import (
	"github.com/kun9497/assay/internal/advisory"
)

// SourceName identifies ratings this provider supplied.
const SourceName = "NVD"

// rawVulnerability is one entry in an NVD API 2.0 page's "vulnerabilities"
// array.
type rawVulnerability struct {
	CVE rawCVE `json:"cve"`
}

type rawCVE struct {
	ID      string     `json:"id"`
	Metrics rawMetrics `json:"metrics"`
}

// rawMetrics mirrors the CVSS versions NVD carries side by side on one
// record: v2, v3.0, v3.1 and v4.0 all appear in the live feed. All four are
// read, not just cvssMetricV31 - dropping any one bakes today's scorer into
// the database, since severity.Highest (D13) picks among whichever versions
// are present at query time.
type rawMetrics struct {
	CvssMetricV2  []rawCvssMetric `json:"cvssMetricV2"`
	CvssMetricV30 []rawCvssMetric `json:"cvssMetricV30"`
	CvssMetricV31 []rawCvssMetric `json:"cvssMetricV31"`
	CvssMetricV40 []rawCvssMetric `json:"cvssMetricV40"`
}

// rawCvssMetric is one scorer's metric. Source and Type say who wrote it and
// whether it is the record's Primary or a Secondary assessment - NVD carries
// a CNA's score beside NIST's own on the same record (CVE-2023-52636: a CNA's
// 8.2 and NIST's 5.5), and both arrive under SourceName (QA 2026-12-04 H5).
// v2 states its baseSeverity beside cvssData rather than inside it.
type rawCvssMetric struct {
	Source       string      `json:"source"`
	Type         string      `json:"type"`
	CvssData     rawCvssData `json:"cvssData"`
	BaseSeverity string      `json:"baseSeverity"`
}

type rawCvssData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

// cvssTypeV2, cvssTypeV3 and cvssTypeV4 match advisory.Severity.Type's own
// documented set (CVSS_V2 | CVSS_V3 | CVSS_V4), not NVD's finer-grained
// metric names. NVD's v3.0 and v3.1 metrics both collapse to CVSS_V3,
// mirroring what OSV already writes for every 3.x vector it carries
// (verified against internal/provider/osv/record_test.go: a CVSS:3.1/...
// vector there is filed under "CVSS_V3", never "CVSS_V31"). Type is never
// actually consulted to pick a scorer - severity.Of dispatches on the vector
// string's own prefix, specifically because a record's declared type is not
// reliable (see severity.go) - so nothing is lost by not carrying the
// sub-version here: it is still fully recoverable from the vector string
// itself. What would be lost by keeping the finer names is a single,
// source-independent vocabulary for Type, which is what D1 (store in OSV
// shape; every provider normalizes into it, not per-source variants)
// actually asks for.
const (
	cvssTypeV2 = "CVSS_V2"
	cvssTypeV3 = "CVSS_V3"
	cvssTypeV4 = "CVSS_V4"
)

// convert turns one NVD vulnerability entry into a Rating. ok is false when
// the record carries no CVSS metric at all, or no id.
//
// That is a deliberate skip, not an oversight. severity.Highest(nil) already
// derives an empty Severity as "unknown", so the band would come out right
// either way - the reason to skip it is different. A Rating with no Severity
// would still name NVD as a source wherever ratings are listed (RatingsFor's
// result, --explain's per-source breakdown), so the report would show NVD as
// having weighed in on every CVE it fetched, including the ones it has no
// opinion about at all. That is noise in the one view built to explain a
// verdict.
func convert(v rawVulnerability) (advisory.Rating, bool) {
	var sev []advisory.Severity
	var who []advisory.Assessment
	add := func(typ string, ms []rawCvssMetric) {
		for _, m := range ms {
			if m.CvssData.VectorString == "" {
				continue
			}
			sev = append(sev, advisory.Severity{Type: typ, Score: m.CvssData.VectorString})
			word := m.CvssData.BaseSeverity
			if word == "" {
				word = m.BaseSeverity
			}
			who = append(who, advisory.Assessment{
				Scorer:       m.Source,
				Type:         m.Type,
				Version:      m.CvssData.Version,
				Vector:       m.CvssData.VectorString,
				BaseScore:    m.CvssData.BaseScore,
				BaseSeverity: word,
			})
		}
	}
	add(cvssTypeV2, v.CVE.Metrics.CvssMetricV2)
	add(cvssTypeV3, v.CVE.Metrics.CvssMetricV30)
	add(cvssTypeV3, v.CVE.Metrics.CvssMetricV31)
	add(cvssTypeV4, v.CVE.Metrics.CvssMetricV40)
	if len(sev) == 0 {
		return advisory.Rating{}, false
	}
	// A record carrying metrics but no id would otherwise be stored under the
	// key "\x00NVD". Nothing can ever read it back — the matcher only asks
	// RatingsFor about identifiers beginning "CVE-" — but SetMeta derives its
	// per-source counts by splitting stored keys, so it would count, and
	// `db status` would report rating an unreachable CVE (D20, in the
	// over-claiming direction). The URL would be a bare detail/ page too.
	if v.CVE.ID == "" {
		return advisory.Rating{}, false
	}
	return advisory.Rating{
		CVE:      v.CVE.ID,
		Source:   SourceName,
		Severity: sev,
		URL:      "https://nvd.nist.gov/vuln/detail/" + v.CVE.ID,
		// In the feed's own order, one entry per vector above: the order is
		// NVD's, deterministic per response, and a renderer sorts for display.
		Assessments: who,
	}, true
}
