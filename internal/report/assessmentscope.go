package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// AssessmentScopeRecord says what a distribution's packages were assessed
// against, and where that data stops (D179).
//
// Alpine's secdb and aports record two things: the version that fixed a CVE
// and, under "0" with no version, a statement that the package was never
// affected (busybox CVE-2021-42373 in 3.19 and 3.25). The active OSV Alpine
// data assay reads carries the fixes only. So a CVE with no published fix has
// no record in assay's database, whether Alpine wrote it under "0" or wrote
// nothing, and assay cannot see it: measured 2026-12-07, a supported 3.25
// image held two busybox CVEs with no fix there and assay reported 0 apk
// findings for it. The record makes that limit part of the result rather
// than part of the docs.
//
// It describes the DATA, not this scan. It is present whenever the inventory
// holds a package under one of the distribution's keys, including a release
// the database does not carry (0 evaluated under that key): whether the
// packages were evaluated is that key's coverage[] entry and skipped[], never
// this. summary.evaluated counts every ecosystem in the target, so beside an
// npm package it is not 0.
// So it is neither a skip nor incompleteness and reaches no gate.
type AssessmentScopeRecord struct {
	// Distribution is the distribution the statement is about ("Alpine").
	Distribution string `json:"distribution"`
	// Ecosystems are the inventory's keys of that distribution, sorted.
	Ecosystems []string `json:"ecosystems"`
	// Basis names what the assessment is made of.
	Basis string `json:"basis"`
	// Supplementary is the state of any data beyond the basis. "none" until
	// D179's second step (tracker candidates) is built.
	Supplementary string `json:"supplementary"`
	// Statement is the sentence the table run prints on stderr.
	Statement string `json:"statement"`
}

const (
	// BasisRecordedFixes: judged on the fixes the distribution has recorded.
	BasisRecordedFixes = "distribution-recorded-fixes"
	// SupplementaryNone: the database carries no supplementary data.
	SupplementaryNone = "none"

	alpineDistribution = "Alpine"
	// alpineKeyPrefix ends at the colon on purpose: "Alpaquita:23" is a
	// different distribution with its own feed, and D179 measured Alpine only.
	alpineKeyPrefix = "Alpine:"
	// alpineScopeStatement never says the packages were evaluated, judged or
	// checked (D179 as corrected 2026-12-07): on a release the database lacks
	// that would be a false claim printed beside "0 evaluated".
	alpineScopeStatement = "Assay's Alpine assessment covers the fixes the distribution has published. " +
		"A CVE with no recorded fix may exist."
	assessmentScopeRuleID = "assay/assessment-scope"
)

// isAlpineEcosystem reports whether an ecosystem key is an Alpine release's.
func isAlpineEcosystem(key string) bool {
	return strings.HasPrefix(key, alpineKeyPrefix)
}

// AssessmentScope is the scope records for the inventory's keys: one for
// Alpine when any key is an Alpine release's, none otherwise. Derived from
// Keys so every renderer states the same answer from the one place.
func (c Coverage) AssessmentScope() []AssessmentScopeRecord {
	var keys []string
	for _, k := range c.Keys {
		if isAlpineEcosystem(k.Ecosystem) {
			keys = append(keys, k.Ecosystem)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)
	return []AssessmentScopeRecord{{
		Distribution:  alpineDistribution,
		Ecosystems:    keys,
		Basis:         BasisRecordedFixes,
		Supplementary: SupplementaryNone,
		Statement:     alpineScopeStatement,
	}}
}

// AssessmentScopeNote prints each scope statement as a stderr note, the
// D141 inventory-scope line's channel: stdout stays the report.
func AssessmentScopeNote(w io.Writer, c Coverage) {
	for _, s := range c.AssessmentScope() {
		fmt.Fprintln(w, "note: "+s.Statement)
	}
}

// assessmentScopeMessage is the SARIF wording: the statement and the keys it
// is about, since a SARIF reader has no coverage table beside it.
func assessmentScopeMessage(s AssessmentScopeRecord) string {
	return s.Statement + " (" + strings.Join(s.Ecosystems, ", ") + ")"
}

// assessmentScopeRule is D179's rule, declared whenever an
// assay/assessment-scope result is emitted and never otherwise (D55).
func assessmentScopeRule() sarifRule {
	return sarifRule{
		ID:               assessmentScopeRuleID,
		Name:             "AssessmentScope",
		ShortDescription: sarifText{Text: "Alpine packages are assessed against the fixes Alpine has published"},
		FullDescription: sarifText{Text: "Assay judges Alpine packages against the fixes Alpine has published, " +
			"which is what its database holds for Alpine. A CVE with no published fix is not among them, " +
			"whether Alpine recorded it as not affecting the package or recorded nothing, so a result with " +
			"no finding for an Alpine package does not rule such a CVE out (D179). Whether the packages were " +
			"evaluated at all is stated by the run's summary and its not-evaluated results, not by this note."},
		// No security-severity: this is a statement of scope, not a finding.
		Properties: map[string]any{"tags": []string{"security", "assessment-scope"}},
	}
}
