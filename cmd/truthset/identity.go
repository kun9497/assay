package main

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// databaseRecord is the scan's provenance.database object, compacted, or ""
// when the document carries none. It is the database's identity where an
// artifact digest is absent: every field in it is the same each time one
// database is scanned (report.DatabaseProvenance) and its build time and
// sources' data dates differ between two builds.
func databaseRecord(raw []byte) string {
	var doc struct {
		Provenance struct {
			Database json.RawMessage `json:"database"`
		} `json:"provenance"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	d := bytes.TrimSpace(doc.Provenance.Database)
	if len(d) == 0 || bytes.Equal(d, []byte("null")) {
		return ""
	}
	var b bytes.Buffer
	if json.Compact(&b, d) != nil {
		return ""
	}
	return b.String()
}

// spellDatabase names a database record in a message by its build time, the
// field two local builds differ in first.
func spellDatabase(rec, builtAt string) string {
	if builtAt == "" {
		return rec
	}
	return "built " + builtAt + " " + rec
}

// spellTool names an assay build in a message.
func spellTool(version, commit string) string {
	if version == "" && commit == "" {
		return "(no tool record)"
	}
	return fmt.Sprintf("%s (commit %s)", version, commit)
}

// policyApplied is "" when the capture is the matcher's own verdict, and
// otherwise why it is not: a scan that read a waiver -- an ignore file with
// rules, or a VEX document -- or moved a finding into suppressed[]. truthset
// runs every scan with `--config none` and no `--vex`, so a live capture is
// never one; an offline capture handed in from a policy-applying run scored
// a waived CVE as the matcher's true negative (QA 2026-12-02, E12). The
// waiver record is read as well as suppressed[]: a VEX statement that waived
// nothing still names an input the labels did not ask for.
func policyApplied(doc *scanDoc) string {
	w := doc.Provenance.Waivers
	switch {
	case len(doc.Suppressed) > 0 || doc.Summary.Suppressed > 0:
		return fmt.Sprintf("the capture's scan waived %d finding(s) (suppressed), so it is not the matcher's verdict", max(len(doc.Suppressed), doc.Summary.Suppressed))
	case len(w.VEX) > 0:
		return fmt.Sprintf("the capture's scan read %d VEX document(s), so it is not the matcher's verdict", len(w.VEX))
	case w.IgnoreFile != nil && len(w.IgnoreFile.Rules) > 0:
		return fmt.Sprintf("the capture's scan read an ignore file with %d rule(s), so it is not the matcher's verdict", len(w.IgnoreFile.Rules))
	}
	return ""
}
