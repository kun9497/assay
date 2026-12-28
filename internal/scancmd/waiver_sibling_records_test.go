package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// C1 (Codex cross-check 2026-12-28). OSV exports aliases as a closure, so
// when one Go report covers two GitHub advisories the two GHSA records name
// each other and both CVEs, and they join into one finding. The id of either
// was then a name of the whole finding: in github.com/swaggo/http-swagger
// v1.2.5 an ignore rule for the moderate GHSA-49w7-5r33-jm9m suppressed the
// high GHSA-xg75-q3q5-cqmv with it. Two records of one database are two
// advisories: naming one waives that one, and the finding stands until none
// is left.
//
// Ids are synthetic and collide with nothing else in the report.

const (
	sibA  = "GHSA-aaaa-aaaa-aaaa"
	sibB  = "GHSA-bbbb-bbbb-bbbb"
	sibGo = "GO-2031-0427"
	sibC1 = "CVE-2031-3001"
	sibC2 = "CVE-2031-3002"
)

func siblingDB(t *testing.T, recs ...advisory.Advisory) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range recs {
		a.Kind = advisory.KindVulnerability
		a.Affected = []advisory.Affected{{
			Ecosystem: "Alpine:v3.19", Name: "openssl",
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "3.1.4-r99"}}}},
		}}
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// closureDB is the http-swagger shape: two GHSA records and the Go report
// that covers both, every one naming all the others.
func closureDB(t *testing.T) string {
	return siblingDB(t,
		advisory.Advisory{ID: sibA, Database: "GHSA", Aliases: []string{sibC1, sibC2, sibB, sibGo}},
		advisory.Advisory{ID: sibB, Database: "GHSA", Aliases: []string{sibC1, sibC2, sibA, sibGo}},
		advisory.Advisory{ID: sibGo, Database: "GO", Aliases: []string{sibC1, sibC2, sibA, sibB}},
	)
}

func runSibling(t *testing.T, db string, opts Options) bundledRun {
	t.Helper()
	opts.Output, opts.FailOnUnknown = "json", true
	if opts.IgnoreFile == "" {
		opts.IgnoreFile = IgnoreNone
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, bundledSBOM(t), opts, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v (stderr: %s)", err, errOut.String())
	}
	return bundledRun{code, doc, errOut.String()}
}

func TestRun_IgnoreRuleForOneOfTwoRecordsOfADatabaseLeavesTheOtherReported(t *testing.T) {
	db := closureDB(t)

	// No waiver: one finding, as before.
	if r := runSibling(t, db, Options{}); r.code != 1 || len(r.doc.Findings) != 1 {
		t.Fatalf("no waiver: exit=%d findings=%d, want 1/1\n%s", r.code, len(r.doc.Findings), r.stderr)
	}

	runSibling(t, db, Options{IgnoreFile: ignoreRules(t, sibB)}).reported(t, "ignore-file", sibB)
	runSibling(t, db, Options{IgnoreFile: ignoreRules(t, strings.ToLower(sibA))}).reported(t, "ignore-file", sibA)

	// Both advisories of the database waived: nothing GitHub says is left.
	runSibling(t, db, Options{IgnoreFile: ignoreRules(t, sibA, sibB)}).
		suppressed(t, "ignore-file", sibA+": reviewed "+sibA, sibB+": reviewed "+sibB)

	// The one record of another database that covers both is the whole
	// finding, as any single record is.
	runSibling(t, db, Options{IgnoreFile: ignoreRules(t, sibGo)}).suppressed(t, "ignore-file", "reviewed "+sibGo)

	// A CVE is waived by itself, as D171 already had it.
	runSibling(t, db, Options{IgnoreFile: ignoreRules(t, sibC1)}).reported(t, "ignore-file", sibC1)
	runSibling(t, db, Options{IgnoreFile: ignoreRules(t, sibC1, sibC2)}).suppressed(t, "ignore-file", sibC1+": ", sibC2+": ")
}

func TestRun_VEXForOneOfTwoRecordsOfADatabaseLeavesTheOtherReported(t *testing.T) {
	db := closureDB(t)
	const t1 = "2026-10-01T00:00:00Z"
	runSibling(t, db, Options{VEXFiles: []string{writeVEX(t, vexStatus(sibB, "not_affected", t1))}}).reported(t, "vex", sibB)
	runSibling(t, db, Options{VEXFiles: []string{writeVEX(t,
		vexStatus(sibA, "not_affected", t1), vexStatus(sibB, "not_affected", t1))}}).suppressed(t, "vex", sibA+": ", sibB+": ")
	runSibling(t, db, Options{VEXFiles: []string{writeVEX(t, vexStatus(sibGo, "not_affected", t1))}}).suppressed(t, "vex")
}

// Records that are no siblings keep the alias handling they had: the id of
// any record of a finding names the finding.
func TestRun_ARecordIdStillNamesAFindingWithNoSiblingRecord(t *testing.T) {
	for name, recs := range map[string][]advisory.Advisory{
		// Two databases describing one CVE.
		"two databases, one CVE": {
			{ID: sibA, Database: "GHSA", Aliases: []string{sibC1}},
			{ID: "OSV-2031-77", Database: "OSV", Aliases: []string{sibC1}},
		},
		// One record of a database naming two CVEs, with no second record
		// of that database beside it.
		"one record, two CVEs": {
			{ID: sibA, Database: "GHSA", Aliases: []string{sibC1, sibC2}},
		},
		// Two records of one database that are the same single CVE.
		"two records of a database, one CVE": {
			{ID: sibA, Database: "GHSA", Aliases: []string{sibC1}},
			{ID: sibB, Database: "GHSA", Aliases: []string{sibC1}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := siblingDB(t, recs...)
			runSibling(t, db, Options{IgnoreFile: ignoreRules(t, sibA)}).suppressed(t, "ignore-file", "reviewed "+sibA)
		})
	}
}

type rawRun struct {
	code           int
	stdout, stderr string
}

// runBundledRaw is runBundled without decoding: a refused config prints no
// report to decode.
func runBundledRaw(t *testing.T, db string, opts Options) rawRun {
	t.Helper()
	opts.Output, opts.FailOnUnknown = "json", true
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, bundledSBOM(t), opts, &out, &errOut)
	return rawRun{code, out.String(), errOut.String()}
}
