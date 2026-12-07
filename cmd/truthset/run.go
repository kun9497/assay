package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
)

// Exit codes, assay's own contract (D11): 0 every matcher-class label held,
// 1 at least one did not, 2 the run itself could not be trusted (a scan
// exited 2, the labels did not load, an output could not be written).
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

const usage = `usage: truthset [-labels FILE] [-assay BIN] [-out REPORT.json] [-keep DIR | -offline DIR]

Scans every labelled package (one one-component CycloneDX SBOM per case,
written to a temporary directory or -keep DIR) with assay, judges each
label against the finding assay reports for its CVE, and prints precision
and recall per family with a 95% Wilson interval. -offline DIR re-judges
the scan outputs a previous -keep run left (<case>.scan.json) without
running assay, so a failing run can be read again locally.

Exit 0: every matcher-class label held. 1: at least one did not (a false
positive, a miss, a fixed version that differs, or a label the scan did
not judge -- its package unevaluated, its CVE's comparison skipped, or an
-offline capture whose scan applied a waiver). 2: the run itself cannot be
trusted -- labels did not load (a repeated or contradicting purl and CVE
included), a scan exited 2, the scans came from different databases or
assay builds, or a file could not be written. Data-class labels (known data gaps) are printed and kept
out of both the metrics and the exit code, as is a label whose key the
database dates before the label's validFrom (listed as not judged).
`

// execFunc is the seam between run and the real assay binary: a test
// supplies a fake. out is the child's stdout, exitCode its exit status, and
// err is non-nil only when it could not be started at all.
type execFunc func(bin string, args ...string) (out []byte, exitCode int, err error)

// Outcomes. TP/TN/FP/FN are the confusion matrix on matcher-class labels;
// MISMATCH is an affected label found with a different fixed version (a
// finding, but the wrong one -- a false positive about the fix and a false
// negative about the real one, counted as a failure and in neither cell);
// UNEVALUATED is a label the scan did not judge -- its package was not
// evaluated at all (summary.evaluated 0), or the comparison for its CVE was
// skipped (skipFor, QA 2026-11-10) -- which is neither clean nor affected;
// ERROR is a scan that did not finish.
const (
	outTP          = "TP"
	outTN          = "TN"
	outFP          = "FP"
	outFN          = "FN"
	outMismatch    = "MISMATCH"
	outUnevaluated = "UNEVALUATED"
	outError       = "ERROR"
	// outPredates is a label the database cannot judge: the data for the
	// label's key is as of a date before the label's validFrom, so neither
	// a finding nor its absence is evidence. Listed, counted in the report,
	// and in neither the metrics nor the exit code.
	outPredates = "PREDATES"
	// outFixUnknown is an affected label whose finding proves the package
	// is affected while a skipped comparison for the same CVE leaves the
	// fixed version undetermined (QA 2026-11-10): the verdict holds, the
	// fix the label demands cannot be confirmed. Counted with UNEVALUATED.
	outFixUnknown = "FIX-UNKNOWN"
)

// result is one judged label.
type result struct {
	Label   Label  `json:"label"`
	Outcome string `json:"outcome"`
	// Got is what the scan said: the fixed version and fix state of the
	// finding for this CVE, or "" when there was none.
	GotFixed    string `json:"gotFixed,omitempty"`
	GotFixState string `json:"gotFixState,omitempty"`
	GotFrozen   string `json:"gotFrozenSince,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// familyMetrics is the confusion matrix and the two rates, with intervals,
// for the matcher-class labels of one family (or of all).
type familyMetrics struct {
	Family      string `json:"family"`
	Labels      int    `json:"labels"`
	TP          int    `json:"tp"`
	TN          int    `json:"tn"`
	FP          int    `json:"fp"`
	FN          int    `json:"fn"`
	Mismatch    int    `json:"mismatch"`
	Unevaluated int    `json:"unevaluated"`
	Errors      int    `json:"errors"`
	// Predates counts the labels the database's data predates (validFrom);
	// they are not in Labels, which counts the labels judged.
	Predates        int     `json:"predates"`
	Precision       float64 `json:"precision"`
	PrecisionLow95  float64 `json:"precisionLow95"`
	PrecisionHigh95 float64 `json:"precisionHigh95"`
	Recall          float64 `json:"recall"`
	RecallLow95     float64 `json:"recallLow95"`
	RecallHigh95    float64 `json:"recallHigh95"`
}

// report is the JSON -out document: a tool artifact like scandiff's
// capture, versioned on its own so a reader can tell its shape; the
// `truthset report` row of docs/compatibility.md follows this constant.
type report struct {
	SchemaVersion int    `json:"schemaVersion"`
	Labels        string `json:"labelsFile"`
	Database      string `json:"databaseDigest,omitempty"`
	// BuiltAt and ToolCommit (schema 4) name the database and the build a
	// run scored when no artifact digest does -- a locally built database
	// records none (F10) -- and one release from another (J4).
	BuiltAt    string          `json:"databaseBuiltAt,omitempty"`
	Tool       string          `json:"toolVersion,omitempty"`
	ToolCommit string          `json:"toolCommit,omitempty"`
	Families   []familyMetrics `json:"families"`
	Total      familyMetrics   `json:"total"`
	Results    []result        `json:"results"`
	DataClass  []result        `json:"dataClass"`
}

// 2: familyMetrics.predates and the PREDATES outcome (additive).
// 3: the FIX-UNKNOWN outcome, counted in unevaluated (QA 2026-11-10): a new
// value in results[].outcome, so a consumer switching on it must learn it.
// 4: databaseBuiltAt and toolCommit (additive, QA 2026-12-02/03 F10, J4).
const reportSchemaVersion = 4

func run(args []string, stdout, stderr io.Writer, execScan execFunc) int {
	fs := flag.NewFlagSet("truthset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	labelsPath := fs.String("labels", "testdata/groundtruth/labels.json", "labels file")
	assayBin := fs.String("assay", "./bin/assay", "assay binary")
	outPath := fs.String("out", "", "write the JSON report here")
	keepDir := fs.String("keep", "", "keep each case's SBOM and scan output in this directory")
	offlineDir := fs.String("offline", "", "re-judge the scan outputs in this directory instead of running assay")
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q\n", fs.Arg(0))
		fmt.Fprint(stderr, usage)
		return exitError
	}
	if *keepDir != "" && *offlineDir != "" {
		fmt.Fprintln(stderr, "error: -keep and -offline are exclusive")
		return exitError
	}

	labels, err := loadLabels(*labelsPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}

	// One scan per case: every label of a case shares its purl.
	workDir := *keepDir
	if workDir == "" && *offlineDir == "" {
		d, err := os.MkdirTemp("", "truthset-")
		if err != nil {
			fmt.Fprintf(stderr, "error: temp dir: %v\n", err)
			return exitError
		}
		defer os.RemoveAll(d)
		workDir = d
	}
	if workDir != "" {
		if err := os.MkdirAll(workDir, 0o755); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
	}

	cases := casesOf(labels)
	scans := map[string]*scanDoc{}
	fatal := map[string]string{}
	// unproven holds, per case, why an offline capture cannot be shown to be
	// the scan of the SBOM this case's label generates (PR #268 review): a
	// capture is chosen by case name alone, so a v2.0.0 scan kept under the
	// name of a v1.0.0 label judged that label TN. Its labels are not judged.
	unproven := map[string]string{}
	var digest, tool, toolCommit, builtAt, dbRecord string
	// digestKnown is set by the first document the run trusts, whatever its
	// digest -- "" included: a scan against a locally built database records
	// no artifact digest, and a capture of one must not be read as "no
	// opinion" and folded into a published database's run (QA 2026-11-11:
	// a local-DB capture sorting first let a published-DB capture set the
	// run's digest, two TN and exit 0; the other order was exit 2).
	digestKnown := false
	for _, c := range cases {
		var raw []byte
		if *offlineDir != "" {
			// A kept exit code of 2 is the fatal it was live; a capture from
			// before .exit files were written has none and is read as before.
			if b, err := os.ReadFile(filepath.Join(*offlineDir, c.name+".exit")); err == nil {
				code, err := strconv.Atoi(strings.TrimSpace(string(b)))
				if err != nil {
					fatal[c.name] = fmt.Sprintf("offline: %s.exit: %v", c.name, err)
					continue
				}
				if why := fatalExit(code); why != "" {
					fatal[c.name] = "kept " + why
					fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
					continue
				}
			}
			raw, err = os.ReadFile(filepath.Join(*offlineDir, c.name+".scan.json"))
			if err != nil {
				fatal[c.name] = fmt.Sprintf("offline: %v", err)
				fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
				continue
			}
		} else {
			sbomPath := filepath.Join(workDir, c.name+".cdx.json")
			if err := os.WriteFile(sbomPath, sbomFor(c.label), 0o644); err != nil {
				fmt.Fprintf(stderr, "error: write %s: %v\n", sbomPath, err)
				return exitError
			}
			// --config none: a .assay.yaml in whatever directory this runs
			// from would move a labelled finding into suppressed[], which is
			// not read here, and a waiver would be judged as the matcher's
			// verdict. The labels are the only thing allowed to say "clean".
			var code int
			raw, code, err = execScan(*assayBin, "scan", sbomPath, "--output", "json", "--config", scancmdIgnoreNone)
			if err != nil {
				fatal[c.name] = fmt.Sprintf("assay could not run: %v", err)
			} else if why := fatalExit(code); why != "" {
				fatal[c.name] = why
			}
			if *keepDir != "" {
				// The exit code goes beside the output: assay renders its JSON
				// and THEN exits 2 on an untrustworthy result, so the document
				// alone would read as trustworthy to -offline.
				if err := os.WriteFile(filepath.Join(workDir, c.name+".exit"), []byte(fmt.Sprintf("%d\n", code)), 0o644); err != nil {
					fmt.Fprintf(stderr, "error: write scan exit: %v\n", err)
					return exitError
				}
				if len(raw) > 0 {
					if err := os.WriteFile(filepath.Join(workDir, c.name+".scan.json"), raw, 0o644); err != nil {
						fmt.Fprintf(stderr, "error: write scan output: %v\n", err)
						return exitError
					}
				}
			}
			if fatal[c.name] != "" {
				fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
				continue
			}
		}
		var doc scanDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			fatal[c.name] = fmt.Sprintf("malformed assay JSON: %v", err)
			fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
			continue
		}
		// An offline capture that cannot be shown to be this case's scan is
		// set aside BEFORE the run-wide checks: it must neither fix the
		// database the run is held to nor be held to it (PR #268 review,
		// round 2 -- a stale capture sorting first turned every proven case
		// into "differs from the run's first" database, exit 2, and named its
		// own database in the report).
		if *offlineDir != "" {
			why := targetMismatch(c.label, &doc)
			if why == "" {
				why = policyApplied(&doc)
			}
			if why != "" {
				unproven[c.name] = why
				fmt.Fprintf(stderr, "warning: case=%s %s; its labels are not judged\n", c.name, why)
				scans[c.name] = &doc
				continue
			}
		}
		// A capture that names no database cannot be shown to be one run's.
		if databaseRecord(raw) == "" {
			fatal[c.name] = "the scan records no database (provenance.database), so it cannot be shown to be one run's"
			fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
			continue
		}
		// Every case must have been judged against one database: a `db
		// update` landing between two scans would attribute a label flip to
		// the matcher. The first document's digest is the run's.
		if d := doc.Provenance.Database.Artifact.Digest; digestKnown && d != digest {
			fatal[c.name] = fmt.Sprintf("database digest %s differs from the run's first, %s", spellDigest(d), spellDigest(digest))
			fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
			continue
		}
		// A digest is the identity of a pulled database only; two locally
		// built ones both record none, and captures of each were combined
		// into one passing score (QA 2026-12-02, F10). The database record
		// (D120) is the same every time one database is scanned -- schema,
		// build time, every source's data date, frozen and renamed keys --
		// so a record that differs is another database.
		if rec := databaseRecord(raw); digestKnown && rec != dbRecord {
			fatal[c.name] = fmt.Sprintf("database %s differs from the run's first, %s", spellDatabase(rec, doc.Provenance.Database.BuiltAt), spellDatabase(dbRecord, builtAt))
			fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
			continue
		}
		// One run is one build of assay: captures from two releases scored
		// as the first one's (QA 2026-12-03, J4). The version and commit the
		// report records (D120) are held to the first trusted capture's.
		if v, cm := doc.Provenance.Tool.Version, doc.Provenance.Tool.Commit; digestKnown && (v != tool || cm != toolCommit) {
			fatal[c.name] = fmt.Sprintf("assay %s differs from the run's first, %s; one run scores one build", spellTool(v, cm), spellTool(tool, toolCommit))
			fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
			continue
		}
		// One component, one key: a document that maps it to several keys
		// is a shape this tool does not know how to date, so it is not
		// trusted rather than dated by whichever record came first.
		if len(doc.Coverage) > 1 {
			fatal[c.name] = fmt.Sprintf("%d coverage keys for a one-component SBOM", len(doc.Coverage))
			fmt.Fprintf(stderr, "error: case=%s %s\n", c.name, fatal[c.name])
			continue
		}
		scans[c.name] = &doc
		if !digestKnown {
			digestKnown = true
			digest, tool = doc.Provenance.Database.Artifact.Digest, doc.Provenance.Tool.Version
			toolCommit, builtAt, dbRecord = doc.Provenance.Tool.Commit, doc.Provenance.Database.BuiltAt, databaseRecord(raw)
		}
	}

	var results, dataClass []result
	for _, l := range labels {
		r := judge(l, scans[l.Case], fatal[l.Case])
		if why := unproven[l.Case]; why != "" && fatal[l.Case] == "" {
			r = result{Label: l, Outcome: outUnevaluated, Detail: why}
		}
		if l.Class == "data" {
			dataClass = append(dataClass, r)
		} else {
			results = append(results, r)
		}
	}

	families := metricsByFamily(results)
	total := metricsOf("all", results)
	printTable(stdout, results, dataClass, families, total)
	if total.Predates > 0 {
		fmt.Fprintf(stderr, "note: %d label(s) not judged: the database's data predates their validFrom\n", total.Predates)
	}
	// QA 2026-12-07: every label of one family moved past the database's
	// data and the run still exited 0 on the others. A family that judged
	// no affected label, or no clean one, has no figure on that side, and a
	// gate that passes on it passes on nothing for that family; one that
	// lost only some labels to their validFrom is a note.
	unjudged := unjudgedSides(results)
	for _, f := range families {
		if f.Predates > 0 && len(unjudged[f.Family]) == 0 {
			fmt.Fprintf(stderr, "note: family %s: %d of its labels not judged (the database's data predates them); %d judged\n", f.Family, f.Predates, f.Labels)
		}
	}

	if *outPath != "" {
		rep := report{SchemaVersion: reportSchemaVersion, Labels: *labelsPath, Database: digest, BuiltAt: builtAt, Tool: tool, ToolCommit: toolCommit,
			Families: families, Total: total, Results: results, DataClass: dataClass}
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
		if err := os.WriteFile(*outPath, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", *outPath, err)
			return exitError
		}
	}

	if len(fatal) > 0 {
		return exitError
	}
	// A run that judged nothing says nothing: every matcher label predates
	// the database. That is a stale database, not a clean one -- CI must
	// not read "found nothing" as "held" (D11).
	if total.Labels == 0 && len(results) > 0 {
		fmt.Fprintln(stderr, "error: no label could be judged: the database's data predates every label's validFrom")
		return exitError
	}
	if len(unjudged) > 0 {
		for _, f := range sortedFamilies(unjudged) {
			fmt.Fprintf(stderr, "error: family %s judged no %s label: every one predates the database's data or could not be scanned, so the run says nothing about it for the family\n", f, strings.Join(unjudged[f], " and no "))
		}
		return exitError
	}
	// Every ERROR row has a fatal entry today; this holds the exit to the
	// count the table prints rather than to that staying true.
	if total.Errors > 0 {
		return exitError
	}
	if total.FP+total.FN+total.Mismatch+total.Unevaluated > 0 {
		return exitFindings
	}
	return exitOK
}

// scancmdIgnoreNone is scancmd.IgnoreNone, spelled here so this package
// stays stdlib-only and free of the scanner's own imports.
const scancmdIgnoreNone = "none"

// fatalExit says why an assay exit code makes the case's result untrustworthy,
// or "" for the two codes that carry a verdict (0 clean, 1 findings).
func fatalExit(code int) string {
	switch {
	case code == exitError:
		return "assay scan exited 2 (untrustworthy result)"
	case code != exitOK && code != exitFindings:
		return fmt.Sprintf("assay scan exited unexpected code %d", code)
	}
	return ""
}

// scanDoc is the slice of assay's JSON report this tool reads. A local type,
// not report.Document: a renamed field shows up here as a zero value and a
// failing label, not as a silent compile-through, and the tool stays
// stdlib-only.
type scanDoc struct {
	SchemaVersion int `json:"schemaVersion"`
	Summary       struct {
		Components int `json:"components"`
		Evaluated  int `json:"evaluated"`
		Suppressed int `json:"suppressed"`
	} `json:"summary"`
	Findings []struct {
		Package struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"package"`
		MatchedName string `json:"matchedName"`
		FrozenSince string `json:"frozenSince"`
		Advisory    struct {
			ID       string   `json:"id"`
			Aliases  []string `json:"aliases"`
			Upstream []string `json:"upstream"`
			// Related (schema 20) is where Amazon ALAS, Fedora Bodhi and
			// Oracle OVAL records name their CVEs.
			Related []string `json:"related"`
		} `json:"advisory"`
		Evidence struct {
			Fixed string `json:"fixed"`
		} `json:"evidence"`
		FixState string `json:"fixState"`
		// Ratings carry each database's own advisory id; NVD's and EPSS's
		// is the CVE. The join of last resort (findingNamesCVE), so a
		// document from before schema 20 still reaches an ALAS finding's
		// CVE when an annotation source rated it.
		Ratings []rating `json:"ratings"`
	} `json:"findings"`
	// Coverage is the per-key data date (schema 17, D113 revised): the
	// scan's one component maps to one key, and its dataAsOf is what
	// validFrom is held against.
	// Skipped is the scan's own record of the comparisons it could not
	// make. A label whose CVE was among them cannot be judged clean or
	// missed from the findings alone (QA 2026-11-10).
	Skipped []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		AdvisoryID string `json:"advisoryId"`
		// CVEs (schema 21) are the CVEs the skipped advisory names.
		CVEs []string `json:"cves"`
	} `json:"skipped"`
	Coverage []struct {
		Ecosystem   string `json:"ecosystem"`
		DataAsOf    string `json:"dataAsOf"`
		FrozenSince string `json:"frozenSince"`
	} `json:"coverage"`
	// Suppressed is the report's waived findings, read for their presence
	// alone (policyApplied): a capture with any is not the matcher's verdict.
	Suppressed []json.RawMessage `json:"suppressed"`
	Provenance struct {
		Tool struct {
			Version string `json:"version"`
			Commit  string `json:"commit"`
		} `json:"tool"`
		Database struct {
			BuiltAt  string `json:"builtAt"`
			Artifact struct {
				Digest string `json:"digest"`
			} `json:"artifact"`
		} `json:"database"`
		// Waivers is every waiver input the scan read (D120): an ignore file's
		// rules and each VEX document. Read by policyApplied.
		Waivers struct {
			IgnoreFile *struct {
				Rules []json.RawMessage `json:"rules"`
			} `json:"ignoreFile"`
			VEX []json.RawMessage `json:"vex"`
		} `json:"waivers"`
		// Target is read for its sha256 alone: the digest of the bytes
		// assay scanned, which -offline holds to the case's SBOM.
		Target struct {
			Sha256 string `json:"sha256"`
		} `json:"target"`
	} `json:"provenance"`
}

type caseGroup struct {
	name  string
	label Label // any label of the case: they share purl, name and version
}

func casesOf(labels []Label) []caseGroup {
	seen := map[string]bool{}
	var out []caseGroup
	for _, l := range labels {
		if seen[l.Case] {
			continue
		}
		seen[l.Case] = true
		out = append(out, caseGroup{name: l.Case, label: l})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// sbomFor is the one-component CycloneDX document a label's package is
// scanned as: the shape the 2026-11-04 QA harness used, which keys the
// package through the purl's distro qualifier exactly as an image scan's
// own purl would (D121).
// targetMismatch is "" when the capture's provenance names, as the target it
// scanned, exactly the SBOM sbomFor writes for l -- the sha256 assay records
// of the target's bytes (D120) -- and otherwise why the capture cannot be
// trusted as this case's scan: a different target, or no record of one (a
// capture from before D120, or one edited by hand).
func targetMismatch(l Label, doc *scanDoc) string {
	sum := sha256.Sum256(sbomFor(l))
	want := hex.EncodeToString(sum[:])
	switch got := strings.TrimPrefix(doc.Provenance.Target.Sha256, "sha256:"); {
	case got == "":
		return "the capture records no target digest, so it cannot be shown to be the scan of this case's SBOM"
	case !strings.EqualFold(got, want):
		return fmt.Sprintf("the capture scanned a different target (sha256 %s, this case's SBOM is %s)", got, want)
	}
	return ""
}

// spellDigest names a database digest in a message; a scan against a
// locally built database records none.
func spellDigest(d string) string {
	if d == "" {
		return "(none: a locally built database)"
	}
	return d
}

func sbomFor(l Label) []byte {
	doc := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"components": []map[string]any{{
			"type": "library", "name": l.Name, "version": l.Version, "purl": l.PURL,
		}},
	}
	b, _ := json.Marshal(doc)
	return b
}

// judge is one label against one scan. A finding "is this CVE" when the id,
// an alias or an upstream id equals it (D3: OSV puts the CVE in upstream),
// and it is this label's package when the package name or the matched name
// is the label's (a binary matched through its source keeps the installed
// name in package.name). Every such finding is read, not the first: two
// records for one CVE that share no id (a native Leap record beside a D108
// cross-mapped one) arrive as two findings, and which came first is not a
// verdict (D25). Their distinct fixed versions are joined, so a label that
// demands one is a MISMATCH naming both, and the detail says so.
func judge(l Label, doc *scanDoc, fatal string) result {
	r := result{Label: l}
	if fatal != "" {
		r.Outcome, r.Detail = outError, fatal
		return r
	}
	if doc == nil {
		r.Outcome, r.Detail = outError, "no scan output for this case"
		return r
	}
	if doc.Summary.Evaluated == 0 {
		r.Outcome, r.Detail = outUnevaluated, fmt.Sprintf("the scan evaluated 0 of %d component(s)", doc.Summary.Components)
		return r
	}
	// validFrom: a database whose data for the key is older than the day
	// the expectation is known to hold at cannot confirm or refute it. Only
	// a dated key is compared; an undated one (a database from before
	// schema 17) is judged as before.
	// `== 1` is intent, not behaviour: run refuses a document with more
	// than one coverage record before it reaches judge, so `>= 1` reads
	// the same here (an equivalent mutation, verified 2026-11-09).
	if l.ValidFrom != "" && len(doc.Coverage) == 1 {
		c := doc.Coverage[0]
		// A D110-frozen key's data is as of its freeze, whatever the
		// provider's own date says (dbage.go's oldestProvider makes the
		// same correction): the earlier of the two is the key's date.
		asOf := c.DataAsOf
		if c.FrozenSince != "" && (asOf == "" || c.FrozenSince < asOf) {
			asOf = c.FrozenSince
		}
		if asOf != "" && asOf < l.ValidFrom {
			r.Outcome, r.Detail = outPredates, fmt.Sprintf("%s data is as of %s, before the label's validFrom %s", c.Ecosystem, asOf, l.ValidFrom)
			return r
		}
	}
	var found bool
	var fixes, states, frozen []string
	for _, f := range doc.Findings {
		if f.Package.Name != l.Name && f.MatchedName != l.Name {
			continue
		}
		if !findingNamesCVE(f.Advisory.ID, f.Advisory.Aliases, f.Advisory.Upstream, f.Advisory.Related, f.Ratings, l.CVE) {
			continue
		}
		found = true
		fixes = appendDistinct(fixes, f.Evidence.Fixed)
		states = appendDistinct(states, f.FixState)
		frozen = appendDistinct(frozen, f.FrozenSince)
	}
	r.GotFixed, r.GotFixState, r.GotFrozen = strings.Join(fixes, " | "), strings.Join(states, " | "), strings.Join(frozen, " | ")
	// A comparison the scan skipped for this package can leave the label's
	// CVE unjudged. It does when the skip names the CVE, or when it cannot
	// be told apart from one that does: a whole-package skip, or an
	// advisory id that is not a CVE with no cves list (a capture from
	// before schema 21, or an advisory naming no CVE). A skip that names
	// other CVEs only is about them, and changes nothing here.
	skip := skipFor(doc, l)
	switch {
	case skip != "" && found && l.Expect.State == "affected" && l.Expect.Fixed != "" && r.GotFixed == l.Expect.Fixed:
		// Affected is proven and the findings name the fix the label
		// demands, but the skipped comparison could have named another, so
		// the fix is not confirmed. A finding that already names a
		// different fix is a MISMATCH whatever the skip would have added
		// (the joined fixes could not equal the label's), and stays one.
		r.Outcome, r.Detail = outFixUnknown, fmt.Sprintf("affected (fixed=%q), but %s, so the fixed version is undetermined", r.GotFixed, skip)
		return r
	case skip != "" && !found:
		// Neither clean nor a miss: the comparison that would decide it
		// did not run.
		r.Outcome, r.Detail = outUnevaluated, fmt.Sprintf("not reported, but %s", skip)
		return r
	}
	switch {
	case l.Expect.State == "clean" && !found:
		r.Outcome = outTN
	case l.Expect.State == "clean" && found:
		r.Outcome, r.Detail = outFP, fmt.Sprintf("reported (fixed=%q, fixState=%s), label says clean", r.GotFixed, r.GotFixState)
	case !found:
		r.Outcome, r.Detail = outFN, "not reported, label says affected"
	case l.Expect.Fixed != "" && r.GotFixed != l.Expect.Fixed:
		r.Outcome, r.Detail = outMismatch, fmt.Sprintf("fixed=%q, label says %q", r.GotFixed, l.Expect.Fixed)
		if len(fixes) > 1 {
			r.Detail += fmt.Sprintf(" (the findings for this CVE name %d different fixes)", len(fixes))
		}
	default:
		r.Outcome = outTP
	}
	return r
}

// skipsCVEsSchema is the report schema from which skipped[].cves exists:
// from it on, an absent list means the skipped advisory names no CVE.
const skipsCVEsSchema = 21

// skipFor describes the scan's skip that can leave l's CVE unjudged, or ""
// when no skip for l's package can. A skip names the CVE by its advisory id
// or its cves list. One that does not may still be about it when the report
// cannot say: a whole-package skip, and, in a document from before
// skipsCVEsSchema, any skip whose id is not the label's CVE -- an ALAS id, or
// even another CVE whose aliases the old report did not carry.
func skipFor(doc *scanDoc, l Label) string {
	for _, s := range doc.Skipped {
		if s.Package.Name != l.Name {
			continue
		}
		switch {
		case s.AdvisoryID == "":
			return "the scan skipped the whole package"
		case namesID(l.CVE, s.AdvisoryID):
			return fmt.Sprintf("the scan skipped %s", s.AdvisoryID)
		case namesID(l.CVE, s.CVEs...):
			return fmt.Sprintf("the scan skipped %s, which names %s", s.AdvisoryID, l.CVE)
		case doc.SchemaVersion < skipsCVEsSchema:
			return fmt.Sprintf("the scan skipped %s and a schema %d report does not say which CVEs it names", s.AdvisoryID, doc.SchemaVersion)
		}
	}
	return ""
}

// namesID reports whether any of ids is cve, the one comparison every CVE
// join in this tool makes -- findings and skips alike.
func namesID(cve string, ids ...string) bool {
	for _, id := range ids {
		if strings.EqualFold(id, cve) {
			return true
		}
	}
	return false
}

// appendDistinct keeps the first occurrence of each value, in arrival order,
// so a joined field reads the way the report listed it.
func appendDistinct(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}

// findingNamesCVE reports whether a finding is about cve. The record's own
// identifiers decide when any of them is a CVE: its id, aliases, upstream
// (D3) and related (schema 20, D164). Only a finding whose own identifiers
// name no CVE at all -- an ALAS / ELSA / Bodhi finding in a document from
// before schema 20 -- falls back to the ratings' advisory ids, which the
// annotation sources key by CVE. A union would let an annotation carried
// for another CVE make this finding answer for it.
func findingNamesCVE(id string, aliases, upstream, related []string, ratings []rating, cve string) bool {
	own := false
	for _, l := range [][]string{{id}, aliases, upstream, related} {
		if namesID(cve, l...) {
			return true
		}
		for _, s := range l {
			if strings.HasPrefix(strings.ToUpper(s), "CVE-") {
				own = true
			}
		}
	}
	if own {
		return false
	}
	for _, r := range ratings {
		if namesID(cve, r.AdvisoryID) {
			return true
		}
	}
	return false
}

// rating is the slice of a finding's rating the CVE join reads.
type rating struct {
	AdvisoryID string `json:"advisoryId"`
}

// unjudgedSides names, per family, the expectation ("affected", "clean") the
// family has matcher labels for and judged none of: every one PREDATES or
// ERROR. A family with no label on a side is not listed for it.
func unjudgedSides(rs []result) map[string][]string {
	has := map[string]map[string]bool{}
	judged := map[string]map[string]bool{}
	for _, r := range rs {
		f, side := r.Label.Family, r.Label.Expect.State
		if has[f] == nil {
			has[f], judged[f] = map[string]bool{}, map[string]bool{}
		}
		has[f][side] = true
		if r.Outcome != outPredates && r.Outcome != outError {
			judged[f][side] = true
		}
	}
	out := map[string][]string{}
	for f := range has {
		for _, side := range []string{"affected", "clean"} {
			if has[f][side] && !judged[f][side] {
				out[f] = append(out[f], side)
			}
		}
	}
	return out
}

func sortedFamilies(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for f := range m {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func metricsByFamily(rs []result) []familyMetrics {
	by := map[string][]result{}
	for _, r := range rs {
		by[r.Label.Family] = append(by[r.Label.Family], r)
	}
	fams := make([]string, 0, len(by))
	for f := range by {
		fams = append(fams, f)
	}
	sort.Strings(fams)
	out := make([]familyMetrics, 0, len(fams))
	for _, f := range fams {
		out = append(out, metricsOf(f, by[f]))
	}
	return out
}

// metricsOf folds outcomes into the confusion matrix. Precision is
// TP/(TP+FP+MISMATCH), recall TP/(TP+FN+MISMATCH): a MISMATCH is a finding
// that was reported (so it counts against precision, as a wrong report) for
// a label that was affected (so it counts against recall, as the right
// verdict not produced), and in neither numerator -- a run that named every
// fix wrong must not print 1.000 on the boundary this tool exists to
// measure. UNEVALUATED and ERROR are reported as their own counts, outside
// both rates, so a label that got no verdict is never hidden in one.
func metricsOf(family string, rs []result) familyMetrics {
	m := familyMetrics{Family: family, Labels: len(rs)}
	for _, r := range rs {
		switch r.Outcome {
		case outTP:
			m.TP++
		case outTN:
			m.TN++
		case outFP:
			m.FP++
		case outFN:
			m.FN++
		case outMismatch:
			m.Mismatch++
		case outUnevaluated, outFixUnknown:
			m.Unevaluated++
		case outError:
			m.Errors++
		case outPredates:
			// Not judged: out of Labels, so the table's count is of labels
			// the database could speak to.
			m.Predates++
			m.Labels--
		}
	}
	if n := m.TP + m.FP + m.Mismatch; n > 0 {
		m.Precision = float64(m.TP) / float64(n)
		m.PrecisionLow95, m.PrecisionHigh95 = wilson(m.TP, n)
	}
	if n := m.TP + m.FN + m.Mismatch; n > 0 {
		m.Recall = float64(m.TP) / float64(n)
		m.RecallLow95, m.RecallHigh95 = wilson(m.TP, n)
	}
	return m
}

// printTable writes the summary: one line per family and a total, the
// labels that did not hold (never the ones that did -- a 400-row table
// nobody reads is the failure scandiff's own design avoids), and the
// data-class rows with their outcome.
func printTable(w io.Writer, results, dataClass []result, families []familyMetrics, total familyMetrics) {
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "FAMILY\tLABELS\tTP\tTN\tFP\tFN\tMISMATCH\tUNEVAL\tERROR\tPREDATES\tPRECISION (95% CI)\tRECALL (95% CI)")
	for _, m := range append(families, total) {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s\n", m.Family, m.Labels, m.TP, m.TN, m.FP, m.FN, m.Mismatch, m.Unevaluated, m.Errors, m.Predates,
			rate(m.TP+m.FP+m.Mismatch, m.Precision, m.PrecisionLow95, m.PrecisionHigh95), rate(m.TP+m.FN+m.Mismatch, m.Recall, m.RecallLow95, m.RecallHigh95))
	}
	tw.Flush()

	var failed []result
	for _, r := range results {
		if r.Outcome != outTP && r.Outcome != outTN && r.Outcome != outPredates {
			failed = append(failed, r)
		}
	}
	if len(failed) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "labels that did not hold:")
		for _, r := range failed {
			fmt.Fprintf(w, "  %-11s %s -- %s\n", r.Outcome, r.Label.ID, r.Detail)
		}
	}
	var predates []result
	for _, r := range results {
		if r.Outcome == outPredates {
			predates = append(predates, r)
		}
	}
	if len(predates) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "labels not judged (the database's data predates their validFrom):")
		for _, r := range predates {
			fmt.Fprintf(w, "  %-11s %s -- %s\n", r.Outcome, r.Label.ID, r.Detail)
		}
	}
	if len(dataClass) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "data-class labels (known data gaps, not in the metrics):")
		for _, r := range dataClass {
			d := r.Detail
			if d == "" {
				d = "holds"
				if r.Outcome == outTP || r.Outcome == outTN {
					d = "holds -- the data gap this label records may have closed; reclassify it"
				}
			}
			fmt.Fprintf(w, "  %-11s %s -- %s\n", r.Outcome, r.Label.ID, d)
		}
	}
}

func rate(n int, p, lo, hi float64) string {
	if n == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.3f (%.3f-%.3f)", p, lo, hi)
}
