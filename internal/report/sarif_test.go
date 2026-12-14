package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/version"
)

// sarifOf renders and decodes, so the assertions below run against the document
// a consumer would actually receive rather than against the structs that built
// it. A field that failed to marshal would be invisible to the second kind of
// test and is the whole point of the first.
func sarifOf(t *testing.T, res matcher.Result, cat cyclonedx.Stats) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if _, err := SARIF(&buf, res, cat, nil, "example.com/img:1", "", "v0.0.0-test", EOLStatus{}, Coverage{}); err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	return doc
}

func run0(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	runs, ok := doc["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("runs = %v, want exactly one", doc["runs"])
	}
	return runs[0].(map[string]any)
}

func rulesOf(t *testing.T, run map[string]any) []map[string]any {
	t.Helper()
	raw := run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, r.(map[string]any))
	}
	return out
}

func resultsOf(t *testing.T, run map[string]any) []map[string]any {
	t.Helper()
	raw, _ := run["results"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		out = append(out, r.(map[string]any))
	}
	return out
}

func findingFixture(id, pkg string, band severity.Band, score float64, fixed string, state advisory.FixState) matcher.Finding {
	f := matcher.Finding{
		Package: pkgmeta.Package{
			Name: pkg, Version: "1.0.0", Ecosystem: "Debian:12",
			PURL:      "pkg:deb/debian/" + pkg + "@1.0.0",
			Locations: []pkgmeta.Location{{Path: "var/lib/dpkg/status"}},
		},
		Advisory:    advisory.Advisory{ID: id, Summary: "a summary"},
		Evidence:    version.Evidence{Fixed: fixed},
		MatchedName: pkg,
		Severity:    band,
		Score:       score,
		Ratings:     []matcher.Rating{{Database: "DEBIAN", AdvisoryID: id, Severity: band, Score: score, Fixed: fixed, FixState: state}},
	}
	return f
}

// TestSARIF_ShapeGitHubRequires pins the three things GitHub code scanning
// refuses a document without. They are not stylistic: a result with no
// partialFingerprints is not tracked across commits, so every push reopens
// every alert.
// D108: a finding reached through the Leap<->SLE codestream mirror must
// disclose its origin in the SARIF a consumer ingests, so the fixed version is
// not mistaken for one in the free Leap repos.
func TestSARIF_DisclosesCrossMappedFrom(t *testing.T) {
	res := matcher.Result{Findings: []matcher.Finding{{
		Package:         pkgmeta.Package{Name: "curl", Version: "8.14.1-150600.4.40.1", Ecosystem: "openSUSE Leap:15.6"},
		Advisory:        advisory.Advisory{ID: "SUSE-CVE-2026-5773"},
		MatchedName:     "curl",
		CrossMappedFrom: "SLES:15.SP6",
		Severity:        severity.High, Score: 7.5,
	}}}
	var buf bytes.Buffer
	if _, err := SARIF(&buf, res, cyclonedx.Stats{Components: 1, Cataloged: 1}, nil, "example.com/img:1", "", "v0.0.0-test", EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "SLES:15.SP6") {
		t.Fatalf("sarif did not disclose the cross-map origin:\n%s", out)
	}
}

func TestSARIF_ShapeGitHubRequires(t *testing.T) {
	res := matcher.Result{Findings: []matcher.Finding{
		findingFixture("CVE-2026-1", "libc6", severity.High, 7.5, "1.0.1", advisory.FixStateFixed),
	}}
	doc := sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1})

	if doc["version"] != "2.1.0" {
		t.Errorf("version = %v, want 2.1.0", doc["version"])
	}
	if _, ok := doc["$schema"]; !ok {
		t.Error("no $schema; consumers validate against it")
	}
	run := run0(t, doc)
	r := resultsOf(t, run)[0]
	fp, ok := r["partialFingerprints"].(map[string]any)
	if !ok || len(fp) == 0 {
		t.Fatalf("result has no partialFingerprints: %v — GitHub cannot track it across commits", r)
	}
	if _, ok := r["locations"]; !ok {
		t.Error("result has no locations; GitHub drops results without one")
	}
	if got := rulesOf(t, run)[0]["properties"].(map[string]any)["security-severity"]; got != "7.5" {
		t.Errorf("security-severity = %v, want the string \"7.5\" — GitHub reads it off the "+
			"RULE and only as a string", got)
	}
}

// TestSARIF_DriverVersionIsTheBuildThatScanned pins the field D55's own
// comment on the Version parameter exists for: "a SARIF file is read
// detached from the command that produced it, so the document has to say
// what scanned." TestSARIF_ShapeGitHubRequires above asserts the SARIF
// FORMAT version (doc["version"], "2.1.0") but nothing anywhere asserts the
// tool driver's OWN version -- the assay build string threaded through
// SARIF's fifth parameter -- so blanking it (the field carries
// `omitempty`, so an empty value drops the JSON key entirely) leaves the
// whole suite green: a reader opening the document in a web UI, detached
// from the command that produced it, could not tell which build scanned.
func TestSARIF_DriverVersionIsTheBuildThatScanned(t *testing.T) {
	res := matcher.Result{Findings: []matcher.Finding{
		findingFixture("CVE-2026-3", "libc6", severity.High, 7.5, "1.0.1", advisory.FixStateFixed),
	}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if got := driver["version"]; got != "v0.0.0-test" {
		t.Errorf("driver.version = %v, want %q -- the build that produced this document",
			got, "v0.0.0-test")
	}
}

// TestSARIF_UnratedFindingCarriesNoSecuritySeverity is D17 at the SARIF
// boundary, and it is the assertion most likely to be "fixed" by someone
// wanting a tidier document.
//
// GitHub's scale starts above 0.0 and has no room for unknown. Writing 0.1 to
// fill the field bands an unrated finding as low, which is exactly the
// coercion D17 forbids — and it would be invisible, because the alert would
// look like every other low one.
func TestSARIF_UnratedFindingCarriesNoSecuritySeverity(t *testing.T) {
	res := matcher.Result{Findings: []matcher.Finding{
		findingFixture("CVE-2026-2", "zlib1g", severity.Unknown, 0, "", advisory.FixStateUnknown),
	}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
	props := rulesOf(t, run)[0]["properties"].(map[string]any)
	if v, ok := props["security-severity"]; ok {
		t.Errorf("security-severity = %v on an unrated finding; the field must be ABSENT, "+
			"not zeroed — any value in it is a band GitHub will show", v)
	}
	// It is still a result, still visible, and not demoted to informational.
	if got := resultsOf(t, run)[0]["level"]; got != "warning" {
		t.Errorf("level = %v, want warning — an unrated finding is still a finding", got)
	}
}

// TestSARIF_PropertiesBagCarriesKEVAndEPSS is D86's caller-first proof for
// the SARIF renderer's properties bag (findingRule's own doc comment names
// the precedent: neither grype nor trivy puts KEV/EPSS in SARIF at all). A
// finding with a separate EPSS rating and a separate KEV rating must carry
// both into the finding RULE's properties, alongside fixState/unfixable and
// security-severity, which is where a GitHub code-scanning consumer would
// actually read them.
func TestSARIF_PropertiesBagCarriesKEVAndEPSS(t *testing.T) {
	res := matcher.Result{Findings: []matcher.Finding{{
		Package: pkgmeta.Package{
			Name: "libfoo", Version: "1.0.0", Ecosystem: "Go",
			PURL: "pkg:golang/example.com/libfoo@1.0.0",
		},
		Advisory:    advisory.Advisory{ID: "GHSA-sarif-epsskev", Summary: "a summary"},
		Evidence:    version.Evidence{Fixed: "2.0.0"},
		MatchedName: "libfoo",
		Severity:    severity.High,
		Score:       7.5,
		Ratings: []matcher.Rating{
			{Database: "GHSA", AdvisoryID: "GHSA-sarif-epsskev", Severity: severity.High, Score: 7.5, Fixed: "2.0.0"},
			// Severity: Unknown, NoSeverityOpinion: true -- what
			// matcher.annotate() actually sets for a stored rating with no
			// Severity entries (matcher.go), not the zero value (None).
			{Database: "EPSS", Severity: severity.Unknown, NoSeverityOpinion: true,
				EPSS: 0.62345, EPSSPercentile: 0.81111, EPSSModel: "v2026.06.15"},
			{Database: "KEV", Severity: severity.Unknown, NoSeverityOpinion: true,
				KEV: true, KEVDateAdded: "2026-03-15", KEVRansomware: "Known"},
		},
	}}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
	rules := rulesOf(t, run)
	if len(rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(rules))
	}
	props, ok := rules[0]["properties"].(map[string]any)
	if !ok {
		t.Fatalf("rule has no properties bag: %+v", rules[0])
	}

	if v, ok := props["kev"]; !ok || v != true {
		t.Errorf("properties[kev] = %v (present=%v), want true", v, ok)
	}
	if v, ok := props["kevDateAdded"]; !ok || v != "2026-03-15" {
		t.Errorf("properties[kevDateAdded] = %v (present=%v), want %q", v, ok, "2026-03-15")
	}
	if v, ok := props["kevRansomware"]; !ok || v != "Known" {
		t.Errorf("properties[kevRansomware] = %v (present=%v), want %q", v, ok, "Known")
	}
	if v, ok := props["epss"]; !ok || v != 0.62345 {
		t.Errorf("properties[epss] = %v (present=%v), want 0.62345", v, ok)
	}
}

// TestSARIF_PropertiesBagOmitsKEVAndEPSSWhenAbsent is the omitted half: an
// ordinary finding with no KEV/EPSS row must not carry a false "kev" or a
// zeroed "epss" -- either would misread as "checked, and clean" rather than
// "not scored at all" (D17's own coercion, one renderer over).
func TestSARIF_PropertiesBagOmitsKEVAndEPSSWhenAbsent(t *testing.T) {
	res := matcher.Result{Findings: []matcher.Finding{
		findingFixture("CVE-2026-nokev", "zlib1g", severity.High, 7.5, "2.0.0", advisory.FixStateFixed),
	}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
	props, ok := rulesOf(t, run)[0]["properties"].(map[string]any)
	if !ok {
		t.Fatal("rule has no properties bag")
	}
	for _, key := range []string{"kev", "kevDateAdded", "kevRansomware", "epss"} {
		if v, present := props[key]; present {
			t.Errorf("properties[%s] = %v, want absent for a finding with no KEV/EPSS row", key, v)
		}
	}
}

// TestSARIF_SkipsAreVisibleInBothPlaces is D55's whole reason for existing.
//
// The spec-native channel is invocations[].toolExecutionNotifications[], which
// GitHub does not support at all; a document that used only it would satisfy
// the spec and show a reader nothing. So each skip is ALSO a note-level result.
// Asserting one without the other would let the half that matters be deleted.
func TestSARIF_SkipsAreVisibleInBothPlaces(t *testing.T) {
	res := matcher.Result{
		Findings: []matcher.Finding{
			findingFixture("CVE-2026-3", "openssl", severity.Medium, 5.0, "", advisory.FixStateNotFixed),
		},
		Skipped: []matcher.Skipped{
			{
				Package: pkgmeta.Package{Name: "weird", Version: "9.9", Ecosystem: "Debian:12"},
				Reason:  "version could not be read",
				Cause:   matcher.SkipTarget,
			},
		},
	}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 2, Cataloged: 2}))

	var notEvaluated []map[string]any
	for _, r := range resultsOf(t, run) {
		if r["ruleId"] == notEvaluatedRuleID {
			notEvaluated = append(notEvaluated, r)
		}
	}
	if len(notEvaluated) != 1 {
		t.Fatalf("not-evaluated results = %d, want 1 — a skip invisible in GitHub is a "+
			"partial scan reading as a complete one", len(notEvaluated))
	}
	// The RULE has to be declared too, not just referenced. A result whose
	// ruleId names nothing in driver.rules is a degraded document that a
	// consumer may drop outright — and dropping it is precisely the silence
	// this decision exists to prevent. Found by mutation: deleting the rule
	// while keeping the results left every test here green.
	var declared bool
	for _, rule := range rulesOf(t, run) {
		if rule["id"] == notEvaluatedRuleID {
			declared = true
			if _, ok := rule["properties"].(map[string]any)["security-severity"]; ok {
				t.Error("the not-evaluated rule carries a security-severity; it makes no " +
					"security claim and must not be scored")
			}
		}
	}
	if !declared {
		t.Errorf("results reference %q but driver.rules does not declare it", notEvaluatedRuleID)
	}
	if got := notEvaluated[0]["level"]; got != "note" {
		t.Errorf("level = %v, want note: this is not a claim about the package's security", got)
	}
	if msg := notEvaluated[0]["message"].(map[string]any)["text"].(string); !strings.Contains(msg, "weird") ||
		!strings.Contains(msg, "version could not be read") {
		t.Errorf("message = %q, want it to name the package and the reason", msg)
	}

	inv := run["invocations"].([]any)[0].(map[string]any)
	notes := inv["toolExecutionNotifications"].([]any)
	// One summary plus one per skip. Asserting only "non-empty" would pass on a
	// document that dropped every skip and kept the summary.
	if len(notes) != 2 {
		t.Fatalf("toolExecutionNotifications = %d, want 2 (summary + one skip)", len(notes))
	}
	if !strings.Contains(notes[1].(map[string]any)["message"].(map[string]any)["text"].(string), "weird") {
		t.Errorf("the per-skip notification does not name the package: %v", notes[1])
	}
	// The summary says the run is worth trusting or not, and a scan that
	// evaluated something is.
	if inv["executionSuccessful"] != true {
		t.Errorf("executionSuccessful = %v, want true: one package was evaluated", inv["executionSuccessful"])
	}
}

// TestSARIF_NothingEvaluatedIsNotSuccessful is the case the format makes
// easiest to get wrong: zero findings serialises to an empty results array,
// which reads as a clean scan. It must not.
func TestSARIF_NothingEvaluatedIsNotSuccessful(t *testing.T) {
	res := matcher.Result{Skipped: []matcher.Skipped{
		{Package: pkgmeta.Package{Name: "a"}, Reason: "no comparer", Cause: matcher.SkipCoverage},
		{Package: pkgmeta.Package{Name: "b"}, Reason: "no comparer", Cause: matcher.SkipCoverage},
	}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 2, Cataloged: 2}))
	inv := run["invocations"].([]any)[0].(map[string]any)
	if inv["executionSuccessful"] != false {
		t.Errorf("executionSuccessful = %v, want false — nothing was evaluated",
			inv["executionSuccessful"])
	}
	if got := inv["toolExecutionNotifications"].([]any)[0].(map[string]any)["level"]; got != "error" {
		t.Errorf("summary notification level = %v, want error", got)
	}
	if n := len(resultsOf(t, run)); n != 2 {
		t.Errorf("results = %d, want 2 — an empty array is what a clean scan looks like", n)
	}
}

// TestSARIF_FixStateReachesTheDocument. Neither grype nor trivy puts this in
// SARIF: grype prints an empty "Fix Version:" for every unfixed finding and
// says nothing about whether one is coming. Carrying D52 through to the one
// format a reviewer actually reads is most of why this renderer exists.
func TestSARIF_FixStateReachesTheDocument(t *testing.T) {
	for _, tt := range []struct {
		name      string
		state     advisory.FixState
		fixed     string
		wantProp  string
		wantInMsg string
	}{
		{"wont-fix", advisory.FixStateWontFix, "", "wont-fix", "will not be fixed"},
		{"not-fixed", advisory.FixStateNotFixed, "", "not-fixed", "no fix published yet"},
		{"unknown", advisory.FixStateUnknown, "", "unknown", "No source records a version"},
		{"undetermined", advisory.FixStateUndetermined, "", "undetermined", "The distribution has not determined whether the package is affected."},
		{"fixed", advisory.FixStateFixed, "2.0", "fixed", "Fixed in 2.0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := matcher.Result{Findings: []matcher.Finding{
				findingFixture("CVE-2026-9", "curl", severity.High, 7.0, tt.fixed, tt.state),
			}}
			run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
			rule := rulesOf(t, run)[0]
			if got := rule["properties"].(map[string]any)["fixState"]; got != tt.wantProp {
				t.Errorf("properties.fixState = %v, want %q", got, tt.wantProp)
			}
			msg := resultsOf(t, run)[0]["message"].(map[string]any)["text"].(string)
			if !strings.Contains(msg, tt.wantInMsg) {
				t.Errorf("message = %q, want it to contain %q", msg, tt.wantInMsg)
			}
			// R5: the message does not call an undetermined finding
			// affected and then say nobody knows; nor does the rule's
			// description when the record has no summary of its own.
			bare := res.Findings[0]
			bare.Advisory.Summary = ""
			desc := descriptionOf(bare)
			affects := strings.Contains(msg, "CVE-2026-9 affects curl 1.0.0") && desc == "CVE-2026-9 affects curl."
			neutral := strings.Contains(msg, "CVE-2026-9 is recorded for curl 1.0.0") && desc == "CVE-2026-9 is recorded for curl."
			if undetermined := tt.state == advisory.FixStateUndetermined; affects == undetermined || neutral != undetermined {
				t.Errorf("message %q, description %q: affects %v, neutral %v for state %s", msg, desc, affects, neutral, tt.wantProp)
			}
			// The help text must not leave the blank grype leaves.
			help := rule["help"].(map[string]any)["text"].(string)
			if strings.Contains(help, "Fix: \n") {
				t.Errorf("help leaves an empty Fix line:\n%s", help)
			}
		})
	}
}

// R5's boundary (D188): a finding one record calls undetermined and another
// calls affected is affected, and its message says so. Only a finding whose
// own state is undetermined takes the neutral verb.
func TestFindingVerb_AMixedFindingIsStillAffected(t *testing.T) {
	f := findingFixture("CVE-2026-9", "curl", severity.High, 7.0, "", advisory.FixStateUndetermined)
	if got := findingVerb(f); got != "is recorded for" {
		t.Errorf("undetermined alone: %q", got)
	}
	f.Ratings = append(f.Ratings, matcher.Rating{Database: "GHSA", AdvisoryID: "GHSA-x", Severity: severity.High, FixState: advisory.FixStateNotFixed})
	if f.FixState() == advisory.FixStateUndetermined {
		t.Fatal("the fixture means a finding that is not undetermined as a whole")
	}
	if got := findingVerb(f); got != "affects" {
		t.Errorf("an undetermined record beside one that calls the package affected: %q, want affects", got)
	}
}

// TestSARIF_FingerprintIsStableAcrossAnUpgrade. A fingerprint keyed on the
// version would close every alert and open an identical one the moment a
// package moved, on a vulnerability that is still unfixed.
func TestSARIF_FingerprintIsStableAcrossAnUpgrade(t *testing.T) {
	fp := func(v string) string {
		f := findingFixture("CVE-2026-4", "libc6", severity.High, 7.5, "", advisory.FixStateNotFixed)
		f.Package.Version = v
		f.Package.Locations = []pkgmeta.Location{{Path: "some/other/path"}}
		run := run0(t, sarifOf(t, matcher.Result{Findings: []matcher.Finding{f}},
			cyclonedx.Stats{Components: 1, Cataloged: 1}))
		m := resultsOf(t, run)[0]["partialFingerprints"].(map[string]any)
		return m[fingerprintKey].(string)
	}
	if a, b := fp("1.0.0"), fp("1.0.1"); a != b {
		t.Errorf("fingerprint changed with the version (%s -> %s); the alert would be "+
			"closed and reopened on an unfixed vulnerability", a, b)
	}
	// And it does distinguish different vulnerabilities on the same package.
	f1 := findingFixture("CVE-2026-4", "libc6", severity.High, 7.5, "", advisory.FixStateNotFixed)
	f2 := findingFixture("CVE-2026-5", "libc6", severity.High, 7.5, "", advisory.FixStateNotFixed)
	run := run0(t, sarifOf(t, matcher.Result{Findings: []matcher.Finding{f1, f2}},
		cyclonedx.Stats{Components: 1, Cataloged: 1}))
	rs := resultsOf(t, run)
	a := rs[0]["partialFingerprints"].(map[string]any)[fingerprintKey]
	b := rs[1]["partialFingerprints"].(map[string]any)[fingerprintKey]
	if a == b {
		t.Errorf("two different CVEs share a fingerprint (%v); one alert would hide the other", a)
	}
}

// TestSARIF_SourcePackageMatchIsNamed. D8: the advisory names a package the
// image does not contain, and a reviewer who looks it up finds no mention of
// what is installed. In a web UI detached from the command, this sentence is
// the only place that can say so.
func TestSARIF_SourcePackageMatchIsNamed(t *testing.T) {
	f := findingFixture("CVE-2026-6", "libssl3", severity.High, 7.5, "", advisory.FixStateNotFixed)
	f.MatchedName = "openssl"
	run := run0(t, sarifOf(t, matcher.Result{Findings: []matcher.Finding{f}},
		cyclonedx.Stats{Components: 1, Cataloged: 1}))
	msg := resultsOf(t, run)[0]["message"].(map[string]any)["text"].(string)
	if !strings.Contains(msg, "openssl") || !strings.Contains(msg, "libssl3") {
		t.Errorf("message = %q, want both the installed and the advisory's package", msg)
	}
	if !strings.Contains(msg, "example.com/img:1") {
		t.Errorf("message = %q, want it to name the scanned target", msg)
	}
}

// TestSARIF_ProvidesMatchIsNamedNotAsSourcePackage is D95's own distinction
// from the D8 test above: a provides-bridged finding shares the same
// "MatchedName != Package.Name" shape, and the message must say "apk
// provides", not "source package" -- a wrong label here would tell a
// reviewer to go check the apk database's `o:` origin field, which for a
// Liberica JDK package is not where the indirection actually lives.
func TestSARIF_ProvidesMatchIsNamedNotAsSourcePackage(t *testing.T) {
	f := findingFixture("BELL-CVE-2026-7", "liberica26-lite", severity.High, 7.5, "", advisory.FixStateNotFixed)
	f.MatchedName = "openjdk26-lite"
	f.MatchedViaProvides = true
	run := run0(t, sarifOf(t, matcher.Result{Findings: []matcher.Finding{f}},
		cyclonedx.Stats{Components: 1, Cataloged: 1}))
	msg := resultsOf(t, run)[0]["message"].(map[string]any)["text"].(string)
	if !strings.Contains(msg, "openjdk26-lite") || !strings.Contains(msg, "liberica26-lite") {
		t.Errorf("message = %q, want both the installed package and the provide", msg)
	}
	if !strings.Contains(msg, "apk provides") {
		t.Errorf("message = %q, want it to say \"apk provides\" (D95)", msg)
	}
	if strings.Contains(msg, "source package") {
		t.Errorf("message = %q, must not claim a D8 source-package indirection for a D95 provides join", msg)
	}
}

// TestSARIF_ProvidesMatchIsNamedInHelpTextToo is the QA-round-5 close for the
// D95 distinction in the rule's help text (the message form is held by
// TestSARIF_ProvidesMatchIsNamedNotAsSourcePackage above; the help block is a
// second, independent if/else that no test read). Collapsing the help block
// to always say "source package" left the suite green.
func TestSARIF_ProvidesMatchIsNamedInHelpTextToo(t *testing.T) {
	f := findingFixture("BELL-CVE-2026-8", "liberica26-lite", severity.High, 7.5, "", advisory.FixStateNotFixed)
	f.MatchedName = "openjdk26-lite"
	f.MatchedViaProvides = true
	run := run0(t, sarifOf(t, matcher.Result{Findings: []matcher.Finding{f}},
		cyclonedx.Stats{Components: 1, Cataloged: 1}))
	help := rulesOf(t, run)[0]["help"].(map[string]any)["text"].(string)
	if !strings.Contains(help, "apk provides") {
		t.Errorf("help text = %q, want it to say \"apk provides\" (D95)", help)
	}
	if strings.Contains(help, "Matched through source package") {
		t.Errorf("help text = %q, must not claim a D8 source join for a provides match", help)
	}
}

// TestSARIF_SuppressedFindingCarriesASuppression holds the VEX/ignore
// contract on the SARIF side: a waived finding is emitted as a result WITH a
// suppressions entry (SARIF's own mechanism), so the file keeps it rather
// than the finding vanishing. The justification is the rule's reason. (Whether
// GitHub then closes the alert is GitHub's decision, QA 2026-12-03 L8.)
func TestSARIF_SuppressedFindingCarriesASuppression(t *testing.T) {
	f := findingFixture("CVE-2024-1234", "openssl", severity.High, 7.5, "1.0.1", "")
	res := matcher.Result{Suppressed: []matcher.Suppressed{{Finding: f, Reason: "not in our build path"}}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
	results := resultsOf(t, run)
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1 (the suppressed finding is still emitted)", len(results))
	}
	sup, ok := results[0]["suppressions"].([]any)
	if !ok || len(sup) != 1 {
		t.Fatalf("result has no suppressions array; a waived finding must be marked suppressed, not dropped: %+v", results[0])
	}
	s := sup[0].(map[string]any)
	if s["kind"] != "external" || s["justification"] != "not in our build path" {
		t.Errorf("suppression = %+v, want kind external and the rule's reason as justification", s)
	}
}

// TestSARIF_VEXSuppressedFindingCarriesASuppressionToo is D104's own check
// on the SARIF side: a finding an OpenVEX document exonerated (Source ==
// "vex", rather than D102's "ignore-file") must flow through identically —
// SARIF has no field for Source at all, so the two waiver mechanisms are
// indistinguishable here on purpose, and this is what proves that rather
// than assuming it from TestSARIF_SuppressedFindingCarriesASuppression's own
// ignore-file-shaped fixture.
func TestSARIF_VEXSuppressedFindingCarriesASuppressionToo(t *testing.T) {
	f := findingFixture("CVE-2024-9999", "curl", severity.High, 7.5, "1.0.1", "")
	res := matcher.Result{Suppressed: []matcher.Suppressed{
		{Finding: f, Reason: "VEX: fixed — Example Author (statement 2026-01-01T00:00:00Z)", Source: "vex"},
	}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
	results := resultsOf(t, run)
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1 (the VEX-suppressed finding is still emitted)", len(results))
	}
	sup, ok := results[0]["suppressions"].([]any)
	if !ok || len(sup) != 1 {
		t.Fatalf("result has no suppressions array; a VEX-exonerated finding must be marked suppressed, not dropped: %+v", results[0])
	}
	s := sup[0].(map[string]any)
	if s["kind"] != "external" || s["justification"] != "VEX: fixed — Example Author (statement 2026-01-01T00:00:00Z)" {
		t.Errorf("suppression = %+v, want kind external and the VEX statement's own reason as justification", s)
	}
}

// TestSARIF_ActiveFindingHasNoSuppressions is the inverse: an ordinary
// finding must NOT carry a suppressions key, or any consumer that honours the
// property would treat a real alert as waived. Collapsing the two would be the
// exact "silently waived" failure.
func TestSARIF_ActiveFindingHasNoSuppressions(t *testing.T) {
	f := findingFixture("CVE-2024-5678", "curl", severity.High, 7.5, "1.0.1", "")
	res := matcher.Result{Findings: []matcher.Finding{f}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 1, Cataloged: 1}))
	results := resultsOf(t, run)
	if _, present := results[0]["suppressions"]; present {
		t.Error("an active finding carries a suppressions key — a consumer honouring it would treat the alert as waived")
	}
}

// TestSARIF_RuleHelpMarkdownCarriesTheHelpText holds the fence: Markdown is
// the same help text inside a code fence, and a mutation that empties the
// fenced body (found surviving 2026-09-01) left every other SARIF assertion
// green because nothing read the Markdown field at all.
func TestSARIF_RuleHelpMarkdownCarriesTheHelpText(t *testing.T) {
	f := findingFixture("CVE-2026-70001", "helpfixture", severity.High, 8.1, "2.0.0", advisory.FixStateFixed)
	r := findingRule("assay/helpfixture", f)
	if r.Help == nil || r.Help.Text == "" {
		t.Fatalf("rule help text is empty")
	}
	if !strings.Contains(r.Help.Markdown, r.Help.Text) {
		t.Errorf("Help.Markdown = %q, want it to contain Help.Text %q inside the fence", r.Help.Markdown, r.Help.Text)
	}
	if !strings.HasPrefix(r.Help.Markdown, "```") || !strings.HasSuffix(r.Help.Markdown, "```\n") {
		t.Errorf("Help.Markdown = %q, want a fenced block", r.Help.Markdown)
	}
}

// D158: with both the matcher's skips and the cataloger's, the not-evaluated
// rule is declared once. A rule id repeated in driver.rules is invalid SARIF,
// the D55 lesson from the other side.
func TestSARIF_D158_NotEvaluatedRuleIsDeclaredOnce(t *testing.T) {
	res := matcher.Result{Skipped: []matcher.Skipped{
		{Package: pkgmeta.Package{Name: "a"}, Reason: "no comparer", Cause: matcher.SkipCoverage},
	}}
	run := run0(t, sarifOf(t, res, cyclonedx.Stats{Components: 3, Cataloged: 1, SkippedNoVersion: 1, SkippedNoPURL: 1}))
	n := 0
	for _, r := range rulesOf(t, run) {
		if r["id"] == "assay/not-evaluated" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("assay/not-evaluated declared %d times, want once", n)
	}
	if got := len(resultsOf(t, run)); got != 3 {
		t.Errorf("results = %d, want 3: the matcher's skip and one per cataloger counter", got)
	}
}
