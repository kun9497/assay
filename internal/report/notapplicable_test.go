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
)

const naReason = "GO-2099-0001 is limited to GOOS windows by the Go vulnerability database; this binary's build info says it was built for linux/amd64"

func notApplicableResult() matcher.Result {
	return matcher.Result{NotApplicable: []matcher.NotApplicable{{
		Finding: matcher.Finding{
			Package:     pkgmeta.Package{Name: "stdlib", Version: "1.26.8", Ecosystem: "Go", Locations: []pkgmeta.Location{{Path: "app"}}},
			Advisory:    advisory.Advisory{ID: "GO-2099-0001", Database: "GO", Aliases: []string{"CVE-2099-10001"}},
			Severity:    severity.Critical,
			Identifiers: []string{"CVE-2099-10001", "GO-2099-0001"},
		},
		Reason: naReason,
		Cause:  matcher.NotApplicablePlatform,
	}}}
}

var oneStdlib = cyclonedx.Stats{Components: 1, Cataloged: 1}

// D181: a match set aside by platform is its own array in the JSON, with the
// finding's fields, the reason and the cause, and is counted in the summary.
// It is not a finding and not a suppression.
func TestJSON_NotApplicableIsASeparateArray(t *testing.T) {
	var buf bytes.Buffer
	sum, err := JSON(&buf, notApplicableResult(), oneStdlib, nil, EOLStatus{}, Coverage{})
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 0 || len(doc.Suppressed) != 0 || sum.Findings != 0 {
		t.Errorf("findings %d, suppressed %d, summary findings %d; want none", len(doc.Findings), len(doc.Suppressed), sum.Findings)
	}
	if len(doc.NotApplicable) != 1 {
		t.Fatalf("notApplicable = %d, want 1", len(doc.NotApplicable))
	}
	na := doc.NotApplicable[0]
	if na.Advisory.ID != "GO-2099-0001" || na.Package.Version != "1.26.8" || na.Reason != naReason || na.Cause != "platform" {
		t.Errorf("notApplicable[0] = %s %s, reason %q, cause %q", na.Advisory.ID, na.Package.Version, na.Reason, na.Cause)
	}
	if doc.Summary.NotApplicable != 1 {
		t.Errorf("summary.notApplicable = %d, want 1", doc.Summary.NotApplicable)
	}
	// Present and empty when there is none: the shape does not vary.
	buf.Reset()
	if _, err := JSON(&buf, matcher.Result{}, oneStdlib, nil, EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"notApplicable": []`) || !strings.Contains(buf.String(), `"notApplicable": 0`) {
		t.Errorf("an empty result must still carry notApplicable: [] and the summary count:\n%s", buf.String())
	}
}

// The table says the scan is clean and then says what was set aside and why.
func TestTable_NotApplicableBlock(t *testing.T) {
	var buf bytes.Buffer
	if _, err := Table(&buf, notApplicableResult(), oneStdlib, nil, EOLStatus{}, Coverage{}, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	const want = "\nNot applicable (1), not counted toward the verdict:\n  stdlib  1.26.8  GO-2099-0001  (platform: " + naReason + ")\n"
	if !strings.Contains(out, want) {
		t.Errorf("table lacks the not-applicable block:\n%s", out)
	}
	if !strings.Contains(out, "No known vulnerabilities found in 1 package(s).") {
		t.Errorf("a result with nothing but a not-applicable match is clean:\n%s", out)
	}
	// And nothing of the kind without one.
	buf.Reset()
	if _, err := Table(&buf, matcher.Result{}, oneStdlib, nil, EOLStatus{}, Coverage{}, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "Not applicable") {
		t.Errorf("no not-applicable match, and the block is printed:\n%s", buf.String())
	}
}

// --explain answers for a vulnerability that was set aside, under any of its
// identifiers, instead of saying nothing matches.
func TestExplain_NotApplicable(t *testing.T) {
	for _, id := range []string{"GO-2099-0001", "CVE-2099-10001"} {
		var buf bytes.Buffer
		n, err := Explain(&buf, notApplicableResult(), id)
		if err != nil || n != 1 {
			t.Fatalf("%s: n=%d err=%v, want 1", id, n, err)
		}
		if want := "not applicable: not counted toward the verdict (platform: " + naReason + ")\n"; !strings.HasPrefix(buf.String(), want) {
			t.Errorf("%s: explain = %q", id, buf.String())
		}
	}
	var buf bytes.Buffer
	if n, _ := Explain(&buf, notApplicableResult(), "CVE-2099-99999"); n != 0 {
		t.Errorf("another id: n=%d, want 0", n)
	}
}

// SARIF keeps it as a notification and makes no result of it: a result is an
// alert, and this is the record saying there is nothing to act on.
func TestSARIF_NotApplicableIsANotificationNotAResult(t *testing.T) {
	var buf bytes.Buffer
	if _, err := SARIF(&buf, notApplicableResult(), oneStdlib, nil, "app", "app", "test", EOLStatus{}, Coverage{}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Results     []json.RawMessage `json:"results"`
			Invocations []struct {
				Notes []struct {
					Level   string `json:"level"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 0 {
		t.Fatalf("results = %s, want none", buf.String())
	}
	const want = "stdlib 1.26.8: GO-2099-0001 is not applicable (platform: " + naReason + ")"
	found := false
	for _, inv := range doc.Runs[0].Invocations {
		for _, n := range inv.Notes {
			if n.Message.Text == want && n.Level == "note" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("no notification %q in:\n%s", want, buf.String())
	}
}

// D181 review: a not-applicable record's strings are the target's and the
// database's, not this program's. --explain prints them escaped, as it does
// a finding's.
func TestExplain_NotApplicableIsTerminalSafe(t *testing.T) {
	esc := string(rune(27)) + "[31m" + string(rune(10)) + "error: forged"
	res := notApplicableResult()
	res.NotApplicable[0].Reason += esc
	res.NotApplicable[0].Finding.Package.Name += esc
	var buf bytes.Buffer
	if n, err := Explain(&buf, res, "GO-2099-0001"); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if strings.ContainsRune(buf.String(), 27) || strings.Contains(buf.String(), string(rune(10))+"error: forged") {
		t.Errorf("raw control bytes from the record reached the output:\n%q", buf.String())
	}
}

// The block's header is dimmed on a terminal and its lines are not: the
// reason is the part to be read.
func TestTable_NotApplicableHeaderIsDimmed(t *testing.T) {
	var buf bytes.Buffer
	if _, err := Table(&buf, notApplicableResult(), oneStdlib, nil, EOLStatus{}, Coverage{}, true); err != nil {
		t.Fatal(err)
	}
	header := wrapSGR(ansiDim, "Not applicable (1), not counted toward the verdict:", true)
	if !strings.Contains(buf.String(), string(rune(10))+header+string(rune(10))+"  stdlib  1.26.8  GO-2099-0001  (platform: ") {
		t.Errorf("header not dimmed, or its line is:\n%q", buf.String())
	}
}
