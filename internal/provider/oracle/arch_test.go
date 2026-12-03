package oracle

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

func normalized(t *testing.T, doc string) ([]advisory.Advisory, stats) {
	t.Helper()
	var st stats
	defs, _, err := parseOVAL(strings.NewReader(doc), &st)
	if err != nil {
		t.Fatalf("parseOVAL: %v", err)
	}
	return normalize(defs, &st), st
}

func orBranches(branches ...string) string {
	var b strings.Builder
	b.WriteString(`<criteria operator="OR">`)
	for _, br := range branches {
		fmt.Fprintf(&b, `<criteria operator="AND">%s</criteria>`, br)
	}
	b.WriteString(`</criteria>`)
	return b.String()
}

// QA 2026-12-03 L4: each entry names the system architectures its
// definition gated the fix on; agreeing branches are one entry naming both;
// a fix no architecture gates names none.
func TestParseOVAL_EntriesNameTheirArchitectures(t *testing.T) {
	o := &ovalBuilder{}
	only := o.platformCriterion(8) + o.archCriterion("x86_64") + o.fixCriterion("LibRaw", "0:0.19.5-6.el8_10")
	both := o.platformCriterion(9) + orBranches(
		o.archCriterion("x86_64")+o.fixCriterion("curl", "0:8.5.0-1.el9"),
		o.archCriterion("aarch64")+o.fixCriterion("curl", "0:8.5.0-1.el9"))
	none := o.platformCriterion(9) + o.fixCriterion("zlib", "0:1.2.11-40.el9")
	doc := o.doc(
		definitionXML("ELSA-2026-13284", "elsa", "LibRaw", []cveFixture{{"CVE-2026-24660", ""}}, "IMPORTANT", only),
		definitionXML("ELSA-2026-0002", "elsa", "curl", []cveFixture{{"CVE-2026-1002", ""}}, "LOW", both),
		definitionXML("ELSA-2026-0003", "elsa", "zlib", []cveFixture{{"CVE-2026-1003", ""}}, "LOW", none))
	advs, _ := normalized(t, doc)
	for id, want := range map[string][]string{
		"ELSA-2026-13284": {"x86_64"}, "ELSA-2026-0002": {"aarch64", "x86_64"}, "ELSA-2026-0003": nil,
	} {
		a, ok := findAdvisory(advs, id)
		if !ok || len(a.Affected) != 1 {
			t.Fatalf("%s: %+v", id, a.Affected)
		}
		if !slices.Equal(a.Affected[0].Arches, want) {
			t.Errorf("%s: Arches %v, want %v", id, a.Affected[0].Arches, want)
		}
	}
}

// Each architecture's fixes window and supersede among themselves. An
// x86_64-only definition fixing at -5 beside an aarch64 one fixing at -6 (one
// train) had the aarch64 entry superseded by the x86_64 fix, which the
// matcher now does not apply to an aarch64 system: arch-blind grouping would
// have turned the scope into a silent miss.
func TestParseOVAL_ArchitecturesGroupApart(t *testing.T) {
	o := &ovalBuilder{}
	x86 := o.platformCriterion(8) + o.archCriterion("x86_64") + o.fixCriterion("LibRaw", "0:0.19.5-5.el8")
	arm := o.platformCriterion(8) + o.archCriterion("aarch64") + o.fixCriterion("LibRaw", "0:0.19.5-6.el8")
	doc := o.doc(
		definitionXML("ELSA-2026-0100", "elsa", "LibRaw", []cveFixture{{"CVE-2026-2000", ""}}, "IMPORTANT", x86),
		definitionXML("ELSA-2026-0101", "elsa", "LibRaw", []cveFixture{{"CVE-2026-2000", ""}}, "IMPORTANT", arm))
	advs, st := normalized(t, doc)
	for id, want := range map[string]string{"ELSA-2026-0100": "0:0.19.5-5.el8", "ELSA-2026-0101": "0:0.19.5-6.el8"} {
		a, ok := findAdvisory(advs, id)
		if !ok || len(a.Affected) != 1 || fixedOf(a.Affected[0]) != want {
			t.Errorf("%s: %+v, want its own fix %s", id, a.Affected, want)
		}
	}
	if st.SupersededFixes != 0 || st.WindowedGroups != 0 {
		t.Errorf("SupersededFixes %d, WindowedGroups %d: the two architectures were grouped together", st.SupersededFixes, st.WindowedGroups)
	}
}

// Branches that disagree within one definition give each architecture its
// own entry with its own fix.
func TestParseOVAL_DisagreeingArchBranchesKeepTheirOwnFixes(t *testing.T) {
	o := &ovalBuilder{}
	crit := o.platformCriterion(9) + orBranches(
		o.archCriterion("x86_64")+o.fixCriterion("curl", "0:8.5.0-1.el9"),
		o.archCriterion("aarch64")+o.fixCriterion("curl", "0:8.5.0-2.el9"))
	advs, _ := normalized(t, o.doc(definitionXML("ELSA-2026-0004", "elsa", "curl", []cveFixture{{"CVE-2026-1004", ""}}, "LOW", crit)))
	a, _ := findAdvisory(advs, "ELSA-2026-0004")
	got := map[string]string{}
	for _, aff := range a.Affected {
		got[strings.Join(aff.Arches, ",")] = fixedOf(aff)
	}
	if got["x86_64"] != "0:8.5.0-1.el9" || got["aarch64"] != "0:8.5.0-2.el9" || len(got) != 2 {
		t.Errorf("entries %v, want one per architecture with its own fix", got)
	}
}

// An <arch> state on a PACKAGE object is that package's architecture, not
// the system's: only the oraclelinux-release object's is a system gate.
func TestParseOVAL_AnArchTestOfAPackageIsNoSystemGate(t *testing.T) {
	o := &ovalBuilder{}
	tst, obj, ste := o.id("tst"), o.id("obj"), o.id("ste")
	o.testsXML = append(o.testsXML, fmt.Sprintf(`<rpminfo_test id=%q comment="LibRaw arch is x86_64"><object object_ref=%q/><state state_ref=%q/></rpminfo_test>`, tst, obj, ste))
	o.objsXML = append(o.objsXML, fmt.Sprintf(`<rpminfo_object id=%q><name>LibRaw</name></rpminfo_object>`, obj))
	o.statesXML = append(o.statesXML, fmt.Sprintf(`<rpminfo_state id=%q><arch operation="pattern match">x86_64</arch></rpminfo_state>`, ste))
	crit := o.platformCriterion(8) + fmt.Sprintf(`<criterion test_ref=%q/>`, tst) + o.fixCriterion("LibRaw", "0:0.19.5-6.el8_10")
	advs, _ := normalized(t, o.doc(definitionXML("ELSA-2026-0005", "elsa", "LibRaw", []cveFixture{{"CVE-2026-1005", ""}}, "LOW", crit)))
	a, ok := findAdvisory(advs, "ELSA-2026-0005")
	if !ok || len(a.Affected) != 1 || a.Affected[0].Arches != nil {
		t.Errorf("entries %+v, want one with no system architecture", a.Affected)
	}
}

// A fix stated both under an architecture and outside any applies
// everywhere.
func TestMergeArch_AnUngatedFixCoversEveryArchitecture(t *testing.T) {
	ev := []advisory.Event{{Introduced: "0"}, {Fixed: "1"}}
	aff := advisory.Affected{Name: "p", Ranges: []advisory.Range{{Events: ev}}}
	var es []scopedEntry
	es = mergeArch(es, aff, "x86_64")
	es = mergeArch(es, aff, "")
	es = mergeArch(es, aff, "aarch64")
	out := entriesOf(es)
	if len(out) != 1 || out[0].Arches != nil {
		t.Errorf("entries %+v, want one with no architecture named", out)
	}
	if s, a := splitScope(scopeKey("container-tools:ol8", "x86_64")); s != "container-tools:ol8" || a != "x86_64" {
		t.Errorf("splitScope round trip = %q, %q", s, a)
	}
}
