package scancmd

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// bitnamiWindows is one Bitnami record for name whose one range holds the
// given windows, each an introduced and a fixed bound, as the feed writes a
// record that covers several release lines.
func bitnamiWindows(id, name string, windows ...[2]string) advisory.Advisory {
	var events []advisory.Event
	for _, w := range windows {
		events = append(events, advisory.Event{Introduced: w[0]}, advisory.Event{Fixed: w[1]})
	}
	return advisory.Advisory{ID: id, Database: "BIT", Kind: advisory.KindVulnerability,
		Affected: []advisory.Affected{{Ecosystem: "Bitnami", Name: name,
			Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: events}}}}}
}

func bitnamiDB(t *testing.T, recs ...advisory.Advisory) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if err := w.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Bitnami", "npm"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// bitnamiFindings scans one Bitnami component and returns the ids reported
// for it and the ids of the records that could not be compared with it, each
// sorted and joined, and each finding's reason by id.
func bitnamiFindings(t *testing.T, db, name, version string) (ids, notCompared string, reasons map[string]string) {
	t.Helper()
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"`+name+
		`","version":"`+version+`","purl":"pkg:bitnami/`+name+`@`+version+`?arch=amd64&distro=debian-12"}]}`)
	r := runQA(t, db, sbom, Options{FailOnUnknown: true, FailOnIncomplete: true})
	var got, skipped []string
	reasons = map[string]string{}
	for _, f := range r.doc.Findings {
		got = append(got, f.Advisory.ID)
		reasons[f.Advisory.ID] = f.Evidence.Reason
	}
	for _, s := range r.doc.Skipped {
		skipped = append(skipped, s.AdvisoryID)
		if s.Cause != "advisory" || !strings.Contains(s.Reason, "do not order") {
			t.Errorf("%s %s: skipped %s for %q, cause %q; want the pair that does not order, cause advisory", name, version, s.AdvisoryID, s.Reason, s.Cause)
		}
	}
	// A record that was not compared is an incomplete scan, never a clean one.
	if (len(skipped) > 0) != (r.code == 2) {
		t.Errorf("%s %s: exit %d with %d record(s) not compared; exit 2 goes with those and with nothing else", name, version, r.code, len(skipped))
	}
	sort.Strings(got)
	sort.Strings(skipped)
	return strings.Join(got, " "), strings.Join(skipped, " "), reasons
}

// Bitnami's Java components carry two trailing numbers, a build and the
// package revision: jre 21.0.8-12-0 is BellSoft's 21.0.8+12, revision 0. The
// comparer took off the last one alone and handed "21.0.8-12" to SemVer,
// which reads "-12" as a pre-release and puts it BELOW 21.0.8. Every record
// fixed in the installed release was reported on it: four on
// bitnamilegacy/tomcat's jre, and 38 of the 47 on jre 21.0.13-1115-0 (review
// of 2026-12-24, fourth round).
//
// The other nine on that jre are fixed in 21.0.13-1, which is 21.0.13.1
// written with one number. Against that bound the component 21.0.13-1115-0
// (BellSoft's 21.0.13.1+5) is at the fix and the GA build 21.0.13-11-0 is
// below it, and the two spellings do not say which: the record is counted as
// not compared, where it had been reported by the accident that reported
// the 38. The feed states the same fix in the component's own numbering in
// other records, [21.0.0, 21.0.13-1115-0) and then [21.0.13-25-0,
// 21.0.13-35-0), and those are read in the order they are written in, which
// is the order of the text.
func TestRun_ABitnamiJavaBuildIsNotAPreReleaseOfItsOwnVersion(t *testing.T) {
	const (
		atRelease = "BIT-jre-2031-7301" // fixed in the release itself
		oneNumber = "BIT-jre-2031-7302" // a bound with one trailing number
		later     = "BIT-jre-2031-7303" // fixed in a later release
		twoNumber = "BIT-jre-2031-7304" // a bound with two, at a later build
		feedOrder = "BIT-jre-2031-7305" // two windows of one release, as the feed writes them
	)
	db := bitnamiDB(t,
		bitnamiWindows(atRelease, "jre", [2]string{"18.0.0", "21.0.8"}),
		bitnamiWindows(oneNumber, "jre", [2]string{"0", "21.0.13-1"}),
		bitnamiWindows(later, "jre", [2]string{"0", "21.0.13"}),
		bitnamiWindows(twoNumber, "jre", [2]string{"0", "21.0.8-13-0"}),
		bitnamiWindows(feedOrder, "jre", [2]string{"21.0.0", "21.0.13-1115-0"}, [2]string{"21.0.13-25-0", "21.0.13-35-0"}),
	)
	all := func(ids ...string) string { sort.Strings(ids); return strings.Join(ids, " ") }
	for _, tc := range []struct{ version, want, notCompared string }{
		{"21.0.8-12-0", all(oneNumber, later, twoNumber, feedOrder), ""},
		{"21.0.8-13-0", all(oneNumber, later, feedOrder), ""},
		{"21.0.8-13-1", all(oneNumber, later, feedOrder), ""},
		{"21.0.8-14-0", all(oneNumber, later, feedOrder), ""},
		// As text, the way Bitnami's own comparer reads two numbers: "9-0"
		// is after "13-0".
		{"21.0.8-9-0", all(oneNumber, later, feedOrder), ""},
		{"21.0.7-6-0", all(atRelease, oneNumber, later, twoNumber, feedOrder), ""},
		// The release a bound names with one number, installed with two.
		{"21.0.13-1115-0", "", oneNumber},
		// The feed's own order within one release: 11-0, 1115-0, 25-0, 35-0.
		{"21.0.13-11-0", feedOrder, oneNumber},
		{"21.0.13-0-0", feedOrder, oneNumber},
		{"21.0.13-25-0", feedOrder, oneNumber},
		{"21.0.13-30-0", feedOrder, oneNumber},
		{"21.0.13-35-0", "", oneNumber},
		{"21.0.13-37-0", "", oneNumber},
		// And the other way round: one number installed, two on the bound.
		{"21.0.8-12", all(oneNumber, later, feedOrder), twoNumber},
		{"21.0.13-1", "", feedOrder},
		{"21.0.13-2", "", feedOrder},
		{"21.0.13-0", oneNumber, feedOrder},
		// A version with no trailing number names every build of its release
		// (D99), so it is not below a bound that names one.
		{"21.0.8", all(oneNumber, later, feedOrder), ""},
		{"21.0.13", "", ""},
	} {
		got, notCompared, _ := bitnamiFindings(t, db, "jre", tc.version)
		if got != tc.want || notCompared != tc.notCompared {
			t.Errorf("jre %s:\n findings [%s], not compared [%s]\n want     [%s], [%s]", tc.version, got, notCompared, tc.want, tc.notCompared)
		}
	}
}

// Bitnami versions its Java 8 component in Java's old numbering, 1.8.432 for
// 8u432, and most of its records write Java 8 in the new one with the old
// numbering's own range cut out: [0,1.8.0) and then [1.9.0,8.0.511). The
// component was in the gap of every such record and judged clean, 249
// records for each of java, jre and java-min (review of 2026-12-24).
//
// Some records are written in the component's own numbering instead,
// [1.8.0, 1.8.513-9-0), so the component is read both ways: in the new
// numbering first, and in its own when that finds nothing.
func TestRun_ABitnamiJavaComponentInTheOldNumberingIsReadInBoth(t *testing.T) {
	const (
		newStyle  = "BIT-java-2031-7311" // Java 8 written 8.0.N, the old range cut out
		newStyle7 = "BIT-java-2031-7312" // the same with Java 7 as 7.0.N
		ownStyle  = "BIT-java-2031-7314" // written in the component's own numbering
		noCut     = "BIT-java-2031-7315" // one window from 0
		unordered = "BIT-java-2031-7316" // a new-numbering bound the build does not order against
		rescued   = "BIT-java-2031-7317" // the same, with a window in the component's own numbering
	)
	var recs []advisory.Advisory
	for _, name := range []string{"java", "jre", "java-min"} {
		recs = append(recs,
			bitnamiWindows("BIT-"+name+"-2031-7311", name, [2]string{"0", "1.8.0"}, [2]string{"1.9.0", "8.0.511"}, [2]string{"9.0.0", "11.0.33"}),
			bitnamiWindows("BIT-"+name+"-2031-7312", name, [2]string{"0", "1.7.0"}, [2]string{"1.8.0", "1.8.0"}, [2]string{"7.0.0", "7.0.271"}, [2]string{"8.0.0", "8.0.261"}))
	}
	recs = append(recs,
		bitnamiWindows(ownStyle, "java", [2]string{"1.8.0", "1.8.513-9-0"}, [2]string{"11.0.0", "11.0.33-1115-0"}),
		bitnamiWindows(noCut, "java", [2]string{"0", "11.0.40"}),
		bitnamiWindows(unordered, "java", [2]string{"0", "1.8.0"}, [2]string{"1.9.0", "8.0.600-1"}),
		bitnamiWindows(rescued, "java", [2]string{"1.8.0", "1.8.700-1-0"}, [2]string{"1.9.0", "8.0.600-1"}),
		// Java 10 in the new numbering. No version in the old numbering is
		// Java 10, and 1.10.2 is not read as 10.0.2.
		bitnamiWindows("BIT-java-2031-7318", "java", [2]string{"10.0.0", "10.0.5"}),
		// A component that is no Java and has a real 1.8 line: the same
		// windows say nothing of it.
		bitnamiWindows("BIT-harbor-2031-7313", "harbor", [2]string{"0", "1.8.0"}, [2]string{"1.9.0", "8.0.511"}))
	db := bitnamiDB(t, recs...)
	all := func(ids ...string) string { sort.Strings(ids); return strings.Join(ids, " ") }
	for _, tc := range []struct {
		name, version, want string
		// renumbered is the findings made from the reading in the new
		// numbering, and comparedAs the version that reading compared.
		renumbered, comparedAs string
		notCompared            string
	}{
		{"java", "1.8.432-7-1", all(newStyle, ownStyle, noCut, unordered, rescued), all(newStyle, noCut, unordered, rescued), "8.0.432-7-1", ""},
		{"java", "1.8.200-1-0", all(newStyle, newStyle7, ownStyle, noCut, unordered, rescued), all(newStyle, newStyle7, noCut, unordered, rescued), "8.0.200-1-0", ""},
		// At the new-numbering fix: only the records it has not reached.
		{"java", "1.8.511-0-0", all(ownStyle, noCut, unordered, rescued), all(noCut, unordered, rescued), "8.0.511-0-0", ""},
		// At the fix written in its own numbering.
		{"java", "1.8.513-9-0", all(noCut, unordered, rescued), all(noCut, unordered, rescued), "8.0.513-9-0", ""},
		{"java", "1.8.0", all(newStyle, newStyle7, ownStyle, noCut, unordered, rescued), all(newStyle, newStyle7, noCut, unordered, rescued), "8.0.0", ""},
		// Java 7 in the old numbering is 7.0.N, which the second record's own
		// window names; read as itself it would be told to upgrade to the
		// cut at 1.8.0.
		{"java", "1.7.80-0-0", all(newStyle, newStyle7, noCut, unordered, rescued), all(newStyle, newStyle7, noCut, unordered, rescued), "7.0.80-0-0", ""},
		// A bound of the new numbering that the build does not order
		// against. Where the component's own numbering finds nothing
		// either, the record is not compared; where it finds the build,
		// that is the finding.
		{"java", "1.8.600-7-1", all(noCut, rescued), noCut, "8.0.600-7-1", unordered},
		// The new numbering finds nothing in the record written in the
		// component's own, and there the build has one trailing number
		// against the bound's two: not compared, and not clean (found by
		// the branch's verification, 2026-12-25).
		{"java", "1.8.513-9", all(noCut, unordered, rescued), all(noCut, unordered, rescued), "8.0.513-9", ownStyle},
		// The old numbering ended with Java 8: 1.10.2 is read as it is
		// written, in the window that opens at 1.9.0, and not as 10.0.2.
		{"java", "1.10.2-0-0", all(newStyle, noCut, unordered, rescued), "", "", ""},
		{"java", "1.9.0-0-0", all(newStyle, noCut, unordered, rescued), "", "", ""},
		{"java", "10.0.2-0-0", all(newStyle, noCut, "BIT-java-2031-7318"), "", "", ""},
		{"jre", "1.8.432-7-1", "BIT-jre-2031-7311", "BIT-jre-2031-7311", "8.0.432-7-1", ""},
		{"java-min", "1.8.432-7-1", "BIT-java-min-2031-7311", "BIT-java-min-2031-7311", "8.0.432-7-1", ""},
		// Controls: the new numbering is read as it is, and so is any
		// component that is not one of Bitnami's Java builds.
		{"java", "8.0.432-7-1", all(newStyle, noCut, unordered, rescued), "", "", ""},
		{"java", "11.0.30-9-0", all(newStyle, ownStyle, noCut), "", "", ""},
		{"java", "17.0.13-11-1", "", "", "", ""},
		{"harbor", "1.8.432-0", "", "", "", ""},
		{"harbor", "1.7.9-0", "BIT-harbor-2031-7313", "", "", ""},
	} {
		got, notCompared, reasons := bitnamiFindings(t, db, tc.name, tc.version)
		if got != tc.want || notCompared != tc.notCompared {
			t.Errorf("%s %s:\n findings [%s], not compared [%s]\n want     [%s], [%s]", tc.name, tc.version, got, notCompared, tc.want, tc.notCompared)
		}
		// D10: the package line shows 1.8.432 and the fix says 8.0.511. The
		// whole sentence, because the note for a source package's version
		// quotes the same two versions and would say something untrue here.
		for id, reason := range reasons {
			said := strings.Contains(reason, "in Java's old numbering and writes this advisory in the new one: the installed "+
				`"`+tc.version+`" was compared as "`+tc.comparedAs+`"`)
			want := tc.comparedAs != "" && strings.Contains(" "+tc.renumbered+" ", " "+id+" ")
			if said != want || strings.Contains(reason, "source package") || (!want && strings.Contains(reason, "old numbering")) {
				t.Errorf("%s %s, %s: reason %q; the numbering is named = %t, want %t", tc.name, tc.version, id, reason, said, want)
			}
		}
	}
	// The fix a finding shows is the one of the reading that found it.
	_, _, reasons := bitnamiFindings(t, db, "java", "1.7.80-0-0")
	if !strings.Contains(reasons[newStyle], "below the fix 8.0.511") {
		t.Errorf("Java 7 under the cut record: reason %q, want the fix of the new numbering's window and not the cut at 1.8.0", reasons[newStyle])
	}
	_, _, reasons = bitnamiFindings(t, db, "java", "1.8.432-7-1")
	if !strings.Contains(reasons[ownStyle], "1.8.432-7-1 is at or above 1.8.0 and below the fix 1.8.513-9-0") {
		t.Errorf("the record in the component's own numbering: reason %q", reasons[ownStyle])
	}
	// A version neither numbering can read is named as it is installed: the
	// first reading's error spoke of "8.0.0_432", which nobody wrote.
	unread := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"java","version":"1.8.0_432",
	 "purl":"pkg:bitnami/java@1.8.0_432?arch=amd64&distro=debian-12"}]}`)
	r := runQA(t, db, unread, Options{FailOnUnknown: true, FailOnIncomplete: true})
	if len(r.doc.Skipped) == 0 || len(r.doc.Findings) != 0 || r.code != 2 {
		t.Errorf("a version no numbering reads: %d findings, %d not compared, exit %d; want none, some, 2", len(r.doc.Findings), len(r.doc.Skipped), r.code)
	}
	for _, s := range r.doc.Skipped {
		if !strings.Contains(s.Reason, `"1.8.0_432"`) || strings.Contains(s.Reason, "8.0.0_432") {
			t.Errorf("a version no numbering reads, %s: reason %q; want the version as installed", s.AdvisoryID, s.Reason)
		}
	}
	// And the advice (D197) is held against the reading that found it: held
	// against 1.7.80 as written, the cut at 1.8.0 is "above the installed
	// version and in no window", and would be advised.
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"java","version":"1.7.80-0-0",
	 "purl":"pkg:bitnami/java@1.7.80-0-0?arch=amd64&distro=debian-12"}]}`)
	for _, f := range runQA(t, db, sbom, Options{FailOnUnknown: true}).doc.Findings {
		if f.Advisory.ID == newStyle && (f.Evidence.Fixed != "8.0.511" || f.AdvisedFix != "" || f.FixUnverified) {
			t.Errorf("Java 7 under the cut record: fixed %q, advised %q, unverified %t; want 8.0.511, verified, and nothing else advised",
				f.Evidence.Fixed, f.AdvisedFix, f.FixUnverified)
		}
	}
}

// The numbering rule is Bitnami's: a package of the same name in another
// ecosystem keeps the version it states. npm has a package named java, and
// 1.8.432 of anything is below a window that opens at 1.9.0.
func TestRun_AJavaNamedPackageOutsideBitnamiKeepsItsVersion(t *testing.T) {
	var recs []advisory.Advisory
	for _, name := range []string{"java", "jre", "java-min"} {
		recs = append(recs, advisory.Advisory{ID: "GHSA-r4jv-" + name, Database: "GHSA", Kind: advisory.KindVulnerability,
			Affected: []advisory.Affected{{Ecosystem: "npm", Name: name, Ranges: []advisory.Range{{Type: advisory.RangeSemver,
				Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.8.0"}, {Introduced: "1.9.0"}, {Fixed: "8.0.511"}}}}}}})
	}
	db := bitnamiDB(t, recs...)
	for _, tc := range []struct{ name, version, want string }{
		{"java", "1.8.432", ""},
		{"jre", "1.8.432", ""},
		{"java-min", "1.8.432", ""},
		// The control: the same record does hold the version it names.
		{"java", "8.0.432", "GHSA-r4jv-java"},
		{"java", "1.7.9", "GHSA-r4jv-java"},
	} {
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"`+tc.name+
			`","version":"`+tc.version+`","purl":"pkg:npm/`+tc.name+`@`+tc.version+`"}]}`)
		r := runQA(t, db, sbom, Options{FailOnUnknown: true, FailOnIncomplete: true})
		var got []string
		for _, f := range r.doc.Findings {
			got = append(got, f.Advisory.ID)
			if strings.Contains(f.Evidence.Reason, "old numbering") {
				t.Errorf("npm %s %s: reason %q speaks of Bitnami's numbering", tc.name, tc.version, f.Evidence.Reason)
			}
		}
		if strings.Join(got, " ") != tc.want || r.code == 2 {
			t.Errorf("npm %s %s: findings %v, exit %d; want [%s]\n%s", tc.name, tc.version, got, r.code, tc.want, r.out)
		}
	}
}

// A record that lists versions and states no range is read in both
// numberings as well, and what the second reading could not compare is kept
// when the first found nothing and had nothing unread: a listed build with
// two trailing numbers against an installed one with one does not order, and
// the record is then not compared, never clean.
func TestRun_ABitnamiJavaVersionListIsReadInTheComponentsOwnNumbering(t *testing.T) {
	const listed = "BIT-java-2031-7319"
	db := bitnamiDB(t, advisory.Advisory{ID: listed, Database: "BIT", Kind: advisory.KindVulnerability,
		Affected: []advisory.Affected{{Ecosystem: "Bitnami", Name: "java", Versions: []string{"1.8.432-7-1", "1.8.513-9-0"}}}})
	for _, tc := range []struct {
		version  string
		reported bool
		unread   bool
	}{
		{"1.8.432-7-1", true, false},
		{"1.8.513-9-0", true, false},
		{"1.8.600-1-0", false, false},
		// One trailing number against the list's two.
		{"1.8.513-9", false, true},
	} {
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"java","version":"`+tc.version+
			`","purl":"pkg:bitnami/java@`+tc.version+`?arch=amd64&distro=debian-12"}]}`)
		r := runQA(t, db, sbom, Options{FailOnUnknown: true, FailOnIncomplete: true})
		if got := len(r.doc.Findings) == 1; got != tc.reported {
			t.Errorf("java %s: reported %v, want %v\n%s", tc.version, got, tc.reported, r.out)
		}
		for _, f := range r.doc.Findings {
			if strings.Contains(f.Evidence.Reason, "old numbering") {
				t.Errorf("java %s: reason %q speaks of the new numbering, which found nothing", tc.version, f.Evidence.Reason)
			}
		}
		unread := len(r.doc.Skipped) == 1 && strings.Contains(r.doc.Skipped[0].Reason, `listed version(s) could not be compared, starting with "1.8.513-9-0"`)
		if unread != tc.unread || (len(r.doc.Skipped) > 0) != tc.unread || (r.code == 2) != tc.unread {
			t.Errorf("java %s: not compared %v (skipped %d, exit %d), want %v\n%s", tc.version, unread, len(r.doc.Skipped), r.code, tc.unread, r.out)
		}
	}
}

// Two bounds of one range can each be read and still not order against each
// other: Bitnami's comparer refuses two builds of one release whose tails
// differ in count. Asked of each bound alone, such a range reached the sort,
// which dropped the error, called the two equal and put the close first:
// [21.0.13-11-0, 21.0.13-36) opened and never closed, and every later
// release was reported, where main read it clean (the final review,
// 2026-12-25). No range in the feed of 2026-12-24 mixes the two spellings.
// The range is refused whatever is installed, and counted as not compared.
func TestRun_ABitnamiRangeWhoseBoundsDoNotOrderIsNotCompared(t *testing.T) {
	db := bitnamiDB(t,
		bitnamiWindows("BIT-jre-2031-0001", "jre", [2]string{"21.0.13-11-0", "21.0.13-36"}),
		bitnamiWindows("BIT-jre-2031-0002", "jre", [2]string{"21.0.13-1", "21.0.13-35-0"}),
		// Controls: the same windows written in one spelling.
		bitnamiWindows("BIT-jre-2031-0003", "jre", [2]string{"21.0.13-11-0", "21.0.13-36-0"}),
		bitnamiWindows("BIT-jre-2031-0004", "jre", [2]string{"21.0.13-1", "21.0.13-35"}),
	)
	const mixed = "BIT-jre-2031-0001 BIT-jre-2031-0002"
	for _, tc := range []struct{ version, findings, notCompared string }{
		{"21.0.14-10-0", "", mixed}, // a later release: it was reported for both
		{"22.0.0-1-0", "", mixed},
		{"21.0.12-3-0", "", mixed}, // an earlier one: clean of the two controls
		// Inside the windows the controls report, each in its own spelling;
		// against the other's the installed build does not order either.
		{"21.0.13-20-0", "BIT-jre-2031-0003", mixed + " BIT-jre-2031-0004"},
		{"21.0.13-20", "BIT-jre-2031-0004", mixed + " BIT-jre-2031-0003"},
	} {
		ids, notCompared, _ := bitnamiFindings(t, db, "jre", tc.version)
		if ids != tc.findings || notCompared != tc.notCompared {
			t.Errorf("jre %s: findings [%s], not compared [%s]; want [%s] and [%s]", tc.version, ids, notCompared, tc.findings, tc.notCompared)
		}
	}
}
