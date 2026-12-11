package suse

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
)

// Every product name, package id and purl below was taken from the live
// archive (fetched 2026-08-19/2026-08-20 from
// https://ftp.suse.com/pub/projects/security/csaf-vex/), not invented.

func TestFoldKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
		why  string
		ok   bool
	}{
		// SLES below 16: the "N SPm" shape, folded to "SLES:N.SPm".
		{"SUSE Linux Enterprise Server 15 SP6", "SLES:15.SP6", "the bare mainline product", true},
		{"SUSE Linux Enterprise Server 15", "SLES:15", "the pre-SP1 release carries no SP wording at all", true},
		{"SUSE Linux Enterprise Server 12 SP5", "SLES:12.SP5", "", true},
		{"SUSE Linux Enterprise Server 11 SP4", "SLES:11.SP4", "", true},
		// The module spread: ~20 of these per SP, all folding to the SAME key
		// as the bare mainline product above.
		{"SUSE Linux Enterprise Module for Basesystem 15 SP6", "SLES:15.SP6", "", true},
		{"SUSE Linux Enterprise Module for Python 3 15 SP6", "SLES:15.SP6", "", true},
		{"SUSE Linux Enterprise Module for Server Applications 15 SP4", "SLES:15.SP4", "", true},
		{"SUSE Linux Enterprise Module for Public Cloud 15 SP1", "SLES:15.SP1", "", true},
		// SLES 16 and up: the feed's own product names already drop the "SPn"
		// wording, sampled live -- carried through verbatim.
		{"SUSE Linux Enterprise Server 16.0", "SLES:16.0", "", true},
		{"SUSE Linux Enterprise Server 16.1", "SLES:16.1", "", true},
		// openSUSE Leap: 1:1, no fold.
		{"openSUSE Leap 15.6", "openSUSE Leap:15.6", "", true},
		{"openSUSE Leap 16.0", "openSUSE Leap:16.0", "", true},
		{"openSUSE Leap 16.1", "openSUSE Leap:16.1", "", true},

		// Refused: Tumbleweed by name, rolling with no release axis.
		{"openSUSE Tumbleweed", "", "rolling, no stable release to key on", false},

		// D91: the plain "-LTSS" support channel on SLES's bare mainline
		// product name folds to the SAME key as its bare/module twin --
		// SLES 15 SP6 going EOL (2025-12-31) means its post-EOL fixes exist
		// ONLY under this product name, so refusing it (as this function
		// did before D91) reports every one of them as "no fix available"
		// on a patched image.
		{"SUSE Linux Enterprise Server 15 SP6-LTSS", "SLES:15.SP6", "the shape this slice exists for -- SP6's post-EOL LTSS fixes", true},
		{"SUSE Linux Enterprise Server 12-LTSS", "SLES:12", "LTSS on a bare, pre-SP1-style major with no SP suffix", true},
		{"SUSE Linux Enterprise Server 15-LTSS", "SLES:15", "LTSS on the bare 15 release", true},
		{"SUSE Linux Enterprise Server 11 SP4-LTSS", "SLES:11.SP4", "", true},

		// The rows that make the ANCHORS load-bearing -- every one of these
		// is a REAL product name sampled from the live archive that shares
		// SLES's or SUSE's namespace but must not fold into a SLES/Leap key,
		// because none of them ships the same package set for the release.
		{"SUSE Linux Enterprise Server for SAP Applications 15 SP4", "", "a different support channel/product (SAP)", false},
		{"SUSE Linux Enterprise Server for SAP applications 16.0", "", "the lowercase-a variant seen live on 16.x", false},
		{"SUSE Linux Enterprise Server 12 SP2-BCL", "", "a different support channel (BCL)", false},
		{"SUSE Linux Enterprise Server 15 SP4-ESPOS", "", "a different support channel (ESPOS)", false},
		{"SUSE Linux Enterprise Server Teradata 12 SP3", "", "Teradata is inserted before the version, not after", false},
		{"SUSE Linux Enterprise Server 11 SP1 for Teradata", "", "trailing text after the SP number", false},
		{"SUSE Linux Enterprise Server Business Critical Linux 15 SP1", "", "a different product", false},
		{"SUSE Linux Enterprise High Performance Computing 15 SP5", "", "HPC is not SLES", false},
		{"SUSE Linux Enterprise High Availability Extension 16.0", "", "HA extension is not SLES 16 itself", false},
		{"SUSE Linux Enterprise Desktop 15 SP6", "", "Desktop is not Server", false},
		{"SUSE Linux Enterprise Micro 5.5", "", "SLE Micro is a different, image-based product", false},
		{"SUSE Linux Micro 6.1", "", "the renamed SLE Micro line, still not SLES", false},
		{"SUSE Enterprise Storage 7.1", "", "Ceph-based storage appliance, not SLES", false},
		{"SUSE Manager Server 4.3", "", "the fleet manager, not a package target", false},
		{"SUSE Liberty Linux 9", "", "SUSE's RHEL-compatible support product", false},
		{"Public Cloud Module for SUSE Linux Enterprise 11", "", "reversed word order, a DIFFERENT product from SLES's own \"Module for Public Cloud\"", false},
		{"SUSE Real Time Module 15 SP6", "", "\"Real Time Module\" does not match \"Module for X\"", false},
		{"SUSE OpenStack Cloud 9", "", "not an OS release at all", false},
		// The trailing-content anchor: without it, a mutation that dropped
		// the $ would let a suffix like "-LTSS" through on the SAME prefix
		// TestFoldKey's SLES rows already exercise.
		{"SUSE Linux Enterprise Server 15 SP6 EXTREME CORE", "", "trailing text after the SP number", false},

		// D91's OWN anchors -- ltssSP is anchored the same way bareSP is,
		// and every one of these is a REAL LTSS-family product name (of the
		// 29 the live census counts) that must still refuse even though the
		// plain shape above now folds, because none of them ships SLES's
		// package set for the release either.
		{"SLES-LTSS-TERADATA 15 SP2", "", "a different prefix entirely, not \"SUSE Linux Enterprise Server\"", false},
		{"SUSE Linux Enterprise Server 12 SP3-LTSS-TERADATA", "", "trailing text after a perfectly good -LTSS suffix", false},
		{"SUSE Linux Enterprise Server 12 SP5-LTSS Extended Security", "", "trailing text after a perfectly good -LTSS suffix", false},
		{"SUSE Linux Enterprise High Performance Computing 15 SP5-LTSS", "", "HPC-LTSS is not SLES-LTSS", false},
	} {
		got, ok := foldKey(tc.name)
		if got != tc.want || ok != tc.ok {
			t.Errorf("foldKey(%q) = %q, %v; want %q, %v -- %s", tc.name, got, ok, tc.want, tc.ok, tc.why)
		}
	}
}

func TestSlesKey(t *testing.T) {
	for _, tc := range []struct{ major, sp, want string }{
		{"15", "", "SLES:15"},
		{"15", "0", "SLES:15"},
		{"15", "6", "SLES:15.SP6"},
		{"12", "5", "SLES:12.SP5"},
	} {
		if got := slesKey(tc.major, tc.sp); got != tc.want {
			t.Errorf("slesKey(%q, %q) = %q, want %q", tc.major, tc.sp, got, tc.want)
		}
	}
}

func TestPackageOf(t *testing.T) {
	for _, tc := range []struct {
		purl      string
		name, ver string
		ok        bool
		why       string
	}{
		{"pkg:rpm/suse/xz@5.6.2-1.1?upstream=xz-5.6.2-1.1.src.rpm", "xz", "5.6.2-1.1", true, ""},
		{"pkg:rpm/suse/xz@?upstream=xz.src.rpm", "xz", "", true, "a bare package: affected at every version"},
		{"pkg:rpm/suse/liblzma5-x86-64-v3@5.8.1-160000.2.2?upstream=xz-5.8.1-160000.2.2.src.rpm",
			"liblzma5-x86-64-v3", "5.8.1-160000.2.2", true, "a hyphenated package name that would defeat a hyphen-split heuristic"},
		{"pkg:rpm/suse/libwmf@0_2-7?upstream=libwmf-0_2-7.src.rpm",
			"libwmf", "0_2-7", true, "SUSE's own mis-split of the bare product libwmf-0_2-7 (D126): the helper returns what the purl says; the caller names a bare id by its product_id instead"},
		// QA 2026-11-02: the epoch rides in a qualifier, not the @version,
		// and the installed build carries it first ("1:1.24.1-150600.3.1"),
		// so it is prefixed. Liberty Linux's shape today; SLES's the day it
		// ships a package with an Epoch.
		{"pkg:rpm/suse/pgbouncer@1.24.1-150600.3.1?arch=x86_64&epoch=1&upstream=pgbouncer-1.24.1-150600.3.1.src.rpm",
			"pgbouncer", "1:1.24.1-150600.3.1", true, "a non-zero epoch qualifier is prefixed, as rpmdb spells the installed build"},
		{"pkg:rpm/suse/xz@5.6.2-1.1?epoch=0&upstream=xz-5.6.2-1.1.src.rpm", "xz", "5.6.2-1.1", true,
			"a zero epoch is the one rpmdb omits, so it is omitted here too"},
		{"pkg:rpm/suse/kernel-coco-6.4.0-15061.9.coco15sp6.1@?epoch=1", "kernel-coco-6.4.0-15061.9.coco15sp6.1", "", true,
			"D131's shape keeps its empty version: an epoch is never prefixed onto nothing, so the split rule still sees \"\""},
		{"pkg:rpm/suse/xz?upstream=xz.src.rpm", "xz", "", true,
			"no '@' at all, unmeasured on this feed: a well-formed purl naming a package with no version, read as the bare shape above rather than refused"},
		{"", "", "", false, "no purl at all (the java-1_7_0-openjdk gap, D77 research)"},
		{"pkg:deb/debian/xz@5.6.2-1", "", "", false, "a different ecosystem's purl shape"},
		{"pkg:rpm/redhat/xz@5.6.2-1.1", "", "", false, "an rpm in another vendor's namespace"},
		{"pkg:deb/suse/xz@5.6.2-1", "", "", false, "SUSE's namespace on a type an rpm inventory cannot hold"},
		{"not-a-purl-at-all", "", "", false, ""},
	} {
		name, ver, ok := packageOf(tc.purl)
		if name != tc.name || ver != tc.ver || ok != tc.ok {
			t.Errorf("packageOf(%q) = (%q, %q, %v), want (%q, %q, %v) -- %s",
				tc.purl, name, ver, ok, tc.name, tc.ver, tc.ok, tc.why)
		}
	}
}

// buildDoc assembles a CSAF document in the shape SUSE actually publishes:
// a single flat product_family branch holding every platform and package
// node side by side (verified live -- SUSE's tree is NOT nested the way
// Red Hat's repository branches are), plus product_status/remediations.
func buildDoc(t *testing.T, cve string, platforms []string, packages map[string]string,
	recommended, knownAffected []string, remediations []map[string]any) *document {
	t.Helper()
	// The biggest bucket in a real document. Until D125 it was read by
	// nothing and this SLE id proved it was ignored rather than merely
	// absent; since D125 the bucket IS read, for openSUSE Leap keys only,
	// and this id proves an SLE one still changes nothing. Tests that need
	// a Leap entry use buildDocWith so it travels through the JSON key.
	return buildDocWith(t, cve, platforms, packages, recommended, knownAffected,
		[]string{"SUSE Linux Enterprise Server 15 SP6:something"}, remediations)
}

// buildDocWith is buildDoc with the known_not_affected bucket spelled by the
// caller. The ids go through json.Marshal/Unmarshal like every other field,
// so a test that needs D125 to fire holds the struct tag too -- appending to
// the Go field after decoding would leave a misspelt tag green.
func buildDocWith(t *testing.T, cve string, platforms []string, packages map[string]string,
	recommended, knownAffected, knownNotAffected []string, remediations []map[string]any) *document {
	t.Helper()

	var kids []map[string]any
	for _, name := range platforms {
		kids = append(kids, map[string]any{
			"category": "product_name",
			"name":     name,
			"product": map[string]any{
				"product_id": name,
			},
		})
	}
	for id, purl := range packages {
		kids = append(kids, map[string]any{
			"category": "product_version",
			"name":     id,
			"product": map[string]any{
				"product_id":                    id,
				"product_identification_helper": map[string]any{"purl": purl},
			},
		})
	}

	raw := map[string]any{
		"document": map[string]any{
			"title":    "a test advisory",
			"tracking": map[string]any{"id": cve},
		},
		"product_tree": map[string]any{
			"branches": []any{map[string]any{
				"category": "vendor", "name": "SUSE",
				"branches": []any{map[string]any{
					"category": "product_family", "name": "SUSE Linux Enterprise", "branches": kids,
				}},
			}},
		},
		"vulnerabilities": []any{map[string]any{
			"cve": cve,
			"product_status": map[string]any{
				"recommended":        recommended,
				"known_affected":     knownAffected,
				"known_not_affected": knownNotAffected,
			},
			"remediations": remediations,
			"scores": []any{map[string]any{
				"cvss_v3": map[string]any{"vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
			}},
		}},
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	var d document
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

func affectedByName(adv advisory.Advisory) map[string]advisory.Affected {
	m := map[string]advisory.Affected{}
	for _, a := range adv.Affected {
		m[a.Ecosystem+"/"+a.Name] = a
	}
	return m
}

// The conversion, end to end, over one document carrying every shape at
// once: a fix on the mainline platform, a fix on a module (folding to the
// SAME key), and an unfixed package on openSUSE Leap.
func TestConvert(t *testing.T) {
	d := buildDoc(t, "CVE-2024-3094",
		[]string{
			"SUSE Linux Enterprise Server 16.0",
			"SUSE Linux Enterprise Module for Basesystem 15 SP6",
			"openSUSE Leap 15.6",
			"openSUSE Tumbleweed",
		},
		map[string]string{
			"xz-5.8.1-160000.2.2": "pkg:rpm/suse/xz@5.8.1-160000.2.2?upstream=xz-5.8.1-160000.2.2.src.rpm",
			"liblzma5-5.6.2-1.1":  "pkg:rpm/suse/liblzma5@5.6.2-1.1?upstream=xz-5.6.2-1.1.src.rpm",
			"libfoo":              "pkg:rpm/suse/libfoo@?upstream=libfoo.src.rpm",
			"xz-5.6.2-1.1":        "pkg:rpm/suse/xz@5.6.2-1.1?upstream=xz-5.6.2-1.1.src.rpm",
		},
		[]string{
			// A fix on the bare mainline SLES 16.0 product.
			"SUSE Linux Enterprise Server 16.0:xz-5.8.1-160000.2.2",
			// A fix on a module product for 15 SP6 -- must collapse to the
			// SAME key as the bare "SUSE Linux Enterprise Server 15 SP6"
			// would (not present in THIS document, but the module alone
			// still resolves the key correctly).
			"SUSE Linux Enterprise Module for Basesystem 15 SP6:liblzma5-5.6.2-1.1",
			// A product this parser never declared as a platform at all.
			"Unknown Platform 9:xz-5.6.2-1.1",
		},
		[]string{
			// The statement this provider exists for: affected, no fix, on
			// openSUSE Leap.
			"openSUSE Leap 15.6:libfoo",
			// Referencing Tumbleweed directly, which must never resolve a
			// key even though it IS a declared platform in this document.
			"openSUSE Tumbleweed:xz-5.6.2-1.1",
		}, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document that names SLES/Leap packages")
	}
	// D90: the ID is SUSE-prefixed so it never collides with Red Hat's record
	// for the same CVE in the store's by-id bucket. The exact ID is asserted
	// (not a Contains check) because "SUSE-CVE-2024-3094" contains
	// "CVE-2024-3094" as a substring — CLAUDE.md's substring-assertion trap.
	if adv.ID != "SUSE-CVE-2024-3094" || adv.Database != "SUSE" || adv.Source != SourceName {
		t.Errorf("identity = %q/%q/%q", adv.ID, adv.Database, adv.Source)
	}
	// D25 grouping runs on ID+aliases, not upstream: the bare CVE has to be
	// here for a Red Hat record naming the same CVE to join this one.
	if len(adv.Aliases) != 1 || adv.Aliases[0] != "CVE-2024-3094" {
		t.Errorf("Aliases = %v, want the CVE", adv.Aliases)
	}
	if len(adv.Upstream) != 0 {
		t.Errorf("Upstream = %v, want empty -- the CVE now lives in Aliases (D90)", adv.Upstream)
	}
	if len(adv.Severity) != 1 || !strings.HasPrefix(adv.Severity[0].Score, "CVSS:3.1/") {
		t.Errorf("Severity = %+v, want the document's CVSS v3 vector", adv.Severity)
	}

	by := affectedByName(adv)
	// Three native entries (xz on SLES 16.0, liblzma5 folded onto SLES 15.SP6,
	// libfoo on openSUSE Leap 15.6) PLUS D108's two gap-fill mirrors: xz onto
	// openSUSE Leap:16.0 and liblzma5 onto openSUSE Leap:15.6, since neither
	// Leap release carries a native entry for that package in this document.
	if len(by) != 5 {
		t.Fatalf("produced %d affected entries, want 5 (3 native + 2 D108 mirrors): %+v", len(by), adv.Affected)
	}

	fix := by["SLES:16.0/xz"]
	if len(fix.Ranges) != 1 {
		t.Fatalf("xz on SLES 16.0 has %d ranges, want 1", len(fix.Ranges))
	}
	ev := fix.Ranges[0].Events
	if len(ev) != 2 || ev[0].Introduced != "0" || ev[1].Fixed != "5.8.1-160000.2.2" {
		t.Errorf("xz events = %+v, want introduced 0 then fixed 5.8.1-160000.2.2", ev)
	}

	moduleFix, ok := by["SLES:15.SP6/liblzma5"]
	if !ok {
		t.Fatal("the module-only fix did not fold onto SLES:15.SP6")
	}
	if len(moduleFix.Ranges) != 1 || moduleFix.Ranges[0].Events[1].Fixed != "5.6.2-1.1" {
		t.Errorf("liblzma5 (module) = %+v, want a single fixed range at 5.6.2-1.1", moduleFix.Ranges)
	}

	unfixed := by["openSUSE Leap:15.6/libfoo"]
	if len(unfixed.Ranges) != 1 || len(unfixed.Ranges[0].Events) != 1 ||
		unfixed.Ranges[0].Events[0].Introduced != "0" || unfixed.Ranges[0].Events[0].Fixed != "" {
		t.Errorf("libfoo events = %+v, want exactly one introduced-0 event and no fixed event", unfixed.Ranges)
	}
	if unfixed.CrossMappedFrom != "" {
		t.Errorf("libfoo is a native Leap entry, must not be marked cross-mapped: %q", unfixed.CrossMappedFrom)
	}

	// D108: the two SLE codestream fixes are also mirrored onto their Leap
	// keys, each disclosing its origin, because neither Leap release carries a
	// native entry for that package here.
	xzMirror, ok := by["openSUSE Leap:16.0/xz"]
	if !ok || xzMirror.CrossMappedFrom != "SLES:16.0" ||
		len(xzMirror.Ranges) != 1 || xzMirror.Ranges[0].Events[1].Fixed != "5.8.1-160000.2.2" {
		t.Errorf("xz mirror onto openSUSE Leap:16.0 = %+v (CrossMappedFrom %q), want the SLES:16.0 fix",
			xzMirror.Ranges, xzMirror.CrossMappedFrom)
	}
	lzMirror, ok := by["openSUSE Leap:15.6/liblzma5"]
	if !ok || lzMirror.CrossMappedFrom != "SLES:15.SP6" ||
		len(lzMirror.Ranges) != 1 || lzMirror.Ranges[0].Events[1].Fixed != "5.6.2-1.1" {
		t.Errorf("liblzma5 mirror onto openSUSE Leap:15.6 = %+v (CrossMappedFrom %q), want the SLES:15.SP6 fix",
			lzMirror.Ranges, lzMirror.CrossMappedFrom)
	}
	if st.MirroredToLeap != 2 {
		t.Errorf("MirroredToLeap = %d, want 2 (xz and liblzma5)", st.MirroredToLeap)
	}
	if st.SkippedLeapNativeWins != 0 {
		t.Errorf("SkippedLeapNativeWins = %d, want 0", st.SkippedLeapNativeWins)
	}

	// Every discard is counted.
	if st.SkippedUnknownPlatform != 1 {
		t.Errorf("SkippedUnknownPlatform = %d, want 1 (the undeclared platform)", st.SkippedUnknownPlatform)
	}
	if st.SkippedTumbleweedRef != 1 {
		t.Errorf("SkippedTumbleweedRef = %d, want 1", st.SkippedTumbleweedRef)
	}
	if st.PlatformsTumbleweed != 1 {
		t.Errorf("PlatformsTumbleweed = %d, want 1 (the declared Tumbleweed platform node)", st.PlatformsTumbleweed)
	}
	if st.Unfixable != 1 {
		t.Errorf("Unfixable = %d, want 1", st.Unfixable)
	}
	if st.Affected != 3 {
		t.Errorf("Affected = %d, want 3", st.Affected)
	}
}

// A package fixed on one release and unfixed on another is BOTH, and the
// record has to say so -- mirrors redhat_test.go's
// TestConvert_FixedAndUnfixedTogether exactly, on SUSE's shape.
func TestConvert_FixedAndUnfixedTogether(t *testing.T) {
	d := buildDoc(t, "CVE-2024-0001",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "SUSE Linux Enterprise Server 12 SP5"},
		map[string]string{
			"curl-8.0.0-1.1": "pkg:rpm/suse/curl@8.0.0-1.1?upstream=curl-8.0.0-1.1.src.rpm",
			"curl":           "pkg:rpm/suse/curl@?upstream=curl.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP6:curl-8.0.0-1.1"},
		[]string{"SUSE Linux Enterprise Server 12 SP5:curl"}, nil)

	var st stats
	adv, _ := convert(d, &st)
	by := affectedByName(adv)
	if got := by["SLES:15.SP6/curl"]; len(got.Ranges) != 1 || got.Ranges[0].Events[1].Fixed == "" {
		t.Errorf("SLES 15 SP6 curl = %+v, want a fixed range", got.Ranges)
	}
	if got := by["SLES:12.SP5/curl"]; len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 1 {
		t.Errorf("SLES 12 SP5 curl = %+v, want one unfixed range", got.Ranges)
	}
}

// TestConvert_VulnerabilityCVEWinsOverTrackingID pins the fallback order no
// other fixture can: buildDoc, docJSONForTest and the checked-in archives all
// set document.tracking.id and vulnerabilities[0].cve to the identical
// string, so nothing before this test can tell which column feeds
// Advisory.ID and Aliases. Real SUSE documents can disagree -- tracking.id is
// the document's own name (often a SUSE-SU advisory ID, not a CVE at all),
// while vulnerabilities[0].cve is the CSAF-specified CVE -- and the
// vulnerability's own field must win: it is the one CSAF actually promises is
// a CVE, and D90's ID/Aliases split (see convert's own doc comment) only
// joins with Red Hat's record for the same CVE if it is fed a real one.
func TestConvert_VulnerabilityCVEWinsOverTrackingID(t *testing.T) {
	d := buildDoc(t, "CVE-2026-20001",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{
			"curl-8.0.0-1.1": "pkg:rpm/suse/curl@8.0.0-1.1?upstream=curl-8.0.0-1.1.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP6:curl-8.0.0-1.1"}, nil, nil)
	// A real SUSE-SU advisory tracking ID, deliberately NOT the
	// vulnerability's own CVE -- buildDoc sets both fields to the same
	// string, so this overwrite is what creates the disagreement no fixture
	// otherwise has.
	d.Document.Tracking.ID = "SUSE-SU-2026:0001-1"

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatalf("convert refused the document (SkippedNoCVE=%d), want it to use the "+
			"vulnerability's own CVE field rather than the non-CVE tracking ID", st.SkippedNoCVE)
	}
	if adv.ID != "SUSE-CVE-2026-20001" {
		t.Errorf("Advisory.ID = %q, want %q -- the vulnerability's own CVE, not the "+
			"document's SUSE-SU tracking ID", adv.ID, "SUSE-CVE-2026-20001")
	}
	if len(adv.Aliases) != 1 || adv.Aliases[0] != "CVE-2026-20001" {
		t.Errorf("Aliases = %v, want [CVE-2026-20001] -- D25's cross-database grouping "+
			"joins on this", adv.Aliases)
	}
}

// Two fixed versions for one (release, package): both are kept, mirroring
// redhat_test.go's TestConvert_TwoFixedVersionsKeepBoth.
func TestConvert_TwoFixedVersionsKeepBoth(t *testing.T) {
	d := buildDoc(t, "CVE-2024-0002",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "SUSE Linux Enterprise Module for Basesystem 15 SP6"},
		map[string]string{
			"zlib-1.2.11-40.1": "pkg:rpm/suse/zlib@1.2.11-40.1?upstream=zlib-1.2.11-40.1.src.rpm",
			"zlib-1.2.11-41.1": "pkg:rpm/suse/zlib@1.2.11-41.1?upstream=zlib-1.2.11-41.1.src.rpm",
		},
		[]string{
			"SUSE Linux Enterprise Server 15 SP6:zlib-1.2.11-40.1",
			"SUSE Linux Enterprise Module for Basesystem 15 SP6:zlib-1.2.11-41.1",
		}, nil, nil)

	var st stats
	adv, _ := convert(d, &st)
	a := affectedByName(adv)["SLES:15.SP6/zlib"]
	if len(a.Ranges) != 2 {
		t.Fatalf("zlib has %d ranges, want 2: %+v", len(a.Ranges), a.Ranges)
	}
	if a.Ranges[0].Events[1].Fixed != "1.2.11-40.1" || a.Ranges[1].Events[1].Fixed != "1.2.11-41.1" {
		t.Errorf("ranges are not in a stable order: %+v", a.Ranges)
	}
}

// D91: SLES 15 SP6 going EOL (2025-12-31, under LTSS to 2028-12-31) means its
// post-EOL fixes exist ONLY under the "-LTSS" product name in the real feed
// -- curl CVE-2026-10536, fixed 8.14.1-150600.4.46.1, is exactly this shape,
// verified live. With no bare or module entry anywhere in the document, the
// LTSS entry is the sole source and must fold onto SLES:15.SP6 exactly like
// a mainline entry would, not be refused as "no fix available" the way it
// was before D91.
func TestConvert_LTSSOnlyFixFoldsToMainlineKey(t *testing.T) {
	d := buildDoc(t, "CVE-2026-10536",
		[]string{"SUSE Linux Enterprise Server 15 SP6-LTSS"},
		map[string]string{
			"curl-8.14.1-150600.4.46.1": "pkg:rpm/suse/curl@8.14.1-150600.4.46.1?upstream=curl-8.14.1-150600.4.46.1.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP6-LTSS:curl-8.14.1-150600.4.46.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document whose only fix is an LTSS-only entry")
	}
	fix, found := affectedByName(adv)["SLES:15.SP6/curl"]
	if !found {
		t.Fatal("the LTSS-only fix did not fold onto SLES:15.SP6 -- this is the SP6 post-EOL case D91 exists for")
	}
	if len(fix.Ranges) != 1 || len(fix.Ranges[0].Events) != 2 ||
		fix.Ranges[0].Events[0].Introduced != "0" || fix.Ranges[0].Events[1].Fixed != "8.14.1-150600.4.46.1" {
		t.Errorf("curl events = %+v, want introduced 0 then fixed 8.14.1-150600.4.46.1", fix.Ranges)
	}
	if st.SkippedLTSSShadowedByMainline != 0 {
		t.Errorf("SkippedLTSSShadowedByMainline = %d, want 0 -- nothing in this document shadows this fix", st.SkippedLTSSShadowedByMainline)
	}
}

// D91's tie-break: a document carrying BOTH a bare-SP6 fix and its SP6-LTSS
// twin for the SAME package -- the real measured shape (kernel-default
// 6.4.0-150600.21.3 mainline vs. 6.4.0-150600.23.84.1 LTSS, CVE-2023-42752,
// one of 9,308 same-document pairs measured with differing fixed versions)
// -- keeps only the MAINLINE entry and drops the LTSS twin, counted. Without
// this, both fold onto the SAME key and the record would carry two EVRs for
// one CVE and package, exactly the collision D25/D74 forbid.
func TestConvert_LTSSShadowedByMainlineSameDocument(t *testing.T) {
	d := buildDoc(t, "CVE-2023-42752",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "SUSE Linux Enterprise Server 15 SP6-LTSS"},
		map[string]string{
			"kernel-default-6.4.0-150600.21.3":    "pkg:rpm/suse/kernel-default@6.4.0-150600.21.3?upstream=kernel-source-6.4.0-150600.21.3.src.rpm",
			"kernel-default-6.4.0-150600.23.84.1": "pkg:rpm/suse/kernel-default@6.4.0-150600.23.84.1?upstream=kernel-source-6.4.0-150600.23.84.1.src.rpm",
		},
		[]string{
			"SUSE Linux Enterprise Server 15 SP6:kernel-default-6.4.0-150600.21.3",
			"SUSE Linux Enterprise Server 15 SP6-LTSS:kernel-default-6.4.0-150600.23.84.1",
		}, nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES package")
	}
	got := affectedByName(adv)["SLES:15.SP6/kernel-default"]
	if len(got.Ranges) != 1 {
		t.Fatalf("kernel-default has %d ranges, want exactly 1 -- the LTSS twin must be DROPPED, not "+
			"kept as a second range for the same key and package: %+v", len(got.Ranges), got.Ranges)
	}
	if got.Ranges[0].Events[1].Fixed != "6.4.0-150600.21.3" {
		t.Errorf("kernel-default fixed version = %q, want the MAINLINE EVR 6.4.0-150600.21.3, not the LTSS one",
			got.Ranges[0].Events[1].Fixed)
	}
	if st.SkippedLTSSShadowedByMainline != 1 {
		t.Errorf("SkippedLTSSShadowedByMainline = %d, want 1", st.SkippedLTSSShadowedByMainline)
	}
}

// D91 applies the identical rule to known_affected/no-fix entries: an
// LTSS-only no-fix statement (with its remediation reason) folds onto the
// mainline key exactly like a fixed one does.
func TestConvert_LTSSOnlyKnownAffectedFoldsWithFixState(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2026-2001",
		[]string{"SUSE Linux Enterprise Server 15 SP6-LTSS"},
		map[string]string{"libltssnofix": "pkg:rpm/suse/libltssnofix@?upstream=libltssnofix.src.rpm"},
		nil, []string{"SUSE Linux Enterprise Server 15 SP6-LTSS:libltssnofix"},
		[]map[string]any{
			{"category": "no_fix_planned", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6-LTSS:libltssnofix"}},
		})
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES 15 SP6-LTSS package")
	}
	a := affectedByName(adv)["SLES:15.SP6/libltssnofix"]
	if len(a.Ranges) != 1 {
		t.Fatalf("libltssnofix has %d ranges, want 1: %+v", len(a.Ranges), a.Ranges)
	}
	if a.Ranges[0].FixState != advisory.FixStateWontFix {
		t.Errorf("FixState = %q, want %q (no_fix_planned, folded from the LTSS-only entry)",
			a.Ranges[0].FixState, advisory.FixStateWontFix)
	}
	if st.UnfixableWontFix != 1 {
		t.Errorf("UnfixableWontFix = %d, want 1", st.UnfixableWontFix)
	}
	if st.SkippedLTSSShadowedByMainline != 0 {
		t.Errorf("SkippedLTSSShadowedByMainline = %d, want 0 -- nothing in this document shadows this entry", st.SkippedLTSSShadowedByMainline)
	}
}

// A document naming nothing this provider ingests produces no record at all.
func TestConvert_DropsDocumentsWithNothingToStore(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cve         string
		platforms   []string
		packages    map[string]string
		recommended []string
	}{
		{"only unfoldable platforms", "CVE-2024-0003",
			[]string{"SUSE Linux Enterprise High Performance Computing 15 SP5"},
			map[string]string{"pkg-1.0-1.1": "pkg:rpm/suse/pkg@1.0-1.1?upstream=pkg-1.0-1.1.src.rpm"},
			[]string{"SUSE Linux Enterprise High Performance Computing 15 SP5:pkg-1.0-1.1"}},
		{"only Tumbleweed", "CVE-2024-0004",
			[]string{"openSUSE Tumbleweed"},
			map[string]string{"pkg-1.0-1.1": "pkg:rpm/suse/pkg@1.0-1.1?upstream=pkg-1.0-1.1.src.rpm"},
			[]string{"openSUSE Tumbleweed:pkg-1.0-1.1"}},
		{"not a CVE id", "SUSE-SU-2024:0001-1",
			[]string{"SUSE Linux Enterprise Server 15 SP6"},
			map[string]string{"pkg-1.0-1.1": "pkg:rpm/suse/pkg@1.0-1.1?upstream=pkg-1.0-1.1.src.rpm"},
			[]string{"SUSE Linux Enterprise Server 15 SP6:pkg-1.0-1.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var st stats
			if _, ok := convert(buildDoc(t, tc.cve, tc.platforms, tc.packages, tc.recommended, nil, nil), &st); ok {
				t.Error("a document with nothing storable produced an advisory")
			}
		})
	}
}

// buildDocWithRemediations is buildDoc with explicit remediations, matching
// redhat_test.go's identical split (buildDoc vs buildDocWithRemediations) so
// the D52 tests below do not force every OTHER test to pass a nil parameter.
func buildDocWithRemediations(t *testing.T, cve string, platforms []string, packages map[string]string,
	recommended, knownAffected []string, remediations []map[string]any) *document {
	return buildDoc(t, cve, platforms, packages, recommended, knownAffected, remediations)
}

// D52: a known_affected package named by a no_fix_planned remediation is
// "won't fix" -- mirrors redhat_test.go's TestConvert_RemediationNoFixPlanned.
func TestConvert_RemediationNoFixPlanned(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2025-1001",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{"libwontfix": "pkg:rpm/suse/libwontfix@?upstream=libwontfix.src.rpm"},
		nil, []string{"SUSE Linux Enterprise Server 15 SP6:libwontfix"},
		[]map[string]any{
			{"category": "no_fix_planned", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libwontfix"}},
		})
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES package")
	}
	a := affectedByName(adv)["SLES:15.SP6/libwontfix"]
	if len(a.Ranges) != 1 {
		t.Fatalf("libwontfix has %d ranges, want 1: %+v", len(a.Ranges), a.Ranges)
	}
	if a.Ranges[0].FixState != advisory.FixStateWontFix {
		t.Errorf("FixState = %q, want %q (no_fix_planned)", a.Ranges[0].FixState, advisory.FixStateWontFix)
	}
	if st.UnfixableWontFix != 1 {
		t.Errorf("UnfixableWontFix = %d, want 1", st.UnfixableWontFix)
	}
}

// The other half of the same distinction: none_available is "no fix yet".
// SUSE's own feed has been measured to never use this category (D77
// research), but the machinery still has to honour it if the feed ever
// starts -- mirrors redhat_test.go's TestConvert_RemediationNoneAvailable.
func TestConvert_RemediationNoneAvailable(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2025-1002",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{"libnotfixedyet": "pkg:rpm/suse/libnotfixedyet@?upstream=libnotfixedyet.src.rpm"},
		nil, []string{"SUSE Linux Enterprise Server 15 SP6:libnotfixedyet"},
		[]map[string]any{
			{"category": "none_available", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libnotfixedyet"}},
		})
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES package")
	}
	a := affectedByName(adv)["SLES:15.SP6/libnotfixedyet"]
	if len(a.Ranges) != 1 {
		t.Fatalf("libnotfixedyet has %d ranges, want 1: %+v", len(a.Ranges), a.Ranges)
	}
	if a.Ranges[0].FixState != advisory.FixStateNotFixed {
		t.Errorf("FixState = %q, want %q (none_available)", a.Ranges[0].FixState, advisory.FixStateNotFixed)
	}
	if st.UnfixableNotFixed != 1 {
		t.Errorf("UnfixableNotFixed = %d, want 1", st.UnfixableNotFixed)
	}
}

// Both reasons named for one package: the tie breaks toward wont-fix, and
// both the resolved state and the overlap counter are asserted -- mirrors
// redhat_test.go's TestConvert_RemediationBothReasons.
func TestConvert_RemediationBothReasons(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2025-1003",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{"libbothreasons": "pkg:rpm/suse/libbothreasons@?upstream=libbothreasons.src.rpm"},
		nil, []string{"SUSE Linux Enterprise Server 15 SP6:libbothreasons"},
		[]map[string]any{
			{"category": "no_fix_planned", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libbothreasons"}},
			{"category": "none_available", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libbothreasons"}},
		})
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES package")
	}
	a := affectedByName(adv)["SLES:15.SP6/libbothreasons"]
	if len(a.Ranges) != 1 || a.Ranges[0].FixState != advisory.FixStateWontFix {
		t.Errorf("Ranges = %+v, want a single range resolved to %q", a.Ranges, advisory.FixStateWontFix)
	}
	if st.UnfixableBothReasons != 1 {
		t.Errorf("UnfixableBothReasons = %d, want 1", st.UnfixableBothReasons)
	}
	if st.UnfixableWontFix != 1 || st.UnfixableNotFixed != 0 {
		t.Errorf("UnfixableWontFix/UnfixableNotFixed = %d/%d, want 1/0", st.UnfixableWontFix, st.UnfixableNotFixed)
	}
}

// A package the product_status calls affected but no remediation explains
// comes out unstated rather than guessed at -- mirrors redhat_test.go's
// TestConvert_RemediationUnstated.
func TestConvert_RemediationUnstated(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2025-1004",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{
			"libnoremedy":      "pkg:rpm/suse/libnoremedy@?upstream=libnoremedy.src.rpm",
			"libvendorfixonly": "pkg:rpm/suse/libvendorfixonly@?upstream=libvendorfixonly.src.rpm",
		},
		nil, []string{
			"SUSE Linux Enterprise Server 15 SP6:libnoremedy",
			"SUSE Linux Enterprise Server 15 SP6:libvendorfixonly",
		},
		[]map[string]any{
			{"category": "vendor_fix", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libvendorfixonly"}},
		})
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming SLES packages")
	}
	by := affectedByName(adv)
	for _, name := range []string{"libnoremedy", "libvendorfixonly"} {
		a := by["SLES:15.SP6/"+name]
		if len(a.Ranges) != 1 {
			t.Fatalf("%s has %d ranges, want 1: %+v", name, len(a.Ranges), a.Ranges)
		}
		if got := a.Ranges[0].FixState.String(); got != advisory.FixStateUnknown.String() {
			t.Errorf("%s FixState.String() = %q, want %q", name, got, advisory.FixStateUnknown.String())
		}
	}
	if st.UnfixableUnstated != 2 {
		t.Errorf("UnfixableUnstated = %d, want 2", st.UnfixableUnstated)
	}
}

// A remediation naming a product outside the SLES/Leap key fold is not a
// discard at all -- mirrors redhat_test.go's
// TestConvert_RemediationOutsideMainlineDoesNotInflateSkipped.
func TestConvert_RemediationOutsideFoldDoesNotInflateSkipped(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2025-1005",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "SUSE Linux Enterprise High Performance Computing 15 SP5"},
		map[string]string{
			"libreal": "pkg:rpm/suse/libreal@?upstream=libreal.src.rpm",
			"libhpc":  "pkg:rpm/suse/libhpc@?upstream=libhpc.src.rpm",
		},
		nil, []string{"SUSE Linux Enterprise Server 15 SP6:libreal"},
		[]map[string]any{
			// A platform this fold does not cover.
			{"category": "no_fix_planned", "product_ids": []string{"SUSE Linux Enterprise High Performance Computing 15 SP5:libhpc"}},
			// A platform this document never declared.
			{"category": "no_fix_planned", "product_ids": []string{"Undeclared Platform 9:libundeclared"}},
			// Tumbleweed, referenced directly.
			{"category": "no_fix_planned", "product_ids": []string{"openSUSE Tumbleweed:libreal"}},
		})
	var st stats
	if _, ok := convert(d, &st); !ok {
		t.Fatal("convert dropped a document naming an SLES package")
	}
	if st.SkippedUnfoldablePlatform != 0 {
		t.Errorf("SkippedUnfoldablePlatform = %d, want 0 -- only product_status discards are counted", st.SkippedUnfoldablePlatform)
	}
	if st.SkippedUnknownPlatform != 0 {
		t.Errorf("SkippedUnknownPlatform = %d, want 0", st.SkippedUnknownPlatform)
	}
	if st.SkippedTumbleweedRef != 0 {
		t.Errorf("SkippedTumbleweedRef = %d, want 0", st.SkippedTumbleweedRef)
	}
}

// The three D52 counters are disjoint and sum to Unfixable -- mirrors
// redhat_test.go's TestConvert_UnfixableCountersSumToTotal.
func TestConvert_UnfixableCountersSumToTotal(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2025-1008",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{
			"libsumwont":     "pkg:rpm/suse/libsumwont@?upstream=libsumwont.src.rpm",
			"libsumnotfixed": "pkg:rpm/suse/libsumnotfixed@?upstream=libsumnotfixed.src.rpm",
			"libsumunstated": "pkg:rpm/suse/libsumunstated@?upstream=libsumunstated.src.rpm",
		},
		nil, []string{
			"SUSE Linux Enterprise Server 15 SP6:libsumwont",
			"SUSE Linux Enterprise Server 15 SP6:libsumnotfixed",
			"SUSE Linux Enterprise Server 15 SP6:libsumunstated",
		},
		[]map[string]any{
			{"category": "no_fix_planned", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libsumwont"}},
			{"category": "none_available", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libsumnotfixed"}},
		})
	var st stats
	if _, ok := convert(d, &st); !ok {
		t.Fatal("convert dropped a document naming SLES packages")
	}
	if st.Unfixable != 3 {
		t.Fatalf("Unfixable = %d, want 3", st.Unfixable)
	}
	if sum := st.UnfixableWontFix + st.UnfixableNotFixed + st.UnfixableUnstated; sum != st.Unfixable {
		t.Errorf("UnfixableWontFix(%d) + UnfixableNotFixed(%d) + UnfixableUnstated(%d) = %d, want Unfixable(%d)",
			st.UnfixableWontFix, st.UnfixableNotFixed, st.UnfixableUnstated, sum, st.Unfixable)
	}
}

// A package with no readable purl is counted and skipped rather than
// resolved from the raw id string.
func TestConvert_NoPurlIsCountedAndSkipped(t *testing.T) {
	d := buildDoc(t, "CVE-2013-3813",
		[]string{"SUSE Linux Enterprise Server 12 SP5"},
		map[string]string{
			// No purl at all -- the java-1_7_0-openjdk shape measured live.
			"java-1_7_0-openjdk-1.7.0.85-30.1": "",
			"curl-8.0.0-1.1":                   "pkg:rpm/suse/curl@8.0.0-1.1?upstream=curl-8.0.0-1.1.src.rpm",
		},
		[]string{
			"SUSE Linux Enterprise Server 12 SP5:java-1_7_0-openjdk-1.7.0.85-30.1",
			"SUSE Linux Enterprise Server 12 SP5:curl-8.0.0-1.1",
		}, nil, nil)
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES package")
	}
	if len(adv.Affected) != 1 || adv.Affected[0].Name != "curl" {
		t.Errorf("Affected = %+v, want only curl -- the no-purl entry must not be guessed at", adv.Affected)
	}
	if st.SkippedNoPurl != 1 {
		t.Errorf("SkippedNoPurl = %d, want 1", st.SkippedNoPurl)
	}
	if st.SkippedUnknownPackage != 1 {
		t.Errorf("SkippedUnknownPackage = %d, want 1 -- the product_status entry referencing the no-purl leaf", st.SkippedUnknownPackage)
	}
}

// D108: leapMirrorKey maps a folded SLE key to the openSUSE Leap key built
// from the same codestream, refusing any Leap release the feed does not
// publish (leapReleases) so no phantom key is ever emitted.
func TestLeapMirrorKey(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"SLES:15", "openSUSE Leap:15.0", true},     // SP0/GA
		{"SLES:15.SP6", "openSUSE Leap:15.6", true}, // the aging-out case
		{"SLES:16.0", "openSUSE Leap:16.0", true},   // dotted 16.x
		{"SLES:15.SP7", "", false},                  // SLE 15 SP7 exists; Leap 15.7 never did
		{"SLES:12.SP5", "", false},                  // no openSUSE Leap 12.x
		{"SLES:16.1", "openSUSE Leap:16.1", true},   // published since the 2026-10-21 census (D108 revisit)
		{"SLES:16.2", "", false},                    // not published as Leap 16.2 yet: the next revisit
		{"openSUSE Leap:15.6", "", false},           // already a Leap key
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := leapMirrorKey(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("leapMirrorKey(%q) = (%q,%v), want (%q,%v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

// D108 gap-fill: a document whose SP6 fix lives only under the SP6-LTSS name
// (folded to SLES:15.SP6) and carries NO native openSUSE Leap 15.6 entry --
// the aging-out shape this slice exists for -- is mirrored onto
// openSUSE Leap:15.6 so the installed-package finding does not vanish.
func TestConvert_MirrorsSLEOntoLeap_WhenNoNativeLeap(t *testing.T) {
	d := buildDoc(t, "CVE-2026-5773",
		[]string{"SUSE Linux Enterprise Server 15 SP6-LTSS"},
		map[string]string{
			"curl-8.14.1-150600.4.51.1": "pkg:rpm/suse/curl@8.14.1-150600.4.51.1?upstream=curl-8.14.1-150600.4.51.1.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP6-LTSS:curl-8.14.1-150600.4.51.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document whose only fix is an SP6-LTSS entry")
	}
	by := affectedByName(adv)
	// The LTSS fold onto SLES:15.SP6 is unchanged (D91).
	if _, found := by["SLES:15.SP6/curl"]; !found {
		t.Fatal("the LTSS-only fix did not fold onto SLES:15.SP6 (D91)")
	}
	// D108: mirrored onto openSUSE Leap:15.6, disclosing its origin.
	m, found := by["openSUSE Leap:15.6/curl"]
	if !found {
		t.Fatal("no mirrored openSUSE Leap:15.6 curl entry produced (D108)")
	}
	if m.CrossMappedFrom != "SLES:15.SP6" {
		t.Fatalf("CrossMappedFrom = %q, want SLES:15.SP6", m.CrossMappedFrom)
	}
	if len(m.Ranges) != 1 || len(m.Ranges[0].Events) != 2 ||
		m.Ranges[0].Events[1].Fixed != "8.14.1-150600.4.51.1" {
		t.Fatalf("mirrored entry lost the fixed version: %+v", m.Ranges)
	}
	if st.MirroredToLeap != 1 {
		t.Fatalf("MirroredToLeap = %d, want 1", st.MirroredToLeap)
	}
	if st.SkippedLeapNativeWins != 0 {
		t.Errorf("SkippedLeapNativeWins = %d, want 0 -- there is no native Leap entry to win", st.SkippedLeapNativeWins)
	}
}

// D108 gap-fill tie-break: when a document DOES carry a native openSUSE Leap
// 15.6 entry with Leap's OWN fix for the package, native wins and no mirror
// is emitted -- Leap's patch state is the truth for a Leap image, and the
// native entry is never mislabelled as cross-mapped. (A native entry with NO
// fix beside a fixed SLE twin is D128's case, held by
// TestConvert_NativeLeapNoFix_TakesTheSLEFix; before D128 this test used that
// shape.)
func TestConvert_DoesNotMirror_WhenNativeLeapPresent(t *testing.T) {
	d := buildDoc(t, "CVE-2026-9999",
		[]string{"SUSE Linux Enterprise Server 15 SP6-LTSS", "openSUSE Leap 15.6"},
		map[string]string{
			"curl-8.14.1-150600.4.51.1": "pkg:rpm/suse/curl@8.14.1-150600.4.51.1?upstream=curl-8.14.1-150600.4.51.1.src.rpm",
			"curl-8.14.1-150600.4.40.1": "pkg:rpm/suse/curl@8.14.1-150600.4.40.1?upstream=curl-8.14.1-150600.4.40.1.src.rpm",
		},
		[]string{
			"SUSE Linux Enterprise Server 15 SP6-LTSS:curl-8.14.1-150600.4.51.1",
			"openSUSE Leap 15.6:curl-8.14.1-150600.4.40.1", // native, Leap's own (older) fix
		},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	got, found := affectedByName(adv)["openSUSE Leap:15.6/curl"]
	if !found {
		t.Fatal("native openSUSE Leap:15.6 curl finding disappeared -- gap-fill must never hide one")
	}
	if got.CrossMappedFrom != "" {
		t.Fatalf("native entry must not be marked cross-mapped: %q", got.CrossMappedFrom)
	}
	if len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 2 || got.Ranges[0].Events[1].Fixed != "8.14.1-150600.4.40.1" {
		t.Fatalf("native fix replaced: %+v, want Leap's own 8.14.1-150600.4.40.1", got.Ranges)
	}
	if st.MirroredToLeap != 0 || st.SkippedLeapNativeWins != 1 {
		t.Fatalf("tie-break wrong: MirroredToLeap=%d SkippedLeapNativeWins=%d, want 0 and 1",
			st.MirroredToLeap, st.SkippedLeapNativeWins)
	}
}

// D125: a native openSUSE Leap known_not_affected entry is SUSE's own verdict
// on the package, and the D108 mirror must not overwrite it with an
// SLE-derived one. The shape is cve-2025-61144's as served 2026-10-21: SLE 15
// SP6 lists libtiff6 and libtiff5 as known_affected with no fix, openSUSE Leap
// 15.6 lists libtiff6 as known_not_affected and says nothing about libtiff5.
// Before D125 the mirror emitted an "affected at every version" Leap entry for
// libtiff6 over SUSE's explicit "not affected" -- a false positive on every
// Leap 15.6 image with libtiff6 installed (2026-10-20 external review, #6).
// The verdict is per package: libtiff5, which Leap does not mention, is still
// mirrored, so the gap-fill D108 exists for is not lost.
func TestConvert_DoesNotMirror_WhenNativeLeapNotAffected(t *testing.T) {
	// One row: a status id always names the BARE product (0 of 726,722
	// known_affected/known_not_affected ids across the 2026-10-19 archive
	// name a build, D126). A build id in this bucket, should SUSE ever
	// publish one, is named by its full product_id and meets no mirror
	// candidate -- and shows on the progress line, since a build leaf's
	// purl name never equals its product_id (BareNamedByProductID).
	for _, tt := range []struct {
		name        string
		notAffected string
	}{
		{"bare package id", "openSUSE Leap 15.6:libtiff6"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := buildDocWith(t, "CVE-2025-61144",
				[]string{"SUSE Linux Enterprise Server 15 SP6", "openSUSE Leap 15.6"},
				map[string]string{
					"libtiff6":                    "pkg:rpm/suse/libtiff6@?upstream=tiff.src.rpm",
					"libtiff5":                    "pkg:rpm/suse/libtiff5@?upstream=tiff.src.rpm",
					"libtiff6-4.5.0-150600.3.6.1": "pkg:rpm/suse/libtiff6@4.5.0-150600.3.6.1?upstream=tiff-4.5.0-150600.3.6.1.src.rpm",
				},
				nil,
				[]string{"SUSE Linux Enterprise Server 15 SP6:libtiff6", "SUSE Linux Enterprise Server 15 SP6:libtiff5"},
				[]string{tt.notAffected},
				nil)

			var st stats
			adv, ok := convert(d, &st)
			if !ok {
				t.Fatal("convert dropped the document")
			}
			by := affectedByName(adv)
			if _, found := by["SLES:15.SP6/libtiff6"]; !found {
				t.Fatal("the native SLES:15.SP6 libtiff6 entry is gone; D125 touches only the mirror")
			}
			if m, found := by["openSUSE Leap:15.6/libtiff6"]; found {
				t.Errorf("mirrored libtiff6 onto openSUSE Leap:15.6 over SUSE's known_not_affected: %+v", m)
			}
			if m, found := by["openSUSE Leap:15.6/libtiff5"]; !found || m.CrossMappedFrom != "SLES:15.SP6" {
				t.Errorf("libtiff5, which Leap does not mention, must still be mirrored (D108): found=%v %+v", found, m)
			}
			if st.MirroredToLeap != 1 || st.SkippedLeapNotAffected != 1 || st.SkippedLeapNativeWins != 0 {
				t.Errorf("counters: MirroredToLeap=%d SkippedLeapNotAffected=%d SkippedLeapNativeWins=%d, want 1, 1, 0",
					st.MirroredToLeap, st.SkippedLeapNotAffected, st.SkippedLeapNativeWins)
			}
		})
	}
}

// D125 declines only the "affected at every version" mirror. SUSE's generator
// writes the BARE package id into known_not_affected for "Already fixed" and
// "Released" as well as "Not affected" (the shipped build goes to recommended;
// cve-2024-0450: "openSUSE Leap 15.6:python311" known_not_affected beside
// "SUSE Linux Enterprise Server 15 SP6:python311-3.11.9-150600.1.7"
// recommended), so a Leap not-affected beside an SLE fixed@V is consistent
// with the mirror, not contradicted by it: a Leap build at or past V gets no
// finding either way, and the mirror is the only range that flags an older
// one. Measured 2026-10-21: 4,363 of 4,463 such overlaps in the archive are
// this fixed shape and are kept.
func TestConvert_MirrorsFixedSLE_DespiteLeapNotAffected(t *testing.T) {
	d := buildDocWith(t, "CVE-2024-0450",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "openSUSE Leap 15.6"},
		map[string]string{
			"python311":                   "pkg:rpm/suse/python311@?upstream=python311.src.rpm",
			"python311-3.11.9-150600.1.7": "pkg:rpm/suse/python311@3.11.9-150600.1.7?upstream=python311-3.11.9-150600.1.7.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP6:python311-3.11.9-150600.1.7"},
		nil,
		[]string{"openSUSE Leap 15.6:python311"},
		nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	m, found := affectedByName(adv)["openSUSE Leap:15.6/python311"]
	if !found || m.CrossMappedFrom != "SLES:15.SP6" {
		t.Fatalf("the fixed SLE entry must still mirror onto Leap: found=%v %+v", found, m)
	}
	if len(m.Ranges) != 1 || len(m.Ranges[0].Events) != 2 || m.Ranges[0].Events[1].Fixed != "3.11.9-150600.1.7" {
		t.Errorf("mirror lost the fixed version: %+v", m.Ranges)
	}
	if st.MirroredToLeap != 1 || st.SkippedLeapNotAffected != 0 {
		t.Errorf("counters: MirroredToLeap=%d SkippedLeapNotAffected=%d, want 1, 0",
			st.MirroredToLeap, st.SkippedLeapNotAffected)
	}
}

// The D125 counter reaches the progress line: a build that declines mirrors
// on SUSE's verdicts must say so, or a Leap floor drop in the weekly
// differential has no in-band explanation. The D108 and D125 slots are
// adjacent positional arguments, so the rendered PAIR is asserted with
// distinct values -- a single-slot substring stays green when one counter
// is passed twice.
func TestStatsString_ReportsLeapNotAffected(t *testing.T) {
	got := stats{SkippedLeapNativeWins: 2, SkippedLeapNotAffected: 3}.String()
	want := "2 not mirrored because a native Leap entry already covers the package (D108), " +
		"3 not mirrored because a native Leap known_not_affected entry already judges the package (D125)"
	if !strings.Contains(got, want) {
		t.Errorf("stats.String() = %q, want it to contain %q", got, want)
	}
}

// D125 does not widen: a known_not_affected entry for an SLE platform is
// still read by nothing (buildDoc always carries one), and one for a Leap
// release the document ALSO lists as known_affected changes nothing -- the
// native affected entry already wins (D108) and is kept as is.
func TestConvert_LeapNotAffected_DoesNotHideNativeAffected(t *testing.T) {
	d := buildDocWith(t, "CVE-2026-9998",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "openSUSE Leap 15.6"},
		map[string]string{"curl": "pkg:rpm/suse/curl@?upstream=curl.src.rpm"},
		nil,
		[]string{"SUSE Linux Enterprise Server 15 SP6:curl", "openSUSE Leap 15.6:curl"},
		[]string{"openSUSE Leap 15.6:curl"},
		nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	got, found := affectedByName(adv)["openSUSE Leap:15.6/curl"]
	if !found || got.CrossMappedFrom != "" {
		t.Fatalf("native openSUSE Leap:15.6 curl entry must survive untouched: found=%v %+v", found, got)
	}
	if st.MirroredToLeap != 0 || st.SkippedLeapNativeWins != 1 || st.SkippedLeapNotAffected != 0 {
		t.Errorf("counters: MirroredToLeap=%d SkippedLeapNativeWins=%d SkippedLeapNotAffected=%d, want 0, 1, 0",
			st.MirroredToLeap, st.SkippedLeapNativeWins, st.SkippedLeapNotAffected)
	}
}

// D126: a bare status id is named by its product_id, not by its purl. SUSE's
// generator cuts a bare product's purl FROM the product_id at the first
// hyphen-digit boundary, so "libwmf-0_2-7" carries pkg:rpm/suse/libwmf@0_2-7
// (cve-2006-3376, as served 2026-10-21) while its build leaf
// "libwmf-0_2-7-0.2.12-150000.4.4.1" carries the correct
// pkg:rpm/suse/libwmf-0_2-7@0.2.12-…. Keyed by the purl, the known_affected
// entry landed under "libwmf" -- a name no installed rpm has -- and the
// no_fix_planned remediation for the same id landed there too: a silent
// false negative on every image with libwmf-0_2-7 installed (39,215 entries
// in 2,794 documents, 31,494 of them the package's only entry; D8's class).
// The bucket is the signal: 0 of 726,722 status ids names a build, 0 of
// 4,396,450 recommended ids names a bare product.
func TestConvert_BareStatusIDIsNamedByProductID(t *testing.T) {
	d := buildDocWith(t, "CVE-2006-3376",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "SUSE Linux Enterprise Server 15 SP6-LTSS"},
		map[string]string{
			"libwmf-0_2-7":                     "pkg:rpm/suse/libwmf@0_2-7?upstream=libwmf-0_2-7.src.rpm",
			"libwmf-0_2-7-0.2.12-150000.4.4.1": "pkg:rpm/suse/libwmf-0_2-7@0.2.12-150000.4.4.1?upstream=libwmf-0.2.12-150000.4.4.1.src.rpm",
			// Correctly split by SUSE (no hyphen-digit segment): the rule
			// must leave it alone and the counter must not fire for it.
			"libtiff6": "pkg:rpm/suse/libtiff6@?upstream=tiff.src.rpm",
			// Mis-split, named only under the LTSS platform: the D91 buffer
			// carries the bare name through the fold too.
			"libsoup-2_4-1": "pkg:rpm/suse/libsoup@2_4-1?upstream=libsoup-2_4-1.src.rpm",
		},
		nil,
		[]string{
			"SUSE Linux Enterprise Server 15 SP6:libwmf-0_2-7",
			"SUSE Linux Enterprise Server 15 SP6:libtiff6",
			"SUSE Linux Enterprise Server 15 SP6-LTSS:libsoup-2_4-1",
		},
		nil,
		[]map[string]any{{
			"category":    "no_fix_planned",
			"product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:libwmf-0_2-7"},
		}})

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	for _, wrong := range []string{"SLES:15.SP6/libwmf", "SLES:15.SP6/libsoup"} {
		if _, found := by[wrong]; found {
			t.Errorf("entry keyed under the purl's name %q, which no installed rpm carries: %+v", wrong, adv.Affected)
		}
	}
	if _, found := by["SLES:15.SP6/libtiff6"]; !found {
		t.Errorf("the correctly split bare id lost its entry: %+v", adv.Affected)
	}
	if _, found := by["SLES:15.SP6/libsoup-2_4-1"]; !found {
		t.Errorf("the LTSS-only mis-split id did not fold to SLES:15.SP6/libsoup-2_4-1 (D91 x D126): %+v", adv.Affected)
	}
	got, found := by["SLES:15.SP6/libwmf-0_2-7"]
	if !found {
		t.Fatalf("no entry under the product_id libwmf-0_2-7: %+v", adv.Affected)
	}
	if len(got.Ranges) != 1 || got.Ranges[0].Events[0].Introduced != "0" || len(got.Ranges[0].Events) != 1 {
		t.Errorf("a bare known_affected is affected at every version: %+v", got.Ranges)
	}
	// The remediation id is the SAME bare id, so it must land on the same
	// key -- otherwise the won't-fix reason is lost with the name.
	if got.Ranges[0].FixState != advisory.FixStateWontFix {
		t.Errorf("FixState = %v, want won't-fix: the no_fix_planned remediation did not reach the renamed key", got.Ranges[0].FixState)
	}
	// Three renames, not four: libwmf's known_affected id, its remediation
	// id and libsoup's LTSS id differ from their purl names; libtiff6 does
	// not, so the counter means "renamed", never merely "bare".
	if st.BareNamedByProductID != 3 {
		t.Errorf("BareNamedByProductID = %d, want 3 (libwmf known_affected + remediation, libsoup LTSS; not libtiff6)", st.BareNamedByProductID)
	}
	if st.Affected != 3 {
		t.Errorf("Affected = %d, want 3: libwmf-0_2-7, libtiff6, libsoup-2_4-1", st.Affected)
	}
}

// D159 reverses D126's leaf requirement for a bare id with no leaf at all:
// the known_affected ghost is stored under its product_id on SLES and, as
// any SLE entry is, mirrored onto its Leap codestream (D108). The
// known_not_affected phantom resolves too, on Leap -- nothing is stored from
// that bucket, it only declines a mirror of the same package (D125) -- and
// the remediation id is the same leafless id, so its reason reaches the
// stored entry. TestD159_LeaflessBareIDIsJudgedAffectedNoFix drives the
// verdict; this row holds what the rest of convert does with the names.
func TestConvert_BareIDNamingNoLeafIsNamedByProductID(t *testing.T) {
	d := buildDocWith(t, "CVE-2006-3379",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "openSUSE Leap 15.6"},
		map[string]string{"curl": "pkg:rpm/suse/curl@?upstream=curl.src.rpm"},
		nil,
		[]string{"SUSE Linux Enterprise Server 15 SP6:curl", "SUSE Linux Enterprise Server 15 SP6:ghost-1_0-0"},
		[]string{"openSUSE Leap 15.6:phantom-2_0-0"},
		[]map[string]any{{
			"category":    "no_fix_planned",
			"product_ids": []string{"SUSE Linux Enterprise Server 15 SP6:ghost-1_0-0"},
		}})

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	got := map[string]advisory.FixState{}
	for _, a := range adv.Affected {
		got[a.Ecosystem+"/"+a.Name] = a.Ranges[0].FixState
	}
	want := map[string]advisory.FixState{
		"SLES:15.SP6/curl":               "",
		"openSUSE Leap:15.6/curl":        "",
		"SLES:15.SP6/ghost-1_0-0":        advisory.FixStateWontFix,
		"openSUSE Leap:15.6/ghost-1_0-0": advisory.FixStateWontFix,
	}
	if len(got) != len(want) {
		t.Errorf("entries = %v, want %v", got, want)
	}
	for k, v := range want {
		// Compared as words: a stored unknown is "" or the word (advisory.FixState.String).
		if fs, ok := got[k]; !ok || fs.String() != v.String() {
			t.Errorf("%s: present=%v fix state %q, want present with %q", k, ok, fs, v)
		}
	}
	// ghost's status id and its remediation id, and the phantom.
	if st.SkippedUnknownPackage != 0 || st.BareNamedWithoutLeaf != 3 || st.BareNamedByProductID != 0 {
		t.Errorf("SkippedUnknownPackage = %d, BareNamedWithoutLeaf = %d, BareNamedByProductID = %d, want 0, 3, 0",
			st.SkippedUnknownPackage, st.BareNamedWithoutLeaf, st.BareNamedByProductID)
	}
}

// What D126 does with a shape SUSE does not publish (0 of 726,722 status ids
// name a build): a versioned id in a bare bucket is named by its whole
// product_id, so it meets no mirror candidate and the D125 decline does not
// fire -- and it is counted, because a build leaf's purl name never equals
// its product_id. Pinned so the decision is held by a test, not by prose;
// this row replaced D125's "versioned package id" row, which asserted the
// opposite on a fixture shape the data turned out not to have.
func TestConvert_VersionedIDInBareBucket_IsNamedWhole(t *testing.T) {
	d := buildDocWith(t, "CVE-2025-61144",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "openSUSE Leap 15.6"},
		map[string]string{
			"libtiff6":                    "pkg:rpm/suse/libtiff6@?upstream=tiff.src.rpm",
			"libtiff6-4.5.0-150600.3.6.1": "pkg:rpm/suse/libtiff6@4.5.0-150600.3.6.1?upstream=tiff-4.5.0-150600.3.6.1.src.rpm",
		},
		nil,
		[]string{"SUSE Linux Enterprise Server 15 SP6:libtiff6"},
		[]string{"openSUSE Leap 15.6:libtiff6-4.5.0-150600.3.6.1"},
		nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	m, found := affectedByName(adv)["openSUSE Leap:15.6/libtiff6"]
	if !found || m.CrossMappedFrom != "SLES:15.SP6" {
		t.Errorf("a build-shaped not-affected id names no bare product, so the mirror proceeds: found=%v %+v", found, m)
	}
	if st.SkippedLeapNotAffected != 0 || st.MirroredToLeap != 1 || st.BareNamedByProductID != 1 {
		t.Errorf("counters: SkippedLeapNotAffected=%d MirroredToLeap=%d BareNamedByProductID=%d, want 0, 1, 1",
			st.SkippedLeapNotAffected, st.MirroredToLeap, st.BareNamedByProductID)
	}
}

// D126 x D125: the known_not_affected loop names the bare id the same way,
// or a Leap verdict for a mis-split package never meets its mirror
// candidate (both were "libwmf" before D126 only by coincidence; the
// candidate built from a recommended sibling is "libwmf-0_2-7").
func TestConvert_LeapNotAffected_MisSplitStillDeclines(t *testing.T) {
	d := buildDocWith(t, "CVE-2006-3377",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "openSUSE Leap 15.6"},
		map[string]string{
			"libwmf-0_2-7": "pkg:rpm/suse/libwmf@0_2-7?upstream=libwmf-0_2-7.src.rpm",
		},
		nil,
		[]string{"SUSE Linux Enterprise Server 15 SP6:libwmf-0_2-7"},
		[]string{"openSUSE Leap 15.6:libwmf-0_2-7"},
		nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	for name, a := range affectedByName(adv) {
		if strings.HasPrefix(name, "openSUSE Leap:15.6/") {
			t.Errorf("mirrored %s over Leap's known_not_affected: %+v", name, a)
		}
	}
	if st.SkippedLeapNotAffected != 1 || st.MirroredToLeap != 0 {
		t.Errorf("counters: SkippedLeapNotAffected=%d MirroredToLeap=%d, want 1, 0", st.SkippedLeapNotAffected, st.MirroredToLeap)
	}
}

// A recommended id is a shipped build and keeps the purl split: its name
// is the purl's (correct for builds) and its version is the fix. The bare
// rule must not reach it, or a fix would be keyed "libwmf-0_2-7-0.2.12-…".
func TestConvert_RecommendedKeepsPurlSplit(t *testing.T) {
	d := buildDoc(t, "CVE-2006-3378",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{
			"libwmf-0_2-7-0.2.12-150000.4.4.1": "pkg:rpm/suse/libwmf-0_2-7@0.2.12-150000.4.4.1?upstream=libwmf-0.2.12-150000.4.4.1.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP6:libwmf-0_2-7-0.2.12-150000.4.4.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	got, found := affectedByName(adv)["SLES:15.SP6/libwmf-0_2-7"]
	if !found || len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 2 || got.Ranges[0].Events[1].Fixed != "0.2.12-150000.4.4.1" {
		t.Fatalf("recommended build not stored as libwmf-0_2-7 fixed at 0.2.12-150000.4.4.1: found=%v %+v", found, adv.Affected)
	}
	if st.BareNamedByProductID != 0 {
		t.Errorf("BareNamedByProductID = %d, want 0: a recommended id is not bare", st.BareNamedByProductID)
	}
}

// The D126 counter reaches the progress line, asserted as a pair with its
// neighbour so a doubled argument cannot pass.
func TestStatsString_ReportsBareNamedByProductID(t *testing.T) {
	got := stats{SkippedLeapNotAffected: 3, LeapNoFixReplacedBySLEFix: 5, LeapNoFixReplacedWithReason: 2, BareNamedByProductID: 4}.String()
	want := "3 not mirrored because a native Leap known_not_affected entry already judges the package (D125), " +
		"5 native Leap no-fix entries given their SLE twin's fix (D128, 2 of them with a stated fix-state reason dropped); " +
		"4 bare entries named by their product id where the purl's name differed (D126)"
	if !strings.Contains(got, want) {
		t.Errorf("stats.String() = %q, want it to contain %q", got, want)
	}
}

// D128: native-wins yields when the native Leap entry is a bare known_affected
// (no fix) and its same-codestream SLE twin is fixed at V. The Leap key then
// carries SLE's [0, V) fixed range, disclosed as CrossMappedFrom, instead of
// the native "affected at every version": an image at or past V is clean (it
// was a false positive -- cve-2026-18374's glibc on Leap 16.1, whose repo
// ships the very build SLE calls fixed), an older one is affected with the
// fix version named instead of no fix at all. The native entry is not
// duplicated: one entry per package on the Leap key, the SLE ranges in it.
func TestConvert_NativeLeapNoFix_TakesTheSLEFix(t *testing.T) {
	d := buildDoc(t, "CVE-2026-18374",
		[]string{"SUSE Linux Enterprise Server 16.1", "openSUSE Leap 16.1"},
		map[string]string{
			"glibc":                       "pkg:rpm/suse/glibc@?upstream=glibc.src.rpm",
			"glibc-2.40-160100.3.1":       "pkg:rpm/suse/glibc@2.40-160100.3.1?upstream=glibc-2.40-160100.3.1.src.rpm",
			"glibc-devel-2.40-160100.3.1": "pkg:rpm/suse/glibc-devel@2.40-160100.3.1?upstream=glibc-2.40-160100.3.1.src.rpm",
		},
		[]string{
			"SUSE Linux Enterprise Server 16.1:glibc-2.40-160100.3.1",
			"SUSE Linux Enterprise Server 16.1:glibc-devel-2.40-160100.3.1",
		},
		[]string{"openSUSE Leap 16.1:glibc"}, // native, bare, no fix
		nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	got, found := by["openSUSE Leap:16.1/glibc"]
	if !found {
		t.Fatal("no openSUSE Leap:16.1 glibc entry at all")
	}
	if n := countByName(adv, "openSUSE Leap:16.1", "glibc"); n != 1 {
		t.Fatalf("%d openSUSE Leap:16.1/glibc entries, want exactly one", n)
	}
	if len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 2 || got.Ranges[0].Events[1].Fixed != "2.40-160100.3.1" {
		t.Errorf("Leap glibc ranges = %+v, want SLE's single [0, 2.40-160100.3.1) fixed range and no unfixed one", got.Ranges)
	}
	if got.CrossMappedFrom != "SLES:16.1" {
		t.Errorf("CrossMappedFrom = %q, want SLES:16.1: the fix version is SLE's build and must say so", got.CrossMappedFrom)
	}
	// The sibling with no native entry mirrors as before (D108).
	if m, found := by["openSUSE Leap:16.1/glibc-devel"]; !found || m.CrossMappedFrom != "SLES:16.1" {
		t.Errorf("glibc-devel mirror = found=%v %+v, want the plain D108 mirror", found, m)
	}
	if st.LeapNoFixReplacedBySLEFix != 1 || st.SkippedLeapNativeWins != 0 {
		t.Errorf("counters: LeapNoFixReplacedBySLEFix=%d SkippedLeapNativeWins=%d, want 1, 0", st.LeapNoFixReplacedBySLEFix, st.SkippedLeapNativeWins)
	}
	// The no-fix range it replaced is no longer counted as one -- in the
	// total AND in the D52 split fixStateFor bumped when the range was built,
	// or the progress line's split exceeds its total (D128's review: on the
	// 2026-10-19 archive every one of the 168 D128 documents did).
	if st.Unfixable != 0 || st.UnfixableUnstated != 0 {
		t.Errorf("Unfixable = %d, UnfixableUnstated = %d, want 0 and 0: the replaced no-fix range must not be counted anywhere", st.Unfixable, st.UnfixableUnstated)
	}
	if sum := st.UnfixableWontFix + st.UnfixableNotFixed + st.UnfixableUnstated; sum != st.Unfixable {
		t.Errorf("D52 split %d != Unfixable %d", sum, st.Unfixable)
	}
}

// D128 reaches only that shape. Both no-fix: native stays, nothing is
// fabricated (2,298 of Leap 16.1's 2,323 native-wins). Both fixed: native
// wins as D108 says (TestConvert_DoesNotMirror_WhenNativeLeapPresent holds
// the fixed-native case; this holds the no-fix-both case).
func TestConvert_NativeLeapNoFix_StaysWhenSLEHasNoFixEither(t *testing.T) {
	d := buildDoc(t, "CVE-2026-72018",
		[]string{"SUSE Linux Enterprise Server 16.1", "openSUSE Leap 16.1"},
		map[string]string{"kernel-source": "pkg:rpm/suse/kernel-source@?upstream=kernel-source.src.rpm"},
		nil,
		[]string{"SUSE Linux Enterprise Server 16.1:kernel-source", "openSUSE Leap 16.1:kernel-source"},
		nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	got, found := affectedByName(adv)["openSUSE Leap:16.1/kernel-source"]
	if !found || got.CrossMappedFrom != "" || len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 1 {
		t.Errorf("native no-fix entry changed although SLE has no fix either: found=%v %+v", found, got)
	}
	if st.LeapNoFixReplacedBySLEFix != 0 || st.SkippedLeapNativeWins != 1 {
		t.Errorf("counters: LeapNoFixReplacedBySLEFix=%d SkippedLeapNativeWins=%d, want 0, 1", st.LeapNoFixReplacedBySLEFix, st.SkippedLeapNativeWins)
	}
}

// D128's edges, each the shape a comment promises to handle. A native Leap
// entry that is both bare-affected and fixed (Leap's own recommended build
// beside a bare known_affected -- not sized separately by the census) has a
// fix of its own and stays native, ranges and all. An SLE twin that is both
// fixed and bare-affected (all 10 of Leap 16.0's cases, 12 of 16.1's 25) lends
// only its fixed range: crossing all of them would bring the "affected at
// every version" range back under a CrossMappedFrom label. A native no-fix
// entry that carries a stated reason (no_fix_planned -> won't fix) is still
// replaced -- the installed build's state is what the verdict is about -- but
// the dropped reason is counted, because it took the --fail-on-unfixable
// gate with it (0 of 704 on the 2026-10-19 archive; latent, not silent).
func TestConvert_NativeLeapNoFix_Edges(t *testing.T) {
	t.Run("native with a stated reason is replaced and the drop counted", func(t *testing.T) {
		d := buildDoc(t, "CVE-2026-18377",
			[]string{"SUSE Linux Enterprise Server 16.1", "openSUSE Leap 16.1"},
			map[string]string{
				"glibc":                 "pkg:rpm/suse/glibc@?upstream=glibc.src.rpm",
				"glibc-2.40-160100.3.1": "pkg:rpm/suse/glibc@2.40-160100.3.1?upstream=glibc-2.40-160100.3.1.src.rpm",
			},
			[]string{"SUSE Linux Enterprise Server 16.1:glibc-2.40-160100.3.1"},
			[]string{"openSUSE Leap 16.1:glibc"},
			[]map[string]any{{"category": "no_fix_planned", "product_ids": []string{"openSUSE Leap 16.1:glibc"}}})
		var st stats
		adv, ok := convert(d, &st)
		if !ok {
			t.Fatal("convert dropped the document")
		}
		got := affectedByName(adv)["openSUSE Leap:16.1/glibc"]
		if got.CrossMappedFrom != "SLES:16.1" || len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 2 {
			t.Errorf("Leap glibc = %+v, want SLE's fixed range despite the won't-fix reason", got)
		}
		if st.LeapNoFixReplacedBySLEFix != 1 || st.LeapNoFixReplacedWithReason != 1 {
			t.Errorf("counters: LeapNoFixReplacedBySLEFix=%d LeapNoFixReplacedWithReason=%d, want 1, 1", st.LeapNoFixReplacedBySLEFix, st.LeapNoFixReplacedWithReason)
		}
		// The won't-fix count fixStateFor made for the dropped range is undone.
		if st.Unfixable != 0 || st.UnfixableWontFix != 0 {
			t.Errorf("Unfixable = %d, UnfixableWontFix = %d, want 0 and 0", st.Unfixable, st.UnfixableWontFix)
		}
	})
	t.Run("native with a fix of its own stays", func(t *testing.T) {
		d := buildDoc(t, "CVE-2026-18375",
			[]string{"SUSE Linux Enterprise Server 16.1", "openSUSE Leap 16.1"},
			map[string]string{
				"glibc":                 "pkg:rpm/suse/glibc@?upstream=glibc.src.rpm",
				"glibc-2.40-160100.3.1": "pkg:rpm/suse/glibc@2.40-160100.3.1?upstream=glibc-2.40-160100.3.1.src.rpm",
				"glibc-2.40-160100.2.1": "pkg:rpm/suse/glibc@2.40-160100.2.1?upstream=glibc-2.40-160100.2.1.src.rpm",
			},
			[]string{"SUSE Linux Enterprise Server 16.1:glibc-2.40-160100.3.1", "openSUSE Leap 16.1:glibc-2.40-160100.2.1"},
			[]string{"openSUSE Leap 16.1:glibc"},
			nil)
		var st stats
		adv, ok := convert(d, &st)
		if !ok {
			t.Fatal("convert dropped the document")
		}
		got := affectedByName(adv)["openSUSE Leap:16.1/glibc"]
		if got.CrossMappedFrom != "" || len(got.Ranges) != 2 {
			t.Errorf("native entry with its own fix was rewritten: %+v", got)
		}
		if st.LeapNoFixReplacedBySLEFix != 0 || st.SkippedLeapNativeWins != 1 {
			t.Errorf("counters: LeapNoFixReplacedBySLEFix=%d SkippedLeapNativeWins=%d, want 0, 1", st.LeapNoFixReplacedBySLEFix, st.SkippedLeapNativeWins)
		}
	})
	t.Run("only the SLE twin's fixed range crosses", func(t *testing.T) {
		d := buildDoc(t, "CVE-2026-18376",
			[]string{"SUSE Linux Enterprise Server 16.1", "openSUSE Leap 16.1"},
			map[string]string{
				"glibc":                 "pkg:rpm/suse/glibc@?upstream=glibc.src.rpm",
				"glibc-2.40-160100.3.1": "pkg:rpm/suse/glibc@2.40-160100.3.1?upstream=glibc-2.40-160100.3.1.src.rpm",
			},
			[]string{"SUSE Linux Enterprise Server 16.1:glibc-2.40-160100.3.1"},
			[]string{"SUSE Linux Enterprise Server 16.1:glibc", "openSUSE Leap 16.1:glibc"}, // SLE both fixed and unfixed
			nil)
		var st stats
		adv, ok := convert(d, &st)
		if !ok {
			t.Fatal("convert dropped the document")
		}
		got := affectedByName(adv)["openSUSE Leap:16.1/glibc"]
		if got.CrossMappedFrom != "SLES:16.1" || len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 2 {
			t.Errorf("Leap glibc = %+v, want exactly SLE's one fixed range, never its unfixed one", got)
		}
	})
}

// countByName counts the entries for one package on one key; affectedByName
// keeps only the last, so a duplicate would hide behind it.
func countByName(adv advisory.Advisory, eco, name string) int {
	n := 0
	for _, a := range adv.Affected {
		if a.Ecosystem == eco && a.Name == name {
			n++
		}
	}
	return n
}

// D108 allowlist revisit, 2026-10-21: the feed publishes openSUSE Leap 16.1
// (3,165 documents, native entries known_affected/known_not_affected only --
// a release still being built), so SLES:16.1 fixes mirror onto it on the
// shared 160100 codestream, the same gap-fill 16.0 gets. Through convert, so
// the allowlist is held where it is consulted, not only in leapMirrorKey.
func TestConvert_MirrorsSLE161OntoLeap161(t *testing.T) {
	d := buildDoc(t, "CVE-2026-7168",
		[]string{"SUSE Linux Enterprise Server 16.1"},
		map[string]string{
			"curl-8.14.1-160100.3.3.1": "pkg:rpm/suse/curl@8.14.1-160100.3.3.1?upstream=curl-8.14.1-160100.3.3.1.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 16.1:curl-8.14.1-160100.3.3.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES 16.1 package")
	}
	m, found := affectedByName(adv)["openSUSE Leap:16.1/curl"]
	if !found || m.CrossMappedFrom != "SLES:16.1" {
		t.Fatalf("no mirror onto openSUSE Leap:16.1 (found=%v %+v): the allowlist still refuses 16.1", found, m)
	}
	if len(m.Ranges) != 1 || len(m.Ranges[0].Events) != 2 || m.Ranges[0].Events[1].Fixed != "8.14.1-160100.3.3.1" {
		t.Errorf("mirror lost the fixed version: %+v", m.Ranges)
	}
	if st.MirroredToLeap != 1 {
		t.Errorf("MirroredToLeap = %d, want 1", st.MirroredToLeap)
	}
}

// D108 allowlist: SLE 15 SP7 has no corresponding openSUSE Leap 15.7 (Leap
// jumped to 16), so the mirror must never fabricate a phantom Leap:15.7 key.
func TestConvert_DoesNotMirror_SP7_NoLeap157(t *testing.T) {
	d := buildDoc(t, "CVE-2026-8888",
		[]string{"SUSE Linux Enterprise Server 15 SP7"},
		map[string]string{
			"curl-8.14.1-150700.7.23.1": "pkg:rpm/suse/curl@8.14.1-150700.7.23.1?upstream=curl-8.14.1-150700.7.23.1.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP7:curl-8.14.1-150700.7.23.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped a document naming an SLES package")
	}
	if _, found := affectedByName(adv)["openSUSE Leap:15.7/curl"]; found {
		t.Fatal("mirrored onto a phantom openSUSE Leap:15.7 key")
	}
	if st.MirroredToLeap != 0 {
		t.Fatalf("MirroredToLeap = %d, want 0", st.MirroredToLeap)
	}
}

// D131: a recommended id whose leaf purl carries the whole build as the NAME
// with an empty version -- SUSE's generator failed to split it -- is a build
// all the same, and the product_id it came from is "name-ver-rel" by rpm's
// own rule. The entry is stored under the rpm name, fixed at ver-rel, not
// under a name no installed rpm has with no fix at all. The measured case
// (the whole 2026-10-19 archive, folding keys only): 16,736 ids, every one
// the Confidential Computing Technical Preview module's kernel-coco family
// on SLES:15.SP6, 16,568 of them the only entry their CVE carries for the
// package -- a silent miss of 2,071 CVEs on a host running kernel-coco.
func TestConvert_RecommendedNEVRNameIsSplit(t *testing.T) {
	const plat = "SUSE Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6"
	d := buildDoc(t, "CVE-2024-50102",
		[]string{plat},
		map[string]string{
			"kernel-coco-6.4.0-15061.9.coco15sp6.1": "pkg:rpm/suse/kernel-coco-6.4.0-15061.9.coco15sp6.1@",
		},
		[]string{plat + ":kernel-coco-6.4.0-15061.9.coco15sp6.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	got, found := by["SLES:15.SP6/kernel-coco"]
	if !found || len(got.Ranges) != 1 || len(got.Ranges[0].Events) != 2 || got.Ranges[0].Events[1].Fixed != "6.4.0-15061.9.coco15sp6.1" {
		t.Fatalf("not stored as kernel-coco fixed at 6.4.0-15061.9.coco15sp6.1: found=%v %+v", found, adv.Affected)
	}
	if _, junk := by["SLES:15.SP6/kernel-coco-6.4.0-15061.9.coco15sp6.1"]; junk {
		t.Errorf("the NEVR-named entry is still stored beside the split one: %+v", adv.Affected)
	}
	if st.RecommendedNamedByNEVRSplit != 1 || st.Unfixable != 0 || st.Affected != 1 {
		t.Errorf("counters: RecommendedNamedByNEVRSplit=%d Unfixable=%d Affected=%d, want 1, 0, 1",
			st.RecommendedNamedByNEVRSplit, st.Unfixable, st.Affected)
	}
}

// The split is for product_ids that READ as a build. One with no ver-rel tail
// at all, or whose would-be release carries no digit (the typelib-1_0-Vte
// shape D126 measured among bare names), keeps the behaviour it had: stored
// as the purl spelt it, with no version to compare against -- unfixed, not
// dropped, exactly as before D131. Neither shape appears among the 16,736
// measured ids; the guard is what keeps a future one from being keyed under
// a name cut at the wrong hyphen.
func TestConvert_RecommendedEmptyVersionNotABuildStaysAsBefore(t *testing.T) {
	const plat = "SUSE Linux Enterprise Server 15 SP6"
	d := buildDoc(t, "CVE-2025-1002",
		[]string{plat},
		map[string]string{
			"onedash-only":                  "pkg:rpm/suse/onedash-only@",
			"typelib-1_0-Vte":               "pkg:rpm/suse/typelib-1_0-Vte@",
			"cdparanoia-IIIalpha9.8-691.22": "pkg:rpm/suse/cdparanoia-IIIalpha9.8-691.22@",
		},
		[]string{plat + ":onedash-only", plat + ":typelib-1_0-Vte", plat + ":cdparanoia-IIIalpha9.8-691.22"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	for _, name := range []string{"SLES:15.SP6/onedash-only", "SLES:15.SP6/typelib-1_0-Vte", "SLES:15.SP6/cdparanoia-IIIalpha9.8-691.22"} {
		a, found := by[name]
		if !found {
			t.Errorf("%s missing: %+v", name, adv.Affected)
			continue
		}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					t.Errorf("%s has a fixed event %q, want none: the id does not read as a build", name, e.Fixed)
				}
			}
		}
	}
	for _, cut := range []string{"SLES:15.SP6/typelib", "SLES:15.SP6/cdparanoia"} {
		if _, split := by[cut]; split {
			t.Errorf("%s: a non-build id was cut at a hyphen: %+v", cut, adv.Affected)
		}
	}
	if st.RecommendedNamedByNEVRSplit != 0 || st.RecommendedEmptyVersionKept != 3 || st.Unfixable != 3 {
		t.Errorf("counters: RecommendedNamedByNEVRSplit=%d RecommendedEmptyVersionKept=%d Unfixable=%d, want 0, 3, 3",
			st.RecommendedNamedByNEVRSplit, st.RecommendedEmptyVersionKept, st.Unfixable)
	}
}

// The purl's name must be the product_id verbatim. A build-shaped product_id
// whose empty-version purl names something ELSE is a shape the generator has
// not produced; it is kept as the purl spelt it (unfixed under "kernel"),
// counted, and never split -- the split would trust a product_id the purl
// disagrees with.
func TestConvert_RecommendedEmptyVersionPurlNameDiffers_IsKept(t *testing.T) {
	const plat = "SUSE Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6"
	d := buildDoc(t, "CVE-2025-1003",
		[]string{plat},
		map[string]string{"kernel-coco-6.4.0-15061.9.coco15sp6.1": "pkg:rpm/suse/kernel@"},
		[]string{plat + ":kernel-coco-6.4.0-15061.9.coco15sp6.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	if _, split := by["SLES:15.SP6/kernel-coco"]; split {
		t.Errorf("split despite the purl naming kernel, not the product_id: %+v", adv.Affected)
	}
	a, found := by["SLES:15.SP6/kernel"]
	if !found || len(a.Ranges) != 1 || len(a.Ranges[0].Events) != 1 {
		t.Fatalf("not kept as the purl spelt it (kernel, unfixed): found=%v %+v", found, adv.Affected)
	}
	if st.RecommendedNamedByNEVRSplit != 0 || st.RecommendedEmptyVersionKept != 1 {
		t.Errorf("counters: RecommendedNamedByNEVRSplit=%d RecommendedEmptyVersionKept=%d, want 0, 1",
			st.RecommendedNamedByNEVRSplit, st.RecommendedEmptyVersionKept)
	}
}

// A well-formed recommended build and a bare known_affected are untouched by
// D131: the first keeps its purl split, the second D126's product_id name,
// and neither counter moves. Pinned beside the rule because both paths run
// through the same function.
func TestConvert_D131LeavesWellFormedAndBareAlone(t *testing.T) {
	const plat = "SUSE Linux Enterprise Server 15 SP6"
	d := buildDoc(t, "CVE-2025-1004",
		[]string{plat},
		map[string]string{
			"libwmf-0_2-7-0.2.12-150000.4.4.1": "pkg:rpm/suse/libwmf-0_2-7@0.2.12-150000.4.4.1",
			"libglib-2_0-0":                    "pkg:rpm/suse/libglib@2_0-0",
		},
		[]string{plat + ":libwmf-0_2-7-0.2.12-150000.4.4.1"},
		[]string{plat + ":libglib-2_0-0"}, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	if a, found := by["SLES:15.SP6/libwmf-0_2-7"]; !found || a.Ranges[0].Events[1].Fixed != "0.2.12-150000.4.4.1" {
		t.Errorf("well-formed build changed: found=%v %+v", found, adv.Affected)
	}
	if a, found := by["SLES:15.SP6/libglib-2_0-0"]; !found || len(a.Ranges[0].Events) != 1 {
		t.Errorf("bare known_affected changed: found=%v %+v", found, adv.Affected)
	}
	if st.RecommendedNamedByNEVRSplit != 0 || st.RecommendedEmptyVersionKept != 0 || st.BareNamedByProductID != 1 {
		t.Errorf("counters: RecommendedNamedByNEVRSplit=%d RecommendedEmptyVersionKept=%d BareNamedByProductID=%d, want 0, 0, 1",
			st.RecommendedNamedByNEVRSplit, st.RecommendedEmptyVersionKept, st.BareNamedByProductID)
	}
}

// A split build's range never crosses to openSUSE Leap (D108): its release
// numbering is the module's own, not the codestream's Leap shares, so a Leap
// build compared against it would read as fixed by a number from another
// lineage. An SLE entry whose only fix is such a build is not mirrored at
// all, and counted.
func TestConvert_SplitBuildIsNotMirroredOntoLeap(t *testing.T) {
	const plat = "SUSE Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6"
	d := buildDoc(t, "CVE-2024-50102",
		[]string{plat},
		map[string]string{"kernel-coco-6.4.0-15061.9.coco15sp6.1": "pkg:rpm/suse/kernel-coco-6.4.0-15061.9.coco15sp6.1@"},
		[]string{plat + ":kernel-coco-6.4.0-15061.9.coco15sp6.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	if _, mirrored := by["openSUSE Leap:15.6/kernel-coco"]; mirrored {
		t.Errorf("split build mirrored onto Leap 15.6: %+v", adv.Affected)
	}
	if _, kept := by["SLES:15.SP6/kernel-coco"]; !kept {
		t.Errorf("SLE entry itself missing: %+v", adv.Affected)
	}
	if st.SkippedLeapMirrorSplitBuild != 1 || st.MirroredToLeap != 0 {
		t.Errorf("counters: SkippedLeapMirrorSplitBuild=%d MirroredToLeap=%d, want 1, 0", st.SkippedLeapMirrorSplitBuild, st.MirroredToLeap)
	}
}

// An SLE entry carrying BOTH a codestream fix and a split build (the qemu
// shape: Basesystem's 8.2.7-150600.3.20.1 beside the Confidential Computing
// module's 8.2.7-15061.6.coco15sp6.1) mirrors the codestream range alone.
// On the SLE key both stay: the module's own build on the release that
// ships it.
func TestConvert_MixedEntryMirrorsOnlyTheCodestreamFix(t *testing.T) {
	const base = "SUSE Linux Enterprise Module for Basesystem 15 SP6"
	const coco = "SUSE Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6"
	d := buildDoc(t, "CVE-2024-7730",
		[]string{base, coco},
		map[string]string{
			"qemu-8.2.7-150600.3.20.1":       "pkg:rpm/suse/qemu@8.2.7-150600.3.20.1",
			"qemu-8.2.7-15061.6.coco15sp6.1": "pkg:rpm/suse/qemu-8.2.7-15061.6.coco15sp6.1@",
		},
		[]string{base + ":qemu-8.2.7-150600.3.20.1", coco + ":qemu-8.2.7-15061.6.coco15sp6.1"},
		nil, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	by := affectedByName(adv)
	sle := by["SLES:15.SP6/qemu"]
	if len(sle.Ranges) != 2 {
		t.Fatalf("SLE qemu has %d ranges, want 2 (codestream and split build): %+v", len(sle.Ranges), sle.Ranges)
	}
	leap, found := by["openSUSE Leap:15.6/qemu"]
	if !found || len(leap.Ranges) != 1 || leap.Ranges[0].Events[1].Fixed != "8.2.7-150600.3.20.1" {
		t.Fatalf("Leap mirror = found=%v %+v, want exactly the codestream range fixed at 8.2.7-150600.3.20.1", found, leap.Ranges)
	}
	if st.MirroredToLeap != 1 || st.SkippedLeapMirrorSplitBuild != 0 || st.RecommendedNamedByNEVRSplit != 1 {
		t.Errorf("counters: MirroredToLeap=%d SkippedLeapMirrorSplitBuild=%d RecommendedNamedByNEVRSplit=%d, want 1, 0, 1",
			st.MirroredToLeap, st.SkippedLeapMirrorSplitBuild, st.RecommendedNamedByNEVRSplit)
	}
}

// D128 yields to the same rule: a native Leap no-fix entry whose SLE twin's
// ONLY fix is a split build keeps its no-fix range -- the twin has no
// codestream fix to lend. 0 such pairs on the 2026-10-19 archive; pinned so
// the first one is judged on Leap's own numbering rather than the module's.
func TestConvert_NativeLeapNoFix_DoesNotTakeASplitBuildsFix(t *testing.T) {
	const coco = "SUSE Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6"
	d := buildDoc(t, "CVE-2024-50102",
		[]string{coco, "openSUSE Leap 15.6"},
		map[string]string{
			"kernel-coco-6.4.0-15061.9.coco15sp6.1": "pkg:rpm/suse/kernel-coco-6.4.0-15061.9.coco15sp6.1@",
			"kernel-coco":                           "pkg:rpm/suse/kernel-coco@",
		},
		[]string{coco + ":kernel-coco-6.4.0-15061.9.coco15sp6.1"},
		[]string{"openSUSE Leap 15.6:kernel-coco"}, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	leap := affectedByName(adv)["openSUSE Leap:15.6/kernel-coco"]
	if len(leap.Ranges) != 1 || len(leap.Ranges[0].Events) != 1 || leap.CrossMappedFrom != "" {
		t.Fatalf("native Leap entry = %+v, want its own no-fix range, nothing cross-mapped", leap)
	}
	// Native-wins is the reason the entry was not mirrored; the split-build
	// counter is the no-native path's alone, so the Leap counters still
	// partition the mirrorable entries (the first draft counted this entry
	// under both -- D131's review).
	if st.LeapNoFixReplacedBySLEFix != 0 || st.SkippedLeapMirrorSplitBuild != 0 || st.SkippedLeapNativeWins != 1 {
		t.Errorf("counters: LeapNoFixReplacedBySLEFix=%d SkippedLeapMirrorSplitBuild=%d SkippedLeapNativeWins=%d, want 0, 0, 1",
			st.LeapNoFixReplacedBySLEFix, st.SkippedLeapMirrorSplitBuild, st.SkippedLeapNativeWins)
	}
}

// D128 lending from a MIXED twin: the SLE qemu carries Basesystem's
// codestream fix beside the module's split build, and Leap lists qemu as a
// bare known_affected. The Leap entry takes the codestream range alone --
// the one assignment that keeps a split build's range off a Leap key on
// this path, held by no other test (D131's review: reverting it to the
// pre-D131 line left the suite green).
func TestConvert_NativeLeapNoFix_TakesOnlyTheCodestreamFixOfAMixedTwin(t *testing.T) {
	const base = "SUSE Linux Enterprise Module for Basesystem 15 SP6"
	const coco = "SUSE Linux Enterprise Module for Confidential Computing Technical Preview 15 SP6"
	d := buildDoc(t, "CVE-2024-7730",
		[]string{base, coco, "openSUSE Leap 15.6"},
		map[string]string{
			"qemu-8.2.7-150600.3.20.1":       "pkg:rpm/suse/qemu@8.2.7-150600.3.20.1",
			"qemu-8.2.7-15061.6.coco15sp6.1": "pkg:rpm/suse/qemu-8.2.7-15061.6.coco15sp6.1@",
			"qemu":                           "pkg:rpm/suse/qemu@",
		},
		[]string{base + ":qemu-8.2.7-150600.3.20.1", coco + ":qemu-8.2.7-15061.6.coco15sp6.1"},
		[]string{"openSUSE Leap 15.6:qemu"}, nil)

	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	leap := affectedByName(adv)["openSUSE Leap:15.6/qemu"]
	if leap.CrossMappedFrom != "SLES:15.SP6" || len(leap.Ranges) != 1 ||
		len(leap.Ranges[0].Events) != 2 || leap.Ranges[0].Events[1].Fixed != "8.2.7-150600.3.20.1" {
		t.Fatalf("Leap qemu = %+v, want exactly the codestream range fixed at 8.2.7-150600.3.20.1, cross-mapped from SLES:15.SP6", leap)
	}
	if st.LeapNoFixReplacedBySLEFix != 1 || st.SkippedLeapMirrorSplitBuild != 0 {
		t.Errorf("counters: LeapNoFixReplacedBySLEFix=%d SkippedLeapMirrorSplitBuild=%d, want 1, 0",
			st.LeapNoFixReplacedBySLEFix, st.SkippedLeapMirrorSplitBuild)
	}
}

// The D131 counter reaches the progress line, as a pair with its D126
// neighbour so a doubled argument cannot pass.
func TestStatsString_ReportsRecommendedNamedByNEVRSplit(t *testing.T) {
	got := stats{BareNamedByProductID: 4, RecommendedNamedByNEVRSplit: 7, RecommendedEmptyVersionKept: 2, SkippedLeapMirrorSplitBuild: 5}.String()
	want := "4 bare entries named by their product id where the purl's name differed (D126), " +
		"0 bare entries named by their product id with no leaf in the document (D159), " +
		"7 recommended builds named by splitting their product id where the purl carried no version " +
		"(D131, 2 such ids kept as spelt, 5 SLE entries not mirrored onto Leap because their only fix was such a build)"
	if !strings.Contains(got, want) {
		t.Errorf("stats.String() = %q, want it to contain %q", got, want)
	}
}

// splitNEVR's branches the convert test cannot reach one by one.
func TestSplitNEVR(t *testing.T) {
	cases := []struct {
		in, name, verrel string
		ok               bool
	}{
		{"kernel-coco-6.4.0-15061.9.coco15sp6.1", "kernel-coco", "6.4.0-15061.9.coco15sp6.1", true},
		{"kernel-coco_debug-devel-6.4.0-15061.21.coco15sp6.1", "kernel-coco_debug-devel", "6.4.0-15061.21.coco15sp6.1", true},
		{"qemu-SLOF-8.2.10-150600.3.3.1", "qemu-SLOF", "8.2.10-150600.3.3.1", true},
		{"onedash-only", "", "", false},
		{"nodash", "", "", false},
		{"typelib-1_0-Vte", "", "", false},               // would-be release "Vte" has no dot
		{"libwmf-0_2-7", "", "", false},                  // D126's bare shape: would-be release "7" has no dot
		{"cdparanoia-IIIalpha9.8-691.22", "", "", false}, // would-be version does not start with a digit
		{"-1.0-1.1", "", "", false},                      // empty name
	}
	for _, c := range cases {
		name, verrel, ok := splitNEVR(c.in)
		if ok != c.ok || name != c.name || verrel != c.verrel {
			t.Errorf("splitNEVR(%q) = (%q, %q, %v), want (%q, %q, %v)", c.in, name, verrel, ok, c.name, c.verrel, c.ok)
		}
	}
}

// QA 2026-11-20. A key holding both a fix (one SLE product) and a no-fix
// statement (another) lost its whole mirror to a Leap known_not_affected; only
// the no-fix range is contradicted by it.
func TestConvert_MirrorsTheFixOfAMixedSLEEntry_DespiteLeapNotAffected(t *testing.T) {
	d := buildDocWith(t, "CVE-2024-0450",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "SUSE Linux Enterprise Module for Basesystem 15 SP6", "openSUSE Leap 15.6"},
		map[string]string{
			"python311":                   "pkg:rpm/suse/python311@?upstream=python311.src.rpm",
			"python311-3.11.9-150600.1.7": "pkg:rpm/suse/python311@3.11.9-150600.1.7?upstream=python311-3.11.9-150600.1.7.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Module for Basesystem 15 SP6:python311-3.11.9-150600.1.7"},
		[]string{"SUSE Linux Enterprise Server 15 SP6:python311"},
		[]string{"openSUSE Leap 15.6:python311"},
		nil)
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	m, found := affectedByName(adv)["openSUSE Leap:15.6/python311"]
	if !found || len(m.Ranges) != 1 || len(m.Ranges[0].Events) != 2 || m.Ranges[0].Events[1].Fixed != "3.11.9-150600.1.7" {
		t.Errorf("mirror = %v %+v, want the fixed range alone", found, m)
	}
	if st.SkippedLeapNotAffected != 0 {
		t.Errorf("SkippedLeapNotAffected = %d, want 0", st.SkippedLeapNotAffected)
	}
}

// QA 2026-11-20: a remediation on the LTSS id does not label the mainline
// statement the document also carries.
func TestConvert_AnLTSSRemediationDoesNotReachTheMainlineEntry(t *testing.T) {
	d := buildDocWithRemediations(t, "CVE-2025-1", []string{"SUSE Linux Enterprise Server 15 SP5", "SUSE Linux Enterprise Server 15 SP5-LTSS"},
		map[string]string{"foo": "pkg:rpm/suse/foo@?upstream=foo.src.rpm"}, nil,
		[]string{"SUSE Linux Enterprise Server 15 SP5:foo", "SUSE Linux Enterprise Server 15 SP5-LTSS:foo"},
		[]map[string]any{{"category": "no_fix_planned", "product_ids": []string{"SUSE Linux Enterprise Server 15 SP5-LTSS:foo"}}})
	var st stats
	adv, ok := convert(d, &st)
	if !ok {
		t.Fatal("convert dropped the document")
	}
	a := affectedByName(adv)["SLES:15.SP5/foo"]
	if len(a.Ranges) != 1 || a.Ranges[0].FixState == advisory.FixStateWontFix {
		t.Errorf("ranges %+v, want the mainline entry without the LTSS reason", a.Ranges)
	}
}

// D189: SUSE's rating word is read. It had never been: a SUSE record with
// no vector was stored with no severity at all, and a finding on it was
// unrated unless NVD had scored the CVE.
func TestConvert_D189_ReadsSUSEsRatingWord(t *testing.T) {
	const vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H" // buildDoc's own, 8.1
	for _, tc := range []struct {
		name, aggregate, threats string
		scores                   bool
		want                     string
		wantBand                 severity.Band
	}{
		{"the vulnerability's word, beside the vector", "", `[{"category":"impact","details":"critical"}]`, true, "CVSS_V3 VENDOR_WORD=Critical", severity.Critical},
		{"a word below the vector changes no band", "", `[{"category":"impact","details":"moderate"}]`, true, "CVSS_V3 VENDOR_WORD=Moderate", severity.High},
		{"no vector at all", "", `[{"category":"impact","details":"important"}]`, false, "VENDOR_WORD=Important", severity.High},
		{"the document's word where the vulnerability states none", "moderate", `[]`, false, "VENDOR_WORD=Moderate", severity.Medium},
		{"the vulnerability's word over the document's", "low", `[{"category":"impact","details":"important"}]`, false, "VENDOR_WORD=Important", severity.High},
		{"another threat category is not the rating", "low", `[{"category":"exploit_status","details":"critical"}]`, false, "VENDOR_WORD=Low", severity.Low},
		{"case and space", " Important ", `[]`, false, "VENDOR_WORD=Important", severity.High},
		{"a word outside the four is not stored", "urgent", `[]`, false, "", severity.Unknown},
		{"an unknown word on the vulnerability does not fall back", "low", `[{"category":"impact","details":"n/a"}]`, false, "", severity.Unknown},
		{"nothing stated", "", `[]`, false, "", severity.Unknown},
	} {
		d := buildDoc(t, "CVE-2024-0001",
			[]string{"SUSE Linux Enterprise Server 15 SP6"},
			map[string]string{"curl-8.0.0-1.1": "pkg:rpm/suse/curl@8.0.0-1.1?upstream=curl-8.0.0-1.1.src.rpm"},
			[]string{"SUSE Linux Enterprise Server 15 SP6:curl-8.0.0-1.1"}, nil, nil)
		d.Document.AggregateSeverity.Text = tc.aggregate
		if !tc.scores {
			d.Vulnerabilities[0].Scores = nil
		}
		if err := json.Unmarshal([]byte(tc.threats), &d.Vulnerabilities[0].Threats); err != nil {
			t.Fatal(err)
		}
		var st stats
		adv, ok := convert(d, &st)
		if !ok {
			t.Fatalf("%s: the document was dropped", tc.name)
		}
		var got, vectors []string
		for _, s := range adv.Severity {
			vectors = append(vectors, s.Score)
			if s.Type == "VENDOR_WORD" {
				got = append(got, s.Type+"="+s.Score)
			} else {
				got = append(got, s.Type)
			}
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: severity %v, want %s", tc.name, got, tc.want)
		}
		if band, _ := severity.Highest(vectors); band != tc.wantBand {
			t.Errorf("%s: bands to %s, want %s", tc.name, band, tc.wantBand)
		}
		_ = vec
	}
}

// The aggregate_severity and threats fields are read from the document's
// own JSON, not only from a struct a test filled in.
func TestDocument_D189_DecodesSUSEsSeverityFields(t *testing.T) {
	var d document
	if err := json.Unmarshal([]byte(`{"document":{"aggregate_severity":{"namespace":"https://www.suse.com/support/security/rating/","text":"important"}},
		"vulnerabilities":[{"cve":"CVE-2025-6020","threats":[{"category":"impact","date":"2025-06-17T00:00:00Z","details":"important"}]}]}`), &d); err != nil {
		t.Fatal(err)
	}
	if d.Document.AggregateSeverity.Text != "important" || len(d.Vulnerabilities) != 1 || len(d.Vulnerabilities[0].Threats) != 1 ||
		d.Vulnerabilities[0].Threats[0].Category != "impact" || d.Vulnerabilities[0].Threats[0].Details != "important" {
		t.Errorf("decoded %+v", d)
	}
}
