package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// QA 2026-12-07: grype-only binary tuples traced to the dpkg package that
// owns the file and found fixed there are not counted, each with its
// evidence; anything not traced, at any other version, still counts.

func binMatch(name, version, cve string) grypeMatch {
	return grypeMatch{Vulnerability: grypeVuln{ID: cve}, Artifact: grypeArtifact{Name: name, Type: "binary", Version: version}}
}

var gzipAdj = GrypeOnlyAdjudication{Type: "binary", Name: "gzip", Version: "1.10", CVE: "CVE-2022-1271",
	OwnedBy: "gzip 1.10-4ubuntu4.2 (dpkg)", VendorFixed: "1.10-4ubuntu4", Source: "https://ubuntu.com/security/CVE-2022-1271"}

func TestGrypeOnlyAdjudication_CoversExactlyWhatItNames(t *testing.T) {
	gdoc := grypeDocument{Matches: []grypeMatch{
		binMatch("gzip", "1.10", "CVE-2022-1271"),         // adjudicated
		binMatch("util-linux", "2.37.2", "CVE-2022-0563"), // not traced: counts
		binMatch("gzip", "1.12", "CVE-2022-1271"),         // the same CVE at another version: counts
	}}
	stale := gzipAdj
	stale.CVE = "CVE-2099-0001"
	covered, unused := adjudicatedTuples(gdoc, []GrypeOnlyAdjudication{gzipAdj, stale})
	counts, applied, named := grypeOnlyAppTuples(gdoc, map[tuple]struct{}{}, grypeTuples(gdoc), covered)
	// gzip CVE-2022-1271 is one tuple (name and CVE) behind two binaries;
	// the adjudication names only the 1.10 one, so the 1.12 one keeps the
	// tuple counted.
	if !maps.Equal(counts, map[string]int{"binary": 2}) || len(applied) != 0 {
		t.Errorf("counts %v applied %v; want 2 binary (gzip, util-linux) and nothing applied", counts, applied)
	}
	if len(named["binary"]) != 2 || named["binary"][0] != "gzip CVE-2022-1271" || named["binary"][1] != "util-linux CVE-2022-0563" {
		t.Errorf("named %v; want gzip and util-linux", named)
	}
	// With only the 1.10 binary, the adjudication applies.
	only110 := grypeDocument{Matches: []grypeMatch{binMatch("gzip", "1.10", "CVE-2022-1271"), binMatch("util-linux", "2.37.2", "CVE-2022-0563")}}
	cov110, _ := adjudicatedTuples(only110, []GrypeOnlyAdjudication{gzipAdj})
	c110, ap110, n110 := grypeOnlyAppTuples(only110, map[tuple]struct{}{}, grypeTuples(only110), cov110)
	if c110["binary"] != 1 || len(ap110) != 1 || ap110[0] != gzipAdj || n110["binary"][0] != "util-linux CVE-2022-0563" {
		t.Errorf("1.10 only: counts %v applied %v named %v; want util-linux counted, gzip applied", c110, ap110, n110)
	}
	if len(unused) != 1 || unused[0].CVE != "CVE-2099-0001" {
		t.Errorf("unused %v; want the stale entry", unused)
	}
	// Without the adjudication the gzip tuple counts.
	if c := grypeOnlyAppCounts(gdoc, map[tuple]struct{}{}, grypeTuples(gdoc)); c["binary"] != 2 {
		t.Errorf("unadjudicated counts %v; want 2", c)
	}
	// A version the adjudication does not name covers nothing.
	only112 := grypeDocument{Matches: []grypeMatch{binMatch("gzip", "1.12", "CVE-2022-1271")}}
	cov, unused := adjudicatedTuples(only112, []GrypeOnlyAdjudication{gzipAdj})
	if c, _ := grypeOnlyAppCountsAdjudicated(only112, map[tuple]struct{}{}, grypeTuples(only112), cov); c["binary"] != 1 || len(unused) != 1 {
		t.Errorf("gzip 1.12: counts %v unused %v; want it counted and the 1.10 adjudication unused", c, unused)
	}
}

func TestGrypeOnlyAdjudication_PrintsWhatItLeftOutAndWhatRemains(t *testing.T) {
	var buf bytes.Buffer
	tg := Target{Name: "ubuntu2204"}
	printAdjudications(&buf, tg.Name, []GrypeOnlyAdjudication{gzipAdj}, []GrypeOnlyAdjudication{{Type: "binary", Name: "x", Version: "1", CVE: "CVE-2099-0001", OwnedBy: "x 1", VendorFixed: "1", Source: "https://e"}})
	printCounted(&buf, tg, map[string]int{"binary": 1}, map[string][]string{"binary": {"util-linux CVE-2022-0563"}})
	out := buf.String()
	for _, want := range []string{
		"info: target=ubuntu2204 grype-only binary gzip 1.10 CVE-2022-1271 (owned by gzip 1.10-4ubuntu4.2 (dpkg), fixed in 1.10-4ubuntu4, https://ubuntu.com/security/CVE-2022-1271) not counted: adjudicated a false positive",
		"info: target=ubuntu2204 adjudication matched nothing this run",
		"info: target=ubuntu2204 grype-only binary util-linux CVE-2022-0563 counted toward maxGrypeOnlyApp, not adjudicated",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// Within its ceiling, a type's tuples are not listed.
	buf.Reset()
	printCounted(&buf, Target{Name: "t", MaxGrypeOnlyApp: map[string]int{"binary": 1}}, map[string]int{"binary": 1}, map[string][]string{"binary": {"a CVE-1"}})
	if buf.Len() != 0 {
		t.Errorf("printed %q within the ceiling", buf.String())
	}
}

func TestGrypeOnlyAdjudication_TheLoaderRefusesMissingEvidence(t *testing.T) {
	base := `[{"name":"t","ref":"r@sha256:x","minAgree":1,"minFindings":1,"maxAssayOnlyFixed":1,"grypeOnlyAdjudicated":[%s]}]`
	ok := `{"type":"binary","name":"gzip","version":"1.10","cve":"CVE-2022-1271","ownedBy":"gzip 1.10-4ubuntu4.2 (dpkg)","vendorFixed":"1.10-4ubuntu4","source":"https://ubuntu.com/security/CVE-2022-1271"}`
	write := func(entries string) string {
		p := filepath.Join(t.TempDir(), "targets.json")
		if err := os.WriteFile(p, []byte(strings.Replace(base, "%s", entries, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := loadTargets(write(ok)); err != nil {
		t.Fatalf("a complete entry is refused: %v", err)
	}
	notAffected := strings.Replace(ok, `"vendorFixed":"1.10-4ubuntu4"`, `"vendorNotAffected":"code not compiled"`, 1)
	if _, err := loadTargets(write(notAffected)); err != nil {
		t.Fatalf("an entry with the vendor's not-affected reason in place of a fixed version is refused: %v", err)
	}
	for name, entry := range map[string]string{
		"no source":        strings.Replace(ok, `"source":"https://ubuntu.com/security/CVE-2022-1271"`, `"source":""`, 1),
		"no ownedBy":       strings.Replace(ok, `"ownedBy":"gzip 1.10-4ubuntu4.2 (dpkg)"`, `"ownedBy":""`, 1),
		"no vendorFixed":   strings.Replace(ok, `"vendorFixed":"1.10-4ubuntu4"`, `"vendorFixed":""`, 1),
		"neither verdict":  strings.Replace(ok, `"vendorFixed":"1.10-4ubuntu4",`, ``, 1),
		"both verdicts":    strings.Replace(ok, `"vendorFixed":"1.10-4ubuntu4"`, `"vendorFixed":"1.10-4ubuntu4","vendorNotAffected":"code not compiled"`, 1),
		"no version":       strings.Replace(ok, `"version":"1.10"`, `"version":""`, 1),
		"inventoried type": strings.Replace(ok, `"type":"binary"`, `"type":"deb"`, 1),
		"not a CVE":        strings.Replace(ok, `"cve":"CVE-2022-1271"`, `"cve":"USN-1"`, 1),
		"http source":      strings.Replace(ok, `"https://`, `"http://`, 1),
		"duplicate":        ok + "," + ok,
		"unknown field":    strings.Replace(ok, `"type":`, `"why":"x","type":`, 1),
	} {
		if _, err := loadTargets(write(entry)); err == nil {
			t.Errorf("%s: loaded; want refused", name)
		}
	}
	// QA 2026-12-08: a source is a URL someone can open. `https://` and a
	// URL with three slashes both start "https://" and name no host.
	for name, source := range map[string]string{
		"scheme alone":   "https://",
		"empty host":     "https:///ubuntu.com/security/CVE-2022-1271",
		"port, no host":  "https://:443/security/CVE-2022-1271",
		"not a URL":      "https://ubuntu.com/%zz",
		"scheme-shaped":  "https:ubuntu.com/security/CVE-2022-1271",
		"http with host": "http://ubuntu.com/security/CVE-2022-1271",
		// net/url takes each of these for a host.
		"pasted twice":       "https://https://ubuntu.com/security/CVE-2022-1271",
		"no-break space":     "https://" + string(rune(0xa0)) + "/security/CVE-2022-1271",
		"encoded space host": "https://%E3%80%80/security/CVE-2022-1271",
		"dot":                "https://./security/CVE-2022-1271",
		"hyphen":             "https://-/security/CVE-2022-1271",
		"punctuation":        "https://*/security/CVE-2022-1271",
		"empty port":         "https://ubuntu.com:/security/CVE-2022-1271",
		"a port":             "https://ubuntu.com:99999999/security/CVE-2022-1271",
		"trailing space":     "https://ubuntu.com/security/CVE-2022-1271 ",
		// The port and the host, each on its own (the cross-check of e43f00f).
		"port zero":           "https://ubuntu.com:0/security/CVE-2022-1271",
		"port past 65535":     "https://ubuntu.com:65536/security/CVE-2022-1271",
		"port on no host":     "https://:8443/security/CVE-2022-1271",
		"not an IPv4 address": "https://256.256.256.256/security",
		"three-part address":  "https://192.0.2/security",
		"number as host":      "https://443/security",
		"address, root dots":  "https://192.0.2.14../security",
		"bracketed name":      "https://[ubuntu.com]/security",
		"bracketed IPv4":      "https://[192.0.2.14]/security",
		"IPv6 with a zone":    "https://[fe80::1%25eth0]/security",
		"two root dots":       "https://ubuntu.com../security",
		// The review of that version: other spellings of a number, the
		// address that names nothing, a label that is only an accent.
		"fullwidth number":       "https://" + string([]rune{0xff14, 0xff14, 0xff13}) + "/security",
		"fullwidth last label":   "https://256.256.256." + string([]rune{0xff12, 0xff15, 0xff16}) + "/security",
		"arabic-indic digit":     "https://1.2.3." + string(rune(0x664)) + "/security",
		"hex address":            "https://0x7f000001/security",
		"hex last label":         "https://256.256.256.0x100/security",
		"hex prefix alone":       "https://192.0.2.0X/security",
		"unspecified IPv4":       "https://0.0.0.0/security",
		"unspecified IPv6":       "https://[::]/security",
		"a label that is a mark": "https://" + string(rune(0x301)) + ".example/security",
		// The review of 5fbb08c: judged after the host is normalised the way a
		// browser normalises it, not as typed.
		"fullwidth x in a number": "https://256.256.256.0" + string(rune(0xff58)) + "10/advisory",
		"Hebrew and Latin mixed":  "https://" + string(rune(0x5d0)) + "a.example/advisory",
		// Refused although a browser opens them: each is a name written with
		// characters a browser folds, and the folded form is how to write it.
		// The library's folding is not the browser's in every case, so only a
		// host that needs none is taken.
		"ideographic full stop":    "https://security" + string(rune(0x3002)) + "ubuntu.com/advisory",
		"decomposed accent":        "https://caf" + string([]rune{'e', 0x301}) + ".example/security",
		"fullwidth letters":        "https://" + string([]rune{0xff55, 0xff42, 0xff55, 0xff4e, 0xff54, 0xff55}) + ".com/security",
		"upper case outside ASCII": "https://CAF" + string(rune(0xc9)) + ".example/security",
		// The four ways the library alone let through what a browser refuses
		// (the review of the first IDNA version).
		"Hebrew":                       "https://" + string([]rune{0x5d0, 0x5d1}) + ".example/security",
		"Arabic, encoded":              "https://xn--mgbaa.example/security",
		"a later right-to-left letter": "https://xn--tzbb.example/advisory",
		// Lower-case Adlam needs no folding, so only the right-to-left rule
		// refuses it; a joiner in a context Devanagari allows, only the
		// joiner rule.
		"Adlam":                                 "https://" + string([]rune{0x1e922, 0x1e923}) + ".example/security",
		"Devanagari joiner in its proper place": "https://" + string([]rune{0x915, 0x94d, 0x200d, 0x937}) + ".example/security",
		// Mixed spellings do not excuse a label that is wrong in its own.
		"a folded label beside an encoded one":      "https://" + string([]rune{0xff55, 0xff42}) + ".xn--3e0b707e/advisory",
		"xn-- of ASCII beside a Korean label":       "https://xn--ubuntu-." + string([]rune{0xd55c, 0xad6d}) + "/advisory",
		"a bad xn-- label beside a Korean one":      "https://" + string([]rune{0xc608, 0xc2dc}) + ".xn--a/advisory",
		"a dot only normalisation sees":             "https://" + string([]rune{0xc608, 0xc2dc, 0x3002, 0xd55c, 0xad6d}) + ".xn--3e0b707e/advisory",
		"Hebrew beside an encoded Korean label":     "https://" + string([]rune{0x5d0, 0x5d1}) + ".xn--3e0b707e/advisory",
		"an encoded name that starts xn--":          "https://xn--xn---epa.example/advisory",
		"the same beside a Korean label":            "https://" + string([]rune{0xc608, 0xc2dc}) + ".xn--xn---epa/advisory",
		"an encoded Korean name that starts xn--":   "https://xn--xn---ed7ru1m." + string([]rune{0xd55c, 0xad6d}) + "/advisory",
		"an encoded name that ends in a hyphen":     "https://xn--xn---9oa.example/advisory",
		"an encoded name that ends in one, plainly": "https://xn----9fa.example/advisory",
		"an encoded name that starts with one":      "https://xn----bga.example/advisory",
		"an encoding whose body starts xn--":        "https://xn--xn--dma.example/advisory",
		"xn-- of plain ASCII":                       "https://xn--ubuntu-.com/security/CVE-2022-1271",
		"xn-- of ASCII, upper case":                 "https://XN--ubuntu-.example/security",
		"xn-- that makes an address":                "https://1.2.3.xn--4-/advisory",
		"xn-- of nothing":                           "https://a.xn--/advisory",
		"a byte that is not UTF-8":                  "https://ubuntu%80.com/security",
		"not UTF-8, alone":                          "https://%ff.example/security",
		"joiner after an Arabic letter":             "https://" + string([]rune{0x628, 0x200c}) + "1.example/advisory",
		"joiner in its proper place":                "https://" + string([]rune{0x646, 0x627, 0x645, 0x647, 0x200c, 0x627, 0x6cc}) + ".ir/advisory",
		"Hebrew by way of a symbol":                 "https://a" + string(rune(0x2135)) + "b.example/advisory",
		"hyphen before a letter outside ASCII":      "https://-" + string(rune(0xe9)) + ".example/advisory",
		"hyphen after one":                          "https://" + string(rune(0xe9)) + "-.example/advisory",
		"a joiner out of context":                   "https://a" + string(rune(0x200d)) + "b.example/security",
		"not punycode":                              "https://xn--a.example/advisory",
		"punycode of nothing valid":                 "https://xn--abcdef.example/advisory",
		"fullwidth dot, empty label":                "https://ubuntu" + string(rune(0xff0e)) + string(rune(0xff0e)) + "com/security",
		"empty label":                               "https://ubuntu..com/security/CVE-2022-1271",
		"label ends hyphen":                         "https://ubuntu-.com/security/CVE-2022-1271",
		"label starts hyphen":                       "https://-ubuntu.com/security/CVE-2022-1271",
		"underscore":                                "https://ubu_ntu.com/security/CVE-2022-1271",
	} {
		entry := strings.Replace(ok, `"source":"https://ubuntu.com/security/CVE-2022-1271"`, `"source":"`+source+`"`, 1)
		_, err := loadTargets(write(entry))
		if err == nil || !strings.Contains(err.Error(), "is not an https URL with a host") {
			t.Errorf("%s (%s): err = %v; want refused as not an https URL with a host", name, source, err)
		}
	}
	for _, source := range []string{
		"https://security-tracker.debian.org/tracker/CVE-2022-1271",
		"https://access1.redhat.com/security/cve/CVE-2022-1271",
		"https://Ubuntu.com/security/CVE-2022-1271?x=1#notes",
		// The same address as the registered URL: the default port, written.
		"https://ubuntu.com:443/security/CVE-2022-0563",
		"https://ubuntu.com:8443/security/CVE-2022-0563",
		"https://ubuntu.com:1/x",
		"https://ubuntu.com:65535/x",
		"https://192.0.2.14/security",
		"https://192.0.2.14:8443/security",
		"https://[2001:db8::1]/security",
		"https://[2001:db8::1]:8443/security",
		"https://" + string([]rune{0xc548, 0xb155}) + ".example/security",
		"https://advisories/security",
		// A mark after a letter is part of the letter; "0x" inside a name
		// that is not the last label is a name.
		"https://0x10.example/security",
		"https://files.0xyz/security",
		"https://x0.example0x/security",
		"https://[::1]/security",
		// What a browser folds to an ordinary name is that name: the
		// ideographic full stop is a dot, an encoded label that decodes is
		// its name, hyphens may run in the middle, and a symbol UTS #46
		// allows is allowed.
		"https://xn--caf-dma.example/security",
		// One host, each label in either spelling (the review of c2e51e2): a
		// browser reads all four as the same name.
		"https://" + string([]rune{0xc608, 0xc2dc}) + "." + string([]rune{0xd55c, 0xad6d}) + "/advisory",
		"https://xn--vv4b11d.xn--3e0b707e/advisory",
		"https://" + string([]rune{0xc608, 0xc2dc}) + ".xn--3e0b707e/advisory",
		"https://xn--vv4b11d." + string([]rune{0xd55c, 0xad6d}) + "/advisory",
		"https://" + string([]rune{0xc608, 0xc2dc}) + ".Example.xn--3e0b707e/advisory",
		"https://caf" + string(rune(0xe9)) + ".example/security",
		"https://" + string([]rune{0xc548, 0xb155}) + ".Example/security",
		"https://r3---sn-abc.example/security",
		"https://ubu" + string(rune(0x2603)) + "ntu.com/security",
		"https://UBUNTU.com/security",
		"https://ubuntu.com./security/CVE-2022-0563",
		"https://xn--9t4b11yi5a.example/security",
		"https://ubuntu.com/security/a%20b",
	} {
		entry := strings.Replace(ok, `"source":"https://ubuntu.com/security/CVE-2022-1271"`, `"source":"`+source+`"`, 1)
		if _, err := loadTargets(write(entry)); err != nil {
			t.Errorf("source %s is refused: %v", source, err)
		}
	}
	// QA 2026-12-08: a value of spaces is not a value. Each is refused for
	// that, by name of the cause, so no later check can be what refused it:
	// the first three pass every one of them.
	for name, entry := range map[string]string{
		"blank not-affected reason":   strings.Replace(ok, `"vendorFixed":"1.10-4ubuntu4"`, `"vendorNotAffected":"   "`, 1),
		"blank fixed version":         strings.Replace(ok, `"vendorFixed":"1.10-4ubuntu4"`, `"vendorFixed":"  "`, 1),
		"blank ownedBy":               strings.Replace(ok, `"ownedBy":"gzip 1.10-4ubuntu4.2 (dpkg)"`, `"ownedBy":"  "`, 1),
		"fixed beside a blank reason": strings.Replace(ok, `"vendorFixed":"1.10-4ubuntu4"`, `"vendorFixed":"1.10-4ubuntu4","vendorNotAffected":" "`, 1),
		"blank version":               strings.Replace(ok, `"version":"1.10"`, `"version":" "`, 1),
	} {
		_, err := loadTargets(write(entry))
		if err == nil || !strings.Contains(err.Error(), "only whitespace") {
			t.Errorf("%s: err = %v; want refused as only whitespace", name, err)
		}
	}
}

// The caller first: run reads the target's adjudications from the targets
// file. Two grype-only binary tuples against a ceiling of 0; the one the
// target adjudicates is printed and not counted, the other breaches and is
// named.
func TestRun_GrypeOnlyApp_AdjudicatedTuplesAreNotCounted(t *testing.T) {
	_, dir := appFixture(t, "ub", nil, nil, []grypeMatch{
		binMatch("gzip", "1.10", "CVE-2022-1271"),
		binMatch("util-linux", "2.37.2", "CVE-2022-0563"),
	})
	target := Target{Name: "ub", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 50,
		GrypeOnlyAdjudicated: []GrypeOnlyAdjudication{gzipAdj}}
	targetsPath := writeTargetsFile(t, []Target{target})
	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", targetsPath, "-offline", dir}, &stdout, &stderr, noExec(t))
	lines := stderrLines(stderr.String())
	if got != exitFindings || !slices.Contains(lines, "breach: target=ub floor=maxGrypeOnlyApp.binary want=<=0 got=1") {
		t.Fatalf("exit = %d, want 1 and the ceiling breached at 1\n%s", got, stderr.String())
	}
	for _, want := range []string{
		"info: target=ub grype-only binary gzip 1.10 CVE-2022-1271 (owned by gzip 1.10-4ubuntu4.2 (dpkg), fixed in 1.10-4ubuntu4, https://ubuntu.com/security/CVE-2022-1271) not counted: adjudicated a false positive",
		"info: target=ub grype-only binary util-linux CVE-2022-0563 counted toward maxGrypeOnlyApp, not adjudicated",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("stderr lacks the line %q:\n%s", want, stderr.String())
		}
	}
}

// The caller first, for the second verdict: a tuple the vendor never built
// the vulnerable code into has no fixed version to name (Canonical builds
// chfn and chsh from passwd, so util-linux's CVE-2022-0563 is not in the
// util-linux package at all). The run leaves it out of the ceiling and
// prints the reason in place of a fixed version.
func TestRun_GrypeOnlyApp_NotAffectedAdjudicationIsNotCounted(t *testing.T) {
	_, dir := appFixture(t, "ub", nil, nil, []grypeMatch{
		binMatch("util-linux", "2.37.2", "CVE-2022-0563"),
		binMatch("util-linux", "2.37.2", "CVE-2099-0001"),
	})
	adj := GrypeOnlyAdjudication{Type: "binary", Name: "util-linux", Version: "2.37.2", CVE: "CVE-2022-0563",
		OwnedBy: "util-linux 2.37.2-4ubuntu3.5 (dpkg)", VendorNotAffected: "chfn and chsh come from passwd",
		Source: "https://ubuntu.com/security/CVE-2022-0563"}
	target := Target{Name: "ub", Ref: "unused-in-offline-mode", MinAgree: 1, MinFindings: 1, MaxFindings: 50,
		GrypeOnlyAdjudicated: []GrypeOnlyAdjudication{adj}}
	var stdout, stderr bytes.Buffer
	got := run([]string{"-targets", writeTargetsFile(t, []Target{target}), "-offline", dir}, &stdout, &stderr, noExec(t))
	lines := stderrLines(stderr.String())
	if got != exitFindings || !slices.Contains(lines, "breach: target=ub floor=maxGrypeOnlyApp.binary want=<=0 got=1") {
		t.Fatalf("exit = %d, want 1 with only the unadjudicated tuple counted\n%s", got, stderr.String())
	}
	for _, want := range []string{
		"info: target=ub grype-only binary util-linux 2.37.2 CVE-2022-0563 (owned by util-linux 2.37.2-4ubuntu3.5 (dpkg), not affected: chfn and chsh come from passwd, https://ubuntu.com/security/CVE-2022-0563) not counted: adjudicated a false positive",
		"info: target=ub grype-only binary util-linux CVE-2099-0001 counted toward maxGrypeOnlyApp, not adjudicated",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("stderr lacks the line %q:\n%s", want, stderr.String())
		}
	}
}
