package matcher

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

func goEntry(name string, imports []string, events ...advisory.Event) advisory.Affected {
	return advisory.Affected{Ecosystem: "Go", Name: name, Imports: imports,
		Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: events}}}
}

func goMatch(t *testing.T, name, ver string, advs ...advisory.Advisory) Result {
	t.Helper()
	st := fakeStore{byKey: map[string][]advisory.Advisory{"Go" + string(rune(0)) + name: advs}}
	res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: name, Version: ver, Type: "go-module", Ecosystem: "Go"}}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

const comet = "github.com/cometbft/cometbft"

// cometGO is GO-2025-3442 as the Go database publishes it: one entry per
// import path, each open from 0. withImports false is the record as the
// 2026-11-17 database stored it, before import paths were kept.
func cometGO(withImports bool, swap bool) advisory.Advisory {
	var bs, ibs []string
	if withImports {
		bs, ibs = []string{comet + "/blocksync"}, []string{comet + "/internal/blocksync"}
	}
	a := goEntry(comet, bs, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "0.38.17"})
	b := goEntry(comet, ibs, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "1.0.1"})
	affs := []advisory.Affected{a, b}
	if swap {
		affs = []advisory.Affected{b, a}
	}
	return advisory.Advisory{ID: "GO-2025-3442", Database: "GO", Kind: advisory.KindVulnerability,
		Aliases: []string{"CVE-2025-24371", "GHSA-22qq-3xwm-r5x4"}, Affected: affs}
}

// QA 2026-12-04 C8. A fix on another release line is not advice for an
// install whose own line has a fix: 0.38.16 is advised 0.38.17, 0.38.17 is
// advised nothing and told why, and the 1.0 line keeps 1.0.1. The finding
// itself stays wherever the ranges hold it, and is never made unfixable.
func TestMatch_GoAdviceKeepsToTheInstalledReleaseLine(t *testing.T) {
	for _, tc := range []struct {
		ver, fixed string
		hit        bool
		reason     []string // every one must appear
	}{
		{"0.38.16", "0.38.17", true, []string{"below the fix 0.38.17", "affected below 1.0.1, a fix on another release line", "the one on 0.38.16's own release line (0.38)"}},
		{"0.38.17", "", true, []string{"0.38.17 is at or above 0.38.17, the fix the record names on its own release line (0.38)", "affected below 1.0.1", "no version is advised"}},
		{"1.0.0", "1.0.1", true, nil},
		{"1.0.1", "", false, nil},
	} {
		for _, imports := range []bool{false, true} {
			var got []string
			for _, swap := range []bool{false, true} {
				res := goMatch(t, comet, tc.ver, cometGO(imports, swap))
				if (len(res.Findings) == 1) != tc.hit {
					t.Fatalf("%s: %d findings, want hit=%v", tc.ver, len(res.Findings), tc.hit)
				}
				if !tc.hit {
					continue
				}
				f := res.Findings[0]
				if f.Evidence.Fixed != tc.fixed {
					t.Errorf("%s imports=%v swap=%v: advised %q, want %q (%s)", tc.ver, imports, swap, f.Evidence.Fixed, tc.fixed, f.Evidence.Reason)
				}
				// D197 leaves C8's advice standing: no other release
				// line's fix is put over the installed line's. Where the
				// record still holds that fix through another line's
				// entry (0.38.17 is below 1.0.1), a scan at it reports the
				// vulnerability again, and the finding says the fix is
				// unverified. On the last line the fix clears the record.
				wantUnverified := tc.ver == "0.38.16"
				if f.AdvisedFix != "" || f.FixUnverified != wantUnverified {
					t.Errorf("%s imports=%v swap=%v: AdvisedFix %q, unverified %v; want no other line's fix, and unverified %v", tc.ver, imports, swap, f.AdvisedFix, f.FixUnverified, wantUnverified)
				}
				if tc.fixed != "" {
					again := goMatch(t, comet, tc.fixed, cometGO(imports, swap))
					if (len(again.Findings) != 0) != f.FixUnverified {
						t.Errorf("%s: scanned again at %s there are %d finding(s), and the fix was said to be unverified: %v", tc.ver, tc.fixed, len(again.Findings), f.FixUnverified)
					}
				}
				if f.Unfixable() || f.FixState() != advisory.FixStateFixed {
					t.Errorf("%s: unfixable=%v fixState=%s, want a fixed finding", tc.ver, f.Unfixable(), f.FixState())
				}
				if tc.fixed == "" && f.Ratings[0].Fixed != "1.0.1" {
					t.Errorf("%s: the record's own fix %q, want 1.0.1 kept on the rating", tc.ver, f.Ratings[0].Fixed)
				}
				if tc.fixed != "" && f.Ratings[0].Fixed != tc.fixed {
					t.Errorf("%s: rating fixed %q, want %q", tc.ver, f.Ratings[0].Fixed, tc.fixed)
				}
				for _, want := range tc.reason {
					if !strings.Contains(f.Evidence.Reason, want) {
						t.Errorf("%s: reason %q lacks %q", tc.ver, f.Evidence.Reason, want)
					}
				}
				got = append(got, f.Evidence.Fixed+"|"+f.Evidence.Reason)
			}
			if len(got) == 2 && got[0] != got[1] {
				t.Errorf("%s: the two entry orders disagree: %q vs %q", tc.ver, got[0], got[1])
			}
		}
	}
}

// The reason says what the database knows of the split: the other import
// path when it recorded paths, that it did not otherwise, and that one path
// is listed per release line when the paths are the same (GO-2025-3448).
func TestMatch_GoAdviceSaysWhyTheVersionCannotSettleIt(t *testing.T) {
	res := goMatch(t, comet, "0.38.17", cometGO(true, false))
	if r := res.Findings[0].Evidence.Reason; !strings.Contains(r, "for import path "+comet+"/internal/blocksync") || !strings.Contains(r, "govulncheck") {
		t.Errorf("import paths recorded: reason %q does not name the other path", r)
	}
	res = goMatch(t, comet, "0.38.17", cometGO(false, false))
	if r := res.Findings[0].Evidence.Reason; !strings.Contains(r, "in another entry") || !strings.Contains(r, "does not record which import paths") {
		t.Errorf("no import paths: reason %q does not say they are unrecorded", r)
	}

	const wasm = "github.com/CosmWasm/wasmvm/v2"
	api := []string{wasm + "/internal/api"}
	wasmvm := advisory.Advisory{ID: "GO-2025-3448", Database: "GO", Kind: advisory.KindVulnerability, Affected: []advisory.Affected{
		goEntry(wasm, api, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "2.0.6"}),
		goEntry(wasm, api, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "2.1.5"}),
		goEntry(wasm, api, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "2.2.2"}),
	}}
	for ver, want := range map[string]string{"2.0.5": "2.0.6", "2.0.6": "", "2.1.0": "2.1.5", "2.1.5": "", "2.2.1": "2.2.2"} {
		res := goMatch(t, wasm, ver, wasmvm)
		if len(res.Findings) != 1 {
			t.Fatalf("%s: %d findings", ver, len(res.Findings))
		}
		f := res.Findings[0]
		if f.Evidence.Fixed != want {
			t.Errorf("wasmvm %s: advised %q, want %q (%s)", ver, f.Evidence.Fixed, want, f.Evidence.Reason)
		}
		if ver != "2.2.1" && !strings.Contains(f.Evidence.Reason, "same import path in one entry per release line") {
			t.Errorf("wasmvm %s: reason %q", ver, f.Evidence.Reason)
		}
	}
	if res := goMatch(t, wasm, "2.2.2", wasmvm); len(res.Findings) != 0 {
		t.Errorf("2.2.2 clears every entry, got %d findings", len(res.Findings))
	}
}

// Entries whose fixes all lie on other lines, with none on the installed
// one, keep the union's advice: that is a plain upgrade, not a line split.
// And a fix on the installed line above the version, in an entry that does
// not hold it, is not one the version has reached.
func TestMatch_GoAdviceWithNoFixOnTheInstalledLine(t *testing.T) {
	const m = "example.com/m"
	adv := advisory.Advisory{ID: "GO-2099-0001", Database: "GO", Kind: advisory.KindVulnerability, Affected: []advisory.Affected{
		goEntry(m, nil, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "2.0.0"}),
		goEntry(m, nil, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "3.0.0"}),
		goEntry(m, nil, advisory.Event{Introduced: "1.0.5"}, advisory.Event{Fixed: "1.0.9"}),
	}}
	res := goMatch(t, m, "1.0.0", adv)
	if len(res.Findings) != 1 || res.Findings[0].Evidence.Fixed != "3.0.0" {
		t.Fatalf("%+v", res.Findings)
	}
	if r := res.Findings[0].Evidence.Reason; strings.Contains(r, "release line") {
		t.Errorf("reason %q speaks of release lines", r)
	}

	// Two entries holding the version on its own line: the higher fix is
	// the one that clears both.
	two := advisory.Advisory{ID: "GO-2099-0003", Database: "GO", Kind: advisory.KindVulnerability, Affected: []advisory.Affected{
		goEntry(m, nil, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "1.0.2"}),
		goEntry(m, nil, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "1.0.4"}),
		goEntry(m, nil, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "2.0.1"}),
	}}
	for _, ver := range []string{"1.0.0", "1.0.3"} {
		res = goMatch(t, m, ver, two)
		if len(res.Findings) != 1 || res.Findings[0].Evidence.Fixed != "1.0.4" {
			t.Errorf("%s: %+v, want 1.0.4 advised", ver, res.Findings)
		}
	}

	// An entry open on the version is the union's to settle (settleFix):
	// no other line's fix is set against it.
	open := advisory.Advisory{ID: "GO-2099-0002", Database: "GO", Kind: advisory.KindVulnerability, Affected: []advisory.Affected{
		goEntry(m, nil, advisory.Event{Introduced: "0"}, advisory.Event{Fixed: "1.0.2"}),
		goEntry(m, nil, advisory.Event{Introduced: "0"}),
	}}
	res = goMatch(t, m, "1.0.0", open)
	if len(res.Findings) != 1 {
		t.Fatalf("%+v", res.Findings)
	}
	if r := res.Findings[0].Evidence.Reason; strings.Contains(r, "release line") {
		t.Errorf("open entry: reason %q speaks of release lines", r)
	}
}

// Other ecosystems keep the union's advice:the npm order repro of QA
// 2026-12-03 C8 at the lower fix is still advised the higher one.
func TestMatch_ReleaseLineAdviceIsGoOnly(t *testing.T) {
	entry := func(fixed string) advisory.Affected {
		return advisory.Affected{Ecosystem: "npm", Name: "demo-order", Ranges: []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}
	}
	adv := advisory.Advisory{ID: "GHSA-order", Kind: advisory.KindVulnerability, Affected: []advisory.Affected{entry("0.38.17"), entry("1.0.1")}}
	st := fakeStore{byKey: map[string][]advisory.Advisory{"npm" + string(rune(0)) + "demo-order": {adv}}}
	res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "demo-order", Version: "0.38.17", Type: "npm", Ecosystem: "npm"}}})
	if err != nil || len(res.Findings) != 1 || res.Findings[0].Evidence.Fixed != "1.0.1" {
		t.Errorf("npm: %+v %v", res.Findings, err)
	}
}

func TestGoReleaseLine(t *testing.T) {
	for in, want := range map[string]string{"0.38.17": "0.38", "v1.0.1": "1.0", "1.0.0-alpha.1": "1.0", "2.1.5+incompatible": "2.1", "1": "", "x.1.2": "", "": ""} {
		got, ok := goReleaseLine(in)
		if got != want || ok != (want != "") {
			t.Errorf("goReleaseLine(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}
