package version

import (
	"errors"
	"strings"
	"testing"
)

// TestBitnami_Compare is table-driven over real shapes measured against the
// live Bitnami OSV archive 2026-08-27 (9,059 records, 4,375 distinct advisory
// version strings): the ordinary ordering cases once a revision (if any) is
// stripped, delegate to SemVer{}.
func TestBitnami_Compare(t *testing.T) {
	rows := []struct {
		name string
		a, b string
		want int
	}{
		{"plain semver core, no revision on either side", "1.3.2", "1.3.2", 0},
		{"ordinary upgrade, no revisions", "5.15.11", "5.16.0", -1},
		{"ordinary downgrade, no revisions", "5.16.1", "5.15.14", 1},
		// D99's worked example: an installed revision compares AT-OR-ABOVE a
		// bare fixed bound of the same core -- the revision is packaging
		// metadata, not a version regression.
		{"installed revision vs bare fixed, same core", "18.6.0-3", "18.6.0", 0},
		{"bare fixed vs installed revision, same core (symmetric)", "18.6.0", "18.6.0-3", 0},
		// A real gap: the installed core itself is behind the fix, so the
		// revision is irrelevant.
		{"installed revision genuinely below fixed core", "17.5.0-14", "17.5.1", -1},
		{"fixed core genuinely above, reversed operands", "17.5.1", "17.5.0-14", 1},
		// Both sides carry a revision of the SAME core: numeric tie-break,
		// not lexicographic -- "10" must sort above "3".
		{"same core, revisions order numerically (3 < 10)", "18.6.0-3", "18.6.0-10", -1},
		{"same core, revisions order numerically, reversed", "18.6.0-10", "18.6.0-3", 1},
		{"same core, same revision", "18.6.0-3", "18.6.0-3", 0},
		// QA round 5: a leading zero must be trimmed before the numeric
		// tie-break. "03" and "3" are the same revision, but compareNumeric
		// is length-first, so WITHOUT trimLeadingZeros "18.6.0-03" (revision
		// length 2) sorts above "18.6.0-3" (length 1) -- a phantom ordering
		// between two identical builds. This pair ties only once the zero is
		// trimmed.
		{"leading-zero revision equals its bare form", "18.6.0-03", "18.6.0-3", 0},
		{"leading-zero revision, reversed", "18.6.0-3", "18.6.0-03", 0},
		// A bundled library never carries a revision at all in real Bitnami
		// SPDX docs (geos, proj, gdal all measured bare) -- ordinary SemVer
		// compare once neither side has one.
		{"bundled-lib style, no revisions, equal", "3.14.1", "3.14.1", 0},
		{"bundled-lib style, no revisions, upgrade", "3.13.1", "3.14.1", -1},
		// A hyphen tail that is NOT purely digits is not a revision and must
		// reach SemVer{} unmodified (and there parse as an ordinary
		// pre-release, since none of these examples are among the 44
		// refusals).
		{"non-numeric hyphen tail is not a revision", "1.0.0-rc1", "1.0.0", -1},
		// Revised 2026-12-24: a Java component carries the JDK build and
		// then the package revision. Read as "21.0.8-12" with a revision of
		// 0, it was a pre-release of 21.0.8 and sorted BELOW it.
		{"two trailing numbers vs the bare release", "21.0.8-12-0", "21.0.8", 0},
		{"the bare release vs two trailing numbers", "21.0.8", "21.0.8-12-0", 0},
		{"two trailing numbers below a later release", "21.0.8-12-0", "21.0.13", -1},
		{"two trailing numbers above an earlier release", "21.0.8-12-0", "21.0.7", 1},
		{"the first number decides (12 < 13)", "21.0.8-12-0", "21.0.8-13-0", -1},
		{"the first number decides, reversed", "21.0.8-13-0", "21.0.8-12-9", 1},
		// Two numbers or more are compared as Bitnami's own comparer
		// compares them, as text: the feed is written in that order.
		{"two numbers order as text (9-0 after 13-0)", "21.0.8-9-0", "21.0.8-13-0", 1},
		{"the feed's own order: 11-0 before 1115-0", "21.0.13-11-0", "21.0.13-1115-0", -1},
		{"the feed's own order: 1115-0 before 25-0", "21.0.13-1115-0", "21.0.13-25-0", -1},
		{"the feed's own order: 25-0 before 35-0", "21.0.13-25-0", "21.0.13-35-0", -1},
		{"the feed's own order: 35-0 after 1115-0", "21.0.13-35-0", "21.0.13-1115-0", 1},
		{"one number each orders as numbers (9 < 13)", "18.6.0-9", "18.6.0-13", -1},
		{"then the second (0 < 1)", "21.0.8-12-0", "21.0.8-12-1", -1},
		{"then the second, as text too (12-10 before 12-2)", "21.0.8-12-2", "21.0.8-12-10", 1},
		{"both numbers equal", "21.0.8-12-0", "21.0.8-12-0", 0},
		{"a leading zero in one number of one", "18.6.0-03", "18.6.0-3", 0},
		{"two numbers are text, a leading zero included", "21.0.8-012-0", "21.0.8-12-0", -1},
		{"three trailing numbers", "7.2.2-2-0-1", "7.2.2-2-0-3", -1},
		// Another release decides before any trailing number is read,
		// whatever their counts.
		{"one number against two, another release", "21.0.13-1", "21.0.8-12-0", 1},
		{"two against one, another release", "21.0.8-12-0", "21.0.13-1", -1},
		// A pre-release before the numbers is still a pre-release.
		{"a pre-release with a revision is below its release", "1.0.0-rc.1-0", "1.0.0", -1},
		{"two revisions of one pre-release", "1.0.0-rc.1-0", "1.0.0-rc.1-2", -1},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, err := Bitnami{}.Compare(r.a, r.b)
			if err != nil {
				t.Fatalf("Compare(%q, %q): %v", r.a, r.b, err)
			}
			if got != r.want {
				t.Errorf("Compare(%q, %q) = %d, want %d", r.a, r.b, got, r.want)
			}
		})
	}
}

// Two versions of one release that state different counts of trailing
// numbers do not order: the feed's one number on a Java bound is a fourth
// version component (21.0.13-1 is 21.0.13.1) and the first of a component's
// two is a build, and nothing says which a given number is.
func TestBitnami_DifferentCountsOfTrailingNumbersDoNotOrder(t *testing.T) {
	for _, pair := range [][2]string{
		{"21.0.13-1115-0", "21.0.13-1"},
		{"21.0.8-12-0", "21.0.8-1"},
		{"21.0.8-12-0", "21.0.8-12"},
		{"8.0.27-19", "8.0.27-19-0"},
		{"7.2.2-2-0", "7.2.2-2-0-1"},
		{"1.0.0-rc.1-0", "1.0.0-rc.1-0-0"},
	} {
		for _, p := range [][2]string{pair, {pair[1], pair[0]}} {
			if got, err := (Bitnami{}).Compare(p[0], p[1]); !errors.Is(err, ErrInvalid) {
				t.Errorf("Compare(%q, %q) = %d, %v; want ErrInvalid", p[0], p[1], got, err)
			} else if !strings.Contains(err.Error(), p[0]) || !strings.Contains(err.Error(), p[1]) {
				t.Errorf("Compare(%q, %q): the error %q does not name both versions", p[0], p[1], err)
			}
		}
	}
	// One of them stating none is the whole release, as before.
	for _, pair := range [][2]string{{"21.0.13-1115-0", "21.0.13"}, {"21.0.13-1", "21.0.13"}, {"7.2.2", "7.2.2-2-0-1"}} {
		if got, err := (Bitnami{}).Compare(pair[0], pair[1]); err != nil || got != 0 {
			t.Errorf("Compare(%q, %q) = %d, %v; want 0", pair[0], pair[1], got, err)
		}
	}
}

// TestBitnami_Refusals pins every one of the 44 real advisory version
// strings measured 2026-08-27 that do NOT parse under Bitnami{} -- PHP-style
// build-train labels ("7.4-update41.0"), four-component cores
// ("7.4.19.0"), and a handful of date-stamped or preview/beta labels. None of
// these carries a purely-numeric trailing hyphen segment, so
// stripBitnamiRevision never rescues them (a deliberate property, checked
// here): they must surface as a skip, never be guessed at (D9).
func TestBitnami_Refusals(t *testing.T) {
	bad := []string{
		"0.15-20200726.0", "2020-07-29.0.0", "2021-09-14.0.0", "2022-07-31.0.0",
		"2022-10-15.0.0", "2023.03-1.0", "3.0-rc.0", "3.0-rc2.0", "3.0-rc3.0",
		"4.0-beta1.0", "4.0-beta2.0", "4.0-rc1.0", "5.0-preview1.0", "5.0-preview2.0",
		"5.0-preview3.0", "5.59-alpha1.0", "5.8-beta1.0", "5.8-beta2.0", "7.0-fix.0",
		"7.1-fix.0", "7.1-sp1.0", "7.2-fix.0", "7.3-fix.0", "7.3-update14.0",
		"7.4-update1.0", "7.4-update21.0", "7.4-update34.0", "7.4-update36.0",
		"7.4-update41.0", "7.4-update48.0", "7.4-update50.0", "7.4-update52.0",
		"7.4-update62.0", "7.4-update67.0", "7.4-update76.0", "7.4-update81.0",
		"7.4-update82.0", "7.4-update83.0", "7.4-update84.0", "7.4-update85.0",
		"7.4-update86.0", "7.4.19.0", "7.5.10.0", "nightly.2026-03-10.0",
	}
	if len(bad) != 44 {
		t.Fatalf("fixture has %d entries, want the full measured 44", len(bad))
	}
	for _, v := range bad {
		if _, err := (Bitnami{}).Compare(v, "1.0.0"); !errors.Is(err, ErrInvalid) {
			t.Errorf("Compare(%q, ...) error = %v, want ErrInvalid", v, err)
		}
		if _, err := (Bitnami{}).Compare("1.0.0", v); !errors.Is(err, ErrInvalid) {
			t.Errorf("Compare(..., %q) error = %v, want ErrInvalid", v, err)
		}
	}
}

// TestSplitBitnamiTail is the direct table for the split helper, covering
// the branches TestBitnami_Compare's own rows do not individually isolate
// (a trailing bare hyphen, no hyphen at all, a core that is one segment).
func TestSplitBitnamiTail(t *testing.T) {
	rows := []struct {
		in       string
		wantCore string
		wantTail string // joined with a space
	}{
		{"18.6.0-3", "18.6.0", "3"},
		{"18.6.0-10", "18.6.0", "10"},
		{"18.6.0", "18.6.0", ""},                 // no hyphen at all
		{"18.6.0-", "18.6.0-", ""},               // trailing bare hyphen, nothing to strip
		{"7.4-update41.0", "7.4-update41.0", ""}, // non-numeric tail
		{"0", "0", ""},                           // the OSV introduced sentinel
		{"21.0.8-12-0", "21.0.8", "12 0"},
		{"21.0.13-1115-0", "21.0.13", "1115 0"},
		{"7.2.2-2-0", "7.2.2", "2 0"},
		{"1.0.0-rc.1-0", "1.0.0-rc.1", "0"}, // the label before the number stays in the core
		{"1.0.0-rc1-2-3", "1.0.0-rc1", "2 3"},
		{"2020-07-29.0.0", "2020-07-29.0.0", ""}, // its last segment is not a number
		{"12-0", "12", "0"},                      // the first segment is the core, never a number of the tail
		{"12", "12", ""},
		{"-3", "", "3"},
	}
	for _, r := range rows {
		core, tail := splitBitnamiTail(r.in)
		if core != r.wantCore || strings.Join(tail, " ") != r.wantTail {
			t.Errorf("splitBitnamiTail(%q) = (%q, %q), want (%q, [%s])", r.in, core, tail, r.wantCore, r.wantTail)
		}
	}
}
