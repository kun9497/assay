package version

import (
	"fmt"
	"strings"
)

// Bitnami wraps SemVer with D99's own packaging convention: an installed
// Bitnami component's version carries a trailing numeric build revision that
// the upstream project's own version does not — a syft purl reads
// pkg:bitnami/postgresql@18.6.0-3, and Bitnami's own vulndb writes its fixed
// bound against the bare upstream release, "18.6.0" (measured 2026-08-27:
// 98.99% of 4,375 distinct advisory version strings parse as plain SemVer
// with no such suffix at all). Comparing "18.6.0-3" against "18.6.0" under
// SemVer{} directly would read the "-3" as a semver PRE-RELEASE marker,
// which SemVer{} ranks BELOW the release it qualifies (§11.3) — the exact
// opposite of the truth, since "18.6.0-3" is a later, more-patched build of
// 18.6.0, not an earlier one.
//
// The fix is to strip the revision from EITHER side before delegating to
// SemVer{}, not just the installed one: a handful of Bitnami's own advisory
// bounds (measured: 31 of 4,375, e.g. mariadb-galera's fixed "11.8.7-0")
// carry the identical shape, because Bitnami's vulndb sometimes tracks a
// vulnerability against its OWN packaged version rather than the upstream
// one. Stripping symmetrically handles both without the comparer needing to
// know which operand is the installed version and which is the advisory
// bound (the Comparer interface does not say, and rangeeval.go calls this
// with either in either position).
//
// The trailing numbers can be two (revised 2026-12-24): Bitnami's Java
// components carry a build number and then the package revision, jre
// 21.0.8-12-0 for BellSoft's 21.0.8+12. With the last one alone taken off,
// "21.0.8-12" went to SemVer{} and was a pre-release of the release it is,
// and every record fixed in 21.0.8 was reported on it. Every trailing
// all-digit segment is taken now.
//
// How two tails of one release order is read off the feed, which is written
// for Bitnami's own comparer (github.com/bitnami/go-version: everything
// after the release is a "revision", one number compared as a number,
// anything else as text, and text above a number):
//
//   - One number each: as numbers, as before.
//   - Two or more each, the same count: as text. BIT-java-2026-114820 states
//     [21.0.0, 21.0.13-1115-0) and then [21.0.13-25-0, 21.0.13-35-0), with
//     21.0.13-11-0 affected: 11-0 < 1115-0 < 25-0 < 35-0 is the order of the
//     text and of nothing else. 1115 is no build count: the component
//     21.0.13-1115-0 is BellSoft's 21.0.13.1+5, by its own release file.
//   - Different counts: no order. A one-number bound on Java is a fourth
//     version component (21.0.13-1 is 21.0.13.1; 1.8.0-333 is 8u333), and
//     the feed states the same fix both ways: 21.0.13-1 in one record and
//     21.0.13-1115-0 in another. Against 21.0.13-1 the component
//     21.0.13-1115-0 is at the fix and the GA build 21.0.13-11-0 is below
//     it, and nothing in the two spellings says which. Bitnami's comparer
//     puts every two-number version above every one-number bound, which
//     clears the GA build. Here the pair is an error and the matcher counts
//     the record as not compared (D9), as Composer{} does for a dev- branch.
type Bitnami struct{}

func (Bitnami) Compare(a, b string) (int, error) {
	coreA, tailA := splitBitnamiTail(a)
	coreB, tailB := splitBitnamiTail(b)

	cmp, err := SemVer{}.Compare(coreA, coreB)
	if err != nil {
		return 0, fmt.Errorf("bitnami %q vs %q: %w", a, b, err)
	}
	if cmp != 0 {
		return cmp, nil
	}

	// Cores are equal. Where both sides state trailing numbers, the type's
	// comment says where each rule is read from; where either states none,
	// the rule is the one below.
	if len(tailA) > 0 && len(tailB) > 0 {
		switch {
		case len(tailA) != len(tailB):
			return 0, fmt.Errorf("bitnami: %w: %q and %q do not order (one release, with %d and %d trailing numbers, and which number is which is not stated)",
				ErrInvalid, a, b, len(tailA), len(tailB))
		case len(tailA) == 1:
			// rpmvercmp-style, not as text, so "10" sorts above "3"
			// (compareNumeric orders by digit-string LENGTH first, the same
			// rule semver.go's own core-identifier comparison uses).
			return compareNumeric(trimLeadingZeros(tailA[0]), trimLeadingZeros(tailB[0])), nil
		default:
			return strings.Compare(strings.Join(tailA, "-"), strings.Join(tailB, "-")), nil
		}
	}

	// Exactly one side carries trailing numbers, or neither does. A bare
	// fixed bound ("18.6.0") is deliberately treated as equal to ANY
	// revision of that same core ("18.6.0-3", "18.6.0-10", "21.0.8-12-0"):
	// the revision is Bitnami's own repackaging metadata, not an upstream
	// release, and an advisory that names no revision at all is naming the
	// whole build train, not "only the unrevisioned one". This is what makes
	// "18.6.0-3 at-or-above fixed 18.6.0" resolve NOT VULNERABLE, the D99
	// worked example.
	//
	// Documented trade-off: this also makes a genuine SemVer pre-release
	// with a bare numeric identifier ("1.19.0-0", measured on
	// BIT-golang-2022-32190's own "introduced" bound, one of 31 such
	// advisory strings) compare EQUAL to its own release ("1.19.0") rather
	// than strictly below it, where real SemVer orders the release above the
	// pre-release. Every real call site in this codebase only ever asks
	// "at or above" / "at or below" (rangeeval.go), for which equal and
	// strictly-above give the identical answer, so this is inert in
	// practice — but it is a real, named simplification, not an oversight.
	return 0, nil
}

// splitBitnamiTail splits s into its semver core and Bitnami's own trailing
// packaging numbers: "18.6.0-3" -> ("18.6.0", ["3"]), "21.0.8-12-0" ->
// ("21.0.8", ["12", "0"]). Every hyphen-separated segment at the end that is
// entirely digits is taken, and never the first segment, which is the core
// -- a pre-release or build-train label like "7.4-update41.0" or
// "4.0-beta1.0" (measured among the 44 advisory strings SemVer{} refuses
// outright) ends in a segment that is not all digits and is left untouched,
// so this never rescues a string D99 deliberately leaves as a skip.
func splitBitnamiTail(s string) (core string, tail []string) {
	core = s
	for {
		i := strings.LastIndexByte(core, '-')
		if i < 0 || !isNumericID(core[i+1:]) {
			return core, tail
		}
		tail = append([]string{core[i+1:]}, tail...)
		core = core[:i]
	}
}
