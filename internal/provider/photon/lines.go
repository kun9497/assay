package photon

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/version"
)

// Photon 5 is several releases under one name. Its spec tree builds one
// package twice where they differ (SPECS/90/glibc beside SPECS/glibc, each
// gated on photon_subrelease): one side stays on the old upstream version
// (openssl 3.0.18-2), rebuilt there as a branch release where it must be
// (glibc 2.36-23.1.1), and the other moves on (glibc 2.43-3, openssl 3.5.7-2). The feed has no field for
// the release, so it lists every line's fix under one (CVE, package). Each
// was stored as [0, fix), which is the highest one alone deciding: a build
// with its own line's fix was reported until it reached another line's. The
// official photon:5.0-20260214 image had 39 such findings, and kernel
// 6.1.177-1 had 649, most of them for the 6.12 kernel's fixes (review of
// 3c259232, distro-G3).
//
// Taking the lowest fix instead clears builds that are not fixed: glibc
// 2.43-6 is above 2.36-23, and the fix its own line got is 2.43-7. So a fix
// keeps its range and opens it where its own line starts.
//
// A line is read from the version string, the only place the feed says it:
//
//   - the first two numbers of the upstream version. 6.1 and 6.12, 3.0 and
//     3.5, 2.36 and 2.43 are two lines; 6.1.158 and 6.1.177 are one. Two fixes
//     of one line leave the higher one deciding, as before: Photon has listed
//     a first build that did not hold the fix (linux 6.1.174-2 for
//     CVE-2026-43083, whose changelog names it at 6.1.175-8; dnsmasq 2.90-4.1,
//     fixed at 2.90-4.2), and nothing in the feed tells that from a fix merely
//     listed twice.
//   - the shape of the release. A plain number (2.36-22) is the main line; a
//     dotted one (2.36-23.1.1) is a branch cut from the build its first number
//     names. Within the highest version a series states, a branch cut at or
//     above the main line's fix says nothing about the main line, and a
//     branch's fix says nothing about main builds later than the one it was
//     cut from (seriesRanges: only a fix at that version is the main fix).
//
// A sub-release build above its own line's last stated fix belongs to neither
// answer, and is stored as undetermined (uncertainBuilds).
//
// Checked against Photon's own spec changelogs and source tree (branch 5.0,
// 2026-12-24) for every build the changelogs list: no build this clears is
// one they call unfixed.

// maxLineNumber bounds the version and release numbers a line is read from,
// far above any real one and far below where adding one would overflow.
const maxLineNumber = 1 << 30

// versionShape is a res_ver whose line can be read: two leading numbers in
// the version, a release of numbers and dots, and the dist tag when there is
// one. Every fix of the 2026-12-13 database has this release shape.
var versionShape = regexp.MustCompile(`^(([0-9]+)\.([0-9]+)[^:-]*)-([0-9]+)((?:\.[0-9]+)*)(?:\.ph[0-9]+)?$`)

// lineFix is one stated fix with its line read.
type lineFix struct {
	evr          string
	upstream     string // the whole upstream version
	major, minor int
	release      int  // the release's first number
	branch       bool // more numbers follow it
}

func readLineFix(evr string) (lineFix, bool) {
	m := versionShape.FindStringSubmatch(evr)
	if m == nil {
		return lineFix{}, false
	}
	f := lineFix{evr: evr, upstream: m[1], branch: m[5] != ""}
	for _, n := range []struct {
		to *int
		s  string
	}{{&f.major, m[2]}, {&f.minor, m[3]}, {&f.release, m[4]}} {
		v, err := strconv.Atoi(n.s)
		if err != nil || v > maxLineNumber {
			return lineFix{}, false
		}
		*n.to = v
	}
	return f, true
}

// subRelease is the release shape of Photon 5's sub-release line, "0.0.1":
// no main build has a release of 0 (none in the feed).
func (f lineFix) subRelease() bool { return f.branch && f.release == 0 }

func (f lineFix) sameSeries(g lineFix) bool { return f.major == g.major && f.minor == g.minor }

// rangesFor is one range per stated fix of one (CVE, package), lowest first,
// each opening where that fix's line does. lines reports whether any opened
// above 0, and read whether the lines could be told at all: when one version
// has no line to read, or the RPM comparer refuses one, every range opens at 0
// as it did before.
//
// known is every fix the feed states for the package, for whatever CVE: the
// versions a sub-release build of it is known to have (uncertainBuilds). The
// ranges that say undetermined come last and carry a fix state.
func rangesFor(versions, known []string) (ranges []advisory.Range, lines, read bool) {
	fixes := make([]lineFix, 0, len(versions))
	for _, v := range versions {
		f, ok := readLineFix(v)
		if _, err := (version.RPM{}).Compare(v, v); !ok || err != nil {
			return fromZero(versions), false, len(versions) == 1
		}
		fixes = append(fixes, f)
	}
	sort.SliceStable(fixes, func(i, j int) bool { return rpmCompare(fixes[i].evr, fixes[j].evr) < 0 })

	all := fixes
	start := "0"
	for len(fixes) > 0 {
		n := 1
		for n < len(fixes) && fixes[n].sameSeries(fixes[0]) {
			n++
		}
		var rs []advisory.Range
		rs, start = seriesRanges(fixes[:n], start)
		for _, r := range rs {
			// A start must not sort above the fix it opens for, and rpm
			// puts a pre-release below its release: "3.6~rc1-1" is below
			// "3.6", where the series above 3.5 opens. Stored so, the range
			// closed under its start and never again, and every build from
			// 3.6 on was reported with no fix (the final review,
			// 2026-12-25). No line is read from such a key: every range
			// opens at 0, as it did before lines were read.
			//
			// Above, not at: a start equal to its fix is an empty window,
			// which the range evaluation judges empty (D154), and an
			// untagged main fix one release above a branch is written so
			// ("1.22.7-2" after "1.22.7-1.1.ph5"). Taken for an inverted
			// range, it sent the key back to 0 and the branch build at its
			// own fix was reported (the review of the corrections).
			//
			// What this does not close: an unfixed pre-release of the next
			// series ("3.6~rc0" under fixes 3.5.7-2 and 3.6.1-1) is in no
			// range, where every range from 0 held it. Photon 5's repository
			// lists no version written with a tilde (2,143 packages,
			// 2026-12-24); D96 records it.
			if in := r.Events[0].Introduced; in != "0" && rpmCompare(in, r.Events[1].Fixed) > 0 {
				return fromZero(versions), false, len(versions) == 1
			}
			lines = lines || r.Events[0].Introduced != "0"
		}
		ranges = append(ranges, rs...)
		fixes = fixes[n:]
	}
	return withUncertain(ranges, uncertainBuilds(all, known)), lines, true
}

// buildSpan is the builds from lo up to, and without, hi.
type buildSpan struct{ lo, hi string }

// uncertainBuilds is the builds of one (CVE, package) the feed's fixes do not
// decide (owner's decision B7, 2026-12-28).
//
// The sub-release line's builds carry a release of "0.x", and the feed does
// not name the line. Once the line has a stated fix (16.15-0.0.1), its later
// builds (16.16-0.0.1) sort among the main line's and below the main line's
// own fix (16.16-1). Held to that, they were reported for what their line had
// fixed, and an upgrade within the line added 26 findings; nothing in the feed
// says they are clean either. So from the line's last stated fix on, its
// builds below another line's fix are undetermined (D188).
//
// They are named by version, since only the release tells the two lines
// apart: "V-0" to "V-1" is every sub-release build of V and no main one, for
// every V the feed states for the package. Where no other line has a fix under
// the same first number (nodejs 22.23.5-0.0.1 beside 26.13.1-1), every later
// version up to the next first number is: whichever line such a build is of,
// the only fix stated beside it is one it is above.
func uncertainBuilds(fixes []lineFix, known []string) []buildSpan {
	last := -1
	for i, f := range fixes {
		if f.subRelease() {
			last = i
		}
	}
	if last < 0 || last == len(fixes)-1 {
		return nil
	}
	sub, above := fixes[last], fixes[last+1:]
	spans := []buildSpan{{sub.evr, sub.upstream + "-1"}}
	alone := true // no other line's fix above under the same first number
	for _, f := range above {
		alone = alone && f.major != sub.major
	}
	if alone {
		// "22.23.5.0" is above every build of 22.23.5 and at or below every
		// later version of 22.
		spans = append(spans, buildSpan{sub.upstream + ".0", fmt.Sprint(sub.major + 1)})
	}
	var versions []string
	for _, k := range known {
		f, ok := readLineFix(k)
		if !ok || rpmCompare(f.upstream, sub.upstream) <= 0 || alone && f.major == sub.major {
			continue
		}
		if _, err := (version.RPM{}).Compare(k, k); err != nil {
			continue
		}
		versions = append(versions, f.upstream)
	}
	sort.SliceStable(versions, func(i, j int) bool { return rpmCompare(versions[i], versions[j]) < 0 })
	for i, v := range versions {
		if i == 0 || rpmCompare(versions[i-1], v) != 0 {
			spans = append(spans, buildSpan{v + "-0", v + "-1"})
		}
	}
	return spans
}

// withUncertain takes spans, which are in order and apart, out of the ranges
// that hold them, and adds one undetermined range for each that any did. A
// range is cut with OSV's limit, so each piece still names its own fix; one
// that closes at a sub-release fix lies below every span.
func withUncertain(ranges []advisory.Range, spans []buildSpan) []advisory.Range {
	if len(spans) == 0 {
		return ranges
	}
	opens := make([]string, len(spans)) // where the undetermined range of a span opens, "" for none
	var out []advisory.Range
	for _, r := range ranges {
		start, fix := r.Events[0].Introduced, r.Events[1].Fixed
		for i, s := range spans {
			lo := s.lo
			if start != "0" && rpmCompare(start, lo) > 0 {
				lo = start
			}
			if rpmCompare(lo, s.hi) >= 0 || rpmCompare(lo, fix) >= 0 {
				continue
			}
			if opens[i] == "" || rpmCompare(lo, opens[i]) < 0 {
				opens[i] = lo
			}
			if lo != start {
				piece := rangeOf(start, fix)
				piece.Events = append(piece.Events, advisory.Event{Limit: lo})
				out = append(out, piece)
			}
			start = s.hi
		}
		// The version of the main line's own fix ends its span at "V-1",
		// which an untagged fix "V-1" is: nothing is left to hold.
		if start == "0" || rpmCompare(start, fix) < 0 {
			out = append(out, rangeOf(start, fix))
		}
	}
	for i, s := range spans {
		if opens[i] != "" {
			out = append(out, advisory.Range{
				Type:     advisory.RangeEcosystem,
				Events:   []advisory.Event{{Introduced: opens[i]}, {Limit: s.hi}},
				FixState: advisory.FixStateUndetermined,
			})
		}
	}
	return out
}

// fromZero is one range per stated fix, each opening at 0: what a key is
// given when no line can be read from it.
func fromZero(versions []string) []advisory.Range {
	ranges := make([]advisory.Range, 0, len(versions))
	for _, v := range versions {
		ranges = append(ranges, rangeOf("0", v))
	}
	return ranges
}

// seriesRanges is the ranges of one series' fixes, in rpm's order, the first
// line among them opening at start; next is where the series above opens.
//
// The main line's fix that decides is the highest plain release of the
// series' highest version. A branch below it is a line of its own, and what
// follows opens at the main build after the one it was cut from.
func seriesRanges(fixes []lineFix, start string) (ranges []advisory.Range, next string) {
	top := fixes[len(fixes)-1]
	atTop := func(f lineFix) bool { return rpmCompare(f.upstream, top.upstream) == 0 }
	main := -1
	for _, f := range fixes {
		if atTop(f) && !f.branch {
			main = max(main, f.release)
		}
	}
	for i, f := range fixes {
		if main >= 0 && f.branch && atTop(f) && f.release >= main {
			// Cut from a build that has the main line's fix: this one speaks
			// of its own branch, whose builds sort above "N.0" while the main
			// build N sorts below it.
			ranges = append(ranges, rangeOf(fmt.Sprintf("%s-%d.0", f.upstream, f.release), f.evr))
			continue
		}
		ranges = append(ranges, rangeOf(start, f.evr))
		lastOfBranch := i == len(fixes)-1 || !fixes[i+1].branch || fixes[i+1].release != f.release
		if f.branch && atTop(f) && f.release < main && lastOfBranch {
			start = fmt.Sprintf("%s-%d", f.upstream, f.release+1)
		}
	}
	if main < 0 {
		// Branch builds alone: the main line has stated no fix here, so its
		// builds are held to the next series'.
		return ranges, fmt.Sprintf("%s-%d", top.upstream, top.release+1)
	}
	return ranges, fmt.Sprintf("%d.%d", top.major, top.minor+1)
}

func rangeOf(introduced, fixed string) advisory.Range {
	return advisory.Range{
		Type:   advisory.RangeEcosystem,
		Events: []advisory.Event{{Introduced: introduced}, {Fixed: fixed}},
	}
}

// rpmCompare orders two versions rangesFor has already had the comparer read.
func rpmCompare(a, b string) int {
	c, _ := (version.RPM{}).Compare(a, b)
	return c
}
