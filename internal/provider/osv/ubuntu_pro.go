// CVEs Canonical states for a release only under its Pro key (D53 revised).
//
// When a release leaves standard support, or a package is in universe,
// Canonical's record for a CVE carries "Ubuntu:Pro:20.04:LTS" for that
// release and no "Ubuntu:20.04:LTS" beside it. The entry is about the
// mainline package all the same: its versions list names the mainline builds
// as affected, and only the fix is an ESM build. Dropped with the other
// lineage keys (D53), it left nothing for libssl1.1 1.1.1f-1ubuntu2.24 on
// 20.04, and the scan counted the package evaluated and clean of
// CVE-2026-45447.
//
// The mainline key gets an entry of its own, open from where the Pro entry
// opens and naming no fix, because no mainline build carries one. What the
// Pro entry says about ESM builds is still not stored: an installed +esmN
// build stays not evaluated.
package osv

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
)

// ubuntuProKey is the bare Pro key, less its "Pro:" the mainline key of the
// same release. FIPS, Realtime and BlueField spell theirs with another word
// in it and must not match: those are other products, not the mainline
// package past its support.
var ubuntuProKey = regexp.MustCompile(`^Ubuntu:Pro:([0-9]{2}\.[0-9]{2}(?::LTS)?)$`)

// mainlineOfUbuntuPro is the mainline key of a bare Pro key's release.
func mainlineOfUbuntuPro(ecosystem string) (string, bool) {
	m := ubuntuProKey.FindStringSubmatch(ecosystem)
	if m == nil {
		return "", false
	}
	return "Ubuntu:" + m[1], true
}

// ubuntuLineageBuild recognises an ESM or FIPS build by its version. A copy
// of the matcher's ubuntuLineageMarker, which decides the builds a scan does
// not judge: what matters here is whether the SCAN will tell the build from a
// mainline one, so a spelling added there belongs here too.
var ubuntuLineageBuild = regexp.MustCompile(`(?i)[~+](esm|fips)[0-9]|\.fips\.[0-9]|[0-9]fips[0-9]|[0-9]esm[0-9]`)

// ubuntuWasNotAffected matches the reason of a line closed when support
// ended with the last thing the tracker said before: "ignored (end of
// standard support, was not-affected)". The state word is about the support,
// and the judgement of the package is the one after "was".
var ubuntuWasNotAffected = regexp.MustCompile(`\bwas (not-affected|DNE)\b`)

// ubuntuProLineRe reads the tracker lines ubuntuTrackerLineRe leaves that
// bear on a Pro-only pair: a release's ESM lines in each spelling the tracker
// has ("esm-infra/focal_sudo", "esm-apps-legacy/xenial_gpac",
// "trusty/esm_nginx"), and a bare line spaced otherwise than the rest
// ("trusty_nginx:  ignored"; 145 of 36.7 million, 2026-12-24). FIPS, Realtime
// and the other lineages are spelled with words it does not name.
var ubuntuProLineRe = regexp.MustCompile(
	`^(esm-(?:infra|apps)(?:-legacy)?/)?([a-z]+)(/esm)?_([A-Za-z0-9][A-Za-z0-9+.-]*):\s*(\S+)(?:\s+\((.*)\))?\s*$`)

func parseUbuntuProLine(line string) (ubuntuStanza, bool) {
	m := ubuntuProLineRe.FindStringSubmatch(line)
	if m == nil {
		return ubuntuStanza{}, false
	}
	return ubuntuStanza{release: m[2], pkg: m[4], state: m[5], reason: m[6], esm: m[1] != "" || m[3] != ""}, true
}

// addProStanzas keeps what one CVE file's parseUbuntuProLine lines say of the
// tuples that have no ordinary bare line, which is the one that decides.
//
// The ESM lines count only together. "trusty/esm_tinyproxy: not-affected"
// stands beside "esm-infra-legacy/trusty_tinyproxy: released", and a fix
// published for a build says the build was affected.
//
// Skipping the tuples that have an ordinary line, and the codenames of no
// release, saves memory and changes no answer: addUbuntuProOnly asks these
// maps only where entries has nothing, and never for a nameless release.
func (t *ubuntuTracker) addProStanzas(cve string, stanzas []ubuntuStanza) {
	esm := map[ubuntuTrackerKey]bool{}
	for _, s := range stanzas {
		release, ok := ubuntuCodenameRelease[s.release]
		if !ok {
			continue
		}
		k := ubuntuTrackerKey{cve: cve, pkg: s.pkg, release: release}
		if _, ok := t.entries[k]; ok {
			continue
		}
		if !s.esm {
			t.irregular[k] = ubuntuTrackerEntry{state: s.state, reason: s.reason}
			continue
		}
		not := s.state == "not-affected" || ubuntuWasNotAffected.MatchString(s.reason)
		if before, seen := esm[k]; seen {
			not = not && before
		}
		esm[k] = not
	}
	for k, not := range esm {
		if _, ok := t.irregular[k]; not && !ok {
			t.esmNotAffected[k] = true
		}
	}
}

// addUbuntuProOnly appends to out the mainline entries raw's Pro entries
// stand for, and reports whether it appended any. A pair of release and
// source package that has a mainline entry is left to it.
//
// Three things are left as they were, dropped and counted, because the data
// does not support a mainline finding:
//
//   - The tracker's mainline line does not call the package affected
//     (not-affected, DNE, released, or a word this build does not know).
//     Without the tracker nobody can ask, so nothing is made. With no
//     mainline line for the release its ESM lines are all the tracker says,
//     and not-affected on every one of them is refused too: "esm-infra/
//     focal_sudo: not-affected", where the record lists focal's mainline sudo
//     (CVE-2026-155025). An ESM line gives no fix state, which would be about
//     the ESM build.
//   - The Pro entry's list names no mainline build. The list is where the
//     record says a mainline build is affected at all.
//   - The Pro range ends at a build no marker tells from a mainline one.
//     Canonical's ESM kernels and openjdk builds are versioned as mainline
//     ones are (5.4.0-216.236), so a scan judges them on the mainline key,
//     and an open range there would report a system at the fix as vulnerable.
//
// The range carries no reason beyond its state: advisory.Range has no place
// for one (ubuntuFixState), so that the fix is in Ubuntu Pro is not said.
// The versions list is not copied. The open range holds every build in it,
// and the lists are most of the 6 GB D53 declined to store.
func addUbuntuProOnly(out *advisory.Advisory, raw []rawAffected, perEntry bool, cve string, tracker *ubuntuTracker, st *stats) bool {
	// USN: a notice is folded into the findings of its CVEs (D172), and the
	// CVEs' own records are what this reads.
	if tracker == nil || !strings.HasPrefix(out.ID, "UBUNTU-CVE-") {
		return false
	}
	type pair struct{ key, name string }
	mainline := map[pair]bool{}
	pro := map[pair][]rawAffected{}
	var order []pair
	for _, ra := range raw {
		if ra.Package.Name == "" {
			continue
		}
		if mainlineUbuntuKey.MatchString(ra.Package.Ecosystem) {
			mainline[pair{ra.Package.Ecosystem, ra.Package.Name}] = true
			continue
		}
		if key, ok := mainlineOfUbuntuPro(ra.Package.Ecosystem); ok {
			p := pair{key, ra.Package.Name}
			if pro[p] == nil {
				order = append(order, p)
			}
			pro[p] = append(pro[p], ra)
		}
	}
	added := false
	for _, p := range order {
		if mainline[p] {
			continue
		}
		if cve == "" {
			// The record names no CVE in `upstream`, so its line in the
			// tracker cannot be asked for (about 0.01% of Ubuntu records
			// name none; whether any of them is Pro-only was not measured).
			// Refused as before, and counted: returned before this loop,
			// such a pair was in neither count of the build's line (the
			// final review, 2026-12-25).
			st.refuseUbuntuPro("no CVE named in upstream")
			continue
		}
		release, _ := ubuntuReleaseFromEcosystem(p.key)
		entry, found := tracker.lookup(cve, p.name, release)
		if !found {
			k := ubuntuTrackerKey{cve: cve, pkg: p.name, release: release}
			if tracker.esmNotAffected[k] {
				st.refuseUbuntuPro("not-affected on the ESM line")
				continue
			}
			entry, found = tracker.irregular[k]
		}
		state, affected := ubuntuFixState(entry.state)
		if found && !affected {
			st.refuseUbuntuPro(entry.state)
			continue
		}
		if ubuntuWasNotAffected.MatchString(entry.reason) {
			st.refuseUbuntuPro("not affected before support ended")
			continue
		}
		ranges, why := openedForMainline(pro[p], state)
		if why != "" {
			st.refuseUbuntuPro(why)
			continue
		}
		// One entry for the pair: Canonical lists the same package twice
		// when it published two ESM fixes for the CVE (7 pairs, 2026-12-24).
		out.Affected = append(out.Affected, advisory.Affected{
			Severity:  entrySeverity(perEntry, pro[p][0].Severity),
			Ecosystem: p.key,
			Name:      p.name,
			Ranges:    ranges,
		})
		added = true
		st.countUbuntuPro(state)
	}
	return added
}

// openedForMainline is the Pro entries' ranges with their starts kept and
// their ends taken off, or why they cannot be read that way.
func openedForMainline(entries []rawAffected, state advisory.FixState) ([]advisory.Range, string) {
	var ranges []advisory.Range
	// A set, because the events are the record's to number.
	type opening struct {
		typ   advisory.RangeType
		event advisory.Event
	}
	seen := map[opening]bool{}
	names := false
	for _, ra := range entries {
		names = names || slices.ContainsFunc(ra.Versions, func(v string) bool { return !ubuntuLineageBuild.MatchString(v) })
		for _, rr := range ra.Ranges {
			for _, ev := range rr.Events {
				for _, end := range []string{ev.Fixed, ev.LastAffected, ev.Limit} {
					if end != "" && !ubuntuLineageBuild.MatchString(end) {
						return nil, "range ends at a build without an ESM marker"
					}
				}
				if ev.Introduced == "" {
					continue
				}
				opened := advisory.Range{
					Type:     advisory.RangeType(strings.ToUpper(rr.Type)),
					Events:   []advisory.Event{{Introduced: ev.Introduced}},
					FixState: state,
				}
				if o := (opening{opened.Type, opened.Events[0]}); !seen[o] {
					seen[o] = true
					ranges = append(ranges, opened)
				}
			}
		}
	}
	if !names || len(ranges) == 0 {
		return nil, "no mainline build named as affected"
	}
	return ranges, ""
}

// countUbuntuPro and refuseUbuntuPro are nil-safe like countWithdrawn: a
// withdrawn record is converted again with no stats.
func (s *stats) countUbuntuPro(state advisory.FixState) {
	if s == nil {
		return
	}
	if s.UbuntuProMade == nil {
		s.UbuntuProMade = map[string]int{}
	}
	s.UbuntuProMade[state.String()]++
}

func (s *stats) refuseUbuntuPro(why string) {
	if s == nil {
		return
	}
	if s.UbuntuProRefused == nil {
		s.UbuntuProRefused = map[string]int{}
	}
	s.UbuntuProRefused[why]++
}

// ubuntuProLine is the build log's account of both.
func (s stats) ubuntuProLine() string {
	return fmt.Sprintf("ubuntu pro-only CVEs (D53 revised): %d mainline entr(y/ies) made with no fixed version, by fix state: %s; "+
		"%d pair(s) of release and package refused, by reason: %s",
		sumCounts(s.UbuntuProMade), countSummary(s.UbuntuProMade),
		sumCounts(s.UbuntuProRefused), countSummary(s.UbuntuProRefused))
}

func sumCounts(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}
