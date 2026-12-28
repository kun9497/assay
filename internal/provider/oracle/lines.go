package oracle

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// Oracle builds one package name for more than one repository. Its KVM stack
// (kvm_utils on OL7, OL9 and OL10, kvm_appstream on OL8) holds qemu, libvirt
// and edk2 builds of its own, under the names AppStream uses and at a higher
// epoch: qemu-kvm is 17 in OL9's AppStream and 30 to 32 in kvm_utils. An
// epoch outranks the whole version, so an ELSA the KVM stack alone needed,
// stored as [0, 30:7.2.0-15.el9), held every AppStream build there will ever
// be: the newest qemu-guest-agent was reported for CVEs it does not have,
// with an older upstream version as the fix (review of 3c259232, distro-G2).
//
// D144's windows separate two fixes of ONE CVE. They say nothing when one
// line alone was fixed, which is this case, so the lines are read from the
// whole corpus and a window opens no lower than its own line does.
//
// An epoch also rises within one line: podman went 2, 4, 5, 6 in OL9's
// AppStream, and there a build at the old epoch IS below the newer fix. Two
// facts every definition states tell the two apart, and no package or
// repository is named here:
//
//   - its issue date: a line that is still fixed at the lower epoch after the
//     higher one appeared has not moved to it;
//   - the repositories it was published to (channelOf): the later fix names
//     one the higher epoch was never published to, and the other way round. A
//     straggling fix of an epoch its own repository has left behind (qemu 12
//     beside 15 in OL7's kvm_utils) fails this half.
//
// Measured on the archive of 2026-12-24 (11,526 definitions, every one dated,
// every one of two or more epochs naming its repositories): 110 names state
// fixes at more than one epoch on one release, and the repositories' own
// metadata agrees with every pair this calls two lines.

// lineKey is the granularity a line is read at: D144's groups without the CVE.
type lineKey struct {
	major int
	pkg   string
	scope string // scopeKey: module stream and architecture
}

// epochFixes is what one name's fixes at one epoch state together.
type epochFixes struct {
	first    string // earliest issue date
	channels map[string]bool
	fixes    []publishedFix
	// unstated marks an epoch one of whose fixes names no repository or no
	// date. Nothing can be concluded from what the others name, so it is
	// never told apart from another epoch.
	unstated bool
}

type publishedFix struct {
	issued   string
	channels map[string]bool
}

// channelOf reads the repository an affected_cpe_list entry names for one
// Oracle Linux major: "cpe:/a:oracle:linux:9::kvm_utils" is kvm_utils of 9.
// An entry with a point release in the field between them
// ("...:linux:9:4:appstream_patch") is a frozen copy of a repository the same
// definition names as well, so a fix published into 9.4's copy and another
// into 9.5's are not two repositories; it is left out. So is a copy that has
// the update level in its own name (u3_security_validation, u6_patch): 16
// fixes of OL9, 12 of OL7 and 7 of OL8 name such a copy alone, and one of
// them at an epoch AppStream had left behind would have shown a second line
// there. A fix with no other entry then names no repository, and its epoch is
// never told apart (epochFixes.unstated). So is another product's entry
// (exadata_dbserver).
func channelOf(cpe string) (major int, channel string, ok bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(cpe), "cpe:/a:oracle:linux:")
	if !ok {
		return 0, "", false
	}
	maj, channel, ok := strings.Cut(rest, "::")
	if !ok || channel == "" || updateLevelCopy.MatchString(channel) {
		return 0, "", false
	}
	major, err := strconv.Atoi(maj)
	if err != nil {
		return 0, "", false
	}
	return major, channel, true
}

// updateLevelCopy is a repository name that begins with an update level.
var updateLevelCopy = regexp.MustCompile(`^u[0-9]+_`)

// issuedDate is s when it is a date, else "": the dates are compared as text,
// which orders only this one spelling.
func issuedDate(s string) string {
	s = strings.TrimSpace(s)
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return ""
	}
	return s
}

// epochOf is an EVR's epoch, 0 when it states none, as rpm reads it.
func epochOf(evr string) int {
	i := strings.IndexByte(evr, ':')
	if i < 0 {
		return 0
	}
	n, err := strconv.Atoi(evr[:i])
	if err != nil {
		return 0
	}
	return n
}

// lineFloors is the lowest epoch each (name, epoch) fix may judge, for the
// fixes that belong to a line above another one; every other fix is absent
// and judges from 0 as it always did.
//
// The floor is the first epoch above the line below, not the first epoch the
// upper line is known to use. The two hold the same published builds today,
// and the wider one keeps reporting a build of an epoch no fix has named yet
// (qemu-kvm-device-usb-host was published at epoch 30 and first fixed at 31).
//
// A line is a property of the build, so the packages an ELSA fixes at one EVR
// share it. Several have no history of their own to read it from: OL9's
// python3-libvirt has been fixed for the KVM stack only, and AppStream's
// libvirt-lock-sanlock has had no fix since the stack appeared.
//
// The second result is, for each fix with a floor, the epochs under it that
// the archive states a fix at (namedBelow).
func lineFloors(defs []resolvedDef) (floors map[lineKey]map[int]int, named map[lineKey]map[int]map[int]bool) {
	history := map[lineKey]map[int]*epochFixes{}
	for _, d := range defs {
		for major, pkgs := range d.perMajor {
			for pkg, scopes := range pkgs {
				for scope, evrs := range scopes {
					k := lineKey{major, pkg, scope}
					if history[k] == nil {
						history[k] = map[int]*epochFixes{}
					}
					for evr := range evrs {
						history[k][epochOf(evr)] = history[k][epochOf(evr)].with(d.issued, d.channels[major])
					}
				}
			}
		}
	}

	direct := map[lineKey]map[int]int{}
	shown := map[lineKey]map[int]bool{} // the epochs whose floor the package's own history shows
	for k, epochs := range history {
		for e := range epochs {
			if f := floorOf(epochs, e); f > 0 {
				if direct[k] == nil {
					direct[k] = map[int]int{}
				}
				direct[k][e] = f
				if shown[k] == nil {
					shown[k] = map[int]bool{}
				}
				shown[k][e] = true
			}
		}
	}

	// The packages beside one that has a floor, at the same EVR in the same
	// definition. The lowest floor offered is taken, and a definition that
	// offers none withdraws it: the epoch is then not one line's alone.
	shared := map[lineKey]map[int]int{}
	for _, d := range defs {
		for major, pkgs := range d.perMajor {
			type build struct{ scope, evr string }
			offered := map[build]int{}
			for pkg, scopes := range pkgs {
				for scope, evrs := range scopes {
					for evr := range evrs {
						f := direct[lineKey{major, pkg, scope}][epochOf(evr)]
						b := build{scope, evr}
						if f > 0 && (offered[b] == 0 || f < offered[b]) {
							offered[b] = f
						}
					}
				}
			}
			for pkg, scopes := range pkgs {
				for scope, evrs := range scopes {
					k := lineKey{major, pkg, scope}
					for evr := range evrs {
						e := epochOf(evr)
						if direct[k][e] > 0 {
							continue
						}
						if shared[k] == nil {
							shared[k] = map[int]int{}
						}
						f := offered[build{scope, evr}]
						if had, ok := shared[k][e]; ok {
							f = min(f, had)
						}
						shared[k][e] = f
					}
				}
			}
		}
	}
	for k, byEpoch := range shared {
		for e, f := range byEpoch {
			if f == 0 || cutsOwnLine(history[k], e, f) {
				continue
			}
			if direct[k] == nil {
				direct[k] = map[int]int{}
			}
			direct[k][e] = f
		}
	}
	return direct, namedBelow(defs, history, direct, shown)
}

// namedBelow is, for each fix with a floor, the epochs under the floor the
// archive states a fix at: for the package itself, or for one built beside it
// whose own history shows the line (shown). Those are the lines the floor was
// opened above, and the fix says nothing of their builds. An epoch under the
// floor that is not among them is of a line the archive never speaks of.
func namedBelow(defs []resolvedDef, history map[lineKey]map[int]*epochFixes, floors map[lineKey]map[int]int,
	shown map[lineKey]map[int]bool) map[lineKey]map[int]map[int]bool {
	named := map[lineKey]map[int]map[int]bool{}
	add := func(k lineKey, e int, from map[int]*epochFixes) {
		if named[k] == nil {
			named[k] = map[int]map[int]bool{}
		}
		if named[k][e] == nil {
			named[k][e] = map[int]bool{}
		}
		for lo := range from {
			if lo < floors[k][e] {
				named[k][e][lo] = true
			}
		}
	}
	for k, byEpoch := range floors {
		for e := range byEpoch {
			add(k, e, history[k])
		}
	}
	for _, d := range defs {
		for major, pkgs := range d.perMajor {
			type build struct{ scope, evr string }
			beside := map[build][]lineKey{}
			for pkg, scopes := range pkgs {
				k := lineKey{major: major, pkg: pkg}
				for scope, evrs := range scopes {
					k.scope = scope
					for evr := range evrs {
						if shown[k][epochOf(evr)] {
							beside[build{scope, evr}] = append(beside[build{scope, evr}], k)
						}
					}
				}
			}
			for b, siblings := range beside {
				e := epochOf(b.evr)
				for pkg, scopes := range pkgs {
					k := lineKey{major, pkg, b.scope}
					if !scopes[b.scope][b.evr] || floors[k][e] == 0 {
						continue
					}
					for _, s := range siblings {
						add(k, e, history[s])
					}
				}
			}
		}
	}
	return named
}

// unnamedBuilds is the builds under a line's floor whose epoch no fix names,
// as undetermined ranges (owner's decision B7, 2026-12-28). Held to the
// line's fixes until 2026-12-24 and clean of them after, `qemu-common`
// 2:2.0.0 of Oracle 7's developer_EPEL is of a line no definition speaks of:
// whether the fix concerns it is what the archive does not say (D188).
//
// named always holds the epoch just under the floor, which is where the
// floor comes from, so the last named epoch ends the last range.
func unnamedBuilds(named map[int]bool) []advisory.Range {
	var out []advisory.Range
	span := func(from, to int) { // the epochs from..to-1
		if from >= to {
			return
		}
		start := "0"
		if from > 0 {
			start = strconv.Itoa(from) + ":0"
		}
		out = append(out, advisory.Range{
			Type:     advisory.RangeEcosystem,
			Events:   []advisory.Event{{Introduced: start}, {Limit: strconv.Itoa(to) + ":0"}},
			FixState: advisory.FixStateUndetermined,
		})
	}
	from := 0
	for _, e := range slices.Sorted(maps.Keys(named)) {
		span(from, e)
		from = e + 1
	}
	return out
}

// with adds one fix to an epoch's, which may not exist yet.
func (h *epochFixes) with(issued string, channels map[string]bool) *epochFixes {
	if h == nil {
		h = &epochFixes{first: issued, channels: map[string]bool{}}
	}
	if issued == "" || len(channels) == 0 {
		h.unstated = true
	}
	h.first = min(h.first, issued)
	for c := range channels {
		h.channels[c] = true
	}
	h.fixes = append(h.fixes, publishedFix{issued, channels})
	return h
}

// floorOf is the first epoch above the highest one that is another line's
// beside e's, or 0 when there is none.
func floorOf(epochs map[int]*epochFixes, e int) int {
	below := -1
	for lo := range epochs {
		if lo < e && lo > below && twoLines(epochs[lo], epochs[e]) {
			below = lo
		}
	}
	if below < 0 || cutsOwnLine(epochs, e, below+1) {
		return 0
	}
	return below + 1
}

// twoLines reports whether a name's fixes at a lower epoch and at a higher
// one are two lines built side by side: the lower one was fixed again after
// the higher appeared, in a repository the higher was never published to, and
// the higher has a repository the lower was never published to.
func twoLines(lower, higher *epochFixes) bool {
	if lower.unstated || higher.unstated || !names(higher.channels, lower.channels) {
		return false
	}
	for _, f := range lower.fixes {
		if f.issued > higher.first && names(f.channels, higher.channels) {
			return true
		}
	}
	return false
}

// names reports whether a holds a repository b does not.
func names(a, b map[string]bool) bool {
	for c := range a {
		if !b[c] {
			return true
		}
	}
	return false
}

// cutsOwnLine reports whether opening epoch e's fixes at floor would leave
// out an epoch that may be an earlier one of e's own line: one below the
// floor that is not a line beside e's and was published to a repository e was
// published to. The fixes then keep judging from 0.
func cutsOwnLine(epochs map[int]*epochFixes, e, floor int) bool {
	for lo, h := range epochs {
		if lo >= floor || twoLines(h, epochs[e]) {
			continue
		}
		if h.unstated || epochs[e].unstated {
			return true
		}
		for c := range h.channels {
			if epochs[e].channels[c] {
				return true
			}
		}
	}
	return false
}
