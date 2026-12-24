package osv

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// rockyFamily and almaFamily are the two archives the repair joins.
const (
	rockyFamily = "Rocky Linux"
	almaFamily  = "AlmaLinux"
)

// rockyEpochs gives a Rocky Linux bound the two-digit epoch its build has.
//
// OSV.dev's copy of the Rocky records has lost the first digit of every
// two-digit epoch: bind 32 is written 2, dhcp 12 is 2, qemu-kvm 15, 17 and 18
// are 5, 7 and 8, libpcap 14 is 4. rpm compares the epoch first, so every
// installed build is above every such fix, and bind on Rocky was clean of
// everything with nothing skipped or counted. Rocky's own records state the
// epochs right; the digit is lost on the way to OSV. On 2026-12-24 that was
// 533 of 53,908 bounds, and no bound had an epoch of ten or more.
//
// AlmaLinux rebuilds the same sources, and its archive, which this build reads
// anyway, states the epochs whole. A Rocky bound of epoch d is given
// AlmaLinux's when AlmaLinux states exactly one two-digit epoch ending in d,
// and never d itself, for:
//
//  1. the package of that name on the same major release; failing any,
//  2. the packages named <name>-* on that major at the same upstream version,
//     from a record whose title names <name>. Rocky names a source package
//     (dhcp) where AlmaLinux names only the binaries built from it
//     (dhcp-client), and an errata's title names the sources it is for. The
//     name alone is not enough: foo-bar can be a source of its own, with its
//     own epoch. Failing any,
//  3. the packages of the same build in the same Rocky record, by 1 or 2
//     (bind-debuginfo beside bind: AlmaLinux lists no debug packages).
//
// Measured against every record Rocky's own endpoint serves (Apollo,
// 2026-12-24): 533 repaired, all right, and no bound left alone was a damaged
// one, but for some 240 whose build Apollo does not list, which were compared
// with nothing. Anything less than one agreeing answer leaves the bound as OSV
// states it, and is counted.
//
// When OSV.dev repairs its copy, a bound arrives with its two digits and this
// finds nothing to do.
type rockyEpochs struct {
	// byName is keyed major, package; byFamily is keyed major, source name,
	// upstream version. Each holds the distinct epochs AlmaLinux states.
	byName   map[[2]string][]int
	byFamily map[[3]string][]int

	bounds, repaired, stated, disagree, unknown, unknownNonzero int
}

// observe notes the epochs one record of AlmaLinux's archive states. It reads
// the record as it came: convert drops the bug-fix and enhancement advisories,
// and their builds have epochs like any other's.
func (e *rockyEpochs) observe(data []byte) error {
	var r struct {
		Withdrawn *time.Time    `json:"withdrawn"`
		Summary   string        `json:"summary"`
		Affected  []rawAffected `json:"affected"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return fmt.Errorf("decode for its epochs: %w", err)
	}
	if r.Withdrawn != nil {
		return nil
	}
	if e.byName == nil {
		e.byName, e.byFamily = map[[2]string][]int{}, map[[3]string][]int{}
	}
	titled := titleWords(r.Summary)
	for _, a := range r.Affected {
		major, ok := strings.CutPrefix(a.Package.Ecosystem, almaFamily+":")
		if !ok {
			// Another ecosystem's key is no release number, so nothing would
			// ask for it; it is only not kept.
			continue
		}
		name := a.Package.Name
		source, sourced := sourceInTitle(name, titled)
		for _, rng := range a.Ranges {
			for _, ev := range rng.Events {
				for _, v := range []string{ev.Introduced, ev.Fixed, ev.LastAffected} {
					if v == "" || v == "0" {
						continue
					}
					epoch, version, ok := almaEpoch(v)
					if !ok {
						continue
					}
					noteEpoch(e.byName, [2]string{major, name}, epoch)
					if sourced {
						noteEpoch(e.byFamily, [3]string{major, source, version}, epoch)
					}
				}
			}
		}
	}
	return nil
}

// titleWords is an errata title in words: "bind, dhcp security update" names
// bind and dhcp. A module title's container-tools:rhel8 stays one word, since
// it names a module and no package.
func titleWords(title string) []string {
	return strings.FieldsFunc(title, func(r rune) bool { return r == ' ' || r == ',' })
}

// sourceInTitle is the source among titled that pkg is a <source>-* package
// of. The longest is taken, pkg's own name included: of "foo and foo-bar",
// foo-bar-libs is the second's.
func sourceInTitle(pkg string, titled []string) (string, bool) {
	for name := pkg; ; {
		if slices.Contains(titled, name) {
			return name, true
		}
		i := strings.LastIndexByte(name, '-')
		if i < 0 {
			return "", false
		}
		name = name[:i]
	}
}

// almaEpoch splits an AlmaLinux version into its epoch, 0 when it writes
// none, and its upstream version.
func almaEpoch(v string) (int, string, bool) {
	epoch := 0
	if e, rest, ok := strings.Cut(v, ":"); ok {
		n, err := strconv.Atoi(e)
		if err != nil {
			return 0, "", false
		}
		epoch, v = n, rest
	}
	return epoch, upstreamVersion(v), true
}

// upstreamVersion is version-release without the release.
func upstreamVersion(vr string) string {
	if i := strings.LastIndexByte(vr, '-'); i >= 0 {
		return vr[:i]
	}
	return vr
}

func noteEpoch[K comparable](m map[K][]int, k K, epoch int) {
	if !slices.Contains(m[k], epoch) {
		m[k] = append(m[k], epoch)
	}
}

// wholeEpoch is the one two-digit epoch in stated that ends in d, or false
// when d itself is stated or the two-digit ones do not agree.
func wholeEpoch(stated []int, d int) (int, bool) {
	found := 0
	for _, e := range stated {
		switch {
		case e == d:
			return 0, false
		case e >= 10 && e <= 99 && e%10 == d:
			if found != 0 {
				return 0, false
			}
			found = e
		}
	}
	return found, found != 0
}

// rockyBuild is one build in one record: what its packages share.
//
// The ecosystem is part of it, though a release's dist tag nearly always says
// the same: one record can hold two majors, and a tag is not required.
type rockyBuild struct {
	ecosystem, versionRelease string
	epoch                     int
}

// repair gives a's Rocky bounds the epochs AlmaLinux states, and counts every
// bound it read. With no AlmaLinux archive in this build it repairs nothing
// and counts them all as having no reference.
func (e *rockyEpochs) repair(a *advisory.Advisory) {
	type bound struct {
		at    *string
		build rockyBuild
		name  string
		major string
	}
	var bounds []bound
	for i := range a.Affected {
		aff := &a.Affected[i]
		major, ok := strings.CutPrefix(aff.Ecosystem, rockyFamily+":")
		if !ok {
			continue
		}
		for j := range aff.Ranges {
			for k := range aff.Ranges[j].Events {
				ev := &aff.Ranges[j].Events[k]
				for _, at := range []*string{&ev.Introduced, &ev.Fixed, &ev.LastAffected} {
					// One digit and a colon. A bound with no epoch written is
					// not one that lost a digit.
					epoch, vr, ok := strings.Cut(*at, ":")
					if !ok || len(epoch) != 1 || epoch[0] < '0' || epoch[0] > '9' {
						continue
					}
					bounds = append(bounds, bound{at: at, name: aff.Name, major: major,
						build: rockyBuild{aff.Ecosystem, vr, int(epoch[0] - '0')}})
				}
			}
		}
	}
	e.bounds += len(bounds)

	// What AlmaLinux says of each build in this record, for the packages
	// AlmaLinux does not name. A build one of whose packages it states at the
	// very epoch written here answers with that epoch too, so wholeEpoch
	// refuses it.
	builds := map[rockyBuild][]int{}
	var rest []bound
	for _, b := range bounds {
		stated := e.byName[[2]string{b.major, b.name}]
		if len(stated) == 0 {
			stated = e.byFamily[[3]string{b.major, b.name, upstreamVersion(b.build.versionRelease)}]
		}
		if len(stated) == 0 {
			rest = append(rest, b)
			continue
		}
		for _, s := range stated {
			noteEpoch(builds, b.build, s)
		}
		if whole, ok := wholeEpoch(stated, b.build.epoch); ok {
			*b.at = fmt.Sprintf("%d:%s", whole, b.build.versionRelease)
			e.repaired++
		} else if slices.Contains(stated, b.build.epoch) {
			e.stated++
		} else {
			e.disagree++
		}
	}
	for _, b := range rest {
		if whole, ok := wholeEpoch(builds[b.build], b.build.epoch); ok {
			*b.at = fmt.Sprintf("%d:%s", whole, b.build.versionRelease)
			e.repaired++
			continue
		}
		e.unknown++
		if b.build.epoch != 0 {
			e.unknownNonzero++
		}
	}
}

// String is the build log's line. A build without the AlmaLinux archive says
// so: its bounds were not looked at, which is not the same as found sound.
func (e *rockyEpochs) String() string {
	if len(e.byName) == 0 {
		return fmt.Sprintf("rocky epochs: AlmaLinux's archive is not in this build, so none of %d bound(s) "+
			"could be checked for a lost digit", e.bounds)
	}
	return fmt.Sprintf("rocky epochs: %d of %d bound(s) with a one-digit epoch given the two-digit epoch AlmaLinux states; left as published: "+
		"%d at the epoch AlmaLinux states, %d at another, %d AlmaLinux does not name (%d with an epoch above 0)",
		e.repaired, e.bounds, e.stated, e.disagree, e.unknown, e.unknownNonzero)
}

// almaBeforeRocky is the order Fetch walks the archives in: as given, with
// AlmaLinux moved ahead of Rocky Linux when a build has both, so its epochs
// are in hand while Rocky's records are converted. What is stored does not
// depend on the order otherwise (revisions).
func almaBeforeRocky(ecosystems []string) []string {
	alma, rocky := slices.Index(ecosystems, almaFamily), slices.Index(ecosystems, rockyFamily)
	if rocky < 0 || alma < rocky {
		return ecosystems
	}
	out := slices.Delete(slices.Clone(ecosystems), alma, alma+1)
	return slices.Insert(out, rocky, almaFamily)
}
