package arch

import (
	"fmt"
	"regexp"
	"slices"
	"sort"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider/buildepoch"
	"github.com/kun9497/assay/internal/store"
)

// row is one AVG (Arch Vulnerability Group) entry in the JSON array
// security.archlinux.org/issues/all.json serves. The feed is a flat array
// of these, no wrapper object, no per-record date field, no nesting beyond
// the two string slices below (measured 2026-08-26 against the live feed,
// 2,444 records) -- unlike Photon's per-major files, there is exactly ONE
// of these across all of Arch.
//
// Two fields the upstream sends and this struct does not decode:
//
//   - severity is a WORD (Critical/High/Medium/Low/Unknown), never a CVSS
//     vector -- see buildAdvisories' own doc comment for why it is read
//     nowhere in this provider.
//   - ticket and advisories carry Arch's own bug-tracker and ASA-advisory
//     cross-references. Neither is a version bound or an identifier D25's
//     cross-source grouping can join through (ASA-YYYYMM-N names an
//     advisory bulletin, not a CVE), so nothing here reads them.
type row struct {
	Name     string   `json:"name"`     // the AVG id, e.g. "AVG-2843"
	Packages []string `json:"packages"` // pacman package names
	Status   string   `json:"status"`   // "Fixed" | "Testing" | "Vulnerable" | anything else (D17)
	// Fixed is a pointer because the feed sends a JSON null, not an absent
	// key or an empty string, when no fix exists -- measured 100% of
	// status=Vulnerable rows (85/85) send null, and 100% of status=Fixed
	// rows (2,151/2,151) send a real string.
	Fixed *string `json:"fixed"`
	// Affected is the build that was current when the group was opened; read
	// for the epoch it states and nothing else (packageEpochs).
	Affected string   `json:"affected"`
	Issues   []string `json:"issues"` // CVE ids, measured 100% CVE-shaped (8,036/8,036) -- verified below anyway
}

// cveIDPattern anchors the same shape photon.cveIDPattern and fedora's own
// extraction regex use: four digits for the year, four or more for the
// sequence number. Matched anchored against the WHOLE issues[] entry, not
// searched, because every entry measured is already a bare CVE id with
// nothing around it to search past -- unlike fedora's free-text extraction.
var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// buildAdvisories converts every row into zero or one advisory.Advisory,
// applying D97's status policy along the way and counting every decision
// into st (D20's discipline: a provider that quietly drops part of its
// input looks exactly like one that is broken).
//
// One advisory PER GROUP, unlike photon.buildAdvisories' cross-major merge:
// the AVG id (row.Name) is unique across the whole feed (2,444/2,444
// measured 2026-08-26) and never collides with a bare CVE the way a second
// provider keying on the same CVE would (D90) -- "AVG-2843" shares no
// substring shape with "CVE-2026-12345" the way "PHOTON-CVE-2026-12345"
// deliberately does contain its own CVE. So unlike Photon, Amazon Linux's
// ALAS2-*, or Fedora's FEDORA-*, this ID needs no provider prefix at all;
// Database "AVG" is enough to say where it came from.
//
// Status policy (D97, verified against the live feed and vunnel's own
// archlinux parser, which -- unlike this decoder -- branches only on
// "Not affected" and treats every other status as fixed-if-fixed-is-set):
//
//   - "Fixed": fixed is always non-null (measured 2,151/2,151) -> one Range
//     {introduced:"0", fixed:<fixed>}.
//   - "Testing": NOT OBSERVED in the 2026-08-26 capture (0/2,444) -- Arch's
//     own tracker still documents it as a real status (the fix has landed
//     in the testing repository, not yet in the stable one) -- treated
//     identically to "Fixed": the person running the scan can `pacman -S`
//     from testing today, and reporting the package as unfixable would
//     misreport a fix that already exists as though none did.
//   - "Vulnerable": fixed is always null (measured 85/85) -> one fix-less
//     Range {introduced:"0"} with FixState NotFixed -- Arch's own status
//     word IS the positive evidence D52 requires (the tracker distinguishes
//     Vulnerable from Not-affected by construction, not by this provider
//     inferring intent from an absence).
//   - anything else ("Not affected", 193/2,444; "Unknown", 15/2,444; and
//     any future status this build has not measured): skipped and counted,
//     D17's discipline applied to a status word instead of a severity one.
//     "Not affected" is Arch's own explicit "never applied" state, which
//     this provider treats the same as an unrecognized one rather than
//     inventing a record that says nothing.
func buildAdvisories(rows []row, archived archivedBuilds, prior map[string]store.BuildEpoch) ([]advisory.Advisory, stats) {
	st := stats{OtherStatus: map[string]int{}, Learned: map[string]store.BuildEpoch{}}
	out := make([]advisory.Advisory, 0, len(rows))
	epochs := newPackageEpochs(rows)

	for _, r := range rows {
		st.Records++
		if r.Name == "" {
			// Not observed live (2,444/2,444 rows carry a name), but a group
			// with no id at all is not one D25's cross-source grouping or a
			// reader's --explain lookup could ever reach.
			st.SkippedNoName++
			continue
		}

		var rng advisory.Range
		switch r.Status {
		case "Fixed", "Testing":
			if _, ok := r.fixedIn(); !ok {
				// Not observed live for either status (0/2,151 Fixed rows
				// carry a null/empty fixed), but a Fixed-or-Testing row with
				// nothing to fix TO is not data a Comparer can use -- counted
				// rather than fed to advisory.Event.Fixed as an empty
				// string, which version.InRange would read as an unbounded
				// range (everything affected forever).
				st.SkippedUnusableFixed++
				continue
			}
			if r.Status == "Fixed" {
				st.FixedRows++
			} else {
				st.TestingRows++
			}
			// Its ranges are written per package below: a group's packages
			// can have different epochs.
		case "Vulnerable":
			st.VulnerableRows++
			rng = advisory.Range{
				Type:     advisory.RangeEcosystem,
				Events:   []advisory.Event{{Introduced: "0"}},
				FixState: advisory.FixStateNotFixed,
			}
		default:
			st.OtherStatus[r.Status]++
			continue
		}

		affected := make([]advisory.Affected, 0, len(r.Packages))
		for _, pkg := range r.Packages {
			if pkg == "" {
				// Not observed live (0 empty entries across 2,444 records'
				// packages[]), but an empty name is a lookup key that can
				// only ever miss.
				st.SkippedEmptyPackage++
				continue
			}
			ranges := []advisory.Range{rng}
			if fixed, ok := r.fixedIn(); ok {
				inferred, states := epochs.infer(r, pkg, fixed)
				ranges = fixRanges(pkg, fixed, inferred, states, archived, prior, &st)
			}
			affected = append(affected, advisory.Affected{
				Ecosystem: Ecosystem,
				Name:      pkg,
				Ranges:    ranges,
			})
		}
		if len(affected) == 0 {
			// Not observed live (every one of 2,444 records carries at
			// least one non-empty package name), but a group with nothing
			// left to attach a range to would otherwise still be emitted as
			// an advisory with zero Affected entries -- indistinguishable
			// from a genuine data-shape bug in a later reader.
			st.SkippedNoUsablePackage++
			continue
		}

		var aliases []string
		for _, issue := range r.Issues {
			if cveIDPattern.MatchString(issue) {
				aliases = append(aliases, issue)
			} else {
				// Not observed live (8,036/8,036 issues[] entries measured
				// CVE-shaped), but D17's discipline applies to a claimed
				// identifier the same way it applies to a claimed severity:
				// verify rather than trust, so a future non-CVE identifier
				// in this field cannot silently become an alias D25 joins
				// the wrong record through.
				st.NonCVEIssueDropped++
			}
		}

		out = append(out, advisory.Advisory{
			ID:       r.Name,
			Database: "AVG",
			Aliases:  aliases,
			Source:   SourceName,
			Kind:     advisory.KindVulnerability,
			Affected: affected,
			// No Severity: the tracker's severity field is a WORD
			// (Critical/High/Medium/Low/Unknown), never a CVSS vector.
			// internal/severity.Of derives a band from a stored vector
			// (D13), never from a word, and inventing a vector from a word
			// is exactly the escape-hatch rule against guessing this
			// project refuses (the same call internal/provider/photon and
			// internal/provider/knvd (KISA) already made for their own
			// vectorless severity signals). A finding whose only Arch-side
			// data is a fixed version and no other source has rated its CVE
			// reports Unknown, which is D17's honest answer -- not a
			// fabricated band, and not a dropped finding either. Bands
			// arrive instead through whichever OTHER source (NVD, an OSV
			// advisory, ...) rates the same CVE and joins through Aliases
			// (D25).
		})
		st.Advisories++
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, st
}

// fixedIn is the version a Fixed or Testing row is fixed in, and whether it
// states one.
func (r row) fixedIn() (string, bool) {
	if (r.Status != "Fixed" && r.Status != "Testing") || r.Fixed == nil || *r.Fixed == "" {
		return "", false
	}
	return *r.Fixed, true
}

// fixRanges is the ranges of one package's fix, at the epoch the evidence
// gives it: the archive's build of that very version, or, where it holds
// several under it, the ones no earlier group rules out, because an epoch
// never goes down; then what an earlier build of the database learned from
// one (prior: a build's epoch does not change, and the archive drops old
// files); then the tracker's own earlier groups (packageEpochs). None of these leaves the tracker's string as it was
// published, with one exception: when the archive knows the package only
// with an epoch and the tracker states none, the two contradict each other,
// and the fix is held between them (buildepoch.Ranges). Its epoch is no
// higher than the archive's lowest, because an epoch never goes down.
// gnome-keyring's AVG-932 was the one such fix on 2026-12-28.
func fixRanges(pkg, fixed string, inferred int, states bool, archived archivedBuilds, prior map[string]store.BuildEpoch, st *stats) []advisory.Range {
	key := buildepoch.Key(pkg, fixed)
	stated, vr := cutEpoch(fixed)
	exact, lowest := archived.recorded(pkg, vr)
	known, seeded := prior[key]
	var e store.BuildEpoch
	var change bool
	switch {
	case len(exact) > 1 && inferred > 0:
		left := slices.DeleteFunc(slices.Clone(exact), func(epoch int) bool { return epoch < inferred })
		if len(left) == 0 {
			left = append(exact, inferred) // the groups contradict every one of them
		}
		e, change = store.BuildEpoch{Low: slices.Min(left), High: slices.Max(left)}, true
	case len(exact) > 0:
		e, change = buildepoch.Judge(stated, exact)
	case seeded && (known.Low == known.High || inferred == 0):
		e, change = known, true
		st.EpochsFromSeed++
	case inferred > 0:
		st.EpochsRestored++
		fixed = buildepoch.Evr(inferred, fixed)
	case stated == 0 && lowest > 0:
		e, change = store.BuildEpoch{Low: 0, High: lowest}, true
	case states:
		st.EpochsLeft++
	}
	if !change {
		return []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}
	}
	st.Learned[key] = e
	switch {
	case e.Low != e.High:
		st.EpochsUncertain++
	case e.Low == stated:
		st.EpochsConfirmed++
	default:
		st.EpochsFromArchive++
	}
	return buildepoch.Ranges(e, vr)
}

// stats accumulates what one Fetch discarded, for Options.Progress -- the
// same discipline photon.stats, amazon.stats, oracle.stats and fedora.stats
// exist for.
type stats struct {
	Records                int
	Advisories             int
	FixedRows              int
	TestingRows            int
	VulnerableRows         int
	OtherStatus            map[string]int // status word -> count, for every row this provider drops
	SkippedNoName          int
	SkippedUnusableFixed   int
	SkippedEmptyPackage    int
	SkippedNoUsablePackage int
	NonCVEIssueDropped     int
	EpochsRestored         int // epoch-less fixes given the epoch an earlier group states (packageEpochs)
	EpochsLeft             int // epoch-less fixes left so, of a package some group gives an epoch
	ArchivedPackages       int // packages whose builds the archive listed
	EpochsFromArchive      int // fixes given the epoch the archive's build of that version has
	EpochsUncertain        int // fixes whose epoch the archive and the tracker leave open
	EpochsConfirmed        int // epoch-less fixes the archive holds without an epoch, as stated
	EpochsFromSeed         int // of those three, the ones known from the seed
	// Learned is every fix those three count, for the provenance.
	Learned map[string]store.BuildEpoch
}

func (s stats) String() string {
	return fmt.Sprintf(
		"%d record(s) -> %d advisories; %d Fixed, %d Testing, %d Vulnerable rows; "+
			"dropped rows by status: %v; %d with no name, %d Fixed/Testing rows with no usable "+
			"fixed version, %d with no usable package name; %d non-CVE issues[] entries dropped; "+
			"%d fix(es) with no epoch given the one an earlier group states, %d left without one although a group states one for the package; "+
			"the Arch Linux Archive listed the builds of %d package(s): %d fix(es) given the epoch it records, "+
			"%d confirmed to have none, %d uncertain (%d of these known from the seed)",
		s.Records, s.Advisories, s.FixedRows, s.TestingRows, s.VulnerableRows,
		s.OtherStatus, s.SkippedNoName, s.SkippedUnusableFixed, s.SkippedNoUsablePackage,
		s.NonCVEIssueDropped, s.EpochsRestored, s.EpochsLeft,
		s.ArchivedPackages, s.EpochsFromArchive, s.EpochsConfirmed, s.EpochsUncertain, s.EpochsFromSeed)
}
