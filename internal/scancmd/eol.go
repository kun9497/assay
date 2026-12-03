package scancmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// clockNow is the seam for "today" (D87): EOL is derived by comparing the
// database's stored EOLFrom against the moment the scan runs, never a
// boolean trusted from the database itself (store.EOLRelease's own doc
// comment explains why: isEol is computed at db-build time and goes stale
// the moment the database outlives the day it was built). A test pins this
// to drive both sides of the boundary without waiting for a real date to
// pass.
var clockNow = time.Now

// eolCycle parses the RELEASE portion back out of an already-computed OSV
// ecosystem key ("Alpine:v3.19", "Ubuntu:22.04:LTS", "Red Hat:9", "Amazon
// Linux:2", "SLES:15.SP6", ...) rather than re-truncating
// pkgmeta.Distro.VersionID a second time.
//
// The two reads must not be independent: pkgmeta.Distro.Ecosystem() already
// decided exactly how much of VersionID survives into the key (D6) — Alpine
// keeps the dotted minor with a "v" prefix, Ubuntu appends ":LTS", RHEL/
// Rocky/AlmaLinux/Oracle Linux truncate to the bare major, and Amazon Linux/
// Fedora/SLES/openSUSE Leap keep VersionID's own shape verbatim. A second,
// independent truncation here could silently drift from that decision the
// day either side changes; parsing the same string Ecosystem() already
// produced is the only way the two cannot disagree.
//
// SLES is the one family whose key suffix needs reshaping, not just
// trimming: Ecosystem() folds VERSION_ID 15.6 into "SLES:15.SP6" (D77's
// key convention), while endoflife.date names the same release "15.6" — so
// ".SP" maps back to "." here, and the SP0 shape ("SLES:15", no dot)
// resolves as "15.0", which is endoflife.date's own name for the GA
// release. SLES 16+ keys keep VersionID verbatim and pass through.
func eolCycle(ecosystem string) (cycle string, ok bool) {
	_, rest, found := strings.Cut(ecosystem, ":")
	if !found || rest == "" {
		return "", false
	}
	// Ubuntu's ":LTS" is the only family with a second colon (D53); cutting
	// again is a no-op for every other family, since none of their release
	// suffixes contain ":" at all.
	release, _, _ := strings.Cut(rest, ":")
	if release == "" {
		return "", false
	}
	// Alpine is the one family whose release keeps a "v" that
	// endoflife.date's own release.name never carries ("v3.19" vs "3.19") —
	// every other family's suffix already matches endoflife.date verbatim.
	release = strings.TrimPrefix(release, "v")
	// Debian's releases before 7 are keyed with OSV's two-part number
	// (Debian:4.0, 5.0, 6.0; pkgmeta.Distro.Ecosystem), while endoflife.date
	// names those cycles "4", "5", "6" -- and "2.0"/"3.0"/"3.1" as they are.
	// The ".0" comes off here, at the read side, for those three only (PR
	// #321 review: with the key reshaped, --fail-on-eol had stopped firing
	// for etch, lenny and squeeze, printing only "EOL unknown"; review of
	// the slink/potato branch: hamm's "2.0" had become "2", which no row
	// names, while its 2.0rN spelling reached "2.0").
	if strings.HasPrefix(ecosystem, "Debian:") && (release == "4.0" || release == "5.0" || release == "6.0") {
		release = strings.TrimSuffix(release, ".0")
	}
	if strings.HasPrefix(ecosystem, "SLES:") {
		if i := strings.Index(release, ".SP"); i >= 0 {
			release = release[:i] + "." + release[i+3:]
		} else if !strings.Contains(release, ".") {
			release += ".0"
		}
	}
	// D96: Photon OS's own ecosystem key truncates VERSION_ID to the bare
	// major (pkgmeta.Distro.Ecosystem's "photon" case, following the D71/
	// D72/D94 shape) because that is the granularity Photon's own CVE feed
	// publishes at -- one file per major, never per minor. endoflife.date
	// names the SAME releases with the trailing ".0" kept ("3.0", "4.0",
	// "5.0", verified live 2026-08-26), the identical mismatch SLES's own
	// bare-major GA release has against "15.0" above. The fix is the same
	// shape: append ".0" when the key carried no dot, reshaping at the READ
	// side rather than widening the ecosystem key itself (which would
	// require every advisory range in the store to carry the redundant
	// ".0" too, for a key Photon never needs it for otherwise).
	if strings.HasPrefix(ecosystem, "Photon OS:") && !strings.Contains(release, ".") {
		release += ".0"
	}
	return release, true
}

// lookupEOL derives the scanned target's end-of-life status against now
// (scancmd.Run passes clockNow()), or explains why there is no answer —
// D87's three unanswerable shapes: no distro identity at all, a release
// this build's Ecosystem()/eolCycle cannot key, or a database that carries
// no EOL data (nil, whether because it predates D87 or was built with
// EOL_ENABLE=0).
//
// eolRows is Meta.EOL as read from the database that produced res — passed
// in rather than re-opened, since Run already has it open for the match
// itself. asOf is when that EOL data was current (its provenance's DataAsOf,
// D12), zero when unrecorded; see eolStatusFromRow for what it decides.
func lookupEOL(distro *pkgmeta.Distro, eolRows []store.EOLRelease, asOf, now time.Time) report.EOLStatus {
	if distro == nil {
		return report.EOLStatus{Reason: "this target carries no distro identity"}
	}
	var cycle string
	ecosystem, err := distro.Ecosystem()
	if err != nil {
		// Hamm, slink and potato spelled their point releases rN (2.1r5,
		// 2.2r7) as woody, sarge and etch did, but have no advisory key
		// (Distro.Ecosystem refuses them), so their spelling is read for
		// the end-of-life cycle alone: no key, no VEX alias (main QA of
		// 4d823d1, 2026-11-16: #326 had left slink and potato `EOL unknown`
		// and exit 0 under --fail-on-eol, where `2.1` and `2.2` were refused).
		//
		// Any other release with no advisory key is read the same way when
		// the catalogue names its VERSION_ID exactly (QA 2026-12-03 J1):
		// Amazon Linux 1's 2010.11 to 2018.03 and Ubuntu 4.10 to 9.10 have
		// rows and no provider, and returning before the rows were read
		// left every one `EOL unknown` and exit 0 under --fail-on-eol. Its
		// packages stay not evaluated; only the end-of-life answer is read.
		if cycle = debianUnkeyedRevisionCycle(distro); cycle == "" {
			if !hasEOLRow(eolRows, distro.ID, distro.VersionID) {
				return report.EOLStatus{Reason: fmt.Sprintf(
					"distro %q release %q is not one this build recognizes: %v", distro.ID, distro.VersionID, err)}
			}
			cycle = distro.VersionID
		}
	} else {
		var ok bool
		if cycle, ok = eolCycle(ecosystem); !ok {
			return report.EOLStatus{Reason: fmt.Sprintf(
				"could not derive an end-of-life release cycle from ecosystem key %q", ecosystem)}
		}
	}
	if eolRows == nil {
		return report.EOLStatus{Reason: "this database carries no end-of-life data; run `assay db update`"}
	}
	for _, row := range eolRows {
		if row.DistroID != distro.ID || row.Release != cycle {
			continue
		}
		return eolStatusFromRow(row, asOf, now)
	}
	return report.EOLStatus{Reason: fmt.Sprintf(
		"no end-of-life data for distro %q release %q", distro.ID, cycle)}
}

// eolDataAsOf is when the database's end-of-life catalogue was current, zero
// when the database records no provenance for it.
func eolDataAsOf(m store.Meta) time.Time {
	if m.EOLProvenance == nil {
		return time.Time{}
	}
	return m.EOLProvenance.DataAsOf
}

// hasEOLRow reports whether rows hold one for distro id's release exactly.
func hasEOLRow(rows []store.EOLRelease, id, release string) bool {
	for _, row := range rows {
		if row.DistroID == id && row.Release == release {
			return true
		}
	}
	return false
}

// debianUnkeyedRevisionCycle is the end-of-life cycle of a Debian release
// before woody spelled with its archive's rN point (2.0r5, 2.1r5, 2.2r7 are
// cycles 2.0, 2.1, 2.2), or "". Only those three releases: the later rN
// releases (3.0, 3.1, 4.0) have keys and are read by Distro.Ecosystem, and
// lenny on never used the spelling.
func debianUnkeyedRevisionCycle(d *pkgmeta.Distro) string {
	if d.ID != "debian" {
		return ""
	}
	release, rev, ok := strings.Cut(d.VersionID, "r")
	if !ok || rev == "" || strings.Trim(rev, "0123456789") != "" {
		return ""
	}
	switch release {
	case "2.0", "2.1", "2.2":
		return release
	}
	return ""
}

// dateLayout is every date field store.EOLRelease carries — endoflife.date
// publishes plain "YYYY-MM-DD" with no time or zone component.
const dateLayout = "2006-01-02"

// eolStatusFromRow turns one matched store.EOLRelease into a
// report.EOLStatus, deriving EOL and the still-maintained fact against now
// rather than trusting anything the row precomputed (row.IsMaintained is
// the one exception, trusted as published — see report.EOLStatus's own
// doc comment on StillMaintained for why that field specifically is sound
// to trust where isEol is not) -- trusted for the day the catalogue was
// current, asOf, and not past it: see the end of this function.
func eolStatusFromRow(row store.EOLRelease, asOf, now time.Time) report.EOLStatus {
	st := report.EOLStatus{
		Known: true, DistroID: row.DistroID, Release: row.Release,
		EOLFrom: row.EOLFrom, EOLLabel: row.EOLLabel,
		EOESFrom: row.EOESFrom, EOESLabel: row.EOESLabel,
	}
	// IsMaintained says the release was maintained on the day the catalogue
	// was current. Past EOLFrom it is a claim of support beyond end of life
	// only when the catalogue already said so after EOLFrom had passed; one
	// taken before is the ordinary support that has since ended (QA
	// 2026-12-02 C14: a 2026-11-17 catalogue said Fedora 43 was maintained,
	// and a scan on 12-02, a day past its 12-01 end, read that as "still
	// under extended support"; endoflife.date said by then that it was not).
	maintainedPastEOL := false
	if eolDate, perr := time.Parse(dateLayout, row.EOLFrom); perr == nil {
		maintainedPastEOL = !asOf.IsZero() && !asOf.Before(eolDate.AddDate(0, 0, 1))
		// From the day after: endoflife.date's own isEol semantics are
		// exclusive of the day EOLFrom itself names (measured against the
		// live API 2026-08-21, which does not flip isEol until the day
		// after eolFrom). This was now.After(eolDate), which is true from
		// the first nanosecond of the EOLFrom day -- a whole day early
		// (audit A9). Days are UTC, the calendar the dates are written in.
		st.EOL = !now.Before(eolDate.AddDate(0, 0, 1))
	}
	// An unparseable or empty EOLFrom leaves st.EOL false (this cycle's
	// EOLFrom was never published, or endoflife.date's shape changed) —
	// the same "absent stays absent" discipline the rest of this project
	// applies to a missing fact, never a fabricated EOL date.
	eoesUnexpired := false
	if eoesDate, perr := time.Parse(dateLayout, row.EOESFrom); perr == nil {
		// Through the whole day EOESFrom names, the mirror of EOL above
		// (audit A9: this was now.Before(eoesDate), which let the EOES day
		// itself read as unmaintained).
		eoesUnexpired = now.Before(eoesDate.AddDate(0, 0, 1))
	}
	// An unrecorded asOf proves nothing past EOLFrom, so only a stated,
	// unexpired extended-support date says so then.
	st.StillMaintained = eoesUnexpired || row.IsMaintained && (!st.EOL || maintainedPastEOL)
	return st
}
