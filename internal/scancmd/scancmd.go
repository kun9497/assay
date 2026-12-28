// Package scancmd implements `assay scan`.
package scancmd

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/apkdb"
	"github.com/kun9497/assay/internal/cataloger/bitnamidb"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/dirscan"
	"github.com/kun9497/assay/internal/cataloger/dpkgdb"
	"github.com/kun9497/assay/internal/cataloger/gobinary"
	"github.com/kun9497/assay/internal/cataloger/jar"
	"github.com/kun9497/assay/internal/cataloger/osrelease"
	"github.com/kun9497/assay/internal/cataloger/pacmandb"
	"github.com/kun9497/assay/internal/cataloger/rpmdb"
	"github.com/kun9497/assay/internal/cataloger/spdx"
	"github.com/kun9497/assay/internal/ignore"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
	"github.com/kun9497/assay/internal/version"
	"github.com/kun9497/assay/internal/vex"
)

// Options are the --fail-on* gates that turn a completed, trustworthy scan's
// results into an exit code (D21). They are entirely separate from whether
// the scan could run at all: Run's existing exit-2 paths — a target that
// could not be opened, a missing or incomplete database, a store error, and
// the unconditional !sum.Trustworthy() check (D11) — all fire before Options
// is even consulted. Options{}, the zero value produced when no flag is
// given, must reproduce today's behaviour exactly: a completed, trustworthy
// scan exits 0 no matter what it found.
type Options struct {
	// FailOn is the --fail-on threshold, or nil if the flag was not given.
	// A pointer, not a bare severity.Band, because severity.None is a real,
	// requestable threshold (and Band's zero value), so it cannot also mean
	// "not set" without being ambiguous with an explicit `--fail-on none`.
	//
	// A finding trips this via Finding.Severity.AtOrAbove(*FailOn) alone.
	// There is deliberately no extra "unless the finding is unknown" check
	// here: AtOrAbove already guarantees severity.Unknown never satisfies any
	// threshold, including None (D17) — a second check reaching the same
	// answer would just be a second place for it to drift from AtOrAbove.
	FailOn *severity.Band
	// ListPackages is --list-all-pkgs (D194): the JSON report carries the
	// inventory. Refused with any other output, which has nowhere to put it.
	ListPackages bool
	// FailOnUnknown makes a finding with an unrated severity (severity.Unknown)
	// trip the scan on its own, exit 1. It has to be a separate flag rather
	// than folded into FailOn precisely because AtOrAbove refuses to let
	// Unknown satisfy any threshold — this is the deliberate, opt-in way to
	// ask for that anyway.
	FailOnUnknown bool
	// FailOnIncomplete makes the scan exit 2 when any package's evaluation
	// was not complete: either a whole package the cataloger or matcher never
	// reached (report.Summary.NotEvaluated), or one advisory check on an
	// otherwise-evaluated package that could not be judged
	// (report.Summary.IncompleteChecks). Both mean the same thing to a
	// caller — there could be a finding this run did not see — which is why
	// this exits 2 rather than 1, and why it outranks FailOn/FailOnUnknown
	// under D11's 2 > 1 > 0 precedence.
	FailOnIncomplete bool
	// FailOnIncompleteTarget narrows FailOnIncomplete to what the person
	// running the scan can act on (D36): an installed version that will not
	// parse, not an advisory whose bound will not.
	//
	// It exists because the broad gate is unusable in a pipeline that meets any
	// of the 85 malformed range bounds still in the database. Those are upstream
	// data nobody scanning can fix, so a job gated on them is red on every run
	// until somebody turns the gate off — and a gate that gets turned off
	// protects nothing. Both flags are honoured together; the broad one is
	// unchanged, because exit codes are contract (D11) and quietly narrowing an
	// existing flag would break pipelines that rely on it.
	FailOnIncompleteTarget bool
	// FailOnUnfixable makes a finding no source can offer a fix for trip the
	// scan on its own, exit 1 (D48).
	//
	// A separate flag rather than folding these into FailOn, and the reasoning
	// is D17's exactly: an unfixable finding has a real band, so unlike
	// severity.Unknown it ALREADY trips --fail-on when it is severe enough.
	// This flag is for the opposite ask -- fail on them whatever the band --
	// which is a different question and cannot be spelled as a threshold.
	//
	// Why it is not the default: Red Hat's feed alone contributes 4,491
	// unfixable findings for the kernel on RHEL 9, against single or low
	// double digits for every other base package. A host scan gated on these
	// is red on every run with nothing anyone can do about it, and D36 already
	// records what happens to such a gate -- somebody turns it off, and a gate
	// that is off protects nothing.
	FailOnUnfixable bool
	// FailOnUnfixableWontFix narrows FailOnUnfixable to the findings a
	// vendor has declared it will never fix (D52), the way
	// FailOnIncompleteTarget narrows FailOnIncomplete (D36) — and for the
	// same reason the paragraph above gives. The broad gate is red on every
	// run of a RHEL host scan and gets switched off; this one fires on the
	// subset where waiting is not a strategy, which on the images measured is
	// 11 of 416 unfixable findings on ubi9 and 59 of 505 on ubi8.
	//
	// Independent of FailOnUnfixable rather than a mode of it: passing both
	// is redundant but not contradictory, and the broad one subsumes this.
	FailOnUnfixableWontFix bool
	// FailOnKEV makes a finding CISA's Known Exploited Vulnerabilities
	// catalog lists trip the scan on its own, exit 1 (D86) — the identical
	// shape to FailOnUnfixable one field up: a fact about the finding that
	// no severity threshold expresses, checked through
	// matcher.Finding.KnownExploited() rather than a band comparison.
	FailOnKEV bool
	// FailOnEPSS gates on FIRST.org's exploit-probability score: exit 1 when
	// any finding's MaxEPSS() is at or above this threshold.
	//
	// A pointer for the reason Options.FailOn is one — 0.0 is a real,
	// requestable threshold ("fail on anything EPSS has scored at all") and
	// also float64's zero value, so it cannot mean "not set" without
	// colliding with that explicit request.
	//
	// A finding with no EPSS row at all NEVER trips this: MaxEPSS's own
	// ok == false already keeps D17's shape (absent stays absent), so the
	// verdict check must read ok, never just compare the returned float
	// against zero.
	FailOnEPSS *float64
	// FailOnEOL makes a scan whose TARGET distro release is past its own
	// end-of-life date trip exit 1 (D87) — a fact about the target rather
	// than about any one finding, the same shape FailOnKEV and FailOnUnfixable
	// already are one level up: no severity threshold expresses "this base
	// image is unsupported".
	//
	// Never trips on its own when there is no answer: Target.Distro nil (every
	// SPDX SBOM, D84), a release this build cannot key, or a database with no
	// EOL data at all (built before D87, or EOL_ENABLE=0) all warn on stderr
	// instead (verdict's own doc comment) — the D17 "absent stays absent"
	// discipline applied to a target-level fact instead of a per-finding one.
	FailOnEOL bool
	// Output selects the renderer: "" and "table" both mean the human table
	// (Options{}'s zero value must reproduce today's behaviour exactly, the
	// same rule Options.FailOn* already follows), "json" means the stable
	// document report.JSON writes (D18: the flag name follows grype's own
	// --output). The CLI layer (cmd/assay) rejects any other value before
	// Run ever sees it — an invalid value here would be a silently wrong
	// renderer choice, not a silently-ignored flag, but the earlier a typo
	// surfaces the better.
	Output string
	// Version reaches the SARIF renderer and nothing else (D55): a SARIF
	// file is read detached from the command that produced it, so the
	// document has to say what scanned. The TARGET is Run's own parameter
	// and needs no option.
	Version string
	// Commit and BuildDate are the other two ldflags values `assay version`
	// prints. With Version they are the provenance record's tool (D120); a
	// development build's defaults are recorded as they are.
	Commit    string
	BuildDate string
	// ProvenanceFile is --provenance's path (D120): where the sidecar is
	// written, on every exit Run takes. Empty writes none.
	ProvenanceFile string
	// VerifyDB reads the whole database and refuses one whose contents are
	// not what its build recorded (D173). Off by default: it costs a read of
	// the file.
	VerifyDB bool
	// DBMaxAge refuses a scan against vulnerability data older than this
	// (D59). Zero disables the check, which is the default: the right
	// number depends on how the caller runs `db update`, and inventing one
	// here would be a policy nobody chose.
	DBMaxAge time.Duration
	// DBMaxRatingAge refuses a scan whose rating data (NVD, EPSS, KEV) is
	// older than this (D113). A second flag rather than a wider DBMaxAge,
	// because D59's reason for leaving ratings out of that one still holds:
	// stale ratings must not fail a build that never asked about them. Zero
	// disables it, the default, for DBMaxAge's own reason.
	DBMaxRatingAge time.Duration
	// Timeout is the --timeout the caller derived Run's context from (D112),
	// carried so an expired deadline can be reported as the flag's, with its
	// value. Run never applies it: the context is Run's own parameter and
	// cmd/assay's run() sets the deadline on it, so a second clock here would
	// be a second place for the limit to disagree with itself. Zero means no
	// --timeout was given, and an expiry is then reported as the plain error
	// it is.
	Timeout time.Duration
	// Platform is the --platform value (D119): os/arch[/variant], the image's
	// platform to scan. Empty means the host's (source.DefaultPlatform). Run
	// validates it again rather than trusting the CLI layer did, and refuses
	// it on a target that is not an image — an SBOM, a directory or a binary
	// has no platform to choose, and ignoring the flag there would let a
	// caller believe it had been honoured.
	Platform string
	// Explain, when non-empty, selects one advisory to explain instead of
	// rendering the table or JSON: its own ID, or any alias/upstream
	// identifier it carries (D3) — whatever a reader would have grepped the
	// table's ALIASES column for. This is D10 made visible: which range
	// matched, which comparer decided it, and which name reached the
	// advisory (D8), the exact fields Evidence and MatchedName exist to
	// carry. It does not change the --fail-on* verdict below: explain mode
	// picks the renderer, not the exit code.
	Explain string
	// IgnoreFile is the path to a .assay.yaml ignore config, from --config.
	// Empty means "discover .assay.yaml in the working directory, and run
	// without one if there is none" — a project that has never written an
	// ignore file scans exactly as before. IgnoreNone ("none") means no
	// ignore file at all, discovery included; cmd/assay refuses an empty
	// --config value at parse so that "discover" is never asked for by an
	// accident of shell quoting. A file that is named but cannot be read or
	// parsed fails the scan (exit 2): a malformed waiver list is a mistake
	// the caller wants told about, not one that silently waives nothing.
	IgnoreFile string
	// Colorize turns on D107's ANSI severity colors in the table renderer.
	// Set by cmd/assay, never derived here: whether stdout is a real
	// terminal and whether NO_COLOR is set are facts about the real
	// process's stdout (os.Stdout.Stat()), which this package never touches
	// on principle — stdout, stderr are Run's own parameters precisely so a
	// test can drive them with a bytes.Buffer that is never a character
	// device, and a package that queried os.Stdout directly to decide this
	// would defeat that seam for the one flag that most needs it tested.
	//
	// Only report.Table consults it (Options' own package doc: "Only the
	// table output path consults it"). --output json and --output sarif
	// never receive this bool at all, which is what keeps `| jq` clean
	// without either renderer needing its own opt-out.
	Colorize bool
	// VEXFiles is every path passed via --vex (D104), repeatable and applied
	// in the order given — grype's own flag name (D18), so migrating a
	// pipeline that already gates on grype's VEX support costs nothing but
	// the binary. Each document's not_affected/fixed statements suppress the
	// findings they exonerate, moving them into res.Suppressed exactly like
	// an ignore rule does; a document that cannot be read or parsed fails
	// the scan (exit 2) on IgnoreFile's own reasoning above — an unreadable
	// waiver is untrustworthy input, not "nothing waived".
	VEXFiles []string
}

// IgnoreNone is the --config value that applies no ignore file at all (QA
// 2026-11-02 P3 #23): no discovery of .assay.yaml in the working directory,
// no file read. A scan whose working directory the operator does not control
// (a checkout handed in by someone else, a shared runner) had no way to
// refuse the waiver list it found there -- an empty file is a parse error,
// so the only opt-out was a file saying `ignore: []`, documented nowhere.
// A file literally named "none" is still reachable as `--config ./none`.
const IgnoreNone = "none"

// The two files an image cataloger reads, named as they appear as tar entries
// (no leading slash) — which is also the form Image.Files normalises its own
// keys to, so a lookup with a leading slash would just miss.
const (
	osReleasePath = "etc/os-release"
	// osReleaseFallbackPath is os-release's vendor location. os-release(5):
	// "/etc/os-release takes precedence over /usr/lib/os-release ...
	// applications should check for the former, and exclusively use its
	// data if it exists, and only fall back to /usr/lib/os-release if that
	// is missing." An image that ships only this file had read as having no
	// distro, so its OS packages went unkeyed and, beside one evaluated npm
	// package, the scan passed every gate (QA 2026-12-02 C1).
	osReleaseFallbackPath = "usr/lib/os-release"
	// debianVersionPath holds Debian's point release ("12.11"); os-release's
	// VERSION_ID is the bare major. Read for the purl's distro qualifier
	// only, as syft reads it (D121; pkgmeta.Distro.PointRelease).
	debianVersionPath = "etc/debian_version"
	apkDBPath         = "lib/apk/db/installed"
	// dpkgDBPath is the ordinary Debian and Ubuntu database: one file holding
	// every stanza. Never glob status*: debian:* ships status-old holding a
	// full duplicate of every stanza, and matching it would double the
	// inventory.
	dpkgDBPath = "var/lib/dpkg/status"
	// dpkgStatusDir is the same database as a DIRECTORY of one stanza per
	// package, which is what distroless images ship (D54). Its contents are
	// named after the packages, so unlike every other path here it cannot be
	// asked for by name — Image.FilesUnder discovers it.
	//
	// Beside a status file it is collected only when some layer holds an
	// entry beneath it, which the pass that looks for the status file tells,
	// so an ordinary Debian image pays no pass for it. An image can carry
	// both: any step that writes a status file over a distroless base makes
	// one (chooseDpkgDB).
	dpkgStatusDir = "var/lib/dpkg/status.d"
	// dpkgUpdatesDir is dpkg's journal: each change is written to a numbered
	// file here before it is folded into status (QA 2026-12-03 L1).
	dpkgUpdatesDir = "var/lib/dpkg/updates"
	// apkDBPathUsrLib is where Wolfi and Chainguard images physically store
	// the apk database (D88), behind a `lib -> usr/lib` symlink. Image.Files
	// follows a symlink that IS the requested tar entry and, since the
	// release check of 2026-11-11, one on a DIRECTORY COMPONENT of a
	// requested path as well; until then a probe of apkDBPath alone found
	// nothing at all in these images' layers, and without apkDBPaths below,
	// "no supported package database found" was D43's failure one distro
	// further in. The second spelling stays: an image that carries the
	// database only under the physical name, with no `lib` link entry in
	// any layer, is found by it.
	apkDBPathUsrLib = "usr/lib/apk/db/installed"
	// apkDBPathVarLib is where BellSoft's Alpaquita Linux and Hardened
	// Containers images store the apk database (D95) — a real regular file
	// at the FHS-standard location, NOT a directory-component symlink the
	// way apkDBPathUsrLib's target is: these images ship no /lib at all
	// (verified against a real pulled bellsoft/alpaquita-linux-base image,
	// 2026-08-26), so a probe of apkDBPath or apkDBPathUsrLib alone finds
	// nothing in their layers — the identical "no supported package
	// database found" failure D88 fixed for Wolfi/Chainguard one path over,
	// for a distro that does not even need the symlink-following workaround
	// that path needed.
	apkDBPathVarLib = "var/lib/apk/db/installed"
	// pacmanLocalDir is Arch Linux's pacman local package database (D97): a
	// DIRECTORY OF DIRECTORIES, one subdirectory per installed package
	// (var/lib/pacman/local/<name>-<version>-<pkgrel>/desc), unlike every
	// other database probed here. Its contents are named after the
	// packages, the same reason dpkgStatusDir cannot be asked for by name
	// either — source.FilesNamed discovers the desc files one level deeper
	// than source.FilesUnder reaches. The directory also carries a sibling
	// FILE, ALPM_DB_VERSION, which FilesNamed excludes by construction: it
	// is a direct child of local/, not one level deeper, and is not named
	// "desc" either.
	pacmanLocalDir = "var/lib/pacman/local"
	// cleanStartMarkerPackage is D101's marker probe: CleanStart (apk-based
	// hardened containers) ships NO /etc/os-release at all — verified
	// against 11/11 real pulled images -- so its presence in the apk
	// installed database (the same file every Alpine-family image is
	// already read from) is the only signal available to route a
	// no-os-release image here. Measured present, by this exact name, in
	// 11/11 images (busybox, kafka, mariadb, mysql, nginx, node, postgres,
	// python, redis, ruby, rust). Narrow on purpose: the probe below matches
	// this literal name only, never a "clnstrt-*" prefix, so a plain Alpine
	// image that happens to ship no such package is never misrouted.
	cleanStartMarkerPackage = "clnstrt-baselayout"
	// bitnamiDir is where Bitnami installs every application it packages
	// (D99). Its own markers are discovered rather than asked for by exact
	// name (source.FilesMatching, below) for the same reason
	// dpkgStatusDir's and pacmanLocalDir's contents are: they are named
	// after the component they describe.
	bitnamiDir = "opt/bitnami"
	// bitnamiSPDXPrefix and bitnamiSPDXSuffix are D99's own marker shape:
	// "/opt/bitnami/**/.spdx-<component>.spdx", an SPDX 2.3 JSON document
	// despite the ".spdx" extension. A same-named ".json" symlink sits
	// beside every real marker on a real image; it is excluded by this
	// pattern alone (its suffix is ".json"), with no symlink-specific
	// handling needed on top.
	bitnamiSPDXPrefix = ".spdx-"
	bitnamiSPDXSuffix = ".spdx"
	// bitnamiLegacyPath is the frozen-image fallback (D99): a flat
	// name -> {version, ...} map with no bundled-library detail, carried
	// only by older "bitnamilegacy" images alongside their own SPDX
	// markers.
	bitnamiLegacyPath = "opt/bitnami/.bitnami_components.json"
)

// apkDBPaths is every tar entry the apk probe asks for, traditional path
// first.
var apkDBPaths = []string{apkDBPath, apkDBPathUsrLib, apkDBPathVarLib}

// rpmDBDirs are the two places an RPM database lives, newest convention first.
//
// BOTH are probed. `/var/lib/rpm` is a SYMLINK on RHEL 10, CentOS Stream 10,
// Fedora 36+ and every openSUSE — the real directory moved to
// /usr/lib/sysimage/rpm with Fedora's RelocateRPMToUsr. Image.Files matched
// exact tar entry names and followed a symlink only when it WAS the wanted
// path, so a reader that probed only the traditional path found nothing in
// those images' layers and, without D43's hard error below, would have
// reported a 172-package image as having none. Since the release check of
// 2026-11-11 it follows a symlink on a DIRECTORY COMPONENT too
// (TestCatalogFromImage_DirectorySymlinkIsFollowed); the physical spelling
// stays for an image whose layers carry no link entry.
var rpmDBDirs = []string{"usr/lib/sysimage/rpm", "var/lib/rpm"}

// rpmDBFiles are the file names inside those directories, one per backend, all
// three read. Packages is BerkeleyDB (RHEL 8 and older, Amazon Linux 2),
// rpmdb.sqlite is SQLite (RHEL 9 and newer), and Packages.db is ndb (D76),
// which only openSUSE and SLES use.
var rpmDBFiles = []string{"rpmdb.sqlite", "rpmdb.sqlite-wal", "Packages", "Packages.db"}

// rpmFamilies are the /etc/os-release IDs whose package database is an rpmdb.
//
// Routing on ID rather than on the `elN` release string is deliberate: ubi
// reports rhel, almalinux reports almalinux and rocky reports rocky, and the
// three write their module builds differently enough that matching one distro's
// advisory versions against another's is a real hazard (see the RHEL entry in
// docs/deferred-decisions.md). The list is used only to turn "no database
// found" into a specific error, so an ID missing from it costs a vaguer message
// and nothing else.
var rpmFamilies = map[string]bool{
	"rhel": true, "centos": true, "fedora": true, "almalinux": true,
	"rocky": true, "ol": true, "amzn": true, "openEuler": true,
	"sles": true, "opensuse-leap": true, "opensuse-tumbleweed": true,
	"azurelinux": true, "mariner": true,
	// D96: unlike "mariner"/"azurelinux" (pre-seeded since D43, years before
	// either had a real ecosystem or provider), "photon" was genuinely
	// absent here until this slice -- verified by grep before adding it,
	// per D94's own review finding that a pre-seeded entry can sit
	// unexercised for years. TestCatalogFromImage_PhotonDistroWithNoDatabase
	// is the held test that proves this entry is actually reached.
	"photon": true,
	// D98: same discipline as "photon" -- verified by grep before adding it
	// rather than assumed pre-seeded. Project Hummingbird's rpmdb is SQLite
	// at usr/lib/sysimage/rpm, the same path/backend RHEL 9+ uses, and
	// os-release lives at usr/lib/os-release with the ordinary etc symlink
	// -- no new probe path was needed, only this entry so a missing
	// database reports the specific error rather than the vaguer one.
	"hummingbird": true,
}

// rpmDBPaths is every tar entry the RPM probe asks for.
func rpmDBPaths() []string {
	out := make([]string, 0, len(rpmDBDirs)*len(rpmDBFiles))
	for _, d := range rpmDBDirs {
		for _, f := range rpmDBFiles {
			out = append(out, d+"/"+f)
		}
	}
	return out
}

// foundRPMDB is the RPM database an image carries. Exactly one of the three
// paths is set.
type foundRPMDB struct {
	sqlitePath string
	// walSize is the size of the sibling -wal file, or rpmdb.WALAbsent when the
	// image has no such entry at all. Carried explicitly because ReadSQLite
	// refuses to guess (D45), and "Files did not return it" is a real answer
	// here: Files walks every layer, so absence means the image does not have
	// it rather than that nobody looked.
	walSize int64
	bdbPath string // BerkeleyDB: RHEL 8 and older, Amazon Linux 2
	ndbPath string // ndb (D76): openSUSE and SLES only
}

// findRPMDB picks the database out of the probed files, preferring the SQLite
// backend and then the relocated directory.
//
// Where an image holds more than one, the first that holds a package is the
// one: Docker Hub's oraclelinux:9 of 2026-12 ships an rpmdb.sqlite with no
// package in it at usr/lib/sysimage/rpm (212,992 bytes) beside the real one
// at var/lib/rpm (18 MB), and the preferred, empty one was read: "none of
// [...] holds an rpm database", exit 2, on an official base image. With
// none that holds a package the first that did not read is kept, so that its
// own error is what the scan ends on: behind an empty one it was said that
// there is no database, and a write-ahead log and the way to fold it in were
// never mentioned. With none of those either it is the first. One error is
// reported, not one for each.
//
// The databases not chosen are returned with what each is, for the caller
// to report (D170: a second database with something in it is reported not
// read). Measured on main 19a5dacb with images built from real databases:
// a second one holding 186 packages, and a preferred one that did not read
// beside a second that did, were both passed over without a word, exit 0
// under --fail-on-incomplete. Two are left out because neither is a second
// inventory: one that reads and lists no package (oraclelinux:9's), and
// the same database under a second name (sameRPMDB), as every relocated
// image has it through the var/lib/rpm link.
func findRPMDB(files map[string]source.FileFromLayer) (foundRPMDB, []dbNotRead, bool) {
	cands := rpmDBCandidates(files)
	if len(cands) == 0 {
		return foundRPMDB{}, nil, false
	}
	if len(cands) == 1 {
		return cands[0], nil, true
	}
	chosen, held := -1, make([]rpmDBHeld, len(cands))
	for i, c := range cands {
		held[i] = holdsAPackage(files, c)
		if chosen < 0 && held[i].err == nil && held[i].packages > 0 {
			chosen = i
		}
	}
	if chosen < 0 {
		unread := slices.IndexFunc(held, func(h rpmDBHeld) bool { return h.err != nil })
		return cands[max(unread, 0)], nil, true
	}
	var others []dbNotRead
	named := []foundRPMDB{cands[chosen]}
	for i, c := range cands {
		if i == chosen || slices.ContainsFunc(named, func(o foundRPMDB) bool { return sameRPMDB(files, o, c) }) {
			continue
		}
		if o := secondOf("rpm", c.path(), cands[chosen].path(), held[i].packages+held[i].skipped, held[i].err); len(o) > 0 {
			others, named = append(others, o...), append(named, c)
		}
	}
	return cands[chosen], others, true
}

// dbNotRead is a package database the scan found and did not read. reason
// names the database of its format that was read as the inventory; alone is
// the reason where that one held no package, or was not used, and there is
// no inventory to name. covered is whether every package it records is in
// the database reason names (coveredBy): then it is no loss, and is not
// reported.
type dbNotRead struct {
	path, reason, alone string
	covered             bool
}

// rpmDBHeld is what reading a candidate database showed.
type rpmDBHeld struct {
	packages int // records read as packages: what makes it an inventory
	skipped  int // records that are there and did not parse
	err      error
}

// path is the file the database is read from.
func (db foundRPMDB) path() string {
	switch {
	case db.bdbPath != "":
		return db.bdbPath
	case db.ndbPath != "":
		return db.ndbPath
	}
	return db.sqlitePath
}

// rpmDBCandidates is every rpm database among the probed files, in the
// order of preference: SQLite before the older backends, the relocated
// directory before /var/lib/rpm. One reached under two names is there twice,
// and is told for one only once each has been read (findRPMDB): the reader is
// chosen by the name, so of two names for the same bytes one may read and the
// other not.
func rpmDBCandidates(files map[string]source.FileFromLayer) []foundRPMDB {
	var out []foundRPMDB
	for _, d := range rpmDBDirs {
		p := d + "/rpmdb.sqlite"
		if files[p].Data == nil {
			continue
		}
		db := foundRPMDB{sqlitePath: p, walSize: rpmdb.WALAbsent}
		if w, ok := files[p+"-wal"]; ok && w.Data != nil {
			db.walSize = int64(len(w.Data))
		}
		out = append(out, db)
	}
	for _, d := range rpmDBDirs {
		if files[d+"/Packages"].Data != nil {
			out = append(out, foundRPMDB{bdbPath: d + "/Packages"})
		}
		if files[d+"/Packages.db"].Data != nil {
			out = append(out, foundRPMDB{ndbPath: d + "/Packages.db"})
		}
	}
	return out
}

// sameRPMDB reports whether two candidates are one database: the same bytes
// and, for SQLite, the same write-ahead log. The log is part of the database
// (D45). Compared without it, a database whose log held a package its file
// did not was dropped as a copy of the one beside it, and the package was in
// no inventory and no list (crosscheck of 2026-12-28, item 3). A log that
// holds no frame is no difference.
func sameRPMDB(files map[string]source.FileFromLayer, a, b foundRPMDB) bool {
	if !bytes.Equal(files[a.path()].Data, files[b.path()].Data) {
		return false
	}
	if !rpmdb.WALHoldsChanges(a.walSize) && !rpmdb.WALHoldsChanges(b.walSize) {
		return true
	}
	return bytes.Equal(files[a.path()+"-wal"].Data, files[b.path()+"-wal"].Data)
}

// holdsAPackage reads a candidate database and reports how many package
// records it lists, or why it did not read.
func holdsAPackage(files map[string]source.FileFromLayer, db foundRPMDB) rpmDBHeld {
	var (
		res rpmdb.Result
		err error
	)
	switch {
	case db.bdbPath != "":
		res, err = rpmdb.ReadBDB(files[db.bdbPath].Data, "", db.bdbPath)
	case db.ndbPath != "":
		res, err = rpmdb.ReadNDB(files[db.ndbPath].Data, "", db.ndbPath)
	default:
		res, err = rpmdb.ReadSQLite(files[db.sqlitePath].Data, db.walSize, "", db.sqlitePath)
	}
	return rpmDBHeld{packages: len(res.Packages), skipped: len(res.Skipped), err: err}
}

// secondDatabase is why a database of another format than the one read is
// reported not read.
const secondDatabase = "a second package database; the %s database was read as this image's inventory and this one was not"

// secondDatabaseAlone is the same where no inventory was read.
const secondDatabaseAlone = "a second package database, which this scan did not read"

// journalLinked is what a link in dpkg's journal is to this build.
const journalLinked = "%d dpkg journal entr(y/ies) are links, which this build does not follow"

// parseDpkgStatus reads dpkg's status file with its journal applied.
func parseDpkgStatus(status source.FileFromLayer, journal map[string]source.FileFromLayer, eco string) (dpkgdb.Journaled, error) {
	updates := make([]dpkgdb.File, 0, len(journal))
	for name, u := range journal {
		updates = append(updates, dpkgdb.File{Name: path.Base(name), Path: "/" + name, DiffID: u.DiffID, Data: u.Data})
	}
	return dpkgdb.ParseJournaled(dpkgdb.File{Name: "status", Path: "/" + dpkgDBPath, DiffID: status.DiffID, Data: status.Data}, updates, eco)
}

// chooseDpkgDB says which of an image's two dpkg databases, the status file
// and the status.d directory, is its inventory: findRPMDB's rule, the first
// that holds a package, the status file when neither does. status.d had been
// looked for only where there was no status file, so a distroless image with
// a one-package status file written over it lost every package it came with
// -- 119 findings became 0, nothing unread, exit 0 -- and an empty status
// file made it an image with no package database at all.
//
// The other is returned to be reported when it holds something: a package,
// a link where a stanza should be (a stanza this build does not read), or a
// file that did not parse. Where the status file is the inventory and every
// record of status.d is in it, that is marked (coveredBy): Bazel's
// rules_distroless writes both forms from one package list.
func chooseDpkgDB(status source.FileFromLayer, journal map[string]source.FileFromLayer, journalLinks int, statusD map[string]source.FileFromLayer, statusDLinks int) (chosen string, other []dbNotRead) {
	res, statusErr := parseDpkgStatus(status, journal, "")
	n := len(res.Packages)
	if statusErr == nil && n == 0 {
		// What the status file lacks may be in the journal that was refused,
		// or behind the links in it that were not followed.
		var why []string
		if res.Refused != "" {
			why = append(why, res.Refused)
		}
		if journalLinks > 0 {
			why = append(why, fmt.Sprintf(journalLinked, journalLinks))
		}
		if len(why) > 0 {
			statusErr = errors.New(strings.Join(why, "; "))
		}
	}
	var statusDErr error
	var inD []pkgmeta.Package
	unnamed := false
	for _, name := range source.SortedNames(statusD) {
		p, err := dpkgdb.ParseStanza(bytes.NewReader(statusD[name].Data), "", name)
		if err != nil {
			statusDErr = err
			break
		}
		inD = append(inD, p...)
		unnamed = unnamed || dpkgdb.UnnamedStanza(statusD[name].Data, name)
	}
	if (statusErr != nil || n == 0) && statusDErr == nil && len(inD) > 0 {
		return dbStatusD, secondOf("dpkg", dpkgDBPath, dpkgStatusDir, 0, statusErr)
	}
	other = secondOf("dpkg", dpkgStatusDir, dpkgDBPath, len(inD)+statusDLinks, statusDErr)
	for i := range other {
		other[i].covered = statusDErr == nil && statusDLinks == 0 && !unnamed && coveredBy(inD, res.Packages)
	}
	return dbDpkg, other
}

// coveredBy reports whether every one of pkgs is in inventory, by the name,
// version and architecture the database states. A second database for which
// that holds is no loss to a scan that read the first.
func coveredBy(pkgs, inventory []pkgmeta.Package) bool {
	type id struct{ name, version, arch string }
	have := make(map[id]bool, len(inventory))
	for _, p := range inventory {
		have[id{p.Name, p.Version, p.Arch}] = true
	}
	return !slices.ContainsFunc(pkgs, func(p pkgmeta.Package) bool { return !have[id{p.Name, p.Version, p.Arch}] })
}

// findAPKDB picks the apk database out of the probed files, in apkDBPaths'
// order: the first that holds a package (findRPMDB's rule), the first there
// is when none does. The first that existed was read before, so one layer
// writing a one-record lib/apk/db/installed over a Wolfi image, whose
// database is at usr/lib, took it from 123 findings to 0 with nothing said,
// and an empty file there was an image with no database at all.
//
// The others are returned to be reported when they hold a package or did
// not read. One whose bytes are another's is the same file reached through
// the lib link Wolfi and Chainguard images have, and is not a second one.
// One whose every record is in the database read is marked (coveredBy): two
// layers that wrote that one file, one through the link and one not, are
// reached as two files of different bytes.
func findAPKDB(files map[string]source.FileFromLayer) (_ source.FileFromLayer, at string, others []dbNotRead, found bool) {
	var cands []string
	for _, p := range apkDBPaths {
		if files[p].Data != nil && !slices.ContainsFunc(cands, func(c string) bool { return bytes.Equal(files[c].Data, files[p].Data) }) {
			cands = append(cands, p)
		}
	}
	if len(cands) == 0 {
		return source.FileFromLayer{}, "", nil, false
	}
	if len(cands) == 1 {
		return files[cands[0]], cands[0], nil, true
	}
	chosen, held, errs := -1, make([][]pkgmeta.Package, len(cands)), make([]error, len(cands))
	for i, p := range cands {
		pkgs, err := apkdb.Parse(bytes.NewReader(files[p].Data), "")
		held[i], errs[i] = pkgs, err
		if chosen < 0 && err == nil && len(pkgs) > 0 {
			chosen = i
		}
	}
	chosen = max(chosen, 0)
	for i, p := range cands {
		if i == chosen {
			continue
		}
		for _, o := range secondOf("apk", p, cands[chosen], len(held[i]), errs[i]) {
			o.covered = errs[i] == nil && !apkdb.UnnamedRecord(files[p].Data) && coveredBy(held[i], held[chosen])
			others = append(others, o)
		}
	}
	return files[cands[chosen]], cands[chosen], others, true
}

// secondOf is the report of the database at p, of the same format as the
// one read at read: none when it holds no record and read without an error.
func secondOf(format, p, read string, records int, err error) []dbNotRead {
	switch {
	case err != nil:
		is := fmt.Sprintf("a second %s database, which could not be read (%v)", format, err)
		return []dbNotRead{{path: p, alone: is, reason: fmt.Sprintf("%s; the one at %s was read as this image's inventory", is, read)}}
	case records > 0:
		is := fmt.Sprintf("a second %s database holding %d package record(s)", format, records)
		return []dbNotRead{{path: p, alone: is + ", which this scan did not read", reason: fmt.Sprintf("%s; the one at %s was read as this image's inventory and this one was not", is, read)}}
	}
	return nil
}

// Run scans whatever one target argument names — an SBOM, a container image
// (a registry reference, a docker-archive: tarball, or an oci-dir: layout), a
// Go binary, or a directory with a go.mod — chosen by source.Classify so one
// argument reaches the right loader (D22). Once the
// scan completes and the result is judged trustworthy (D11), opts decides
// the exit code; Options{} reproduces the pre-slice-4 behaviour of always
// exiting 0 on a trustworthy scan, findings or not.
//
// D120: every exit records what produced it. The provenance object is built
// before anything can fail and filled as each stage learns its part; the
// renderers carry it in the report, and when --provenance names a file the
// deferred finish writes the sidecar whichever return was taken — and turns
// the exit into 2 if it cannot.
func Run(ctx context.Context, dbPath, target string, opts Options, stdout, stderr io.Writer) (code int) {
	// QA 2026-12-02 B4: refused before the deferred finish is armed, so the
	// refusal itself writes no sidecar over the input it protects.
	if refuseSidecar(dbPath, target, opts, stderr) {
		return 2
	}
	shown := shownTarget(target)
	r := newRecorder(dbPath, shown, opts, stdout, stderr)
	defer func() { code = r.finish(code) }()
	if shown != target {
		fmt.Fprintf(r.stderr, "error: %q is not a valid reference: %v\n", shown, source.ErrReferenceHoldsMore)
		return 2
	}
	return runStages(ctx, dbPath, target, opts, r.stdout, r.stderr, r)
}

// runStages is Run's body; r is where it records provenance as it goes.
func runStages(ctx context.Context, dbPath, target string, opts Options, stdout, stderr io.Writer, r *recorder) int {
	prov := r.prov
	// D194: the list is the JSON report's. Asked of the table or SARIF it
	// would be dropped without a word, so it is refused before any work.
	if opts.ListPackages && opts.Explain != "" {
		// --explain is its own renderer and refuses --output: telling its
		// user to add --output json would send them into that refusal.
		fmt.Fprintln(stderr, "error: --list-all-pkgs cannot be combined with --explain")
		return 2
	}
	if opts.ListPackages && opts.Output != "json" {
		fmt.Fprintln(stderr, "error: --list-all-pkgs needs --output json")
		return 2
	}
	var (
		inventory pkgmeta.Target
		cat       cyclonedx.Stats
		// manifests stays zero for every target that is neither a directory
		// nor an image, and its disclosure loop below is guarded on kind, so
		// an image or SBOM scan cannot start printing directory diagnostics.
		// An image fills only Unread, with the paths its walk gave up on
		// behind a link chain (audit 2026-10-22 P4).
		manifests dirscan.Manifests
		// unidentified (D196) is what the Java archives hold that could
		// not be named, from whichever kind of target held them.
		unidentified []report.UnidentifiedArchive
		// scope is set only by the image branch (D111): what the image's
		// inventory was read from. nil for every other kind, which the JSON
		// then omits — a directory has no OS database to have read or not.
		scope *report.InventoryScopeRecord
		// image is D119's record of which platform an image scan read; nil
		// for every other kind, which the JSON then omits.
		image *report.ImageRecord
		// imageChoice is what that record was made from, for VEX scope only.
		imageChoice source.PlatformChoice
	)

	kind, path, err := source.Classify(target)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	// D22: the classifier's decision is reported IMMEDIATELY — before the
	// cataloger below ever runs, not after it succeeds — so a wrong guess is
	// visible in the scan's own output even when the cataloger then fails.
	// Printing this after the switch instead meant every error path returned
	// 2 before it was ever reached: a typo'd path that fell through to the
	// registry loader reported "dial tcp: lookup .: no such host" with no
	// hint that assay had read it as an image reference at all, and a
	// directory with no go.mod reported "read go.mod: ... no such file"
	// with no hint it had been read as a directory — exactly the
	// "confusing downstream error" TargetKind's own doc comment
	// (internal/source/image.go) says Classify exists to prevent. stderr,
	// never stdout, so `--output json | jq` stays clean.
	fmt.Fprintf(stderr, "scanned %s as %s %s\n", target, article(kind), kind)
	prov.Target.Kind = kind.String()
	if kind == source.TargetImage && opts.Platform == "" {
		prov.Policy.Platform = defaultPlatformPolicy()
	}

	// D119. After the classification line, so the refusal reads against what
	// the target was taken to be.
	if opts.Platform != "" {
		if kind != source.TargetImage {
			fmt.Fprintf(stderr, "error: --platform applies only to an image; %s is %s %s\n",
				target, article(kind), kind)
			return 2
		}
		if _, err := source.ParsePlatform(opts.Platform); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}

	// Read before the target, because what a document states of an archive's
	// bytes is computed while the archive is read; reported on by applyVEX.
	vexFiles, statedHashes := loadVEX(opts.VEXFiles)

	// path has any file:/dir:/sbom: prefix stripped (source.Classify's own
	// contract); target does not. The three filesystem catalogers below must
	// get path — handing gobinary.Parse or gomod.Parse the raw target would
	// make "dir:./x" the directory name itself. catalogImage is the one
	// exception: it re-parses target itself (docker-archive:/oci-dir: are
	// image-loader syntax, not a stripped prefix), so it keeps getting target.
	switch kind {
	case source.TargetImage:
		t, stats, sc, rec, choice, creds, unresolved, err := catalogImage(ctx, target, opts.Platform, statedHashes, stderr)
		// D118's source name, never a value; only a registry pull has one.
		if source.IsRegistryReference(target) {
			prov.Target.RegistryCredentials = credentialName(creds)
		}
		prov.Target.Image = rec
		if err != nil {
			// D112. An expired --timeout is named as the flag's, with its
			// value, so the reader knows which setting stopped the scan; the
			// underlying error follows because only the walk knows which
			// layer it was in when it stopped.
			if timedOut(ctx, opts, err) {
				fmt.Fprintf(stderr, "error: scan did not finish within %s (--timeout): %v\n", opts.Timeout, err)
				return 2
			}
			// No "open %s:" wrapper. Every error reaching here already names
			// the target, and the one that matters most is not an open failure
			// at all — "no supported package database found" comes from an
			// image that opened perfectly well, and saying "open" first sends
			// the reader looking for the wrong problem.
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		inventory, cat, scope, image, imageChoice = t, stats, &sc, rec, choice
		for _, a := range sc.ApplicationScope {
			unidentified = append(unidentified, a.UnidentifiedList...)
		}
		// Audit 2026-10-22 P4: a path the walk gave up on behind a link chain
		// is the image's own incompleteness, not an absent file -- the chain
		// may lead to the distro's identity or the real package database. It
		// goes where D109 put a directory's unreadable manifest, so the JSON
		// unread[], SARIF's assay/not-read, the table and
		// --fail-on-incomplete (both scopes: a malformed image is the
		// target's to fix, D36) all see it without a second mechanism.
		for _, u := range unresolved {
			manifests.Unread = append(manifests.Unread, dirscan.Unread{Path: u.Path, Reason: u.Reason, Failed: true})
			fmt.Fprintf(stderr, "not read: %s (%s)\n", report.Text(u.Path), report.Text(u.Reason))
		}
		// D141. The D70 gap, said where a person reading the scan sees it:
		// before this only the JSON's inventoryScope carried it, and the
		// table printed "No known vulnerabilities found" over an image whose
		// node_modules and Go binaries were never read. stderr, so stdout
		// stays the report; a note, not a warning, because it describes the
		// scan's scope on every image rather than anything that went wrong.
		if sc.ApplicationPackages != report.ScopeRead {
			applicationScopeNote(stderr, &sc)
		}

	case source.TargetGoBinary:
		prov.Target.SHA256 = fileSHA256(path)
		t, stats, unread, err := gobinary.Parse(path)
		if err != nil {
			// gobinary.Parse's own error already names path (buildinfo's own
			// message does), so no extra wrapper here either.
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		inventory, cat = t, stats
		// QA 2026-12-03 I3: a universal binary's CPU slice that would not
		// read while another did is the target's own incompleteness, and it
		// goes where an image's unresolved path goes (D109's unread[],
		// SARIF's assay/not-read, the table, --fail-on-incomplete in both
		// scopes: the binary is the caller's to rebuild, D36).
		for _, u := range unread {
			manifests.Unread = append(manifests.Unread, dirscan.Unread{Path: path, Reason: u.Reason(), Failed: true})
			fmt.Fprintf(stderr, "not read: %s (%s)\n", report.Text(path), report.Text(u.Reason()))
		}

	case source.TargetJar:
		// jar.Parse returns the raw package slice, not a pkgmeta.Target
		// (D70's fixed signature, shared with every per-manifest cataloger
		// dirscan dispatches to) - wrapped here the same way dirscan.Parse's
		// own callers never see, since a jar scan has exactly one manifest
		// and no merge to do.
		//
		// One read (the D196 follow-up): the packages, the counts, the
		// unidentified list and target.sha256 are all of the bytes
		// jar.ReadArchive parsed, where the hash used to be a read of its own
		// before the parse and the two could describe two files.
		a, err := readJarTarget(path, statedHashes...)
		if err == nil {
			if cerr := a.Consistent(); cerr != nil {
				// Named as dirscan names it; Consistent's own text has no path.
				err = fmt.Errorf("%s: %w", path, cerr)
			}
		}
		if err != nil {
			// The run stops at exit 2. The sidecar still identifies the file
			// that was refused, as it did before the parse took the hash --
			// unless the refusal is that the file changed while it was read,
			// when any hash would name one of two files and say which neither.
			var changed *jar.ChangedError
			if !errors.As(err, &changed) {
				prov.Target.SHA256 = fileSHA256(path)
			}
			// jar's own error already names path.
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		prov.Target.SHA256 = a.SHA256
		for _, u := range a.Unidentified {
			unidentified = append(unidentified, report.UnidentifiedArchive{Path: path, Entry: u.Entry, EntryPath: u.EntryPath, Reason: u.Reason, Detail: u.Detail})
		}
		// Distro stays nil - a jar is not an operating system (D7).
		inventory, cat = pkgmeta.Target{Packages: a.Packages}, a.Stats

	case source.TargetDirectory:
		t, stats, mf, err := dirscan.Parse(path, statedHashes...)
		if err != nil {
			// dirscan.Parse's own error names the root, and the only error it
			// returns is "nothing here this scan understands". An individual
			// manifest that could not be read is reported below instead, so
			// one bad lockfile never costs the rest of the tree.
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		inventory, cat, manifests = t, stats, mf
		for _, u := range mf.UnidentifiedArchives {
			unidentified = append(unidentified, report.UnidentifiedArchive{Path: u.Path, Entry: u.Entry, EntryPath: u.EntryPath, Reason: u.Reason, Detail: u.Detail})
		}
		for _, m := range mf.Read {
			prov.Target.Manifests = append(prov.Target.Manifests,
				report.ManifestProvenance{Path: m.Path, SHA256: m.SHA256})
		}

	default: // source.TargetSBOM
		// Classify only decided "this is some kind of SBOM" (D84) — CycloneDX
		// and SPDX share one TargetKind, whether that kind came from content
		// sniffing or from an explicit sbom: prefix, which bypasses content
		// sniffing entirely (:53's table). So the choice of parser is made
		// again here, by the same content sniff LooksLikeSPDX exports for
		// exactly this, before the file is opened for real.
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "error: open %s: %v\n", path, err)
			return 2
		}
		defer f.Close()

		// Hashed as decodeSBOM reads it, which is the whole file whenever
		// it decodes (decodeSBOM drains to the limit): the bytes judged are
		// the bytes hashed, with no second read.
		h := sha256.New()
		t, stats, err := decodeSBOM(path, io.TeeReader(f, h))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		inventory, cat = t, stats
		prov.Target.SHA256 = hex.EncodeToString(h.Sum(nil))
		prov.Target.SerialNumber = stats.SerialNumber
		prov.Target.DocumentNamespace = stats.DocumentNamespace
	}

	if kind == source.TargetDirectory {
		// D23: go.mod names what the module REQUIRES, not what a build
		// actually links — no toolchain is invoked, so replace/exclude/retract
		// resolution against the wider build graph never happens. Stated on
		// every SUCCESSFUL directory scan, not just when packages are
		// dropped, so the gap cannot be mistaken for a clean, complete result
		// (D20/D21's silent-partial-coverage failure, arriving through a new
		// door).
		//
		// Printed only when a go.mod was actually read, and with THAT
		// manifest's own count rather than cat.Components. Since D26 a
		// directory scan merges several manifests, so the total belongs to all
		// of them — a caveat about go.mod carrying the whole tree's number
		// would be precisely wrong, which is worse than absent because it
		// reads as precise.
		if gomod, ok := manifests.GoMod(); ok {
			fmt.Fprintf(stderr, "go.mod names %d module(s); this is what was requested, "+
				"not what a build links - scan the built binary for that\n", gomod.Components)
		}
		// D26: every manifest the walk recognized and did not turn into
		// packages, named, with the reason. A count alone would tell a reader
		// something is missing without telling them what to do about it.
		//
		// These are exactly the trees the summary's "not evaluated" figure
		// CANNOT account for: a manifest that was never read produces no
		// package, so there is nothing for the skip counter to count. Before
		// this line existed, a directory holding go.mod beside
		// package-lock.json reported the Go packages, said "0 not evaluated",
		// and exited 0 while 24 findings went unmentioned.
		// D38: a line a manifest WAS read but could not use. Named rather than
		// only counted — "3 package(s) with no version to compare" does not say
		// which three, and pinning them is the action being asked for. Printed
		// as its own list so it is not read as a claim that the file went
		// unread, which is the opposite of what happened.
		for _, u := range manifests.Unusable {
			fmt.Fprintf(stderr, "not pinned: %s: %s (%s)\n", report.Text(u.Path), report.Text(u.Line), report.Text(u.Reason))
		}
		// QA 2026-12-04 (the B5 follow-up). A workspace link confirmed to
		// point inside this project is project code: neither a package nor a
		// skip, so it reaches no count and no gate, and is named here so the
		// reader can see what the lockfile held. A lockfile that held only
		// such links says so outright -- "0 components" alone reads the same
		// as a lockfile nobody looked inside.
		for _, l := range manifests.Local {
			fmt.Fprintf(stderr, "local link: %s: %s -> %s (%s)\n", report.Text(l.Path), report.Text(l.Name), report.Text(l.Target), report.Text(l.Reason))
		}
		for _, r := range manifests.LocalOnly() {
			fmt.Fprintf(stderr, "local only: %s: public dependencies: 0, evaluated: 0 (only confirmed local workspace links)\n", report.Text(r.Path))
		}
		for _, u := range manifests.Unread {
			// A tar entry's name may hold a newline, and a line of stderr
			// that begins "error: " is what the provenance sidecar records
			// as the cause of an exit 2 (QA 2026-11-20): the path is the
			// image's text, not this program's.
			fmt.Fprintf(stderr, "not read: %s (%s)\n", report.Text(u.Path), report.Text(u.Reason))
		}
	}

	db, err := store.Open(dbPath)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrSchemaMismatch) ||
			errors.Is(err, store.ErrIncomplete) || errors.Is(err, store.ErrDamaged) {
			fmt.Fprintf(stderr, "error: %v\n", err)
			fmt.Fprintln(stderr, "run `assay db update` to download it, or `assay db build` to build it from source")
			return 2
		}
		fmt.Fprintf(stderr, "error: open database: %v\n", err)
		return 2
	}
	defer db.Close()

	// Read once, unconditionally: the age gates below and the D87 EOL lookup
	// further down all need it, and openReadOnly already proved this
	// exact read succeeds once before store.Open ever returns (its own doc
	// comment) — there is no cheaper "only if a flag needs it" version that
	// does not cost a second round trip through the same bucket.
	m, err := db.Meta()
	if err != nil {
		fmt.Fprintf(stderr, "error: read database metadata: %v\n", err)
		return 2
	}
	// D120/D127. The artifact record is part of the Meta just read, so the
	// record and the database it names were read in the same open: there is
	// no second file whose generation could differ. Built here, before any
	// gate below can refuse the scan.
	prov.Database = report.NewDatabaseProvenance(m)

	if opts.VerifyDB {
		if _, err := db.Verify(); err != nil {
			fmt.Fprintf(stderr, "error: --verify-db: %v\n", err)
			fmt.Fprintln(stderr, "run `assay db update` to download it again, or `assay db build` to build it from source")
			return 2
		}
	}

	// D59. Before matching, not after: a scan that will be refused for age
	// should not spend the time, and a summary printed first would be a
	// verdict from data the next line calls untrustworthy.
	//
	// D113: judged for the keys this inventory holds, which are known here
	// because cataloging finished above — a provider the matcher will not
	// consult for this target does not set the age it is judged by.
	if opts.DBMaxAge > 0 {
		if code := checkDBAge(m, scanKeys(inventory), opts.DBMaxAge, time.Now(), stderr); code != 0 {
			return code
		}
	}
	// D113. After the advisory check, so a scan failing both names the
	// advisory age first — that is the one that can make a clean result
	// untrustworthy; stale ratings only leave findings under-scored.
	if opts.DBMaxRatingAge > 0 {
		if code := checkRatingAge(m, opts.DBMaxRatingAge, time.Now(), stderr); code != 0 {
			return code
		}
	}
	// D139. After the gates, so a scan they refuse prints the refusal and
	// not a warning about the same staleness; before matching, so the
	// warning leads the stderr a reader sees.
	warnIfStale(m, time.Now(), stderr)
	// The end-of-life catalog can be older than the build that carries it (a
	// ratings-only build with EOL_ENABLE=0 keeps its seed's), so it has its
	// own age, judged against clockNow(): the same "today" the D87 lookup
	// below holds EOLFrom to.
	warnIfEOLStale(m, opts.FailOnEOL, clockNow(), stderr)

	res, err := matcher.New(db).Match(inventory)
	if err != nil {
		fmt.Fprintf(stderr, "error: match: %v\n", err)
		return 2
	}

	// Ignore rules (the VEX/ignore feature) waive findings the user has
	// judged irrelevant, moving them into res.Suppressed. This runs BEFORE
	// the renderers and the verdict: a waived finding must not reach the
	// table or trip --fail-on, but every renderer still shows it as a
	// counted, reasoned block — the matcher stayed pure, and suppression is
	// visible, never silent (matcher.Result.Suppressed's own doc comment).
	// Its own name: this function's result is the named `code`, and := here
	// would assign that.
	ignoreCode, tellIgnoreNotices := applyIgnoreRules(&res, opts.IgnoreFile, stderr, &prov.Waivers)
	if ignoreCode != 0 {
		return ignoreCode
	}

	// D104. Runs AFTER applyIgnoreRules, deliberately: a finding
	// .assay.yaml already waived is gone from res.Findings by this point, so
	// no VEX document re-evaluates it — one suppression, one reason, and
	// whichever mechanism ran first wins, rather than a finding silently
	// carrying two waivers or the second one overwriting the first's reason.
	if code := applyVEX(&res, vexFiles, vexTarget(kind, target, image, imageChoice, inventory), stderr, &prov.Waivers); code != 0 {
		return code
	}
	// The ignore file's word about a notice that waived nothing, asked of
	// what both passes left: decided before VEX ran, it called a finding
	// "still reported" that a statement then waived (D172 revised).
	tellIgnoreNotices(res.Findings)

	// D87. Computed unconditionally — not only when --fail-on-eol is set —
	// because the table/JSON/SARIF renderers surface the fact regardless of
	// the gate (the same shape KEV membership already is: the table marks
	// it whether or not --fail-on-kev was ever passed). clockNow(), not
	// time.Now() directly, is the seam a test pins to drive both sides of
	// the EOLFrom boundary without waiting for a real date to pass.
	eolStatus := lookupEOL(inventory.Distro, m.EOL, eolDataAsOf(m), clockNow())

	// D111. Computed here, from what Run already holds — the inventory, the
	// Meta read above for --db-max-age, and the matcher's skips — and threaded
	// to every renderer the way eolStatus is, so the table, the JSON and the
	// SARIF state one answer. Not a matcher.Result field: the Matcher is a core
	// type, and these are facts about the target, not about the match.
	// After the waivers above on purpose: they move findings, never skips, so
	// the per-key evaluated counts are the same either way, and computing it
	// last keeps it beside the renderers that read it.
	cov := report.Coverage{
		Keys:                 report.CoverageOf(inventory, m, res.Skipped),
		Distro:               report.DistroOf(inventory.Distro),
		InventoryScope:       scope,
		UnidentifiedArchives: unidentified,
		ListPackages:         opts.ListPackages,
		Packages:             inventory.Packages,
		NothingRead:          nothingRead(kind, manifests),
		Image:                image,
		Provenance:           prov,
	}
	if kind == source.TargetGoBinary || kind == source.TargetJar {
		cov.TargetFile = path
	}
	// D179. On stderr for the table, JSON and SARIF runs; --explain prints it
	// under the Alpine finding it explains instead, since that output is
	// about one package and may be about another ecosystem's.
	if opts.Explain == "" {
		report.AssessmentScopeNote(stderr, cov)
	}

	// Three renderers, exactly one chosen: --explain replaces the report
	// with one advisory's evidence, --output json replaces it with the
	// stable document, and the default remains the human table. None of the
	// three changes what happens below — sum still decides Trustworthy() and
	// verdict() the same way regardless of which renderer produced it,
	// because explain/json pick a RENDERER, not a different notion of
	// what the scan found (D11's precedence is a property of the scan, not
	// of how it is displayed).
	//
	// manifests.Unread goes to every one of them, --explain's Summarize
	// included (D109): Summarize counts its Failed entries into
	// TargetIncomplete, so --fail-on-incomplete=target sees them through the
	// same sum verdict() reads, whichever renderer ran. The stderr
	// "not read:" lines above stay - stderr is still the human channel - but
	// they are no longer the only one.
	var sum report.Summary
	switch {
	case opts.Explain != "":
		// Summarize, not Table: Table would also print to stdout, and
		// --explain must be the ONLY thing written there, the same
		// discipline --output json owes `| jq`.
		sum = report.Summarize(res, cat, manifests.Unread, cov)
		n, werr := report.Explain(stdout, res, opts.Explain)
		if werr != nil {
			fmt.Fprintf(stderr, "error: write report: %v\n", werr)
			return 2
		}
		if n == 0 {
			// A typo'd or unmatched identifier is a request that could not
			// be honoured, not a vacuously successful empty report — the
			// same "loud, not silent" rule every other CLI input mistake in
			// this package already follows.
			fmt.Fprintf(stderr, "error: no finding matches advisory or alias %q\n", opts.Explain)
			return 2
		}
		// Explain is the one renderer that shows a single finding, so on its
		// own it discloses nothing about the rest of the scan. The table
		// prints the counts and the "Not evaluated" block; the JSON document
		// carries them in `summary`. Without this, `--explain X` on a target
		// where a third of the packages were never checked printed a
		// confident explanation, exited 0, and said so nowhere — a partial
		// scan folded silently into a clean verdict, which is the one thing
		// this project's CLI contract forbids outright.
		//
		// stderr, not stdout: stdout belongs to the explanation alone.
		if sum.NotEvaluated > 0 || sum.IncompleteChecks > 0 {
			fmt.Fprintf(stderr,
				"warning: %d package(s) not evaluated and %d check(s) incomplete - this scan is NOT complete\n",
				sum.NotEvaluated, sum.IncompleteChecks)
		}
		// D87's line, which every other renderer shows whether or not
		// --fail-on-eol was given, on stderr for the reason the warning
		// above is: the target's state, said beside the one finding. Under
		// the gate it is the reason for the exit code (N-OUT-2).
		report.ExplainEOLNote(stderr, eolStatus)
	case opts.Output == "json":
		sum, err = report.JSON(stdout, res, cat, manifests.Unread, eolStatus, cov)
		if err != nil {
			fmt.Fprintf(stderr, "error: write report: %v\n", err)
			return 2
		}
	case opts.Output == "sarif":
		// D55. The target is passed so a result message can name what was
		// scanned: a SARIF file is read in a web UI detached from the
		// command that produced it, where "libc6 is affected" alone does
		// not say which image.
		localPath := sarifTargetPath(target, kind, path)
		if localPath == report.NoFileLocation && report.SARIFHasTargetResults(cat, cov) {
			warnNoTargetLocation(stderr, target)
		}
		sum, err = report.SARIF(stdout, res, cat, manifests.Unread, target, localPath, opts.Version, eolStatus, cov)
		if err != nil {
			fmt.Fprintf(stderr, "error: write report: %v\n", err)
			return 2
		}
	default:
		sum, err = report.TableGated(stdout, res, cat, manifests.Unread, eolStatus, cov, opts.Colorize,
			func(f matcher.Finding) bool { return gatesFinding(opts, f) })
		if err != nil {
			fmt.Fprintf(stderr, "error: write report: %v\n", err)
			return 2
		}
	}
	// D87: --fail-on-eol asked a question this scan could not answer.
	// Naming WHY, never a silent skip and never treated as a false trip —
	// the gate itself (verdict, below) simply does not fire when
	// eolStatus.Known is false, and this is the only place that says so.
	// Gated on the FLAG, unlike the Red Hat mainline-errata note above: an
	// SBOM with no distro identity is routine and not worth a caveat on
	// every scan, but a caller who explicitly asked this question and got
	// no answer needs to know their gate is not doing anything.
	if opts.FailOnEOL && !eolStatus.Known {
		fmt.Fprintf(stderr, "warning: EOL unknown: %s\n", eolStatus.Reason)
	}
	// D87's rule for the two gates beside it (QA 2026-11-20): a gate the
	// caller armed that this database cannot answer says so. A database
	// built with KEV_ENABLE=0 or EPSS_ENABLE=0 holds no such source, no
	// finding can be KEV-listed or carry a probability, and --fail-on-kev or
	// --fail-on-epss then passed every scan with nothing on stderr. Gated on
	// the flag, for the reason the EOL warning is; a warning, as there,
	// because "no source" is the database's state, not a verdict on the
	// target, and --db-max-rating-age is the flag that refuses it.
	if opts.FailOnKEV {
		if _, ok := m.Ratings[kevSource]; !ok {
			fmt.Fprintln(stderr, "warning: --fail-on-kev given, but this database carries no KEV catalog, so the gate cannot fire; run `assay db update`, or build with KEV_ENABLE=1")
		}
	}
	if opts.FailOnEPSS != nil {
		if _, ok := m.Ratings[epssSource]; !ok {
			fmt.Fprintln(stderr, "warning: --fail-on-epss given, but this database carries no EPSS scores, so the gate cannot fire; run `assay db update`, or build with EPSS_ENABLE=1")
		}
	}
	// D47's debt, paid on stderr so `--output json | jq` stays clean.
	//
	// Red Hat findings are matched against MAINLINE errata, because the
	// support channel that would pick between mainline, EUS, AUS, TUS and E4S
	// is a subscription attribute with no filesystem representation —
	// /etc/os-release says "9.8" and nothing on disk says which channel the
	// host is entitled to. Restricting to mainline is what makes the key
	// derivable at all, and it drops fixed-version ambiguity from 25.1% of
	// (CVE, package, major) groups to 6.1%; the residual is a real divergence
	// and a reader has to be told, not left to discover that a fixed version
	// they cannot install was quoted at them.
	//
	// Printed whenever a Red Hat finding was emitted rather than whenever the
	// distro is RHEL: a scan that produced none has nothing to caveat, and a
	// caveat attached to nothing is one readers learn to skip.
	if redHatFindings(res.Findings) {
		fmt.Fprintln(stderr,
			"note: Red Hat findings are matched against mainline RHEL errata. A host on "+
				"Extended Update Support, AUS, TUS, E4S or Extended Life-cycle Support may have a "+
				"different fixed version for the same CVE; the support channel is a subscription "+
				"attribute and is not readable from the filesystem.")
	}
	// The report already said so in prose; exiting 0 anyway would let CI read a
	// scan that evaluated nothing as a pass (D11).
	if !sum.Trustworthy() {
		fmt.Fprintf(stderr,
			"error: none of the %d component(s) could be evaluated; this result cannot be trusted\n",
			sum.Components)
		return 2
	}
	// A manifest that was found and could not be read is a statement about
	// coverage, and it has to reach the exit code the way every other
	// incomplete-coverage path does (D11: 2 outranks the content of the
	// result). Trustworthy() cannot see it — an unreadable manifest yields no
	// packages, so it contributes nothing to Components and nothing to the
	// skip counters, which is the same blind spot D26 exists to close, one
	// level up.
	//
	// Two cases, deliberately different. Nothing readable at all means the
	// scan could not run: that is an unconditional 2, and it restores what
	// happened before this cataloger existed, when gomod.Parse's error
	// returned 2 for a directory whose go.mod would not parse. A partial
	// failure is a normal incomplete scan, so it is opt-in through
	// --fail-on-incomplete rather than failing every CI job that has one bad
	// lockfile in a large tree (D21's reasoning for that flag being opt-in).
	//
	// An image's unresolved paths (audit 2026-10-22 P4) take only the second
	// case: an image has no manifests to have read, so "nothing readable" is
	// a directory's question, and an image whose inventory could not be read
	// at all already failed in catalogFromImage.
	if manifests.AnyFailed() {
		if nothingRead(kind, manifests) {
			fmt.Fprintln(stderr,
				"error: no manifest in this directory could be read; this result cannot be trusted")
			return 2
		}
		if opts.FailOnIncomplete {
			what := "manifest"
			if kind == source.TargetImage {
				what = "image path"
			}
			fmt.Fprintf(stderr, "error: at least one %s could not be read (--fail-on-incomplete)\n", what)
			return 2
		}
	}
	// The incompleteness gates are the only verdict that reaches 2, and 2 is
	// the code that means "could not be trusted" -- so it is said on stderr
	// in the shape the unread-manifest branch above uses, naming the flag
	// form that fired. Until QA 2026-11-02 (P3 #7) this was the one exit 2
	// with no `error:` line: a CI log showed a bare exit code, and the
	// provenance recorder carried a private reason for it that named
	// --fail-on-incomplete even when =target had fired. The line is also
	// what the sidecar records as run.error, through errorLineWriter, like
	// every other exit 2 (D120).
	if flag := incompleteGate(opts, sum); flag != "" {
		switch flag {
		case "--fail-on-incomplete=target":
			// TargetIncomplete counts every skip with the target's cause,
			// whole packages, advisory-scoped checks and unread manifests
			// alike (report.Summary), so the line names all three units
			// rather than claiming a package count it does not have.
			fmt.Fprintf(stderr, "error: %d package(s), check(s) or manifest(s) of the target itself could not be evaluated (%s)\n",
				sum.TargetIncomplete, flag)
		default:
			fmt.Fprintf(stderr, "error: %d package(s) not evaluated and %d check(s) incomplete (%s)\n",
				sum.NotEvaluated, sum.IncompleteChecks, flag)
		}
	}
	if n := undeterminedAtOrAbove(opts, res.Findings); n > 0 {
		// Said where the exit code is decided: a reader who sees a high
		// finding and exit 0 is owed the reason.
		// "Not counted by --fail-on", never "did not count toward the exit
		// code": another gate the caller named may count the same finding
		// (branch review).
		fmt.Fprintf(stderr, "note: %d finding(s) at or above --fail-on %s are not counted by it: "+
			"the distribution has not determined whether the package is affected (fixState undetermined, D188)\n",
			n, *opts.FailOn)
	}
	return verdict(opts, sum, res.Findings, eolStatus)
}

// incompleteGate names the --fail-on-incomplete flag form that fires on sum,
// or "" when neither does. verdict reads it for the exit code and Run for the
// error line, so the two cannot disagree about which gate fired: the broad
// flag is consulted first, as verdict always has, so when both are armed and
// both fire the line names the broad one.
func incompleteGate(opts Options, sum report.Summary) string {
	if opts.FailOnIncomplete && (sum.NotEvaluated > 0 || sum.IncompleteChecks > 0) {
		return "--fail-on-incomplete"
	}
	// D36: the same exit code for a narrower cause. Deliberately a second
	// condition rather than a mode on the first — the two are independent
	// questions ("did anything go unchecked" and "did MY data go unchecked"),
	// and a pipeline may reasonably ask both.
	//
	// D109: a manifest the scan could not read arrives here too, through
	// Summarize, rather than through a second AnyFailed branch beside the
	// broad flag's - one count, read by the JSON, the table and this gate.
	if opts.FailOnIncompleteTarget && sum.TargetIncomplete > 0 {
		return "--fail-on-incomplete=target"
	}
	return ""
}

// article returns the indefinite article to pair with kind.String() so the
// disclosure line reads as English rather than always defaulting to "a" —
// "a sbom" and "a image" are the two spellings that read wrong (an SBOM is
// pronounced as its own letters; "image" starts on a vowel sound).
// "directory" and "go-binary" both take "a".
func article(kind source.TargetKind) string {
	switch kind {
	case source.TargetImage, source.TargetSBOM:
		return "an"
	default:
		return "a"
	}
}

// verdict turns a completed, trustworthy scan into an exit code under the
// three --fail-on* gates and D11's 2 > 1 > 0 precedence: an untrustworthy —
// here, incomplete — result outranks its content, so FailOnIncomplete is
// checked first and, if it fires, the findings below are never even
// consulted. Options{} (no flags at all) always returns 0, which is what
// keeps a scan with no flags set exiting exactly as it did before this gate
// existed.
//
// FailOnUnknown reads sum.UnknownSeverity rather than re-deriving "is there
// an unrated finding" by looping findings itself: report.Table already
// counts exactly that, and its own doc comment says a --fail-on-unknown gate
// is meant to read it directly. Re-deriving the same fact a second way here
// would be the identical two-paths-can-drift hazard the brief calls out for
// AtOrAbove, one field over — so the loop below exists only for FailOn.

// applyIgnoreRules loads the ignore config and moves waived findings from
// res.Findings into res.Suppressed. It is a no-op (exit 0, nothing changed)
// when no config is named and none is discovered — a project with no
// .assay.yaml scans exactly as before — and when IgnoreNone was named. A
// named-but-unreadable or malformed config fails the scan at exit 2, on
// IgnoreFile's own reasoning: a broken waiver list is a mistake to surface,
// not one to run past.
//
// w receives the file's provenance (D120): the path as given, or the default
// name when it was discovered — never the absolute path discovery resolved,
// which names the working directory — its hash, and what each rule did. With
// IgnoreNone it records "none", not discovered, so a reader can tell "opted
// out" from "nothing was there to discover" (which leaves it null).
func applyIgnoreRules(res *matcher.Result, ignoreFile string, stderr io.Writer, w *report.WaiversProvenance) (code int, tellNotices func(reported []matcher.Finding)) {
	tellNotices = func([]matcher.Finding) {}
	path := ignoreFile
	rec := &report.IgnoreFileProvenance{Path: ignoreFile, Rules: []report.IgnoreRuleProvenance{}}
	if path == IgnoreNone {
		w.IgnoreFile = rec
		return 0, tellNotices
	}
	if path == "" {
		// No --config: look for the default in the working directory, and
		// run without one if there is none.
		wd, err := os.Getwd()
		if err != nil {
			return 0, tellNotices // cannot look; behave as if there is no config
		}
		p, ok := ignore.Discover(wd)
		if !ok {
			return 0, tellNotices
		}
		path = p
		rec.Path, rec.Discovered = ignore.DefaultFile, true
	}
	w.IgnoreFile = rec
	cfg, err := ignore.Load(path)
	if err != nil {
		msg := err.Error()
		if rec.Discovered {
			// D120: the discovered path is absolute — the working directory,
			// the username inside it — and this line becomes the sidecar's
			// run.error. The file is by definition in the directory the scan
			// ran from, so its default name says where it is.
			msg = strings.ReplaceAll(msg, path, ignore.DefaultFile)
		}
		fmt.Fprintf(stderr, "error: %s\n", msg)
		return 2, tellNotices
	}
	warn := func(msg string) { fmt.Fprintf(stderr, "warning: %s\n", msg) }
	rec.SHA256 = cfg.SHA256
	kept, suppressed, rules := cfg.Apply(res.Findings, time.Now(), warn)
	// Told by the caller once VEX has run too: a rule is told its notice
	// waived nothing only for a finding the scan reports in the end.
	tellNotices = func(reported []matcher.Finding) {
		for _, line := range cfg.NoticeWarnings(reported, rules) {
			warn(line)
		}
	}
	for _, rr := range rules {
		rec.Rules = append(rec.Rules, report.IgnoreRuleProvenance{
			Rule: rr.Rule, Expires: rr.Expires, Expired: rr.Expired, Matched: rr.Matched,
		})
	}
	res.Findings = kept
	res.Suppressed = suppressed
	if len(suppressed) > 0 {
		fmt.Fprintf(stderr, "%d finding(s) suppressed by %s\n", len(suppressed), path)
	}
	if n := stillReported(kept, "ignore-file"); n > 0 {
		fmt.Fprintf(stderr, "%d CVE(s) waived by %s on finding(s) still reported for the other CVEs they bundle\n", n, path)
	}
	return 0, tellNotices
}

// stillReported counts the bundled CVEs source has waived on findings that
// are still reported (D171), so a waiver that removed no finding is not
// silent about what it did.
func stillReported(findings []matcher.Finding, source string) int {
	n := 0
	for _, f := range findings {
		for _, w := range f.Waived {
			if w.Source == source {
				n++
			}
		}
	}
	return n
}

// vexFile is one --vex document, or why it could not be read.
type vexFile struct {
	path string
	doc  *vex.Document
	err  error
}

// loadVEX reads the --vex documents, each once: one may be a pipe. hashes is
// what they state of a build's bytes beside SHA-256.
func loadVEX(paths []string) (files []vexFile, hashes []string) {
	var docs []*vex.Document
	for _, p := range paths {
		doc, err := vex.Load(p)
		files = append(files, vexFile{p, doc, err})
		if err == nil {
			docs = append(docs, doc)
		}
	}
	return files, vex.StatedHashes(docs)
}

// applyVEX takes every --vex document in order and moves the findings each
// one exonerates from res.Findings into res.Suppressed, the same shape
// applyIgnoreRules already established. It is a no-op when no --vex was
// given — files is nil and the loop below never runs, so a scan with no
// VEX input behaves exactly as before D104. A document that cannot be read
// or parsed fails the scan at exit 2 with its path named in the error, on
// the identical "an unreadable waiver is untrustworthy input" reasoning
// applyIgnoreRules already applies to a malformed .assay.yaml (D11).
//
// The documents are applied as one set of statements (vex.ApplyAll): the
// latest statement about a finding wins whichever document holds it.
//
// D121: target scopes every statement that names an image, and after the
// last document one line says what applied to nothing — the statements
// that matched no finding, and the findings that carried no purl for any
// statement to match. Before D121 an image's OS packages had no purl, so a
// statement about one matched nothing and the scan said nothing about it;
// the line exists so that state can never again be silent. It is printed
// whenever --vex was given, zeros included, so its absence means no VEX.
//
// w receives each document's provenance (D120), appended before its error is so
// a document that fails to load is still named in the record.
func applyVEX(res *matcher.Result, files []vexFile, target vex.Target, stderr io.Writer, w *report.WaiversProvenance) int {
	if len(files) == 0 {
		return 0
	}
	warn := func(msg string) { fmt.Fprintf(stderr, "warning: %s\n", msg) }
	noPURL := 0
	for _, f := range res.Findings {
		if f.Package.PURL == "" {
			noPURL++
		}
	}
	docs := make([]*vex.Document, 0, len(files))
	for _, f := range files {
		w.VEX = append(w.VEX, report.VEXProvenance{Path: f.path})
		doc, err := f.doc, f.err
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		rec := &w.VEX[len(w.VEX)-1]
		rec.SHA256, rec.ID = doc.SHA256, doc.ID
		docs = append(docs, doc)
	}
	kept, suppressed, stats := vex.ApplyAll(docs, res.Findings, target, warn)
	res.Findings = kept
	res.Suppressed = append(res.Suppressed, suppressed...)
	var total vex.Stats
	first := len(w.VEX) - len(files)
	for n, f := range files {
		path := f.path
		st := stats[n]
		rec := &w.VEX[first+n]
		rec.Statements, rec.Applied, rec.Skipped = st.Statements, st.Applied, st.Skipped
		rec.OutOfScope, rec.Unmatched = st.OutOfScope, st.Unmatched
		if st.Applied > 0 {
			fmt.Fprintf(stderr, "%d finding(s) suppressed by VEX (%s)\n", st.Applied, path)
		}
		// D171. Counted on what is still reported: a CVE waived on the way
		// to a finding's suppression is already in the line above.
		if st.WaivedKept > 0 {
			fmt.Fprintf(stderr, "%d CVE(s) waived by VEX (%s) on finding(s) still reported for the other CVEs they bundle\n", st.WaivedKept, path)
		}
		total.Statements += st.Statements
		total.Unmatched += st.Unmatched
		total.Skipped += st.Skipped
		total.OutOfScope += st.OutOfScope
	}
	fmt.Fprintf(stderr, "vex: %d of %d statement(s) matched no finding (%d name an image that is not this target, "+
		"%d skipped); %d finding(s) carry no purl to match against\n",
		total.Unmatched, total.Statements, total.OutOfScope, total.Skipped, noPURL)
	return 0
}

// vexTarget describes what was scanned for VEX scope (D121). An image of any
// loader is an image and is identified by the digests D119 recorded; only a
// registry reference also has a repository and tag, taken from the reference
// as typed. Everything else is the zero Target, so a statement naming an
// image is skipped in an SBOM, directory or binary scan: the scan cannot
// know it is that image.
//
// An SBOM's own component graph goes with it (QA 2026-12-03 K2): a statement
// scoped to a product inside the SBOM is held to the relationships the SBOM
// states.
func vexTarget(kind source.TargetKind, target string, image *report.ImageRecord, choice source.PlatformChoice, inventory pkgmeta.Target) vex.Target {
	d := inventory.Distro
	t := vex.Target{Components: inventory.Components}
	if d != nil && d.ID == "ubuntu" {
		// Held to the release VERSION_ID names: os-release (or an SBOM's
		// operating system) saying kinetic beside 22.04 is evidence of
		// nothing (main QA of f554fb2, 2026-11-13).
		t.UbuntuCodename = pkgmeta.UbuntuCodenameEvidence(pkgmeta.UbuntuCodenameOf(*d))
		if eco, err := d.Ecosystem(); err == nil {
			t.UbuntuCodenameKey = eco
		}
	}
	if kind != source.TargetImage {
		return t
	}
	t.Image = true
	if source.IsRegistryReference(target) {
		t.Repository, t.Tag = vex.TargetFromReference(target)
	}
	if image != nil {
		// Every index on the path to the image, not only the one that listed
		// it: a statement naming the outer index of a nested one was skipped
		// (QA 2026-10-30).
		t.Digests = append([]string{image.ManifestDigest, image.IndexDigest}, choice.OuterIndexDigests...)
		t.ContentHashes = choice.ContentHashes
		// The platform the scan selected, so an index digest beside an arch
		// qualifier names one of the index's images, not all (QA B1).
		t.Platform = image.Platform
	}
	return t
}

func verdict(opts Options, sum report.Summary, findings []matcher.Finding, eol report.EOLStatus) int {
	if incompleteGate(opts, sum) != "" {
		return 2
	}
	if opts.FailOnUnknown && sum.UnknownSeverity > 0 {
		return 1
	}
	// D48. Checked beside FailOnUnknown rather than inside the loop below,
	// because Summarize already counted it and re-deriving the same fact a
	// second way here is the drift hazard the FailOnUnknown comment names one
	// field over.
	if opts.FailOnUnfixable && sum.Unfixable > 0 {
		return 1
	}
	// D52, and reading Summarize's count for the same reason: the renderer,
	// the JSON and this gate must not each decide separately what counts as
	// will-not-fix.
	if opts.FailOnUnfixableWontFix && sum.WontFix > 0 {
		return 1
	}
	// D86. Checked beside the unfixable gates above, and reading the count
	// Summarize already computed for the same reason those do: the table's
	// own "known-exploited" count and this gate must not drift apart on what
	// counts as one.
	if opts.FailOnKEV && sum.KnownExploited > 0 {
		return 1
	}
	// D87. Fires only when eol.Known is true AND eol.EOL is true — never on
	// an unanswered lookup (Run's own disclosure already warned about that
	// case on stderr, before verdict was ever called), which is the D17
	// "absent stays absent" discipline applied to a target-level fact
	// instead of a per-finding one: a flag that could trip on "we don't
	// know" would punish every SBOM with no distro identity the same as an
	// image that is genuinely unsupported.
	if opts.FailOnEOL && eol.Known && eol.EOL {
		return 1
	}
	// D86. No precomputed count to read here, unlike FailOnKEV just above:
	// the threshold is a caller-supplied number, not a fixed classification
	// like KnownExploited or WontFix, so Summarize has nothing it could have
	// counted in advance. Absent stays absent (D17's shape) because MaxEPSS's
	// own ok is false for a finding no source scored, and the loop below
	// only ever compares the ones that came back true.
	if opts.FailOnEPSS != nil {
		for _, f := range findings {
			if v, ok := f.MaxEPSS(); ok && v >= *opts.FailOnEPSS {
				return 1
			}
		}
	}
	for _, f := range findings {
		// No separate "unless f.Severity is Unknown" guard: AtOrAbove already
		// returns false whenever the finding's band is Unknown, against any
		// threshold including None (D17). See the Options.FailOn doc comment.
		//
		// D188: a finding in the state Debian's tracker calls undetermined
		// is reported and does not trip the band. The distribution has not
		// said the package is affected; its band is the CVE's, not a
		// judgement of this package. The gates a caller names for a fact
		// about the CVE or the finding itself (--fail-on-unfixable,
		// --fail-on-unknown, --fail-on-kev, --fail-on-epss) read it as
		// before.
		if opts.FailOn != nil && f.Severity.AtOrAbove(*opts.FailOn) && f.FixState() != advisory.FixStateUndetermined {
			return 1
		}
	}
	return 0
}

// gatesFinding reports whether a --fail-on option that is about findings
// counts f: verdict's rules, asked of one finding, for the table, which
// gives such a finding a row of its own. TestGatesFinding_AgreesWithVerdict
// holds the two together. --fail-on-eol and --fail-on-incomplete are about
// the target and are not here.
func gatesFinding(opts Options, f matcher.Finding) bool {
	if opts.FailOnUnknown && f.Severity == severity.Unknown ||
		opts.FailOnUnfixable && f.Unfixable() ||
		opts.FailOnUnfixableWontFix && f.FixState() == advisory.FixStateWontFix {
		return true
	}
	if opts.FailOnKEV {
		if _, ok := f.KnownExploited(); ok {
			return true
		}
	}
	if opts.FailOnEPSS != nil {
		if v, ok := f.MaxEPSS(); ok && v >= *opts.FailOnEPSS {
			return true
		}
	}
	return opts.FailOn != nil && f.Severity.AtOrAbove(*opts.FailOn) && f.FixState() != advisory.FixStateUndetermined
}

// undeterminedAtOrAbove counts the findings verdict passed over for D188:
// at or above --fail-on, and undetermined.
func undeterminedAtOrAbove(opts Options, findings []matcher.Finding) int {
	if opts.FailOn == nil {
		return 0
	}
	n := 0
	for _, f := range findings {
		if f.Severity.AtOrAbove(*opts.FailOn) && f.FixState() == advisory.FixStateUndetermined {
			n++
		}
	}
	return n
}

// timedOut reports whether err ended the scan because the deadline --timeout
// set expired (D112). The error chain is asked first; the context itself is
// asked too, because a registry client is free to flatten the context's error
// into a message of its own, and a scan that failed after its deadline passed
// is one that did not finish within it either way. Zero opts.Timeout means the
// deadline, if any, is not the flag's, so it is not named as the flag's.
func timedOut(ctx context.Context, opts Options, err error) bool {
	if opts.Timeout <= 0 {
		return false
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// countingReader counts the bytes it returns. decodeSBOM reads through one
// to learn whether the document reached the limit, which neither decoder can
// say: a LimitReader that stops mid-document leaves them reporting a syntax
// error, not a size.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// decodeSBOM picks the SBOM's decoder and runs it under D112's per-file limit,
// source.MaxFileBytes — the same variable an image's files are read under.
//
// The bound sits here, around both decoders, rather than inside each: this is
// the one place a scan hands them a reader nothing has bounded yet (the other
// caller, bitnamidb, decodes bytes source already read under the same limit),
// so one wrapper bounds both with one number, and a test that lowers the
// per-file limit lowers it for every file a scan reads rather than for one
// package's.
//
// Over the limit is detected by count, not by the decoder's error: limit+1
// bytes read means the file is longer than the limit wherever the decoder
// stopped. A document that decodes cleanly is still drained to the limit, so
// a file whose JSON value ends early but whose bytes run on past it is refused
// as well — the limit is on the file, as it is for an image's files, not on
// how much of it one decoder happened to buffer.
func decodeSBOM(path string, r io.Reader) (pkgmeta.Target, cyclonedx.Stats, error) {
	cr := &countingReader{r: io.LimitReader(r, source.MaxFileBytes+1)}
	parse := cyclonedx.Parse
	if source.LooksLikeSPDX(path) {
		parse = spdx.Parse
	}
	t, stats, err := parse(cr)
	if err == nil {
		// Drained for the size bound: the readers stop at the end of the
		// document's JSON value (and refuse anything but whitespace after
		// it, cyclonedx.DecodeOne), and the decoder has buffered ahead.
		if _, derr := io.Copy(io.Discard, cr); derr != nil {
			err = fmt.Errorf("read: %w", derr)
		}
		// D153, on SBOM input (QA 2026-11-02 #1). An rpm purl's upstream
		// qualifier is the SRPM file name, which carries no epoch, so the
		// source's epoch is placed from the document's other packages --
		// the main package's, else the siblings' -- exactly as the image
		// path does after reading an rpmdb (catalogFromImage). Here, once
		// for the whole document and for both readers, so an image and the
		// SBOM syft wrote of it judge mod_ssl the same way. Packages whose
		// Upstream is not an SRPM name (deb, apk, an SPDX GENERATES edge,
		// every language ecosystem) are left as the cataloger set them.
		// Only the rpm packages are handed over (review of #233): the
		// pass's third step falls back to the epoch of any package whose
		// NAME is the SRPM's, and on an image every such package is an
		// rpm, but an SBOM may list an npm or PyPI package called httpd
		// beside mod_ssl and would lend the source its empty epoch.
		rpms := make([]pkgmeta.Package, 0, len(t.Packages))
		at := make([]int, 0, len(t.Packages))
		for i, p := range t.Packages {
			if p.Type == "rpm" {
				rpms = append(rpms, p)
				at = append(at, i)
			}
		}
		rpmdb.ResolveSourceVersions(rpms)
		for k, i := range at {
			t.Packages[i] = rpms[k]
		}
	}
	if cr.n > source.MaxFileBytes {
		return pkgmeta.Target{}, cyclonedx.Stats{}, source.FileLimitError(path)
	}
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return t, stats, nil
}

// catalogImage opens ref and builds a Target from it. It is a thin wrapper
// around catalogFromImage so tests can drive the cataloging logic directly,
// against a hand-built *source.Image, without going through a real registry,
// tarball, or layout.
//
// It is also where a registry pull's credential source is said (D118): source
// has no stderr, and a multi-tenant service that gives each job its own login
// can only check the isolation held if the scan names which login answered.
// The source's name, never a value — and nothing at all when anonymous. A
// DOCKER_AUTH_CONFIG that was passed over is warned of here, once per scan,
// whether the pull succeeded or not; a refused one says it in its own error
// instead.
//
// And where the platform choice is said (D119), for the same reason: one
// record line naming the platform scanned and its digests, a warning when a
// single image is not the host's platform or could not be checked, and the
// JSON record returned for Run to hand the renderers.
//
// The credential source is returned too, for the provenance record (D120).
//
// The platform choice is returned beside its record for VEX scope alone:
// every index above the one that listed the image, and the hashes of each
// one's bytes. The report's ImageRecord stays as D119 wrote it.
//
// unresolved is every path the walk gave up on behind a link chain (audit
// 2026-10-22 P4), read after every pass catalogFromImage made, for Run to
// disclose as incompleteness.
func catalogImage(ctx context.Context, ref, platform string, hashes []string, stderr io.Writer) (_ pkgmeta.Target, _ cyclonedx.Stats, _ report.InventoryScopeRecord, _ *report.ImageRecord, _ source.PlatformChoice, _ source.CredentialSource, unresolved []source.Unresolved, _ error) {
	img, err := source.Open(ctx, ref, platform)
	if err != nil {
		// A pull that failed was still offered a D118 source, and D120's
		// record must name it rather than read "none" for a credential that
		// was sent.
		creds, said := source.CredentialsOf(err)
		if !said {
			for _, line := range creds.Notes() {
				fmt.Fprintln(stderr, line)
			}
		}
		return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, source.PlatformChoice{}, creds.Source, nil, err
	}
	// Every pass over the image is made below, inside catalogFromImage.
	defer img.Close()
	for _, line := range img.Credentials.Notes() {
		fmt.Fprintln(stderr, line)
	}
	rec := reportPlatform(ref, img.Platform, stderr)
	t, stats, scope, bare, err := catalogImageInventory(ctx, ref, img, hashes...)
	if note := bareRecordsNote(bare); note != "" {
		fmt.Fprintln(stderr, note)
	}
	return t, stats, scope, rec, img.Platform, img.Credentials.Source, img.Unresolved(), err
}

// maxBareRecordNames bounds how many versionless records bareRecordsNote
// names; the rest are counted, so an image of thousands stays one line.
const maxBareRecordNames = 10

// bareRecordsNote is the stderr line naming the installed package records
// that state no version (N-META-6), or "" when there are none. The count
// reaches the summary as not evaluated; without the names an operator knows
// that something was passed over and not what. Each name is the image's own
// text, so it goes through report.Text before it reaches a terminal.
func bareRecordsNote(names []string) string {
	if len(names) == 0 {
		return ""
	}
	shown := names
	if len(shown) > maxBareRecordNames {
		shown = shown[:maxBareRecordNames]
	}
	safe := make([]string, len(shown))
	for i, n := range shown {
		safe[i] = report.Text(n)
	}
	line := fmt.Sprintf("%d installed package record(s) state no version and were not evaluated: %s",
		len(names), strings.Join(safe, ", "))
	if more := len(names) - len(shown); more > 0 {
		line += fmt.Sprintf(", and %d more", more)
	}
	return line
}

// The package databases an image can carry, as catalogFromImage names the one
// it read, and the formats an image's identity can imply.
const (
	dbAPK     = "apk"
	dbDpkg    = "dpkg status"
	dbStatusD = "dpkg status.d"
	dbRPM     = "rpm"
	dbPacman  = "pacman"

	formatAPK  = "apk"
	formatDeb  = "deb"
	formatRPM  = "rpm"
	formatALPM = "alpm"
)

// packageFormatOf is the package format an image's identity implies, or ""
// when it implies none. Read off the comparer its ecosystem key resolves to,
// so the table that decides how a distro's versions are ordered is the one
// that decides which database is its inventory; an RPM distro this build has
// no key for (centos, openEuler) is still an RPM distro.
func packageFormatOf(d *pkgmeta.Distro, ecosystem string) string {
	if c, ok := version.For(ecosystem); ok {
		switch c.(type) {
		case version.APK:
			return formatAPK
		case version.Deb:
			return formatDeb
		case version.RPM:
			return formatRPM
		case version.Pacman:
			return formatALPM
		}
	}
	if d != nil && rpmFamilies[d.ID] {
		return formatRPM
	}
	return ""
}

// formatOfDB is the package format a database lists: databasesOf inverted.
func formatOfDB(db string) string {
	switch db {
	case dbAPK:
		return formatAPK
	case dbDpkg, dbStatusD:
		return formatDeb
	case dbRPM:
		return formatRPM
	case dbPacman:
		return formatALPM
	}
	return ""
}

// nativeDBPath is where a format's database is looked for first, named when
// an image of that format carries none (QA 2026-12-02 C2).
func nativeDBPath(format string) string {
	switch format {
	case formatAPK:
		return apkDBPath
	case formatDeb:
		return dpkgDBPath
	case formatRPM:
		return rpmDBDirs[0]
	case formatALPM:
		return pacmanLocalDir
	}
	return ""
}

// keyOrNone names an ecosystem key for a message, or says there is none.
func keyOrNone(eco string) string {
	if eco == "" {
		return "any advisory key"
	}
	return eco
}

// databasesOf is the databases a format's packages are listed in, in the
// order they are looked for.
func databasesOf(format string) []string {
	switch format {
	case formatAPK:
		return []string{dbAPK}
	case formatDeb:
		return []string{dbDpkg, dbStatusD}
	case formatRPM:
		return []string{dbRPM}
	case formatALPM:
		return []string{dbPacman}
	}
	return nil
}

// unresolvedNote is the clause a no-database error ends with when the walk
// gave up on a path behind a link chain: the database may be what the chain
// led to, and "none found" alone would send the reader looking for a file
// that is there (audit 2026-10-22 P4). Empty when nothing was cut off.
func unresolvedNote(img *source.Image) string {
	var parts []string
	for _, u := range img.Unresolved() {
		parts = append(parts, fmt.Sprintf("not resolved: %s (%s)", u.Path, u.Reason))
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, "; ")
}

// reportPlatform prints D119's record line and any warning for one image
// scan's platform choice, and returns its JSON record. stderr only: stdout
// belongs to the report.
//
// The record line is printed for every choice, exact included — it is what
// lets a reader of a CI log see which image of an index was scanned without
// re-resolving the tag, whose index may have moved since.
func reportPlatform(ref string, c source.PlatformChoice, stderr io.Writer) *report.ImageRecord {
	plat := c.Platform
	if plat == "" {
		plat = "unknown platform"
	}
	line := fmt.Sprintf("image %s: %s, manifest %s", ref, plat, c.ManifestDigest)
	if c.IndexDigest != "" {
		line += ", from index " + c.IndexDigest
	}
	if c.Match == source.MatchCompatible {
		line += " (compatible with " + c.Requested + ")"
	}
	fmt.Fprintln(stderr, line)
	switch c.Match {
	case source.MatchMismatch:
		fmt.Fprintf(stderr, "warning: image %s is %s only, not this host's %s; scanning it, as it is the "+
			"only image there - pass --platform %s to say that is intended, or --platform %s to refuse it\n",
			ref, c.Platform, c.Requested, c.Platform, c.Requested)
	case source.MatchUnchecked:
		fmt.Fprintf(stderr, "warning: image %s: its config names no OS or architecture, so its platform "+
			"could not be checked against %s\n", ref, c.Requested)
	}
	return &report.ImageRecord{
		Platform:          c.Platform,
		RequestedPlatform: c.Requested,
		Match:             c.Match,
		ManifestDigest:    c.ManifestDigest,
		IndexDigest:       c.IndexDigest,
	}
}

// catalogFromImage builds a Target the way syft does for the same image: the
// distro from /etc/os-release, packages from /lib/apk/db/installed, and each
// package's Location.LayerDigest from the layer the file it was read from
// actually belongs to (apkdb.Parse cannot set this itself — it never sees a
// layer, only a reader).
//
// A missing os-release, or one whose distro has no ecosystem, is not an
// error: the packages below are still cataloged, with an empty Ecosystem, so
// the matcher and report already treat them as not evaluated (D11). Returning
// early here with a nil error and an empty Target would instead print "no
// known vulnerabilities found" — a clean result for a scan that checked
// nothing.
//
// Zero cataloged packages IS an error, though, unlike an empty Ecosystem — an
// empty database (no /lib/apk/db/installed at all, or none of it readable)
// has no package to attach an empty Ecosystem to for the matcher/report to
// mark not-evaluated the way an unkeyed one is. Inventing a placeholder
// component to route around that would fabricate the exact thing
// cyclonedx.Stats' own contract forbids: a package that was never there
// becomes indistinguishable from one with no vulnerabilities. An explicit
// error naming what was looked for is the honest answer, and Run already maps
// a catalog error to exit 2 with stdout untouched.
//
// The InventoryScopeRecord is what this function found while it was looking
// (D111), returned rather than re-derived by a second walk of the layers: the
// probes below are the only place that knows whether /opt/bitnami held
// anything.
//
// ctx reaches every layer pass below (D112): a cancelled or expired scan
// stops within one MiB read, or at the next tar entry, of whichever pass it
// is in, and its error comes back unchanged for Run to name.
func catalogFromImage(ctx context.Context, ref string, img *source.Image) (pkgmeta.Target, cyclonedx.Stats, report.InventoryScopeRecord, error) {
	t, stats, scope, _, err := catalogImageInventory(ctx, ref, img)
	return t, stats, scope, err
}

// catalogImageInventory is catalogFromImage, and also returns the names of
// the installed package records that state no version, in database order,
// for catalogImage to name on stderr (N-META-6). catalogFromImage is the
// form the cataloging tests drive; it has no stderr to name them on.
func catalogImageInventory(ctx context.Context, ref string, img *source.Image, hashes ...string) (_ pkgmeta.Target, _ cyclonedx.Stats, _ report.InventoryScopeRecord, bare []string, _ error) {
	wantPaths := append([]string{osReleasePath, osReleaseFallbackPath, dpkgDBPath}, apkDBPaths...)
	files, hasStatusD, err := img.FilesAndBeneath(ctx, append(wantPaths, rpmDBPaths()...), dpkgStatusDir)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
	}
	// rpm and apk detection is cheap (map lookups against the single-shot
	// Files() result above), computed here rather than just before the
	// switch below, so it can also gate the pacman probe further down
	// without paying for a second full layer pass on every image that is
	// neither Debian nor Arch.
	rpmFound, rpmOthers, hasRPM := findRPMDB(files)
	apkFound, apkPath, apkOthers, hasAPK := findAPKDB(files)

	// Beside a status file, only when there is something under it, so an
	// ordinary Debian image pays nothing for this: FilesUnder is a second
	// full pass over every layer (D54).
	var statusD map[string]source.FileFromLayer
	var statusDLinks int
	if files[dpkgDBPath].Data == nil || hasStatusD {
		statusD, statusDLinks, err = img.FilesUnder(ctx, dpkgStatusDir)
		if err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
		}
	}

	var (
		target    pkgmeta.Target
		ecosystem string
	)
	// The file the image's identity is read from: /etc's when the image has
	// one there, else the vendor copy (os-release(5)'s order). Both were
	// asked for in the one pass above, so the fallback costs no extra read.
	osReleaseAt := osReleasePath
	f, ok := files[osReleasePath]
	if !ok {
		osReleaseAt = osReleaseFallbackPath
		f, ok = files[osReleaseFallbackPath]
	}
	if ok {
		d, err := osrelease.Parse(bytes.NewReader(f.Data))
		if err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf("parse %s: %w", osReleaseAt, err)
		}
		target.Distro = &d
		if eco, err := d.Ecosystem(); err == nil {
			ecosystem = eco
		}
		// On error ecosystem stays "": apk packages are cataloged unkeyed below,
		// so the matcher reports them as skipped with a reason. Guessing a
		// substitute key here would turn "we cannot check this" into "this is
		// clean" — exactly the false negative D11 exists to prevent.
	} else if hasAPK {
		// D101. No /etc/os-release at all is CleanStart's ordinary shape, not
		// an error — but ONLY when there is truly no os-release entry: this
		// branch is `else if`, reached only when the `if` above found none,
		// so an image that legitimately has a real os-release is always
		// routed by it and never by this marker, even if it happened to also
		// carry the marker package. That precedence is deliberate: CleanStart
		// itself never ships both, so this is a "which wins" decision for a
		// shape that should not occur, resolved in favor of never letting a
		// heuristic override a real, positive statement the image made about
		// itself.
		isCleanStart, err := apkdb.HasPackage(bytes.NewReader(apkFound.Data), cleanStartMarkerPackage)
		if err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf("probe %s for CleanStart marker: %w", apkPath, err)
		}
		if isCleanStart {
			d := pkgmeta.Distro{ID: "cleanstart"}
			target.Distro = &d
			if eco, err := d.Ecosystem(); err == nil {
				ecosystem = eco
			}
		}
	}

	// The package format the image's own identity implies, "" when it implies
	// none (no os-release, or a distro this build cannot place).
	prefer := packageFormatOf(target.Distro, ecosystem)

	// D97. FilesNamed is another full pass over every layer, the identical
	// cost D54's own comment above accepts for status.d, so it is paid only
	// when nothing else has been found -- or when the image says it is Arch,
	// where another format's database must not stand in for pacman's.
	var pacmanFiles map[string]source.FileFromLayer
	var pacmanLinks int
	if prefer == formatALPM || (!hasAPK && files[dpkgDBPath].Data == nil && len(statusD) == 0 && !hasRPM) {
		pacmanFiles, pacmanLinks, err = img.FilesNamed(ctx, pacmanLocalDir, "desc")
		if err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
		}
	}

	// Which database is read. An image carries one, and this used to be a
	// fixed order -- apk, dpkg, rpm, pacman, the first found -- so a second
	// database earlier in that order REPLACED the real inventory: a Debian
	// image with a one-record lib/apk/db/installed scanned as one clean
	// package, exit 0, and Fedora's dpkg rpm, which ships an empty
	// /var/lib/dpkg/status, failed an rpm image for having "no rpm database"
	// (QA 2026-11-20). The database of the image's own format is read when
	// it is there; the old order decides only when the identity implies no
	// format or its database is absent, and then an empty dpkg status never
	// outranks a database that holds something. Every other database found
	// with something in it is reported not read below, so nothing is merged
	// across formats (an apk package keyed to Debian:12 would be judged by
	// the wrong data and comparer) and nothing is dropped in silence.
	dpkgStatus, hasStatus := files[dpkgDBPath]
	hasStatus = hasStatus && dpkgStatus.Data != nil
	statusEmpty := hasStatus && len(bytes.TrimSpace(dpkgStatus.Data)) == 0
	found := map[string]bool{
		dbAPK:     hasAPK,
		dbDpkg:    hasStatus,
		dbStatusD: len(statusD) > 0,
		dbRPM:     hasRPM,
		dbPacman:  len(pacmanFiles) > 0,
	}
	// dpkg's journal: read beside the status file, once, whoever asks first.
	var journal map[string]source.FileFromLayer
	var journalLinks int
	readJournal := func() (err error) {
		if journal == nil {
			journal, journalLinks, err = img.FilesUnder(ctx, dpkgUpdatesDir)
		}
		return err
	}
	// Two dpkg databases: the one chosen stands for both below, and the other
	// is reported not read when it holds something.
	var dpkgOther []dbNotRead
	if hasStatus && len(statusD)+statusDLinks > 0 {
		if err := readJournal(); err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
		}
		var chosen string
		chosen, dpkgOther = chooseDpkgDB(dpkgStatus, journal, journalLinks, statusD, statusDLinks)
		found[dbDpkg], found[dbStatusD] = chosen == dbDpkg, chosen == dbStatusD
	}
	use := ""
	for _, db := range databasesOf(prefer) {
		if found[db] {
			use = db
			break
		}
	}
	if use == "" {
		for _, db := range []string{dbAPK, dbDpkg, dbStatusD, dbRPM, dbPacman} {
			if found[db] && !(db == dbDpkg && statusEmpty) {
				use = db
				break
			}
		}
	}
	rpmPath := rpmFound.path()
	if use == dbRPM {
		// The rpm database is the inventory: what else is an rpm database
		// with something in it was not read, and is said so.
		for _, o := range rpmOthers {
			img.NoteUnresolved(o.path, o.reason)
		}
	}
	// QA 2026-12-02 C2. When the image's identity implies a format and its
	// database is absent, what is there is still read (D170's old order) --
	// but as what it is: packages of another format, NOT keyed by the
	// image's ecosystem. Keyed, a lone apk record in a Debian 12 image was
	// looked up under Debian:12 and ordered by the deb comparer, which is
	// the wrong answer D170 refused to merge for, and the scan passed every
	// gate with Debian's own inventory never read. Unkeyed, the matcher
	// reports each package not evaluated, and the missing database is the
	// image's own incompleteness (--fail-on-incomplete=target), named here.
	osEco := ecosystem
	foreign := prefer != "" && use != "" && formatOfDB(use) != prefer
	if foreign {
		osEco = ""
		img.NoteUnresolved(nativeDBPath(prefer), fmt.Sprintf(
			"the image reports itself as %q, whose %s package database is not in the image; "+
				"the %s database was read instead and its packages were not evaluated against %s",
			target.Distro.ID, prefer, use, keyOrNone(ecosystem)))
	}

	// An image may have no database at all, and one that has a database whose
	// distro has no ecosystem is still worth cataloging unkeyed — the matcher
	// reports those as skipped rather than clean.
	var pkgs []pkgmeta.Package
	var diffID string
	var skippedRecords int
	// owned is D162's file ownership from the database read below (rpm and
	// apk carry their file lists inside it); dpkg's and pacman's lists are
	// files the probe pass reads, so they join inside catalogApplicationProbes.
	owned := newFileOwners(img)
	switch use {
	case dbAPK:
		p, err := apkdb.Parse(bytes.NewReader(apkFound.Data), osEco)
		if err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf("parse %s: %w", apkPath, err)
		}
		// QA 2026-12-02 F8: located at the path the database was read from.
		// apkdb.Parse sees a reader, not a path, and spelled every package
		// /lib/apk/db/installed -- a file a Wolfi or Alpaquita image does not
		// have.
		for i := range p {
			p[i].Locations = []pkgmeta.Location{{Path: "/" + apkPath}}
		}
		pkgs, diffID = p, apkFound.DiffID
		// D162: the database's own F:/R: lines say which package put
		// each file there.
		if err := owned.fromAPK(apkFound.Data, p, apkFound.DiffID); err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf("parse %s file list: %w", apkPath, err)
		}
	case dbDpkg:
		// QA 2026-12-03 L1: dpkg's journal, applied over status as dpkg
		// reads its own database. A second layer pass, paid on dpkg images
		// only.
		f := files[dpkgDBPath]
		if err := readJournal(); err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
		}
		res, err := parseDpkgStatus(f, journal, osEco)
		if err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf("parse %s: %w", dpkgDBPath, err)
		}
		pkgs, diffID = res.Packages, f.DiffID
		// A journal dpkg would refuse, or a link where an entry should be,
		// is a database this scan did not read as dpkg does: the image's own
		// incompleteness (--fail-on-incomplete=target), with the reason.
		if res.Refused != "" {
			img.NoteUnresolved("/"+dpkgUpdatesDir, res.Refused)
		}
		if journalLinks > 0 {
			img.NoteUnresolved("/"+dpkgUpdatesDir, fmt.Sprintf(journalLinked+"; the journal was read without them", journalLinks))
		}
	case dbStatusD:
		// D54. One stanza per file, parsed in sorted order so two scans of one
		// image agree — FilesUnder returns a map, and a map's iteration order
		// reaching the report would make every run a different document.
		//
		// Each stanza's packages carry the layer THAT file came from. The
		// first stanza's layer had been applied to every package below, on
		// the reasoning that one COPY writes the whole directory -- which
		// the distroless images do not bear out: base-files, ca-certificates,
		// media-types, netbase and tzdata of gcr.io/distroless/static-debian12
		// arrive in five layers, and four of them had been reported under
		// base-files' (main QA of ef0bc1a, 2026-11-13).
		for _, name := range source.SortedNames(statusD) {
			f := statusD[name]
			p, err := dpkgdb.ParseStanza(bytes.NewReader(f.Data), osEco, name)
			if err != nil {
				return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf("parse %s: %w", name, err)
			}
			setLayer(p, f.DiffID)
			pkgs = append(pkgs, p...)
		}
		// A symlink under status.d is a stanza this build did not read, so it
		// is counted as a package whose version is unknown rather than
		// dropped. Zero on every distroless image measured; if that ever
		// changes, the scan says how many rather than quietly shrinking the
		// inventory (D36's rule, applied to a shape D54 introduces).
		skippedRecords += statusDLinks
	case dbRPM:
		// D43, extended to the third container format by D76. The inventory
		// is read regardless of whether pkgmeta.Distro.Ecosystem() can key
		// it: a distro this build has no advisory feed for (centos,
		// openEuler, azurelinux, mariner, opensuse-tumbleweed) resolves
		// ecosystem "", the matcher reports it skipped, and Trustworthy()
		// takes the scan to exit 2 rather than a confidently clean verdict
		// built on nothing.
		//
		// An ndb image (openSUSE, SLES) no longer takes that path by
		// default: D76 closed "we cannot even list its packages", and D77
		// closed the advisory half that comment left open — `sles` and
		// `opensuse-leap` now resolve a real key (suse.foldKey's fold on the
		// provider side, pkgmeta.Distro.Ecosystem's "SLES:"/"openSUSE
		// Leap:" case on this side) and are matched against SUSE's own CSAF
		// VEX feed, the same errata-plus-no-fix-states shape D47-D52 built
		// for Red Hat. opensuse-tumbleweed still resolves nothing — a
		// rolling release has no stable release axis to key advisories on —
		// so it still takes the catalogued-but-not-evaluated path this
		// comment originally described for the whole ndb family.
		//
		// Three backends, one header parser. Which one an image carries is a
		// property of its release, not of anything the caller asked for:
		// RHEL 8 and older and Amazon Linux 2 keep a BerkeleyDB hash file,
		// RHEL 9 and newer a SQLite one, openSUSE and SLES an ndb one, and
		// the packages that come out are identical either way.
		var (
			res  rpmdb.Result
			err  error
			f    source.FileFromLayer
			path string
		)
		switch {
		case rpmFound.bdbPath != "":
			path = rpmFound.bdbPath
			f = files[path]
			res, err = rpmdb.ReadBDB(f.Data, osEco, path)
		case rpmFound.ndbPath != "":
			path = rpmFound.ndbPath
			f = files[path]
			res, err = rpmdb.ReadNDB(f.Data, osEco, path)
		default:
			path = rpmFound.sqlitePath
			f = files[path]
			res, err = rpmdb.ReadSQLite(f.Data, rpmFound.walSize, osEco, path)
		}
		if err != nil {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
		}
		// A4: a source lookup compares the SRPM's EVR, which needs the whole
		// database (the source's epoch is its installed main package's), so it
		// is set here, once, for all three backends.
		rpmdb.ResolveSourceVersions(res.Packages)
		pkgs, diffID, skippedRecords = res.Packages, f.DiffID, len(res.Skipped)
		owned.fromRPM(res, f.DiffID) // D162: BASENAMES/DIRNAMES/DIRINDEXES
	case dbPacman:
		// D97. One desc file per package, parsed in sorted order for the
		// same reason status.d's own loop above is: FilesNamed returns a
		// map, and a map's iteration order reaching the report would make
		// every run a different document.
		//
		// Each desc file's package carries the layer THAT file came from --
		// status.d's rule above, for the same reason: a pacman -S in a later
		// layer adds its desc beside the base image's, and the first file's
		// layer had been applied to all of them.
		for _, name := range source.SortedNames(pacmanFiles) {
			f := pacmanFiles[name]
			p, err := pacmandb.ParseDesc(bytes.NewReader(f.Data), osEco, name)
			if err != nil {
				return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf("parse %s: %w", name, err)
			}
			setLayer(p, f.DiffID)
			pkgs = append(pkgs, p...)
		}
		// A symlink under a pacman package directory is a desc file this
		// build did not read, so it is counted as a package whose version
		// is unknown rather than dropped — status.d's own reasoning again
		// (D54, D36).
		skippedRecords += pacmanLinks
	}
	// Every other database found is reported not read, here and not before
	// the one chosen was parsed: a reason that names it as the image's
	// inventory is true only when it holds a package.
	for _, other := range []struct{ db, path string }{
		{dbAPK, apkPath}, {dbDpkg, dpkgDBPath}, {dbStatusD, dpkgStatusDir}, {dbRPM, rpmPath}, {dbPacman, pacmanLocalDir},
	} {
		if !found[other.db] || other.db == use || (other.db == dbDpkg && statusEmpty) {
			continue
		}
		reason := secondDatabaseAlone
		if len(pkgs) > 0 {
			reason = fmt.Sprintf(secondDatabase, use)
		}
		img.NoteUnresolved(other.path, reason)
	}
	// A second database of one format, beside the one of that format above:
	// said in its own words when the inventory is of that format, and not at
	// all when it records nothing that inventory lacks.
	for _, second := range []struct {
		format string
		dbs    []dbNotRead
	}{{formatAPK, apkOthers}, {formatDeb, dpkgOther}} {
		for _, o := range second.dbs {
			switch {
			case len(pkgs) == 0:
				o.reason = o.alone
			case formatOfDB(use) != second.format:
				o.reason = fmt.Sprintf(secondDatabase, use)
			case o.covered:
				continue
			}
			img.NoteUnresolved(o.path, o.reason)
		}
	}
	var noOSDatabase error
	if len(pkgs) == 0 {
		// Naming the shapes that were looked for, and the ones that are known
		// and not supported, because "no database" and "a database this build
		// cannot read" are different facts and only the second tells the reader
		// what to do about it.
		//
		// An RPM distro with no database at all gets its own sentence. It is
		// the most likely false negative in this whole path: /var/lib/rpm is a
		// symlink on RHEL 10, Fedora and CentOS Stream 10, so a probe that
		// missed the relocated directory would find nothing — and without this
		// error, "nothing" is a clean image.
		if target.Distro != nil && rpmFamilies[target.Distro.ID] {
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf(
				"%s reports itself as %q, an RPM distribution, but none of %v holds an rpm "+
					"database; this result cannot be trusted%s",
				ref, target.Distro.ID, rpmDBPaths(), unresolvedNote(img))
		}
		// D183: not refused yet. An image that is one Go binary on scratch,
		// or a busybox base with no package database, has no OS inventory
		// to read and an application the probes below do read; refusing it
		// here left prometheus, node-exporter and their like unscannable
		// while both peers scan them. The refusal stands when the probes
		// find nothing either (below), so an empty inventory is still never
		// a clean result.
		// What was not resolved is added where the refusal is made, below:
		// the probes have run by then, and an executable they could not read
		// is the one thing such an image holds.
		noOSDatabase = fmt.Errorf(
			"no supported package database found in %s (looked for %v, %s, %s/, %s/*/desc "+
				"and an rpm database under %v)",
			ref, apkDBPaths, dpkgDBPath, dpkgStatusDir, pacmanLocalDir, rpmDBDirs)
	}
	// An installed-package record with no version is a component this scan
	// cannot place in any range: counted once, as a skip (D36), the way an
	// SBOM component with no version is. Handed to the matcher, it was
	// counted evaluated and failed one check per advisory of its name -- an
	// apk record with no V: line was "1 evaluated, 27 checks incomplete"
	// (Codex review of db37d0c3, N-META-6). After the database switch, so
	// that the file ownership read from the record stays, and after the
	// no-database test, which is about the database and not its versions.
	// A dpkg stanza whose files are gone (config-files, not-installed)
	// never reaches here: dpkgdb drops it by its Status, and it is not
	// counted. A new slice, not pkgs[:0]: the rpm ownership above indexes
	// the backend's own Packages, which shares pkgs' array. The probes
	// below are handed every record, versioned or not, because a record
	// with no version still owns its files. A version of blanks alone is
	// none: apk keeps `V:   ` as it is written, and it had been cataloged,
	// evaluated against nothing, exit 0 (review after db37d0c3).
	allOS := pkgs
	var versioned []pkgmeta.Package
	for _, p := range pkgs {
		if strings.TrimSpace(p.Version) == "" {
			skippedRecords++
			bare = append(bare, p.Name)
			continue
		}
		versioned = append(versioned, p)
	}
	pkgs = versioned
	// A single-file database (apk, dpkg status, rpm) came from one layer,
	// recorded here on every package it listed; the per-file databases
	// above have already recorded their own layer on each package.
	for i := range pkgs {
		for j := range pkgs[i].Locations {
			if pkgs[i].Locations[j].LayerDigest == "" {
				pkgs[i].Locations[j].LayerDigest = diffID
			}
		}
	}
	// One exact-path pass for what two halves ask for by name: Bitnami's
	// legacy marker on every image (D99, below), and Debian's point release
	// on a Debian image (D121). Asked for in the FIRST pass beside
	// os-release, etc/debian_version had been read, link-followed and
	// charged to the read budget on every image, Debian or not -- a file of
	// that name over the per-file limit (512 MiB; the test holds it at
	// 4 KiB) failed an Alpine scan before its packages were read, and a
	// symlink there opened every layer once more (main QA of 672fe7a,
	// 2026-11-13; #310 had only withdrawn the unread note). Here it rides
	// the pass the Bitnami half makes anyway, so a Debian image pays no
	// extra read of its layers; what the pass cannot resolve is reported
	// unread as any wanted path is, since the purls then spell the major
	// alone and a point-release VEX statement does not reach them.
	exact := []string{bitnamiLegacyPath}
	debian := target.Distro != nil && target.Distro.ID == "debian"
	if debian {
		exact = append(exact, debianVersionPath)
	}
	// QA 2026-12-03 I5: dpkg's diversions, for D162's ownership, on the pass
	// already made -- only where dpkg's own lists are what owns files.
	if use == dbDpkg {
		exact = append(exact, dpkgdb.DiversionsPath)
	}
	exactFiles, err := img.Files(ctx, exact)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
	}
	if f, ok := exactFiles[dpkgdb.DiversionsPath]; use == dbDpkg && ok {
		owned.fromDiversions(f.Data)
	}
	if f, ok := exactFiles[debianVersionPath]; debian && ok && f.Data != nil {
		target.Distro.PointRelease = pkgmeta.DebianPointRelease(string(f.Data), target.Distro.VersionID)
	}
	// A foreign database's packages get no purl: OSPackagePURL would spell
	// them in the image distro's namespace (pkg:apk/debian/...), a name a
	// VEX statement about the distro's own packages could reach.
	if !foreign {
		assignOSPURLs(target.Distro, pkgs)
	}
	target.Packages = pkgs

	// D99: Bitnami app packages are catalogued ALONGSIDE the distro
	// inventory above, not instead of it (D7) — a Bitnami image is a real
	// distro (Photon for current images, Debian for frozen legacy ones)
	// PLUS whatever applications Bitnami installed under /opt/bitnami, and
	// both halves belong in one Target. Unlike the distro switch above,
	// finding no Bitnami markers is not an error: the overwhelming majority
	// of images this build scans are not Bitnami images at all, and
	// /opt/bitnami simply does not exist in them.
	bitnamiPkgs, bitnamiSkipped, bitnamiScope, err := catalogBitnami(ctx, img, exactFiles)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
	}
	target.Packages = append(target.Packages, bitnamiPkgs...)
	skippedRecords += bitnamiSkipped

	// D160: the two fixed-location application probes, alongside the OS and
	// Bitnami halves for D99's reason. An installed package.json the npm
	// probe could not turn into a package is a component whose version is
	// unknown (D36) and is counted with the damaged headers below.
	appPkgs, appStats, appScope, appRuntimes, err := catalogApplicationProbes(ctx, img, owned, allOS, hashes...)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
	}
	target.Packages = append(target.Packages, appPkgs...)
	skippedRecords += appStats.SkippedNoVersion

	// D183: with no OS database, the scan stands on what the other halves
	// read. Nothing read at all is the refusal D43 made, unchanged. With
	// something read, the OS half is stated for what it is: "none" where
	// the image names no distribution this build keys advisories for (a
	// scratch or busybox base), and "not-read" where it does, because an
	// Alpine or Debian image without its database has packages the scan
	// could not list -- that one is also an unread path, so
	// --fail-on-incomplete sees it (D109).
	osScope := report.ScopeRead
	if noOSDatabase != nil {
		if len(target.Packages) == 0 && skippedRecords == 0 {
			// The message was written when a package database was all an
			// image scan read. Since D180 it is half of what was looked
			// for, and a reader told only of the database goes looking for
			// one in an image that was never going to have it (a static
			// binary on scratch): say the other half found nothing too.
			//
			// gomplate's -slim image is one executable packed with UPX on
			// scratch. The probes list it unread, and the note is read here,
			// after them, so that the refusal names it: read before them, it
			// said only that nothing was found.
			return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, fmt.Errorf(
				"%w%s; and none of the application packages an image scan reads "+
					"(npm, Python, Go binaries with build info, Ruby gems, Composer, NuGet, Java archives and the pom.properties of an unpacked application, Bitnami markers), "+
					"so there is nothing to check: scan the application's lockfile, directory or binary, or an SBOM of the image",
				noOSDatabase, unresolvedNote(img))
		}
		// "none" is only for an image with no sign of an OS at all. Any of
		// these says packages exist that the scan could not list, and the
		// branch review found each read as "none" with nothing incomplete:
		// an os-release that names a distribution, keyed release or not
		// (Debian sid states no VERSION_ID); a status.d or pacman database
		// made only of links, whose count the switch above never reached;
		// a database path that is a link to somewhere outside the image,
		// which the walk reports as an absent file.
		why := ""
		switch {
		case target.Distro != nil && target.Distro.ID != "":
			why = fmt.Sprintf("the image reports itself as %s but no package database was found", target.Distro.ID)
		case statusDLinks > 0 || pacmanLinks > 0:
			why = "its package database is made of links that were not followed"
		default:
			link, err := danglingOSDatabase(ctx, img)
			if err != nil {
				return pkgmeta.Target{}, cyclonedx.Stats{}, report.InventoryScopeRecord{}, nil, err
			}
			if link != "" {
				why = link + " is a link whose target is not in the image"
			}
		}
		// Counted where a database of that kind counts them (D54, D36).
		skippedRecords += statusDLinks + pacmanLinks
		osScope = report.ScopeNone
		if why != "" {
			osScope = report.ScopeNotRead
			img.NoteUnresolved(missingOSDatabasePath, why+", so its OS packages were not checked")
		}
	}

	// D111, as D183 left it: OSPackages is "read" unless the image had no
	// database and the scan went on (above). ApplicationPackages is
	// partial always (D160, D178): the npm, Go and Python probes ran, over
	// their fixed locations only, and Java was not read -- neither "read" nor
	// "not-read" would be true of the half, and ApplicationScope says which
	// ecosystem is which.
	scope := report.InventoryScopeRecord{
		OSPackages:          osScope,
		Bitnami:             bitnamiScope,
		ApplicationPackages: report.ScopePartial,
		ApplicationScope:    appScope,
		UnpackagedRuntimes:  appRuntimes,
	}

	// A record whose header could not be read is a package whose version we do
	// not know, which is the field that already means exactly that and already
	// feeds Summary.TargetIncomplete (D36). Counting it anywhere else, or not
	// counting it, would let an image with three damaged headers report the
	// same as one with none.
	return target, cyclonedx.Stats{
		Cataloged:        len(target.Packages),
		Components:       len(target.Packages) + skippedRecords,
		SkippedNoVersion: skippedRecords,
	}, scope, bare, nil
}

// danglingOSDatabase returns the first OS package database path that is a
// link in the image, or "". It is asked only when no database was read
// (D183): such a link led nowhere the walk could follow -- a database kept
// on a volume -- and Files reports that as an absent file. One pass, on a
// path only images without a database take.
func danglingOSDatabase(ctx context.Context, img *source.Image) (string, error) {
	paths := append([]string{}, apkDBPaths...)
	paths = append(paths, dpkgDBPath, dpkgStatusDir, pacmanLocalDir)
	paths = append(paths, rpmDBDirs...)
	paths = append(paths, rpmDBPaths()...)
	// The pass wants a root; proc holds nothing in an image, and match
	// declines whatever a layer put there.
	_, links, err := img.FilesProbedLinks(ctx, []string{"proc"}, paths,
		func(string, *tar.Header) bool { return false }, func(string, []byte) bool { return false })
	if err != nil {
		return "", err
	}
	for _, p := range paths {
		if _, ok := links[p]; ok {
			return p, nil
		}
	}
	return "", nil
}

// missingOSDatabasePath is what an image that names a distribution and
// carries no package database lists as unread (D183): not one path, because
// which was looked for depends on the family, and all were.
const missingOSDatabasePath = "(OS package database)"

// setLayer records diffID as the layer every location of pkgs was read from:
// the layer the one file the packages were parsed out of belongs to.
func setLayer(pkgs []pkgmeta.Package, diffID string) {
	for i := range pkgs {
		for j := range pkgs[i].Locations {
			pkgs[i].Locations[j].LayerDigest = diffID
		}
	}
}

// assignOSPURLs gives each OS package an image scan cataloged the purl syft
// would write for it (D121), so a VEX statement written against a syft SBOM
// of the image names the package the scan reports. Before D121 none of these
// packages carried a purl, so a not_affected statement about one never
// applied and said nothing about not applying.
//
// Only where none exists: a package that arrives with a purl keeps it
// verbatim. No OS cataloger sets one today, so the guard holds the rule for
// the next one that does rather than a case that occurs. Bitnami's packages
// are appended after this runs and keep their marker's own purl. A distro
// without a measured namespace row leaves its packages without a purl, which
// the VEX summary line then counts (OSPackagePURL's own comment).
func assignOSPURLs(d *pkgmeta.Distro, pkgs []pkgmeta.Package) {
	for i := range pkgs {
		if pkgs[i].PURL == "" {
			pkgs[i].PURL = pkgmeta.OSPackagePURL(d, pkgs[i])
		}
	}
}

// catalogBitnami discovers and parses every Bitnami marker in img (D99),
// merging the SPDX-derived and legacy-JSON-derived inventories into one. It
// always probes for both marker shapes, regardless of what the distro
// switch in catalogFromImage found — an image can be Bitnami-flavoured or
// not independent of which distro backs it, so this is unconditional rather
// than gated on a prior case matching.
//
// The returned int is a symlinked-marker count, counted the same way
// dpkgStatusDir's and pacmanLocalDir's own symlinks are (D54, D36): a marker
// this build did not read is a package whose version is unknown, not a
// package silently dropped from the inventory.
//
// The returned string is D111's inventoryScope.bitnami: read when at least one
// marker was parsed, none when the image carries no marker at all, and
// not-read when its only markers are symlinks this build does not follow —
// Bitnami content was there and none of it reached the inventory, which
// "none" would deny and "read" would overstate.
//
// exactFiles is the caller's exact-path pass, which asked for
// bitnamiLegacyPath beside what the OS half wanted by name: one walk of the
// layers for both rather than one each.
func catalogBitnami(ctx context.Context, img *source.Image, exactFiles map[string]source.FileFromLayer) ([]pkgmeta.Package, int, string, error) {
	markerFiles, markerLinks, err := img.FilesMatching(ctx, bitnamiDir, bitnamiSPDXPrefix, bitnamiSPDXSuffix)
	if err != nil {
		return nil, 0, "", err
	}
	var spdxPkgs []pkgmeta.Package
	for _, name := range source.SortedNames(markerFiles) {
		f := markerFiles[name]
		pkgs, versionless, err := bitnamidb.ParseSPDXMarker(bytes.NewReader(f.Data), name)
		if err != nil {
			return nil, 0, "", fmt.Errorf("parse %s: %w", name, err)
		}
		markerLinks += versionless
		for i := range pkgs {
			for j := range pkgs[i].Locations {
				pkgs[i].Locations[j].LayerDigest = f.DiffID
			}
		}
		spdxPkgs = append(spdxPkgs, pkgs...)
	}

	// The legacy fallback is a single exact path, unlike the markers above,
	// so it was asked for by name (source.Image.Files) rather than
	// discovered -- by the caller, in its exact-path pass.
	var legacyPkgs []pkgmeta.Package
	legacyFiles := exactFiles
	scope := report.ScopeNone
	switch {
	case len(markerFiles) > 0:
		scope = report.ScopeRead
	case markerLinks > 0:
		scope = report.ScopeNotRead
	}
	if f, ok := legacyFiles[bitnamiLegacyPath]; ok {
		scope = report.ScopeRead
		var versionless []string
		legacyPkgs, versionless, err = bitnamidb.ParseLegacyComponents(bytes.NewReader(f.Data), bitnamiLegacyPath)
		if err != nil {
			return nil, 0, "", fmt.Errorf("parse %s: %w", bitnamiLegacyPath, err)
		}
		// QA 2026-12-02 C7: a component the legacy file names without a
		// version is a component whose version is unknown -- unless the
		// SPDX side already speaks for it: a marker of its own (versioned,
		// or versionless and counted above) or a package of that name.
		spoken := map[string]bool{}
		for _, p := range spdxPkgs {
			spoken[p.Name] = true
		}
		for name := range markerFiles {
			base := path.Base(name)
			spoken[strings.TrimSuffix(strings.TrimPrefix(base, bitnamiSPDXPrefix), bitnamiSPDXSuffix)] = true
		}
		for _, name := range versionless {
			if !spoken[name] {
				markerLinks++
			}
		}
		for i := range legacyPkgs {
			for j := range legacyPkgs[i].Locations {
				legacyPkgs[i].Locations[j].LayerDigest = f.DiffID
			}
		}
	}

	return bitnamidb.Merge(spdxPkgs, legacyPkgs), markerLinks, scope, nil
}

// redHatFindings reports whether any finding was matched under a Red Hat
// ecosystem key, which is what earns the mainline-errata caveat above.
//
// Keyed on the ecosystem of the FINDING rather than on Target.Distro, so an
// SBOM carrying Red Hat components gets the same caveat as an image scan: the
// divergence belongs to the data the match used, not to how the inventory was
// obtained.
func redHatFindings(findings []matcher.Finding) bool {
	for _, f := range findings {
		if strings.HasPrefix(f.Package.Ecosystem, "Red Hat:") {
			return true
		}
	}
	return false
}

// The rating sources two gates read, as their providers name them in
// Meta.Ratings (kev.SourceName, epss.SourceName; spelled here because the scan
// path imports no provider, D14).
const (
	kevSource  = "KEV"
	epssSource = "EPSS"
)

// nothingRead is the directory scan that exits 2 whatever its flags: something
// could not be read, and nothing was.
func nothingRead(kind source.TargetKind, m dirscan.Manifests) bool {
	return kind == source.TargetDirectory && m.AnyFailed() && len(m.Read) == 0
}

// sarifTargetPath is the scanned target as the path SARIF's run-level
// locations are written from: "" for a registry reference, which is a name;
// report.NoFileLocation for a target no file URI names safely; otherwise a
// path.
func sarifTargetPath(target string, kind source.TargetKind, path string) string {
	local, isDir, selector := path, kind == source.TargetDirectory, ""
	if kind == source.TargetImage {
		rest, layout := strings.CutPrefix(target, "oci-dir:")
		if !layout {
			var archive bool
			if rest, archive = strings.CutPrefix(target, "docker-archive:"); !archive {
				return ""
			}
		}
		local, isDir = rest, layout
		if layout {
			// `path@which` picks one image of the layout; the layout is the
			// path. Checked whole, the name is no directory and nothing
			// would be compared. The selector goes back on whatever path is
			// written: two images of one layout are two targets, and a
			// location without it names neither (QA 2026-12-08: rescanned,
			// `oci-dir:C:/.../layout` for a two-image layout exits 2).
			local = source.LayoutPath(rest)
			selector = rest[len(local):]
		}
	}
	checked, named := checkedLocalPath(local, isDir)
	if !named {
		return report.NoFileLocation
	}
	if selector != "" && !selectorSurvives(checked, selector) {
		// A layout path that exists as written is a path, "@" and all
		// (source.LayoutPath). If the path that would be written, with the
		// selector on it, is read back as a directory of its own, the
		// location names that directory, a different layout, and there is
		// no way to write "this path, then this selector" that a scan reads
		// otherwise.
		return report.NoFileLocation
	}
	if kind == source.TargetImage && checked == local && selector == "" {
		// Unchanged: the renderer writes the target's own path, as before.
		return ""
	}
	return report.LayoutLocation(checked, selector)
}

// warnNoTargetLocation says on stderr what the SARIF run says in a
// notification: its results about the target carry no location. Only when
// the run has such a result; a clean scan of an awkward path has nothing
// that needed one.
func warnNoTargetLocation(stderr io.Writer, target string) {
	fmt.Fprintf(stderr, "warning: SARIF results about %s carry no location: no file URI for it opens, in every reader, the file that was scanned "+
		"(a name ending in a dot or a space, an alternate data stream, or a volume with no drive letter)\n", target)
}
