// Command assay is a vulnerability scanner for container images, SBOMs, binaries
// and source trees.
//
// See https://github.com/kun9497/assay for design notes and roadmap.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/dbcmd"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/provider/amazon"
	"github.com/kun9497/assay/internal/provider/arch"
	"github.com/kun9497/assay/internal/provider/azurelinux"
	"github.com/kun9497/assay/internal/provider/eol"
	"github.com/kun9497/assay/internal/provider/epss"
	"github.com/kun9497/assay/internal/provider/fedora"
	"github.com/kun9497/assay/internal/provider/kev"
	"github.com/kun9497/assay/internal/provider/knvd"
	"github.com/kun9497/assay/internal/provider/nvd"
	"github.com/kun9497/assay/internal/provider/oracle"
	"github.com/kun9497/assay/internal/provider/osv"
	"github.com/kun9497/assay/internal/provider/photon"
	"github.com/kun9497/assay/internal/provider/redhat"
	"github.com/kun9497/assay/internal/provider/suse"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
)

// Build-time metadata, injected via -ldflags. See the Makefile.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// Exit codes. These are part of the CLI contract: CI systems must be able to
// distinguish "the scan ran and found something" from "the scan could not run".
const (
	exitOK       = 0 // completed, nothing at or above the fail-on threshold
	exitFindings = 1 // completed, findings at or above the threshold
	exitError    = 2 // could not complete
)

const usage = `assay — vulnerability scanner for container images, SBOMs, binaries and source trees

Usage:
  assay <command> [arguments]

Commands:
  scan <target>   Scan a container image (a registry reference, a
                  docker-archive: tarball or an oci-dir: layout), an SBOM
                  (CycloneDX, or SPDX 2.2/2.3 JSON), a Go binary, a Java
                  jar, or a directory. A directory is read from the
                  lockfiles it holds - go.mod, package-lock.json,
                  npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml,
                  poetry.lock, Pipfile.lock, uv.lock, requirements.txt
                  (its exactly pinned lines), Cargo.lock,
                  Gemfile.lock (or gems.locked), composer.lock,
                  packages.lock.json (or packages.<project>.lock.json) -
                  and the jars in it, without running any package manager; a
                  go.mod names what the module requires, not what a build
                  would link (scan the binary for that). An image is
                  checked for its OS packages (and Bitnami markers), plus
                  these application packages: the npm packages, Python
                  distributions and Go binaries anywhere in it (D180),
                  and the Ruby gems, Composer packages and NuGet packages
                  its own records of installation name (D187), and the
                  Maven packages named by the pom.properties of a Java
                  archive or of an application unpacked in the image
                  (D193); a Java archive with no pom.properties is read
                  and counted not evaluated. Rust crates and packages
                  reached only through a symbolic link (links are
                  followed under usr/lib/node_modules,
                  usr/local/lib/node_modules and
                  opt/app-root/src/node_modules only) are not read, and
                  the scan's stderr names what was (D70). What a
                  bare path names is decided by its content; prefix it with
                  sbom:, file:, or dir: to say which it is when that would
                  be ambiguous.
  db update       Download the published vulnerability database
  db build        Build the vulnerability database from its upstream sources
  db status       Show what is in the database and how current it is
                  (--output json for a machine-readable document)
  db verify       Read the whole database and compare it with what its build
                  recorded; exit 2 if it is damaged or records nothing
  db push <ref>   Publish the built database as an OCI artifact (builders only).
                  Refuses to narrow the published coverage; --force overrides.
  db ref          Print the registry tag this binary's schema reads (CI only)
  version         Print version information
  help            Show this help

Scan flags (any order, before or after the target):
  --fail-on <band>      Exit 1 if a finding is at or above <band>
                        (none, low, medium, high, critical). A finding the
                        distribution has not judged, or whose data does not
                        say, for this build (fix state "undetermined") is
                        reported and not counted here; --fail-on-unfixable
                        counts it (D188).
  --fail-on-unknown     Exit 1 if a finding's severity could not be rated
  --fail-on-unfixable[=any|wont-fix]
                        Exit 1 if a finding has no fix available from any
                        source - the vendor says the package is affected and
                        will not be fixed, or nobody recorded a version to
                        move to. Reported and counted either way; this makes
                        it fail the build. =wont-fix narrows it to the ones a
                        vendor has said will never be fixed, where waiting is
                        not a strategy.
  --fail-on-kev         Exit 1 if any finding is in CISA's Known Exploited
                        Vulnerabilities catalog - it is being exploited in
                        the wild today, independent of severity band.
  --fail-on-epss <n>    Exit 1 if any finding's EPSS exploit-probability
                        (0..1) is at or above <n>. A finding EPSS has not
                        scored never trips this - absent stays absent.
  --fail-on-eol         Exit 1 if the scanned target's distro release is past
                        its end-of-life date (endoflife.date). Never a
                        silent skip: when there is no answer - the target
                        carries no distro identity, its release is not one
                        the data covers, or the database has no EOL data at
                        all - a one-line stderr warning names why, and this
                        never trips on its own.
  --fail-on-incomplete[=any|target]
                        Exit 2 if any package's evaluation was incomplete.
                        =target narrows it to causes you can act on (a version
                        in the scanned artifact that will not parse), leaving
                        out malformed advisory data you cannot fix.
  --verify-db           Run db verify before scanning and exit 2 if it fails.
                        Off by default: it reads the whole file.
  --db-max-age=<dur>    Exit 2 if the vulnerability data is older than <dur>
                        (24h, 168h). Measured from the UPSTREAM data, not from
                        when the database was built, so a mirror serving a stale
                        snapshot does not read as fresh, and only for the
                        providers holding the scanned packages' ecosystems; a
                        frozen ecosystem is as old as its freeze. Advisories
                        only - ratings have the flag below. Off by default.
  --db-max-rating-age=<dur>
                        Exit 2 if the severity and exploit ratings (NVD, EPSS,
                        KEV) are older than <dur>, measured the same way. Off
                        by default; pass it with --db-max-age when a service
                        promises how current both are.
  --timeout <dur>       Stop an image scan still fetching or reading its layers
                        after <dur> (10m, 1h), and exit 2. The layer reads
                        stop inside the file being read, not at its end. Off
                        by default.
  --platform <os/arch[/variant]>
                        Which platform's image to scan from a multi-platform
                        index (linux/arm64, linux/arm/v7), chosen as the
                        container runtime would: an exact match first, then
                        an older variant the platform also runs. Images only.
                        Default: linux on this binary's architecture. A
                        single-platform image
                        that is not the platform asked for is refused (exit 2)
                        with this flag, and scanned with a warning without it.
  --list-all-pkgs       With --output json: add "packages", every package the
                        scan cataloged, to the report, a finding or not
                        (D194). Off by default: the list is
                        about 0.5 KB a package and names the target's files.
  --output <format>     table (default), json, or sarif
                        sarif is SARIF 2.1.0 for GitHub code scanning. What the
                        scan could not evaluate is emitted as results as well as
                        tool notifications, because a partial scan must not read
                        as a complete one (D55): note-level where assay could
                        make no claim (a version it cannot compare, an
                        unsupported ecosystem), warning-level where the target
                        can fix it (a component with no version or purl, D158;
                        a manifest that could not be read, D109).
  --config <path>       Ignore rules to apply (default: .assay.yaml in the
                        working directory the scan runs from, if present;
                        --config none applies no ignore file and skips that
                        discovery). Each rule waives a matching finding with a
                        stated reason; waived findings are shown as suppressed
                        and counted apart, never hidden, and never trip
                        --fail-on.
  --vex <path>          An OpenVEX document (v0.2.0 or legacy v0.0.1) whose
                        not_affected/fixed statements suppress the findings
                        they exonerate, the same shown-and-counted way
                        --config's ignore rules do. Repeatable; the latest
                        statement wins across all of them (a tie goes to the
                        last given), after --config's rules. A statement
                        with no stated justification/impact is skipped with
                        a warning rather than suppressing, and a document
                        that cannot be read or parsed fails the scan
                        (exit 2) rather than silently waiving nothing.
                        A statement that names an image (pkg:oci,
                        pkg:docker, or an image reference) applies only
                        when the scan target is that image; a source
                        statement marked arch=src or arch=source applies to
                        every binary built from it. One stderr line counts
                        the statements that matched no finding (D121).
  --provenance <path>   Write a record of what produced this run's verdict:
                        the same provenance object the JSON report carries
                        (tool, database and the artifact it was pulled as,
                        the target's content hash, every gate, every ignore
                        rule and VEX document with its hash and counts),
                        plus start and finish time, the exit code, the error
                        of an exit 2 and the sha256 of the report. Written on
                        every exit, a refusal included; failing to write it
                        is exit 2. It does not replace the target, the ignore
                        file, a VEX document, the database or a registry
                        login file, nor any file a scanned directory holds
                        but an earlier record: that is exit 2, with nothing
                        written (D120).
  --explain <id>        Print one advisory's full Evidence (its own ID, or
                        any alias/upstream identifier) instead of the report

db update flags:
  --from <ref>    Pull from a different registry reference (a mirror, or a
                  pinned digest). The default derives its tag from the
                  schema version this binary reads.
  --allow-unsigned
                  Install an artifact that carries no signature, and record
                  the database as unverified (D137). A signature that is
                  present and does not verify is refused regardless.
  --allow-older   Install an artifact built before the database it replaces.
                  Refused by default, because a registry serving an old
                  artifact looks the same (D169). Not needed when --from
                  names the artifact by digest.

db build flags:
  --seed <ref>    Layer onto a previously published database (D-seed): its
                  RATINGS are carried forward, and its advisories are
                  rebuilt from the providers below -- except a release key
                  the upstream stopped serving, which is carried from the
                  seed and marked frozen instead of dropped (D110). This is
                  what lets a scheduled build fit a six-hour job cap instead
                  of repeating the seven-hour full pass. A seed that cannot
                  be read fails the build rather than silently building from
                  empty. The seed's signature is verified like db update's,
                  with no opt-out (D137): a hand-pushed seed is signed by
                  dispatching db-sign.yml with its digest.
  --ratings-only  Skip the advisory providers entirely and carry the seed's
                  advisories forward VERBATIM (a file copy, not a rebuild),
                  re-running only the rating annotators below. Requires
                  --seed. Exists for a D65 backfill slice, whose whole point
                  is the NVD window alone -- without this every slice paid
                  for rebuilding OSV (~54min) and Red Hat (~21min) too.
                  An advisory withdrawn upstream since the seed was built
                  survives until the next full build: fine for a seed at
                  most a day old, wrong for anything older.

Environment (what asks a registry: the scan of a registry image, db update,
db build --seed and db push — an SBOM, archive, layout, binary or directory scan
reads none of it):
  ASSAY_REGISTRY_AUTH_USERNAME=<user>
  ASSAY_REGISTRY_AUTH_PASSWORD=<pass>
                        Basic credentials for the registry the target names.
                        Set both or neither: a half-set pair is exit 2, never
                        an anonymous pull.
  ASSAY_REGISTRY_AUTH_TOKEN=<token>
                        A bearer token instead of a username and password.
                        Setting it together with either is exit 2.
  ASSAY_REGISTRY_AUTH_AUTHORITY=<host>
                        Offer the credential to this registry only. Without it
                        the credential is offered only to the target's own
                        registry (D118). assay's own database repository gets it
                        only when this names that repository's registry.
  DOCKER_AUTH_CONFIG=<json>
                        Read next, in docker's own format and no other:
                        {"auths":{"<registry>":{"auth":"<base64 user:password>"}}}.
                        A value docker's own client would refuse (credsStore
                        or credHelpers in it, an entry without auth, broken
                        JSON) is passed over with a warning.
  Without these, or for a registry they have no entry for, the docker login is
  used (DOCKER_CONFIG, else ~/.docker/config.json, with its credential helpers),
  then podman's (REGISTRY_AUTH_FILE, else $XDG_RUNTIME_DIR/containers/auth.json);
  with none, the pull is anonymous. assay prints no value; stderr names only
  which source answered.

Environment (every command):
  ASSAY_DB_DIR=<dir>    Directory holding vulnerability.db. Default: assay/db/v<schema>
                        under the user cache directory; db status prints the path.

Environment (db build only):
  NVD_ENABLE=1         Also fetch NIST's CVSS scores, so findings whose
                        advisory carries no severity can still be rated.
                        Off by default: a full pass takes about seven hours.
  NVD_SINCE_DAYS=<n>    Bound that fetch to CVEs modified in the last n days
                        (max 120). Bounds ONE BUILD, not a delta on the last
                        one — db status prints the window it covered.
  NVD_UNTIL_DAYS=<n>    Close that window n days ago, so a backfill can walk
                        the feed in slices (D65). Needs NVD_SINCE_DAYS, and
                        the slices only extend claimed coverage in order —
                        see "Backfilling older ratings" in docs/DESIGN.md.
  NVD_API_KEY=<key>     Raise NVD's rate limit tenfold. Optional, and it does
                        not shorten the seven hours; NVD's own response
                        generation is the bottleneck, not the pacing.
  REDHAT_ENABLE=0       Skip Red Hat's CSAF VEX feed. ON BY DEFAULT (D51): it
                        is the only source that can say a RHEL package is
                        affected and WILL NOT BE FIXED, and the published
                        artifact carries it, so a build without it produces a
                        narrower database than db update delivers.
                        Set this to 0 for a local build that does not scan RHEL
                        and wants to be about twenty minutes shorter.
  AMAZON_ENABLE=0       Skip Amazon Linux's ALAS feed (AL2 core+extras, and AL2023
                        core, NVIDIA and kernel-livepatch). ON BY DEFAULT (D73, D78, D100), for the same reason as Red Hat: the published
                        artifact carries it, so a build without it produces a narrower database
                        than db update delivers.
                        AL2's 73 extras topics (D78) are fetched alongside core -- docker, ecs,
                        livepatch, nitro-enclaves, firefox and more. AL2023's NVIDIA and
                        kernel-livepatch repos (D100) are fetched under the same key as core.
                        Set this to 0 for a local build that does not scan Amazon Linux.
  ORACLE_ENABLE=0       Skip Oracle Linux's OVAL feed (ELSA/ELBA errata,
                        Oracle Linux 5-10). ON BY DEFAULT (D74), for the
                        same reason as Red Hat and Amazon Linux: the
                        published artifact carries it, so a build without
                        it produces a narrower database than db update
                        delivers. The archive is one 12 MB unauthenticated
                        file, so this does not shorten a build the way
                        REDHAT_ENABLE=0 does.
                        Set this to 0 for a local build that does not scan
                        Oracle Linux.
  FEDORA_ENABLE=0       Skip Fedora's Bodhi updates feed (F43, F44 and
                        F45). ON BY DEFAULT (D75), for
                        the same reason as Red Hat, Amazon Linux and Oracle
                        Linux: the published artifact carries it, so a build
                        without it produces a narrower database than
                        db update delivers.
                        CURRENT RELEASES ONLY: Fedora's ~13-month support
                        window means an EOL'd release (F42 archived
                        2026-05-27) gets no new advisories from this feed
                        ever again, so a scan of an EOL'd Fedora image is a
                        frozen lower bound with no in-band signal that it
                        stopped moving. Severity also has no CVSS vector
                        anywhere in this feed -- only Bodhi's own
                        urgent/high/medium/low word, with the NVD join
                        carrying the rest -- and CVE linkage is extracted
                        from free-text prose rather than a structured field,
                        which is a measured 18.3% miss rate that is counted
                        rather than hidden.
                        Set this to 0 for a local build that does not scan
                        Fedora.
  FEDORA_KOJI_ENABLE=0  Do not check each Fedora fix's epoch against Koji
                        (koji.fedoraproject.org), Fedora's record of its
                        builds. ON BY DEFAULT (D75): Bodhi states epoch 0 for
                        some builds that have one, and such a fix is below
                        every installed build and never reported. About 40
                        requests. A Koji that does not answer does not fail
                        the build: the log counts it, and what the seed's
                        build learned stands in.
  SUSE_ENABLE=0         Skip SUSE's CSAF VEX feed (SLES and openSUSE Leap).
                        ON BY DEFAULT (D77), for the same reason as Red Hat.
                        Its archive is about 445 MB, so a local build that
                        does not scan SLES or Leap is shorter without it.
  PHOTON_ENABLE=0       Skip VMware/Broadcom Photon OS's own CVE metadata
                        feed (Photon OS 3.0/4.0/5.0). ON BY DEFAULT (D96),
                        for the same reason as Red Hat, Amazon Linux, Oracle
                        Linux and Fedora: the published artifact carries it,
                        so a build without it produces a narrower database
                        than db update delivers. Three small JSON files,
                        ~31.6 MB combined - this does not shorten a build the
                        way REDHAT_ENABLE=0 does.
                        Severity has no CVSS vector anywhere in this feed -
                        only a bare score with nothing to derive a band
                        from - so a Photon finding's band comes entirely
                        from another source's rating of the same CVE, joined
                        through the finding's alias, exactly as an
                        unscored KISA record already does.
                        Set this to 0 for a local build that does not scan
                        Photon OS.
  PHOTON_HOLD_MISSING=1 With --seed: when every Photon feed file answers
                        "404 Not Found" to all three requests, keep the
                        seed's Photon OS keys, marked frozen, instead of
                        failing the build (D110). OFF BY DEFAULT. Anything
                        else still fails the build, one file missing while
                        another answers included, and the keys are fetched
                        again the first build the feed answers.
  ARCH_ENABLE=0         Skip Arch Linux's own security tracker feed
                        (security.archlinux.org's AVG groups). ON BY DEFAULT
                        (D97), for the same reason as every distro provider
                        above: the published artifact carries it, so a build
                        without it produces a narrower database than
                        db update delivers. One JSON file, under 1 MB - this
                        does not shorten a build the way REDHAT_ENABLE=0
                        does.
                        Severity is a WORD in this feed (Critical/High/
                        Medium/Low), never a CVSS vector, so an Arch
                        finding's band comes entirely from another source's
                        rating of the same CVE, joined through the finding's
                        alias, the same KISA/Photon precedent.
                        Set this to 0 for a local build that does not scan
                        Arch Linux.
  ARCH_ARCHIVE_ENABLE=0 Do not check the epoch of Arch's fixes against the
                        Arch Linux Archive (archive.archlinux.org). ON BY
                        DEFAULT (D97), for what FEDORA_KOJI_ENABLE does: the
                        tracker leaves the epoch out of some fixes. Asked
                        only about packages known to have an epoch, or no
                        longer in the repositories; an archive that does not
                        answer does not fail the build.
  AZURELINUX_ENABLE=0   Skip Azure Linux's and CBL-Mariner's own OVAL feeds
                        (azurelinux-3.0-oval.xml, cbl-mariner-2.0-oval.xml,
                        Microsoft's own github.com/microsoft/
                        AzureLinuxVulnerabilityData). ON BY DEFAULT (D106),
                        for the same reason as every distro provider above:
                        the published artifact carries it, so a build
                        without it produces a narrower database than
                        db update delivers. This replaced OSV.dev's own
                        "Azure Linux" archive (D94), whose converter for
                        this ecosystem is measured stalled.
                        Severity is a WORD in this feed (Critical/High/
                        Medium/Low), never a CVSS vector. The word is stored
                        and is this feed's own rating of the finding; another
                        source's rating of the same CVE joins it through the
                        finding's alias, and the highest sets the band (D25).
                        Set this to 0 for a local build that does not scan
                        Azure Linux or CBL-Mariner.
  KISA_ENABLE=0         Skip KISA/KNVD's Korean security notices. ON BY
                        DEFAULT (D37): attaching them is what this project was
                        built for, and leaving it to a flag meant the flagship
                        feature was off for everyone who forgot. The fetch is
                        about 41 requests and under a minute, and a failure
                        warns rather than failing the build - enrichment
                        cannot change a verdict.
                        This data is LOCAL ONLY: KISA's terms do not permit
                        redistributing it, so db push strips it and db update
                        never delivers it. Set this to 0 when the result is
                        going to be pushed anyway, which is why the publish
                        workflow does.
  UBUNTU_TRACKER_ENABLE=0
                        Skip Canonical's own ubuntu-cve-tracker git repository, the only source
                        that can say an Ubuntu package is affected and WILL NOT BE FIXED (an
                        "ignored" tuple) rather than merely unrated. ON BY DEFAULT (D85), for the
                        same reason as Red Hat: the published artifact carries it, so a build
                        without it produces a narrower database than db update delivers.
                        Requires a git binary on PATH -- a missing one fails the build naming
                        this flag as the off switch, rather than silently building without
                        Ubuntu fix-state data. Set this to 0 for a local build that does not scan
                        Ubuntu, or has no git installed.
  DEBIAN_TRACKER_ENABLE=0
                        Skip Debian's security tracker, the only source that says a CVE is
                        UNDETERMINED for a Debian package -- recorded against it, with no
                        statement yet on whether it is affected. ON BY DEFAULT (D188). Without
                        it such a CVE is reported as affected, as OSV exports it. The tracker
                        is one document of about 100 MB; a fetch that fails stops the build
                        naming this flag.
  ALPINE_SECDB_ENABLE=0
                        Skip Alpine's own security database, read beside OSV's Alpine feed
                        for the fixes that feed does not carry (a CVE not yet in NVD, a
                        second CVE in one secdb row). ON BY DEFAULT (D190). About 3.5 MB; a
                        fetch that fails stops the build naming this flag.
  EPSS_ENABLE=0         Skip FIRST.org's EPSS exploit-probability feed. ON BY
                        DEFAULT (D86), unlike NVD's opt-in: the feed is one
                        file, ~2.5 MB compressed, fetched and parsed in
                        seconds rather than NVD's seven hours, so there is no
                        large cost here to opt into. Every CVE FIRST.org has
                        scored is emitted, not narrowed to CVEs already in
                        the database, so a CVE that lands in tomorrow's OSV
                        or NVD sync already has a score to join.
                        Set this to 0 for a local build that does not want
                        the fetch.
  KEV_ENABLE=0          Skip CISA's Known Exploited Vulnerabilities catalog.
                        ON BY DEFAULT (D86), for the same reason as
                        EPSS_ENABLE: one file, ~1.6 MB, fetched and parsed in
                        seconds. The catalog's own dueDate (a compliance
                        deadline, not a technical fact about the
                        vulnerability) is never stored.
                        Set this to 0 for a local build that does not want
                        the fetch.
  EOL_ENABLE=0          Skip endoflife.date's distro end-of-life catalog. ON
                        BY DEFAULT (D87), for the mixed reason EPSS_ENABLE
                        and REDHAT_ENABLE each are: one file, ~2.7 MB,
                        fetched and parsed in seconds, AND meant to ride the
                        published artifact the way KISA's prose (D29)
                        deliberately does not. Feeds --fail-on-eol; a
                        database built with this off carries no EOL data at
                        all, and the flag warns rather than gates when that
                        happens.
                        Set this to 0 for a local build that does not want
                        the fetch.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// withScanTimeout is the seam scan's --timeout deadline is built through
// (D112), the swappable-package-variable idiom stdoutIsTerminalFunc uses. A
// test that wants an expired deadline cannot get one from a real 1ns timer
// reliably: on a Windows runner the scan of a one-package image finished
// before that timer fired. Production never reassigns this; only
// TestRun_ScanTimeoutReachesRealExitCode does.
var withScanTimeout = context.WithTimeout

// errHelp is parseScanArgs's answer to `--help` / `-h`: not a parse failure,
// so run prints the usage on stdout and exits 0 rather than reporting an
// error. A sentinel rather than a flag on Options, because help is answered
// before any option is acted on and Options travels into scancmd.
var errHelp = errors.New("help requested")

// run holds the real entry point so it stays testable — main only translates
// the result into a process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "assay %s (commit %s, built %s)\n", version, commit, date)
		return exitOK

	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return exitOK

	case "scan":
		// args[1:] on a length-1 slice (just "scan") is a valid empty slice,
		// not a panic, and parseScanArgs of an empty slice returns target ==
		// "" with a nil error — so the target == "" check below already
		// covers "no target" without a separate len(args) < 2 guard ahead of
		// it. Two sites emitting the identical message was one more place for
		// them to drift apart, for no behavioural difference.
		target, opts, err := parseScanArgs(args[1:])
		if errors.Is(err, errHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return exitError
		}
		if target == "" {
			// After argument parsing, so the sidecar is written (D120).
			code := scancmd.Refuse("", withBuild(opts), errors.New("scan requires a target"), stderr)
			fmt.Fprint(stderr, usage)
			return code
		}
		// D107. Decided here, not in parseScanArgs: this is the one place in
		// the CLI that has stdout as the real io.Writer Run will render into,
		// which is what stdoutIsTerminal's own type assertion needs to see
		// whether it is actually os.Stdout (a real terminal) or a test's
		// bytes.Buffer (never colorable). parseScanArgs stays pure argument
		// parsing with no I/O of its own, on the same seam separation
		// resolveUpdateRef/resolveBuildSeed's own doc comments describe for
		// db update/build — a bug in this decision must be provable without
		// a real terminal or a real network call.
		opts.Colorize = wantColor(stdoutIsTerminalFunc(stdout), os.Getenv("NO_COLOR"))
		// D112. The deadline is set here, on the context Run receives, rather
		// than by Run from opts.Timeout: Run already takes its context from
		// its caller, and this is the one caller that knows the user asked
		// for a limit. opts.Timeout still travels to Run so an expiry can be
		// reported as this flag's. No flag, no deadline: the scan behaves as
		// it did before --timeout existed.
		ctx := context.Background()
		if opts.Timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = withScanTimeout(ctx, opts.Timeout)
			defer cancel()
		}
		return scan(ctx, target, opts, stdout, stderr)

	case "db":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "error: db requires a subcommand (update, build, verify, status, push, ref)")
			return exitError
		}
		switch args[1] {
		case "help", "--help", "-h":
			// Same contract as `assay help`: stdout, exit 0, stderr empty.
			// `assay db --help` used to be "unknown db subcommand", exit 2.
			// Answered before the database is located, not after: a request
			// for help needs no database, and on a machine with no user
			// cache dir (a scratch CI container, `docker run` with a numeric
			// uid and no HOME) the lookup fails -- `scan --help` answered
			// there while `db --help` was still exit 2 with "locate database"
			// on stderr and nothing on stdout.
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		path, err := store.DefaultPath()
		if err != nil {
			fmt.Fprintf(stderr, "error: locate database: %v\n", err)
			return exitError
		}
		switch args[1] {
		case "build":
			// Parsed independently of resolveBuildSeed below: --ratings-only
			// is a bare boolean, not a "consume the next token" flag like
			// --seed, so scanning for it once and then stripping it out is
			// simpler than teaching resolveBuildSeed's position-locked
			// parsing (args[2]/args[3], unchanged since before this flag
			// existed -- readme_schema_test.go calls it directly) a second
			// flag shape. See resolveRatingsOnly's own doc comment.
			ratingsOnly := resolveRatingsOnly(args)
			ref, hasSeed, ok := resolveBuildSeed(withoutRatingsOnly(args), stderr)
			if !ok {
				return exitError
			}
			seedPath := ""
			if hasSeed {
				// A scratch directory, not dbPath's own directory: the seed
				// is read-only input to this build, kept apart from the tmp
				// file Update itself builds into so the two can never
				// collide or be cleaned up by each other's logic.
				dir, err := os.MkdirTemp("", "assay-seed-")
				if err != nil {
					fmt.Fprintf(stderr, "error: create seed scratch directory: %v\n", err)
					return exitError
				}
				defer os.RemoveAll(dir)
				seedPath = filepath.Join(dir, "seed.db")
				// dbcmd.PullSeed, not dbcmd.Pull: a --seed input tolerates a
				// schema one behind this binary's (D67's own seed contract)
				// and retries once against the previous schema's tag on a
				// MANIFEST_UNKNOWN (D-seed-bootstrap, symmetric with push.go's
				// D60) -- the failure the scheduled builder hit on the day a
				// new schema's tag had never been pushed to yet. `db update`
				// keeps using Pull's exact match; only a --seed input is safe
				// to loosen (see PullSeed's own doc comment for why).
				//
				// Its own exit code and stderr already explain what went
				// wrong. Returning it as-is (never falling through to build
				// from empty) is Task 5's whole point: the scheduled builder
				// passes --seed every night, so a registry outage must fail
				// loudly rather than quietly publish a one-day database over
				// a complete one.
				if code := dbcmd.PullSeed(context.Background(), seedPath, ref, stdout, stderr); code != 0 {
					return code
				}
			}
			// ref is what the disclosure names the seed as -- the original
			// reference, not seedPath's scratch file above, which an
			// archived CI log would not recognize.
			return dbcmd.Update(context.Background(), path, seedPath, ref, ratingsOnly,
				dbUpdateProviders(stderr),
				dbUpdateAnnotators(stderr),
				dbUpdateEnrichers(stderr),
				dbUpdateEOLSource(stderr, ratingsOnly),
				stdout, stderr)
		case "update":
			ref, allowUnsigned, ok := resolveUpdateRef(args, stderr)
			if !ok {
				return exitError
			}
			return dbcmd.PullWith(context.Background(), path, ref, dbcmd.PullOptions{
				AllowUnsigned: allowUnsigned,
				// D169. Read here rather than returned by resolveUpdateRef,
				// which has already refused every flag it does not know.
				AllowOlder: slices.Contains(args[2:], "--allow-older"),
			}, stdout, stderr)
		case "verify":
			if len(args) > 2 {
				fmt.Fprintf(stderr, "error: unexpected argument %q: db verify takes none\n", source.ShownReference(args[2]))
				return exitError
			}
			return dbcmd.Verify(path, stdout, stderr)
		case "status":
			format, ok := resolveStatusFormat(args, stderr)
			if !ok {
				return exitError
			}
			if format == "json" {
				return dbcmd.StatusJSON(path, stdout, stderr)
			}
			return dbcmd.Status(path, stdout, stderr)
		case "push":
			ref, force, ok := resolvePushRef(args, stderr)
			if !ok {
				return exitError
			}
			return dbcmd.Push(context.Background(), path, ref, force, stdout, stderr)
		case "ref":
			if len(args) > 2 {
				fmt.Fprintf(stderr, "error: unexpected argument %q: db ref takes none\n", source.ShownReference(args[2]))
				return exitError
			}
			// Prints to stdout: it is a result a CI workflow captures to tag
			// what `db push` publishes, not a diagnostic. Reading it from the
			// binary rather than duplicating the tag as a literal in the
			// workflow keeps the two from drifting apart on a schema bump.
			fmt.Fprintln(stdout, dbcmd.Ref(dbcmd.DefaultRef))
			return exitOK
		default:
			fmt.Fprintf(stderr, "error: unknown db subcommand %q\n", source.ShownReference(args[1]))
			return exitError
		}

	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n", source.ShownReference(args[0]))
		fmt.Fprint(stderr, usage)
		return exitError
	}
}

// nvdOptionsFromEnv reads NVD_API_KEY and builds the nvd.Options the
// annotator is constructed from. Pulled out as its own function, separate
// from constructing the annotator itself, so a test can assert the key was
// read and forwarded (D27's own contract: "the provider must never read the
// environment itself, that is why it takes an option") without db update
// making a real network call — nvd.New defaults BaseURL to the live NVD
// endpoint, so exercising construction end to end here would either hit the
// network or need a second seam just for tests.
//
// The key is optional and never required: NVD_API_KEY absent yields
// Options{APIKey: ""}, which nvd.New already treats as "send no apiKey
// header" (a slower, unauthenticated sync, not a failure).
// NVD_SINCE_DAYS additionally bounds the sync to CVEs modified in the last N
// days, using NVD's own lastModStartDate filter. Absent means the whole feed.
//
// Measured 2026-08-03, and the reason this exists: a full pass is about seven
// hours, because NVD generates each 2,000-record page in 114-136 seconds
// whatever the page size or compression. The rate-limit pauses are 20 minutes
// of that. Above 120 days the API rejects the window outright, so the value is
// capped here rather than sent and refused.
//
// It bounds ONE BUILD; it is not a daily delta, and this comment used to say
// it was. `db update` builds into a fresh database and renames over the live
// one, so nothing carries an earlier pass forward: a bounded run's window is
// the database's entire NVD coverage. Following the "full pass once, then
// NVD_SINCE_DAYS=1 nightly" recipe this comment previously recommended would
// leave ~300 ratings where there had been ~372,000, and every finding whose
// CVE was not touched yesterday would quietly fall back to unknown. Real
// deltas need the builder to layer onto an existing database, which is slice
// 8's job. Until then the window is disclosed instead (Provenance.Window).
//
// It is an environment variable rather than a flag because it is a property
// of how a database is being built, not of one scan. A flag can come later.
func nvdOptionsFromEnv(stderr io.Writer) nvd.Options {
	// Progress goes to stderr so retry notices are visible. Leaving it unset
	// defaults it to io.Discard, and that is exactly what shipped: a run that
	// spent 5h52m, hit a 503, retried four times and gave up printed nothing
	// about any of it, so the log read "retries fired: 0" when four had. The
	// option existed and was never connected — the observability was written
	// and then thrown away one call site later.
	opts := nvd.Options{APIKey: os.Getenv("NVD_API_KEY"), Progress: stderr}
	raw := os.Getenv("NVD_SINCE_DAYS")
	if raw == "" {
		return opts
	}
	// Every rejected value below silently produced a seven-hour full sync
	// before this warned, which is the opposite of what someone setting a
	// window wants and gives no clue why.
	days, err := strconv.Atoi(raw)
	if err != nil || days <= 0 {
		fmt.Fprintf(stderr, "warning: NVD_SINCE_DAYS=%q is not a positive number of days; syncing the whole feed\n", raw)
		return opts
	}

	untilDays := nvdUntilDaysFromEnv(stderr)
	// Inverted (or empty) windows are refused at DAY granularity, on the
	// integers, before any clock is read. The first version compared two
	// time.Time values and was wrong twice for it: once when the two ends
	// came from separate clock readings (equal days inverted by microseconds,
	// caught by CI on Linux only), and once when the pre-D65 SINCE cap ran
	// first -- NVD_SINCE_DAYS=240 was capped to 120, which made
	// NVD_UNTIL_DAYS=120 read as inverted, and the two warnings COMPOSED into
	// a [120d, now] window nobody asked for. The 2026-08-14 backfill slice
	// ran exactly that window. (It happened to be the most useful window in
	// the feed and recovered the ratings anyway, which is luck, not design.)
	if untilDays >= 0 && untilDays >= days {
		fmt.Fprintf(stderr,
			"warning: NVD_UNTIL_DAYS=%d is not after NVD_SINCE_DAYS; the window ends now\n", untilDays)
		untilDays = -1
	}

	// The API's 120-day maximum is on the WIDTH of the window, not on how far
	// back it starts -- lastModStartDate to lastModEndDate may span at most
	// 120 days, wherever they sit. Capping SINCE alone predates D65, when the
	// end was always "now" and the two were the same thing; kept as-is it
	// made every slice deeper than 120 days unrepresentable, and the runbook
	// [240,120] slice impossible.
	floor := 0
	if untilDays > 0 {
		floor = untilDays
	}
	if days-floor > 120 {
		if untilDays > 0 {
			fmt.Fprintf(stderr,
				"warning: NVD_SINCE_DAYS=%d with NVD_UNTIL_DAYS=%d spans more than the API's 120-day maximum window; using %d\n",
				days, untilDays, floor+120)
		} else {
			fmt.Fprintf(stderr,
				"warning: NVD_SINCE_DAYS=%d exceeds the API's 120-day maximum window; using 120\n", days)
		}
		days = floor + 120
	}

	// One clock reading for both ends -- see clockNow.
	now := clockNow()
	opts.Since = now.AddDate(0, 0, -days)
	if untilDays > 0 {
		opts.Until = now.AddDate(0, 0, -untilDays)
	}
	return opts
}

// nvdUntilDaysFromEnv reads NVD_UNTIL_DAYS as a day count, -1 when unset or
// unusable. The window arithmetic it feeds lives in nvdOptionsFromEnv above,
// on integers -- this only answers "what number did the environment carry".
//
// A negative count is days in the FUTURE: AddDate flips its sign, the
// inverted-window check passes (a future end IS after since), and CoversUntil
// then records a date that has not happened -- coverage claimed for time that
// does not exist yet. Refused at parse, like the SINCE side.
func nvdUntilDaysFromEnv(stderr io.Writer) int {
	raw := os.Getenv("NVD_UNTIL_DAYS")
	if raw == "" {
		return -1
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 0 {
		fmt.Fprintf(stderr, "warning: NVD_UNTIL_DAYS=%q is not a number of days; the window ends now\n", raw)
		return -1
	}
	return days
}

// clockNow is a seam so a test can inject a clock that ADVANCES between
// calls. That is not a convenience: the defect it guards against is two ends
// of one window read from two clock calls, which Windows' coarse clock hides
// (both calls return the same reading) and Linux's nanosecond one exposes --
// the shape CI caught on 2026-08-14 after the local suite passed. A test
// using the real clock inherits whichever platform it runs on; one injecting
// an advancing clock fails on the defect everywhere.
var clockNow = func() time.Time { return time.Now().UTC() }

// nvdUntilFromEnv reads NVD_UNTIL_DAYS, the LATE end of the window, in days
// before now (D65).
//
// It exists for one operation: restoring ratings for records nobody has
// modified recently. Every window before this ran to the present, so
// re-running could never reach them however far back Since was set --
// NVD_SINCE_DAYS=120 and NVD_SINCE_DAYS=365 both end today and both cost a
// full pass. A backfill instead walks CLOSED ranges backwards, one per run,
// and each run publishes, so the artifact is the checkpoint.
//
// Ignored when no Since was given: an end with no start is a window running
// from 1999 to a date in the past, which is the seven-hour pass with extra
// steps rather than the bounded slice the caller was reaching for.
func nvdUntilFromEnv(stderr io.Writer, now time.Time, since time.Time) time.Time {
	raw := os.Getenv("NVD_UNTIL_DAYS")
	if raw == "" {
		return time.Time{}
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 0 {
		fmt.Fprintf(stderr, "warning: NVD_UNTIL_DAYS=%q is not a number of days; the window ends now\n", raw)
		return time.Time{}
	}
	until := now.AddDate(0, 0, -days)
	// A window that ends before it starts asks for nothing, and NVD answers
	// an inverted range with a 404 rather than an empty page -- an hour into
	// a build, having said nothing about why.
	if !until.After(since) {
		fmt.Fprintf(stderr,
			"warning: NVD_UNTIL_DAYS=%d is not after NVD_SINCE_DAYS; the window ends now\n", days)
		return time.Time{}
	}
	return until
}

// newNVDAnnotator constructs the NVD annotator. A package variable, not a
// direct call to nvd.New at the "update" call site, so a test can substitute
// a spy and observe what Options actually reached it — proving NVD_API_KEY
// is threaded all the way through to construction, not just read
// (nvdOptionsFromEnv's own test only proves the read half; a mutation
// dropping the argument entirely, e.g. `nvd.New(nvd.Options{})`, still
// compiled and left that test, and every other test in this package, green).
// Swapping this out never needs a network call: the spy can return the same
// real *nvd.Provider nvd.New would have, or nothing at all, since dbUpdateAnnotators
// itself never calls Annotate.
var newNVDAnnotator = nvd.New

// nl is a newline, assembled rather than typed. CLAUDE.md records the hazard
// and it fired twice while this file was being edited: a literal escape inside
// a script that writes Go collapses into the byte it denotes, and the file
// stops compiling. rune(10) cannot collapse.
var nl = string(rune(10))

// envFlag reads a boolean environment variable, falling back to def when it is
// unset or empty.
//
// It exists because the shape it replaces — `os.Getenv(name) != ""` — reads
// KISA_ENABLE=0 as ON. That was harmless while both flags were opt-in and
// nobody had a reason to write a falsy value, and it stopped being harmless the
// moment D37 made one of them default-on and the publish workflow needed to
// turn it off. An "off" switch that silently means "on" is worse than none: the
// caller believes the fetch is disabled and it runs anyway.
//
// An unrecognised value is a warning and the default, not an error. This is a
// database build, not a scan; refusing to start over a malformed environment
// variable would trade a fetch nobody wanted for a build nobody got, and the
// warning is on stderr where the rest of the build's diagnostics are.
func envFlag(stderr io.Writer, name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "":
		return def
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		fmt.Fprintf(stderr, "warning: %s=%q is not a boolean; using the default (%v)"+nl,
			name, os.Getenv(name), def)
		return def
	}
}

// newEPSSAnnotator and newKEVAnnotator construct the EPSS and KEV annotators
// (D86). Package variables for the same reason newNVDAnnotator is one: a
// test can substitute a spy and observe the Options that reached
// construction, without epss.New's/kev.New's own DefaultURL — the live
// feeds — ever being fetched from.
var (
	newEPSSAnnotator = epss.New
	newKEVAnnotator  = kev.New
)

// dbUpdateAnnotators is every provider.Annotator `db update` runs, built
// from the environment. Pulled out of the "update" case as its own function
// so a test can call it directly and inspect what reaches newNVDAnnotator.
//
// NVD is opt-in, via NVD_ENABLE. It ran unconditionally at first, which was
// wrong twice over:
//
//   - It made a NIST outage fatal to building ANY database. A configured
//     annotator failing must fail the build (dbcmd.Update explains why: a
//     database missing ratings it was supposed to have looks complete and
//     under-reports). But 503s from services.nvd.nist.gov are routine, and
//     with no way to unconfigure NVD that rule left a user unable to build
//     even the OSV-only database that worked yesterday.
//   - It moved the default cost of `db update` from minutes to seven hours,
//     with no way back.
//
// A full NVD pass is a builder's job, not every user's — which is exactly
// what slice 8 exists to fix. Opt-in is the honest state until then.
//
// EPSS and KEV (D86) are the opposite call, DEFAULT ON via EPSS_ENABLE and
// KEV_ENABLE, even though a failing annotator fails the whole build exactly
// like NVD's would. What makes that safe here and not for NVD is cost: each
// feed is one small file — the EPSS download is ~2.5 MB compressed, the KEV
// catalog ~1.6 MB, both measured 2026-08-21 — fetched, parsed and done in
// seconds, not the seven hours a full NVD pass costs. A build that fails
// after this provider's own bounded retry schedule (epss.fetchAttempts,
// kev.fetchAttempts) rather than silently narrowing is the right trade at
// that price: `db push`'s coverage guard exists because the published
// artifact is meant to carry every default-on source, and an opt-in EPSS/KEV
// would repeat Red Hat's opt-in-then-reverse path (D51) for no reason — there
// is no seven-hour cost here to be careful about.
func dbUpdateAnnotators(stderr io.Writer) []provider.Annotator {
	var out []provider.Annotator
	// Still opt-in: the full pass costs hours, so a build that starts one
	// nobody asked for is a different kind of surprise from a fetch that takes
	// a minute (D37).
	if envFlag(stderr, "NVD_ENABLE", false) {
		out = append(out, newNVDAnnotator(nvdOptionsFromEnv(stderr)))
	}
	if envFlag(stderr, "EPSS_ENABLE", true) {
		out = append(out, newEPSSAnnotator(epss.Options{Progress: stderr}))
	}
	if envFlag(stderr, "KEV_ENABLE", true) {
		out = append(out, newKEVAnnotator(kev.Options{Progress: stderr}))
	}
	return out
}

// newRedHatProvider constructs the Red Hat CSAF VEX provider. A package
// variable for the same reason newNVDAnnotator and newKNVDEnricher are: a test
// can substitute a spy and observe the Options that reached construction,
// without redhat.New's default BaseURL — the live 262 MB archive — ever being
// fetched from.
var newRedHatProvider = redhat.New

// newAmazonProvider constructs the Amazon Linux ALAS provider. A package
// variable for the same reason newRedHatProvider is: a test can substitute a
// spy and observe the Options that reached construction, without
// amazon.New's default repos — the live cdn.amazonlinux.com feeds — ever
// being fetched from.
var newAmazonProvider = amazon.New

// newOracleProvider constructs the Oracle Linux OVAL provider. A package
// variable for the same reason newRedHatProvider and newAmazonProvider are: a
// test can substitute a spy and observe the Options that reached
// construction, without oracle.New's default URL — the live 12 MB archive —
// ever being fetched from.
var newOracleProvider = oracle.New

// newFedoraProvider constructs the Fedora Bodhi updates provider. A package
// variable for the same reason newRedHatProvider, newAmazonProvider and
// newOracleProvider are: a test can substitute a spy and observe the
// Options that reached construction, without fedora.New's default releases
// — the live bodhi.fedoraproject.org feed — ever being fetched from.
var newFedoraProvider = fedora.New

// newSUSEProvider constructs the SUSE CSAF VEX provider (D77). A package
// variable for the same reason newRedHatProvider, newAmazonProvider,
// newOracleProvider and newFedoraProvider are: a test can substitute a spy
// and observe the Options that reached construction, without suse.New's
// default BaseURL — the live 445 MB archive — ever being fetched from.
var newSUSEProvider = suse.New

// newPhotonProvider constructs the Photon OS CVE metadata provider (D96). A
// package variable for the same reason every other newXProvider above is:
// a test can substitute a spy and observe the Options that reached
// construction, without photon.New's default majors/BaseURL — the live
// packages.broadcom.com host — ever being fetched from.
var newPhotonProvider = photon.New

// newArchProvider constructs the Arch Linux Security Tracker provider
// (D97). A package variable for the same reason every other newXProvider
// above is: a test can substitute a spy and observe the Options that
// reached construction, without arch.New's default URL — the live
// security.archlinux.org host — ever being fetched from.
var newArchProvider = arch.New

// newAzureLinuxProvider constructs the Azure Linux / CBL-Mariner OVAL
// provider (D106). A package variable for the same reason every other
// newXProvider above is: a test can substitute a spy and observe the
// Options that reached construction, without azurelinux.New's two default
// URLs — Microsoft's live raw.githubusercontent.com files — ever being
// fetched from.
var newAzureLinuxProvider = azurelinux.New

// dbUpdateProviders is every provider.Provider `db build` runs.
//
// All nine are on by default. Red Hat was opt-in when it landed, on the
// grounds that it adds ~1.9 million affected entries for people who may
// never scan a RHEL image — and D51 reversed that once the published
// artifact started carrying it. Amazon Linux, Oracle Linux, Fedora, SUSE,
// Photon OS, Arch and Azure Linux followed the same reasoning from the start
// (D73, D74, D75, D77, D96, D97, D106) rather than repeating Red Hat's
// opt-in-then-reverse path: the published artifact is meant to carry each of
// them, and a default that disagreed with the artifact would mean
// `db build` and `db update` produce different databases, and `db push`
// would refuse the narrower one.
//
// REDHAT_ENABLE=0, AMAZON_ENABLE=0, ORACLE_ENABLE=0, FEDORA_ENABLE=0,
// SUSE_ENABLE=0, PHOTON_ENABLE=0, ARCH_ENABLE=0 and AZURELINUX_ENABLE=0
// still turn each off, for a local build that wants to be shorter and does
// not care about that distro.
func dbUpdateProviders(stderr io.Writer) []provider.Provider {
	// Progress goes to stderr for the same reason every provider below sends
	// theirs there: D82's Rocky Linux/AlmaLinux module-stream attachment
	// narrows what it attaches (a record with zero or 2+ summary tokens stays
	// stream-less), and a run that printed nothing about it would be
	// indistinguishable from one that was broken.
	// UBUNTU_TRACKER_ENABLE gates D85's Ubuntu CVE tracker sub-fetch, on by
	// default (the published artifact carries it, D51's precedent). It is
	// threaded through WithUbuntuTracker rather than left at osv.New's own
	// default (false) — see that method's own doc comment for why the
	// PACKAGE default has to stay off while PRODUCTION's does not.
	ps := []provider.Provider{osv.New(osv.Ecosystems, "").WithProgress(stderr).
		WithUbuntuTracker(envFlag(stderr, "UBUNTU_TRACKER_ENABLE", true)).
		// D188, on by default for the same reason.
		WithDebianTracker(envFlag(stderr, "DEBIAN_TRACKER_ENABLE", true)).
		// D190, the same.
		WithAlpineSecDB(envFlag(stderr, "ALPINE_SECDB_ENABLE", true))}
	if envFlag(stderr, "REDHAT_ENABLE", true) {
		// Progress goes to stderr for nvd's reason: this provider discards the
		// large majority of what it reads, and a run that printed nothing
		// about it would be indistinguishable from one that was broken.
		ps = append(ps, newRedHatProvider(redhat.Options{Progress: stderr}))
	}
	if envFlag(stderr, "AMAZON_ENABLE", true) {
		// Progress goes to stderr for the same reason: Fetch's own
		// extrasDisclosure line is what keeps a core-only build from reading
		// as a complete one, and it has to land somewhere a reader sees it.
		ps = append(ps, newAmazonProvider(amazon.Options{Progress: stderr}))
	}
	if envFlag(stderr, "ORACLE_ENABLE", true) {
		// Progress goes to stderr for the same reason: the UEK/module-train
		// guard's skip counts are exactly the "silently drops part of its
		// input" case every other provider's Progress line exists for.
		ps = append(ps, newOracleProvider(oracle.Options{Progress: stderr}))
	}
	if envFlag(stderr, "FEDORA_ENABLE", true) {
		// Progress goes to stderr for the same reason: Fetch's own
		// eolDisclosure line and its NoExtractableCVE count are exactly the
		// "silently drops/narrows part of its input" case every other
		// provider's Progress line exists for.
		//
		// FEDORA_KOJI_ENABLE, on by default, holds each fix's epoch against
		// Koji's record of the same build (D75 revised 2026-12-28).
		koji := ""
		if envFlag(stderr, "FEDORA_KOJI_ENABLE", true) {
			koji = fedora.DefaultKojiURL
		}
		ps = append(ps, newFedoraProvider(fedora.Options{Progress: stderr, KojiURL: koji}))
	}
	if envFlag(stderr, "SUSE_ENABLE", true) {
		// Progress goes to stderr for the same reason: this provider discards
		// the large majority of what it reads (SAP, HPC, Micro, Manager,
		// Storage and every other product sharing SLES's namespace), the
		// identical shape Red Hat's own discard line exists for.
		ps = append(ps, newSUSEProvider(suse.Options{Progress: stderr}))
	}
	if envFlag(stderr, "PHOTON_ENABLE", true) {
		// Progress goes to stderr for the same reason: the per-major
		// missing-Last-Modified warning and the Fixed-wins/BDSA/sentinel
		// drop counts in Fetch's own summary line are exactly the "silently
		// drops/narrows part of its input" case every other provider's
		// Progress line exists for.
		//
		// PHOTON_HOLD_MISSING is off by default and on in the nightly
		// publish: a feed whose every file is not found then holds the
		// seed's Photon keys, frozen, instead of failing the build (D110
		// revised 2026-12-28).
		ps = append(ps, newPhotonProvider(photon.Options{
			Progress:        stderr,
			HoldWhenMissing: envFlag(stderr, "PHOTON_HOLD_MISSING", false),
		}))
	}
	if envFlag(stderr, "ARCH_ENABLE", true) {
		// Progress goes to stderr for the same reason: the dropped-row
		// summary (status words this build does not recognize, unusable
		// fixed versions, non-CVE issues[] entries) is exactly the
		// "silently drops/narrows part of its input" case every other
		// provider's Progress line exists for.
		//
		// ARCH_ARCHIVE_ENABLE, on by default, does what FEDORA_KOJI_ENABLE
		// does, against the Arch Linux Archive (D97 revised 2026-12-28).
		archive := ""
		if envFlag(stderr, "ARCH_ARCHIVE_ENABLE", true) {
			archive = arch.DefaultArchiveURL
		}
		ps = append(ps, newArchProvider(arch.Options{Progress: stderr, ArchiveURL: archive}))
	}
	if envFlag(stderr, "AZURELINUX_ENABLE", true) {
		// Progress goes to stderr for the same reason: skipped-definition and
		// stamped-not-fixed counts (Not Applicable retractions, D52's
		// patchable=false stamping) are exactly the "silently drops/narrows
		// part of its input" case every other provider's Progress line
		// exists for.
		ps = append(ps, newAzureLinuxProvider(azurelinux.Options{Progress: stderr}))
	}
	return ps
}

// newKNVDEnricher constructs the KISA/KNVD enricher. A package variable for
// the same reason newNVDAnnotator is one: a test can substitute a spy and
// observe the Options that actually reached construction, without knvd.New's
// default BaseURL (the live KNVD endpoint) ever being fetched from.
var newKNVDEnricher = knvd.New

// dbUpdateEnrichers is every provider.Enricher `db build` runs, built from
// the environment.
//
// KISA is opt-in via KISA_ENABLE, exactly as NVD is via NVD_ENABLE, though
// the reasoning is different in kind: the NVD pass costs seven hours, while
// this one is ~41 requests and under a minute. What makes it opt-in is D29 —
// the data may not be redistributed, so `db push` strips it and `db update`
// never carries it, which means the only person who can get it is someone who
// deliberately built it themselves. An off-by-default flag is the honest
// shape for something a user has to opt into holding.
//
// A failing enricher does not fail the build (see dbcmd.Update), so enabling
// this cannot cost anyone their database the way an unconditional NVD did.
func dbUpdateEnrichers(stderr io.Writer) []provider.Enricher {
	if !envFlag(stderr, "KISA_ENABLE", true) {
		return nil
	}
	// Progress goes to stderr so the per-page and retry lines are visible.
	// Leaving it unset defaults it to io.Discard, and that is exactly what
	// shipped in nvd: a run that spent 5h52m, hit a 503 and retried four times
	// printed nothing about any of it, so the log read "retries fired: 0". The
	// option existed and was thrown away one call site later; this is that
	// call site.
	return []provider.Enricher{newKNVDEnricher(knvd.Options{Progress: stderr})}
}

// newEOLSource constructs the endoflife.date EOL source (D87). A package
// variable for the same reason newKNVDEnricher is: a test can substitute a
// spy and observe the Options that reached construction, without eol.New's
// default URL — the live endoflife.date catalog — ever being fetched from.
var newEOLSource = eol.New

// dbUpdateEOLSource is the provider.EOLSource `db build` runs, or nil when
// EOL_ENABLE=0. ratingsOnly only changes what the EOL_ENABLE=0 line says: a
// ratings-only build keeps its seed's catalog, an ordinary build has none.
//
// ON BY DEFAULT (D87), unlike NVD's and KISA's opt-in, for a mix of their
// two reasons: cost, like EPSS/KEV (one ~2.7 MB request, not NVD's seven
// hours) — and meant to ride the published artifact, like every distro
// provider's own default (D51's precedent), never held back local-only the
// way KISA's Korean prose is (D29). A build that shipped without this data
// by default would leave `--fail-on-eol` unable to answer on a pulled
// artifact for anyone who did not know to opt in.
//
// Disabling it is disclosed on stderr, unlike REDHAT_ENABLE=0 and its
// siblings: this is the one source whose absence changes what a FLAG can
// do (`--fail-on-eol` degrades to its own "EOL unknown" warning rather than
// gating, see scancmd), so a build run with it off should say so plainly
// rather than leave a reader to notice only when the flag they configured
// never fires.
func dbUpdateEOLSource(stderr io.Writer, ratingsOnly bool) provider.EOLSource {
	if !envFlag(stderr, "EOL_ENABLE", true) {
		// A ratings-only build keeps the seed's catalog (dbcmd.Update, audit
		// 2026-10-22 P4, re-verified 2026-11-02), so "carries none" would be
		// false there -- and false in the direction that sends a reader
		// looking for a gate that is in fact still armed, only as old as
		// the seed.
		if ratingsOnly {
			fmt.Fprintln(stderr, "eol: EOL_ENABLE=0, skipping the end-of-life fetch — "+
				"this ratings-only build keeps the seed's end-of-life catalog unchanged, "+
				"and --fail-on-eol gates on that catalog as the seed last fetched it")
			return nil
		}
		fmt.Fprintln(stderr, "eol: EOL_ENABLE=0, skipping end-of-life data — "+
			"a database built this way carries none, and --fail-on-eol will warn rather than gate on it")
		return nil
	}
	return newEOLSource(eol.Options{Progress: stderr})
}

// resolveUpdateRef decides which reference `db update` pulls from: the
// default, schema-derived ref (dbcmd.Ref(dbcmd.DefaultRef)), or an explicit
// override via `--from <ref>`. Pulled out of the "update" case as its own,
// network-free function — matching parseScanArgs' own separation from the
// commands that act on what it parses — so a test can drive every
// argument shape directly rather than only through run()'s full dispatch to
// dbcmd.Pull. That distinction matters here specifically: reaching Pull with
// the unvalidated default ref would mean an actual attempt to fetch from
// the real ghcr.io, which is exactly the network access no test may make,
// so a bug in the validation below could otherwise only be proven by a test
// that risks doing the very thing D14 forbids.
//
// A missing value ("--from" with nothing after it, or with another flag
// after it) or an unrecognized flag (a typo'd "--form", or anything else)
// is an error, not a silent fall-through to the public default: someone
// pointing --from at a mirror or a pinned digest, or relying on it
// specifically because they are air-gapped, must not be quietly redirected
// to ghcr.io by a missing value or a typo.
//
// --allow-unsigned (D137) is accepted in any position and is never implied
// by --from: a mirror is exactly where a stripped signature comes from, so
// pulling from one verifies like any other pull until the operator says
// otherwise.
func resolveUpdateRef(args []string, stderr io.Writer) (ref string, allowUnsigned bool, ok bool) {
	ref = dbcmd.Ref(dbcmd.DefaultRef)
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--from":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				// Derived, never spelled out. A literal tag here is a hardcoded
				// schema version that drifts the moment SchemaVersion is bumped,
				// and this one had: it still read :v6 after the bump to v7,
				// telling a user to fetch a tag that 404s. dbcmd.Ref is the same
				// function `db ref` prints and the default above.
				fmt.Fprintf(stderr, "error: --from requires a reference, e.g. %s\n", dbcmd.Ref(dbcmd.DefaultRef))
				return "", false, false
			}
			ref = args[i+1]
			i++
		case "--allow-unsigned":
			allowUnsigned = true
		case "--allow-older":
			// D169. Accepted here so it is not refused as unknown; the
			// dispatch reads it (see case "update").
		default:
			fmt.Fprintf(stderr, "error: unknown db update flag %q (want --from <ref>, --allow-unsigned or --allow-older)\n", source.ShownReference(args[i]))
			return "", false, false
		}
	}
	return ref, allowUnsigned, true
}

// resolveBuildSeed decides whether `db build` should layer onto a published
// database: absent by default (has == false, today's from-empty build), or
// an explicit `--seed <ref>`. Split out and network-free for the same
// reason resolveUpdateRef is: a test can drive every argument shape
// directly, without reaching dbcmd.Pull with an unvalidated ref (an actual
// network call, which no test here may make).
//
// A missing value or an unrecognized flag is rejected outright rather than
// silently building from empty — the scheduled builder passes --seed every
// night specifically to avoid the seven-hour full pass, so a typo silently
// falling back to it would turn into a job that blows the six-hour cap
// instead of failing fast and loud.
func resolveBuildSeed(args []string, stderr io.Writer) (ref string, has, ok bool) {
	if len(args) <= 2 {
		return "", false, true
	}
	if args[2] != "--seed" {
		fmt.Fprintf(stderr, "error: unknown db build flag %q (want --seed <ref>)\n", source.ShownReference(args[2]))
		return "", false, false
	}
	if len(args) < 4 {
		fmt.Fprintf(stderr, "error: --seed requires a reference, e.g. %s\n", dbcmd.Ref(dbcmd.DefaultRef))
		return "", false, false
	}
	if len(args) > 4 {
		fmt.Fprintf(stderr, "error: unexpected argument %q: db build takes --seed <ref> and --ratings-only\n", source.ShownReference(args[4]))
		return "", false, false
	}
	return args[3], true, true
}

// resolveStatusFormat reads `db status`'s only flag, --output table|json
// (or --output=json). Anything else is refused by name: before this, `db
// status` ignored every argument, so a monitor asking for --output json got
// the table and had no way to tell (2026-10-22 audit).
func resolveStatusFormat(args []string, stderr io.Writer) (format string, ok bool) {
	format = "table"
	rest := args[2:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		var v string
		switch {
		case a == "--output":
			if i+1 >= len(rest) {
				fmt.Fprintln(stderr, "error: --output requires a format (table or json)")
				return "", false
			}
			i++
			v = rest[i]
		case strings.HasPrefix(a, "--output="):
			v = strings.TrimPrefix(a, "--output=")
		default:
			fmt.Fprintf(stderr, "error: unexpected argument %q: db status takes --output table|json\n", source.ShownReference(a))
			return "", false
		}
		if v != "table" && v != "json" {
			fmt.Fprintf(stderr, "error: --output: %q is not a db status format (table or json)\n", v)
			return "", false
		}
		format = v
	}
	return format, true
}

// resolveRatingsOnly reports whether `--ratings-only` (D66) was given
// anywhere among a `db build` invocation's flags.
//
// Split out rather than folded into resolveBuildSeed above: that function's
// parsing is position-locked (args[2] must be exactly "--seed", its value
// exactly args[3]) and predates this flag -- readme_schema_test.go calls it
// directly with that exact shape, so its behaviour for "--seed <ref>" alone
// has to keep working unchanged. A bare boolean does not share --seed's
// "consume the next token as a value" shape anyway, so scanning the whole
// slice once here, independently, composes with --seed in EITHER order
// (`--ratings-only --seed <ref>` and `--seed <ref> --ratings-only` both
// work) without resolveBuildSeed ever having to know this flag exists -- see
// withoutRatingsOnly, which is what makes that true.
func resolveRatingsOnly(args []string) bool {
	if len(args) <= 2 {
		return false
	}
	for _, a := range args[2:] {
		if a == "--ratings-only" {
			return true
		}
	}
	return false
}

// withoutRatingsOnly strips every "--ratings-only" token out of a `db build`
// argument list before it reaches resolveBuildSeed, which -- per
// resolveRatingsOnly's own doc comment -- only ever expects to find "--seed
// <ref>" (or nothing) starting at args[2]. Without this, `--ratings-only`
// arriving BEFORE `--seed` would land at args[2] itself and resolveBuildSeed
// would reject it as an unknown flag, even though it is a real one.
func withoutRatingsOnly(args []string) []string {
	if len(args) <= 2 {
		return args
	}
	out := append([]string{}, args[:2]...)
	for _, a := range args[2:] {
		if a != "--ratings-only" {
			out = append(out, a)
		}
	}
	return out
}

// resolvePushRef validates `db push`'s arguments: exactly one reference, no
// more. Split out and network-free for the same reason resolveUpdateRef and
// resolveBuildSeed are: a test can drive every argument shape without
// dbcmd.Push ever running.
//
// The trailing-argument rejection makes push consistent with update
// (resolveUpdateRef): `db update` already refuses an unrecognized third
// argument rather than silently ignoring it, and `db push ref junk` passing
// silently — publishing to `ref` while `junk` is dropped on the floor — was
// the exact "flag or argument accepted, then ignored" shape update's own
// rejection exists to prevent, D18's divergence-table concern applied to
// positional arguments instead of a flag.
func resolvePushRef(args []string, stderr io.Writer) (ref string, force bool, ok bool) {
	rest := args[2:]
	// --force is accepted on either side of the reference. It overrides the
	// coverage guard, so it is spelled out rather than abbreviated: the
	// thing it permits is replacing everyone's database with a narrower one.
	var positional []string
	for _, a := range rest {
		if a == "--force" {
			force = true
			continue
		}
		positional = append(positional, a)
	}
	switch len(positional) {
	case 0:
		// The audience here is a PUBLISHER, so a stale tag is worse than it is
		// two branches up: following it publishes a v7 database under the v6
		// tag, where every v6 client would pull a schema it refuses and every
		// v7 client would still 404.
		fmt.Fprintf(stderr, "error: db push needs a reference, e.g. %s\n", dbcmd.Ref(dbcmd.DefaultRef))
		return "", false, false
	case 1:
		return positional[0], force, true
	default:
		fmt.Fprintf(stderr, "error: unexpected argument %q: db push takes exactly one reference (already have %q)\n",
			source.ShownReference(positional[1]), source.ShownReference(positional[0]))
		return "", false, false
	}
}

// scan is the pipeline entry point: parse the target into an inventory, match
// it against the local database, and report.
func scan(ctx context.Context, target string, opts scancmd.Options, stdout, stderr io.Writer) int {
	opts = withBuild(opts)
	path, err := store.DefaultPath()
	if err != nil {
		// Refuse rather than a bare return: --provenance is owed a record on
		// every exit after argument parsing (D120), this one included.
		return scancmd.Refuse(target, opts, fmt.Errorf("locate database: %w", err), stderr)
	}
	return scancmd.Run(ctx, path, target, opts, stdout, stderr)
}

// withBuild stamps the ldflags values onto opts: the SARIF driver reports
// which build produced the document (D55), and the provenance record names
// the tool by all three (D120).
func withBuild(opts scancmd.Options) scancmd.Options {
	opts.Version, opts.Commit, opts.BuildDate = version, commit, date
	return opts
}

// parseScanArgs splits a scan command's arguments into the target and the
// --fail-on* gates, in any order relative to each other.
//
// The stdlib flag package will not do here: it stops parsing at the first
// non-flag argument, and the target — a bare positional argument such as
// alpine:3.19 — IS that first non-flag argument whenever it comes before the
// flags, which is how every example in the roadmap and the plan writes it
// (`assay scan alpine:3.19 --fail-on high`). A flag package that stopped
// there would silently hand "--fail-on" and "high" back as unparsed
// arguments instead of an error, which is exactly the "typo becomes no gate"
// failure the brief calls out.
//
// An empty target with a nil error is a valid result — the caller checks for
// it, the same way it already did before this flag parsing existed — so that
// "scan --fail-on high" with no target reads as "no target", not as an
// unrelated parse failure.
func parseScanArgs(args []string) (target string, opts scancmd.Options, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--fail-on":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--fail-on requires a value")
			}
			if err := setFailOn(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--fail-on="):
			if err := setFailOn(&opts, strings.TrimPrefix(a, "--fail-on=")); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--fail-on-unknown":
			opts.FailOnUnknown = true

		case a == "--verify-db":
			opts.VerifyDB = true

		// D48. Beside --fail-on-unknown because it is the same shape of ask:
		// a property of the finding that no severity threshold can express.
		// D59. parseMaxAge holds the rules both age gates share. Both
		// spellings, like --timeout below: docs/integrations.md and D113
		// write these flags `--db-max-age <duration>`, and until QA 2026-11-02
		// (#12) that copied form exited 2 while the `=` form beside it
		// worked. A trailing bare flag still has no value and is refused.
		case strings.HasPrefix(a, "--db-max-age="):
			d, err := parseMaxAge("--db-max-age", strings.TrimPrefix(a, "--db-max-age="))
			if err != nil {
				return "", scancmd.Options{}, err
			}
			if err := setOnce(&opts.DBMaxAge, d, "--db-max-age"); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--db-max-age":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf(
					"--db-max-age needs a duration, e.g. --db-max-age=48h")
			}
			d, err := parseMaxAge("--db-max-age", args[i])
			if err != nil {
				return "", scancmd.Options{}, err
			}
			if err := setOnce(&opts.DBMaxAge, d, "--db-max-age"); err != nil {
				return "", scancmd.Options{}, err
			}

		// D113. Spelled and parsed exactly like --db-max-age beside it,
		// through the same helper, so the two gates a service is told to pass
		// together cannot drift apart in what they accept.
		case strings.HasPrefix(a, "--db-max-rating-age="):
			d, err := parseMaxAge("--db-max-rating-age", strings.TrimPrefix(a, "--db-max-rating-age="))
			if err != nil {
				return "", scancmd.Options{}, err
			}
			if err := setOnce(&opts.DBMaxRatingAge, d, "--db-max-rating-age"); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--db-max-rating-age":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf(
					"--db-max-rating-age needs a duration, e.g. --db-max-rating-age=168h")
			}
			d, err := parseMaxAge("--db-max-rating-age", args[i])
			if err != nil {
				return "", scancmd.Options{}, err
			}
			if err := setOnce(&opts.DBMaxRatingAge, d, "--db-max-rating-age"); err != nil {
				return "", scancmd.Options{}, err
			}

		// D112. Both spellings: the decision writes this flag
		// `--timeout <duration>`, so the form a reader copies from it has to
		// work.
		case a == "--timeout":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--timeout requires a value")
			}
			if err := setTimeout(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--timeout="):
			if err := setTimeout(&opts, strings.TrimPrefix(a, "--timeout=")); err != nil {
				return "", scancmd.Options{}, err
			}

		// D119. Both spellings, like --timeout: grype writes this flag
		// `--platform <platform>`, and that is the form people copy (D18).
		case a == "--platform":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--platform requires a value")
			}
			if err := setPlatform(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--platform="):
			if err := setPlatform(&opts, strings.TrimPrefix(a, "--platform=")); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--fail-on-unfixable":
			opts.FailOnUnfixable = true

		// D52. Valued exactly like --fail-on-incomplete above, and for the
		// same reason: "any" is spelled out as well as being the bare form's
		// meaning, so a pipeline that wants the broad gate can say so instead
		// of relying on the default never moving.
		case strings.HasPrefix(a, "--fail-on-unfixable="):
			switch v := strings.TrimPrefix(a, "--fail-on-unfixable="); v {
			case "any":
				opts.FailOnUnfixable = true
			case "wont-fix":
				opts.FailOnUnfixableWontFix = true
			default:
				return "", scancmd.Options{}, fmt.Errorf(
					"--fail-on-unfixable: unknown scope %q (want any or wont-fix)", v)
			}

		// D86. Beside --fail-on-unfixable above: a property of the finding no
		// severity threshold can express, the same shape as D48's gate.
		case a == "--fail-on-kev":
			opts.FailOnKEV = true

		// D87. Beside --fail-on-kev above: a property of the TARGET, not of
		// any one finding, but the same "no severity threshold expresses
		// this" shape that earns its own boolean flag rather than a value.
		case a == "--fail-on-eol":
			opts.FailOnEOL = true

		// D194. Trivy's name for the same thing; grype has no such flag.
		case a == "--list-all-pkgs":
			opts.ListPackages = true

		case a == "--fail-on-epss":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--fail-on-epss requires a value")
			}
			if err := setFailOnEPSS(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--fail-on-epss="):
			if err := setFailOnEPSS(&opts, strings.TrimPrefix(a, "--fail-on-epss=")); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--fail-on-incomplete":
			opts.FailOnIncomplete = true

		// D36. The valued form narrows the gate to what the caller can act on.
		// "any" is spelled out as well as being the default, so a pipeline can
		// say which it means rather than relying on the bare form continuing to
		// mean the broad one.
		case strings.HasPrefix(a, "--fail-on-incomplete="):
			switch v := strings.TrimPrefix(a, "--fail-on-incomplete="); v {
			case "any":
				opts.FailOnIncomplete = true
			case "target":
				opts.FailOnIncompleteTarget = true
			default:
				return "", scancmd.Options{}, fmt.Errorf(
					"--fail-on-incomplete: unknown scope %q (want any or target)", v)
			}

		case a == "--output":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--output requires a value")
			}
			if err := setOutput(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--output="):
			if err := setOutput(&opts, strings.TrimPrefix(a, "--output=")); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--config":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--config requires a value")
			}
			if err := setConfig(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--config="):
			if err := setConfig(&opts, strings.TrimPrefix(a, "--config=")); err != nil {
				return "", scancmd.Options{}, err
			}

		// D104. Repeatable — grype's own flag name and shape (D18) — so
		// --vex a.json --vex b.json applies both documents, in the order
		// given, one after another (applyVEX's own doc comment).
		case a == "--vex":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--vex requires a value")
			}
			opts.VEXFiles = append(opts.VEXFiles, args[i])

		case strings.HasPrefix(a, "--vex="):
			opts.VEXFiles = append(opts.VEXFiles, strings.TrimPrefix(a, "--vex="))

		// D120. Both spellings, and once only: two sidecar paths are two
		// answers to one question, and writing only the last would leave the
		// first one's reader with no record and no error.
		case a == "--provenance":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--provenance requires a value")
			}
			if err := setProvenance(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--provenance="):
			if err := setProvenance(&opts, strings.TrimPrefix(a, "--provenance=")); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--explain":
			i++
			if valueMissing(args, i) {
				return "", scancmd.Options{}, fmt.Errorf("--explain requires a value")
			}
			if err := setExplain(&opts, args[i]); err != nil {
				return "", scancmd.Options{}, err
			}

		case strings.HasPrefix(a, "--explain="):
			if err := setExplain(&opts, strings.TrimPrefix(a, "--explain=")); err != nil {
				return "", scancmd.Options{}, err
			}

		case a == "--help" || a == "-h":
			// A request for the help text, wherever it sits among the
			// arguments, is not a scan that failed to parse: run prints the
			// usage to stdout and exits 0, as `assay help` does. Until QA
			// 2026-11-04 this fell through to "unknown flag" below -- exit 2,
			// nothing on stdout -- on the one command a first-time user asks
			// for help on.
			return "", scancmd.Options{}, errHelp

		case strings.HasPrefix(a, "-"):
			return "", scancmd.Options{}, fmt.Errorf("unknown flag %q", source.ShownReference(a))

		default:
			if target != "" {
				return "", scancmd.Options{}, fmt.Errorf(
					"unexpected argument %q: scan takes exactly one target (already have %q)",
					source.ShownReference(a), source.ShownReference(target))
			}
			target = a
		}
	}

	// The two renderers are mutually exclusive, not last-one-wins, and that
	// holds for EITHER value of --output: an explicit `--output table
	// --explain X` is just as much a request for two renderers at once as
	// `--output json --explain X` is, and letting --explain silently win
	// over an explicitly requested table would be the same "flag parsed,
	// then ignored" shape --fail-on's repeat-rejection already guards
	// against, one level over. Checking only for "json" here previously let
	// `--output table --explain X` through silently — scancmd.Run's dispatch
	// says "Three renderers, exactly one chosen", and the parser is the only
	// place that can make that true rather than merely asserted.
	if opts.Explain != "" && opts.Output != "" {
		return "", scancmd.Options{}, fmt.Errorf(
			"--explain cannot be combined with --output %s: pick one renderer", opts.Output)
	}
	// --provenance writes its file. Named the same as the target it would
	// overwrite the document being scanned -- `--provenance sbom.json` with
	// the target forgotten, or typed twice (QA 2026-11-20).
	if opts.ProvenanceFile != "" && target != "" && filepath.Clean(opts.ProvenanceFile) == filepath.Clean(target) {
		return "", scancmd.Options{}, fmt.Errorf(
			"--provenance %s names the scan target itself: the sidecar would overwrite it", opts.ProvenanceFile)
	}
	return target, opts, nil
}

// valueMissing reports whether the flag before args[i] has no value there:
// the arguments ended, or the next one is another flag.
//
// Every valued flag took args[i] whatever it was. For most a swallowed flag
// then failed downstream -- "--fail-on-incomplete" is not a file, a band or
// a duration -- but --provenance accepts any path, so
// `--provenance $OUT --fail-on-incomplete` with OUT empty wrote a sidecar
// named "--fail-on-incomplete" and ran without the gate: exit 0 where the
// caller asked for 2 (QA 2026-11-20). `db update --from` already refuses
// this shape. A value that really begins with "--" is given as
// --flag=value, which is not refused.
func valueMissing(args []string, i int) bool {
	return i >= len(args) || strings.HasPrefix(args[i], "--")
}

// parseMaxAge reads an age gate's value (--db-max-age, D59; --db-max-rating-age,
// D113). A duration, not a day count: CI cadences are not all daily, and Go's
// own parser already spells 36h and the 7-day 168h without this inventing a
// unit.
func parseMaxAge(flag, v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a duration (try 24h, 168h): %w", flag, v, err)
	}
	// Zero disables the check, so accepting it from the command line would
	// make --db-max-age=0 look like a strict setting and be the opposite. A
	// negative one is nonsense the same way.
	if d <= 0 {
		return 0, fmt.Errorf("%s: %q must be positive; omit the flag to scan without the check", flag, v)
	}
	return d, nil
}

// setOnce stores a duration flag, refusing a second one: the later value used
// to win silently, which loosens a gate the first one set, the shape
// --fail-on refuses (QA 2026-11-20). Every duration flag refuses zero, so
// non-zero means already given.
func setOnce(dst *time.Duration, d time.Duration, flag string) error {
	if *dst != 0 {
		return fmt.Errorf("%s given more than once (%s, then %s)", flag, *dst, d)
	}
	*dst = d
	return nil
}

// setTimeout validates a --timeout value and stores it on opts.Timeout, in
// --db-max-age's idiom and wording: Go's own duration syntax, and a refusal
// that names what to type instead.
func setTimeout(opts *scancmd.Options, v string) error {
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("--timeout: %q is not a duration (try 10m, 1h): %w", v, err)
	}
	// A zero or negative deadline has expired before the scan begins, so
	// accepting one would make the flag look like a strict setting and behave
	// as a scan that can never succeed.
	if d <= 0 {
		return fmt.Errorf("--timeout: %q must be positive; omit the flag to scan without a time limit", v)
	}
	return setOnce(&opts.Timeout, d, "--timeout")
}

// setPlatform validates a --platform value and stores it on opts.Platform
// (D119). Validated here, so a malformed value is exit 2 before any target is
// touched, and once only: a second --platform is two answers to one question,
// and letting the last one win would scan a platform the first one did not
// ask for. Whether the target is an image is Run's to judge — only it
// classifies the target.
func setPlatform(opts *scancmd.Options, v string) error {
	if opts.Platform != "" {
		return fmt.Errorf("--platform given more than once (%q, then %q): a scan reads one platform", opts.Platform, v)
	}
	if _, err := source.ParsePlatform(v); err != nil {
		return err
	}
	opts.Platform = v
	return nil
}

// setConfig stores --config's value on opts.IgnoreFile, refusing an empty
// one. An empty value is what scancmd reads as "discover .assay.yaml in the
// working directory" — the default — so `--config=` used to be a silent
// no-op, and there was no spelling that turned discovery OFF (QA 2026-11-02
// P3 #23). `none` is that spelling; the refusal names it so the person who
// typed `--config=` meaning "no config" is told the word.
func setConfig(opts *scancmd.Options, v string) error {
	if v == "" {
		return fmt.Errorf("--config requires a non-empty path (pass `--config none` to apply no ignore file)")
	}
	if opts.IgnoreFile != "" {
		return fmt.Errorf("--config given more than once (%q, then %q)", opts.IgnoreFile, v)
	}
	opts.IgnoreFile = v
	return nil
}

// setProvenance stores --provenance's path on opts (D120), refusing an empty
// path and a second --provenance.
func setProvenance(opts *scancmd.Options, v string) error {
	if opts.ProvenanceFile != "" {
		return fmt.Errorf("--provenance given more than once (%q, then %q): a scan writes one record", opts.ProvenanceFile, v)
	}
	if v == "" {
		return fmt.Errorf("--provenance requires a non-empty path")
	}
	opts.ProvenanceFile = v
	return nil
}

// setOutput validates value and stores it on opts.Output, the same
// once-only, both-spellings-shared shape as setFailOn: a repeat is rejected
// rather than silently switching renderers mid-flag-list, and an
// unsupported format names what IS accepted rather than leaving the flag
// silently inert.
func setOutput(opts *scancmd.Options, value string) error {
	if opts.Output != "" {
		return fmt.Errorf("--output given more than once (already %q)", opts.Output)
	}
	switch strings.ToLower(value) {
	case "table", "json", "sarif":
		opts.Output = strings.ToLower(value)
		return nil
	default:
		return fmt.Errorf("invalid output format %q: want one of table, json, sarif", value)
	}
}

// setExplain validates value and stores it on opts.Explain. A repeat is
// rejected for the same reason a repeated --fail-on is: a second
// `--explain` silently overriding the first would explain a different
// advisory than the one the user thought they asked for.
func setExplain(opts *scancmd.Options, value string) error {
	if opts.Explain != "" {
		return fmt.Errorf("--explain given more than once (already %q)", opts.Explain)
	}
	if value == "" {
		return fmt.Errorf("--explain requires a non-empty advisory id")
	}
	opts.Explain = value
	return nil
}

// setFailOn validates value and stores it on opts.FailOn, shared by both the
// "--fail-on value" and "--fail-on=value" spellings so the repeat-rejection
// and parsing logic exist in exactly one place rather than copy-pasted
// across both — two copies being "one more place for them to drift apart"
// is the same reasoning that removed the redundant len(args) < 2 guard
// above.
//
// A repeat is rejected rather than silently taking the last value:
// `--fail-on critical --fail-on low` quietly loosening the gate is the same
// "the user thought they set a threshold but did not" shape ParseBand's own
// error exists to prevent.
func setFailOn(opts *scancmd.Options, value string) error {
	if opts.FailOn != nil {
		return fmt.Errorf("--fail-on given more than once (already %q)", opts.FailOn.String())
	}
	b, err := severity.ParseBand(value)
	if err != nil {
		return err
	}
	opts.FailOn = &b
	return nil
}

// setFailOnEPSS validates value and stores it on opts.FailOnEPSS (D86),
// shared by "--fail-on-epss value" and "--fail-on-epss=value" on setFailOn's
// own reasoning: one parse site rather than two that could drift, and a
// repeat rejected rather than silently taking the last value.
//
// EPSS is a probability, so the valid range is 0..1 -- rejected here, at
// parse time, rather than left for a threshold that can never trip (a typo'd
// "50" instead of "0.5" would otherwise silently accept and then never fire,
// which is worse than refusing it outright).
func setFailOnEPSS(opts *scancmd.Options, value string) error {
	if opts.FailOnEPSS != nil {
		return fmt.Errorf("--fail-on-epss given more than once (already %v)", *opts.FailOnEPSS)
	}
	v, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return fmt.Errorf("--fail-on-epss: %q is not a number: %w", value, err)
	}
	// ParseFloat accepts "NaN" and the infinities. NaN compares false
	// against everything, so `v < 0 || v > 1` let it through and the gate's
	// `score >= threshold` never fired -- the finding printed, exit 0, and
	// the flag the user typed silently off (2026-10-22 external review, #6).
	// Written as "inside the range" rather than "outside it" so the check
	// cannot be satisfied by a value that refuses to order.
	if math.IsNaN(v) || !(v >= 0 && v <= 1) {
		return fmt.Errorf("--fail-on-epss: %q must be a number between 0 and 1 (EPSS is a probability)", value)
	}
	opts.FailOnEPSS = &v
	return nil
}
