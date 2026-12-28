# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`assay` is a vulnerability scanner (Go, module `github.com/kun9497/assay`) that covers the
whole path in one tool: build the package inventory from an image/binary/directory, build
the vulnerability database, and match the two. In the anchore ecosystem those are three
separate projects (`syft`, `vunnel` + `grype-db`, `grype`). KISA/KNVD advisory data is a
first-class provider — that is the main reason this exists rather than using grype.

Slices ①–⑬ are built, and the D-numbered work is ongoing — the roadmap spec, not this
sentence, holds the current highest D entry. `assay db build` builds a
database from OSV (Go, npm, PyPI, crates.io, Maven, RubyGems, NuGet, Packagist, Alpine,
Debian, Ubuntu, Rocky, Alma) with NVD ratings (D27, opt-in via `NVD_ENABLE`, windowed on
both ends since D65) and KISA's Korean prose as enrichment (⑤, on by default since D37,
local only because `db push` strips it, D29); `assay db update` pulls the published OCI
artifact (D28) rather than rebuilding. More providers are on by default and carried by
the artifact: Red Hat CSAF VEX (D47–D52 — fix states with reasons, `--fail-on-unfixable`
and `=wont-fix`; since QA 2026-11-06 an ELS platform's no-fix statements resolve to the major
and its fixed builds are counted, not keyed, because Red Hat's corpus regeneration moved every
RHEL 4–7 whole-product id to `rhel_els:N`), Amazon ALAS core plus AL2 extras (D73, D78), Oracle ELSA OVAL (D74,
Ksplice/FIPS lineage-filtered since D79; since D144 a non-kernel package two ELSAs fix for one
CVE is held to its own train's lowest fix rather than dropped), Fedora Bodhi (D75), Photon's flat-JSON CVE metadata (D96), Arch's AVG tracker (D97, with
its own pacman comparer and cataloger), SUSE CSAF VEX (D77, whose
no-fix entries are 99.96% reason-unstated — the inverse of Red Hat; its delta pass reads
the year-prefixed layout SUSE moved to on 2026-10-15, D122, and since D129 runs before the
archive walk in both CSAF providers so a corrected document leaves no stale record; its
SLE→Leap mirror, D108,
yields to Leap's own `known_not_affected` since D125 and lends a no-fix Leap entry its SLE
twin's fix since D128; a bare status id is named by its product_id since D126, because
SUSE's own purl for `libwmf-0_2-7` says `libwmf`, and a recommended build whose purl carries
no version is split from its product_id since D131 — 16,736 kernel-coco builds had sat
unfixed under NEVR-shaped names, and a split build's range never crosses to Leap; since D159 a
bare id whose document lists no build of the package is named by its product_id rather than
dropped; since D149 an
SP-LTSS fix replaces its mainline twin's no-fix entry on the SLE key instead of being shadowed
by it, while Leap keys still see the no-fix), and Azure
Linux/CBL-Mariner OVAL (D106 — moved off OSV.dev after its imported snapshot proved
frozen since 2026-03; the 2026-08-28 audit's 140 missing findings all recovered). `assay scan` reads
SBOMs, container images (distroless via `status.d`, D54), Go binaries and directories
(thirteen lockfile formats — pnpm and yarn berry read since D103 — plus jars; D61–D63,
D68–D70), and returns a
verdict CI can gate on; SARIF is an output format (D55). A finding carries every source's
rating and the gate takes the highest (D25); incompleteness carries a cause and
`--fail-on-incomplete=target` gates only on what the caller can fix (D36). Images scan end
to end for Alpine, Debian, Ubuntu mainline (D53), RHEL, Rocky (D71), AlmaLinux (D72),
Amazon Linux 2/2023 (D73), Oracle Linux 5–10 (D74), Fedora (D75), SLES/openSUSE Leap
(D77), Wolfi/Chainguard (D88), MinimOS and Echo (D92), Azure Linux/CBL-Mariner (D94), Alpaquita/BellSoft (D95, which
added the apk `p:` provides bridge), Photon OS 3/4/5 (D96), Arch Linux (D97, the
release-less `Arch:rolling` key), Red Hat's Hummingbird (D98, carved out of the CSAF
feed already fetched; since QA 2026-11-02 both CSAF readers carry a purl's `epoch=`
qualifier into the fixed version through `pkgmeta.EVROf` -- nginx and tomcat had been judged
clean against an epoch-less fix), and CleanStart (D101, identified by an apk marker package because it
ships no os-release) —
across three rpmdb backends: BerkeleyDB, SQLite and ndb (D44, D76). Bitnami app layers
catalog from their /opt/bitnami SPDX markers alongside the base distro (D99, dual
inventory). A weekly digest-pinned
scanner differential gates regressions in CI (D93: 30 targets vs grype, two of them the
first end-of-support ones, D114; D105 added trivy on the 22 targets trivy supports — the
tool is `cmd/scandiff`, floors in `.github/scanner-diff-targets.json`; since D161 the same
weekly run also measures precision and recall against committed ground truth — `cmd/truthset`,
labels in `testdata/groundtruth/labels.json` with their upstream statement, Wilson intervals
per family, a label that stops holding turns the run red for a human to re-adjudicate). Since D114 the
nightly publish runs the same tool with `-regressions-only` against the candidate before
`db push`, so a regression floor is held before anything reaches the tag. Since D117 a per-type
ceiling (`maxGrypeOnlyApp`) bounds the grype-only tuples on application package types —
the in-image language packages an image scan does not read (D70) — so that gap shows up in
the weekly run instead of being judged `ok`. Since D145 the gate also holds
`incompleteChecks` and `targetIncomplete` (`maxIncompleteChecks` / `maxTargetIncomplete`,
omitted = 0), and az2023/wolfi carry real floors, cut where a floor tracks grype's or
trivy's own feed (wolfi's trivy collapsed 33 to 1 for a night). Since D146 a per-target
`maxAssayOnlyFixed` ceiling bounds the assay-only tuples that carry a fix -- the
false-positive candidates -- leaving out the no-fix states grype never reports. Since D147
`db status --output json` writes the status as one versioned document, and every `db`
subcommand refuses an argument it does not take. Since D118 a registry image scan reads
credentials — `ASSAY_REGISTRY_AUTH_*` first, then the docker login, then podman's — and
never prints one; before it, the scan path was anonymous-only. Since D119 `--platform` picks an
image's platform with containerd's normalisation and compatibility order on every image path,
and the report records the platform and digest that were scanned. Since D120 the report carries a
deterministic `provenance` object (tool, database artifact, target content, gates, waivers) and
`--provenance` writes a sidecar with run time and exit code on every exit path (the pulled
artifact's own record lives inside the database since D127, not beside it); since D121 an
image's OS packages carry syft-spelled purls so VEX reaches them, and a VEX statement that names
an image applies only to that image — since D124 even when its image reference does not parse.
Since D123 every image layer is read to EOF and held to its
config's diff id (the config to the manifest) before its files count — `oci-dir:` and
`docker-archive:` had been verified by nothing. Since D130 a hardlink resolves to the inode of
the layer that made it, not to the newest file of that name (a symlink still does). The
2026-10-22 external review's six defects are closed as D132–D136 plus a NaN fix: an npm alias
is cataloged under its registry identity (D132); Ubuntu lineage and RPM module-build skips
apply only to their own ecosystems (D133); a binary that shares its source's name is still
judged on the source version (D134); both CSAF providers download the archive before consulting
the delta and keep an archive copy newer than the delta's (D135); a CVE NVD returns without a
score withdraws its seeded rating and `db push` tolerates exactly that drop (D136 — the one
`NVD_SINCE_DAYS=120` reconciliation build ran 2026-10-27 and withdrew 90 stale ratings); and
`--fail-on-epss=NaN` is refused at parse. Since D137 the published artifact is signed
(cosign, key-based, by digest after every `db push`) and `db update` / `db build --seed`
verify the signature against keys embedded in the binary (`internal/dbcmd/trust`) before
writing anything — unsigned is refused with the `.sig` tag a mirror must copy,
`--allow-unsigned` installs and records it, a wrong signature is refused regardless; release
checksums are signed and `install.sh` verifies them with `openssl` (`install.ps1`, D148, with
.NET on Windows PowerShell 5.1 and 7 -- ASCII only, because 5.1 reads a BOM-less script in the
system code page). Since D138 every ops
workflow keeps one pinned issue open while it fails (`scripts/ops-alert.sh`) and the nightly
publishes `status.json` to the `status` branch (`cmd/dbstatus`); since D139 a scan warns when its
database was built over seven days ago (and, under `--fail-on-eol`, when its end-of-life data is
that old); since D140 a layer download cut mid-stream is retried; since D141 every image scan says on
stderr and in SARIF (`assay/inventory-scope`) which application packages inside the image were
read and which were not — since D160 the probes read npm packages under the global
`node_modules` roots and Go binaries directly in the standard bin directories (one extra layer
pass; `inventoryScope.applicationPackages` is `partial`, schema 18; `npm` and `go-module` are
inventoried types in the differential; since D162 each probed location names the OS package
whose file list owns it, `locations[].ownedBy`, schema 19 — rpm header tags, apk `F:`/`R:`,
dpkg `info/*.list`, pacman `files`; since D178 Python distributions in the standard site
directories are read too, less the ones an OS package owns; since D180 the image scan reads npm
packages under any `node_modules`, a `package.json` outside `node_modules` that names a name and
a version, and Python metadata in or beneath any `python3*/site-packages`, wherever they are --
one probe pass over the whole image (`source.FilesProbedAnywhere`), hardlinked manifests read,
symlinks followed only under the three npm roots, OS-owned manifests outside the roots left to the
OS inventory, schema 29; in its second stage Go binaries anywhere, their build info read from the
layer stream by `gobinary.ReadStream` so no file is held and the per-file limit does not hide a
large binary); Java archives were what was left of D180's stage 2 until D193 read them. Since
D181 a Go record the Go vulnerability database limits to a platform (`imports[].goos`/`goarch`,
kept on `Affected.GoPlatforms`) is held against the `GOOS`/`GOARCH` a binary's build info states
(`Package.GoOS`/`GoArch`); a match on another platform is returned in `Result.NotApplicable`
(`notApplicable[]`, schema 30, never gating, shown by every renderer), an unknown platform
applies as before, and a GHSA twin that states no platform still reports. Since D183 an image
with no OS package database is scanned when anything else was read (`osPackages` `none`, or
`not-read` plus an `unread[]` entry when it names a distribution assay keys; nothing read at
all is still exit 2), and a Go binary no OS package owns whose main module has no version is a
counted skip listed under the Go record's `unversioned` (schema 31) -- reading that version
from linker flags, as Trivy does, is not built. Since the 2026-12-10 comparison with Trivy and
Grype: a USN is narrowed to the CVEs Canonical states for the scanned release
(`Affected.NoticeCVEs`, D172 revised) so it folds and is not rated by another release's CVE; a
Chainguard or Wolfi record is held to its purl's architecture (D184; `amd64`/`arm64` are read
as `x86_64`/`aarch64`); and a finding carries `AdvisedFix`, the fix that clears every record
grouped into it, when that is higher than the displayed record's (D185, schema 32). Since D186
a registry image's layer is downloaded once per scan and held, compressed, in an unnamed
temporary file between passes (`internal/source/spool.go`; `Image.Close` releases it). Since D187 the image scan also
reads installed Ruby gems (generated gemspecs in `specifications`), Composer packages
(`composer/installed.json`) and NuGet packages (`*.deps.json`, runtime assets and the runtime
pack), leaving OS-owned gem and Composer records to the OS inventory; crates.io is a
`not-read` row (schema 33). Since D188 `db build` reads Debian's security tracker
(`DEBIAN_TRACKER_ENABLE`, on by default) and a range it calls undetermined is stored as
`FixStateUndetermined`: reported, counted in `summary.undetermined`, and passed over by
`--fail-on <band>` alone (schema 34). Since D189 the Red Hat provider stores the vendor's
severity word beside a CVSS vector and the SUSE provider reads SUSE's (`VENDOR_WORD`, only the
vendor's own four words; Red Hat's per product), so that vendor's rating is the higher of
the two. Since D190 `db build` reads Alpine's secdb (`ALPINE_SECDB_ENABLE`, on by default)
and adds, under `ALPINE-SECDB-<CVE>` ids, the fixes OSV's Alpine archive has no record for.
Since D191 an image scan lists the Node.js, PHP and Python executables no OS package owns
(`inventoryScope.unpackagedRuntimes[]`, schema 35; `internal/scancmd/runtimes.go`): named,
not matched. Since D192 `advisory.Severity` keeps the `Source` a record gives an entry
(Ubuntu's `NVD`/`CNA`/`SELF`), a matched record's rating carries `Assessments` and `Word`
(`ratings[].vendorWord`, schema 36), and an NVD rating with no scorer says so; display only,
the gate is still the highest across sources (D25). Since D193 the image scan reads the Maven
packages in Java archives from the layer stream (`jar.ReadStream`: forward over the local
headers, held to the central directory, nested archives by `Parse`'s rules); an archive with
no `pom.properties` is counted not evaluated, one that cannot be read forward is listed
unread (schema 37). Since D194 `--list-all-pkgs` adds `packages[]`, the inventory handed to
the matcher, to the JSON report (opt-in, JSON only, schema 38). Since D195 the
architecture gate (QA L4, D184) takes a system's CPU only from words that name one
(`cpuArch`) and only from packages under the same ecosystem key: an `arch=all` component
of another distribution had dropped every scoped Oracle, Chainguard or Wolfi record; the
system is the ecosystem key AND `Package.System`, the operating-system component a CycloneDX
package is listed under, since two Oracle 9 nodes in one SBOM had shared a CPU. Since D198
`pkgmeta.ResolveDistroPURL` refuses a key whose advisories are written for another package
format than the purl's (`heldToItsFormat`, the format read from `version.For`): a deb under
an Alpine declaration is `OSConflict`, not evaluated, where it had been keyed Alpine and
counted clean. Since
the same review a file named as a Java archive is read by its first bytes (an ELF with an
execute bit is the Go reader's, and listed unread when it is no Go binary; anything else is
the Java reader's: mode 0755 in a bin directory had hidden a real jar), a hardlink under an npm root goes to the reader of its kind (`npmRootRulesLink`), and
since D196 `unidentifiedArchives[]` names each archive, nested archive or `pom.properties`
the scan counted and could not name, with one of six reasons (schema 39). Since D197 the
advised fix is the lowest version the matcher's own range test clears against every entry
of every record sharing an identifier with the finding (`settleAdvice`, `fixCheck`), and a
finding whose shown fix no such version backs carries `FixUnverified` (`fixUnverified`,
schema 40); a notice's rows merge order-free (`coalesceAffected`); a Go finding whose advice
is kept to its own release line while the record still holds that version is marked the same
way. Since the second Codex review (2026-12-14): a directory or jar scan reads each manifest
once, packages, counts, names and hash from one handle, and a jar that changes while read is
unread (D196 revised, `jar.ReadOpen`); `db build` refuses a malformed Alpine secdb entry and
records the packages each secdb file names, and `db push` refuses a candidate that lost such
a file or more than 5% of its EPSS or KEV ratings (D190 revised, `store.CountFell`, push
only: the operator's override is the remedy for a real upstream change); a Photon, Amazon or
Azure Linux document that names another release than its URL's fails the build (D199); a
lockfile holding none of its format's containers is unread, a `deps.json` library of no
known type or a Composer entry naming nothing is counted, and an OS record with no version
is one skip named on stderr (D200); `--explain` states the fix state, the EOL line, each
location and the architecture, a suppressed SARIF result says it is suppressed, and
`unidentifiedArchives[].entryPath` gives an entry one element per nesting level (D201,
schema 41). Since the Codex review of 3d4d7321 (2026-12-15): an SBOM rpm's source epoch is
resolved inside its own system (D153's pass, scoped by D195's system), a source listed at two
epochs is not chosen by order, and a listing under one declared system is not folded into
another's (D195); a null, blank or padded secdb name, version key or identifier fails
`db build`, and Photon and Amazon fields are trimmed before their release check (D190, D199); a
TOML lockfile line that is no assignment, an empty `poetry.lock` without `[metadata]`, a null
Pipfile.lock category or packages.lock.json framework, a version 3 NuGet lock and an unplaced
deps.json target are unread or counted, and a blank or padded name or version is judged by its
format's rule (D200); a package in a nested archive carries `locations[].entryPath` (D201,
schema 42). Since 2026-12-16 `store.Lookup` decodes only the affected entries of the key it
was asked for (`decodeForKey`, D67 revised): decoded whole, one Ubuntu kernel package cost a
scan 4.5 GiB; the record is still stored whole and `Advisory(id)` returns it whole; and of two
rpm databases in an image the first that holds a package is read (`findRPMDB`, D170 revised:
Docker Hub's `oraclelinux:9` ships an empty one where the relocated directory is), and one
not read is listed in `unread[]` when it holds packages or does not read (`rpmDBNotRead`; an
empty one and the same bytes under the `var/lib/rpm` link are not). Since D202
a CycloneDX distro package whose own `distro` qualifier names a covered key of another
distribution than the operating-system declaration is `OSConflict` (not evaluated, cause
target), after D198's format check, unless `pkgmeta.vendorCompatible` lists the pair: Red Hat
over Rocky and AlmaLinux, Chainguard over Wolfi, Alpaquita over BellSoft Hardened Containers,
SLES and openSUSE Leap each over the other. Oracle Linux is NOT listed (a real Oracle Linux 9
set lost 10.5% of its findings under Red Hat's advisories: `-10.0.1.el9_8` sorts above
`-10.el9_9.2`); no qualifier, no release, an unkeyed distribution, another release of one
family, the namespace alone and SPDX keep D83's key. Since D190's revision of 2026-12-16 each
secdb file also records the packages in it that name a CVE fix (`secdb_fix_bearing`,
annotation `dev.assay.secdb-fix-bearing`), and `db push` refuses a candidate whose count for
a file fell beyond `store.CountFell`, comparing nothing against an artifact published before
the record. Since D166's revision of 2026-12-21 a CycloneDX operating-system component whose
name is no known distribution and that carries no `syft:distro:id` declares nothing even with
a version (cdxgen's `os-image` kernel component had switched every package's `distro`
qualifier off), `distro=redhat-N` is read as RHEL, an epoch written in both a purl's version
and its qualifier is one epoch, and cdxgen's `cdx:deb:source` / `cdx:rpm:sourceRpm` properties
give the source; cdxgen up to 13.4.0 is not read. Since the fourth review
(2026-12-24): a waiver naming a notice a finding only relates to does not waive it, and a VEX
statement is held to its image through an `@id` beside a package purl, through `variant` and
through `hashes` (D172 and D121 revised, `Finding.RelatedNotice`); Bitnami's Java components
compare with every trailing number taken off, and Java 8 is read in both numberings (D99
revised); GitHub's bound on a range with no patched version is stored as a `limit` (D13
revised, `boundKnownAffected`); a Chainguard or Wolfi record written for one architecture
alone is read for the other when it states an end (D184 revised); `DOCKER_AUTH_CONFIG` is the
second link of the credential chain and a scan quotes no credential it resolved (D118 revised,
schema 43); the image scan reads the plain `pom.properties` of an unpacked Java application
(D193 revised, schema 44); and `db build` repairs Rocky, Fedora and Arch fixes that lost their
epoch (D71, D75 and D97 revised), opens an Oracle KVM-stack fix and a Photon multi-fix key at
their own build line (D144 and D96 revised), and gives the mainline Ubuntu key an entry for a
CVE Canonical records only for Ubuntu Pro (D53 revised). Since 2026-12-28 a seeded
`db build` under `PHOTON_HOLD_MISSING=1` (on in the nightly) carries Photon's keys from the
seed, frozen, when every feed file is not found on every request, where anything else still
aborts (D110
revised; Broadcom removed the folder on 2026-12-23).
Since the cross-check of 2026-12-28: `poetry.lock`, `uv.lock` and `Cargo.lock` are parsed as
TOML in full by an in-tree parser, and a name its ecosystem cannot hold, a source nobody can
place or a lost npm requirement is counted (D200); the fields that name an OS package's
source are weighed together and a contradiction is not evaluated (D83, D84, D143, D166), and
an rpm that is not judged lends no epoch (D153); what cannot be read of a VEX statement
never helps a waiver, every stated hash is held, and a document's newest revision is chosen
from all of them (D104, D121); a waiver naming one of two records one database gave a
finding waives that record alone, and `findings[].waived[].cve` can hold its id (D171,
schema 45), and an ignore condition written with no value is refused (D102); `--provenance`
replaces nothing in a scanned directory but an earlier record (D120); `db update`, `db build --seed`,
`db push` and `cmd/dbstatus` share the scan's credential chain, and no signed address,
helper output or typed login is printed (D118); a `pom.properties` is held to 1 MiB and a
scan to 64 MiB of them (D193, `unidentifiedArchives[].detail`, D196); two rpm databases are
one only when their logs are equal too (D170); `db build` settles Fedora's and Arch's
missing epochs against Koji and the Arch Linux Archive (`FEDORA_KOJI_ENABLE`,
`ARCH_ARCHIVE_ENABLE`, on by default, never failing the build; D75, D97); `undetermined`
also stands for Red Hat's `under_investigation`, Photon sub-release builds and Oracle epochs
no advisory names (D188, D96, D144), and a binary up to v0.21.2 counts those rows under
`--fail-on`; a Pro-only Ubuntu fix with no ESM marker reports exactly the builds Canonical
lists, and the table folds Ubuntu findings with no fix (D53); a withdrawn architecture
record is kept as evidence, not as an advisory (D184); `db push` refuses a candidate that
lost over 5% of one Alpine release's secdb rows (D190); and what a hold carries is counted
after the carry, named in the artifact and in `status.json` (schema 2), and followed by an
issue a successful publish does not close (D110, `scripts/held-alert.sh`).
What each of these leaves is under Known hazards in `docs/deferred-decisions.md`. Findings
can be waived through a
`.assay.yaml` ignore file (D102 — reason mandatory, expiry optional) or a producer's
OpenVEX document (`--vex`, repeatable, D104 — not_affected/fixed suppress, a reasonless
not_affected is skipped with a warning, latest statement wins); both apply after Match in
scancmd so the matcher stays pure, and every renderer shows each suppression with its
source rather than hiding it. Installed
Ubuntu ESM/FIPS and Oracle Ksplice/FIPS lineage packages are reported not evaluated rather
than judged against mainline data (D53, D79; all three Ubuntu FIPS spellings, `+FipsN`,
`.fips.N` and `<digit>fipsN`, none scoped to a release, since D142). Ubuntu findings carry Canonical's own fix
states since D85 — the CVE tracker is consulted at OSV conversion, for which `db build`
shells out to `git` (the project's first build-time tool dependency, gated by
`UBUNTU_TRACKER_ENABLE`; the scan path never needs it, D14). Module streams are matched via
RPMTAG_MODULARITYLABEL since D80 (Red Hat's CSAF streams; Oracle's arrive in D81,
Rocky/Alma's in D82). SBOMs reach the distro side since D83: rpm and deb purls key
through the same `Distro.Ecosystem()` the image path uses — in CycloneDX and, since D84,
SPDX 2.2/2.3 JSON, including Red Hat's own published SBOMs (repository_id/rpmmod
spellings; since D143 a binary rpm takes its source from a `GENERATES`/`GENERATED_FROM` edge to
an `arch=src` package when its purl names none and it shares the source's release or RHEL
dist tag, and since D152 the source's EVR from that purl, so a subpackage is judged on its
source's version under the source's name; since D153 an image's rpmdb does the same, the
SRPM's version-release with the main package's epoch, and no epoch on Azure Linux or Photon
keys; since QA 2026-11-02 an SBOM's `upstream` qualifier keeps its source version too — deb's
`@` half, rpm's SRPM version-release with D153's epoch pass run over the document — where both
readers had kept the name alone). Since D154 a range's close sorts before an open at the same version, and a window
that opens and closes at one version is judged on its own. Since D156 a rating with only a
CVSS v2 vector is banded from the v2 base score on NVD's v2 table, as a fallback only. Since D155 a gem's platform
(`1.13.8-x86_64-linux`) is not part of its version, in a Gemfile.lock or an SBOM purl. Since D157
an Ubuntu tracker that parses to nothing fails `db build`, and `db push` refuses a candidate in
which any Ubuntu release holds under 80% of its published fix states. Since D158
SARIF carries an `assay/not-evaluated` result per cataloger skip counter. Since D150 a signature payload that could not
be fetched is `ErrSignatureUnreadable`, not `ErrNoKeyVerifies`; since D151 `install.sh` reads
the signature through base64's stdin and its harness runs on macOS CI. Since D168 a CycloneDX package whose
OS evidence contradicts itself, names more than one release, or names a release no advisory
key covers is reported not evaluated
(`OSConflict`, `AmbiguousOS`, `UncoveredRelease` on `pkgmeta.Package`) rather than keyed, and
a contradicted Ubuntu codename voids codename-scoped VEX; local OCI-layout and Docker-archive
metadata is bounded at 100 MiB before it is parsed (D112 revised 2026-11-18). v0.18.5 shipped
without Windows binaries after AhnLab V3 quarantined a candidate; v0.18.6 ships them again
(`docs/deferred-decisions.md`, Known hazards). Since D169 `db update` refuses an artifact built
before the installed database (`--allow-older` or a digest lifts it); since D170 an image's
inventory is the database of its own package format, and a second one is reported not read; since
D171 a waiver naming one CVE of an errata waives that CVE only (`findings[].waived`, schema 23);
since D172 a USN, DSA or DLA whose every CVE is reported is folded into those findings
(`findings[].notices`, schema 24); since D173 `db verify` and `scan --verify-db` compare the whole
database with the digests its build recorded; since D174 an AL2 build is judged by the repository
that publishes its version line (a livepatch split across core and its topic is one line); since
D175 a build naming a RHEL minor (`.el10_2`) is judged by that minor's fix alone, and the Red Hat
provider keeps a support channel's second fix of a mainline minor; since D176 a Hummingbird fix
stated without an epoch is read at the installed build's; since D177 the weekly differential prints
`maxFindings` and `trivy.maxFindings` as information and judges only the disagreement ceilings; since D179 a target with
Alpine packages states that its assessment is the fixes Alpine has published (`assessmentScope[]`, schema 28, a stderr note,
SARIF `assay/assessment-scope`), which changes no counter and no exit code, and tracker candidates are deferred. v0.21.2 is the latest release
(2026-12-09). Not built: pep440 leniency (see
`docs/DESIGN.md` and `docs/deferred-decisions.md`).

**Check what exists before assuming — this paragraph has been wrong six times.** It claimed
`scan` was unimplemented after slice 1 shipped it, claimed binaries and directories were
unread after slice 3 shipped both, claimed the KISA provider was on hold and NVD uningested
for a day after both merged, and claimed non-Alpine distros, `requirements.txt` and
npm/PyPI directory scanning were unbuilt after all three shipped, and claimed distroless
`status.d` and SARIF were not built for nine days after D54 and D55 shipped both — found by
a documentation sweep, not by a reader — and claimed the ndb backend unbuilt and five RPM
distros not evaluated after D71–D79 had shipped every one of them, caught 2026-08-20 only
because the user asked for a freshness sweep. `docs/DESIGN.md`'s roadmap checkboxes are the more
reliable record because they are edited task by task; this paragraph is edited from memory.
(The roadmap lived in `README.md` until 2026-08-27, when the README became a lean landing
page and the design/roadmap content moved to `docs/DESIGN.md`.)

**Read these before proposing anything structural:**

- `docs/superpowers/specs/2026-07-29-assay-roadmap.md` — the reference design. Every
  decision is recorded as a numbered `D` entry with its reasoning. Cite the decision ID when
  discussing one.
- `docs/deferred-decisions.md` — **required before suggesting a feature.** The obvious
  gaps are either built already (Debian and RHEL support, VEX, the prebuilt artifact, age
  enforcement — each entry stays, marked resolved by its D decision) or deliberate
  deferrals with recorded reasoning, a revisit trigger, and groundwork already in place
  (application packages inside images, pep440 leniency). It also lists known hazards and
  the unverified assumptions the design rests on. Do not re-litigate an entry without new information; add to it when
  deferring something new.

## Commands

```bash
make build        # CGO_ENABLED=0, -trimpath, version/commit/date via -ldflags -> bin/assay
make test         # go test -race ./...
make lint         # go vet ./...
make fmt          # gofmt -l -w .
```

Run a single test: `go test -race -run TestRun_ExitCodes ./cmd/assay`

The Makefile shells out to `date` and `rm`, so on Windows either run it under Git Bash or
call the underlying `go` commands directly. CI (`.github/workflows/ci.yml`) runs
gofmt-check → vet → test -race → build on Go 1.26; a non-empty `gofmt -l .` fails the build.
Tests behind the `upstreamvectors` tag (comparer oracles, the Red Hat and SUSE live feeds)
run only there, each package named in its own step; `internal/ciguard` fails when a tagged
package has no step or a tagged run is narrowed by `-run`. An `other-os` leg runs vet, test and
build on windows-latest and macos-latest (no `-race`) and fails if the unreadable-directory
tests skip there instead of running.

**`make test` fails on a machine without a C toolchain**: `-race` requires cgo, and Go
defaults `CGO_ENABLED` to 0 when it finds no C compiler. Fall back to `go test ./...`
locally — CI still runs the race detector, so races are caught there.

`CGO_ENABLED=0` is also a real constraint on dependency choice — anything needing cgo
(notably `mattn/go-sqlite3`) is unavailable. It is part of why the store is bbolt (D4).

## Architecture constraints

Five interfaces carry the design; keep changes inside these boundaries.
`Source` → `Cataloger` → `Target{Distro, []Package}` → `Matcher` (using `Store` +
`Comparer`) → `Reporter`. `Provider` populates the `Store` out of band.

**The database is orthogonal to the scan** (D14). `Provider`s write it via `assay db
update`; a scan only reads. **A scan never fetches vulnerability data** — never
auto-download on a missing database; exit 2 with instructions instead.

Narrowed in slice 2b from "never a network call on the scan path", which
`assay scan alpine:3.19` cannot honour. Only the *target* may be fetched, and only when the
user names a remote one. A scan of an SBOM, a `docker-archive:` tarball, or an `oci-dir:`
layout still makes no network call at all — that is the air-gapped path, and it must stay
that way.

**Advisories are stored in OSV shape** (D1) — `affected[].ranges[]` with `introduced` /
`fixed` events. Every provider normalizes into that form rather than the store growing
per-source variants. Owning the schema is what makes the KISA provider possible at all.

**Store upstream records losslessly; derive at query time** (D13). Severity bands come from
stored CVSS vectors, not from values baked in at build time. Store fields that are not
needed yet — adding one later means rebuilding the database.

**Ecosystem keys include the distro release** (D6) — `Alpine:v3.19`, not `Alpine`, because
the fixed version differs per release. The distro itself lives on `Target`, not `Package`
(D7): an image is Alpine 3.19, its packages are not.

**`Package.Source` is load-bearing** (D8). Distro advisories are written against *source*
packages while installed packages are *binary* packages, so an advisory for source `openssl`
is unreachable by looking up `libssl1.1`. Dropping this produces false **negatives**, which
are silent. It applies to Alpine too — its OSV purls carry `?arch=source` — so it is needed
from slice 2. Populate at catalog time from dpkg's `Source:` or apk's `o:` field.

**Drop withdrawn advisories at ingestion** (D16), not at query time, so no code path can
forget the check. ~1% of records carry a `withdrawn` timestamp.

**`MAL-*` records are excluded** (D15) — a different finding class with no severity and no
fixed version. `Advisory.Kind` is stored anyway so enabling them later is a filter change,
not a schema change.

**Unknown severity is a band, not a default** (D17). Half of all advisories carry no
`severity` field. Never coerce absent severity to `low`; `unknown` sits outside the
`low < medium < high < critical` ordering rather than below it. Unknown findings are always
reported and always counted in the summary, do not trip `--fail-on <band>` on their own, and
are gated only by the explicit `--fail-on-unknown`. Severity vectors may be CVSS v3 or v4.

**A finding keeps every source's rating** (D25). Two databases routinely describe one
vulnerability and disagree: 8,893 of 19,715 measured CVE groups carry more than one record,
and 5,423 of those have one record rated where another is not. `Finding.Ratings` holds each
authoring database's own band, score and fixed version; `Finding.Severity` is the highest
across them and `Finding.Advisory` is the record that set it, so the report agrees with its
own verdict. **Never resolve a tie by arrival order** — that was the defect, not a harmless
coin flip. Findings group on *any* shared identifier, not the record's own ID, because a
KISA record and a GHSA one will share only a CVE.

**Flag names follow grype where semantics match** (D18) — it aids migration and makes the
differential testing scriptable. When a shared name gains different behaviour, add a row to
the divergence table in the roadmap. A silently divergent flag is worse than a differently
named one.

**Read both `aliases` and `upstream`** when joining on CVE ID (D3). OSV 1.7 puts the CVE
link in `upstream`; records exist with `upstream` and no `aliases`.

**Version comparison stays per-ecosystem** (D9). Debian epochs, RPM release ordering, semver
pre-release precedence, and Maven ordering genuinely disagree. Never collapse `Comparer`
implementations into a shared `compareVersions`. The signature is
`Compare(a, b string) (int, error)` — real-world version strings are sometimes malformed,
and treating an unparseable version as "not vulnerable" is a miss. Surface such packages as
skipped with a count.

**`Finding` carries `Evidence`** (D10). Explainability is goal #1; if the evidence is not in
the type it ends up in log lines and effectively does not exist.

**Freshness is measured from upstream data, not build time** (D12). `Provenance.DataAsOf`
records when the upstream data was current, separately from `Meta.BuiltAt`. A mirror serving
a stale snapshot fetched today must not report as fresh.

## CLI contract

Exit codes are contract, not implementation detail (`exitOK`/`exitFindings`/`exitError` in
`main.go`): `0` = clean, `1` = findings at or above `--fail-on`, `2` = could not run or the
result cannot be trusted.

**Precedence when more than one applies: `2` > `1` > `0`** (D11). An untrustworthy result
outranks the content of the result. This is fixed contract — changing it later breaks other
people's CI.

CI must never confuse "found nothing" with "was broken". Packages that cannot be evaluated
are reported as skipped with a count, never folded silently into a clean verdict — and that
obligation is on every renderer, not just the table: `--explain` shows one finding, so it
warns on stderr when the rest of the scan was incomplete, because otherwise it prints a
confident answer about a scan that did not finish.

`--fail-on <band>` reaches exit 1, `--fail-on-unknown` reaches exit 1, and
`--fail-on-incomplete` reaches exit 2 (D21). Unrated findings never trip `--fail-on` (D17).

**Stream discipline**: results to stdout, diagnostics to stderr, so
`assay scan ... --output json | jq` stays clean. `main_test.go` enforces both directions.
The table colors severity on a real terminal only (D107: TTY + `NO_COLOR` empty + Windows
VT actually enabled) — piped output is byte-identical, so the discipline survives colors.

**Every change to the JSON report bumps `schemaVersion`** — an added optional field
included, from schema 15 on (`docs/compatibility.md`, which tests hold to the constant).
A bump updates that page's table and gets a CHANGELOG entry saying whether it is additive
or breaking.

**`run(args, stdout, stderr) int` is the testable seam** — `main()` only translates its
return into `os.Exit`. New commands go in the `run` switch and take writers, never touching
`os.Stdout` or `os.Exit` directly.

## Testing

**Differential testing against grype is the primary correctness check.** Run the same SBOM
or image through both and compare. Exact agreement is not expected (the data sources
differ); a large divergence means the matcher is wrong.

`Store` is an interface, so test `Matcher` against an in-memory fake — no database needed.
**`Comparer` carries the highest test density**: table-driven, per ecosystem, covering deb
epochs, apk `-rN` suffixes, semver pre-release precedence, PEP 440 `.post` / `.dev`. That is
where false negatives originate.

## Documentation is bilingual

Every document ships as a pair: `X.md` (English) and `X.ko.md` (Korean). Currently
`README`, `docs/DESIGN`, `docs/deferred-decisions`, `docs/compatibility`, `CHANGELOG`,
`SECURITY`, `CONTRIBUTING`, and the roadmap spec.

**English is canonical.** Decisions are written there first; the Korean version follows.
When they disagree, English is correct and the Korean copy is stale.

**Update both in the same commit.** A translation that lags is worse than no translation —
it reads as authoritative while being wrong. If you change a decision in the roadmap, the
`.ko.md` change belongs in that same commit, not a follow-up.

Keep identifiers, flags, and file paths in English on both sides (`Package.Source`,
`--fail-on-unknown`, `/etc/os-release`). Translate the prose around them.

**Implementation plans under `docs/superpowers/plans/` are exempt — English only.** They
are working documents that change while being executed, so a translation would spend most
of its life stale, and they are mostly Go code blocks, which are never translated anyway.
Specs and user-facing documentation stay bilingual; plans do not.

**Delete a plan once its slice has merged.** The durable record is the roadmap's `D`
decisions and `docs/DESIGN.md`'s checkboxes, both of which are edited as the work lands; an
executed plan describes an intent that the review loop usually revised, so it survives as a
slightly wrong second account of the same slice. Ten of them were removed in one pass on
2026-08-06 for exactly that reason. Git history keeps them if a plan is ever wanted back.

## Delegating to subagents

Run the main loop on the work that needs full context; delegate work that is bounded,
independently verifiable, and parallel. The rule of thumb: **if the task's output is a
conclusion or an artifact you can check, delegate it. If it requires knowing why D1–D27 were
decided, keep it.**

**Delegate**

| Work | Why it fits | Model |
|---|---|---|
| Per-ecosystem version-comparison research — extract the ordering rules from a spec and produce a table-driven test case list | Bounded, one agent per ecosystem, fully parallel, output is checkable against the spec | Opus |
| Differential runs against grype — scan the same target with both, report divergences | Mechanical to run, and the output is a diff someone still has to judge | Sonnet |
| Data measurement against upstream dumps — record counts, size splits, field-presence surveys | Exactly the shape of the 2026-07-29 OSV measurement; produces numbers | Sonnet |
| Korean translation of a finished English document | Bounded, verifiable side by side | Sonnet |
| Codebase search across many files | Read-heavy, only the conclusion matters | Haiku or `Explore` |
| Bulk mechanical edits with a stated pattern | No judgement involved | Haiku |

**Do not delegate**

- **`Comparer` implementations.** Researching the rules parallelizes; writing the comparison
  does not. A subtle ordering bug is a **false negative** — silent, and the exact failure the
  per-ecosystem design exists to prevent (D9). Write these in the main loop and review the
  test table line by line.
- **`Matcher` and `Evidence`.** Explainability is goal #1, and the reasoning that makes a
  finding explainable is the thing being built.
- **Core types and interfaces.** They are cross-cutting; an agent seeing one slice will
  optimize for that slice.
- **Anything that would add or revise a `D` decision.** Those come from conversation with the
  user, not from an agent's judgement.

**Commit before an agent touches the working tree, always.** Delegated work that edits
files has to be able to undo itself, and an agent picks its own way to do that. On
2026-08-10 four agents were asked to mutation-test the D52 slice — change one line, watch
it go red, revert — with the implementation still uncommitted. One of them reverted with
`git stash`, which is a perfectly reasonable reading of the instruction and took **the entire
slice** with it: implementation, schema bump, both roadmaps, both READMEs. It was
recoverable only because `git stash list` still had it.

Two rules come out of it, and the first is the one that matters:

- **Commit first.** A committed baseline turns every revert an agent can invent — `stash`,
  `checkout --`, `restore`, `reset --hard` — from a data-loss event into a no-op. This costs
  one commit and removes the whole class. **This applies to the main loop mutating its own
  uncommitted code too, not just to agents.** When you apply a mutation to verify a test and
  revert it with `git checkout -- <file>`, that revert restores the file to `HEAD` — so any
  uncommitted implementation in that same file is destroyed, not just the mutation. It
  happened three times on 2026-08-27 during QA round 5, each caught and reapplied only
  because the loss was noticed immediately. Commit the implementation before running a single
  mutation against it, every time — the `checkout --` you will reach for to undo the mutation
  cannot tell your work from the mutation.
- **Never let several agents mutate shared implementation files at once.** Even with a
  baseline, agent A's revert lands on top of agent B's live mutation, so B's "caught" or
  "survived" is measuring a file it did not write. Mutation testing is a main-loop job for
  that reason, not only because judging a survivor needs the design context: the whole
  method depends on one writer at a time. Delegate the writing of tests, keep the mutating.

**Model assignment.** Match the model to the failure mode, not the task size. Use the
stronger model where a wrong answer is *quiet* — version-ordering rules, severity
normalization, anything that turns into a missed vulnerability. Use a cheaper model where a
wrong answer is *loud* — a failed build, a diff that obviously does not apply, a search that
returns nothing.

## Writing escape sequences into files

**Never type an escape sequence as a literal inside a script that generates a file.**
Assemble it instead — `chr(92) + "x00"`, `chr(92) + "u212a"` — and verify by scanning the
written file for the raw byte, not by trusting the tool's exit code.

A literal `\x00`, or a KELVIN SIGN typed as itself, in a heredoc, an editor buffer, or a tool argument loses a
backslash somewhere in transit and becomes **the byte it was meant to denote**. This has
happened three times on this branch: a KELVIN SIGN flattened to ASCII `K` (turning a test
that guarded Unicode case folding into one asserting a valid version was invalid), a raw NUL
in a Go map key (a hard `invalid NUL character` compile error), and a raw NUL inside the
comment that warned about the first two.

The failure is silent in prose and only sometimes loud in code, so grep for the codepoint
after writing:

```python
python -c "t=open('f','r',encoding='utf-8').read(); print(t.count(chr(0x212a)), t.count(chr(0)))"
```

Do not write the character literally in the checking script either — that is how the third
occurrence happened.

## Substring assertions that pass on the wrong column

**Never assert `strings.Contains(output, x)` when some other field in that output
already contains `x` as a substring.** Real identifiers nest: `ALPINE-CVE-2025-46394`
contains `CVE-2025-46394`, and an advisory ID of `CVE-2024-openssl` contains `openssl`.
The assertion then passes from the column you were not testing, and deleting the feature
entirely leaves the suite green.

This has happened twice on this branch — once checking that the report prints a source
package, once checking that it prints an identifier drawn from `upstream`. Both tests
looked correct, both were vacuous, and only mutation testing found them.

Pick fixture values that cannot collide (`ALPINE-2025-0001` with upstream
`CVE-2025-46394`), or assert the rendered pair (`libssl3 (openssl)`) rather than either
half. Then delete the code the test covers and confirm the suite goes red — a report test
that never fails is worse than no test, because it is counted as coverage.

## The helper is covered; nothing calls it

**The single most repeated defect on this project. Six times, all found by mutation and none
by review.** Write the caller's test FIRST, before the helper's, or this happens again.

The shape is always the same. A new function gets a thorough table-driven test — every
branch, every boundary, adversarial rows — and nothing asserts that the code which is
supposed to call it does. Delete the call site and the suite stays green, because every test
of the helper reaches it directly.

| Slice | The helper, well tested | What nothing held |
|---|---|---|
| D55 | the SARIF renderer's not-evaluated results | that `driver.rules` declared the rule they name |
| D53 | `ubuntuLineage` and the drop it drives | that `Ecosystems` still listed Ubuntu at all |
| D56 | `reportTimings` | that a FAILED build called it |
| D56 | the store-split rendering | that `Update` ever set `Stored` |
| D58 | `retryable` and `sleepOrDone` | that the retry loop ran more than once |
| D59 | `checkDBAge`, nine cases | that `Run` consulted it |

**Why review never catches it.** Each slice's tests look complete on their own, because they
are — of the helper. The missing assertion is in a different file, about a line that is one
call. Reading the helper's test file gives no signal at all.

**The rule.** When you add a function that something else must call, the FIRST test you write
drives the caller and asserts the observable effect. Then test the helper directly for the
branches the caller cannot reach. Written in that order the gap cannot open; written in the
other order it opens every time.

**And check it deliberately.** Before believing a slice is covered, delete each new call site
— not the function, the CALL — and run the suite. If it stays green, the feature is not
tested; only its implementation is.

One caveat learned the same way: the caller's test must assert something that DIFFERS when the
call is gone. D57's first attempt drove the caller and asserted every record landed, which was
true either way — a test that named the right thing and could not fail on it, which is the
section below.

## Guards that exist but are not held

**A guard is not covered by the test that mentions it.** The recurring defect in slice 3 was
not a missing test — it was a test that named the right thing and could not fail on it. Four
shapes, all found by mutation and none by reading:

- **A field declared, documented as the thing that prevents the defect, and never read.**
  `wantPkg` was populated in all three routing rows with a comment saying it stops a row
  passing on another row's output. Nothing referenced it. Discarding the cataloger's result
  entirely and fabricating an inventory left the whole repo green.
- **`continue` or `t.Skip` where the subject of the test lives.** `if !ok { continue }` in a
  loop asserting "everything this accepts is comparable" turns a *rejection* into a pass, and
  four inputs had no other coverage. A `t.Skip` at the top of a test skipped a second subtest
  that did not need the skipped-for tool at all — seven of eight mutations survived in that
  environment.
- **Asserting presence when order is the point.** The disclosure test checked that both the
  classification line and the error appeared. Making the disclosure a `defer` printed it
  *after* the error — the exact defect the test was added for — and stayed green.
- **A wrapper satisfying the assertion.** `Contains(err, "go.mod")` against
  `fmt.Errorf("read go.mod: %w", err)` passes on the hard-coded prefix, so an error that
  dropped both the filename and the cause was green. Same family as the substring rule above,
  but the colliding text is in the format string rather than a neighbouring column.

Before believing a test, ask what one-line change to the code it would **not** catch, then
make that change and watch it. If the suite stays green the test is documentation, not
coverage.

**A surviving mutation is not automatically a gap.** Several were true equivalents — a later
guard reaching the same answer, a level table entering only as a difference so a constant
shift cancels, two content sniffs that cannot both match one file. Verify which it is, then
say so in the code. An unexplained survivor reads as an untested branch forever; a documented
one reads as a decision. And check your mutation actually mutates: two "survivors" in this
slice turned out to be no-ops, and one needed edits in two places because the switch it
targeted is a whitelist.

**A mutation table only holds against the code it was run on.** Three ways it stops being
true, all of which happened while building D27:

- **The mutation does not mutate.** Deleting a line left a loop variable or an import unused,
  so the build broke instead of a test failing. A compile error proves nothing about coverage.
  Rewrite it to keep every identifier live — drop a field's value rather than the whole
  statement.
- **A later fix invalidates an earlier result.** `Options.Pause` became a pointer to fix a
  zero-value ambiguity, and that removed 19.9 seconds of test wall clock which had been
  accidentally standing in for an assertion. A mutation verified red before the fix was green
  after it, and nothing said so. **Re-run the table after any change to the code it covers**,
  not only after the change that prompted it.
- **The revert does not fully restore.** A revert edit matched less than the mutation had
  changed and left a duplicated comment block behind. Caught by re-reading the diff, not by a
  test — because the suite was green either way. Diff the working tree against HEAD after a
  mutation round rather than trusting that revert undid apply.

## Conventions

- **Six direct dependencies, deliberately**: `go.etcd.io/bbolt` (the store, D4),
  `github.com/google/go-containerregistry` (registry, tarball and OCI-layout image reading),
  `github.com/klauspost/compress` (zstd, for Red Hat's archive — it was already linked
  transitively through go-containerregistry, so promoting it moved one line in `go.mod` and
  added no code), `gopkg.in/yaml.v3` (ignore rules, D102 — the same already-in-the-graph
  promotion, via docker-cli), `golang.org/x/sys` (Windows virtual-terminal enablement
  for D107's colors — the same promotion again; since QA 2026-12-08 also the final path of
  a scanned file, for SARIF locations on Windows), and `golang.org/x/net` (its `idna`
  package, for `cmd/scandiff` alone: a source URL's host is normalised as a browser
  normalises it before it is judged, QA 2026-12-08 — the first of these that was NOT
  already in the graph; the standard library keeps its copy internal, and an ASCII-only
  rule was measured against it and refused valid internationalised names. The `assay`
  binary does not import it; at v0.57.0 since 2026-12-09 for GO-2026-5026, which raised `x/sys` to v0.47.0 and `x/text` to v0.40.0 with it -- it had been pinned at v0.56.0 to keep `x/sys` where it was).
  Everything else in `go.mod` is indirect.
  Adding a seventh is a real decision — prefer the stdlib, and check the cgo constraint above. The pnpm/yarn-berry
  YAML question in `docs/deferred-decisions.md` was exactly such a decision; the yaml.v3
  promotion dissolved its dependency barrier and D103 then read both formats.

  This line said "no third-party dependencies, `go.mod` has no `require` block" until
  2026-08-04, long after both landed. It is worth knowing what is already there before
  reaching for the stdlib version of it: go-containerregistry already carries registry
  auth, manifest handling and blob transfer, which is why publishing the database as an
  OCI artifact costs no new dependency.
- Comments explain *why* a choice was made (see the exit-code and TODO comments in
  `main.go`); match that register rather than narrating what the code does.
