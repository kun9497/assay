# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Unless an entry says otherwise, the JSON report
`schemaVersion` is unchanged. The database store schema has been 9 since v0.1.0.

## [Unreleased]

### Changed (read before upgrading)

- **An ignore rule that writes a condition with no value is refused (D102 revised). A scan can
  newly exit 2.** `vulnerability`, `package`, `ecosystem` or `expires` written with nothing
  after it (the key alone, `null`, `~`, `""`, blanks) was read as if the line were not there:
  a rule meant for one CVE waived every finding of its package, and an empty `expires` never
  expired. The scan now stops with exit 2 and names the rule and the key. Give the line a
  value, or remove it if the rule is meant without it. Leaving a key out means what it did.

- **A waiver naming one of two GitHub advisories in a finding waives that one alone (D171 and
  D25 revised). Findings can reappear with no flag changed. JSON `schemaVersion` 45, breaking
  for a consumer that reads `findings[].waived[].cve` as a CVE.** Where one Go report covers
  two GitHub advisories, they are shown as one finding, and an ignore rule or a VEX statement
  naming either suppressed both: a rule for GHSA-49w7-5r33-jm9m (moderate) hid
  GHSA-xg75-q3q5-cqmv (high) in `github.com/swaggo/http-swagger` v1.2.5. The finding now
  stays, with the waived advisory's id in `waived[]`, until each has been waived. It keeps the
  severity it is shown with. Name both ids to waive both.

- **Some VEX statements stop waiving (D104, D121 and D124 revised). Findings can reappear with
  no flag changed.** Each refusal of a damaged or contradictory statement prints a warning.
  - A product whose `hashes` hold an empty or repeated entry, no SHA-256, a value of the wrong
    length, or one that is not of the same bytes as the SHA-256. An image with the right
    SHA-256 beside a wrong SHA-512 had been waived. An algorithm a scan does not compute
    (BLAKE2, BLAKE3) refuses the product too; MD5, SHA-1, SHA-2 and SHA-3 are checked.
  - `pkg:type/name@`, with nothing after the `@`. Leave the `@` out to mean every version.
  - `linux/arm64/v8` on a v9 image, and a platform that contradicts itself, ends in an empty
    part or has a fourth part.
  - A statement whose `@id` pins another image as a URL, as `docker-image://`, with `@SHA256:`
    in capitals, or on a subcomponent. It had applied to every image that held the package.
  - Revisions of one document of which none can be told to be the newest. The order of the
    `--vex` flags had decided.
  - An older waiver, where a newer `affected` statement for the same package has a damaged
    version, hash, platform or image. The retraction had been dropped and the waiver stood.

- **More lockfiles are reported as not read, and more entries as not evaluated (D200 revised).
  `--fail-on-incomplete` can newly exit 2, and a file that is not read can lose its
  findings.** `poetry.lock`, `uv.lock` and `Cargo.lock` are read as TOML in full.
  - Not read: a file that is not valid TOML, a key written twice included, and one whose lock
    version is not a version, even when it also lists packages.
  - Not evaluated: a package whose source is stated in a form the reader does not know; a name
    its ecosystem cannot hold, such as one with a space around it; a dependency of the
    root project in `package-lock.json` that has no entry there (a workspace member's is not
    looked for); and an npm entry that is another package than the one the project asks for
    there.
  - Findings also move the other way: an escaped name (`dj\u0061ngo`) is matched as the
    package it is, and a git source or a uv virtual project in an unusual spelling is no
    longer taken for a PyPI release.

- **An SBOM that contradicts itself about a package's source or epoch leaves that package not
  evaluated (D83, D153 and D166 revised). `--fail-on-incomplete` can newly exit 2.** The
  purl's `upstream` qualifier had won over every other field, and the first of a repeated
  property over the second, so the order of the document could decide the verdict. Fields that
  agree, or leave something out, are read together. The same holds for an rpm's module label,
  for an epoch in `component.version` against the purl's, and for a dpkg `Source` field that
  is damaged, in an image too. A source whose name can be no package's, such as
  `upstream=%20openssl-1.1.1k-1.el8.src.rpm`, is not evaluated either, where it was counted
  clean. No document of 87 real ones changed.

- **`--provenance` refuses to replace a file of the scanned project (D120 revised). Exit 2,
  with no record written.** It replaced a lockfile inside a scanned directory, an `oci-dir:`
  layout's `index.json`, the vulnerability database, or the docker or podman login file, when its
  path named one. In a scanned
  directory or layout it now replaces nothing but an earlier record it wrote. An existing file
  there, an empty one made by `touch` or `mktemp` included, has to be removed first; a new
  path works as before.

- **`db update`, `db build --seed`, `db push` and the status publisher read registry
  credentials as a scan does (D118 revised).** That is `ASSAY_REGISTRY_AUTH_*`, then
  `DOCKER_AUTH_CONFIG`, then the docker login, then podman's file. A half-set
  `ASSAY_REGISTRY_AUTH_*` is exit 2 for them, where it was ignored, and a login that is
  refused is exit 2 and is not retried without one. A job that sets a login for its own
  registry and runs `db update --from` another should set `ASSAY_REGISTRY_AUTH_AUTHORITY`;
  without it the login is offered to the registry `--from` names, and never to assay's own
  database repository.

- **Red Hat, Oracle Linux, Photon OS, Fedora and Arch findings can be `undetermined` (D188
  revised). Findings appear with no flag changed; needs a database built by this version.**
  The state had been Debian's alone. It is shown and counted, and does not fail `--fail-on
  <band>` alone.
  - A package Red Hat lists as under investigation is reported. It had been counted as
    evaluated and clean.
  - `qemu` `2:2.0.0` from Oracle 7's `developer_EPEL` is reported again, 50 findings: no
    advisory says which build line it is of.
  - The newest builds of a Photon 5 sub-release line go from affected to `undetermined`: 26 of
    83 findings on `postgresql16` 16.16-0.0.1.
  - **v0.21.2 and older do not know the state and count these findings under `--fail-on`.**
    With a database built this way, a RHEL scan on such a binary can newly fail. Upgrade the
    binary with the database.

- **An image scan reads an application unpacked in the image by its `pom.properties` (D193
  revised). Java images can gain findings with no flag changed. JSON `schemaVersion` 44,
  breaking for a consumer that takes every Maven location for an archive.** An application
  server unpacks a WAR, and the file that names the application is then a plain
  `META-INF/maven/<groupId>/<artifactId>/pom.properties`, which was read only inside an
  archive. `docker.osgeo.org/geoserver:2.24.0` gains `org.geoserver.web:gs-web-app` and 15
  findings, four of them critical. A Maven package can now be located at that plain file,
  and `unidentifiedArchives[].path` can be such a file. A file with no usable identity is
  counted as not evaluated, so `--fail-on-incomplete` can exit 2 where it did not.

- **`DOCKER_AUTH_CONFIG` is a link of the registry credential chain. JSON `schemaVersion` 43,
  breaking for a consumer that switches on `provenance.target.registryCredentials`.** The chain
  has four links: `ASSAY_REGISTRY_AUTH_*`, then `DOCKER_AUTH_CONFIG`, then the docker config,
  then podman's file. The variable had been used only when some docker `config.json` existed,
  and was reported as the docker config; it is now read with or without one, by the rules of
  docker's own client, and is named on stderr and as `docker-auth-config-variable` in the
  report. A job that sets it and has no `config.json` now offers its credentials where the pull
  was anonymous or used podman's login, so a wrong login in the variable now fails that pull
  with exit 2, as a stale `docker login` does. A value docker's client would refuse, such as one
  with `credHelpers` or `credsStore` (GitLab documents both for its runner), is passed over
  whole with one warning on stderr, and the scan goes on to the next link. Findings are
  unchanged (D118 revised).

- **Kernel images on Debian and Ubuntu, modular RPM rebuilds and Debian or Ubuntu packages
  named like another source are judged differently. Findings change with no flag changed;
  affects every release.** Five corrections to what a package is compared with (D8, D30, D71
  and D80 revised; each is described under Fixed):
  - A Debian or Ubuntu kernel image (`linux-image-*`) is judged by the kernel source it was
    signed from. It had been reported clean. A host SBOM, or an image that carries a kernel,
    reports many more findings: a Debian 12 kernel at 6.1.76-1 goes from none to 10,580.
  - A modular RPM that is an earlier rebuild of the release a fix was built on is below that
    fix. It had been judged to be at it.
  - A Debian or Ubuntu binary package is no longer judged by the records of another source
    package that has its name. Patched `runc`, `containerd`, `docker.io` and `bind9-libs` on
    Ubuntu 22.04 lose 64 findings that had no fix, and Ubuntu's kernel metapackages
    (`linux-aws`, `linux-azure`) lose the kernel findings they had been given by name.
  - A mainline Rocky Linux kernel at the build a cloud-kernel advisory (RXSA) was rebuilt from
    is no longer reported against it.
  - A version an advisory names as last affected, after the first close of the same range, is
    reported. It had been judged not affected (36 versions in 16 PyPI records).

  A pipeline that gates on `--fail-on` can start or stop failing on these packages. The JSON
  schema does not change.

- **A waiver that names a distributor's notice no longer suppresses CVE findings that only
  relate to it, and a VEX statement is held to an image it names in three more ways. Findings
  can reappear with no flag changed.** Each is described under Fixed (D172 and D121 revised).
  - An ignore rule or a VEX statement naming a distributor's notice suppressed every finding
    whose record lists that notice in `related`, on any package. In the published data those
    are USNs on Ubuntu's records. It now suppresses only a finding whose own record is that
    notice or names it as its own. A rule or statement that would have waived a finding that
    is still reported, and that waives nothing else, says so on stderr. Name the CVE to waive
    its finding.
  - A VEX statement about a package whose `@id` is an image, one that states `variant`, and
    one whose image product carries `hashes`, now apply to that image alone. Beside a package
    purl, an `@id` is read as an image when it is an image purl, is written with a transport,
    or is pinned by `@sha256:`. A name with a tag is still not read as one there, and
    `name@sha256:<hex>` is, whatever its author meant by it.

  A pipeline that passed because of such a waiver reports the finding again.

- **A CVE Debian has not judged is reported as `undetermined` and no longer trips
  `--fail-on <band>` (D188). JSON `schemaVersion` 34, breaking for a consumer that switches
  on the four `fixState` words.** Debian's tracker marks a package and CVE `undetermined` when
  it has not established whether the package is affected. OSV exports that exactly like
  "affected, no fix", so these were reported as affected and gated: `pam` CVE-2025-8941 on
  every Debian 12 image, 408 ranges across Debian 12, 13 and 14. `db build` now reads the
  tracker and keeps the state.
  - The finding is still reported, in every renderer, with `fixState` `undetermined`, the fix
    column `undetermined` and a footnote. `summary.undetermined` counts them.
  - `--fail-on <band>` passes them over and says so on stderr, when every record matched
    for the package is undetermined: beside a record that calls the package affected, the
    finding is affected. `--fail-on-unfixable`,
    `--fail-on-unknown`, `--fail-on-kev` and `--fail-on-epss` are unchanged.
  - A pipeline on `--fail-on high` stops failing where such a finding was the only one at the
    band. To keep failing on them, add `--fail-on-unfixable`.
  - `db build` fetches one more document (about 100 MB, 15 s) when it fetches Debian, and
    fails if it cannot; `DEBIAN_TRACKER_ENABLE=0` builds without it. Scans fetch nothing.
  - A released binary reads a database built this way and behaves as before: it reports
    these as `unknown` (`none` in the table) and `--fail-on` counts them.
  - In SARIF the result keeps its level; `--explain` marks the rating that says it.

- **A GitHub advisory that states an upper bound and no patched version no longer matches
  versions past the bound (D13 revised). Findings disappear or change with no flag changed;
  needs a database built by this version.** nuxt 4.7.1, xlsx 0.20.3, Keycloak 26.7.3, Undertow
  2.4.3.Final and Mautic 7.2.0 were reported with no fix against advisories that end below
  them. 255 entries in the Go, Maven, npm, NuGet, Packagist, PyPI and crates.io data are read
  differently.
  - A version past the bound is no longer reported by that advisory. For a Go module it is
    often still reported by the Go vulnerability database's own record, which states no end:
    the finding then carries no GitHub rating. 14 such pairs of advisory and module have no
    NVD rating in the published database either and become unrated: `--fail-on <band>` stops
    tripping on them and `--fail-on-unknown` trips.
  - A version on a later line that has a fix is told that fix (mautic/core 6.0.0: fixed in
    6.0.9) where it had been told there was none.
  - A version below the bound is reported as before, and with this version's scanner the
    reason of a finding this advisory leads names the bound.

- **An image that holds an executable packed with UPX is reported as not fully read.** A
  packed executable hides what it was built from, and was passed over as a file that is no Go
  binary. It is now listed in `unread[]`, the Go record of `inventoryScope` is `partial`, and
  `--fail-on-incomplete` exits 2 for such an image where it exited 0. This holds for a packed
  program that is not written in Go as well, since the two cannot be told apart. A packed
  executable an OS package owns outside the bin directories is left to the OS inventory, and
  D180 lists what the check does not detect. Nothing changes for an image without one, and
  the JSON schema does not change (D180 revised).

- **Bitnami Java images: false findings on the installed release are gone, Java 8 is reported,
  and some checks are incomplete on current images (D99 revised). Findings and exit codes
  change with no flag changed.**
  - A `java`, `jre` or `java-min` component is no longer reported for records fixed in the
    release it is: `jre 21.0.8-12-0` loses 4 findings, and `jre 21.0.13-1115-0` loses all 47
    it had (38 are judged fixed, and 9 are counted as not compared, below).
  - A Java 8 component (`1.8.432-7-1`) is judged: 127 more findings against the feed of
    2026-12-24. It had 2 findings before.
  - A build of the very release a record's window opens at is in that window. It sorted below
    the window and was missed: a `java 22.0.0-11-0` would gain 102 findings.
  - Where a record states a fix as `21.0.13-1` and the component is `21.0.13-1115-0`, the two
    do not order and the record is counted as not compared. A scan of an image on
    `jre 21.0.13-1115-0`, which Bitnami's current Tomcat, Jenkins and Keycloak images
    install, has 9 such checks (`jre 11.0.33-1115-0`, in its Cassandra and ZooKeeper images,
    has 5): `--fail-on-incomplete` exits 2 on it, and `--fail-on-incomplete=target` does not.

- **An image scan reads the Maven packages inside Java archives (D193). Java images gain
  findings and not-evaluated counts; `--fail-on` can newly exit 1 and `--fail-on-incomplete`
  2. JSON `schemaVersion` 37.** Until now an image's jars were counted and not read.
  - Every `.jar`, `.war`, `.ear` (and the other names a Java archive goes by) in the image
    is read by its `pom.properties`, nested archives included, as a scan of the jar itself
    reads it. On `keycloak:24.0.2`: 228 Maven findings (6 critical, 93 high) where there
    were none.
  - An archive with no `pom.properties` is counted as not evaluated, as in a `dir:` scan: 38
    of keycloak's 381. `--fail-on-incomplete` and `=target` exit 2 on such an image. No
    identity is guessed from a file name. The JSON report's `unidentifiedArchives[]` names
    each one with its reason (D196, below).
  - A pipeline on `--fail-on-incomplete` that scans a Java image can newly exit 2. Exit 2
    does not mean nothing was found: the report still holds every finding, so keep the
    JSON on failure too.
  - An archive that cannot be read front to back (a launch script in front of it, a damaged
    one) is listed in `unread[]`.
  - `inventoryScope.applicationScope[]`: the Maven record is `read`, `none` or `partial`,
    `archives` still counts every Java archive the image holds, and `unidentified` is new.
  - An archive whose central directory and entries disagree (on a name, a size, a checksum,
    or where the directory is) is listed in `unread[]` and not guessed at.
  - The archive is read from the layer stream and not held, so its size is not charged to
    the scan's limits.
- **Rocky Linux, Fedora and Arch fixes that had lost their epoch are read with it (D71, D75
  and D97 revised). Findings appear with no flag changed; needs a database built by this
  version.** A Rocky Linux `bind` or `dhcp` below its fix reported nothing, because the fix
  was stored at epoch 2 where the build has 32 or 12; the same held for `qemu-kvm`, `libpcap`,
  `tcpdump` and `aspell`, for twenty-seven Fedora updates (nginx, ImageMagick and the Rails
  gems among them) and for six Arch fixes (go, rust, lib32-openssl and samba). A pipeline that passed on
  such a package can fail.

- **Red Hat's and SUSE's own severity word now counts toward the rating (D189). A finding's
  band can rise, and a SUSE finding that was unrated can reach a band, with no flag changed.**
  Red Hat's word (Critical, Important, Moderate, Low) was dropped wherever the document also
  carried a CVSS vector, and SUSE's was never read. A vendor's rating is now the higher of its
  word and its vector, as Oracle's already was. Red Hat's word is applied per product, as Red
  Hat states it: firefox Critical and thunderbird Important in one document stay so. `ca-certificates` CVE-2026-114406, Red Hat's
  Critical, goes from medium to critical; 19 findings rise on the 19 images compared, none
  falls. The JSON report is unchanged. The change comes with the database: it applies once
  `assay db update` installs one built with it.

- **Oracle Linux and Photon OS: a build is judged by the fixes of its own build line (D144
  and D96 revised). Findings disappear with no flag changed; needs a database built by this
  version.** An AppStream qemu, libvirt or edk2 package on Oracle Linux was reported for
  errata that only the KVM stack needed, and a Photon 5 package for the fix of another
  sub-release's build: 15 findings on current Oracle 9 packages, 25 on Oracle 7's qemu, 39 on
  `photon:5.0-20260214`. Those are gone. On Photon a build is sometimes read clean while the
  newer build of the same package is reported, as `undetermined`; the limits are in the two
  decisions.

- **A mainline Ubuntu package is reported for a CVE that Canonical records only for Ubuntu Pro
  (D53 revised). Findings appear with no flag changed, many on a release past standard support;
  needs a database built by this version.** Such a CVE is recorded for the Pro lineage alone,
  with a fix there or with none, and the mainline package read clean: `libssl1.1` on 20.04 goes
  from 0 findings to 37, `ubuntu:20.04` from 10 to 285, and an image with `linux-libc-dev` on
  20.04 gains thousands of rows for the kernel source (kavita 0.8.0: 1,204 to 8,581). The new
  findings state no fixed version and carry Canonical's state (`wont-fix`, `not-fixed` or
  `unknown`), so `--fail-on <band>` and `--fail-on-unfixable` can turn a pipeline red. An ESM
  build that carries its marker (`+esmN`) is not evaluated, as before. One versioned like a
  mainline build (an ESM kernel or openjdk) is judged as one, as before, and is now reported for
  a CVE that has no fix in Ubuntu Pro either.

### Added

- **The published database says which keys it holds from an earlier build (D110 revised).**
  While a provider's feed is not found, `status.json` names each held key and the date its
  data was last current (`published.held`; `status.json` `schemaVersion` 2, additive), and the
  artifact carries `dev.assay.held`. A pinned issue in this repository stays open for as long
  as a key is held, and asks for more at 7, 14 and 30 days of the data's age.
- **The report says which size limit a `pom.properties` was over (D196 revised). JSON
  `schemaVersion` 45, additive for this field.** `unidentifiedArchives[].detail` names the
  limit where `pom-properties-unreadable` means a limit and not damage. The table and SARIF
  print it.
- **`db build` checks the epoch of Fedora's and Arch's fixes against their build records (D75
  and D97 revised).** It asks `koji.fedoraproject.org` and `archive.archlinux.org`, both on by
  default; `FEDORA_KOJI_ENABLE=0` and `ARCH_ARCHIVE_ENABLE=0` turn them off. A source that
  does not answer costs a line in the build log and does not fail the build. A scan asks
  neither.
- **The table and `--explain` say that a fix published in Ubuntu Pro alone is not named (D53
  revised).** `none` and `won't fix` on an Ubuntu package speak of the release without Ubuntu
  Pro. Look the CVE up before removing a package.

- **The report states each nesting level of an unidentified archive entry (D201). JSON
  `schemaVersion` 41, additive.** `unidentifiedArchives[].entryPath` is the entry one element
  per nesting level, each the entry's name as the archive at that level spells it, present
  exactly when `entry` is. `entry` joins the levels with `!`, which an entry's name may hold:
  an entry named `a.jar!b.jar` and a `b.jar` inside a nested `a.jar` both read `a.jar!b.jar`.
  `entry` is unchanged. Package locations had the same ambiguity until schema 42 (Fixed,
  below).
- **A finding says when the fix it shows is not known to clear it (D197). JSON
  `schemaVersion` 40, additive.** The advised fix is now checked against every record of the
  vulnerability, by the range test that judged the installed version. Where another record,
  or another range of the same one, still reports the version shown, the finding carries `fixUnverified: true`; `--explain`
  and SARIF say so, and the table prints one line with the count. `advisedFix` names the
  lowest version every record is cleared at, where the records state one: for
  `github.com/fleetdm/fleet/v4` v4.75.0 and CVE-2026-23517 that is 4.78.3, where the row had
  shown a pre-release of it that a re-scan still reported. No band, count or exit code
  changes.
- **The report names each Java archive it could not identify, and why (D196). JSON
  `schemaVersion` 39, additive.** `unidentifiedArchives[]` holds one record per archive,
  nested archive or `pom.properties` that was read and could not be named as a Maven
  package: `path`, `entry` (inside the archive, when it is not the archive itself),
  `reason` and, for an image, `layerDigest`. The six reasons are listed in
  `docs/compatibility.md`. They were already counted in `summary.notEvaluated`; the list
  adds no count and changes no exit code. An image, a directory and a single jar report
  theirs alike. The table prints up to ten, and SARIF carries the same lines.
- **`scan --list-all-pkgs`: the JSON report can list every package the scan cataloged
  (D194). JSON `schemaVersion` 38, additive.** With `--output json`, the report gains
  `packages[]`: each package the scan handed to the matcher, a finding or not, with its
  version, purl, source and locations (one the matcher could not compare is listed, and is
  in `skipped[]` too). Off by default (about 0.5 KB a package, and it names
  the target's files); refused with the table or SARIF. A component that could not be
  cataloged is not listed, and is counted in `summary` as before.
- **A rating says whose score it shows (D192). No band, count or exit code changes.** Three
  attributions a report got wrong are corrected.
  - A distribution's record that carries someone else's vector says so. Ubuntu labels each
    severity entry (`NVD`, `CNA`, or `SELF` for its own priority); the label was dropped, and
    NVD's 9.8 was shown as "UBUNTU critical (9.8)" beside Ubuntu's own "low". The labels are
    now in `ratings[].assessments[]` and under the rating in `--explain` and SARIF.
  - A score that stands for a vendor's word says so: `ratings[].vendorWord`, and a note in
    `--explain`. "REDHAT critical (9.0)" was a band's number, not one Red Hat published.
  - An NVD rating stored before scorers were recorded says "scorer not recorded" in
    `--explain` and SARIF, where it had read as NIST's own.
  JSON `schemaVersion` 36, additive. The first of these comes with the database.
- **An image scan names the language runtimes no OS package installed (D191). No finding,
  count or exit code changes.** The official `node`, `php` and `python` images build the
  interpreter from source into `/usr/local`; it is in no package database, and until now
  nothing in a report said it was there. The scan now lists Node.js, PHP and Python
  executables that no OS package owns, with the version the file states, on stderr, in the
  table, in SARIF and in `inventoryScope.unpackagedRuntimes[]`: `verdaccio:5.30.3` shows
  Node.js 20.12.1. They are compared with no advisory, and the list is what was recognised,
  not every runtime in the image. JSON `schemaVersion` 35, additive.
- **Alpine fixes that OSV's Alpine feed does not carry (D190). An Alpine scan can gain
  findings with no flag changed.** OSV converts Alpine's security database and drops a fix
  when its CVE is not yet in NVD, when it is the second CVE of a row, or when the row's
  version fails OSV's pattern. `db build` now reads Alpine's secdb beside the feed and adds
  what is missing: 631 fix pairs in 189 records on the day measured, 195 of them on Alpine
  3.25, among them `libpng` CVE-2026-46675. They are stored under `ALPINE-SECDB-<CVE>` and
  are mostly unrated at first, so they trip `--fail-on-unknown` and not `--fail-on <band>`.
  `ALPINE_SECDB_ENABLE=0` builds without it. The change comes with the database.
- **An image scan reads the Ruby gems, Composer packages and NuGet packages installed in the
  image (D187). Findings, the severity gate and the incomplete-check count can change with no
  flag changed.** Until now none of the three was read inside an image, and the scope note did
  not say so. Measured: `fluent/fluentd:v1.16.5-1.0` gains 31 gems and 26 findings (2 critical,
  19 high), `phpmyadmin:5.2.1-fpm-alpine` 56 Composer packages and 27 findings (6 critical,
  10 high), `kareadita/kavita:0.8.0` 85 NuGet packages and 73 findings (6 critical, 48 high).
  What is read:
  - gems: each `<name>-<version>.gemspec` in a `specifications` directory or its `default`
    child, where the name and version are the literals RubyGems generates. A version written
    any other way is counted as not evaluated.
  - Composer: `composer/installed.json` in any vendor directory, in both of Composer's shapes.
    `composer.lock` inside an image is not read: it also lists the development packages a
    production install left out.
  - NuGet: any `<app>.deps.json`. A package is kept when the application runs with it; a
    compile-time reference is not. A self-contained application's runtime pack is reported as
    `Microsoft.NETCore.App.Runtime.<rid>`, the bundled .NET runtime itself.
  - A gem specification or an `installed.json` an OS package installed is left to the OS
    inventory and counted in `osOwned`, as for npm and Python. A `deps.json` is read whoever
    owns it, and its packages name the owner: the .NET a package manager installs is often
    Microsoft's own package, which no distribution advisory covers.
  JSON `schemaVersion` 33, additive: `inventoryScope.applicationScope` gains `RubyGems`,
  `Packagist` and `NuGet` records and a `crates.io` record that is always `not-read` (Rust
  crates are not read), and findings from an image scan can carry those three ecosystems.

### Changed

- **An undetermined finding says what is not determined, not that the distribution is still
  judging.** The table footnote, `--explain`, the stderr note and SARIF said "the distribution has
  not determined whether the package is affected", which is Debian's case alone. For a Photon or
  Oracle build whose release line the data does not identify nothing of the kind was said by
  the vendor. They now say "whether the package is affected has not been determined", and
  `evidence.reason` of such a finding no longer calls its bounds "the range the advisory states
  as affected". Verdicts and exit codes are unchanged.
- **The table prints Ubuntu findings with no fix as one line per source package and fix state
  (D53 revised). The table alone changes.** A line gives the count, the highest severity and
  the ten worst advisories; kavita 0.8.0's 7,358 such findings take 50 lines. A finding that a
  `--fail-on` option counts, one with a fix and one with no rating keep their own rows. A
  script that searches the table for a package or a CVE can miss it now: read `--output json`,
  which lists every finding as before.
- **A scan reads its `--vex` documents before the target.** One that does not parse still ends
  the scan at exit 2 with the same message, before an image is pulled. A jar is hashed under
  the algorithms those documents state and SHA-256.
- The scanner differential's growth lines, a finding total over `maxFindings`, are a warning
  on the workflow run's page and are listed in its summary (D177 revised). They still fail no
  run.

- **`db build --seed` can keep Photon OS's published data when its feed is not found
  (`PHOTON_HOLD_MISSING=1`, D110 revised). Off by default; the nightly publish turns it on.**
  Broadcom removed the Photon CVE metadata folder on 2026-12-23 and the nightly publish failed
  for five nights, so no distribution's data moved. With the switch on, a build in which every
  Photon file answered `404 Not Found` to all three of its requests no longer fails: the seed's
  Photon OS keys are carried and marked frozen, and a scan of a Photon image says since when,
  as for any frozen key. Anything else still fails the build, one file missing while another
  answers included, and the feed is asked again on every build. While the keys are held, a fix or a withdrawal Photon publishes is not in the
  database.
- **An image with nothing to read says so in full.** The exit-2 refusal named only the
  missing package database, from when that was all an image scan read. It now also says that
  none of the application packages an image scan reads was found, and what to scan instead.
  The exit code is unchanged.
- **A registry image scans in a quarter of the time (D186). The report is unchanged.** A scan
  makes five or six passes over every layer and downloaded every layer again on each: 84 blob
  requests for a 14-layer image. A layer is now downloaded once and held, compressed, in a
  temporary file for the rest of the scan. Measured: distroless base-debian12 68.7 s to
  14.3 s, verdaccio 58.2 s to 17.1 s, phpmyadmin 79.5 s to 19.5 s, with byte-identical JSON.
  The scan uses up to the image's compressed size in the temporary directory, 2 GiB at most;
  the file cannot be opened by name and is gone when the scan ends or is killed. Without
  room, or without a temporary directory, the scan runs as it did. `oci-dir:` and
  `docker-archive:` scans are unchanged.
- **An image scan reads npm and Python packages anywhere in the image (D180). Findings, the
  severity gate and the incomplete-check count can change with no flag changed.** Until now the
  image path read application packages only at fixed locations: three global `node_modules`
  roots and the standard Python site directories. On `ghost:5` that was the tools and none of the
  application (118 npm finding rows where Trivy 0.74.0 and Grype 0.116.1 both report 527); on
  `apache/airflow:3.4.0` no Python package at all, with its 444 dependencies in a virtual
  environment. Both now match: 527 rows on ghost, and 53 PyPI rows on airflow against Grype's 52
  and Trivy's 60. What is read:
  - npm: every package root under any `node_modules`, at any depth, and a `package.json` outside
    every `node_modules` that names both a name and a version (the application itself: on ghost
    that file carried 28 CVEs, two critical). A `package.json` inside a package that is not a
    package root is not read.
  - Python: `*.dist-info/METADATA`, `*.egg-info/PKG-INFO` and single-file `*.egg-info` in or
    beneath any `python3*/site-packages` or `dist-packages`, a virtual environment and a copy a
    package bundles included. Python 2 is still not read.
  - A manifest whose own name is a tar hardlink (pnpm's store, uv's cache) is read. Symbolic
    links are followed only under the three global `node_modules` roots, as before.
  - Outside those roots a manifest an OS package installed is left to the OS inventory and
    counted; under them the npm copy is still reported with its owner (D162).
  Not read, and said so by every scan: a Yarn Plug'n'Play install, and packages reached only
  through a symbolic link outside the three global `node_modules` roots. Java archives are read
  since D193 (above). Scan time is unchanged within
  a second on both: `ghost:5` from a local layout 16 s, `apache/airflow:3.4.0` 46 s (45 s before).
- **An image scan reads Go binaries anywhere in the image (D180, stage 2).** They were read only
  directly in seven bin directories, so an application at `/app/server`, `/kube-state-metrics`
  or `/usr/share/grafana/bin/grafana` was a Go scope of `none`. Go finding rows on five
  application images: kube-state-metrics 0 → 39, grafana 0 → 22, hashicorp/vault 0 → 8,
  cockroach 0 → 1, argocd 38 → 38. A binary's build info is now read from the layer as it
  streams, without holding the file, so scan time and memory are unchanged and a binary over the
  512 MiB per-file limit is read too: vault's `/bin/vault` is 527 MiB and was passed over with no
  word. A binary an OS package installed outside the bin directories is left to the OS inventory
  and counted; one built before Go 1.18 outside them cannot be read this way and is listed in
  `unread[]`, which `--fail-on-incomplete` sees. A Go binary without an execute bit is not read.
  A module without a version (a workspace module, `(devel)`) is a counted skip as it already was
  in the bin directories, so `--fail-on-incomplete` can turn to 2 on an image whose binary has
  some (38 on grafana, 7 on vault).
- JSON report `schemaVersion` 29 (additive, with one field removed from two records):
  `inventoryScope.applicationScope[]` records gain `reach` (`image` or `roots`), `osOwned` (npm,
  PyPI, Go), `archives` (Maven) and `unreadable` (npm, Yarn Plug'n'Play loaders). On the npm
  record `roots` now means where symbolic links are followed, not where packages are read; the
  PyPI and Go records no longer carry `roots`. See `docs/compatibility.md`.
- The stderr scope note and the SARIF `assay/inventory-scope` message are reworded for the new
  scope, and `assay --help` with them.
- `cmd/scandiff` counts grype's `python` type as inventoried and accepts a `PyPI` floor in
  `minApplicationPackages`.
- The scanner differential floors every ecosystem the image scan probes (D167 revised, R8):
  four digest-pinned targets join, `fluentd` (RubyGems 15), `phpmyadmin` (Packagist 28),
  `mealie` (PyPI 67) and `kavita` (NuGet 42), and `bitnami-legacy-pg` gains `Maven` 1. Before
  it, a candidate that lost every PyPI, RubyGems, Packagist, NuGet or Maven package passed both
  modes. `scandiff` prints an `info:` line naming a probed ecosystem a target's capture holds
  and does not floor; it never breaches.
- The scanner differential's regression floors are re-seeded where they had fallen under half
  of what the target measures (D145 revised): 30 floors on 16 targets, each set to 85% of the
  lowest count its last fourteen nightly captures showed. `photon5` had held `minFindings` 5
  against 162 findings, `hummingbird` 2 against 190, `alpaquita` and `liberica21` 1 against 132
  and 164, so a candidate database that lost 95% of a target's matches passed the nightly gate.
  `scandiff` prints an `info:` line, in both modes, for a floor under half of the measured
  count, unless the target states why in `lowFloors`; it never breaches. `kavita` was re-seeded
  on 2026-12-31 (`minAgree` 133 to 855, `minFindings` 1,090 to 7,346, `maxFindings` 2,566 to
  17,286) from the three nightly gates since the Ubuntu Pro-only entries arrived.

- Table output: the columns are `PACKAGE, VERSION, FIXED IN, ECOSYSTEM, ADVISORY, SEVERITY,
  ALIASES`. `FIXED IN` was the last column, after `ALIASES`, whose width is the longest alias
  list in the scan; one finding with many aliases pushed every row's fix far to the right, away
  from the version it answers. `ALIASES` is now last, so its width moves nothing. A script that
  reads the table by column position has to follow; the JSON and SARIF reports are unchanged.
  The README demo is regenerated with the new order, which v0.21.2 does not print.

### Fixed

- **The empty `poetry.lock` of Poetry 1.0.0 to 1.0.5 is read (D200 revised). Affects every
  release.** A release reads no empty `poetry.lock` at all (exit 2); this one read the empty
  lock of a current Poetry and not that of 1.0.0 to 1.0.5, which write no `lock-version`. It
  is read when `[metadata]` holds a full `content-hash`, a `python-versions`, and a file list
  that names nothing. A lock cut short, or one whose file list still names a package, is
  unread.

- **`db build` retries a failed Azure Linux download.** Each OVAL file was requested once: one
  TLS handshake timeout on the last provider ended a build that had run for 1h28m. A download
  is tried three times, 30 seconds and then two minutes apart, after no response, a 429 or 5xx, or a body the transport reports as cut
  short; a 404 fails at once, as before.

- **`--explain` words the undetermined state as the table, SARIF and stderr do.** "whether the
  package is affected has not been determined", where it said the distribution "has not said".

- **A package held only in one copy of an image's rpm database is not lost without a word
  (D170 revised). Affects every release.** Two rpm databases with equal main files were taken
  for one, although the write-ahead log of the second held a package the first did not have.
  The second is now listed as not read, and `--fail-on-incomplete` exits 2 on it. And where an
  empty database comes before one that cannot be read, the error gives the reason that one was not
  read, where it said there was none.

- **A contradictory rpm no longer lends its epoch to another package (D153 revised).** In an
  SBOM that listed openssl with two epochs, openssl-libs took the first of them and went from
  12 findings to 1.

- **A dpkg source separated from its version by a tab is read (D8 revised). Affects every
  release.** The tab and the version went into the source's name, and a package with 7
  findings had none.

- **A record withdrawn for one architecture is not read for it again (D184 revised). No
  release is affected: the rule it corrects (Fixed, below) is new since v0.21.2. Needs a
  database built by this version.** A Chainguard or Wolfi record left standing for the other
  architecture was read in its place.

- **Alpine fixes that vanish from secdb are not published as a clean result (D190 revised).**
  `db build` refuses a secdb file whose fixed versions stopped reading, and `db push` a
  candidate that lost more than 5% of the fixes secdb gave one release, over two packages or
  more. A fix secdb marks not affected, or takes out of a package it still names a fix of at that version or
  later, is not counted as lost.

- **A provider held from the seed is held to what was carried (D110 revised). No release is
  affected.** A build that declared keys and carried no advisory under them said they were
  held; it fails now.

- **A small image layer can no longer make a scan allocate gigabytes through `pom.properties`
  (D193 revised). No release is affected.** One file is read up to 1 MiB and one scan parses
  64 MiB of them; one past either limit is counted not evaluated, and the packages beside it
  keep their verdict.

- **A Java application unpacked in an image is reported (D193 revised). No release is
  affected: reading Java in an image is new since v0.21.2.** The `pom.properties` of an
  unpacked WAR or of a buildpack's layout was neither read nor counted, while the library
  jars beside it were. It is one Maven package now, by the jar
  reader's own rules, and one that gives no identity is named in `unidentifiedArchives[]`.
  Still not named: an unpacked application that keeps no `pom.properties`.

- **No message of `assay scan` quotes a registry credential. Affects every release since
  v0.9.0.** These had printed one, or a piece of one: an `ASSAY_REGISTRY_AUTH_AUTHORITY` given
  as a URL with `user:password@`; the output of a credential helper that failed; docker's
  complaint about a `DOCKER_AUTH_CONFIG` it could not read; the open error of a
  `REGISTRY_AUTH_FILE` or `DOCKER_CONFIG` that holds the JSON instead of a path; the key of a
  podman entry; and the whole answer, a refresh token included, of a token server that gives no
  token. An error now names the source and the kind of failure. If a CI log of such a failure
  is kept, rotate the credential in it. What a registry's own answers could still print, and
  the database commands, are under Security below (D118 revised;
  `docs/operating-envelope.md` section 4).

- **A modular RPM below a later rebuild of its own release is reported. Affects every
  release.** A module build's release ends in platform, build number and context hash, and a
  later rebuild of the same release adds a number after them:
  `2.4.37-51.module+el8.7.0+18499+2e106f0b.5`. Within one stream everything after the module
  marker was ignored, the rebuild with it, so the build before a rebuild was judged to be at
  the rebuild's fix. Red Hat names that `.5` build as the only fix of CVE-2023-25690 on RHEL
  8.7; a scan of `...+16050+02173b8e` reported nothing, and reports it now. 8,862 fixed builds
  in the database carry a rebuild, in the 8 and 9 releases of Red Hat, AlmaLinux, Oracle Linux
  and Rocky Linux. The advised fix follows: of two records fixing one release, the build with no
  rebuild had been advised, and a scan at it was clean. A build a record itself names as
  fixed is still at that record's fix, since AlmaLinux and Rocky name several rebuilds of one
  release in one record, and a Rocky label written twice (`.rocky.0.2.rocky.0.2`) is read
  once. Platform, build number and hash still order nothing (D80 revised).

- **A Debian or Ubuntu package is not judged by another source package of its name. Affects
  every release.** Records for these distributions name source packages, and a package was
  looked up under its own name as well as its source's. Ubuntu 22.04 builds `runc` from the
  source `runc-app` and has another source called `runc`, which builds one `-dev` package and
  is never fixed; the patched `runc` carried that source's CVEs with no fix. A package that
  states its source is now looked up under the source alone on Debian and Ubuntu keys. Over
  Debian 12 and 13 and Ubuntu 22.04 and 24.04, 82 binaries of a release were affected, 60 of
  them Ubuntu's kernel metapackages (`linux-aws`, `linux-azure`), which no longer carry the
  findings of the kernel source of the same name. Other distributions keep both lookups (D8
  revised).

- **A CVE recorded only for Ubuntu Pro is reported on the mainline package (D53 revised).
  Affects every release; needs a database built by this version.** Canonical records such a CVE
  under the Pro lineage alone, naming the mainline builds as affected, and every lineage record
  was dropped. `db build` now gives the mainline release an entry with no fixed version and the
  tracker's fix state: 325,080 entries on the data of 2026-12-24, most on 14.04 to 20.04. Not
  made, and counted on the build log: a pair the tracker calls not-affected. For 82,112 pairs
  whose ESM fix carries no ESM marker (kernels and openjdk mostly), exactly the builds
  Canonical lists as affected are reported, and no build between them or after them.

- **An Ubuntu ESM build spelled with no separator is not judged as a mainline build (D53
  revised). Affects every release.** python-apt `2.0.1ubuntu0.20.04.2esm2` is reported as not
  evaluated, like a build marked `+esmN`. It had been counted as evaluated and clean.

- **The kernel image of a Debian or Ubuntu host is judged. Affects every release.** A signed
  kernel image states a signing template as its source (`linux-signed-amd64`, `linux-signed`,
  `linux-signed-hwe-6.8`), and no advisory is written against a template: the package was
  counted as evaluated and reported clean. The template is now read as the kernel source it
  signs (`linux`, `linux-6.12`, `linux-hwe-6.8`) and the package's own version is compared.
  The finding says which template stood for which source. Other signed boot packages are
  not covered: Debian's signed grub, shim, fwupd and systemd-boot packages are still looked
  up under names that have no records (D8 revised).

- **A Rocky Linux package whose epoch has two digits is judged (D71 revised). Affects every
  release; needs a database built by this version.** OSV.dev's copy of Rocky's errata has lost
  the first digit of every two-digit epoch, so the fix sorted below every installed build:
  533 fixes in 109 errata were never reported. `db build` gives such a fix the epoch AlmaLinux
  states for the same package, and the build log's `rocky epochs` line counts what was
  repaired and what could not be checked. All 533 agree with Rocky's own Apollo service.

- **Twenty-seven Fedora fixes are stored with their epoch (D75 revised). Affects every
  release; needs a database built by this version.** Bodhi answers epoch 0 for some builds
  that have one, and their updates were never reported: nginx, gimp, ImageMagick, OpenImageIO
  and kstars in Fedora 45, the Rails gems, rubygem-rack, rubygem-sinatra, s390utils and one
  vlc build. A fix now takes the epoch Koji records for the same build, and where Koji does
  not answer the one another update of the package states.

- **Six Arch Linux fixes are stored with their epoch (D97 revised). Affects every release;
  needs a database built by this version.** A tracker group that leaves the epoch out of its
  fix takes the one the Arch Linux Archive records for that build, or an earlier group of the
  package states: go in three groups, rust, lib32-openssl and samba (AVG-2892).
  gnome-keyring's AVG-932, which the archive contradicts and does not settle, is reported as
  `undetermined`.

- **A patched Rocky Linux kernel is not reported against a cloud-kernel advisory. Affects
  every release.** Rocky's RXSA records state their fix as the SIG/Cloud rebuild
  (`...el8_10.cloud.0.1`), which rpm orders just above the mainline build with the same fix,
  so the mainline kernel at that build was reported: `kernel-headers`
  4.18.0-553.180.1.el8_10 with RXSA-2026:92209, critical. A build that is not a cloud build is
  now compared with the build the cloud one was rebuilt from. Kernels below it are reported
  as before, and a cloud build is compared as written (D71 revised).

- **An Oracle Linux AppStream package is not reported for a KVM-stack erratum (D144 revised).
  Affects every release; needs a database built by this version.** Oracle builds qemu, libvirt
  and edk2 a second time for its KVM stack, at a higher epoch, and a fix for that stack held
  every AppStream build below it. A fix of that stack now opens just above the epoch of the
  line below it, and the lines are read from the issue dates and repositories the archive
  states: 54 package names on Oracle 7, 8 and 9. One
  build line the archive never names is reported as `undetermined` for those fixes: qemu
  `2:2.0.0` from Oracle 7's `developer_EPEL`.

- **A Photon 5 package is not reported for another build line's fix (D96 revised). Affects
  every release; needs a database built by this version.** Photon 5 builds some packages once
  for each sub-release and lists every fix under one CVE and package, and the highest alone
  decided: glibc 2.36 was held to 2.43's fix, and a 6.1 kernel to 6.12's. Each fix now opens
  where its own line starts. `photon:5.0-20260214` goes from 308 findings to 269 and kernel
  `6.1.177-1` loses about 600. Still reported where the feed cannot say: two fixes of one
  line, and, as `undetermined`, the newest builds of a sub-release line.

- **A version an advisory names as last affected is reported. Affects every release.** A
  record that names each affected release as a `last_affected` after one `introduced` closed
  its window at the first of them, and the releases named after it were judged not affected,
  with nothing counted: lunasvg 3.1.0 against PYSEC-2025-128, whose events are introduced 0,
  last_affected 3.0.0, last_affected 3.1.0. A version such an event names is now affected, as
  osv.dev answers; a version between two of them is not. 36 versions in 16 PyPI records were
  judged wrongly, none of them a release PyPI serves today (D30 revised).

- **A waiver for one notice does not waive another package's CVE (D172 revised). Affects
  v0.2.0 and later (VEX statements from v0.3.0).** Canonical's record for a CVE lists in
  `related` every USN that mentioned
  it, for any package and release, and a waiver could name any of them: a rule for the rsync
  notice USN-5573-1 suppressed zlib's critical UBUNTU-CVE-2022-37434. A notice a finding only
  relates to is no longer a name an ignore rule or a VEX statement can use for it. The notice
  is still shown among the finding's identifiers.

- **A VEX statement is held to the image it names in three more spellings (D121 revised).
  Affects v0.10.0 and later.** Each of the three applied the statement more widely than it
  was written.
  - A package product whose `@id` is an image reference pinned by `@sha256:`, an image purl
    or a transport reference: the statement applied to every image that held the package.
    An `@id` written as a URL (`https://...@sha256:<hex>`) is read so too.
  - An image purl with `variant`: `?arch=arm&variant=v7` waived the arm/v6 image of the same
    index. The variant is compared as the scan records a platform, so `variant=7` is `v7`,
    and `platform=linux/arm/7`, which matched no image, now names arm/v7.
  - An image product with `hashes`: a tag beside the SHA-256 of another build waived whatever
    the tag held. Since v0.20.0 a digest beside its matching hash also kept the product's
    subcomponents from applying at all, which is fixed with it. The SHA-256 is one more
    digest the scanned image must hold, beside the purl's and the `@id`'s, and like any
    digest it names the image under whatever name it is scanned: a tag with the SHA-256 of
    another build now applies to that build. Hashes that state
    something and hold no SHA-256 of 64 hex digits, or two SHA-256 values that differ, put
    the product in no target, with a warning.

- **An image with two rpm databases is read from the one that holds packages. Affects every
  release.** Docker Hub's current `oraclelinux:9` ships an empty `rpmdb.sqlite` at
  `usr/lib/sysimage/rpm` beside the real one at `var/lib/rpm`; the empty one was read and the
  scan exited 2 with "none of [...] holds an rpm database". It now reads 186 of 186 packages
  (D170 revised).

- **A version past the range a GitHub advisory states is not reported (D13 revised). Affects
  every release; needs a database built by this version.** For "affected: below X, patched:
  none" OSV exports a range with no end and keeps the bound in the entry's
  `database_specific.last_known_affected_version_range`. The bound was not read, so the range
  held every later version, and nothing a user upgraded to cleared the finding. `db build`
  now closes such a range at the bound (as a `limit`, which is no fix) and drops the versions
  OSV lists at or above it. The build log gains a `github bounds` line with the counts. A
  bound beside a fixed version, a last affected version or a limit of the record's own
  changes nothing, and one bound of the 256 is not read (zencart/zencart's `< 1.5.5e`, no
  version in Composer's order).

- **Three Go CVEs are reported on Rocky Linux 8's go-toolset. Affects every release; needs a
  database built by this version.** Rocky's rebranding rewrote the module title
  `go-toolset:rhel8` to `go-toolset:Rocky Linux8` in RLSA-2023:3083 and RLSA-2023:3319, and
  the two records were stored under the stream `go-toolset:Rocky`, which no package has: a
  golang package of the `go-toolset:rhel8` stream missed CVE-2022-41724, CVE-2022-41725 and
  CVE-2023-24540, with nothing counted. The rebranded title is read as the stream the
  packages carry. A title's stream is trusted only where what follows it cannot be the rest
  of its name, and otherwise the record's module packages are reported as not evaluated.
  ALSA-2022:5468, whose title begins with its own id, is read as `php:8.0` (D82 revised).

- **A Bitnami Java build is not a pre-release of its own version (D99 revised). Affects every
  release.** `jre 21.0.8-12-0` is BellSoft's 21.0.8+12 with package revision 0. Only the last
  number was taken off, and `21.0.8-12` sorted below 21.0.8, so every record fixed in the
  installed release was reported. Every trailing number is taken off now. A version and a
  bound of one release order as Bitnami's feed is written: as numbers when each has one
  trailing number, as text when each has the same count of two or more (`1115-0` before
  `25-0`). Where both state trailing numbers and the counts differ, they do not order, and
  the record is counted as not compared.

- **Bitnami's Java 8 components are judged (D99 revised). Affects every release.** The
  component is versioned `1.8.432` and most records write Java 8 as `8.0.x`, with `1.8.x` cut
  out of the range, so it was clean of every such CVE. It is read in both numberings, and a
  finding made in the new one says which version was compared. Only `java`, `jre` and
  `java-min` are read this way, and only `1.1` to `1.8`: Java 9 dropped the leading `1.`.

- **SLES 11 statements written with a space before LTSS are read. Affects every release;
  needs a database built by this version.** SUSE writes `SUSE Linux Enterprise Server 11 SP4
  LTSS` as well as `...SP4-LTSS`, and the spaced name was refused: 3,572 statements of a
  package affected with no fix, which nothing else in the database carried, were lost, 3,568
  of them on SLES 11 SP4, and a host there was clean of CVE-2025-14524 for curl. They are
  stored now. A further 128 pairs are not: where the same document gives a fixed build under
  the hyphenated name (67), or calls the package not affected there (61), that statement
  stands (D91 revised).

- **Rocky's cloud kernel errata keep their severity word. Needs a database built by this
  version.** Nine RXSA records carry no CVSS vector and were stored unrated, where the RLSA
  of the same number was rated by the word in its title. They are rated the same way now (6
  Important, 3 Moderate), and reach `--fail-on` (D82 revised).

- **A second rpm database in an image is reported not read. Affects every release.** Where
  an image held two rpm databases with packages in both, one was read and the other was never
  mentioned: no line on stderr, nothing in `unread[]`, exit 0 under `--fail-on-incomplete`. It
  is now listed in `unread[]` with the database that was read, and the incompleteness gate
  sees it. The same holds for a second rpm database that cannot be read. An empty one, and the
  `var/lib/rpm` link to the relocated database, are not reported. No official image of the 25
  measured has two; the JSON schema does not change (D170 revised).

- **`db verify` and `--verify-db` refuse a database whose index pages are damaged. Affects
  every release that has them.** The check compared what a walk of the database reads with
  the digests its build recorded, and a walk does not check the keys that route a lookup. With
  one such key changed on disk the check passed and lookups came back empty: a scan with
  `--verify-db` reported a vulnerable package clean. Both now also require that a lookup
  reaches what the walk reads, by key and by prefix, and exit 2 with `vulnerability database
  is damaged` when it does not. `db update`, `db push` and `db build --seed` use the same
  check. It adds about 1.3 s to the 6.8 s the published database takes (D173 revised).

- **A scan of an Ubuntu or RHEL kernel package no longer holds gigabytes of memory. Affects
  every release.** A lookup decoded each advisory whole, and one kernel CVE lists every kernel
  flavour of every release with its versions: one Ubuntu 24.04 kernel package cost 4.5 GiB,
  five passed 9 GiB. A lookup now decodes the entries of the package it was asked for: 0.37 GiB
  and 1.75 GiB, and faster (11.7 s to 7.1 s for one). Findings, exit codes and the database
  are unchanged (D67 revised).

- **npm packages installed by Yarn 4's pnpm linker are read. No release is affected: reading
  npm packages anywhere in an image (D180) is not released yet.** With `nodeLinker: pnpm` Yarn
  keeps each package at
  `node_modules/.store/<key>/package/` and links `node_modules/<name>` to it. No manifest of
  that shape was read and no link outside the global npm roots is followed, so an
  application installed this way had none of its dependencies scanned, and the report said
  npm packages were read: lodash 4.17.4 gave no finding where the ordinary layout gives
  nine. A manifest in Yarn's store is now a package, located at its store path (D180
  revised).

- **A Yarn Plug'n'Play loader named `.pnp.js` is reported. No release is affected: loaders
  are named since D180, which is not released yet.** The scan cannot read a
  Plug'n'Play install and says so, but knew the loader by the name `.pnp.cjs` alone. Yarn 1
  with `--pnp` and early Yarn 2 write `.pnp.js`. Both are listed in the npm record's
  `unreadable` and named in the note; no counter or exit code changes (D180 revised).

- **A Go binary packed with UPX is no longer passed over in silence. Affects v0.16.0 and
  later for a binary directly in a bin directory.** Its build info cannot
  be read, and it was dropped as a file that is no Go binary, with the Go record `none` and
  exit 0 under `--fail-on-incomplete`. It is listed in `unread[]` with the reason. An image
  with no package database and nothing else to read is still refused with exit 2, as before,
  and the error now names the executable; `assay scan file:<binary>` says it is packed where
  it said "not a Go executable". See
  "Changed" above for what that means for the exit code (D180 revised).

- **An SBOM package placed under a distribution that uses another package format is reported
  not evaluated, where it had been judged clean or by the wrong records (D198). Affects v0.21.2
  and earlier.** A Debian `libc6` with 20 findings had none, and exit 0 under
  `--fail-on high --fail-on-incomplete`, once the document declared an Alpine operating system
  or its purl said `distro=alpine-3.19`: it was keyed to Alpine and compared with apk rules. An
  apk under a Debian declaration was judged by Debian's records. Such a package is now in
  `skipped[]` with the reason, counted once as not evaluated, and `--fail-on-incomplete` and
  `=target` exit 2. The rest of the document is judged as before.
  - Syft writes such purls for an image that holds a second package manager's database
    (`pkg:apk/debian/busybox...?distro=debian-11.11`). A scan of that SBOM newly exits 2 under
    a strict gate, and loses the findings that were another distribution's.
  - A release of the same format from another vendor still decides the key where D202's
    relation lists the pair: a Rocky purl under a RHEL declaration is judged as RHEL.

- **A file put over an OS package's file is still scanned after a later package install.
  Affects v0.20.0 and later for Python distributions; the other kinds are left to the OS
  inventory only by code that is not released yet.** Where an image's
  author replaced a file an apk or rpm package owns (a jar, a Python distribution, a gem, a
  manifest, a Go binary) and a later layer ran `apk add` or `dnf install`, the rewritten
  package database made every record as new as that layer, the replaced file was taken for
  the package's own, and it was left out of the inventory: on the code that is not released
  yet, the real log4j-core 2.14.1 over an apk-owned path went from 8 findings and exit 1 to
  none and exit 0. The record's own digest
  of the file now decides. A file whose bytes are not the ones the record states has no
  owner, is cataloged and judged, and carries no `ownedBy`. On 16 real images nothing changed,
  and none of the 4,150 digests compared on twelve of them differed. The JSON schema does not
  change (D162 revised).

- **An SBOM package whose own `distro` qualifier names another distribution than the document's
  operating-system declaration is reported not evaluated, where it had been judged by the
  declared distribution's records (D202). Affects v0.21.2 and earlier.** A Wolfi `zlib` with 5
  findings had none, and exit 0 under `--fail-on high --fail-on-incomplete`, under an Alpine
  declaration: it was keyed `Alpine:v3.19` and found in no record. An Ubuntu `openssl` under a
  Debian declaration got 79 Debian findings. Such a document now newly exits 2 under
  `--fail-on-incomplete` or `=target`, the package in `skipped[]` with a reason naming both.
  Rebuilds and subsets stay judged under the declaration: Rocky Linux and AlmaLinux under
  RHEL, Wolfi under Chainguard, BellSoft Hardened Containers under Alpaquita, and SLES and
  openSUSE Leap under each other. An Oracle Linux package under a RHEL declaration, judged as
  RHEL until now, is newly not evaluated, because on a real Oracle Linux 9 image 43 of 409
  findings were lost that way. Another release of the same distribution, a qualifier with no
  release, and SPDX documents are unchanged. Real Syft and Trivy output was unaffected: none of
  127 such SBOMs from earlier reviews changed.

- **SARIF no longer calls a finding Debian has not judged "affected" (D188, D197).** The
  message said `<id> affects <package>` and then that the distribution has not determined
  whether the package is affected. It now says `<id> is recorded for <package>`. The level,
  `fixState` and fingerprints are unchanged.

- **An unrelated SBOM component could remove every finding of an Oracle Linux, Chainguard or
  Wolfi package, with exit 0 (D195). Affects v0.20.0 to v0.21.2.** The matcher read any
  architecture word as the name of the system's CPU, `all` and `any` included, and applied it
  to the whole inventory. A Wolfi `zlib` with ten findings had none once a Debian `tzdata`
  with `arch=all` was in the same SBOM: nothing skipped, exit 0 under
  `--fail-on high --fail-on-incomplete`. Only a word that names a CPU counts now, and only
  for packages under the same ecosystem key.
  - Affected inputs are SBOMs where such a package states no CPU of its own (`noarch`, or a
    purl with no `arch`) beside a component that carries an architecture word its records
    do not name: `all`, `any`, or another CPU on a package of another distribution or
    ecosystem. Image scans were not affected through application packages.
  - Released binaries are affected for Oracle Linux with any database, and for Chainguard
    and Wolfi with a database published since 2026-12-11. Until you upgrade, scan such an
    SBOM one distribution at a time, or scan the image.
  - After upgrading, re-scan those SBOMs: findings that were missing are reported, and a
    gate that passed may fail.
  - A system is the operating-system component a package is listed under, not every package
    of its distribution: an SBOM of two Oracle Linux 9 systems, one aarch64, no longer
    removes the other's findings (this also was wrong in v0.20.0 to v0.21.2).

- **A USN is read as the notice for the scanned release alone (D172 revised). Ubuntu finding
  counts and bands change with no flag changed, once the database is one built after this
  release.** A USN covers several Ubuntu releases and its record lists every release's CVEs. A
  jammy row carried CVEs that exist only on another release, took their rating, and was never
  folded into the per-CVE findings it duplicates: 82 such rows on three Ubuntu images, seven
  banded by a CVE that is not that release's. The notice is now narrowed to the list Canonical
  states for the release, plus any CVE the tracker still calls affected there. Measured by
  simulation: jammy 497 findings to 458, with no per-CVE finding removed and every notice that
  names no CVE kept. A `.assay.yaml` rule naming a USN that now folds matches nothing.
- **A Chainguard or Wolfi record with no counterpart for the other architecture is read for it
  (D184 revised). Affects v0.20.0 to v0.21.2 with a database published since 2026-12-11.** The
  feed writes its records per package and architecture, and for some of them the other
  architecture has none (6,141 aarch64 records and 6,076 x86_64 records in the Wolfi data of
  2026-12-24, 3.3%). Held to its own architecture, such a record was never asked about the
  other: conftest, k9s, delve and runc lost 21 CVEs on x86_64. A record that states where its
  vulnerability ends is now read for both, and the finding's reason says which architecture the
  record is written for. Where both architectures have a record, each still keeps its own. A
  record that states no end (no fix and no last affected version) stays with its architecture,
  so an unfixed vulnerability recorded for one architecture alone is still not reported on the
  other.

- **A Chainguard or Wolfi package is judged by its own architecture's record (D184).** The feed
  publishes one record per architecture, and an amd64 image was judged by the aarch64 record
  as well: 30 rows for 12 (package, CVE) pairs on one image, with the other architecture's fix
  among them. Now 15. `amd64` and `arm64` in an SBOM are read as `x86_64` and `aarch64`.
- **A waiver naming one CVE no longer takes a joined record's other CVEs with it (D171
  revised).** A record that bundles several CVEs and a record that is one of them are one
  finding, since findings group on any shared identifier. The single record made its CVE a
  name of the whole finding, so an ignore rule or VEX statement for that one CVE suppressed
  the finding and every sibling: exit 1 became exit 0. In the published database Arch's
  `openssl` does it, where a rule for CVE-2016-7055 took two other CVEs of AVG-154 out of the
  verdict. The CVE is now waived alone (`findings[].waived`) and the finding is reported until
  every CVE it bundles is waived. Naming a record that is one CVE by its own id (AVG-67, or a
  GHSA id that names one CVE) waives that CVE in the same way. An AlmaLinux or Rocky Linux
  errata, whose CVEs OSV writes in `upstream`, was not read as a bundle at all: a rule for one
  CVE suppressed ALSA-2023:0946 and the seven other CVEs it fixes. It is read as one now (3,232
  ALSA and 2,870 RLSA records). Naming the bundling record's own id still suppresses the
  finding, as D171 says, and so does naming a GHSA id that OSV lists as an alias of another
  GHSA id in the same finding: name the CVE there (`docs/deferred-decisions.md`, Known
  hazards).
- **The fix a finding names clears every record grouped into it (D185, JSON schema 32,
  additive).** `path-to-regexp` 0.1.7 was one row "fixed 0.1.10" for two vulnerabilities, the
  second fixed at 0.1.13. FIXED IN, SARIF's "Fixed in" and the remediation text now name
  0.1.13; JSON adds `advisedFix` beside `evidence.fixed`, which still says what the displayed
  record says. No finding, band or exit code changes.
- **An image with no OS package database is scanned for the application packages it holds
  (D183). An image that was exit 2 can now be exit 0 or 1.** A Go program shipped as one binary
  on `scratch` or a busybox base has no package database, and the scan refused it: "no supported
  package database found", exit 2, for `prometheus` and `node-exporter` among others. Now the
  scan goes on when it read anything else, `inventoryScope.osPackages` is `none`, and stderr and
  SARIF say no OS package was checked. That is for an image with no sign of an OS. One that
  shows a sign of one and no database (an `os-release` naming a distribution, a database made
  only of links, or a database path that is a link out of the image) is `not-read` and an entry
  in `unread[]`, so `--fail-on-incomplete` still fails it. An image in which nothing at all was
  read is refused as before, and so is an RPM distribution without its database.
- **A Go program whose own module carries no version is counted and named (D183, JSON schema
  31, additive). `--fail-on-incomplete` can now fail an image it passed.** A binary no OS
  package installed, such as `/kube-state-metrics`, whose build info gives its main module as
  `(devel)`: the scan compared its dependencies and toolchain and never the program itself, and
  reported every component evaluated. It is now one `notEvaluated` / `targetIncomplete`, and
  the Go record of `inventoryScope.applicationScope[]` lists it under `unversioned` as
  `path (module)`. A binary an OS package installed is unchanged. Reading the version from
  linker flags, as Trivy does, is not built.
- **A Go advisory the Go vulnerability database limits to another platform is no longer a
  finding (D181). Findings and the severity gate can change with no flag changed, once the
  database is one built after this release.** `CVE-2026-56857` (GO-2026-6604), a flaw in
  `os.Root` on Windows, was reported critical 9.8 on every Linux Go binary built by an affected
  toolchain. The Go database states the platform per import (`goos`, `goarch`); assay kept the
  import paths and not the condition. 35 of its 4,889 records carry one, 17 of them for the
  standard library. The condition is now stored and read against the `GOOS` and `GOARCH` a
  binary's build info states. Where the scan does not know the platform (an SBOM, a `go.mod`, a
  binary without build settings) the record applies as before. A vulnerability a GHSA record
  also reports stays a finding, because GHSA states no platform.
- **What is set aside is shown, not dropped: `notApplicable[]`, JSON schema 30 (additive).**
  Each entry is the finding it would have been, with `reason` (both platforms named) and `cause`
  (`platform`). `summary.notApplicable` counts them. The table prints them in their own block,
  `--explain <id>` answers for them, and SARIF carries a notification and no result. They never
  gate.
- The SARIF `assay/inventory-scope` rule description and the gate paragraph of
  `docs/integrations.md` still said an image scan does not read Python packages. It reads them
  (D178, and in any python3 site-packages or dist-packages directory since D180, above), as
  the scan's own note says. Wording only.
- `db build` refuses a Photon, Amazon Linux or Azure Linux document that names another release
  than the one its URL was configured for, and names the file (D199). That is a Photon file with
  another major's `.phN` builds, an updateinfo whose ALAS id names another Amazon Linux release,
  or an OVAL file whose `<evr>` ends in another release's `.cmN`/`.azlN`. Such a document had
  been stored under the configured key at exit 0. Records that name no release are counted on
  each provider's summary line (N-DB-3, N-DB-4, N-DB-5).

- **`db push` no longer publishes a database that lost an Alpine secdb file, or almost all of
  its EPSS or KEV ratings, and `db build` refuses a malformed secdb file (D190 revised).**
  Replaying the 2026-12-14 data with v3.25's community file replaced by `"packages":[null]`, or
  answering 404, built without an error with 142 supplement records instead of 192, and the
  publish guard let it through: the lost rows were under 2% of Alpine:v3.25's advisories. EPSS
  426,203 to 1 and KEV 1,826 to 1 passed too.
  - `db build` fails, naming the file and `ALPINE_SECDB_ENABLE=0`, when a secdb file's
    `packages` list holds a null, an empty object, a `pkg` with no name or no `secfixes`, or a
    version with no identifier, or when one of its objects repeats a key.
  - Each file read and the number of packages it names is recorded in the database metadata
    (`providers.osv.secdb_files`) and in the artifact annotation `dev.assay.secdb-files`.
    `db push` refuses a candidate that did not read a file the published build read, or that
    names more than 5% fewer packages in it (any fall to zero), unless `--force` is given.
    Packages are counted rather than fix pairs because Alpine trims one large package's history
    on its own, which takes 6-9% of a file's pairs. An Alpine key the candidate carries frozen
    (D110) is held like any other, so a release the OSV archive stops covering is refused once
    until `--force`.
  - `db push` refuses an EPSS or KEV count more than 5% below the published one.
  - `db build` does not compare its files with its seed's, so a lost file stops the publish and
    not the build. The JSON scan report, `db status --output json` and `schemaVersion` are
    unchanged.

- A directory or jar scan no longer reports a Java archive's unidentified list from one read
  and its count or hash from another (D196 revised). Each manifest is read once, and a jar that
  changes while it is read is listed in `unread[]` (exit 2) instead of being reported
  inconsistently: with a 24 MiB jar replaced mid-scan, 3 of 28 timed runs had named an
  unidentified unit with none counted not evaluated, exit 0 under `--fail-on-incomplete`.
  `target.manifests[].sha256` and a jar target's `target.sha256` are now the hash of the bytes
  that were parsed. No JSON field changed.
- **A manifest that holds no package its tool would write is no longer read as a clean one
  (D200). A scan that was exit 0 can now be exit 2 under `--fail-on-incomplete`.** Each of
  these had scanned with nothing not evaluated:
  - A deps.json library the runtime target deploys whose type is missing, empty, null or not
    one the .NET SDK writes, and a Composer `packages` entry that names no package (in
    `installed.json` or `composer.lock`), are each one package not evaluated.
  - In a directory scan, a `package-lock.json`, `packages.lock.json`, `Pipfile.lock`,
    `Cargo.lock`, `uv.lock` or `Gemfile.lock` that holds none of its format's package
    containers (`{}`, `null`, an empty file) is listed in `unread[]` with the reason. What
    each tool writes for a project with no dependency still reads as empty, including a
    `Cargo.lock` that Cargo before 2017 wrote as a `[root]` table alone.
  - A NuGet version 3 `packages.lock.json` is listed unread with its own reason instead of
    being read as empty; reading that layout is not built.
  - `poetry.lock` with `package = []`, which Poetry writes for a project with no
    dependency, is read as an empty lock. It had been refused.
  - An installed OS package record with no version (apk, dpkg, pacman, rpm) counts once as
    not evaluated and is not matched, where it had counted as evaluated with one incomplete
    check per advisory naming it (27 for one apk record), or as clean when no advisory
    names it. It still owns its files. The image scan names these records on stderr in one
    line, up to ten names and then how many more; stdout is unchanged.

  No JSON field changed: counts move between `notEvaluated`, `unread[]` and
  `incompleteChecks`, and `packages[]` no longer lists a versionless OS record.
- **The renderers state what the JSON states (D201).** No exit code changes.
  - `--explain` states a finding's fix state when it has no fix (`fix: wont-fix: ...`,
    `not-fixed`, `unknown`, `undetermined`), as JSON, the table and SARIF already did.
  - `--explain` prints the target's end-of-life line on stderr (`note: EOL: ...`) whenever the
    table would print it, so `--fail-on-eol`'s exit 1 has a reason on screen.
  - `--explain` prints a `location:` line for each file a package was read from, and none for
    an SBOM component's placeholder path `sbom`, and an `arch:` line when the package states an
    architecture. The table says beneath it when a row repeats another exactly: findings it
    prints alike, which may differ in what it does not print, such as location or architecture
    (one deb at `arch=amd64` and `arch=i386` in an SBOM), or be one package an SBOM lists twice;
    `--explain` and `--output json` show each.
  - A SARIF result suppressed by VEX or an ignore rule no longer says the advisory "affects" the
    package or names a fix: its message says it is suppressed, by what, and why. Rule id,
    level, locations, fingerprints and the `suppressions` object are unchanged.
- A `requirements.txt` or `uv.lock` below a directory scan's six-level depth limit is named as
  not read and counts as incomplete, like every other lockfile there since 2026-12-07. These
  two kinds had been left out: a pinned Django one level past the limit gave no package, no
  line and exit 0 under `--fail-on-incomplete`, where the same file one level up gave 27
  findings.
- Docs and help text brought back to the code: `docs/operating-envelope.md` (a registry scan
  holds compressed layers in temporary files, up to 2 GiB, since D186; what the depth limit
  and a lost package database do), `docs/compatibility.md` (schemas 22, 29, 34 and 37 were
  not purely additive either; schema 29 took `roots` from the PyPI record as well as the Go
  one), `docs/DESIGN.md` (EPSS and KEV may shrink by 5% at `db push`, not freely; a source
  that rated nothing is refused; what is still not read inside an image), the
  `AZURELINUX_ENABLE` and `NVD_UNTIL_DAYS` help, and `assay db` naming `verify` among its
  subcommands.
- Docs: the README's `--list-all-pkgs` example is the CI command with the flag added, so its
  gates stay; the comparison and operating-envelope pages give the differential's current 30
  targets, 22 with trivy. (D201)
- **Fixes from the Codex review of 3d4d7321. Several can turn a scan that was exit 0 into exit 2
  under `--fail-on-incomplete`:** a blank or padded Composer, npm or NuGet name, a version of
  blanks alone, a TOML lockfile line that is no assignment, an empty `poetry.lock` with no
  `[metadata]`, a null `Pipfile.lock` category or `packages.lock.json` framework, a NuGet
  version 3 lock, a deps.json whose runtime target is not placed, and an SBOM that states one
  rpm source's epoch two ways. Each bullet below names its own.
- **An rpm in an SBOM takes its source's epoch from its own system (D195 revised).** Two Rocky 8
  systems in one SBOM shared one ecosystem key, and an openssl of epoch 2 on one lent its epoch
  to the other's openssl-libs, or took the other's, by listing order: 36 findings and exit 1 one
  way, 1 finding and exit 0 the other, where the systems alone read 24 and 0. Both orders now
  read 24. Where one system lists a source's main package, or one name, at two epochs, the
  package that would borrow the epoch is not evaluated, both epochs in its reason (exit 2 under
  `--fail-on-incomplete`). Epochs are compared as numbers: no epoch, `0` and `00` are one. An
  image's rpmdb is unchanged.
- A CycloneDX listing under one operating-system declaration is no longer folded into a listing
  of the same name and version under another (D195 revised). Folded, the listing that stated an
  architecture gave it to both: a Wolfi zlib read 5 findings with the application as the
  document's subject and 15 with it at the top level. Both read 15. One image listed twice, as
  syft and trivy write it, is still one package.
- **An SBOM's Go packages are matched under the module the document names (D83 revised).**
  A Go package was named from its purl alone. Trivy lower-cases a Go purl
  (`github.com/azure/...` for `github.com/Azure/...`), and syft's source at 1.3.0 and 1.20.0
  puts the path past its third element in the purl's subpath (`.../go-git/go-git@v5.4.2#v5`),
  so the package was looked up under a name no advisory uses and counted evaluated. The
  component's own name is now the module when it agrees with the purl. On a ten-module
  `go.mod`, Trivy 0.74.0's CycloneDX and SPDX documents had 4 of 10 names wrong and 45
  findings; they now give the 47 a directory scan gives. A VEX product for such a package
  matches by the module's own path, or by the document's purl where that differs in letter
  case alone.
- **A Trivy SBOM of AlmaLinux, Oracle Linux, Amazon Linux or CBL-Mariner is evaluated (D166
  revised). Such a scan gains its OS findings; `--fail-on` can newly exit 1.** Trivy names
  these `alma`, `oracle`, `amazon` and `cbl-mariner`, which were no distribution assay knew,
  so every OS package was not evaluated (159 on `almalinux:9`, 188 on `oraclelinux:9`, 106
  and 107 on Amazon Linux 2023 and 2, 69 on CBL-Mariner 2.0, with Trivy 0.74.0). They are read
  as the distributions they name. `redhat` as an OS component's name is read as RHEL, so a
  Trivy report of a RHEL image now names its distribution and end-of-life date, which
  `--fail-on-eol` reads.
- **An rpm's module stream is read from a Trivy SBOM (D84 revised).** Trivy states the module
  label as the purl qualifier `modularitylabel` and as a property; neither was read, so a
  modular rpm had no stream and was not evaluated: 8 of the 291 rpms of `ubi8/nodejs-18`, now
  all evaluated, with 6 more findings. A component that states two different labels is not
  evaluated, in CycloneDX and SPDX alike.
- **A Trivy SPDX document's OS packages are judged through their source package (D84
  revised).** Trivy's SPDX states the source in `sourceInfo`, which was not read, so a
  subpackage was looked up under its own name alone: `debian:12.4-slim` gave 40 findings from
  Trivy's SPDX and 370 from its CycloneDX. Both formats now give the same findings (Debian
  370, CBL-Mariner core 151, `ubi8/php-74` 7,576). apk packages in a Trivy SPDX document are
  still not evaluated, and say so: their purls name a release and no distribution.
- A CycloneDX `file` component that states a purl is read as a package (D83 revised). It was
  dropped, uncounted, with the purl-less file listings syft writes. One whose purl is
  `pkg:generic`, as cdxgen writes for an executable, is still a file listing.
- An SBOM whose repeated component references would add more than 1,048,576 edges to the
  ones it states is refused, exit 2 (D124 revised). A document of a few kilobytes, with
  thousands of components under one reference, had asked for gigabytes.
- **VEX: a tag stated by either identifier of an image product narrows the statement (D121
  revised).** `"@id": "ghcr.io/org/app:1.0"` beside a repository-only purl applied to every
  tag, so a `not_affected` written for 1.0 suppressed the finding on 2.0. The `@id`'s tag
  counts when it names the purl's repository; a product label or another repository's tag
  adds nothing.
- SARIF: two installs of one package that differ only in architecture, or only in purl, are
  two alerts (D55 revised). They shared one fingerprint, so a waiver on one read as a waiver
  on both. Both fingerprint values change for those results alone, and code scanning shows
  them as new alerts once.
- SARIF on Windows: a finding in a Java archive or Go binary target points at the file the
  run-level results point at, `file:///C:/work/app.jar`, where it named
  `C%3A%5Cwork%5Capp.jar` (D55 revised). Fingerprints do not change.
- An `.assay.yaml` with no rules in it, empty or with its last rule commented out, is a
  configuration with no rules (D102 revised). It failed with `parse ignore config
  .assay.yaml: EOF`, and because the file is found by itself, every scan in that directory
  exited 2.
- Table output: the severity colour covers the severity cell on a row with non-ASCII text
  before it (D107 revised). Piped output is unchanged.
- SPDX: a package refused for its format (D198) shows the purl that was refused, and its type,
  whichever purl of the package was written first. With the other purl first the report had
  named that one beside a reason about the refused one. No count or exit code changes.
- `db build` refuses an Alpine secdb file whose package name, version key or identifier is null,
  blank or has white space around it, naming the file and `ALPINE_SECDB_ENABLE=0` (D190
  revised). A null or blank identifier had built green with the package still counted, so the
  publish guard did not move while v3.25's community file lost 125 of its 198 supplement rows
  (192 supplement records to 142). None of the 47 files of 2026-12-14 holds one. A file that
  keeps its packages and loses some of their fixes outright is still not seen.
- `db push` refuses a database whose Alpine secdb file still names its packages but more than
  5% fewer of them name a CVE fix than in the published build (D190 revised 2026-12-16). CVE
  rows rewritten into other identifiers, or fixed versions turned into "0", in 52 of v3.25
  community's 512 such packages had built and published. The count is recorded beside the
  package count (`providers.osv.secdb_fix_bearing`, annotation `dev.assay.secdb-fix-bearing`;
  10,293 of 10,451 packages on 2026-12-14); `secdb_files` is unchanged, and the artifact
  published today, which has no such record, compares nothing. A file whose packages each keep
  one CVE fix while losing others is still not seen.
- A cdxgen `-t os` document (cdxgen 13.5 and later) has its OS packages evaluated. On cdxgen
  13.10.1's document of a Debian 12 container none of the 413 deb packages was evaluated, and
  none of the 301 rpm packages of a RHEL 9 one; both exited 0 with no gate. Each now agrees
  with a scan of the image it was taken in, package for package: 390 of 390 deb packages at
  the same version, 295 of 301 rpm packages. The other six are module builds whose stream the
  document does not state, and are still counted not evaluated. Four readings changed:
  - An operating-system component whose name is no distribution this build knows, and that
    carries no `syft:distro:id`, declares no operating system even when it has a version.
    cdxgen lists the running kernel image as one, named `os-image`, and it had switched every
    package's own `distro` qualifier off. An ID Syft states, and a known distribution at a
    release with no advisory key (`debian` `sid`), are the document's operating system as
    before.
  - `distro=redhat-<version>` is read as RHEL. Beside a declaration of another distribution
    it is held to D202 as `rhel-<version>` is.
  - An epoch written in a purl's version and again in its `epoch` qualifier
    (`dbus@1:1.12.20-10.el9_9.1?epoch=1`) is one epoch; it had read
    `1:1:1.12.20-10.el9_9.1`. Two different epochs leave the package not evaluated, in
    CycloneDX and SPDX.
  - The source package is read from cdxgen's `cdx:deb:source` and `cdx:rpm:sourceRpm`
    properties where the purl names none.

  The older spelling (cdxgen up to 13.4.0; 12.9.3 is still npm's `latest` of
  `@cyclonedx/cdxgen`) puts no `distro` qualifier, no source and no rpm release in a purl.
  Its OS packages are reported not evaluated, as before.
- A Trivy CycloneDX document's rpm packages are judged through their source package. Trivy
  states it in the `aquasecurity:trivy:Src*` properties, which were read for deb and apk only,
  so an rpm subpackage was looked up under its own name alone and counted evaluated. On a real
  `trivy vm` document of Rocky 9, 421 of 421 rpm packages state a source and none was read;
  `openssl-libs` 3.0.7-24.el9 showed 2 of the 12 findings its source `openssl` has. The source
  version is Trivy's version-release, and its epoch is placed from the document's other
  listings (D153), with none on Azure Linux and Photon keys. The epoch Trivy writes beside it
  is the binary package's and is not used: read as the source's for a few hours of
  2026-12-23, it gave a patched `ubi8/php-74` 10 false perl findings. The purl's own
  `upstream` qualifier is still kept over it.
- A PyPI build with a local version label (`torch 2.0.0+cu118`) is matched by a record that
  lists its public version or ends at it with `last_affected`. PEP 440 orders `2.0.0+cu118`
  above `2.0.0`, and that order was used for "is listed" and "at most" as well, so the build
  was judged not affected and nothing was counted. The local label is now left out of those
  comparisons when the record's version has none, which is PEP 440's own matching rule. An
  exclusive `fixed` bound is unchanged: `2.0.0+cu118` is still fixed by `2.0.0`.
- A `pnpm-lock.yaml` key that begins with a registry host
  (`registry.npmjs.org/lodash/4.17.20`, which pnpm up to lockfile version 6 writes for a
  package resolved from another registry than the project's own) is read as the package its
  entry names. The host had stayed in the name: lodash 4.17.20 was cataloged as
  `registry.npmjs.org/lodash`, counted evaluated and matched by no advisory. An entry whose key
  holds a host or a path and that states no matching `name:` is now a counted skip, so such a
  lockfile exits 2 under `--fail-on-incomplete` where it had exited 0.
- `db status` names the digest of a database pulled by digest once. The `pulled:` line had
  printed `repo@sha256:…@sha256:…`.
- `db push` publishes one database under one layer digest. The same unchanged database had
  reached a registry under three digests in twelve pushes: the compaction before packing let
  bbolt lay two buckets out in map order. The content was the same each time (`db verify`
  passed), but a republish could need a new signature. The compaction now commits before each
  bucket. The first publish after this change has a new digest even if the data is unchanged.
- `db push` no longer holds the database and its gzip in memory while packing (9.3 GB on a
  7.5 GB database, 59 MB now). The layer's bytes are the same.
- **`db build` no longer records an NVD window it did not read as covered (D65 revised).** A
  200 answer with `totalResults: 0` was taken as the window's content: nothing was stored, the
  coverage bound moved to the request's end, and the next delta resumed past ratings nobody had
  read. An empty answer is now asked for again and then fails the build in two cases: for a
  window of 24 hours or more that ends within 24 hours of the run, and from any page after one
  that held records. A window that closed more than 24 hours before the run may still be empty
  at its first request, because NVD filters on each record's current `lastModified` and an old
  period empties as its records are edited again (every window sampled between 2022-01 and
  2023-08 answered 0 on 2026-12-23); refused, such a slice would have ended the backfill.
- `db build` fails when Red Hat's or SUSE's `changes.csv` holds no rows (D135 revised). The
  file lists every document the feed publishes, so an empty one is a failed download. It was
  read as "nothing changed since the archive", and the build went on from the archive alone.
- A KEV entry whose `cveID` has a space before or after it is stored under the CVE it names
  (D86 revised). Stored as written it was a rating no finding names, and `--fail-on-kev`
  passed the CVE over.
- `db push` names everything a failed check lost, where it named the first loss (D28
  revised): the total, each missing provider and ecosystem, and each key that fell, in the
  refusal and in a forced push's warning. What is refused is unchanged.
- **`db push` refuses a database whose advisories are older than the published ones (D28
  revised).** A `--ratings-only` build carries its seed's advisories under its own build time,
  so one seeded from an older artifact than the tag holds passed the build-time check and
  would have put older advisories over newer ones. The manifest now states when the
  advisories were built (`dev.assay.advisories-built-at`), and a candidate whose advisories
  are the earlier is refused; `--force` lifts it. A tag published before the annotation is not
  compared on it.
- `db build --seed <reference>` fails when the reference is not there (D60 revised). The
  fallback to the previous schema's tag is for this binary's own schema tag alone. Given a
  digest or another tag that did not exist, the build had been seeded from the previous
  schema's database and exited 0.
- The workflows that publish (`db-publish`, `db-backfill`, `db-sign`) run from `main` only
  (D138 revised). Dispatched on another ref, the publishing job stops in its first step, and
  the run writes nothing to `status.json` and opens no issue.
- A Rocky Linux or AlmaLinux module whose name begins with a digit is read whole (D82
  revised). `389-ds:1.4` was read as `ds:1.4`, a stream no package states, so 389-ds-base on
  Rocky Linux 8 or AlmaLinux 8 with that module installed matched none of its module records
  (24 records in the two archives as measured on 2026-12-23). Takes effect with the next published
  database.
- Oracle Linux: two advisories that fix one package for one CVE at versions rpm reads as
  equal (`5.el9_4`, `5.el9.4`) are both kept (D144 revised). One was dropped, and which one
  changed from build to build. No such pair was found in the published database.
- `db push --force` no longer publishes past every check when the published manifest holds an
  annotation that does not read. That case had been treated as a comparison that could not be
  made: refused with no remedy, and under `--force` published with one warning that named no
  loss, while a secdb file's lost packages went out. The comparison now runs against the
  database in the published layer. A refusal, and a forced push's warnings, name every check
  that failed and not the first one; a forced push past a registry that could not be read says
  that no comparison was made. Each metadata error names its annotation.
- `db build` trims the Photon (`cve_id`, `pkg`, `res_ver`, `status`) and Amazon Linux (update id)
  fields its release check reads, as Azure Linux's `<evr>` already was (D199 revised). A padded
  `8.0.2-1.ph3 ` or ` ALAS2023-...` of another release had been stored under the URL's release;
  it is refused now. No live row carries such white space, so today's database is unchanged.
- **An image with two dpkg or two apk databases is read from the one that holds packages, and
  the other is reported (D170 revised). `--fail-on-incomplete` can newly exit 2.** The rule
  rpm databases have had since 2026-12-16 now holds for the other two formats. A distroless
  image with a one-package `status` file written over its `status.d` went from 119 findings to
  0 with nothing said, and a Wolfi image with a one-record `lib/apk/db/installed` over its
  database at `usr/lib` from 123 to 0. The second database is now listed in `unread[]` when it
  holds a package the inventory lacks or does not read; one that records nothing the
  inventory lacks is not listed. An image with an empty `status` file beside a `status.d`, or
  an empty apk database beside a real one, is scanned where it was exit 2.
- **An image scan's `--timeout` holds inside one layer entry (D112 revised).** The deadline
  was asked only between entries, so an entry that declares a terabyte of a Go binary, a Java
  archive or a runtime's version text kept `--timeout 2s` waiting 26 s, and a larger one
  indefinitely. It is now asked at least once per MiB read; the same images return in 2.0 to
  2.4 s.
- An image entry whose name is longer than 4,096 bytes is not looked at, and a link whose
  target is longer than 4,095 bytes is not followed (D112 revised). Both are listed unread.
  Resolving them had cost up to 38 s for one name.
- A package database whose file lists spell more than 512 MiB of paths, or whose records
  share overflow pages to hold more bytes than the file itself, is refused (D112 revised). A
  200 KB database could ask for memory without a bound.
- **A Go binary in an image whose build info is there and does not parse is listed unread
  (D180 revised). `--fail-on-incomplete` can newly exit 2.** It was taken for a file that is
  no Go binary and dropped without a word. A binary whose build info `debug/buildinfo` cannot
  locate, such as one without its section header table, is now read.
- An image scan reads a Python distribution installed as an egg directory,
  `<name>.egg/EGG-INFO/PKG-INFO` (D178 revised). A zipped `.egg` is still not read.
- A universal (multi-architecture) Go binary with a slice that runs past the end of the file
  is read for the slices that fit, and the other slice is named and counted (D181 revised).
- `requirements.txt`: a line ends where Python ends it (D38 revised). A file written with
  bare carriage returns was read as one line, so a pinned requirement after a comment was no
  package.
- **A `Gemfile.lock` with a merge conflict in it is not read (D200 revised).
  `--fail-on-incomplete` can newly exit 2.** Each conflict marker ended the list of gems
  before it: a conflicted lockfile of 62 findings scanned as 0, exit 0. The file is now
  listed unread with the marker's line, as Bundler itself refuses it.
- An image directory that an upper layer replaced by a link is no longer read from the layers
  below (D54 revised). dpkg's `status.d` and journal, pacman's database and Bitnami's markers
  had been read as a stale copy: an image whose pacman database moved behind a link scanned as
  its old inventory, exit 0, and now ends with exit 2. What is behind such a link is still not
  read.
- A directory scan reads `gems.locked` and `packages.<project>.lock.json`, the other names
  Bundler and NuGet give their lockfiles (D69 revised). Neither was looked for.
- **A Java archive whose `pom.properties` holds an unresolved Maven expression names no
  package (D196 revised).** With `version=${revision}` it was cataloged under that text:
  log4j-core gave 3 of its 8 findings, without Log4Shell, and counted as evaluated. It is now
  counted not evaluated and listed in `unidentifiedArchives[]`.
- **A lockfile that is not what its tool writes is no longer read as a clean one (D200 revised).
  Exit 0 can become exit 2 under `--fail-on-incomplete`.**
  - A line in `poetry.lock`, `Cargo.lock` or `uv.lock` that is neither a table header nor
    `key = value` makes the file unread: `package = []` followed by `invalid input` had been an
    empty `poetry.lock`, exit 0.
  - A `poetry.lock` with no `[[package]]` must carry the `[metadata]` `lock-version` a current
    Poetry writes, or the `[metadata]` of Poetry 1.0.0 to 1.0.5 (see Fixed); `package = []`
    alone is unread. One written with a tab inside the brackets
    is read as empty now (exit 2 to 0).
  - A `Pipfile.lock` category that is `null`, a `packages.lock.json` framework that is `null`,
    and a NuGet version 3 `packages.lock.json` that also carries `dependencies` are unread. The
    version 3 lock with a package had been read with one finding, exit 1.
  - A deps.json whose `runtimeTarget` is missing or names a target the document does not hold
    has every target held against `libraries`; a deployed library none lists counts once not
    evaluated, where it had been passed over, exit 0.
- **A blank or padded name or version is judged by its format (D200 revised).** A Composer, npm
  or NuGet name of spaces, or padded with them, had been cataloged and matched nothing, exit 0;
  it is counted not evaluated (exit 2 under `--fail-on-incomplete`). A padded Composer or npm
  version is read as the trimmed one, as those tools read it: an npm `lodash` at ` 4.17.20 `
  went from ten incomplete checks to four findings. A version of blanks alone is no version in
  every reader, an apk record's included. Other formats keep a padded name or version as written.
- **A package in a nested Java archive names its nesting levels: `locations[].entryPath`, JSON
  `schemaVersion` 42, additive (D201 revised).** An entry named `a.jar!b.jar` and `b.jar`
  inside a nested `a.jar` had one location string: two byte-identical findings, one SARIF
  fingerprint and identical `--explain` lines. `path` is unchanged. The matcher's location key,
  SARIF (`logicalLocations`, and a new fingerprint only for results that had collided) and
  `--explain` (`(nested entries ...)`) read the levels. No exit code changes; a location outside
  a nested archive, and every fingerprint that had not collided, is unchanged.

### Security

- **Registry errors no longer repeat a credential or a signed address (D118 revised). Affects
  every release for `db update`, `db build --seed` and `db push`, and v0.9.0 and later for a
  scan.** Those commands could print the output of a credential helper that failed, which can
  be the login itself, a piece of a `DOCKER_AUTH_CONFIG`, and the address a registry
  redirected a request to, its signature included; the status publisher wrote the same text
  into the public `status.json`. A scan printed the address too, and a login or a query typed
  into the target. None of these is printed now, nor is a refusal body that is not in the registry's
  own format: its status is shown. If a log of such a failure is kept, rotate the login in it.
  Still shown: an address's path, what a credential helper writes to its stderr on a terminal,
  and a target that starts as a file's path does.

- `golang.org/x/net` 0.56.0 → 0.57.0 and `golang.org/x/text` 0.38.0 → 0.40.0, for GO-2026-5026
  (`x/net/idna` accepted ASCII-only Punycode labels it should reject) and an infinite loop on
  invalid input in `x/text`. Both were reachable only from `cmd/scandiff`, which normalises a
  source URL's host; the `assay` binary does not import them. The bump raises `golang.org/x/sys`
  0.46.0 → 0.47.0, which the `assay` binary does link (Windows terminal colors and final paths).

## [0.21.2] - 2026-12-09

### Changed

- Table output: under the summary line, a scan with at least one finding prints the count per
  severity, `by severity: 1 critical, 2 high, 0 medium, 4 low, 0 unknown`. The five bands are
  always printed and `none` is added only when a finding carries it, so the line adds up to the
  finding count. The line is printed in a pipe or a file too, so table output of a scan with
  findings is one line longer; the summary line itself, the exit codes and the JSON report are
  unchanged. (D107 revised)
- Table colors: a low finding is cyan. Low and unknown were both dim, so an unrated finding
  looked like a low one. Colors still appear only on a terminal with `NO_COLOR` unset or empty.

### Fixed

- `assay --help` and `assay scan --help` listed Python among the application packages an image
  scan does not read; since D178 the Python packages in the standard site directories are read,
  as the scan's own stderr note says. The help also gave `--platform`'s default as "this host's
  platform"; it is linux on the binary's architecture, as the README says. Help text only: no
  behaviour changed.
- README: the Python site directories an image scan reads include `usr/local/lib64`, and the
  install paragraph states the installer's real order (download the asset, verify the signature
  and the checksum, then install).
- README: the demo image is regenerated from a captured run of `assay scan alpine:3.19`
  (`scripts/make-demo-svg.py`). The 2026-08-27 image had six columns where the table has seven
  (`ALIASES`), none of the stderr lines a terminal shows, no EOL or coverage line, an
  "...and 4 more" line the binary never prints, and an abridged `db status` whose shape the
  command no longer has. The new image shows the run as it is, wrapped at the terminal's width,
  and places each column by position so a renderer that collapses repeated spaces keeps the
  table aligned. It shows the `by severity` line above, which v0.21.1 does not print.

## [0.21.1] - 2026-12-09

### Changed

- `install.sh` and `install.ps1`: a download that fails names the URL and points at the README's
  "If GitHub downloads time out" section. A connection the network reset while the release
  archive was fetched printed only `curl: (35) ... Connection reset by peer`, which read as a
  broken release. The downloader's own message and exit code are unchanged, nothing is retried
  (`scripts/recover-install.py` already retries at the asset host's other addresses), and an
  install from `ASSAY_RELEASE_DIR` prints no hint. The hint is in the installer from
  v0.21.1 on; the v0.21.0 installer does not print it.
- README: Quick start is the two commands a first scan needs, `assay db update` and
  `assay scan alpine:3.19`. The eight-line CI example is its own section, "Gate a build in CI",
  with a table of what each line and option adds. No command or option changed.

## [0.21.0] - 2026-12-09

### Changed

- A target with Alpine packages states what they are assessed against (D179): "Assay's Alpine
  assessment covers the fixes the distribution has published. A CVE with no recorded fix may
  exist." Assay's database holds the fixes Alpine has published. Alpine's own data also carries,
  under `secfixes["0"]`, statements that a package was never affected by a CVE (busybox
  `CVE-2021-42373`); the database does not hold those statements. A fix Alpine has published for
  the same package and CVE is held and judged like any other (Alpine 3.25 zlib `CVE-2026-22184`,
  listed under both `"0"` and `1.3.2-r0`). What has no record to match is a CVE with no published
  fix; on a supported Alpine 3.25 image two busybox CVEs with no fix there were measured while
  the scan reported no apk finding. The statement is a `note:` on stderr for table, JSON and
  SARIF runs, `assessmentScope[]` in the JSON, an `assay/assessment-scope` note-level result and
  notification in SARIF, and a `scope:` line under an Alpine finding in `--explain`. It describes
  the data, not the scan: it appears for a release the database does not carry too, and changes
  no finding, no counter and no exit code. JSON report schema 28 (additive).
- The weekly scanner differential: a `grypeOnlyAdjudicated` entry states exactly one of
  `vendorFixed` and `vendorNotAffected`, the vendor's reason the owning package never carried the
  code, for a tuple with no fixed version to name. ubuntu2204 lists `CVE-2022-0563` that way:
  Canonical builds `chfn` and `chsh` from `passwd`, and in the pinned image both files are
  `passwd`'s, not `util-linux`'s, whose `/usr/bin/getopt` grype read the version from. The target
  is back to `ok`. This changes only the project's own CI, not the binary.

### Fixed

- SARIF: a result about the whole scanned target points at the file that was scanned (QA
  2026-12-08). The target was written into `artifactLocation.uri` as typed, so the SBOM
  `clean Alpine #1.cdx.json` parsed as the path `clean Alpine ` and the fragment `1.cdx.json`, and
  a Windows drive path as the scheme `c`. The not-evaluated results for components with no purl or
  version, `assay/frozen-data`, `assay/inventory-scope` and `assay/assessment-scope` all did this.
  A file or directory target is now a URI reference whose path decodes to the path, with a Windows
  drive or UNC path under the `file` scheme; a registry reference is unchanged, and a
  `docker-archive:` or `oci-dir:` target keeps its prefix with the path encoded. A path with
  nothing to encode is written as before, except on Windows and except that a `sbom:`, `dir:`,
  `file:` or `jar:` prefix is no longer part of it. A Windows extended-length path (`\\?\C:\...`)
  is written as the drive or UNC path it names, a drive-relative path (`C:sbom.json`) or a rooted
  one with no drive is resolved first, and a POSIX path that starts with two slashes is written
  under the `file` scheme with an empty host, as is a UNC path whose server cannot be a URI host
  (`localhost` among them), so none of these resolves to another file or to a host. On
  Windows the path a location would carry is now opened both as Win32 reads it and as written,
  and written only when both are the file the scan read; otherwise the file's own final path is
  tried. So `bill.cdx.json.` typed with no `\\?\` prefix is located by the file that was read,
  and a volume-GUID path under its drive letter. A name only the `\\?\` prefix reaches, one
  ending in a dot or a space, has no URI that opens the same file in Python, Node and .NET
  alike (measured: each form opened `bill.cdx.json` in at least one of them), so its results
  about the target carry no location, and a notification in the run and a line on stderr say so
  when the run has such a result. An `oci-dir:` target keeps its `@` selector on the path that
  is written, unless that path with the selector is read back as a directory of its own
  (`layout@stable.` beside a directory `layout@stable`), which gets no location. A location
  says which target a result is about and is not a way to scan it again: `docs/compatibility.md`
  shows how to scan the same image again from the digest and the platform the report records.
- The weekly scanner differential refuses a `grypeOnlyAdjudicated` entry whose `vendorFixed` or
  `vendorNotAffected` is only whitespace (QA 2026-12-08). `"vendorNotAffected": "   "` had been
  taken as a stated reason and left the tuple uncounted; it is now a configuration error, as an
  entry with neither already was. The other required fields are held the same way, and `source`
  must be an https URL that names a host: `https://`, `https:///ubuntu.com/...` and a URL pasted
  twice had passed a prefix check. The host is a name, an IPv4 address that is a valid one
  (`256.256.256.256` is refused) or a bracketed IPv6 address; a port, when written, is a number
  from 1 to 65535, so `https://ubuntu.com:443/...` is the same source as the URL without it.
  The rule is one-sided: a host a browser's URL parser refuses is never accepted. The host is
  put through IDNA (UTS #46) and taken only in a form that leaves it unchanged, so an
  internationalised name written the ordinary way passes (`안녕.example`, or its `xn--` form,
  label by label, so `예시.xn--3e0b707e` is the same host as `예시.한국`),
  and `256.256.256.0ｘ10` with a fullwidth x, a label that mixes Hebrew and Latin and an `xn--`
  label that is not the encoding of its own name are refused. A host with a right-to-left
  character or a joiner is refused outright, as is one written with characters a browser would
  fold (fullwidth letters, the ideographic full stop). Checked against a browser parser over 2.3
  million hosts: none accepted that it refuses. This adds `golang.org/x/net` as a direct
  dependency, used by this tool alone. This changes only the project's own CI, not the binary.

## [0.20.0] - 2026-12-07

### Changed

- The weekly scanner differential (QA 2026-12-07): a target may list `grypeOnlyAdjudicated`
  tuples, grype-only application matches traced to the OS package that owns the file and found
  fixed there, each with the owning package and version, the vendor's fixed version and the
  source. The ceiling does not count them and prints each; one matches only its exact type, name,
  version and CVE, and only when every match behind the tuple is covered; one that matches
  nothing is printed for removal. A breached ceiling names the tuples it counted. ubuntu2204 lists
  six (grype's binary cataloger reading upstream gzip 1.10 and util-linux 2.37.2 from patched
  dpkg builds); CVE-2022-0563 is not listed and stays counted. `truthset` exits 2 when a family
  judged no affected label or no clean one, naming it; a family that lost only some labels to
  their `validFrom` gets a note. These change only the project's own CI, not the binary.
- Images: Python distributions in the interpreter's standard site directories are read (D178):
  each `*.dist-info/METADATA`, `*.egg-info/PKG-INFO` and single-file `*.egg-info` directly in a
  `python3*` `site-packages` or `dist-packages` under `usr/lib`, `usr/lib64` or `usr/local/lib`,
  less the distributions an OS package installed (D162), which the distro's advisories already
  judge (QA 2026-12-07). A requests 2.20.0 wheel there had scanned with PyPI `not-read` and exit 0
  under `--fail-on-incomplete=any`; its four CVEs are now reported with the fixed versions Grype
  and Trivy give. A virtual environment elsewhere and Java are still not read, and the scope
  sentence says so. JSON report schema 27 (additive, no new field): `applicationScope` names
  `PyPI` as `read` or `none` with its roots.
- The weekly scanner differential prints `maxFindings` and `trivy.maxFindings` as `info:` lines
  instead of failing on them; it judges only the ceilings that count a disagreement,
  `maxAssayOnlyFixed` and `maxGrypeOnlyApp` (D177). The nightly gates on the Build step's memory:
  `GOMEMLIMIT=12GiB`, with its memory sampled into the log. These change only the project's own
  CI and nightly, not the binary.
- JSON report schema 25 (additive): `provenance.policy.verifyDb` records whether `--verify-db` was
  given (QA 2026-12-02 G7). It records the request. A database that fails the check still ends the
  scan with exit 2 before any report, and the sidecar names the cause.
- Provenance sidecar schema 2: `reportSchemaVersion` names the report schema its `provenance`
  follows, on every run: table, SARIF and explain runs, and runs refused before any output (QA
  2026-12-03 K5). A schema 1 sidecar cannot say this; see docs/compatibility.md.
- SARIF: every result carries `primaryLocationLineHash`, the only fingerprint GitHub code scanning
  matches alerts by, with Assay's own fingerprint as its value (QA 2026-12-03 J3). Before this, an
  image path such as `/var/lib/dpkg/status` or an SBOM component left GitHub nothing to track an
  alert by. For a location the upload action can read in the checkout, the action logs that its own
  hash differs and keeps Assay's.
- The `truthset` report is schema 4 (additive): `databaseBuiltAt` and `toolCommit` name the database
  and build a run scored. `docs/compatibility.md` is updated.
- Docs: waived findings and GitHub code scanning (QA 2026-12-03 L8). The READMEs and
  `docs/integrations.md` no longer say GitHub shows waived findings as dismissed, nor do the
  roadmap's D102 (en and ko) or the SARIF renderer's comments. A waived finding
  stays a SARIF result at its level with a `suppressions` entry; whether GitHub closes the alert is
  GitHub's decision. The guide shows how to upload only the active results.
- Docs: `status.json` (QA 2026-12-03 H10). `docs/integrations.md` now describes `published` as the
  last observation. Consumers check `publishedError` and `published.observedAt` before trusting
  `signed`, with examples for a current observation, a previous one, and none.
- `db status --output json` schema 2 (additive): `providers[].frozen[].basis` (reason, `uncertain`,
  withdrawals recorded and kept, and `vanished`, the advisories that left the key with no
  withdrawal) and `providers[].retired[]`, the keys retired because nothing under them was left to
  carry (QA I4, QA 2026-12-04). The JSON carries every basis. The text output prints a `basis:`
  line for a freeze that is uncertain or records a withdrawal or a vanished advisory, and a
  `retired:` line for each retired key; a plain freeze is on the `frozen:` line alone.
- Release notes are the tag's CHANGELOG.md section, extracted by `scripts/release-notes.py`, instead
  of GoReleaser's list of commit subjects; a tag whose section is missing fails before the build.
- NVD ratings now say who scored each CVSS vector. NVD distributes NIST's own score next to a CNA's
  score. Before this change both were filed under "NVD", so CVE-2023-52636 showed one row, NVD 8.2
  high, and NIST's 5.5 could not be recovered. Each metric's scorer (`nvd@nist.gov`, or the CNA's
  address or UUID), its type (`Primary` / `Secondary`), version, vector and stated score are now
  stored. The JSON report shows them as `findings[].ratings[].assessments` (report schema 26,
  additive). `--explain` and SARIF help text show them as `scored by` lines. The rating's band, and
  the gate, are still the highest across the vectors, so verdicts and exit codes do not change. A
  database built before this change still scans, and its NVD rows carry no `assessments` key. In a
  seeded build, a CVE gains attribution only when NVD returns it again, or on a reconciliation
  build. (QA 2026-12-04 H5, D27 revised)

### Fixed

- Database builds (QA 2026-12-07, D110 revised): a seed that was uncertain and recorded nothing
  that could be why (any seed built before `vanished` existed) keeps its doubt when a withdrawal it
  recorded is re-issued; an advisory recorded as vanished and withdrawn upstream later moves to
  `withdrawn` with its date, on a frozen key and on a retired one; an entry-level freeze records
  the advisories it dropped with no withdrawal as `vanished`, uncertain, as its log already said;
  and a retirement's log counts and names tonight's advisories, with earlier builds' counted apart.
  Scan verdicts are unchanged.
- Directory scans (QA 2026-12-07): a lockfile below the walk's six-level depth limit is named as
  not read and counts as incomplete (`--fail-on-incomplete=target` exits 2). The walk looks there
  for names only, bounded at 32 levels and 100000 entries; the same npm lockfile had scanned with 4
  findings at depth 6 and silently at depth 7. A `package.json` below a lockfile is resolved by it
  only when the lockfile (or, for yarn.lock, the root `workspaces`) lists it as a workspace member,
  so an independent app under a root lockfile gets the "not read" note it already got beside a
  sibling's. A `package-lock.json` beside `npm-shrinkwrap.json` is named as ignored and not read,
  as npm ignores it; a stale one had failed CI on 4 lodash advisories.
- SBOMs: a purl that states one qualifier twice with different values
  (`arch=aarch64&arch=x86_64`) is not evaluated, with the qualifier named, in CycloneDX and SPDX
  (QA 2026-12-07). It had been read first-value-wins, so an Oracle LibRaw purl scanned clean in one
  order and with two ELSAs in the other, both counted as evaluated; `--fail-on-incomplete=target`
  now exits 2 in either order. The same value repeated is read as one. In SPDX, two purls of one
  package that name different architectures are a contradiction too.
- Debian and Ubuntu images: dpkg's journal (`/var/lib/dpkg/updates/NNNN`) is applied over
  `status` as dpkg reads its own database, so a package installed or removed after the last
  checkpoint is reported as it is (QA 2026-12-03 L1). A curl held only in the journal had scanned
  clean. A journal dpkg would refuse is reported not read, with the reason
  (`--fail-on-incomplete=target` exits 2); `tmp.i` and other non-numeric entries are ignored, as
  dpkg ignores them.
- OpenVEX: of two documents with one `@id` and author, only the newest revision is applied
  (`version`, else `last_updated`), whichever order `--vex` gives them in (QA 2026-12-03 L2, D104
  revised). A withdrawn v1 given after its v2 had brought a Critical waiver back. Two revisions that
  tie with different content conflict, and neither suppresses.
- OpenVEX: a product's `hashes` scope it to one build (QA 2026-12-03 L3, D104 revised). It
  suppresses a jar's finding only when the jar file's SHA-256 is the one named; a statement
  issued for jar A had waived jar B of the same Maven coordinate. A package whose hash the scan
  did not compute (a nested jar, an SBOM component, an image package) is not waived by a
  hash-scoped statement.
- Waivers of one CVE of a notice (D171 revised, QA 2026-12-03 A1, K1, A4, I6): a USN's
  `UBUNTU-CVE-...` spelling and an Arch AVG's CVE aliases are read as the CVEs the notice bundles,
  so waiving one no longer suppresses the notice and its siblings (an Arch Medium waiver had hidden
  a High). A waived CVE's KEV listing and EPSS score no longer trip `--fail-on-kev` /
  `--fail-on-epss` or count in `knownExploited`. SARIF no longer says a fully waived result is
  "reported for the other CVEs it bundles".
- An image-scoped OpenVEX statement now waives only the image it names. An image product's `arch`,
  `os` and `platform` qualifiers are held to the platform the scan selected, so a statement that
  scopes an index digest to `arch=arm64` no longer waives that index's amd64 image (QA 2026-12-02
  B1).
- An image product that names a digest in either its `@id` or its `identifiers.purl` is judged by
  that digest. A tag written beside the digest no longer carries the waiver to the next image pushed
  under that tag (QA 2026-12-03 I1).
- `pkg://type/...` is read as `pkg:type/...` (ECMA-427 §5.6.1), both in SBOM purls and in VEX
  products. An image product spelled that way had stopped scoping its statement, and a package
  product spelled that way never retracted an older waiver (QA 2026-12-02 E5).
- A VEX product purl that repeats a qualifier key is refused with a warning, and so is a finding
  purl that does. Such a purl is invalid (ECMA-427 §5.6.6), and it had waived or kept a package
  depending on the order of its values. An image product refused this way still scopes its
  statement, to no target (QA 2026-12-02 E9).
- A VEX product written as `docker://alpine` names `docker.io/library/alpine`, the same image as
  `docker://library/alpine`. It used to be refused, which left the retraction it carried unapplied
  (QA 2026-12-03 H3).
- The ignore file (`--config`, `.assay.yaml`) must be a single YAML document. A valid document
  followed by a second document, broken or not, is now exit 2 instead of a partly applied waiver
  list (QA 2026-12-02 E11).
- OSV ranges: a finite `limit` event is an exclusive upper bound, as OSV's evaluation reads it, and
  is never shown as a fix; `limit: "*"` is no bound (QA 2026-12-03 G8). A `limit=2.0.0` range had
  reported 2.0.0 and 2.0.1 affected.
- OSV ranges typed `SEMVER` in PyPI, RubyGems, Maven, NuGet and Packagist records are compared as
  SemVer, the order the type names (QA 2026-12-03 G9). A PyPI `SEMVER` `fixed=1.0.0` had cleared
  `1.0.0-1`, a SemVer prerelease of it. An installed version SemVer cannot read is reported not
  evaluated for that range.
- An enumerated `versions` list is read to the end even after it names the installed version, so its
  unreadable entries are reported whether they precede or follow the match (QA 2026-12-03 C10).
  `incompleteChecks` and `--fail-on-incomplete` had followed the list's order on PYSEC-2017-102.
- A distributor notice (USN, DSA, DLA) no longer folds into its CVE's finding when it is rated
  higher or fixed later than that finding (QA 2026-12-03 F4, D172 revised). A High notice fixed in
  3.0 had folded into a Low CVE finding fixed in 2.0: the scan said Low and 2.0, exit 0, and 2.0 was
  still affected.
- The advised fix is checked against every range of the advisory and walked to the first version
  none of them holds (QA 2026-12-03 G2). Drupal's persistent_login 2.0.0 had been told to upgrade to
  2.1.0, then 2.2.0, both still affected; it is now told 2.2.2. When no such version can be shown (a
  later window ends at `last_affected`, or the fix is listed as affected), no fix is named and the
  reason says why.
- An advisory's entries for one package are judged together, so the order they are written in no
  longer changes the advised fix or `--fail-on-unfixable` (QA 2026-12-03 C8). Entries of different
  module streams or mirrored codestreams stay apart.
- SBOMs: evidence about one installed package is read in full, never by document order (QA
  2026-12-01..03 A2, C3, F3). - An SPDX package whose purls name one installed package is judged on
  the source any of them states. A libssl3 whose `upstream=openssl` purl came second had scanned
  clean. - SPDX relationships that give one binary rpm two different source rpms, and a CycloneDX
  component whose `aquasecurity:trivy:Src*` properties disagree, are reported not evaluated with the
  reason (`--fail-on-incomplete=target` exits 2). Before this, whichever value came first was used.
- SPDX: `X DESCRIBED_BY` the document marks X as the document's root, as `DESCRIBES` does (C11). A
  root stated that way had been counted as an unevaluated package.
- rpm: a source rpm named `.nosrc.rpm` (built with NoSource) is a source rpm, and `arch=nosrc` is a
  source package, in images, both SBOM readers and VEX (F2). A binary built from one had lost its
  source and scanned clean.
- CycloneDX: a purl's `epoch` qualifier applies to a version taken from `component.version` (B7). A
  patched build had been reported vulnerable.
- SBOMs: syft's `pkg:golang/stdlib@1.21rc1` is judged as the binary reader judges `go1.21rc1` (J5).
  Every stdlib advisory had been an unreadable comparison and the scan had passed its gate.
- SBOM format detection reads only top-level keys (G3). A CycloneDX document with a property named
  `spdxVersion` near its start had been refused as SPDX with exit 2.
- VEX: a statement that names several images applies each image's subcomponents only inside that
  image. A waiver for `libssl3` under image B no longer suppresses `libssl3` on image A when the
  same statement also names A (QA 2026-12-02 B2). Bare top-level products still apply whenever one
  of the statement's images is the target (D121).
- VEX: a marked rpm source statement (`?arch=src&epoch=N`) is compared with the source package's
  epoch as the inventory resolved it (D153: the installed main package of the same SRPM first), not
  with the binary's. `mod_ssl` (epoch 1) built from `httpd` (epoch 0) is now waived by
  `httpd@…?arch=src&epoch=0` and no longer by `epoch=1` (QA 2026-12-02 B3).
- VEX: package names compare by their registry's rule. PyPI uses PEP 503, so `pkg:pypi/Jinja2` and
  `pkg:pypi/jinja2` are one product; NuGet, Packagist and crates.io fold case; npm, Go, Maven,
  RubyGems and distro packages stay exact. A newer `affected` statement in either spelling now
  retracts the older waiver (QA 2026-12-02 C4).
- VEX: a CycloneDX component whose version is only in `component.version` (`pkg:pypi/requests`
  beside `"version": "2.20.0"`) is matched at that version. A versioned statement now applies to it,
  as it does when the purl repeats the version. For rpm, an epoch that contradicts the purl's
  `epoch` qualifier leaves the purl version-less (QA 2026-12-02 C5).
- VEX: a `not_affected` statement whose `justification` and `impact_statement` are only white space
  is skipped with the reasonless-statement warning, like an empty one. The reason text shows the
  trimmed value (QA 2026-12-02 E10).
- Python and TOML lockfiles are read as pip, pipenv, uv, Poetry and Cargo read them (QA
  2026-12-02/03 C6, H2, H7, H11, K3, B6, E3). Several inputs that these tools resolve to a
  vulnerable `requests==2.20.0` had scanned clean. - `requirements.txt`: `-rdeps.in` and an
  abbreviated `--requirem deps.in` are reported as unfollowed includes, the same as `-r deps.in`.
  Before, they were ignored and the scan passed with nothing incomplete. - `requirements.txt`: a
  comment line that ends in a backslash no longer swallows the requirement on the next line. -
  `requirements.txt`: `requests (==2.20.0)` is read as a pin. - `requirements.txt`: a UTF-16 file
  with a byte order mark is decoded. A UTF-32 or truncated UTF-16 file is reported not read
  (`--fail-on-incomplete=target` exits 2). - `Pipfile.lock`: a PEP 440 epoch (`==0!2.20.0`) is read
  as part of the version, not as the `!=` operator. - `uv.lock`: a virtual project (`source = {
  virtual = "." }`) is never installed, so it is named and no longer judged as a PyPI release. -
  `uv.lock`, `poetry.lock` and `Cargo.lock`: a comment after a value or a table header (`[[package]]
  # locked`), spaced or quoted header keys, and literal strings are read as TOML defines them. A
  file whose strings or brackets do not close is reported not read rather than partly read.
- An npm v2/v3 lockfile entry keyed by a project directory (a workspace member, a `file:` target) is
  no longer cataloged as the public package whose name it borrows. A local `lodash@4.17.20`
  workspace had drawn four lodash GHSAs. It is now disclosed and not counted, and registry packages
  installed under it are still evaluated (QA 2026-12-02 B5).
- An npm v2/v3 dependency that some entry asked for by tarball URL, git or `file:` spec is now
  refused as not a registry release, as the v1 reader already refused it. npm 7+ records only the
  installed version and a registry-looking `resolved` URL, so the requesting entry's spec, found by
  Node's resolution, is what is read. Mirrors and `npm:` aliases are unchanged (QA 2026-12-03 H6).
- An npm `package-lock.json`, and an installed `package.json` inside an image, that starts with a
  UTF-8 BOM is now read as npm reads it. Before, the lockfile was an unread manifest (exit 2) and
  the image package a counted skip that `--fail-on high` passed. Truncated JSON is still an error
  (QA 2026-12-03 J2).
- A `pnpm-lock.yaml` whose `packages:` map is written as a YAML alias is now read. Before, it gave
  an empty scan reported as complete. A `packages:` that is present but is not a map is refused, and
  a YAML merge key is named as unsupported (QA 2026-12-02 E4).
- A quoted version in a `go.mod` `require` or `replace` (`"v0.1.0"`, or a raw backquoted string) is
  now unquoted as Go reads it. A quoted require version had made every advisory unorderable, and a
  quoted replace version left the module scanned as itself. A replace that names another version
  still applies to nothing (QA 2026-12-02 E1).
- A Composer package installed from a `path` repository is no longer matched as the Packagist
  package whose name it declares. It is disclosed beside `composer.lock` and not counted (QA
  2026-12-02 E14).
- `packages.lock.json` deduplicates a package across target frameworks by NuGet's own identity,
  which is a case-insensitive id and normalized version (`12.0.1` == `12.0.1.0`). One framework
  spelling `newtonsoft.json` in lowercase no longer reports the same GHSA twice. Different versions
  are still separate packages (QA 2026-12-02 E15).
- An image whose distro is named only by `/usr/lib/os-release` is identified: os-release(5)'s order
  applies, `/etc/os-release` first and the vendor copy when it is missing (QA 2026-12-02 C1). Such
  an image's dpkg packages had gone unkeyed and, beside one evaluated npm package, a Debian 12 image
  with a High finding scanned clean with exit 0 under `--fail-on-incomplete=target`.
- A package database of another format than the image's own is no longer judged as the image's
  distro (QA 2026-12-02 C2, D170). A Debian 12 image with no dpkg database and a one-record apk
  database had its apk record keyed `Debian:12`, ordered by the deb comparer, and passed every gate.
  Such packages are now reported not evaluated, carry no purl in the distro's namespace, and the
  missing native database is reported in `unread[]`, so `--fail-on-incomplete=target` exits 2.
- An apk package's location is the database the scan read (`/usr/lib/apk/db/installed`,
  `/var/lib/apk/db/installed`), not always `/lib/apk/db/installed` (QA 2026-12-02 F8).
- Arch Linux's pacman packages carry a purl when its os-release names the release only as
  `BUILD_ID=rolling` (`distro=arch-rolling`, as syft spells it), so a VEX statement about them
  applies (QA 2026-12-02 F7). Arch only; no other distro's missing release is filled in.
- A legacy `.bitnami_components.json` entry with no version is counted as a component whose version
  is unknown instead of being dropped, so the legacy and SPDX marker shapes gate alike (QA
  2026-12-02 C7).
- A Bitnami SPDX marker's out-of-scope entry (a Maven jar) no longer fails
  `--fail-on-incomplete=target` when it has no version: D99's scope is applied before the
  versionless count (QA 2026-12-02 F9).
- An rpm source's epoch in an SBOM is drawn only from packages of the same release (QA 2026-12-03
  H1). A Rocky 9 package of epoch 2 built from the same SRPM file name had lent its epoch to Rocky
  8's source and hidden twelve Rocky 8 findings (exit 0) in CycloneDX and SPDX alike, and the result
  had depended on input order.
- `locations[].ownedBy` honours dpkg diversions (QA 2026-12-03 I5): a file at a locally diverted
  path is not reported as the listing package's.
- The refusal of an rpm SQLite database with a live write-ahead log names a step that works
  (checkpoint with `PRAGMA wal_checkpoint(TRUNCATE)` where the image is built, or scan an SBOM from
  a tool that reads the log). It had told users to copy the `-wal` and `-shm` files beside it, which
  is the state it refuses (QA 2026-12-03 L9).
- A jar's `pom.properties` is read the way `java.util.Properties.load` reads it: continuation lines,
  `\uXXXX` and other escapes, `:` or white-space separators, and `!` comments.
  `artifactId=log4j-core` had been cataloged under a name no advisory uses, so 8 findings became 0.
  A file the JVM refuses (a malformed `\u` escape) is now counted as not evaluated instead of
  cataloged under its raw text (QA 2026-12-03 E2).
- A Mach-O universal Go binary is judged on every CPU slice, not only the first. The slices are
  merged in CPU order, and each package location names its slice in `locations[].install`
  (`cpu=arm64`). The same two slices in the other order had turned 23 findings into 0. A slice that
  cannot be read while another can is reported as unread and counted in `targetIncomplete` (QA
  2026-12-03 I3).
- An OCI image whose config has no `variant` takes the variant from its index descriptor when the
  two agree on OS and CPU. A `linux/arm/v6` manifest had been scanned as v6 through the index but
  refused as "a single linux/arm/v7 image" when named by tag or when it was a layout's only entry.
  An `amd64/v3` descriptor read as plain `amd64` on the same paths (QA 2026-12-03 L5).
- A Java archive with a launch script in front of it, such as a Spring Boot fully executable jar, is
  scanned by bare path as well as with `jar:`. Before, the bare path read the script's first bytes
  and refused the file. Plain text or a damaged archive under a `.jar` name is still an input error
  (QA 2026-12-03 L6).
- A database build that writes one advisory ID twice (an archive's revision, then a delta's
  correction) now drops the index entries only the first revision had. Before, the stale entry made
  a frozen release look live, so carry-forward dropped its frozen advisories and the freeze itself
  with exit 0 (QA 2026-12-01 A3).
- The `db build` summary line now counts the advisories the database actually holds; a
  `--ratings-only` build had reported 3 over a database of 5 (QA 2026-12-02 B10).
- `db build --seed` now checks the seed against the content digests its own build recorded, and
  `--ratings-only` checks its copy, before anything is carried. A damaged seed is refused with exit
  2; one built before digests is carried with a warning. Before, the new build wrote fresh digests
  over lost ratings and `db verify` passed it (QA 2026-12-02 E6).
- `db push` now verifies the snapshot it publishes, and `db update` verifies the download before
  installing it. A database whose contents do not match its recorded digests is refused, even when
  signed and even with `--force`, and the tag and the installed database are kept. An artifact built
  before digests installs with a warning (QA 2026-12-02 G1).
- `db push` now refuses, unless `--force` is given, three losses it could not see before (QA
  2026-12-02 E7, B8, G4): - a candidate built before the artifact the same tag holds; - a rating
  source whose recorded window ends earlier than the published one; - a distro release whose
  end-of-life row the published catalog had. Two new manifest annotations, `dev.assay.ratings-until`
  and `dev.assay.eol-releases`, carry this data. A tag published before them is compared from its
  layer.
- EPSS rows with a score or percentile outside [0, 1], or NaN or infinite, now fail the build like
  an unparseable row (QA 2026-12-02 E8).
- A KEV catalog whose declared count does not match its distinct, non-blank CVE IDs now fails the
  build, and nothing from it is stored. Before, a duplicated or blanked row silently took a CVE out
  of `--fail-on-kev`. A blank `cveID` used to be skipped (QA 2026-12-03 H4).
- OSV: a record shipped in several ecosystem archives keeps its newest revision by `modified`,
  whatever the archive order. An older revision read last had replaced the newer fix (1.0.0 over
  2.0.0) and cleared a Critical finding. Identical copies are stored once. Two different contents
  under one `modified` are resolved the same way in either order and named in a build-log warning
  (QA 2026-12-03 I2).
- OSV: an `affected[].severity` rates its own package only. A Low package beside a Critical one in
  the same record was reported Critical and tripped `--fail-on high`. The record is rated as a whole
  only when every entry states the same rating (QA 2026-12-03 C9).
- Fedora: CVE ids named only by an update's security bugs (Bodhi `bugs[]` with `security: true`) are
  read. 22 of 100 current F43 security updates named a CVE only there, so their NVD rating never
  joined. CVEs from non-security bugs are not read (QA 2026-12-03 F1).
- Fedora: a page boundary that repeats an update no longer counts toward Bodhi's total. A walk is
  measured in distinct updates, so ten rows holding nine updates are refused instead of building and
  publishing a database missing one (QA 2026-12-03 K4).
- Fedora: each release key records its own data date (`KeyAsOf`), so a week-old F43 no longer fails
  every F44 scan under `--db-max-age`. A response naming a release other than the one queried is
  refused instead of being stored under the queried key (QA 2026-12-03 F5, F6).
- Oracle Linux: an OVAL fix gated on a system architecture ("Oracle Linux arch is x86_64") applies
  to that architecture only. ELSA-2026-13284's x86_64-only LibRaw fix had been reported on aarch64.
  Each architecture's fixes are grouped and windowed separately. When the system's architecture
  cannot be told, the entry still applies. Takes effect on the next database build (QA 2026-12-03
  L4).
- NVD: a page whose `startIndex` is not the offset requested is asked for again and then fails the
  sync. A repeated first page had skipped a CVE's rating change and recorded the window as covered
  (QA 2026-12-03 C15).
- `--db-max-age` and `--db-max-rating-age` refuse a data date more than 24 hours ahead of the clock,
  naming its source, instead of reading it as a negative age (QA 2026-12-03 G5).
- SARIF: a file path in `artifactLocation.uri` is percent-encoded segment by segment, so
  `services/#legacy/package-lock.json` resolves to the file and not to `services/` plus a fragment
  (QA 2026-12-02 C12).
- SARIF: when one advisory affects two installs of a package (two versions in one SBOM), each result
  gets its own fingerprint, so a waiver on one install no longer shares an identity with the other,
  still active install (QA 2026-12-02 E13). A package installed once keeps its version-free
  fingerprint (D55).
- SARIF: in a run with a suppressed result, every other result carries an empty `suppressions`
  array, as SARIF 2.1.0 §3.27.23 requires (QA 2026-12-03 L7).
- `--explain` answers a DSA or DLA id shown in `findings[].notices` with the findings that cite it
  (QA 2026-12-02 F13). It had exited 2. A notice id does not become a waiver scope.
- `--explain` counts only sources that rated the severity in "highest of N sources"; EPSS and KEV
  rows are no longer counted (QA 2026-12-03 H12).
- `--fail-on-eol` reads the end-of-life row of a release that has no advisory key when the row names
  its `VERSION_ID` exactly: Amazon Linux 1 (2010.11–2018.03) and Ubuntu 4.10–9.10 now exit 1 instead
  of `EOL unknown` and exit 0 (QA 2026-12-03 J1). Their packages are still reported not evaluated.
- End-of-life: a release past its end date is no longer reported as "still under extended support"
  because a catalogue snapshot taken before that date said it was maintained (Fedora 43 on
  2026-12-02, QA 2026-12-02 C14). A stated, unexpired extended-support date, or a catalogue taken
  after the end date, is still believed.
- `scandiff` refuses an assay capture whose `summary` is `null`, `{}`, absent, or missing one of the
  counts the gate judges (`components`, `notEvaluated`, `incompleteChecks`, `targetIncomplete`,
  `findings`), or holds one that is not a non-negative integer. It exits 2 and names the count.
  Before this, such a capture read as zero not-evaluated packages and passed (QA A5).
- `scandiff` refuses an unknown key in the targets file, nested `trivy` blocks included, and any
  content after the targets array. It exits 2 and names the key. A misspelled
  `minApplicationPackage` had silently dropped the npm floor (QA B9).
- `scandiff` exits 2 before measuring when the assay and grype captures read different child images
  of one index. Identity is the manifest digest, or the platform (assay's recorded platform against
  grype's image config) when grype's manifest is the docker daemon's re-serialisation. An
  amd64/arm64 mix had been judged as a regression (QA G6).
- `scandiff -offline` replays its own capture of an `oci-dir:`, `oci-archive:` or `docker-archive:`
  target. grype's scheme-less `userInput` is read as the ref only when grype read the manifest assay
  read (QA G10).
- `truthset -offline` does not judge a capture whose scan applied a waiver (suppressed findings, a
  VEX document, ignore-file rules). Its labels are UNEVALUATED. A VEX-waived capture had scored a
  wrong clean label as a true negative (QA E12).
- `truthset` holds every capture to the first one's whole database record (build time and every
  source's data date), not just the artifact digest. Captures from two locally built databases, or a
  capture naming no database, now exit 2 (QA F10).
- `truthset` holds every capture to the first one's assay version and commit. Captures from two
  releases exit 2 instead of being scored as the first release's (QA J4).
- `truthset` refuses a labels file that labels one purl (qualifier order ignored) and CVE twice, as
  a repeat or as a contradiction. Sixteen copies of one label had counted as sixteen samples (QA
  F11).
- `truthset` refuses content after the labels object. A broken tail after valid JSON had been
  ignored and the run scored (QA F12).
- `--provenance` no longer overwrites a scan input it names by another path (QA 2026-12-02 B4). The
  guard compared spellings, so a relative target with its own absolute path, a hardlink or a
  case-folded name exited 0 and replaced the SBOM with the sidecar. The target (with or without its
  `sbom:`/`dir:`/`file:`/`jar:`/`docker-archive:`/`oci-dir:` prefix), the ignore file and every
  `--vex` document are now compared as files, and a match exits 2 with nothing written.
- `install.ps1` refuses an `assay.exe` member that is empty, a directory, or missing, and a
  destination where `assay.exe` is a directory. Before this, a signed zip with a zero-byte member
  replaced the existing install with an empty file and reported success (QA 2026-12-03 H8), and a
  directory at the destination received the binary inside it (QA 2026-12-02 C13). The new binary is
  staged beside the destination and moved over it only when complete, so a refusal leaves the
  existing install byte for byte.
- Release archives now carry a README pinned to the release's own commit; they used to carry one
  pinned to the release before (QA 2026-12-02 F14).
- A release is created as a draft and published only after the installer tagged with it has verified
  the checksums signature, the archive and the binary it extracts (QA 2026-12-03 H9).
- The README and CI-example pins on `main` are never rolled back by an older release whose job
  finishes late. A push that loses a race re-reads `main` before deciding, and publishing computes
  GitHub's "latest" marker the same way (QA 2026-12-02 F15).
- Azure Linux: a lower bound the OVAL feed writes as `greater than` is strict, so a build at exactly
  that version is no longer reported affected (QA A6). The provider keeps the vendor's operator in
  the range's `database_specific` (an Assay extension of OSV; `introduced` keeps its standard
  meaning) and `greater than or equal` is read as inclusive. Takes effect with a database built by
  this release; an older binary on a new database, or this binary on an older database, still
  reports the boundary build.
- `db build`: an advisory the upstream explicitly withdrew is no longer restored from the seed
  database (QA I4). A release with nothing left to carry is retired -- not frozen -- and its
  packages are reported not evaluated, as an unseeded build reports them: every advisory under it
  was withdrawn, or also left a release the provider still serves with no withdrawal (D16), or some
  of each. Such a release had been frozen and covered with no advisory under it, so a strict CI gate
  judged its packages evaluated and clean (QA 2026-12-04). The basis keeps the withdrawals and the
  vanished advisories apart, and a basis with only the second is uncertain. An advisory an earlier
  build recorded as withdrawn or vanished under a release, and that the upstream publishes again
  under the same release, leaves that release's basis: its withdrawal no longer stands, and the
  basis had kept naming it -- withdrawn, kept, uncertain -- for as long as the release stayed
  frozen. A basis's reason dates the withdrawals it counts and counts an earlier build's apart, and
  the build log states the basis the database stores, including one carried from the seed on a
  night with nothing new. A withdrawal under a
  release already frozen past its end of life, or a bulk one under a release past its end of life,
  is read as an end-of-support cleanup and kept (D110). A bulk withdrawal is counted from the seed's
  own advisories under the release: at least ten of them withdrawn, and at least half. A withdrawn
  id the seed never held under the release does not count. Every frozen key records its basis in
  the database: which rule kept or left out each withdrawal, and whether the evidence cannot tell
  a cleanup from a retraction. The basis carries into the next seeded build unchanged until a build
  brings new evidence, so a night with nothing new withdrawn does not make an uncertain basis
  certain. `db status` and the build log mark such a key `[basis uncertain]`, and `db status` prints
  each retired key and each basis that is uncertain or records a withdrawal.
- VEX: a statement that groups a subcomponent under a product that is not an image (a purl,
  `name@version` or bom-ref) now applies only when the scanned SBOM's relationships put the package
  inside that product: CycloneDX nesting or `dependencies[]`, or SPDX `CONTAINS`/`DEPENDS_ON` and
  their `*_OF` inverses. No root or outside component may reach the package except through the
  product. Before this, "lodash in vendor-console is not affected" also suppressed lodash in
  other-console (QA K2, D124 revised). When the relationship cannot be shown, the finding stays and
  stderr says why. A package two applications share stays reported under a statement scoped to one
  of them. Image products and statements that name the package directly are unchanged. A scan with
  no relationships to read (an image or lockfile directory) no longer applies a non-image product's
  subcomponents. No report schema change.
- A Java archive is inventoried only when it is whole. A jar whose last nested jar is stored
  uncompressed, cut short (its last 200 bytes, or exactly where that nested jar ends), had been read
  as that nested jar: the application's own component was missing and the scan did not fail on the
  damage. That held for a plain jar and, since the launch-script change, for a jar with a launch
  script in front. Both now fail as a damaged archive with exit 2, by bare path and with `jar:`. A
  damaged nested jar is counted as skipped. Bytes appended after an archive are now refused as well
  (QA 2026-12-04 L6).
- Go findings: the advised fix now follows the installed release line (QA C8). When a Go record
  splits a module into entries open from 0 (one per import path or per release line), a fix on
  another line is no longer advised over the installed line's own fix. CometBFT 0.38.16 is now
  advised 0.38.17, not 1.0.1. At 0.38.17, GO-2025-3442 is still reported, but no version is advised;
  the reason says the module version alone cannot show whether the install is affected and names the
  other entry's fix and import path. Verdicts, `ratings[].fixed` and `--fail-on-unfixable` are
  unchanged. The database now stores Go import paths (`ecosystem_specific.imports`) per affected
  entry (additive; it takes effect from the next database build). No JSON schema change.
- **npm workspaces no longer fail the strict incomplete gates (QA B5 follow-up, D103 revised).** In
  `package-lock.json`, a workspace link is confirmed when its `resolved` path stays inside the
  project, the lockfile has the member entry, and the member directory exists with a `package.json`
  whose real path is inside the project. A confirmed link is project code: it is not counted as a
  component, so it does not reach `--fail-on-incomplete` or `=target`. Stderr names it (`local link:
  <lockfile>: <name> -> <dir>`). A lockfile holding only such links prints `local only: <lockfile>:
  public dependencies: 0, evaluated: 0` and exits 0. Registry packages installed beneath or beside a
  workspace are still evaluated. A link with no target, an outside or absolute target, or a target
  missing from the lockfile or the checkout is still counted as not evaluated (exit 2 under the
  strict gates), and its reason is now named. The JSON report shape is unchanged.

## [0.19.2] - 2026-11-25

### Fixed

- Hummingbird: a fix the feed states without an epoch is compared on its version and release (D176).
  libpng, nodejs20, nodejs24-npm, perl-Socket, perl-Storable and xz have an epoch the feed leaves
  out, so every build of them was above every such fix and vulnerable ones read clean, libpng 1.6.56
  of 13 CVEs. No new database is needed.

## [0.19.1] - 2026-11-24

### Fixed

- Database builds: a Debian 11 advisory OSV withdrew because bullseye left Debian's tracker is kept
  (D110 revised). 1,360 of them left the database of 2026-11-24 04:42 UTC (`sha256:b51b9974…`), and
  packages such as gpac, asterisk, openjdk-11 and python2.7 read clean there. Any later database has
  them back.
- Red Hat: a build that names a RHEL minor (`.el10_2`) is judged by that minor's fix (D175). One
  that carried its own minor's fix was reported for being below a later minor's build, 56 findings
  on ubi10 once RHEL 10.3 shipped. A finding on such a build names its own minor's fix. Update the
  database too: one built from this version also holds a minor's second fix by EUS, E4S or TUS,
  without which 8 CVEs are cleared on a build that has only the first.

## [0.19.0] - 2026-11-24

### Changed

- **Breaking** for some callers (`docs/compatibility.md`); JSON `schemaVersion` 22 → 24, both bumps additive:
  - `--db-max-age`, `--db-max-rating-age`, `--timeout` and `--config` given twice, content after an
    SBOM's JSON document, an `oci-dir:` layout holding two images of the platform, and an artifact
    older than the installed database (`db update`) exit 2.
  - A finding for an errata that was waived by one of its CVEs is reported again (D171).
  - `--fail-on` can fire on Ubuntu, Red Hat, Bitnami and GitHub advisories that were unrated.
    Update the database as well: v0.18.6 reads the new one, but v0.19.0's fixes marked "databases
    built from this version" need a build from 2026-11-24 on.

- A waiver naming one CVE of an errata that bundles several no longer suppresses the whole
  finding (D171). An ALAS, ELSA, RLSA, ALSA or Bodhi update is one finding standing for every
  CVE it fixes; an ignore rule or VEX statement for one of them used to remove the finding,
  and the other CVEs with it, from the verdict. That CVE is now listed as waived on a finding
  that stays reported, and the finding is suppressed only when every bundled CVE is waived or
  a waiver names the errata id. **A pipeline that waived such a finding by one CVE will see it
  reported again.** JSON `schemaVersion` is 23: `findings[].waived` is added (additive). VEX
  statements about different CVEs of one errata no longer override each other by order.

- Amazon Linux 2: a build is judged by the repository that publishes its version line (D174). A
  patched core kernel was reported for 367 advisories of kernel 5.4, 5.10 and 5.15, and postgresql,
  php and ruby likewise, each with another line's fix. **A CVE Amazon has fixed only in another
  line is no longer reported on a line that publishes advisories.** Builds of topics that publish
  none (php 7.4, kernel-ng) keep their reports. Takes effect in databases built from this version.

- An Ubuntu or Debian notice (USN, DSA, DLA) whose every CVE is already reported for the package
  is no longer a second, unrated finding; it is named on those findings (D172). **Finding and
  unknown counts fall on Ubuntu and Debian**; no vulnerability leaves the report. A notice that
  remains is waived CVE by CVE, as an errata is (D171), and a waiver naming a folded USN matches
  nothing. JSON `schemaVersion` is 24: `findings[].notices` (additive).

- `assay db update` refuses an artifact built before the database already installed, with
  exit 2 and the installed database left in place (D169). A signature does not expire, so a
  registry or mirror serving an old artifact used to replace a newer database with exit 0.
  Pass `--allow-older`, or name the artifact by digest with `--from <ref>@sha256:<digest>`, to
  go back deliberately. A database built locally with `db build` is newer than the published
  one, so returning to the published artifact needs the flag.

### Added

- `assay db verify` compares the whole installed database with what its build recorded, and
  `assay scan --verify-db` does so before scanning; both exit 2 on damage (D173). Off by default:
  it took 10.5 s on a 3.2 GB database. Needs a database built from this version on. A damaged
  root page is now an `error:` rather than a crash.

### Fixed

- CycloneDX: a Debian or Alpine package in an SBOM generated by Trivy is now judged through its
  source package. Trivy states the source in `aquasecurity:trivy:SrcName` and its version
  properties rather than in the purl, and those were not read, so a package such as `libssl3`
  (source `openssl`) was reported clean and counted as evaluated. Scanning the image directly
  was not affected. Trivy's SPDX output is not covered (`docs/deferred-decisions.md`).
- Red Hat provider: a Hummingbird fix that Red Hat's feed states without its epoch now takes
  the epoch the feed states elsewhere. The feed writes some documents for an nginx build
  without the purl's `epoch` qualifier and others for the same build with it; the epoch-less
  fix sorted below every installed build, so those CVEs were not reported on Hummingbird
  images. Takes effect in databases built from this version on.
- Oracle provider: an ELSA that covers more than one Oracle Linux major is now stored as one
  record. It was emitted as one record per major under the same id, and the database keeps
  one record per id, so only the highest major's record survived and the lower majors'
  packages were reported clean (4,838 affected entries on Oracle's archive, 1,507 of them on
  Oracle Linux 8). Takes effect in databases built from this version on.
- `db build`: a past-end-of-life key the upstream serves only a remnant of keeps its carried
  advisories when the upstream adds a record to it (D110 revised). Since 2026-11-20 one such
  change to OSV's Debian export had dropped 43,600 Debian 11 advisories from every nightly
  candidate, and the publish gate refused each one; the published database stayed at
  2026-11-19 until this fix.
- Image scans: an image that carries a second package database is no longer cataloged from
  the wrong one (D170). The inventory was the first database found in a fixed order, so a
  Debian image with a stray `lib/apk/db/installed` was scanned as that one apk record and
  reported clean. The database of the image's own package format is read, and any other
  database that holds something is reported not read (stderr, JSON `unread[]`, SARIF, and
  `--fail-on-incomplete`).
- Image scans: an RPM image with an empty `/var/lib/dpkg/status`, which Fedora's `dpkg`
  package installs, is scanned from its rpm database instead of failing with "none of [...]
  holds an rpm database".
- Directory scans: `Pipfile.lock` package categories other than `default` and `develop` are
  read. pipenv writes a Pipfile's own categories (`[docs]`, `[prod]`) to the lock under their
  own names, and packages there were dropped without a count.
- Packagist and crates.io package names are matched case-insensitively. A lockfile carries the
  lower-case name and some advisories are filed under capitals (`KnpLabs/knp-snappy`,
  `SurrealDB`), so those packages were reported clean. Takes effect with a database built from
  this version on.
- Directory scans: Java archives are read by every name they go by (`.ear`, `.par`, `.sar`,
  `.nar`, `.hpi`, `.jpi`, `.kar`, `.lpkg`, beside `.jar` and `.war`). An `.ear` inside a
  directory was passed over, while the same file named as the target was read.
- Directory scans: `requirements-*.txt`, `requirements_*.txt` and `requirements.*.txt` are
  read the way `requirements.txt` is.
- Directory scans: `pom.xml`, `gradle.lockfile` and a `package.json` with no lockfile beside
  or above it are named on stderr as not read, with why. They are not read and do not affect
  the exit code; before, nothing said they were there.
- `--fail-on-kev` and `--fail-on-epss` warn on stderr when the database carries no KEV catalog
  or no EPSS scores and the gate therefore cannot fire, as `--fail-on-eol` does for its own
  question. A locally built database with `KEV_ENABLE=0` or `EPSS_ENABLE=0` passed every scan.
- A valued scan flag no longer takes another flag as its value. `--provenance` followed
  directly by a gate (an empty shell variable where the path should be) wrote a sidecar named
  after the gate and ran without it. `--provenance` also refuses to name the scan target.
- An SBOM file holding content after its JSON document is refused with exit 2. Two documents
  concatenated into one file were scanned as the first alone.
- The table, `--explain` and the `not read:` lines on stderr print the target's own text
  (package names, versions, paths, waiver reasons) with control characters spelled out, so an
  SBOM cannot write terminal escape sequences and an image cannot start a line of stderr.
- Fedora 45 is fetched; its packages were reported not evaluated.
- Azure Linux 3 scans are no longer refused under `--db-max-age` for CBL-Mariner 2.0's date.
- Database builds: a 5xx or 429 on the Red Hat or SUSE archive is retried. A build now fails,
  rather than succeeding with less, when an OSV archive yields nothing for its ecosystem, a
  Photon major yields no advisory, a Fedora release's pages end more than 2% short of Bodhi's
  total, or endoflife.date drops a distribution `--fail-on-eol` gates. NVD records are no longer
  skipped when another record leaves the window during the walk.
- A truncated database is an `error:` with the `assay db update` remedy, exit 2 and the
  provenance sidecar. It crashed the process with a runtime fault.
- Bitnami advisories are rated. OSV states their severity on each affected entry, which was not
  read, so a CVSS 9.8 was reported unknown and did not trip `--fail-on`. A GitHub advisory with
  no CVSS vector takes its stated severity word. **Both can make `--fail-on` fire where it did
  not.** Takes effect in databases built from this version on.
- A damaged BerkeleyDB rpm database is refused rather than read as a shorter package list.
- An image is no longer refused because a dpkg, apk or pacman database line exceeds 64 KiB.
- pnpm: a registry release whose lockfile entry names a mirror's or private registry's tarball is
  evaluated; every package of such a lockfile was reported not evaluated.
- SPDX: a package naming several purls no longer cancels a component that was not evaluated, so
  `--fail-on-incomplete` fires where it was passed over.
- A Composer package installed from a `dev-` branch is the target's incompleteness, so
  `--fail-on-incomplete=target` fires for it; it was blamed on the advisory.
- An Ubuntu record with no CVSS vector takes Canonical's priority as its severity; it was unknown.
  **`--fail-on` can fire where it did not.** Applies to databases already installed.
- `--vex`: the latest statement wins across all the documents given. A newer `affected` in one
  document did not retract an older `not_affected` in another.
- `oci-dir:` refuses (exit 2) a layout holding two different images of the platform, and takes
  `oci-dir:<path>@<ref name or digest>` to name one. The first was scanned silently.
- A Go binary built by Red Hat's toolchain has its standard library evaluated.
- Red Hat advisories with only a CVSS v2 vector or Red Hat's own word are rated. **`--fail-on` can
  fire where it did not.** Applies to databases built from this version on.
- The age warning counts from when the advisories were built, not from a `--ratings-only` rebuild.
- The table no longer calls a scan clean when a path could not be read, and SARIF's
  `executionSuccessful` is false for a directory in which nothing could be.
- A scan root that is a symbolic link or a Windows junction is walked; it exited 2.
- SPDX `documentDescribes` is read, so a root it names is not a package without a purl (exit 2
  under `--fail-on-incomplete=target`). A Bitnami package without a version is counted skipped.
- RubyGems prereleases with a zero before a later letter compare as rubygems does.
- openSUSE Leap keeps the fix of an SLE entry that also carries a no-fix statement.
- `--db-max-age`, `--db-max-rating-age`, `--timeout` and `--config` given twice are refused (exit 2),
  as `--fail-on` is. The last one won silently. **A command that overrides its own default by
  repeating the flag stops working.**
- A `docker-archive:` holding two members named `manifest.json`, or two of the config, is refused:
  readers disagree on which is the image.
- A layer naming one ancestor directory twice (a directory and a link) is read as it unpacks.
- SARIF: a rule shared by several installs takes the worst one's severity and lists every fix.
- NVD: a 200 response that is not a CVE page fails the sync instead of ending it as complete.
- CycloneDX: the order of siblings under `metadata.component` no longer decides whether a listing
  is keyed to its release.

## [0.18.6] - 2026-11-19

Windows binaries for amd64 and arm64 are published again. They also carry the changes listed
under 0.18.5, which shipped for Linux and macOS only.

### Fixed

- CycloneDX: an Ubuntu operating-system declaration with no version and a generic name
  (for example `linux` with `syft:distro:id` `ubuntu`) no longer loses a codename that
  contradicts the document's. A codename-scoped VEX statement such as `distro=JAMMY` is
  then not applied and the finding is reported, as it already was when the same
  declaration was named `ubuntu`. Such a declaration still lends no codename of its own.
- CycloneDX: with no OS component, a package listed once without a release and once with
  an uncovered `distro=` qualifier such as `debian-sid` is one installation again. v0.18.5
  counted it as two components and two skips. A `debian-sid` listing beside a `debian-12`
  one stays two.
- `oci-dir:` reads an `index.json` that is a symbolic link to a regular file again.
  v0.18.5 refused it as "not a regular file" while still following links for blobs. The
  regular-file requirement and the 100 MiB limit apply to the link's target. A link to a
  directory or device, or a dangling link, is refused and says which.

### Changed

- `oci-dir:` refusals say what was wrong. A manifest or nested index longer than its
  descriptor's size, including a size of 0 or an omitted one, reads "is longer than its
  descriptor declares (size N)" where it named a "0 bytes limit" that does not exist.
  Two descriptors that disagree about one digest name the digest and both declarations.
  A refusal from a nested index or from the chosen image starts with
  `read oci layout oci-dir:<dir>: ` like the others. Exit codes are unchanged.
- Both installers default to v0.18.6. `install.ps1` had stayed on v0.18.4 through 0.18.5.

## [0.18.5] - 2026-11-18

The changes below ship in the Linux and macOS binaries for amd64 and arm64. The Windows installer defaults to the [v0.18.4 Windows release](https://github.com/kun9497/assay/releases/tag/v0.18.4).

### Security

- Docker archives now enforce the 16 MiB config and 100 MiB manifest limits before
  reading their bodies. Bounded metadata snapshots prevent later archive opens from
  replacing the checked contents. Metadata traversal honors cancellation and limits links to 40 hops.
- Local OCI layouts now bound each `index.json`, image manifest and nested index to 100 MiB.
  Reads stop at the first byte beyond a descriptor's declared size, and negative sizes,
  length mismatches and digest mismatches are refused. Repeated descriptors across the indexes
  read during traversal must agree on size and media type for the same digest.

### Fixed

- Docker archives with different layer and config diff-ID counts now fail with a
  descriptive error before the library can panic or omit layers from the scan.
- CycloneDX retains contradictory Ubuntu codename evidence even when the OS component's
  name is `linux`, preventing a VEX waiver from hiding a finding. The numeric release can
  still supply an unambiguous advisory key.
- A package's uncovered distro qualifier, such as `debian-sid`, keeps that installation
  separate from a covered twin even when the SBOM declares no OS component. Its coverage
  skip is preserved in the report instead of disappearing during deduplication.
- The CI documentation guard tracks conditional assignments and `unset`, expanded `eval`
  arguments and dynamic trap signals. A pipeline's last stage is checked conservatively
  because some shells can run it in the parent.

## [0.18.4] - 2026-11-17

### Changed

- The CI examples use `--fail-on-incomplete` and `--config none`: incomplete scans exit 2,
  and a checkout's `.assay.yaml` cannot waive findings in the copied pipeline.
- The GitHub Actions example uses `github/codeql-action/upload-sarif@v4` and grants
  `actions: read` for private-repository uploads.
- Both tagged installers default to v0.18.4.

### Security

- Source installations now require Go 1.26.11 or later. Previously, `go install` could
  build Assay with Go 1.26.10 and link the `net/http` symbols affected by CVE-2026-97054.
  On Go 1.27, the fix is in 1.27.4. The published v0.18.3 binaries use Go 1.26.11.

### Fixed

- Local OCI layouts now verify the config blob's actual size and digest before using its platform.
- Platform selection in nested OCI indexes honors cancellation, visits each index digest once
  and stops after 4,096 descriptors.
- DB updates now reject registry authorization errors even with `--allow-unsigned`.
  Only a missing signature manifest at its own tag can qualify for that exception.
- Release publication requires successful main CI for the tagged commit and matching
  default versions in both installers.

## [0.18.3] - 2026-11-17

### Security

- Unix installation creates the executable as the installing user, with mode 0755.
  Older installers could restore the build runner's UID from tar when run as root;
  the v0.18.0 release assets confirm a nonroot archive owner. Users who installed as root
  with a pre-v0.18.3 installer should check ownership and reinstall if needed.

### Fixed
- The CI documentation check treats each GitHub Actions `run` step as a separate
  shell when checking for installer variables and cleanup traps.
- Both tagged installers default to v0.18.3. The v0.18.2 tag's `install.sh` had still
  defaulted to v0.18.1. The published install commands can
  fetch the same pinned script through GitHub's contents API if the raw host is unavailable.
  If a release asset connection times out, a pinned Git checkout can retrieve the release
  through another address returned by DNS, with the same TLS, signature and checksum verification.

## [0.18.2] - 2026-11-17

### Fixed
- CycloneDX package assignment and Ubuntu VEX now read the same OS evidence. Repeated
  compatible versions such as 22.04 and 22.04.5 agree. When an OS contradicts itself or multiple OS releases apply
  and the package has no independent release, the scan reports why it was not evaluated
  and exits 2 under `--fail-on-incomplete=target`. A package explicitly attributed to a
  declared release outside database coverage, such as Debian sid, remains a separate
  unevaluated installation alongside its Debian 12 counterpart. Merged Debian package listings with
  different vendor namespaces cannot use a package VEX exemption for either vendor.
- Debian releases before 7 are keyed the way OSV and the store spell them -- `Debian:3.0`, `3.1`,
  `4.0`, `5.0`, `6.0` -- from a purl's codename (`distro=etch`) or a `VERSION_ID` of that shape.
  An SBOM naming etch, lenny or squeeze had asked for `Debian:4`, `5`, `6`, which nothing holds,
  and was not evaluated (exit 2) over a database carrying their advisories. wheezy onward stays on the
  bare major; a bare `3` is refused as ambiguous (woody or sarge). (main QA of ef0bc1a, 2026-11-13)
- Image scans: `etc/debian_version` (Debian's point release, D121) is asked for on a Debian
  image only, in the exact-path pass every image already makes for Bitnami's legacy marker.
  Asked for in the first pass beside os-release, it had been read, link-followed and charged to
  the read budget on every image -- a file of that name over the per-file limit (512 MiB) failed an
  Alpine scan before its packages were read, and a symlink there opened every layer once more;
  #310 had only withdrawn the unread note. No image reads its layers more often than before.
  (main QA of 672fe7a, 2026-11-13)
- CycloneDX: a bare top-level listing of one release beside the subject's install of ANOTHER
  release is judged on what it states. v0.18.1 had pooled it beside that install, found no
  install of its own release to name and fallen back to the other release's, so one name and
  version listed under Debian 11 and Debian 12 with a Debian 11 install alone read 1 of 2
  evaluated, a "7 and 7" contradiction and exit 2 under `--fail-on-incomplete=target`, where
  v0.18.0 read 2 of 2 and exit 0. Only an install the listing contradicts names its reason; a
  real contradiction ("2 and 7") is reported as before. (D165 revised; Linux QA of v0.18.1,
  2026-11-13)
- Image scans: `etc/debian_version`, read since v0.18.1 for Debian's point release (D121), is
  consulted on a Debian image only. A non-Debian image in which that path could not be resolved
  (a symbolic link cycle, on an Alpine image) had listed it unread and exited 2 under
  `--fail-on-incomplete=target` for a file the scan never reads; it no longer does. A Debian
  image's unreadable `debian_version` stays reported, since its purls then spell the major alone.
  (Linux QA of v0.18.1, 2026-11-13)
- VEX: an SBOM whose operating-system component and package purl declare two Debian point
  releases (12.10 beside `distro=debian-12.11`) contradicts itself about the install, so
  neither point-release statement applies and only the shared major's does (D121). v0.18.0 and
  v0.18.1, the releases carrying the scope type, had let a statement for the OS component's point release suppress the
  finding and exit 0. An SBOM whose two declarations agree is unchanged. (Linux QA of v0.18.1,
  2026-11-13)
- The Linux/macOS install one-liner in the READMEs and the CI examples downloads `install.sh`
  to a file and runs it only if the download succeeded. Piping `curl` into `sh` had returned 0 on
  a failed download with nothing installed -- `sh` reads nothing and exits clean, and the pipe's
  status is `sh`'s -- so a CI step saw success. `internal/ciguard` now holds the shape. (Linux QA
  of v0.18.1, 2026-11-13)
- `assay` help and `docs/integrations.md` say what an image scan reads of application packages
  -- the npm packages under the global `node_modules` roots and the Go binaries directly in the
  standard bin directories (D160) -- and that the rest are not read, as the scan's own stderr
  note has said since v0.16.0. The help had still said application packages inside an image are
  not read at all. (Linux QA of v0.18.1, 2026-11-13)
- The Linux/macOS install one-liner in the READMEs and the CI examples downloads `install.sh` to
  a file `mktemp` made and removes it afterwards. The 2026-11-13 revision had written
  `./assay-install.sh` in the working directory and overwritten a file of that name; a failed
  download still fails the line, and its exit status is the install's. `internal/ciguard` holds
  the shape and refuses a fixed name. (main QA of 672fe7a, 2026-11-13)
- VEX: a Debian or Ubuntu codename in a package purl's `distro=` qualifier (`bookworm`,
  `debian-bookworm`, `jammy`) is read as the release it names. It confirms an OS component's
  point release of that major without contradicting it -- an OS of Debian 12.15 beside
  `distro=bookworm` takes a 12.15 statement again, as v0.18.1 did and 672fe7a had refused -- and
  proves no point release of its own: an OS of 12 or of 12.14, or another codename, is not
  exonerated by a 12.15 statement. A statement spelled with the codename is the major's, and a
  document with no operating-system component whose purls carry a codename is keyed to that
  release rather than left unevaluated. (D121; main QA of 672fe7a, 2026-11-13)
- VEX: one install listed twice in a CycloneDX document -- at the top level and under the
  subject -- with purls naming two Debian point releases is held to the shared major in both
  positions. The scope of a listing whose purl contradicts its local OS is Mixed from the start,
  as two contradicting listings merge to, so the join cannot keep the first purl's point release
  alone: apt listed as 12.15 at the top level and 12.14 under the subject (OS 12.15) had been
  suppressed by a 12.15 statement, and kept the other way round; on a fixture database holding
  one unrated advisory the same two shapes written as 12.10/12.11 exited 0 and 1 under
  `--fail-on-unknown`. (D121; main QA of 672fe7a, 2026-11-13)
- Image scans: a package read from a per-file database -- a distroless image's
  `var/lib/dpkg/status.d/<name>`, an Arch image's `var/lib/pacman/local/<pkg>/desc` -- carries in
  `locations[].layerDigest` the layer its own file came from. The first file's layer had been
  applied to every package: four of the five packages of `gcr.io/distroless/static-debian12`
  (ca-certificates, media-types, netbase, tzdata) were reported under base-files' layer. The
  single-file databases (apk, dpkg status, rpm) are unchanged. No schema change. (main QA of
  ef0bc1a, 2026-11-13)
- CI examples (`docs/ci/github-actions.yml`, `docs/ci/gitlab-ci.yml`): the install is one `sh -c`
  line, the READMEs' shape without sudo, so its temporary file, variable and clean-up never reach
  the job's own steps. GitLab runs `before_script` and `script` in one shell, and the four-line
  form's `trap 'rm -f "$t"' EXIT` deleted a `report.txt` a later step had put in `t` and left the
  installer's temporary file behind. `internal/ciguard` holds the one shape and refuses a
  variable or trap set in the calling shell. (main QA of ef0bc1a, 2026-11-13)
- VEX: an Ubuntu codename in a statement's `distro=` is held to the same evidence rule however
  it is spelled -- `jammy`, `JAMMY` and `ubuntu-jammy` alike need the codename in the scan
  (os-release or the install purl). ef0bc1a had refused the bare lower-case spelling and let the
  other two pass to the release normalisation, suppressing two advisories and turning exit 1 into
  0 on a document that carried no codename; the numeric `ubuntu-22.04` still applies on its own
  and `noble` is still refused. (main QA of ef0bc1a, 2026-11-13)
- VEX: two listings of one Ubuntu install -- `distro=ubuntu-22.04` at the top level and
  `distro=jammy` under `metadata.component`, or the other way round -- merge to one package whose
  purl keeps the codename, so the codename evidence a `jammy` / `JAMMY` / `ubuntu-jammy` statement
  needs survives the merge whichever listing came first. 67e2cf6 kept the first listing's purl:
  with the numeric one first the codename was lost and the statement refused (2 advisories back,
  exit 1), with the codename one first it applied (exit 0). The numeric `ubuntu-22.04` statement
  applies in both orders; `noble` in neither; a Debian codename, which is evidence of nothing, is
  not preferred. (main QA of 67e2cf6, 2026-11-13)
- VEX: a CycloneDX operating-system component's `syft:distro:versionCodename` is the scan's
  codename evidence, as os-release's `VERSION_CODENAME` is on an image, so a `jammy` / `JAMMY` /
  `ubuntu-jammy` statement applies to syft's SBOM of an Ubuntu image as it does to the image.
  67e2cf6 read only the id, version and pretty name off the component: the same `JAMMY` document
  suppressed two advisories on the image and none on its SBOM, whose OS component said
  `versionCodename=jammy` all along. A codename that contradicts the OS version, an OS with no
  codename, and an OS declared only in another branch of the document (D166) still exempt
  nothing. (main QA of 67e2cf6, 2026-11-13)
- `internal/ciguard`'s guard on the CI examples reads the install job only and refuses a trap on
  EXIT (or `0`), not every trap: 67e2cf6 refused `trap 'echo stopping' TERM` in an independent
  GitLab job of the example as the installer's leftover. The four-line install form (`t=$(mktemp)`
  and `trap 'rm -f "$t"' EXIT` in the calling shell) is still refused inside the install job;
  the examples themselves are unchanged. (main QA of 67e2cf6, 2026-11-13)
- VEX: when two listings of one install merge, the Ubuntu codename is taken only from a listing of
  the same vendor (purl namespace). f554fb2 merged `pkg:deb/ubuntu/apt` (numeric `distro=`) with
  `pkg:deb/debian/apt?distro=jammy` and gave the ubuntu package the debian listing's codename, so a
  `JAMMY` statement exempted it with the ubuntu listing first (exit 0) and not the other way round
  (exit 1). (main QA of f554fb2, 2026-11-13)
- VEX: the Ubuntu codename an SBOM gives as evidence is what every Ubuntu operating-system
  declaration in it says -- versioned or not, at any depth, the subject's included -- and none
  when two disagree; and it holds only for the release it names. A 22.04 OS saying `kinetic`
  (22.10, which the build had not known and took at its word), two different codenames on one OS
  component (CycloneDX lets a property repeat; the last had won), and a document whose branches,
  parents or siblings name `jammy` and `noble` all exempt nothing now, in any order or nesting;
  f554fb2 had let each turn exit 1 into 0 under a codename statement. A codename-only OS names the
  release its codename does. An SBOM with no Ubuntu OS naming the target gives no codename
  evidence, as before. (main QA of f554fb2, 2026-11-13)
- Debian's archive spelling of a point release before lenny -- `4.0r9`, `3.1r8`, `3.0r6`, as
  the etch Release file says -- names its release (`Debian:4.0`, `3.1`, `3.0`) in a `VERSION_ID`,
  an SBOM's operating-system version or a purl's `distro=` qualifier, where 67e2cf6 had refused it
  as no release at all: an SBOM naming etch as the archive does was scanned with `EOL unknown`
  and exit 0 under `--fail-on-eol`, where ef0bc1a had reported the 2010-02-15 end of life and
  exit 1. The revision is a point of the release (`debian-4.0` includes `debian-4.0r9`; a
  statement for `debian-4.0r9` is a point statement); a bare `3` and sid stay refused. (main QA
  of 67e2cf6, 2026-11-13)
- Debian's `rN` point-release spelling is read only for woody, sarge and etch (`3.0r6`, `3.1r8`,
  `4.0r9`), the keyed releases that used it (slink and potato used it too, and have no key).
  Lenny and squeeze spell their points with three numbers (`5.0.10`, `6.0.10`); f554fb2 had read `6.0r10` as `6.0.10`, so a VEX statement written with that
  unofficial alias exempted a squeeze install (DLA-53-1 suppressed, exit 1 to 0) and `5.0r10` a
  lenny one. Such a spelling now names no release. (main QA of f554fb2, 2026-11-13)
- `internal/ciguard`'s guard on the CI examples reads each line of an install job as sh would --
  YAML quoting removed, commands split at `;` `&&` `||` `&` `|` outside quotes, subshells and
  comments skipped, words through sh's quote removal -- instead of matching a pattern. f554fb2's
  pattern let a quoted signal name through (`trap 'echo cleanup' "EXIT"` and `'EXIT'` set the same
  EXIT trap in GitLab's shared shell; 67e2cf6 had refused them), and the review rounds found more
  on both sides: `trap --`, a trap after another command or in a compound body, and a partly
  quoted name let through; a trap inside `sh -c '...'` or a subshell refused. A TERM or INT trap
  still passes. The examples themselves are unchanged. (main QA of f554fb2, 2026-11-13)
- `internal/ciguard`'s guard on the CI examples reads a mktemp assignment only where it assigns
  in the job shell -- a NAME=value word before the command, after quote removal -- and a comment
  never continues onto the next line. 4d823d1 refused an isolated `sh -c 'set -eu; t=$(mktemp);
  trap "rm -f $t" EXIT; ...'` step and a `printf` mentioning `t=$(mktemp)`, and let through a real
  `trap ... EXIT` on the line after a YAML comment ending in a backslash, which joined the two.
  The examples themselves are unchanged. (main QA of 4d823d1, 2026-11-16)
- VEX: an Ubuntu operating-system declaration in an SBOM gives codename evidence only when it is
  consistent with itself and attributable to the target's release, by one rule over the whole
  document. One component with incompatible `syft:distro:versionID` or `syft:distro:id`
  values, or whose standard `version` disagrees with syft's (24.04 against 22.04), contradicts
  itself and voids the evidence; a versioned declaration counts for its own release; a
  declaration with no version counts only when every OS the document declares is Ubuntu of the
  target's release -- another release, another vendor, or a version that names none (`24`)
  leaves it unattributed. 4d823d1 had taken
  the last property's value and read a version-less declaration under a 24.04 parent as the
  target's, so a branch's jammy exempted a numeric-only 22.04 apt (exit 1 to 0) and a branch's
  noble cancelled a 22.04 jammy's own exemption (exit 0 to 1). (main QA of 4d823d1, 2026-11-16)
- `db build`'s `osv:` progress line names the records D16 dropped as withdrawn, per affected
  ecosystem (`withdrawn (D16) by affected ecosystem: Echo:Go 241, ...`). When Echo withdrew
  most of its language advisories on 2026-11-12, three nightlies were refused by the push guard
  (Echo:Go 285 to 2) and none of their logs said why; telling an upstream withdrawal from a
  fetch or parse fault took re-downloading the archive afterwards.
- `--fail-on-eol` reaches Debian slink and potato as their archive spells them (`2.1r5`, `2.2r7`):
  the spelling is read for the end-of-life cycle alone, since those releases have no advisory key,
  so it creates no key and no VEX alias. 4d823d1 (#326) had left both `EOL unknown` and exit 0,
  where `2.1` and `2.2` were refused with their 2000-10-30 and 2003-06-30 end of life. Lenny's
  `5.0r10`, no Debian spelling, stays unknown, and hamm's bare `2.0` now reaches its own cycle `2.0`
  rather than `2`. (main QA of 4d823d1, 2026-11-16)


## [0.18.1] - 2026-11-12

### Changed
- Image layers: a plain whiteout applies to lower layers only, as the OCI image spec's
  changeset rules say, on every delivery path alike -- a file written and then whited out in
  the same layer now stands (lodash under `usr/lib/node_modules`, or a patched apk database:
  4 findings, or the patched inventory, where v0.18.0 read none). The 2026-11-12 independent
  review showed the untar rule v0.18.0 had held to be the runtimes' naive paths only: their
  production paths (moby's overlay2 driver, containerd's overlay applier) refuse such a layer
  outright, and syft, grype, trivy, umoci and go-containerregistry's extract all keep the
  file, so assay alone had missed the package. No known builder writes that shape; the rule
  decides hand-made images only. No schema change. (D160 revised; `docs/DESIGN.md`, "Layer
  semantics")

### Fixed
- CycloneDX: the reason an unjudged bare listing carries names an install of its own release
  -- with Debian 11 and Debian 12 both listing one name and version, v0.18.0 had let the
  Debian 12 install's source version into the Debian 11 listing's reason ("2 and 2" for a
  conflict of 2 and 7). The verdict, the skip count and the exit code were right; the text was
  not. And a bare listing that names its release is placed with that release's installs however
  many releases the document holds: one name and version listed under Debian 11 and Debian 12 had
  read 3 packages and exit 0 in one order of its installs and 4 packages with a spurious
  not-evaluated listing and exit 2 under `--fail-on-incomplete=target` in the other; two Debian 12
  bare listings beside a Debian 12 install had been judged on a contradicted source in one order
  only; an unkeyed bare listing beside installs of two releases now stays unkeyed in every order.
  (D165 revised; independent review of v0.18.0, 2026-11-12)
- A Debian image's OS packages spell the point release in their purl, `distro=debian-12.11`,
  read from `/etc/debian_version` as syft reads it (`supplementDebianVersion`), where they had
  spelled os-release's bare major, `debian-12` -- the D121 promise (syft's spelling, so a VEX
  written from the image's syft SBOM reaches the package) had been broken for Debian. With the
  evidence in the purl, the VEX matcher's rule is the strict one again: a statement for the
  image's own point release or its major applies, one for another point release does not --
  v0.18.0 had accepted any point release of the major against a purl naming the major alone
  (independent review of v0.18.0, 2026-11-12). An image without `/etc/debian_version` spells
  the major and a point-release statement does not reach it. The ecosystem key is unchanged
  (`Debian:12`); the report's `distro` object is unchanged; no schema change. (D121 refined)

## [0.18.0] - 2026-11-12

### Added
- The scanner differential floors each probed ecosystem's application packages:
  `minApplicationPackages` (`npm`, `Go`) on `coverage[].packages`, judged by the weekly run and
  the nightly `-regressions-only` gate alike. `ubi8n18` npm 118, three Go targets 1. Before it, a
  candidate that lost every npm and Go package passed both modes. (D167; QA 2026-11-10)

### Changed
- **JSON `schemaVersion` 20 → 22. Breaking** for a consumer that switches on
  `inventoryScope.applicationScope[].state`; additive for every other reader. Schema 21 adds
  `skipped[].cves` (below). Schema 22 adds the value `partial` to `applicationScope[].state`,
  beside `read`, `none` and `not-read`: npm only, when a candidate under the global `node_modules`
  roots was a link that did not resolve (or a linked scope directory), whose path is then in
  `unread[]` with the reason. A consumer that enumerates the states must accept `partial` and read
  it as "npm packages were read, and at least one path under the roots was not" -- the image it
  describes had read `none` before, which was wrong. Ignore-unknown-fields readers need no change.
  The truthset report is schema 3 (D161 revised); the provenance sidecar, `status.json`, `db status`
  and the database schema (9) are unchanged, so no `db update` is owed to this release -- one is
  owed to the Amazon Linux 2 and SUSE data corrections below, which are in the published `v9`
  artifact since 2026-11-12. (`docs/compatibility.md`)
- **JSON `schemaVersion` 21** (additive): `skipped[].cves` lists the CVEs a skipped advisory names,
  so a skip whose `advisoryId` is an ALAS or GHSA id can be tied to a CVE. `cmd/truthset` no longer
  counts a label as a true negative when the scan skipped the comparison that would decide it
  (its CVE named by a skip, a whole-package skip, or a skip it cannot identify): such a label is
  UNEVALUATED, and an affected label whose demanded fix lies past such a skip is FIX-UNKNOWN.
  Truthset report schema 3. (D161 revised, QA 2026-11-10)

### Fixed
- Amazon Linux 2: the Mock2 extra's rpm 4.14.3 advisory (ALAS2MOCK2-2026-003, CVE-2026-103242)
  no longer reaches the Core image's rpm 4.11.3 -- `rpm`, `python2-rpm`, `rpm-libs` and
  `rpm-build-libs` had been four false positives with a wrong fixed version, because the Mock2
  range started at zero while Amazon lists Core rpm as not affected. The 16 rpm binaries of the
  Mock2 topic now carry the `4.14.3` lower bound Amazon's x86_64 and aarch64 package histories
  show, and a Mock2 install below `4.14.3-4.amzn2.0.4` is still affected; Core, `compat-rpm-411`
  and the other extras keep their ranges. Database build (in the published `v9` since
  2026-11-12): the pinned amazonlinux2 image's package/CVE pairs 48 → 44, its differential
  ceilings 88. (D78 revised; QA 2026-11-12)
- openSUSE Leap 15.6 and SLES 15 SP4–SP7 `libopenssl3`, CVE-2026-34182: the first fix is the
  June security update (`3.1.4-150600.5.53.1` on SP6/Leap 15.6), not the November recommended
  update (`.70.1`) that added an optional compatibility setting to the protection the June build
  already had -- `.52.1` is affected with fix `.53.1`, and `.53.1` and `.70.1` are clean, where
  the scan had reported the June build as vulnerable with `.70.1` as its fix. Applies only where
  the security and compatibility notices name the same product, binary and build, and an explicit
  still-affected state in the current document is kept. Database build (in the published `v9`
  since 2026-11-12). (D163 revised; QA 2026-11-12)
- `db build`: the Ubuntu tracker's `git fetch` retries an `SSL connection timeout` like the
  other transient errors, and a Fedora Bodhi page whose response headers exceed the two-minute
  request timeout is retried, up to the existing three attempts per page, while the build itself
  is live -- three nightly publishes in a row had failed on these before anything was pushed, the
  published database standing. A cancelled or expired build, an authentication or certificate
  error and a malformed successful response still fail at once. (D75 revised; ops #292)
- VEX, per the release check of main 19ccdf6: a statement scoped to a point release is held to
  the release the package actually carries, not to the database key two releases share -- a
  RHEL 9.6 statement no longer exonerates a 9.4 install (68 findings kept), nor an Alpine 3.20
  one a 3.19 install; `distro=` with an Ubuntu codename is checked against the release table; a
  CycloneDX package keeps the OS declared in its own branch of the document, and two point
  releases declared for one install leave only their shared key to match on; a language package
  reaches an OS-qualified product through its own explicit purl qualifier or the local OS
  evidence, and conflicting sibling OS families (Photon 5 beside Debian 12) grant no exemption;
  Oracle Linux 9 beside 9.8 keeps the more specific release. A statement whose point release
  belongs to the release the installed purl names, with nothing finer stated on the installed
  side, applies: a Debian image spells `distro=debian-12` and a VEX written from its syft SBOM
  `debian-12.11`, and the release review found every such statement dropped on every Debian
  image (a regression from v0.17.0), now matched again. (D121 refined, D165 revised)
- CycloneDX, per the release check of main 19ccdf6: the concrete installs are read before the
  architecture-less listings are weighed, a release is lent across architectures only when the
  bare record states it (an Alpine document whose release is stated for ppc64le alone: 2 findings,
  2 not evaluated, exit 2 under `--fail-on-incomplete=any`, in either order), an install keeps
  its own source version while a contradicting unqualified source is named separately (Debian
  amd64 libc6: 25 findings with the conflict recorded, exit 1), and the subject is cataloged
  once. Of 131 archived real-CLI cases exactly the four covering these changed. A bare listing
  that contradicts every install it could be is keyed to the one release those installs are
  keyed to in every document order -- the release review found it keyed by whichever install
  it met first, so with one install keyed and the other not its skip was the target's (exit 2
  under `--fail-on-incomplete=target`) in one order and nobody's (exit 0) in the other. (D166
  revised)
- Image layers and npm roots, per the release check of main 19ccdf6: a `..` in a link target is
  folded only after the visible type of every ancestor is known, so a directory an upper layer
  deleted and a child recreated, or one holding an opaque whiteout, is still traversed (BusyBox's
  7 findings and the Critical in SARIF, were 0); two global npm roots that reach one manifest
  through a symlink or a hardlink are one install at both logical paths (4 findings, were 8),
  and asking the same link twice is not a cycle. The same-layer whiteout order is unchanged and
  one rule for every layer: a whiteout after the file it names in the same layer removes it, as
  moby's and containerd's untars do, on `docker-archive:` and `oci-dir:` alike -- the release
  review found a first cut that keyed the order on the layer's media type, which the tarball
  reader does not preserve, so one image had read exit 0 through `oci-dir:` and exit 2 through
  `docker-archive:`. (D160 revised; `docs/DESIGN.md`, "Layer semantics")
- `scandiff`: each tool's capture state carries the id of the run that wrote it, and a replay
  accepts only the captures of the completed run record -- two runs that emitted byte-identical
  reports no longer replay as one, a state with a run id requires its record, and a run whose
  first record could not be written marks its tools pending so a later state write exposes the
  interruption. Captures from before the run id (the weekly archive's shape) still replay.
  (D167 revised)
- Image paths and npm roots, per the release check of main 60c512c: a `..` inside a link
  target folds one component at a time, each decided by the newest layer that speaks of it
  (`/data/marker/../route/../packages` with `route` a symlink, or deleted or replaced by a file
  above a lower directory, now reads the database the link reaches: BusyBox's 7 findings and the
  Critical in SARIF, were 0); an npm root whose external target is itself re-pointed above reads
  the install it leads to (0 → 4 findings) and one whose target a file replaced reads nothing and
  is unread with the reason (was 4 findings for a hidden copy); every name of an install under a
  re-pointed root carries its layer. (D160 revised)
- CycloneDX and VEX, per the release check of main 60c512c: three bare listings of one package
  (two at different source versions, one stating none) left an install that states no source
  version judged in one placement and unjudged in another; every install is now weighed against
  every bare listing it could be once the document is read, with the contradicting pair named
  (70 findings, exit 2, in every placement; was 90 and exit 0 in one). A bare twin's
  `distro=alpine-3.20` no longer overwrites the install's 3.19 on the merged purl, and a VEX
  statement scoped by `distro=` is held to the release the package was evaluated under, so a
  statement for 3.20 does not exonerate a 3.19 install (2 findings back, exit 1); a top-level
  purl written without `@version` keeps the version its joined listing states. (D166 revised,
  D121 refined)
- `scandiff`, per the release check of main 60c512c: every live run of a target writes a run
  record (`<name>.run.json`), incomplete before its first scan and complete with every tool's
  outcome after its last, and a replay reads it first -- a run interrupted while trivy ran no
  longer replays its new assay and grype captures beside an earlier run's trivy capture as a pass,
  and a failed grype run whose state file was held open no longer replays the earlier success as
  its own; a capture without a record replays as before, and a state file that contradicts the
  record refuses the replay. (D167 revised)
- Image npm roots and paths, per the release check of main b732cac: a physical root is resolved
  through the links at its own ancestors (`/opt/active -> /opt/runtime` above a root linked to
  `/opt/active/node_modules` had read the stale copy: 0 → 4 findings, and 0 when the stale copy
  is the vulnerable one); a root linked to a directory containing it is read where it is, every
  run alike (was 0 findings, or 1..8 incomplete by run); two roots to one install are one package
  with both names (was 8 findings); a cyclic root parent is unread, exit 2 under the strict gate;
  a `..` inside a link target folds only over a directory the layers show (`/data/absent/../qa-db`
  with no `absent` now falls back to the next apk database: 0 → 7 findings) and never counts as a
  link hop (44 `a/..` over one symlink no longer fail the scan). (D160 revised)
- CycloneDX, per the release check of main b732cac: a document's verdict no longer varies by run
  -- an install stating no source version takes its bare records as candidates together, and two
  that contradict each other leave it unjudged with the reason (one SBOM had read 70 or 65
  findings by run; now 45 with the i386 install reported, identically over 64 processes); a bare
  listing joined by an arch-stating twin lends what it stated, not the twin's key (an unkeyed
  aarch64 install is not evaluated in either listing order); a bare listing that contradicts its
  one twin is its own marked listing and the install keeps its 20 findings wherever the two are
  placed; a join keeps both listings' purl qualifiers, so a `distro=`-scoped VEX statement still
  reaches the install. (D166 revised)
- `scandiff`, per the release check of main b732cac: a per-tool state file (`ok` + SHA-256,
  `failed`, `unsaved`) is what a replay trusts, not the files' times -- a failed run's capture
  moved through a ZIP had replayed as a success, and a success whose capture could not be written
  over a locked file had left an earlier success standing as its own; trivy's `SchemaVersion:
  null` diagnostic is a failure, not a measurement of 0. (D167 revised)
- `scandiff`, per the release check of main 5197df4: a grype capture whose `matches` is not an
  array (`null`, in grype's diagnostic object) is malformed, live and offline; trivy's diagnostic
  JSON is a hard failure on a committed floor (ERROR, was a BREACH measured as 0) and a failed
  measurement on an informational block (a warning, no numbers to paste); a failed run's
  `.failed.json` marker outlives a locked success capture and the replay fails as the run did until
  the next successful run; the report's top-level `image` digests identify a capture whose
  provenance is gone. (D167 revised)
- CycloneDX, per the release check of main 5197df4: a release stated only for another
  architecture no longer keys an install whose records state none (an aarch64-only Alpine 3.19
  had keyed a separate x86_64 busybox: now 2 findings and 1 not evaluated, exit 2 under
  `--fail-on-incomplete=any`, in either order); a bare listing beside arch-stating installs is
  lent to every one it agrees with rather than joined to the first (the same Debian 11 SBOM had
  read 45 findings or 25 with a contradiction by listing order; now 45 either way), takes the
  joined install's purl so an `arch=`-scoped VEX statement reaches it (suppressed 1 in both
  orders, was 0 or 1), and one that contradicts every install is its own marked listing. (D166
  revised)
- Image layers and npm roots, per the release check of main 5197df4: an explicit directory in
  an upper layer replaces a lower layer's symlink at that name, so the database behind the old
  link is no longer read (`lib/apk/db` restored as a directory had lost BusyBox's 7 findings, a
  Critical among them, in JSON and SARIF; the same shape had revived a deleted npm package); a
  `..` after a link component is applied once the component is known (`/opt/route/../qa-db`
  through `opt/route -> /srv/nested/deep` reads the right file, for an npm manifest and an apk
  database alike); an npm root whose parent is a link, or that is itself a link outside every
  root, is read where it physically is by one more pass and reported at the fixed path (4
  findings, were npm `none` or unread); a parent link to nothing leaves the root unread with the
  reason. The same-layer whiteout order is unchanged and its semantics are now a stated rule
  (`docs/DESIGN.md`, "Layer semantics"). (D160 revised)
- `scandiff`, per the release check of main 42b0c09: a grype document without a `matches` field
  (its `{"error": …}` diagnostic) is malformed, and with a nonzero exit the hard failure it is --
  101 agreements had collapsed to 0 and the gate passed; an assay document without `summary` is
  malformed likewise. A failed scan's capture is filed as `<name>.<tool>.failed.json` and the
  good name removed, so `-offline` cannot promote what the live run refused. An offline capture
  with no argument field is identified by the digests it records (assay's image digests, grype's
  manifest/repo/image digests, trivy's `Metadata`); one recording neither is accepted with a
  warning under a pinned ref. (D167 revised)
- Image layers and npm links, per the release check of main 42b0c09: the image's resolver follows
  a symlink at an intermediate component of a wanted path (a package directory linked to
  `/opt/current`, re-pointed by an upper layer, had read the old manifest; RHEL 10's
  `var/lib/rpm` link now reaches the database under the traditional name); a regular file put
  over a package directory hides the lower layer's manifest (4 stale findings); a linked install
  whose manifest is itself a link through `lib64` and `..` reads the right file (all 4 findings
  had been lost), and a re-homed relative manifest link applies its `..` after the link before
  it; each alias of an install is located in its own layers, so an alias or re-homed root
  re-pointed in an upper layer is unowned; every alias of a missing install is unread. A whiteout
  after the file it names in the same layer still removes the file -- what moby's and
  containerd's untars do, re-read 2026-11-11. (D160 revised)
- CycloneDX, per the release check of main 42b0c09: an OS whose ecosystem keys from its ID alone
  (Wolfi, Arch) declared with no version beside its packages keys them (openssl read 0 of 84
  findings, exit 0, as a sibling of a version-less `wolfi`); two known families declared with no
  release refuse the context whichever was declared last (`debian 11`, `alpine`, `debian` had keyed
  busybox to Debian: 51 findings); a keyed record stating no architecture keys its arch-stating
  twins in either order (25 findings; one order had read 0); a bare listing beside an x86_64 and an
  aarch64 install of one release joins one of them, not both (2 installs, 4 findings; was 1 and 2);
  and the subject walk is linear again -- a 1,000-package SBOM parses in 4 ms and 3.4 MB where it
  had taken 544 ms and 490 MB. (D166 revised)
- `scandiff -offline` holds the grype (`source.target.userInput`) and trivy (`ArtifactName`)
  captures to the pinned ref as it holds assay's, so a target re-pinned with only its assay capture
  regenerated is not judged on the old image's other two; a trivy mismatch on an informational block
  is a warning. (D167 revised; PR #276 review)
- `truthset -offline`: the run's database is the first trusted capture's, a locally built database
  (no digest) included, so a local-database capture and a published-database capture are the same
  ERROR in either order instead of passing as the published database's when the local one sorted
  first. `scandiff -offline`: a capture whose recorded target is not the floors file's pinned ref
  is an ERROR with the reason (a BCI capture had passed under a target re-pinned to Alpine).
  (D161, D167 revised; QA 2026-11-11)
- Image npm links, per the PR #275 review: a package directory or manifest that is itself a link
  under a directory another root is linked to is read at the logical path; several links to one
  install are one package located at every name; a package directory replaced by a symlink hides
  its lower layers even when a later layer puts a directory back; a link crossed twice without
  looping is not reported as a cycle. (D160 revised)
- Image npm links (QA 2026-11-11): a root linked to a directory under another root re-homes the
  packages read there (lodash 4 findings, were 0 with exit 0); package-link chains are grouped by
  their end and a cycle leaves every link unread (exit 2 under the strict gate); a manifest link
  through `/lib64` (with or without `..`) reads the right file; a package directory replaced by a
  symlink in an upper layer hides its lower-layer manifests (2 findings, were 6); a middle link
  retargeted in an upper layer un-owns the path, and `lib64 -> lib -> usr/lib` lends the owner
  while `/sbin/../usr/lib` does not; npm's `.bin` link is not a package (exit 0, was 2).
  (D160, D162 revised)
- CycloneDX: three listings of one package, one keyed to Debian 11 and two stating the equivalent
  source version as `0:…` and `…`, are judged in either order (25 findings; one order had read 0,
  exit 0 under `--fail-on low`): the identity's key is adopted before the versions are compared.
  Two listings stating different architectures (`arch=x86_64`, `arch=aarch64`) are two installs,
  not one. An OS declared with no release at all (Alpine with no version, `linux`) no longer keys
  its packages to a Debian declared at the top (51 false findings) nor switches off the purl's
  `distro` qualifier beside it. (D165, D166 revised; QA 2026-11-11)
- `truthset -offline` sets an unproven capture aside before the run-wide database check: a stale
  capture sorting first no longer fixes the run's database and fails every proven case with a
  digest mismatch (exit 2). (D161 revised; PR #268 review, round 2)
- Linked npm installs, per the PR #271 review: a link's `..` is applied after the links before it;
  only an installed package's manifest link is a candidate (a dangling `examples/package.json` no
  longer makes a scan incomplete); a target counts as already read only when it was inventoried as
  an installed package (lodash linked into another package's resources is read again); an upper
  layer that replaces an OS-owned manifest with a link is unowned; and a global `node_modules` root
  that is itself a link is listed unread with npm `partial` (was: 0 findings, npm `none`, exit 0).
  (D160 revised)
- An npm package installed through a link under the global `node_modules` roots is read: a
  `package.json` that is a symlink or hardlink, and a package directory (`x` or `@s/x`) that is a
  symlink, each yield the package at its logical path (were: 0 findings, exit 0, npm `none`). A
  candidate that does not resolve, and a linked scope directory, are listed in `unread[]` with the
  reason, so `--fail-on-incomplete=target` exits 2, and the npm `applicationScope` state is the
  new `partial` -- schema 22, breaking for a consumer switching on that state. A directory link's
  target is not walked, so its own nested dependencies are not read; a target already read under
  a root (pnpm's `.pnpm` layout) is counted once; an error reading a linked `package.json` fails
  the scan. (D160 revised; QA 2026-11-10)
- CycloneDX: an operating-system component keys its own children (Alpine as `metadata.component`
  with busybox under it no longer reads Debian findings when a Debian is declared at the top), and an
  unkeyed listing merges into a keyed twin only when the twin is unique -- with two releases to
  choose from it is not evaluated instead of joining whichever came first. (D166 revised; PR #270 review)
- A CycloneDX distro package is keyed by the OS declared in its own branch of the document: an
  Alpine OS component nested with busybox under `metadata.component` keys it (was: not evaluated,
  exit 2 under `--fail-on-incomplete=target`), and a document with Debian at the top and Alpine
  under the subject no longer keys busybox to `Debian:11` (51 false findings on the public DB).
  Two different OS side by side give no context; a purl's `distro` qualifier then identifies the
  package, and without one it is reported not evaluated. (D166, revises D83; QA 2026-11-10)
- A package listed twice in a CycloneDX document whose two source versions differ only in spelling
  (Debian's `2.31-13+deb11u13` and `0:2.31-13+deb11u13`) is judged: the versions are compared with
  the ecosystem's own ordering, not as strings. (D165 revised; PR #269 review)
- A package a CycloneDX SBOM lists both in `components` and in its subject keeps the source
  version either listing states, whichever comes first (Debian 11 libc6/glibc: 20 findings one way round, 25 the other,
  now 25 both); two listings stating different source versions, or different source names, are judged on neither, as one
  target-cause skip naming both, so `--fail-on-incomplete=target` exits 2. (D165, QA 2026-11-10)
- `truthset -offline` holds each capture to the SBOM its case's label generates (the capture's
  `provenance.target.sha256`): a capture of another target, or one recording no target, leaves the
  case's labels UNEVALUATED instead of judging them -- a v2.0.0 capture had judged a v1.0.0 clean
  label TN. (D161 revised; PR #268 review)
- An upper layer that deletes a real `/lib64` and relinks it to `/usr/lib` no longer lends the
  package that owned the old `/lib64` files to the independent `/usr/lib` copy: a top-level link
  spells an owner path only for an ownership record no older than the link. (D162 revised; PR #267 review)
- An image whose `/lib` and `/usr/lib` (or `/bin` and `/usr/bin`) are separate directories no
  longer reports an OS package that owns a file under one as the owner of the other's independent
  copy: `locations[].ownedBy` spells a path only through the image's own top-level
  directory links into `usr/` (including Fedora's and Arch's `sbin -> usr/bin`). (D162 revised, QA 2026-11-10)

### Security
- Release builds hold the Go toolchain to 1.26.11 (`go.mod`'s `toolchain` line), the first patch
  with GO-2026-6859 (`net/http`) fixed; the release's post-build `govulncheck` gate found it in a
  1.26.10 build and would have stopped the release. `go test` and `make build` on an older patch
  release fail the same floor check.

## [0.17.0] - 2026-11-10

### Added
- **JSON `schemaVersion` 20** (additive): `findings[].advisory.related` carries the record's own
  related ids — where Amazon ALAS, Fedora Bodhi, Oracle OVAL and the distro-authored OSV records
  (Rocky, AlmaLinux, Chainguard) name the CVE they fix. Before, the JSON reached those CVEs only
  through `ratings[].advisoryId`, when an annotation source had rated them. `cmd/truthset` joins a
  label's CVE through `related` (the ratings only as a last resort), which closes four false misses
  on the Amazon Linux 2023 labels, and `cmd/scandiff` forms CVE tuples from it. (D164)
- A probed application package's location names the OS package that owns its file (D162):
  `findings[].package.locations[].ownedBy` is `{name, version}` of the rpm, deb, apk or pacman
  package whose file list holds the path — rpm's BASENAMES/DIRNAMES/DIRINDEXES header tags
  (all three database backends), apk's inline `F:`/`R:` lines, dpkg's `info/*.list` and
  pacman's `files`, the last two read in the probes' existing layer pass (no new pass). So the
  npm tree under `usr/lib/node_modules` that ubi8/nodejs-18's `npm` and `nodejs-nodemon` RPMs
  bundle, and the Go binary an Arch package ships, say so, and a reader can tell the distro's
  copy — whose advisory is the OS package's — from one the image author installed. Exact-file
  ownership, and layer order: a file in a later layer than the record that names it (an
  `npm install -g` over the RPM's tree) is unowned. A merged-`/usr` deb list's `/bin/foo` owns
  the probe's `usr/bin/foo`. A location no OS package lists has no `ownedBy`; an unreadable
  list owns nothing and never fails the scan. **JSON `schemaVersion` 19** (additive).

### Changed
- A finding on an installed build that is at or above a fix the advisory released, while the
  advisory's open range still lists the package as affected (SUSE's "released, In progress"
  shape, Red Hat's erratum-then-reopened one), reads in its evidence "`<v>` is at or above the
  released fix `<X>`; the advisory also lists the package as affected at every version, with no
  fix recorded for that" instead of "with no fixed version recorded". Verdict, `evidence.fixed` and fix
  state are unchanged; no schema change. (D163)
- `cmd/truthset` holds a label's `validFrom` against the database: a label whose key's
  `coverage[].dataAsOf` is before its `validFrom` is listed as not judged (`PREDATES`), counted
  in the report and left out of the judged-label count, the metrics and the exit code; a scan
  document with no coverage date judges as before; a frozen key (D110) is dated by its freeze, the
  earlier of the two dates; a run in which every label predates the database exits 2 rather than
  passing an empty table. `validFrom` must be a real `YYYY-MM-DD` date. The Debian:11 matcher
  labels carry `validFrom` 2026-08-19, the key's freeze date they were verified against. The
  `truthset report` document is **schema 2** (additive: `predates` and the `PREDATES` outcome). (D161)
- `testdata/groundtruth/labels.json` grows from 84 to 140 labels and from three to nine families:
  rhel, alma, amzn, wolfi, npm and go join alpine, debian and leap, every new label researched
  from the upstream's own advisory and re-verified against it. `expect.fixed` is spelled as the
  provider's record spells the fix (Red Hat with the epoch, OSV Go without the `v`). The loader
  reads a Go purl's name as its whole module path and an npm scope as part of the name. First
  live run: 126 judged, precision and recall 1.000 (0.937–1.000); the amzn labels judge from the
  first database built after D113 revised. (D161)

## [0.16.0] - 2026-11-09

### Added
- `cmd/truthset` (D161): precision and recall against committed ground truth. Each label in
  `testdata/groundtruth/labels.json` — a package at a version, a CVE, the expected verdict and
  the upstream statement it was read from — is scanned through the SBOM path against the pulled
  database and judged; the table gives per-family and total figures with Wilson 95% intervals,
  then every label that did not hold; `class: data` rows (known data gaps) are printed and kept
  out of the metrics. Exit 0 all held, 1 a label did not hold, 2 a scan could not run. `-keep`,
  `-offline` and `-out` as in `cmd/scandiff`. The weekly `scanner-diff.yml` runs it after the
  differential and fails on 1 or 2. Seeded with the 2026-11-04 QA harness's 84 checks; the
  first run corrected one label from SUSE's own statement (CVE-2026-34182's released build is
  still "In progress"). Not shipped by `make build`; no report schema change.
- An image scan reads application packages at two fixed locations (D160, revises D70): the
  installed `package.json` files under `usr/lib/node_modules`, `usr/local/lib/node_modules` and
  `opt/app-root/src/node_modules` become `npm` packages (nested copies included, each at its own
  path; a version-less one is a counted skip), and ELF executables directly in `usr/bin`,
  `usr/local/bin`, `bin`, `sbin`, `usr/sbin`, `usr/libexec` and `usr/local/sbin` that carry Go
  build info become the `Go` packages a `file:` scan derives. One extra layer pass for all ten
  locations; a non-ELF executable is declined after four bytes; D112's limits apply unchanged.
  Measured on all 26 differential targets first: nothing outside those locations, so ubi8n18's
  41 and bci156's 47 grype-only tuples are now assay's to judge. Python, Java, and npm trees or
  Go binaries anywhere else stay unread and disclosed. A binary's unstamped `(devel)` main module
  is not a component for the probe (a `file:` scan keeps counting it, D36); an executable over
  the per-file limit is declined at its header rather than read and failed; an entry a newer
  layer puts at a binary's path shadows the binary below it, whatever the entry is.

### Changed
- **JSON `schemaVersion` 18 — breaking for a consumer switching on
  `inventoryScope.applicationPackages`**: the field gains a fourth value, `partial` (every image
  scan reports it from now on; `not-read` no longer occurs there), and `inventoryScope` gains
  `applicationScope[]` — per ecosystem `read`, `none` (probed, nothing there) or `not-read`, with
  the `roots` a probe reads. The D141 stderr note and SARIF `assay/inventory-scope` result now
  say what was read and where, and what was not. (D160)
- `cmd/scandiff` treats `npm` and `go-module` as inventoried types (a grype-only tuple of
  either is judged by the floors, a `maxGrypeOnlyApp` ceiling on either is refused), and the
  three D117 seeds they carried are removed from `.github/scanner-diff-targets.json`. archlinux's
  `maxFindings` 44 → 106 and `maxAssayOnlyFixed` 25 → 84: captree's Go 1.26.1 standard library
  carries CVEs grype does not report for an alpm-owned binary (measured 53 / 42 on the branch's
  dispatch, D93's 2×). (D160)
- `docs/operating-envelope.md` (and its Korean twin): what a scan bounds itself (D112's sizes,
  the 40-link bound, `--timeout`'s reach and that without it there is no deadline), what
  go-containerregistry v0.21.7 bounds (manifest 100 MiB, token body 64 KiB, three attempts,
  redirect-to-IP-literal refused and redirect-to-DNS followed, proxy environment honoured),
  the memory model with peak RSS marked unmeasured, the credential chain, that a kill leaves no
  exit-2 line and no `--provenance` sidecar, what the deployment must provide, and a checklist
  for the S-2 test report whose commands are derived, not yet run. Linked from
  `docs/integrations.md` and `SECURITY.md`. (QA 2026-11-04 S-2)
- The deferred-decisions entry *Debian 11 after LTS* records the 2026-11-09 measurement of a
  second Debian source against the QA image's 216 findings (Freexian's ELTS data: 0 would
  disappear, 13 would gain an ELTS-only fix, 81 a reason, 7 are not-affected false positives;
  Debian's own tracker no longer carries bullseye) and why it is deferred: the D110 carry
  interaction, unknown terms, and no actionable gain for a non-subscriber. (QA 2026-11-04 P-6)
- The frozen-key sentence the table footnote, SARIF's `assay/frozen-data` and `--explain` share
  now says what frozen costs: "…the upstream stopped publishing some or all of it, and fixes it
  has published since may be missing here" ("may": the date shown is the freeze, which can
  trail the data's own date, and an entry-level freeze sits on a key the upstream still serves).
  Debian LTS shipped bullseye DLAs after the `Debian:11` freeze and Freexian ELTS has shipped
  every bullseye fix since; a reader of the date alone took the key for complete, and the EOL
  line's "still under ELTS until 2031" beside it read as coverage. (QA 2026-11-04 P-6)
- `docs/integrations.md` gains "Operating assay on targets you did not author": the
  obligations of a service or shared runner, each tied to the report field that carries it
  (`--config none`, `summary.components`, `eol`, `coverage[]`, `--db-max-age` and what it
  refuses on the current artifact). The deferred entry "Safe handling of externally supplied
  targets" records the revisit. (QA 2026-11-04 P-5)
- The weekly scanner differential and the nightly D114 gate gain a `ubi10` target
  (`registry.access.redhat.com/ubi10/ubi`, digest-pinned), seeded from a measured run at D93's
  85% / 2x (minAgree 326, minFindings 333, maxFindings 784, maxAssayOnlyFixed 25). Red Hat's
  2026-11-05 corpus regeneration collapsed RHEL 10's binary no-fix statements into source-package
  ids with no RHEL 10 target to notice; the scan was unaffected (392 findings before and after,
  matched through `Package.Source`), but the next such change would have been invisible. No trivy
  block: trivy reports nothing for RHEL 10. (QA 2026-11-06)

### Fixed
- A key is dated by its own archive, not by its provider's oldest one. The store's
  `Provenance` gains `KeyAsOf` (additive Meta JSON, no store schema bump): the OSV provider
  dates each key by the archive that declared it, the Amazon provider each release by the
  stalest of its own active repositories, carry-forward a whole-key frozen key by its freeze,
  and `--db-max-age`, D110's freeze date and the report's `coverage[].dataAsOf` read that date
  where one was recorded. Before, the amazon provider's one `DataAsOf` — 2025-03-06 on the
  2026-11-09 artifact, set by one quiet Amazon Linux 2 extras topic — refused every Amazon
  Linux 2023 image scan under `--db-max-age=168h` with the remedy "run `assay db update`",
  which could not help; and `Debian:11`'s freeze was dated 2026-08-19 by the CleanStart
  archive's `Last-Modified` rather than Debian's own. An existing freeze is carried unchanged,
  so `Debian:11` keeps its (older, conservative) date; the next key to freeze is dated by its
  own archive. **The JSON report's `schemaVersion` is 17** (additive, no new field):
  `coverage[].dataAsOf` keeps its type but no longer always equals the provider's date in `db
  status`. A database built before this records no per-key dates and reads as before until the
  next `db update`; AL2023 is then dated by the stalest of its core, nvidia and kernel-livepatch
  repositories, so a short gate can still refuse it on a livepatch-quiet week. (D113 revised)
- The Red Hat reader resolves `cpe:/o:redhat:rhel_els:N` (Extended Life-cycle Support) to
  `Red Hat:N` for a statement (a `known_affected` id, or a `fixed` id with no version). Red
  Hat's 2026-11-05 corpus regeneration moved the whole-product ids every bare RHEL 4–7 no-fix
  statement hangs on from `enterprise_linux:N` to `rhel_els:N`, and the 2026-11-06 publish lost
  4,085 (advisory, key) pairs under the frozen Red Hat:4–7 keys and 460,000 no-fix entries while
  the live keys held. A versioned `fixed` id
  under an ELS platform is still dropped, for D47's reason — a channel's fix cannot be keyed to
  the major — and is now counted on its own ("fixed builds on an ELS channel") rather than folded
  into "non-mainline products". The scan's Red Hat note names ELS beside EUS, AUS, TUS and E4S.
  (D47 revised; QA 2026-11-06)

## [0.15.0] - 2026-11-06

### Added
- `--config none` runs a scan with no ignore file at all: `.assay.yaml` is not looked for in
  the working directory and nothing is waived, and the report's provenance records
  `ignoreFile.path: "none"`. Discovery reads the directory the scan runs from, so a scan of a
  checkout you did not author ran under whatever waiver list it carried, and the only opt-out
  was a file saying `ignore: []`. (QA 2026-11-02 P3 #23)
- The nightly publish takes a boolean `force` dispatch input. `true` passes `--force` to
  `db push` for that one run, overriding its coverage and Ubuntu fix-state (D157) refusals
  after a human has classified the refusal as a real upstream change; a schedule run has no
  inputs and never forces, and the D114 regression gate runs and refuses either way. The
  2026-11-03 and 11-04 nightlies were refused on `Ubuntu:26.04:LTS` over Canonical's resolute
  kernel SRU, and the only override was a local build on a workstation holding the signing
  key. `internal/ciguard` holds `--force` to that one site, behind the input's test.
  (QA 2026-11-04 nightly follow-up)

### Changed
- The Red Hat and SUSE CSAF delta passes refuse more than 20,000 changed documents only when
  the archive is also more than 21 days old; behind a fresher archive they are fetched, with a
  progress line saying how many and how old the archive is. Red Hat regenerated its whole
  corpus on 2026-11-05 (20,514 documents that day) behind a five-day-old archive, and the
  count alone had read that as a stalled archive and failed the build. (QA 2026-11-06, D135
  revised)
- An empty `--config` value (`--config=`, `--config ""`) is refused at parse with a message
  naming `none`; it used to mean "discover", silently. A job that passes an unset variable
  there now exits 2 instead of scanning under whatever `.assay.yaml` the working directory
  holds. (QA 2026-11-02 P3 #23)

- The documentation no longer calls exit `0` "clean". README, `docs/integrations.md`,
  `docs/compatibility.md` and `CONTRIBUTING.md` now say what it is: no `--fail-on*` gate tripped,
  which a scan run with no gate, a scan whose findings were all waived and an SBOM with no
  components all satisfy; the JSON `summary` is what says what was found. The two CI examples
  install `assay` from the commit the latest release was built from, as the README does, instead
  of `main` (the release job now keeps all four pinned, and `internal/ciguard` fails when any of
  the four names a branch or tag or when they disagree), and the GitLab example installs
  `openssl`, which `install.sh` verifies the checksums signature with and the `alpine` image
  lacks -- copied as it was, the installer refused to install. Korean copies updated alongside.
  (QA 2026-11-04 #6, #8)

- `--db-max-age` and `--db-max-rating-age` accept the space form (`--db-max-age 48h`) as well
  as `=`, like `--timeout` and `--platform`. `docs/integrations.md` and D113 write both flags
  as `--db-max-age <duration>`, and that copied spelling exited 2 while the `=` form beside it
  worked (QA 2026-11-02 #12). A trailing bare flag with no value is still refused with the
  same message, and a bad value in the space form is refused with the `=` form's wording.

- Six stale statements in the documentation and help text (QA 2026-11-02 P3 #10, #13, #14,
  #15, #20): the `--output sarif` help, `docs/DESIGN.md` and `docs/deferred-decisions.md` said
  every not-evaluated result is note-level, when since D109 and D158 a manifest not read and a
  component with no version or purl are warning-level; the README and `CLAUDE.md` counted ten
  lockfile formats where `dirscan` reads thirteen; the README and `CLAUDE.md` named a terminal
  D number (`D146`, `D79`, `D36`) that the roadmap had long passed, and now describe the
  numbering without one; the signing entry in `docs/deferred-decisions.md` said verification
  "follows in its second PR" after PR #181 (the second half of D137) had shipped it; and the frozen-key operating
  procedure said `db-publish.yml`'s `workflow_dispatch` declares no inputs, when it has declared
  the D110 `seed` input since #142 (and still no force switch). Korean copies updated alongside.
- `scandiff`'s table prints two new columns, `A_BRIDGED` and `G_BRIDGED`, right after `GRYPE`:
  how many tuples the bare-advisory bridge added into assay's set and into grype's. Measured
  2026-10-13 on wolfi, `ASSAY` rose 46 to 74 while assay's own tuples fell 45 to 41, because 33
  grype tuples were bridged into assay's set as grype's database grew -- a `maxFindings` breach
  on a bridged target could be the comparison tool's growth, and the weekly review had to
  measure the split by hand. No floor or ceiling changes meaning; an `ERROR` row prints `0 0`
  like its other counters. The trivy comparison does not bridge and is unchanged.

- An SPDX document whose DESCRIBES relationship names a real package no longer loses that
  package. The parser dropped the first DESCRIBES target as the document-root pseudo-package
  without checking that it was one, so a document describing the one versioned, purl-bearing
  package it inventories (the project's own `tiny.spdx.json` among them) scanned as "no
  components" -- not cataloged, not counted, in no skip bucket -- and exited 0 under
  `--fail-on low --fail-on-incomplete`; with two DESCRIBES only the second survived. A
  DESCRIBES target is now excluded only when it would not have become a package anyway (no
  purl, `pkg:oci`, no version -- the shapes syft and Red Hat write for the root), every
  DESCRIBES target is examined rather than the first alone, and a described real package is
  cataloged and counted like any other (D84 revised). The ubi9-micro and syft-1.51 root
  shapes are still dropped uncounted.
- Both CSAF readers carry a leaf purl's `epoch=N` qualifier into the stored fixed version as
  `N:version-release`, the shape the rpmdb cataloger writes for an installed build. Red Hat's
  Hummingbird reader (D98) took the purl's `@version` alone and stopped at the `?`, so nginx
  (epoch 2) and tomcat10/11 (epoch 1) were stored fixed at an epoch-less version that every
  installed build sorts above, and a vulnerable build was reported clean -- 67 of the 403
  distinct Hummingbird purls in the 160 newest live documents, on the image the weekly
  differential scans (QA 2026-11-02 #4, P1). SUSE's reader (D77), which the Hummingbird one
  was copied from, had the identical gap, latent because every epoch-qualified purl in its
  archive is a Liberty Linux build the key fold refuses (#5, P3). Both now read the purl
  through `pkgmeta.ParsePURL` and `pkgmeta.EVROf`, the rule the scan side has applied to SBOM
  purls since D83: a zero or absent epoch stays unprefixed, an empty version never gains one,
  and D131's split of a version-less SUSE build is unchanged. Each provider's progress line
  counts the epoch-carrying fixed entries (`HummingbirdFixedWithEpoch`, `RecommendedWithEpoch`).
  The published artifact's Hummingbird nginx and tomcat records stay wrong until the next
  nightly rebuilds it.
- An SBOM's deb and rpm packages are judged on their SOURCE version, as the image's are. Both
  readers kept the source name from the purl's `upstream` qualifier and dropped the version --
  deb's `util-linux@2.38.1-5+deb12u2` lost its `@` half, rpm's `httpd-2.4.62-1.fc40.src.rpm`
  was stripped to the name -- so the matcher's source-version comparison (D41) never ran on
  SBOM input and the binary's own version, epoch included, was compared with a source-keyed
  fix: bsdutils `1:2.38.1-5+deb12u3` from util-linux `2.38.1-5+deb12u2` was a finding from the
  image's dpkg status and clean from the same package's CycloneDX or SPDX, with no skip (QA
  2026-11-02 #1). deb keeps the version half, and the CycloneDX reader fills it from
  `syft:metadata:sourceVersion` when the purl names the source without one; rpm keeps the
  SRPM's version-release and places its epoch by D153's rule over the whole document (the
  main package's, else the siblings'), so mod_ssl `1:2.4.62` beside httpd is found through
  httpd and perl-B beside perl `4:5.32.1` is not flagged. A VEX statement written against a
  deb source version now applies to the SBOM's binaries built from it. The report's existing
  `source.version` field is filled; no schema change.
- `db status` reads Ubuntu LTS and SUSE service-pack releases when it prints the `covers:`
  range. The release parser cut at `.` and required a bare number on both sides, so
  `Ubuntu:22.04:LTS` and `SLES:15.SP7` were unparseable and sorted past every parsed release;
  against a real database the line read `Ubuntu:23.10..26.04:LTS (11 releases)` and
  `SLES:11..15.SP7 (21 releases)` while the database held Ubuntu 14.04:LTS through 22.04:LTS
  and SLES 16.0/16.1 -- telling an Ubuntu 20.04 or SLES 16 operator their release was outside
  the range (QA 2026-11-02, #9). A `:`-suffix is now dropped before the number is read and
  `SP` is the minor, so the same database prints `Ubuntu:14.04:LTS..26.04:LTS (11 releases)`
  and `SLES:11..16.1 (21 releases)`. Shapes that still do not parse (`edge`, `stream`,
  `rolling`) keep the lexical fallback, and two spellings of one number order as strings so
  the ends do not depend on sort order. `--output json` lists the keys verbatim and was
  already right; the count never changed.
- An installed version no comparer can read (dpkg's empty Version, `(none)`, a malformed
  string) is now skipped with the target's cause against every advisory, open-ended ranges
  included. Before, a `[0, )` range -- Debian's unfixed set, every CSAF no-fix entry -- resolved
  its sentinel without comparing and reported the package AFFECTED, with evidence naming a
  comparison nobody made, while the fixed-range advisory beside it was correctly skipped (D9,
  D30). (QA 2026-11-02 #2)
- A range with closing bounds but no `introduced` event is refused as malformed and lands in
  the skipped list, instead of walking to a silent "not affected". No current provider emits
  the shape; the OSV schema requires an `introduced` per range. (QA 2026-11-02 #3)
- `db build` retries a Photon OS feed file through a transient failure instead of failing the
  whole build on the first non-200. The provider made one GET per major; the 2026-10-17 nightly
  publish died on a 404 from the Photon CDN for one of the three fixed
  `cve_data_photon<N>.json` URLs, and the file was back the next night. Each major is now
  fetched up to three times with the 0.5s/1s backoff Fedora's provider uses, on 429, 5xx, a
  connection reset or truncated body mid-download, and -- unlike Fedora, because these three
  URLs are fixed and known-good -- 404. Other 4xx, cancellation and a decode error on an intact
  body still fail at once; a file that is really gone fails after three attempts with the
  attempt count in the error. Every retry is announced on the build's progress output with the
  URL, the failure and the attempt. The Last-Modified reading is unchanged.
- A scan run with `--fail-on-eol` warns on stderr when the database's end-of-life data was
  generated more than seven days ago, naming the date and what to run. A ratings-only build
  with `EOL_ENABLE=0` keeps its seed's catalog, as old as the seed, and the D139 warning reads
  the build time, so such a database read as current while a release whose support had ended
  since was still judged supported. Exit code and stdout are unchanged; without the flag, and
  for undated data, nothing is said.
- The nightly publish and the backfill refuse to sign anything but a digest reference: the
  Publish step checks that `db push`'s last line is `<repo>@sha256:<64 hex>`, and the sign and
  self-check steps exit before calling cosign when the step output reaching them is empty.
  Before, an empty output -- a renamed step id, a mistyped output name -- made cosign fail three
  times and the job then reported the artifact "pushed and UNSIGNED" about a name nothing was
  pushed under. `internal/ciguard` now holds every step that maps a step output into `env` to
  such a first-line check, and to a producer declared earlier in the same job.
- The nightly publish's `seed` input reaches the build through `env`, not by expression
  substitution into the script text, and is refused before anything is built unless it is
  `ghcr.io/kun9497/assay-db@sha256:<64 hex>` or `ghcr.io/kun9497/assay-db:<tag>`, the error
  naming both forms. Before, the dispatcher-written value was rendered into the Build step's
  command line in a job whose later steps hold the signing key -- the rule `db-sign.yml` had
  stated since D137 and `db-backfill.yml` followed -- and the input's description asked for "a
  ghcr digest", which a bare `sha256:<hex>` satisfies and go-containerregistry parses as the
  Docker Hub tag `index.docker.io/library/sha256:<hex>`, so a D110 recovery dispatched that way
  failed an hour in. `internal/ciguard` now refuses an expression that reads an input inside
  any workflow's `run:` block. (QA 2026-11-02 #16, #17)
- The alert job of the publish, sign and backfill workflows reads a status job that did not
  succeed -- failed, or cancelled by its timeout or by hand -- as a failure. Before, only
  `failure` counted, so a watched job that passed and a status job that hung until GitHub's
  360-minute cancellation (it had no `timeout-minutes`) reached `scripts/ops-alert.sh` as a
  success, which closed and unpinned the failure issue although `status.json` was never
  refreshed, while the script's own header says a cancelled job is a failure. The three status
  jobs carry `timeout-minutes: 15`, and `internal/ciguard` holds every alert job's `RESULT`
  expression and every status job's timeout. (QA 2026-11-02 #19)

- The nightly publish is scheduled at `17 5 * * *` (05:17 UTC) and the weekly scanner
  differential at `23 20 * * 0` (Sunday 20:23 UTC), off minute 0 where GitHub's queue is
  longest: every one of the twenty nightlies from 2026-10-13 to 11-02 on `0 6 * * *` started
  4.2 to 7.6 hours late (10:12Z to 13:38Z), and the weekly on `0 21 * * 0` 2 to 3.5 hours late
  (22:57Z to 00:30Z), leaving the Monday review routine about fifty minutes of margin. The
  hours are pulled forward so a run that is still late lands where the old one did; the
  expected start windows are recorded in `docs/DESIGN.md` next to `status.json`, and the
  weekly's comment no longer claims "Monday 06:00 KST". (QA 2026-11-02 #18)

### Security
- `github.com/klauspost/compress` is v1.20.2. The v0.15.0 release attempt of 2026-11-06 was
  stopped by its own govulncheck hook (`scripts/release-vulncheck.sh`): GO-2026-6865
  (CVE-2026-116591, published 2026-11-05) is reachable from the zstd reader that decodes
  Red Hat's CSAF archive (govulncheck named seven symbols, `fse.Decompress` among them) in
  every version before v1.20.2, where a crafted two-block frame panics the decoder. No
  release carried the fix before this one; nothing was published from the stopped attempt.

### Fixed
- A CycloneDX document's subject is scanned. The reader walked `bom.components` only, so a
  package written as `metadata.component` -- the slot the specification reserves for the thing
  the SBOM is about, which for a library's own SBOM is the library -- or nested under it was
  never cataloged: not scanned, not counted, in no skip bucket. lodash 4.17.20 written there
  scanned as 0 components, 0 findings, exit 0 under `--fail-on low --fail-on-incomplete=target`
  against the public database, where the same package in `bom.components` gave 5 findings
  including CVE-2021-23337. The subject is now cataloged after `bom.components` under the rule
  SPDX's DESCRIBES follows: a root shape -- no purl (syft's container), `pkg:oci`, a purl
  without a version -- stays uncounted as before; anything else is a candidate or a counted
  skip, and the subject's nested components are walked like top-level ones. A package listed
  both as subject (or under it) and in `bom.components` is one package and one finding, not
  two: the identity is type, name, version and ecosystem key, so a qualifier-only purl
  difference is one package and a bare purl at two component versions is two, and the dropped
  listing's locations and source identity are kept on the one reported. The dedupe is the
  subject tree against `bom.components` only -- two top-level listings, or two both nested
  under the subject, stay two. A distro package as or under the subject is keyed by the
  document's operating-system component as its top-level twin is. (QA 2026-11-02 "CycloneDX
  subject", reproduced 2026-11-04; review of PR #238)
- A table report that could not be written is exit 2. With stdout closed, full or opened
  read-only, `--output json` and `--output sarif` already exited 2 with `error: write report`,
  and so did a table that had findings to list; a table with nothing to list -- a clean scan,
  an empty document, a scan whose every finding was waived -- wrote nothing, exited 0 and
  recorded no `reportSha256`, so a job that redirected the default output to a file it could
  not write read the absent report as a pass. Every line the table writes is now checked, and
  the first failure is reported on stderr the way the other renderers report theirs.
  Reproduced on main with the release binary; the fix is held through `scancmd.Run` and
  through the CLI entry point. (QA 2026-11-04, dimension 4 #5; first seen by QA 2026-11-02)
- `assay scan --help`, `assay scan -h`, `assay db --help`, `assay db -h` and `assay db help`
  print the usage on stdout and exit 0, as `assay help` does. They used to be `error: unknown
  flag` / `error: unknown db subcommand`, exit 2, with nothing on stdout. `db` answers help
  before it locates the database, so a machine with no user cache dir (a scratch CI container,
  `docker run` with a numeric uid and no HOME) gets the usage rather than `error: locate
  database`, as `scan --help` already did there. (QA 2026-11-04 #7)
- Ubuntu 26.10 findings carry Canonical's fix states. The tracker's `stonking` codename was
  not in the table `db build` resolves tracker rows with, so every `stonking_<pkg>` row was an
  unknown-codename tuple and the published 2026-11-01 artifact held `Ubuntu:26.10` with 16,289
  fix-less ranges and 0 wont-fix/not-fixed states (`dev.assay.ubuntu-fix-states`). D157's
  publish guard cannot see a key that was published at zero. `stonking` now maps to `26.10`,
  the same way `resolute` maps to `26.04`; `tenacious` (27.04, development) and `devel` stay
  unmapped on purpose. (QA 2026-11-04)
- A jar's entries are bounded in total, not only one at a time. The cataloger capped each
  entry's decompressed bytes at the 512 MiB per-file limit and nothing capped their sum, so a
  784 KB jar of twelve deflated 64 MiB entries inflated 768 MiB, and the same shape at the
  archive cap reaches hundreds of GiB. One `jar.Parse` now has a budget of 2 GiB -- D112's
  per-scan figure, `source.MaxScanBytes` -- across every entry and every nested archive, charged
  with what each read inflated; running out of it is an error naming the archive, the budget and
  the entry it ran out at, and nothing of the archive is returned. For a `jar:` target that is
  exit 2; for a jar inside a `dir:` scan it is the counted, failed skip an oversized archive
  already is -- in the JSON `unread[]`, the table's count and `--fail-on-incomplete=target` --
  never a partial inventory presented as the archive's. (QA 2026-11-02 #22)
- On the registry path the image config is refused by its declared size before it is fetched. The
  library reads a config blob whole and bounds the read only by the size the manifest declares,
  the registry's own word; a manifest declaring a 256 MiB config streamed 256 MiB and allocated
  twice that before the digest mismatch was noticed. The manifest is already in hand when the
  config is first wanted, so every config read -- the platform check of a single image, the
  platform of an index entry whose descriptor names none, and the diff ids every image path
  verifies -- now refuses a declared size above 16 MiB (`source.MaxConfigBytes`, a constant: a
  real config is kilobytes) with an error naming the declared size and the limit, and the blob is
  never requested. (QA 2026-11-02 #24)
- `scandiff` refuses a target whose `name` is not a plain file name -- `.`, `..`, anything with a
  `/` or `\`, anything `filepath.Base` would shorten -- when the floors file is loaded, naming
  the entry. The name is joined into the `-capture` path, so `"name": "../../x"` wrote its
  captures outside the capture directory. (QA 2026-11-02 #25)
- The `--fail-on-incomplete` / `--fail-on-incomplete=target` verdict prints an `error:` line on
  stderr beside its exit 2, naming the counts and the flag form that fired --
  `error: N package(s) not evaluated and M check(s) incomplete (--fail-on-incomplete)` or
  `error: N package(s), check(s) or manifest(s) of the target itself could not be evaluated
  (--fail-on-incomplete=target)`. It was the one exit 2 with no such line, and the provenance
  sidecar's `run.error` for it, written from a private reason, said `--fail-on-incomplete` even
  when `=target` had fired; the sidecar now records the printed line like every other exit 2.
  stdout and the exit code are unchanged. (QA 2026-11-02 P3 #7)
- The table's headline for a scan in which every finding was waived AND something was not
  evaluated read "No vulnerabilities found in N package(s), but ... NOT a clean result", with the
  Suppressed block under it listing the findings. The incomplete sentences now open with "No
  unwaived vulnerabilities found in N package(s) (M suppressed), but ..."; a scan with no
  waivers prints the sentences it did before. The 0.14.0 all-waived headline is unchanged for
  a scan whose every check ran. (QA 2026-11-02 P3 #11)
- `db update`'s hint on an unsigned artifact leads with the one benign cause: the nightly pushes
  the tag in one step and signs it in the next, so a pull in that window (seconds, up to about a
  minute with retries) sees "not signed" and was steered to `--allow-unsigned`. The hint now
  says to retry in a minute if the publisher pushed moments ago, then the mirror clause, then
  the opt-out. `db update` still makes one attempt. (QA 2026-11-02 P3 #21)

## [0.14.0] - 2026-11-02

### Fixed
- Inside one image layer, the last entry for a path is what the scan reads -- a later file,
  link, type change or whiteout replaces an earlier one -- as tar extraction leaves it on
  disk. Before, the first entry won, so a crafted layer could show the scan a different
  package database than the one the container runs. A hardlink still holds its target as it
  stood when the link was written (D130). (audit 2026-10-22 P4, re-verified 2026-11-02)
- A symbolic link chain inside an image is followed through 40 links, Linux's own limit;
  before, through seven. A path still behind a link after that, or a link cycle, is
  reported as not read -- in JSON `unread[]`, SARIF `assay/not-read`, the table's count, and
  as the target's incompleteness, so `--fail-on-incomplete` and `=target` exit 2 -- where
  before it looked like an absent file and the image like one with no distro or no
  packages. **The JSON report's `schemaVersion` is 16** (additive, no new field): `unread[]`
  may now name a path inside an image, and the table's count reads "path(s) not read".
  (audit 2026-10-22 P4, re-verified 2026-11-02)

- `db build --ratings-only --seed` keeps the seed's end-of-life catalog, and the provenance of
  its enrichment records, when no EOL source is configured (`EOL_ENABLE=0`). Before, the new
  metadata was written over them: the EOL rows were lost, so `--fail-on-eol` warned instead
  of gating on such a database, and `db status` showed the enrichment with no data-as-of.
  A configured EOL source still replaces the catalog. The `EOL_ENABLE=0` line says the
  seed's catalog is kept, as old as the seed. (audit 2026-10-22 P4, re-verified 2026-11-02)

- NVD's HTTP 403, which is how it answers a client over its rate limit, is retried on the same
  bounded schedule as 429 and 5xx. Before, it was held permanent, and one throttled page ended
  a sync that may have run for hours. A 403 that never clears (a rejected key, a blocked
  address) still fails, after the schedule rather than at once. (audit 2026-10-22 P4,
  re-verified 2026-11-02)
- The weekly scanner differential's verdict step fails closed: `exit ${{ steps.diff.outputs.exit_code || 2 }}`,
  as the nightly publish gate already did. An empty step output made it a bare `exit`, which
  returns 0, so a renamed step id or a mistyped output name would have turned every weekly
  run green and closed the pinned failure issue (D138). A ciguard test now holds every
  workflow's `exit ${{ steps.<id>.outputs.<name> }}` to a nonzero fallback the shell does not
  reduce to 0, with the producing step declared earlier in the same job and writing that
  output. (audit 2026-10-22 P4, re-verified 2026-11-02)

- A git, URL or path dependency in `package-lock.json` (v1 and v3), yarn v1's `yarn.lock`,
  `Cargo.lock`, `poetry.lock` or `uv.lock` is no longer cataloged under the version its own
  checkout declares. That version need not be any registry release an advisory names, so the
  scan risked both a false positive and a silent false negative. Such an entry is now counted
  as not evaluated and named on stderr (`not pinned: <lockfile>: <name> (<reason>)`), as
  `pnpm-lock.yaml`, yarn berry, `Gemfile.lock` and `Pipfile.lock` already did. A source the
  checkout itself holds -- a uv `editable` project or workspace member, a yarn v1 `file:` or
  `link:` entry -- is named and not counted, as pnpm's and berry's local entries are. An
  alternate or private registry stays cataloged, and so does a Cargo crate with no `source`
  (the workspace's own). `composer.lock` is unchanged: it records `source.type = "git"` for
  ordinary Packagist packages too. (audit 2026-10-22 P4, re-verified 2026-11-02)
- When several ranges of one advisory hold the installed version, the finding names the fix
  that clears all of them: the highest fixed bound among them, preferring a bounded range over
  an open one. Ranges are a union, so a package stays affected until it clears every range
  that holds it. Before, the first range in the file won, so the advised fix moved with the
  producer's order. The Red Hat and SUSE CSAF providers write one range per fixed build in
  lexical order, and an open range listed first hid the fix altogether. The verdict does not
  change, only the fix shown and `ratings[].fixed`. A range whose bound cannot be read no
  longer hides a later range that holds the version: that is now a finding, not a skip.
  (audit 2026-10-22 P4, re-verified 2026-11-02)
- An advisory bound that does not order against the installed version is the advisory's
  fault, not the package's. This covers Composer's `dev-master`, and a fixed or last-affected
  `"0"` that SemVer and Bitnami cannot read. Before, the skip said "this package's own
  version could not be read" and counted as target incompleteness, so
  `--fail-on-incomplete=target` failed over upstream data. (audit P4, re-verified
  2026-11-02)
- `--explain` on a finding that an ignore rule or a VEX statement suppressed explains it.
  The first line says it is not counted toward the verdict, and by which waiver and why.
  Before, it answered `no finding matches` with exit 2, as if the identifier were mistyped.
  When every finding is waived, the table's headline says so ("No unwaived vulnerabilities
  found ... N finding(s) suppressed, listed below"), instead of the sentence a clean scan
  prints. (audit P4)
- A pinned `requirements.txt` package carries a purl (`pkg:pypi/<name>@<version>`), a type
  and its file's location, as every other Python reader's packages do. Before, a VEX
  statement naming the purl never reached it, with no "matched nothing" warning, and the
  JSON report could not say which file a finding came from. (audit P4, re-verified
  2026-11-02)
- SUSE: a `known_affected` (or not-affected, or no-fix remediation) id for a package with no
  build listed in the document is stored under its product id. Before, it was skipped, and
  when it was the document's only statement the whole document was lost. On 688 live
  documents sampled 2026-11-02, 3,478 ids were dropped this way, and 142 documents yielded no
  record at all. 2,876 "affected, no fix" entries are added on SLES 12 SP5 to 16.x and their
  Leap codestreams (MozillaFirefox, kernel, terraform, apache2 among them). No fixed version
  changes. The `db build` progress line also prints the SUSE leaves with no readable purl,
  which were counted and never shown. A database change: it reaches `db update` with the
  nightly after merge. (D159, revises D126, audit B2)

## [0.13.0] - 2026-11-02

### Changed
- `db build` fails when Canonical's Ubuntu CVE tracker parses to no tuple, or stamps no fix
  state on any fix-less Ubuntu range, and says to set `UBUNTU_TRACKER_ENABLE=0` to build
  without Ubuntu fix states on purpose. `db push` refuses a candidate in which any Ubuntu
  release holds under 80% of its published fix states, counted from the database
  (`--force` overrides). Before, a tracker that stopped parsing published an artifact with
  every Ubuntu wont-fix and not-fixed state gone (2,094,636 on 2026-10-29) and nothing
  failed. (D157, revises D85, audit A15)
- A rating that carries only a CVSS v2 vector -- NVD's for every CVE it never re-scored,
  72,405 of its ratings in the 2026-10-27 database -- is banded from the v2 base score on
  NVD's v2 table (Low/Medium/High, no Critical), where it was `unknown`. v2 is used only
  when nothing else in the same record scores. Findings that were unknown can now carry a
  band and trip `--fail-on`. The JSON report's `schemaVersion` is 15 (additive): a rating
  banded this way carries `"cvssV2": true`, and `--explain` marks it `(CVSS v2)`. A
  finding's ratings now rank by band before score, so a v2 High never outranks another
  source's Critical, and SARIF's `security-severity` stays inside the finding's band.
  (D156, audit A14)

### Security
- The jobs that hold the signing key run nothing pinned by a tag alone. The nightly
  publish installs grype from its release tarball checked against a committed sha256
  (it ran `curl get.anchore.io/grype | sh`), and the trivy and goreleaser actions are
  pinned by commit. (audit A18)
- Builds are held to go.mod's `toolchain` line, now `go1.26.10`. v0.12.0 was built with
  go1.26.9, which carries GO-2026-6809 (crypto/x509, fixed in go1.26.10).
  `scripts/check-go-toolchain.sh` fails a release or CI build below the floor. Each
  GoReleaser build scans its own binary with govulncheck (`scripts/release-vulncheck.sh`)
  before anything is published. (QA 2026-10-30)

### Fixed
- SARIF output reports components the cataloger could not use -- no version, no purl, an
  unsupported ecosystem -- as `assay/not-evaluated` results with their counts. Before, GitHub
  code scanning showed a clean scan where the table said they were not evaluated.
  (D158, audit A16)
- An image layer that replaces a package database, `os-release` or a dpkg/pacman/Bitnami
  record with a directory, device or FIFO now hides the lower layer's file, as the running
  container sees it. Before, the deleted file was still read, and the scan reported an
  inventory the image does not have. A file turned into a directory writes no `.wh.`
  marker, so the whiteout rules never caught it. (audit A10)
- A line over 64 KiB in a Gemfile.lock, Cargo.lock, uv.lock, requirements.txt or a jar's
  pom.properties no longer hides every package after it. The readers stopped at the line
  without an error, and the scan reported the rest as the whole file: exit 0, nothing
  incomplete. (QA 2026-10-30)
- A single-version or empty window is judged on its own when the range lists both opens
  before both closes (`[introduced 1, introduced 3, last_affected 1, last_affected 3]`), which
  had been read as `[1, 3]`. (QA 2026-10-30, revises D154)
- `db update` and `db build --seed` retry an HTTP/2 stream reset mid-download, as they
  already retried a cut HTTP/1 body. A pull that was cancelled or ran past `--timeout` is no
  longer retried. (QA 2026-10-30, revises D140)
- A VEX statement naming the outer index of a nested image index applies to the image
  selected through it, on registry and `oci-dir:` targets alike. (QA 2026-10-30, revises D121)
- An Alpine edge image (`VERSION_ID=3.25.0_alpha20260805`) is reported as not evaluated
  instead of being judged against stable Alpine 3.25's advisories. OSV publishes no edge
  ecosystem. (audit A11)
- A Go binary built with a non-default `GOEXPERIMENT` (`go1.26.7-X:fieldtrack`) catalogs
  stdlib at its release version. Before, the experiment list read as a prerelease no
  comparison accepts, and every stdlib advisory was skipped. (audit A12)
- When a record links two findings for one package, the merged finding's disclosure of an
  apk provides join and of a mirrored advisory's origin follows the displayed record.
  (audit A13, D10)
- `--fail-on-eol` no longer goes red a day early. A release counted as end of life from the
  first instant of the day EOLFrom names (09:00 KST on that day), while D87 promises that day
  is not yet EOL; it is now EOL from the day after. Extended support likewise now covers the
  whole EOESFrom day. Days are UTC. `db build`'s carry-forward of frozen keys (D110) made the
  same comparison and now also treats a release as past EOL only from the day after EOLFrom.
  (audit A9, D87)
- A native gem's platform (`nokogiri (1.13.8-x86_64-linux)` in a Gemfile.lock, or the same
  text in a syft SBOM's gem version) is no longer read as part of its version. Before, every
  comparison against an x86_64 build was an incomplete check, and other builds sorted as
  prereleases: an advisory introduced at the installed version was missed and one fixed at
  it was a false positive.
  On rails/rails's own Gemfile.lock, 130 incomplete checks became 0, 26 findings are no
  longer missed and 2 false positives are gone. The purl keeps the platform. (D155, audit A6)
- A version range whose later window is listed before an earlier one that closes where the
  later one opens (`introduced 2.0, fixed 3.0, introduced 1.0, fixed 2.0`) judged every
  version in the later window clean. A close now sorts before an open at the same version,
  and a window that opens and closes at one version is judged on its own bounds. No record
  in the published database had the shape; judged at each of their own bounds, its 536
  ranges holding a tie keep every verdict (2,892 judgments). (D154, audit A7)
- Image scans of rpm distros compare a source-keyed advisory against the source rpm's
  version, not the binary's. Before, a subpackage with its own version or epoch was judged
  in the wrong namespace: perl's subpackages and npm never cleared their source's fix
  (−342 false positives on ubi9/perl-532, −46 on ubi8/nodejs-18), and mod_ssl's epoch could
  hide an httpd fix on source-keyed feeds. On Azure Linux and Photon, whose feeds carry no
  usable epoch, the source version carries none. (D153, audit A4)
- SLES service packs past general support (12 SP5, 15 SP4–SP6 and others with an LTSS
  track): when SUSE lists the mainline product as affected with no fix and the SP-LTSS
  product as fixed, the LTSS fix is kept. Before, the fix was dropped, and an LTSS image with
  the fix installed scanned "affected, no fix available" (14,731 entries on the 2026-10-27
  archive). openSUSE Leap results are unchanged. A database change: it reaches `db update`
  with the nightly after merge. (D149, revises D91)
- In SPDX SBOMs, a binary rpm linked to its source by a `GENERATES` / `GENERATED_FROM`
  relationship is judged on the source's version under the source's name. Before, npm was
  compared with nodejs fixes (a false positive on Red Hat's CVE-2023-23920 for the fixed
  npm) and Fedora's mod_ssl epoch could hide an httpd fix. (D152, revises D143)
- `install.sh` verifies signatures on macOS: it no longer passes base64 a file argument,
  which Apple's base64 rejects, so every genuine release was refused there. (D151)
- A signature payload that cannot be downloaded (403, 404, 503) is reported as a fetch
  failure, not as a signature that does not verify: `db update` says so and still refuses,
  and the published `status.json` keeps its last observation instead of showing
  `signed: false`. (D150)

## [0.12.0] - 2026-10-27

### Added
- An image scan now tells you, on stderr and in SARIF (rule `assay/inventory-scope`, note
  level), that application packages inside the image (npm, Python, Java, Go binaries) were
  not checked, and suggests what to scan instead. The exit code, the table and the JSON are
  unchanged. (D141)
- A scan warns on stderr when its database was built more than seven days ago. The exit code
  and stdout are unchanged. (D139)
- The nightly publishes `status.json` (digest, `builtAt`, `dataAsOf`, signature state,
  last success) to the `status` branch. A failing ops workflow keeps one pinned GitHub issue
  open until it recovers. (D138)
- `assay db status --output json` writes the same facts as the table as one JSON
  document with its own `schemaVersion` (1). (D147)
- `install.ps1`: a Windows installer for PowerShell 5.1 and 7 that verifies the release's
  checksums signature against the embedded keys before installing `assay.exe`. (D148)
- `SECURITY.md` (private reporting through GitHub), `CONTRIBUTING.md`, this changelog, and
  [`docs/compatibility.md`](docs/compatibility.md), which states what a `schemaVersion` bump
  means for each machine-readable output. From report schema 15 on, every change to the
  JSON report bumps `schemaVersion`.

### Changed
- `db status`, `db ref` and `db build --seed <ref>` refuse an argument they do not take
  (exit 2) instead of ignoring it. (D147)
- `assay help` and the design document name every target kind and lockfile a scan reads,
  and DESIGN.md's scope section lists what a scan does not cover.
- CI regression gate: `az2023` and `wolfi` now have real floors, and the gate also checks
  the `incompleteChecks` and `targetIncomplete` counts against per-target limits. A new
  per-target ceiling (`maxAssayOnlyFixed`) caps assay-only findings that carry a fix.
  These change only the project's own CI and nightly gate, not the binary. (D145, D146)

### Fixed
- Ubuntu FIPS hosts using the older `.fips.N` and `<digit>fipsN` version spellings are now
  reported as not evaluated. Before, they were judged against mainline data and could scan
  clean while vulnerable. (D142)
- In SPDX SBOMs such as Red Hat's, a binary rpm now takes its source package from
  `GENERATES` / `GENERATED_FROM` relationships, so Red Hat advisories reach packages such as
  `openssl-libs`. Before, they reported clean. (D143)
- On Oracle Linux, a non-kernel package that two ELSAs fix for the same CVE is now held to
  the lowest fix of its own release train instead of being dropped. openssh CVE-2024-6387,
  glibc CVE-2023-4911 and 389-ds-base CVE-2025-2487 are now matched; no release had matched
  them since Oracle Linux support landed (D74). A database change: it reached `db update`
  with the 2026-10-26 nightly, for v0.11.0 binaries too. (D144)
- `db update` and `db build --seed` retry a database layer download that is cut off
  mid-stream, up to three attempts. (D140)
- When building a database, the `git fetch` of the Ubuntu CVE tracker now retries a response
  that was cut short. (no D-number; PR #185)

## [0.11.0] - 2026-10-23

### Changed
- What `db update` pulled is now recorded inside the database itself. The
  `<dbPath>.artifact.json` sidecar is no longer written, and an old one is removed. (D127)

### Fixed
- Hardlinks in images resolve to the file from the layer that created them. (D130)
- An unreachable registry is reported as an error instead of a panic. (no D-number; PR #168)
- A VEX image reference that cannot be parsed now applies to no target, with a warning,
  instead of applying to every target. (D124)
- Matching: npm aliases are matched under their real registry name, and the install path is
  kept in JSON as `locations[].install` (D132). Ubuntu and RPM lineage skips only apply
  within their own ecosystem (D133). A binary package with the same name as its source is
  judged on the source version (D134). `--fail-on-epss=NaN` is rejected when flags are
  parsed; before, it silently disabled the gate.
- SUSE data: the update pass reads SUSE's new year-prefixed layout. Several SUSE package
  names and fix versions that had been missed are now matched, including 16,736 kernel-coco
  builds. The SLE-to-Leap mirror now respects Leap's own statements. A corrected document no
  longer leaves an outdated record behind. (D122, D125, D126, D128, D129, D131, D135)
- openSUSE Leap 16.1 now receives SLES 16.1 data through the D108 mirror. (PR #171)
- Red Hat downloads the full archive before applying updates (D135). NVD ratings that NVD
  withdraws are removed from the database (D136).

### Security
- The published database is signed with cosign. `db update` and `db build --seed` check the
  signature against keys built into the binary before writing anything. An unsigned database
  is refused unless you pass `--allow-unsigned` (`db update` only; `--seed` has no opt-out).
  A signature that does not verify is always refused. Mirrors must copy the
  `sha256-<digest>.sig` tag. (D137)
- Release checksums are signed, and `install.sh` checks the signature with `openssl` or
  `cosign`. The new installer refuses releases before v0.10.0. (D137)
- Every image layer is read in full and checked against its digest before its files are
  used. `oci-dir:` and `docker-archive:` images had not been checked before. A mismatch
  exits 2. (D123)

## [0.10.0] - 2026-10-13

### Added
- Every JSON and SARIF report carries a `provenance` object: the tool build, the database,
  the target, every gate setting and every waiver. It holds no timestamp, so the same inputs
  still give byte-identical reports. `--provenance <path>` also writes a sidecar file with
  the run time and exit code on every exit after argument parsing.
  `db update` now writes `<dbPath>.artifact.json`, which records what it pulled.
  **(report schemaVersion 14)** (D120)
- OS packages found in an image (for distros with a measured namespace, which excludes
  CleanStart) now have syft-style purls, so `--vex` reaches them. A VEX statement that names
  an image applies only to that image. Source statements marked `arch=src` or `arch=source`
  cover every binary built from that source. **(report schemaVersion 14)** (D121)

### Changed
- For `--vex` users: findings that a VEX document clears are now suppressed on image OS
  packages. A statement that names an image no longer suppresses findings on any other
  target. (D121)

## [0.9.0] - 2026-10-13

### Added
- Scanning a registry image now uses credentials, tried in this order:
  `ASSAY_REGISTRY_AUTH_*` environment variables, then your docker login, then your podman
  login. No credential value is ever printed. A half-set credential, or a broken docker or
  podman config file, exits 2. (D118)
- `--platform os/arch[/variant]` picks the image platform the way containerd does, for
  registry, `oci-dir:` and `docker-archive:` images. The report records the platform and
  digest that were scanned in a new top-level `image` object.
  **(report schemaVersion 13)** (D119)

### Fixed
- On 32-bit arm hosts, the default platform is now `arm/v7` instead of the first arm entry
  in the index. `arm64/v8` now matches an index whose arm64 entry has no variant. An index
  nested inside another index now works when pulled from a registry. (D119)

## [0.8.0] - 2026-10-12

### Added
- A provider can declare that an upstream ecosystem key was renamed. The old key is then
  retired instead of being kept as frozen. The first case was `Echo:PyPi` → `Echo:PyPI`.
  `db status` shows a `renamed:` line. (D115)

### Fixed
- `db build` and `db update` take an operating-system lock on `<dbPath>.lock`. A second
  writer exits 2 immediately instead of silently racing the first. (D116)

### Security
- A jar larger than the 512 MiB per-file limit is refused before its index is read. Before,
  a crafted archive could use unbounded memory. (D112, revised)

## [0.7.0] - 2026-10-07

### Added
- Read caps: 512 MiB for each file read from an image layer and for each SBOM, and 2 GiB in
  total for an image scan. Reaching a cap exits 2 and names the file. `--timeout <duration>`
  stops an image scan with exit 2. (D112)
- `--db-max-rating-age` gates the age of NVD, EPSS and KEV data separately. (D113)

### Changed
- `--db-max-age` now judges only the providers whose data the scan actually uses. A frozen
  key counts as old as its freeze date. (D113, revising D59)
- The nightly database is held to the same regression floors as the weekly comparison
  before it is published. (D114)

## [0.6.0] - 2026-10-01

### Added
- The JSON report gains `coverage[]`, one entry per ecosystem key the scan touched, with its
  state (`live`, `frozen`, `not-in-database`, `no-comparer`). It also gains `distro` and,
  for image scans, `inventoryScope`. The table lists every key that is not live. SARIF
  carries `coverage` and an `assay/frozen-data` result for each frozen key.
  **(report schemaVersion 12)** (D111)
- A release key that the upstream stops serving is kept and marked frozen instead of
  disappearing. Every output format shows findings under a frozen key with the freeze date.
  (D110)

### Changed
- A manifest that can't be read counts toward `summary.targetIncomplete`, so
  `--fail-on-incomplete=target` exits 2 on it. The JSON gains `unread[]`.
  **(added in report schemaVersion 11, which was never released; first shipped here in 12)**
  (D109)

## [0.5.1] - 2026-09-28

### Fixed
- `db push` refuses to publish a database that has lost coverage compared with the one
  already published (`--force` overrides). The same release also includes database-build
  fixes: NVD resumes from the seed's window, `--ratings-only` replaces EPSS/KEV, and the
  Ubuntu tracker `git fetch` retries. (no D-number; PR #135)
- A directory scan now reports a subtree it could not open as an unread manifest, and exits
  2 under `--fail-on-incomplete`. Before, it reported clean. (no D-number; PR #136)

## [0.5.0] - 2026-09-15

### Added
- openSUSE Leap images inherit advisories from the SLE codestream they are built from, so
  findings remain after SUSE drops a Leap release from its feed. A cross-mapped fix is marked
  in every output format (`crossMappedFrom` in JSON, an optional field; the schema version
  stays 10). (D108)

## [0.4.1] - 2026-09-07

### Changed
- Performance: severity scoring is cached within a scan, SARIF rule help is built once,
  PEP 440 parsing is faster, and database builds spool the OSV archive to disk. The output
  is byte-identical. (no D-number)

### Fixed
- The CISA KEV fetch sends a named `User-Agent`. (no D-number)

## [0.4.0] - 2026-08-30

### Added
- Severity colors in the table on an interactive terminal. `NO_COLOR` is honored, and piped
  output is byte-identical. (D107)

### Fixed
- Azure Linux / CBL-Mariner data now comes from Microsoft's OVAL feed directly. The OSV.dev
  copy had been frozen since March, and all 140 missing findings were recovered. This
  matters for self-built databases; the published one was already repaired. (D106)

### Security
- Built with go1.26.7, which fixes six reachable standard-library vulnerabilities, and with
  `klauspost/compress` v1.18.7.

## [0.3.0] - 2026-08-28

### Added
- `pnpm-lock.yaml` and yarn berry `yarn.lock` are read. (D103)
- `--vex <path>` (repeatable) applies OpenVEX documents. Only `not_affected` and `fixed`
  suppress findings, and every suppression is labeled with its source.
  **(report schemaVersion 10: suppressed records gain `source`)** (D104)

## [0.2.0] - 2026-08-27

### Added
- Ignore rules in `.assay.yaml` (or a file given with `--config`). A reason is required and
  an expiry is optional. Waived findings are counted and shown in every output format, never
  hidden. **(report schemaVersion 9: `suppressed[]`, `summary.suppressed`)** (D102)

## [0.1.0] - 2026-08-27

### Added
- First tagged release. Builds a package inventory from images, Go binaries, directories
  and CycloneDX/SPDX SBOMs, and matches it against a database assay builds or pulls itself
  (`db build`, `db update`). KISA/KNVD Korean advisory data is a first-class source. Covers
  every OS family grype ships a provider for, plus Bitnami layers and eight language
  ecosystems. Gives CI an exit code of 0, 1 or 2. Output as table, JSON or SARIF.
  **(report schemaVersion 8; store schema 9)** (decision log D1–D101)

[Unreleased]: https://github.com/kun9497/assay/compare/v0.21.2...main
[0.21.2]: https://github.com/kun9497/assay/compare/v0.21.1...v0.21.2
[0.21.1]: https://github.com/kun9497/assay/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/kun9497/assay/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/kun9497/assay/compare/v0.19.2...v0.20.0
[0.19.2]: https://github.com/kun9497/assay/compare/v0.19.1...v0.19.2
[0.19.1]: https://github.com/kun9497/assay/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/kun9497/assay/compare/v0.18.6...v0.19.0
[0.18.6]: https://github.com/kun9497/assay/compare/v0.18.5...v0.18.6
[0.18.5]: https://github.com/kun9497/assay/compare/v0.18.4...v0.18.5
[0.18.4]: https://github.com/kun9497/assay/compare/v0.18.3...v0.18.4
[0.18.3]: https://github.com/kun9497/assay/compare/v0.18.2...v0.18.3
[0.18.2]: https://github.com/kun9497/assay/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/kun9497/assay/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/kun9497/assay/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/kun9497/assay/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/kun9497/assay/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/kun9497/assay/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/kun9497/assay/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/kun9497/assay/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/kun9497/assay/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/kun9497/assay/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/kun9497/assay/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/kun9497/assay/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/kun9497/assay/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/kun9497/assay/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/kun9497/assay/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/kun9497/assay/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/kun9497/assay/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/kun9497/assay/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/kun9497/assay/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/kun9497/assay/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kun9497/assay/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kun9497/assay/releases/tag/v0.1.0
