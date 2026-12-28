# Compatibility

What a consumer of `assay`'s output can rely on across releases, and what a version bump
means. `assay` is pre-1.0: a breaking change can still happen, but never silently. It comes
with a version bump, a **Breaking** entry in the [changelog](../CHANGELOG.md), and a
"Compatibility" section in the release notes.

## Versioned contracts

| Contract | What it is | Version field | Current |
|---|---|---|---|
| `report` | `assay scan --output json` | `schemaVersion` | 45 |
| `provenance sidecar` | the file `--provenance <path>` writes (D120) | `schemaVersion` | 2 |
| `status.json` | the published database's status, on the `status` branch (D138) | `schemaVersion` | 2 |
| `db status` | `assay db status --output json` (D147) | `schemaVersion` | 2 |
| `truthset labels` | `testdata/groundtruth/labels.json`, the ground-truth labels `cmd/truthset` reads (D161) | `schemaVersion` | 1 |
| `truthset report` | the file `truthset -out <path>` writes (D161) | `schemaVersion` | 4 |
| `database` | the local store and the OCI tag `ghcr.io/kun9497/assay-db:vN` | tag `vN`, `db status` `schema:` | 9 |

Tests hold this table to the constants in the code, so it cannot fall behind a bump.

## The JSON report

**Every change to the document bumps `schemaVersion`.** That includes a new optional field.
A consumer can tell "the format I know" from "something I have not seen" by the number alone.

A bump is one of two kinds, and the changelog says which:

- **Additive**: fields are added, and every existing field keeps its name, type and meaning.
  Every bump so far has been of this kind, with the exceptions noted below (schemas 12, 17,
  18, 22, 29, 31, 34, 37, 43, 44 and 45).
- **Breaking**: a field is removed or renamed, changes type, or changes meaning. So far: schemas
  12, 17, 37, 44 and 45 changed what a field means, schemas 18, 22, 31, 34 and 43 added one or two
  values to a field a consumer may switch on, and schema 29 removed `roots` from two records of
  `inventoryScope.applicationScope[]` and changed what `roots` means on the npm record. No field
  has been renamed.

To read it safely:

- Ignore fields you do not know. New ones arrive in minor releases.
- Check that `schemaVersion` is at least the version that introduced the fields you read,
  rather than equal to one number. A consumer pinned to `== 12` broke on 13 for no reason.

**Where the history fell short of this.** Recorded so a long-running consumer can check what
it relied on:

- Schema 12 (v0.6.0; 11 was never released) changed what `summary.targetIncomplete` counts:
  since D109 it includes manifests that could not be read. The release notes warned that
  `--fail-on-incomplete=target` could now exit 2 where it had passed, but also said no field
  changed meaning, which was wrong for this one.
- v0.10.0 started filling `purl` on an image's OS packages (D121), where it had been empty.
  The bump to 14 that release was made for `provenance`.
- Three additions reached a release without a bump, so two releases with the same
  `schemaVersion` differ: `crossMappedFrom` (D108, v0.5.0, schema 10), and
  `locations[].install` and `provenance.database.artifact.signedBy` / `unverified` (D137,
  v0.11.0, schema 14). Each is optional. The rule above, a bump for every change, applies
  from schema 15 on.
- Schema 15 (additive) added `ratings[].cvssV2`, true when a rating's band came from NVD's
  CVSS v2 fallback (D156). A rating whose only scorable entry is a CVSS v2 base vector,
  rated `unknown` before, now carries a band, so `--fail-on` can trip where it did not.
- Schema 16 (additive, no new field): `unread[]` may name a path inside an image that the
  layer walk could not resolve (a symbolic link chain past Linux's limit of 40, or a cycle),
  not only a manifest or directory, and `summary.unreadManifests` counts it. Its `reason`
  says which. The table's count reads "path(s) not read", and SARIF `assay/not-read`
  describes a path rather than a manifest.
- Schema 17 (no new field; **breaking** for a consumer that read `coverage[].dataAsOf` as the
  provider's own date): `coverage[].dataAsOf` is when the provider's data for
  THAT KEY was current — the key's own archive date where the provider recorded one
  (`Provenance.KeyAsOf`, D113 revised 2026-11-09), the provider's `DataAsOf` otherwise, and
  on a whole-key frozen key its freeze date. Before, it was the provider's `DataAsOf` for every
  key, so it always equalled `db status` `providers[].dataAsOf`; now it can be later than that
  (Amazon Linux 2023 beside Amazon Linux 2, Debian 12 beside the stalest OSV archive). A
  database built before the field records no per-key date and the value reads as before.
- Schema 18 (**breaking** for a consumer switching on `inventoryScope.applicationPackages`;
  additive otherwise): that field gains a fourth value, `partial` — an image scan now reads
  npm packages under the global `node_modules` roots and Go binaries in the standard bin
  directories (D160) and still reads no Python, Java or other application packages — and
  `inventoryScope.applicationScope[]` (new, image targets only) says per ecosystem whether it
  was `read`, `none` (probed, nothing there) or `not-read`, with the `roots` a probe reads.
  Every image scan's `applicationPackages` is `partial` from this schema on; `not-read` no
  longer occurs for it.
- Schema 19 (additive): `findings[].package.locations[].ownedBy` — `{name, version}` of the
  OS package whose file list names the location's path (D162), present on an image's probed
  application packages (D160) when the distro's own package installed the file: rpm's
  BASENAMES/DIRNAMES, apk's `F:`/`R:` lines, dpkg's `info/*.list`, pacman's `files`.
  Exact-file ownership, and only when the file's layer is not later than the record's (a file
  the image author replaced over the package's is unowned); absent when no OS package lists
  the file or outside an image. Since 2026-12-24 it is also absent where an apk or rpm
  record states a digest of the file and the file's content is another (D162 revised; no
  schema change).
- Schema 20 (additive): `findings[].advisory.related` — the record's own `related` identifiers,
  where the CVE a finding fixes is named when `aliases` and `upstream` are empty: Amazon ALAS,
  Fedora Bodhi, Oracle OVAL, and the distro-authored OSV records (Rocky RLSA, AlmaLinux
  ALSA/ALBA/ALEA, Chainguard CGA). The table and `--explain` always read it, the JSON did not, so
  before schema 20 such a finding reached its CVE only through `ratings[].advisoryId`, and only
  when an annotation source had rated it. (D164)
- Schema 21 (additive): `skipped[].cves` — the CVE identifiers the skipped advisory names (its
  id, aliases, upstream and, for distro-authored records, related), deduplicated and sorted, so a
  consumer holding a CVE can tell whether a skip leaves it unjudged when `advisoryId` is an ALAS or
  GHSA id. Omitted for a whole-package skip or an advisory that names no CVE. (QA 2026-11-10)
- Schema 22 (**breaking** for a consumer switching on `inventoryScope.applicationScope[].state`;
  additive otherwise): an entry's `state` gains `partial` -- npm only: a candidate under the npm
  roots was a link that did not resolve (or a linked scope directory), and its path is in
  `unread[]` with the reason. Before, a per-ecosystem state was `read`, `none` or `not-read`, and
  such an image read `none`; a consumer that took `none` as "no npm packages" was told the wrong
  thing then and is told `partial` now. Linked packages that do resolve are `read` and their
  findings appear at the logical path under the root. Schema 21 is
  `skipped[].cves`, merged first. (D160 revised)
- Schema 23 (additive; one behaviour change): `findings[].waived` — the CVEs among
  `advisory.related` that an ignore rule or VEX statement exonerated on a finding that is still
  reported, each with its `reason` and `source` (`ignore-file` or `vex`). Omitted when none.
  The behaviour change is in what a waiver does, not in the document's shape: a waiver naming
  one CVE of an errata that bundles several (ALAS, ELSA, RLSA, ALSA, Bodhi) used to move the
  whole finding to `suppressed[]`; it now leaves it in `findings[]` with that CVE listed here,
  until every bundled CVE is waived or a waiver names the errata id. A pipeline that waived
  such a finding by one CVE sees it reported again. (D171)
- Schema 24 (additive; one behaviour change): `findings[].notices` — the USN, DSA or DLA ids that
  announced the finding's fix and whose every CVE is reported for the package. Such a notice used
  to be a finding of its own, unrated, so finding and unknown counts fall on Ubuntu and Debian;
  no vulnerability leaves the report. (D172)
- Schema 25 (additive): `provenance.policy.verifyDb` — whether `--verify-db` was given. It records
  the request: a database that fails the check ends the scan with exit 2 before any report is
  written, so a report carrying `true` is one whose database passed, and the sidecar of a refused
  run names the cause in `run.error`.
- Schema 26 (additive): `findings[].ratings[].assessments` — who scored each CVSS vector a
  rating carries: `scorer` (`nvd@nist.gov` for NIST, otherwise the CNA's address or UUID as NVD
  publishes it), `type` (`Primary` / `Secondary`, verbatim), `version`, `vector`, the `severity` and
  `score` derived from that vector, and `statedScore`, the score the feed published. Only NVD's
  rows carry it. The rating's own `severity` and `score` stay the highest across its assessments,
  and so does the finding's, so a gate or consumer reading those sees what schema 25 said. A
  database built before the field still scans: its NVD rows have no `assessments` key, which means
  "not attributed", not "nobody scored this"; a seeded build keeps a rating unattributed until NVD
  returns that CVE again. (QA 2026-12-04 H5, D27)
- Schema 27 (additive, no new field): an image scan reads Python distributions in the standard
  site directories (D178), so `inventoryScope.applicationScope` names `PyPI` as `read` or `none`
  with its `roots`, where it was `not-read`, and `findings[]` can hold `pypi` packages located at a
  `.dist-info/METADATA` or `.egg-info` path (since 2026-12-23 also `.egg/EGG-INFO/PKG-INFO`,
  an egg directory). A distribution an OS package installed is not listed:
  its OS package already is. A virtual environment outside the roots is still not read.
  (QA 2026-12-07)
- Schema 28 (additive): `assessmentScope[]` (D179). A target whose inventory holds a package under
  an `Alpine:` key carries one record: `distribution` (`Alpine`), `ecosystems` (those keys,
  sorted), `basis` (`distribution-recorded-fixes`), `supplementary` (`none`) and `statement`, the
  sentence a run prints on stderr. Assay's database holds the fixes Alpine has published. Alpine's
  own data also carries, under `secfixes["0"]`, statements that a package was never affected by a
  CVE; the database does not hold those statements. A fix Alpine has published for the same
  package and CVE is held and judged like any other: on Alpine 3.25, zlib `CVE-2026-22184` is
  listed under both `"0"` and `1.3.2-r0`, and zlib 1.3.1-r0 is reported for it. What has no record
  in the database is a CVE with no published fix. The
  record describes that data, not the scan: it is there for a release the database does not carry
  too. Whether those packages were evaluated is the `evaluated` count of the Alpine key in
  `coverage[]`, with `skipped[]` beside it; `summary.evaluated` counts every ecosystem in the
  target, so one Alpine 3.99 package beside one npm package is 0 under `Alpine:v3.99` and 1 in
  the summary. It changes no counter and no exit code, and
  is omitted when no key is an Alpine release's. `supplementary` is `none` until a second data
  source exists; treat any other value as "more than the basis was consulted".
- Schema 29 (additive, with one field removed from two records): the image scan reads npm and
  Python packages anywhere in the image (D180), and `inventoryScope.applicationScope[]` says so.
  Each record gains `reach`: `image` (npm, PyPI and Go: found wherever it is) or `roots` (the
  listed directories and nothing else; no probe reports it at present). The npm, PyPI and Go
  records gain `osOwned`, the number of manifests or binaries left to the OS inventory because an
  OS package installed them, present when zero. The PyPI and Go records no longer carry `roots`, and the Go record's
  state can be `partial`: a Go binary whose build info could not be read is listed in `unread[]`. The Maven record gains `archives`, the number of jar, war and ear files in the image;
  they are counted by name and not read (until schema 37, where D193 reads them). The npm record gains `unreadable`, the Yarn Plug'n'Play
  loaders (`.pnp.cjs`, and `.pnp.js` since 2026-12-24) whose packages are not read, when there is one. On the npm record `roots`
  no longer means where packages are read: it is where symbolic links are followed. The PyPI
  and Go records no longer carry `roots`. A consumer that read `roots` as the limit of what was scanned
  must read `reach` first. Findings change with the scope: an image whose application packages
  sit outside the old fixed locations reports them now, so its counts, its severity gate and its
  incomplete-check count can all move with no flag changed.
- Schema 30 (additive): `notApplicable[]` and `summary.notApplicable` (D181). A match the
  advisory's own author limits to a platform the package is not on is listed here and is not a
  finding: a Go record the Go vulnerability database limits to `GOOS windows`, against a binary
  whose build info says `linux`. Each entry carries a finding's fields plus `reason`, which
  names both platforms, and `cause`, which is `platform`; treat any other `cause` as "not
  applicable for a reason this version of the page does not list". The array is present and
  empty when there is none. Nothing in it gates or is counted in `summary.findings`. Findings
  change with it once the database is one built after this release: such a match was a finding
  before.
- Schema 31 (**breaking** for a consumer switching on `inventoryScope.osPackages`; additive
  otherwise): the Go record of `inventoryScope.applicationScope[]` gains `unversioned`,
  the Go binaries no OS package owns whose main module states no version, each as
  `path (module)`; absent when there is none. Each is also one `notEvaluated` and one
  `targetIncomplete` in the summary. `inventoryScope.osPackages`, which was always `read` on an
  image scan, can now be `none` (no package database and no sign of an OS in the image) or
  `not-read` (a sign of one, such as an `os-release` naming a distribution, and no database the
  scan could read; the document's `unread[]` then holds the path `(OS package database)` with
  the reason). Such an image was exit 2
  before (D183).
- Schema 32 (additive): `findings[].advisedFix` (D185), the version that clears every record
  grouped into the finding, present only when it is higher than `evidence.fixed`. Read it first
  for "what to upgrade to" and `evidence.fixed` when it is absent; `evidence` and `ratings[]`
  still say what each record says. Also in `suppressed[]` and `notApplicable[]`, which carry a
  finding's fields.
- Schema 33 (additive): `inventoryScope.applicationScope` gains records for `RubyGems`,
  `Packagist` and `NuGet` (read by an image scan since D187; `state` and `reach` as on the npm
  and PyPI records, `osOwned` on the first two, counting records) and for `crates.io`, which is always `not-read`. An image
  scan's `findings[]` can carry packages of those three ecosystems. No field is new; a reader
  that lists the ecosystems it knows sees four it did not.
- Schema 34 (breaking for a reader that switches on `fixState`): a fifth value,
  `undetermined` (D188), on `findings[].fixState` and `findings[].ratings[].fixState`, and in
  `suppressed[]` and `notApplicable[]`, which carry a finding's fields. It is a finding the
  distribution has recorded against the package without saying whether it is affected (Debian's
  tracker and, since 2026-12-28, Red Hat's `under_investigation`), or, since 2026-12-28, one
  whose data does not decide it for this build (Photon OS, Oracle Linux, Fedora and Arch);
  `unfixable` is true for it, and it does not trip `--fail-on <band>`. `summary.undetermined`
  (additive) counts them and is present at zero.
- Schema 35 (additive): `inventoryScope.unpackagedRuntimes[]` (D191), the Node.js, PHP and
  Python interpreters an image holds that no OS package installed, each with `name`, `path`
  and, where the executable states one, `version`. They were compared with no advisory.
  Absent when none was recognised, which does not say the image has no such runtime.
- Schema 36 (additive): `findings[].ratings[].vendorWord` (D192), the vendor's severity word
  when that word, and no CVSS vector, set the rating's `severity`; `score` is then the number
  the band stands at, which the vendor did not publish. And `ratings[].assessments[]`, which
  only NVD's rows carried, now appears on a matched record's rating too where the record
  itself says who wrote each entry (Ubuntu's: `scorer` is `NVD`, `CNA` or `SELF`, as written,
  and empty for an entry the record does not label; `type` is empty). For the record's own
  word (Canonical's priority) `vector` is the word and `score` is 0: a word names a band and
  is no score. Both fields are in `suppressed[]` and `notApplicable[]` as well.
- Schema 37 (a changed meaning): on the Maven record of
  `inventoryScope.applicationScope[]`, `state` is `read`, `none` or `partial` where it was
  always `not-read`, `archives` is still the number of Java archives the image holds (those
  read since D193, those left to the OS inventory and those listed in `unread[]`), and
  `unidentified` (new) is how many archives and entries gave no Maven identity: an archive
  or nested archive with no `pom.properties`, a `pom.properties` with no version or that
  could not be read, a nested archive past the depth or size limit; each is one in
  `summary.notEvaluated` and `targetIncomplete`. `reach` and
  `osOwned` are present as on the other read ecosystems. An image scan's `findings[]` can
  carry Maven packages, located as `archive.jar!nested.jar`.
- Schema 38 (additive): `packages[]` (D194), present only when the scan was run with
  `--list-all-pkgs`: every package handed to the matcher, in the shape of a finding's
  `package`, ordered by ecosystem, name, version, purl and then the rest of the record. Present and empty when the
  flag was given and nothing was cataloged; absent without the flag.
- Schema 39 (additive): `unidentifiedArchives[]` (D196), always present, empty when there is
  none: each Java archive, nested archive or `pom.properties` that was read and could not be
  named as a Maven package. `path` is the archive; `entry`, when present, is the unit inside
  it, nesting levels joined by `!`; `layerDigest` is present for an image. `reason` is one of
  `no-pom-properties`, `pom-properties-incomplete`, `pom-properties-invalid`,
  `pom-properties-unreadable`, `nested-archive-unreadable`, `nested-archive-too-deep`; a
  consumer should pass over a word it does not know. Every record is already counted in
  `summary.notEvaluated`. A file that could not be read at all is in `unread[]` and not here.
- Schema 40 (additive): `findings[].fixUnverified` (D197), `true` when the finding names a fix
  and no version its records state clears every record of the vulnerability: scanned again at
  that fix, another record, or another range of the same one, still reports it. Absent
  otherwise. `advisedFix` (schema 32) is now the lowest version every such record is cleared
  at, and may name one where it named none.
- Schema 41 (additive): `unidentifiedArchives[].entryPath`, present exactly when `entry` is:
  the same unit one array element per nesting level, each the entry's name as the archive at
  that level spells it. `entry` cannot be split back into its levels, because `!` is a legal
  character in an entry's name; read `entryPath` when the levels matter.
- Schema 42 (additive): `locations[].entryPath`, on `findings[]`, `suppressed[]` and `packages[]`,
  for a Maven package read from a nested Java archive: where it is inside the archive at
  `path`'s outer file, one array element per nesting level, each the entry's name as the archive
  at that level spells it. Absent for a package read from the archive file itself and on every
  other location. `path` keeps its joined spelling, and an entry named `a.jar!b.jar` and `b.jar`
  inside a nested `a.jar` share it: two findings that differ only in `entryPath` are two installs.
- Schema 43 (**breaking** for a consumer switching on `provenance.target.registryCredentials`;
  no new field): that field gains a value, `docker-auth-config-variable` (D118 revised), when
  the credentials offered came from the `DOCKER_AUTH_CONFIG` variable. Until now they were
  reported as `docker-config`. The words `environment`, `docker-config`, `podman-auth-file` and
  `none` keep their meaning.

  Migrating: a consumer that switches on the field needs one more case, and a default that
  accepts a source it does not know.

  ```
  before: case "docker-config": usesStoredLogin()
  after:  case "docker-config", "docker-auth-config-variable": usesStoredLogin()
          default: unknownSource(value)
  ```

  To compare reports across the change, treat the two words as one value. No database rebuild
  and no new scan is needed; a stored report of schema 42 or older keeps the old word. Since
  2026-12-28 the field can also name a source for a pull that failed with something other than a
  401 or 403, in the sidecar, where it read `none`.
- Schema 44 (**breaking** for a consumer that takes a Maven location for an archive; no new
  field): an image scan reads the `pom.properties` of an application unpacked in the image
  (D193 revised), a plain file at `META-INF/maven/<groupId>/<artifactId>/pom.properties`. A
  Maven package can therefore be located at that file, with its `layerDigest` and no
  `entryPath`, where every Maven location had been an archive or an entry of one. In
  `unidentifiedArchives[]` a record's `path` can be such a file, with no `entry`, under one of
  the three `pom-properties-` reasons. On the Maven record of
  `inventoryScope.applicationScope[]`, `unidentified` counts those files too, and `state` can
  be `read` with `archives` 0, because `archives` still counts archives only.

  Migrating: do not open a Maven location as an archive without looking at its path.

  ```
  before: openJar(location.path)
  after:  if location.path ends with "/pom.properties": readFile(location.path)
          else: openJar(location.path), then follow location.entryPath
  ```

  Up to schema 43 a location was `{"path": "opt/shop.jar"}`. Since 44 it can also be
  `{"path": "srv/shop/META-INF/maven/org.example/shop/pom.properties", "layerDigest": "sha256:..."}`.
  The same test tells a plain file from an archive in `unidentifiedArchives[].path`. Do not
  take `archives` 0 to mean that nothing was read: read `state`. No database rebuild is needed;
  scan an image again to see the packages of its unpacked applications.
- Schema 45 (**breaking** for a consumer that reads `findings[].waived[].cve` as a CVE; one new
  field): `findings[].waived[].cve` can hold the id of an advisory that is not a CVE (D171
  revised). Where one database gave the finding two or more records that each name more than
  one CVE, such as two GitHub advisories one Go report covers, a waiver naming one of them
  waives that record alone and its id is listed here. Until now such a waiver suppressed the
  whole finding, so a finding can be back in `findings[]`. The member keeps its name. In
  `suppressed[]` and `notApplicable[]` the field means the same.

  Migrating: do not look the value up as a CVE without looking at its form.

  ```
  before: cves.add(waived.cve)
  after:  if waived.cve starts with "CVE-": cves.add(waived.cve)
          else: advisories.add(waived.cve)
  ```

  Up to schema 44: `{"cve": "CVE-2025-9230", "reason": "...", "source": "ignore-file"}`. Since 45
  also: `{"cve": "GHSA-49w7-5r33-jm9m", "reason": "...", "source": "vex"}`.

  Additive in the same schema: `unidentifiedArchives[].detail` (D196 revised), present with
  the reason `pom-properties-unreadable` when the file was refused for its size and absent
  when it was damaged. It names the limit, 1,048,576 bytes for one `pom.properties` or
  67,108,864 for all those one scan reads together. It is text for a person; switch on
  `reason`. No database rebuild is needed for either.

## The provenance sidecar, status.json and `db status`

All three follow the report's rules with their own `schemaVersion`. Four notes:

- The sidecar embeds the report's `provenance` object. That object changes under the
  report's `schemaVersion`, not the sidecar's. Since sidecar schema 2 the sidecar says which
  one in `reportSchemaVersion`, on every run: a table, SARIF or explain run and a run refused
  before any output carry it too, although none of them wrote a JSON report. A schema 1 sidecar
  has no such field, and the report schema of its provenance cannot be read from it; take it
  from the `schemaVersion` of a JSON report the same run wrote, or from the release notes of the
  version in `provenance.tool.version`. The database schema in `provenance.database.schema` is a
  third, unrelated number.
- `status.json`'s `published.schemaVersion` is the database schema of the artifact on the
  tag, not the version of `status.json` itself.
- `status.json` schema 2 (additive) added `published.held` (D110 revised 2026-12-28): each
  ecosystem key whose feed was not found when the artifact was built, as `key` and `since`, the
  date its data was last current, oldest first. `null` is an artifact that does not say (one
  published before the field), `[]` one that holds nothing. The field is never omitted.
- `db status` schema 2 (additive) added `providers[].frozen[].basis` and
  `providers[].retired[]` (QA I4). A freeze recorded before bases were kept has no `basis`. A
  basis counts `withdrawn` (explicit withdrawals, `kept` of them carried as end-of-support
  cleanup) apart from `vanished` (advisories that left the key with no withdrawal, read as
  withdrawn under D16). `vanished` joined schema 2 before any release carried it. A retired key
  is one with nothing left to carry, and is not in the provider's coverage.

## The database

The schema is part of the tag: `assay db update` pulls `assay-db:v<N>` for the schema the
binary reads, and `assay db ref` prints that tag. A binary reads exactly its own schema. It
never migrates one in place: a scan or `db status` that meets another schema exits 2 and
says to run `assay db update`, and `db update` refuses an artifact of another schema before
downloading it. Upgrading `assay` across a schema bump therefore means one `db update`.
A CI cache must be keyed on `assay db ref` (see [The database](DESIGN.md#the-database)).

The schema has been 9 since v0.1.0.

## SARIF

The output is SARIF 2.1.0. It carries no version of its own, so the stable parts are named
here:

- Finding rule ids are `<advisory id>-<package name>`.
- The rules `assay/not-evaluated`, `assay/not-read`, `assay/frozen-data`,
  `assay/inventory-scope` and `assay/assessment-scope` (D179, a note-level statement of what
  Alpine packages are assessed against) keep their ids and meanings.
- The `partialFingerprints` key `assay/pkg-advisory/v1` identifies Assay’s fingerprint
  scheme. A change to its calculation that moves the value of a result which shared its value
  with no other gets a new key; results that shared one value may be told apart further under
  the same key, as they were on 2026-12-23. It leaves the installed version out, so an
  upgrade keeps the alert; when one advisory affects two installs of a package in one run (two
  versions in one SBOM), each of those results is hashed with its version and location as well,
  so the two are separate alerts and a waiver on one cannot read as a waiver on the other.
  Results that still share a fingerprint after that are hashed with the install's
  architecture, and then its purl, where they differ in it (2026-12-23).
- GitHub code scanning matches alerts by `primaryLocationLineHash` alone and ignores other keys.
  Its upload action computes that hash only for a line it can read in the checkout, which an
  image path such as `/var/lib/dpkg/status` or an SBOM component never is, so every result also
  carries `primaryLocationLineHash` with the same value as Assay’s own key. The action keeps a
  value that is present; for a location it can read it logs a warning that its own hash differs,
  and keeps Assay’s. [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
- A result's `artifactLocation.uri` for a file path is the path with each segment
  percent-encoded (`services/%23legacy/package-lock.json`), so it resolves to the file. A result
  that names the scanned target does the same when the target is a file or a directory
  (`clean%20Alpine%20%231.cdx.json`; a Windows drive or UNC path under the `file` scheme,
  `file:///C:/work/sbom.json`, with an extended-length `\\?\` prefix left out and a drive-relative
  or drive-less rooted path resolved; a POSIX path that starts with two slashes as `file:////tmp/sbom.json`), with any `sbom:`, `dir:`, `file:` or `jar:` prefix left out. A
  registry reference is carried as it was typed, and a `docker-archive:` or `oci-dir:` target
  keeps its prefix with the path behind it encoded. (QA 2026-12-08) On Windows a finding, a
  skip or an unread part of a Java archive or Go binary target carries that same target URI,
  with an entry inside the archive behind it (`file:///C:/work/app.jar%21BOOT-INF/lib/x.jar`);
  it had been the typed path as one encoded segment. (2026-12-23)
- On Windows a path does not name one file to every reader: Win32 drops a trailing dot or space
  from a name, and does not under the `\\?\` prefix, so `bill.cdx.json.` can be a file of its
  own. A reader of a file URI opens its path one way or the other (measured: Python and .NET as
  Win32 does, Node as written). So before a location for a file, directory, `docker-archive:` or
  `oci-dir:` target is written, the path it would carry is opened both ways and compared with the
  file the scan read. The path as typed is written when it passes, as before. Otherwise the
  file's own final path is tried, which is how `bill.cdx.json.` typed with no prefix is located
  by the file that was read (`bill.cdx.json`) and a volume-GUID path under its drive letter. When
  neither passes (a name only the `\\?\` prefix reaches; a volume with no drive letter), the
  results about the target as a whole carry no `locations` at all: a placeholder such as `target`
  would be a relative path, and beside a file of that name it opened that file. The statements
  themselves stay, as results and as notifications; a `warning` notification in the run and a
  line on stderr say that they point nowhere and why, when the run has such a result. GitHub
  documents `locations[]` as required, so it may not show these results; that has not been
  tested by an upload. A location is never written that opens
  a file other than the one scanned. An `oci-dir:` target keeps the `@` selector it was typed with on
  whichever path is written. A location is that path and that selector and nothing more, so two
  scans typed with the same selector share a location even when they read different images:
  `@app:1.0` on a multi-platform entry, scanned as `linux/amd64` and as `linux/arm64`, is one
  location and two manifests. If the path as written, with its selector, is read back as a
  directory of its own, the location is left out as above, because it would name that directory. That is judged on the
  written path, with no `\\?\` prefix: `layout@stable.` is read there as `layout@stable`. (QA 2026-12-08)
- Scanning the same image again. A location says which target a result is about; it is not
  the handle for scanning that target again. It is a URI where `assay scan` takes a path, it is
  relative to the directory the scan ran in when the target was typed that way, and it carries
  neither the platform nor the image that was chosen. Measured: the location of a scan made with
  `--platform linux/arm64` scanned again as `linux/amd64`; a relative location scanned from
  another directory was another layout of the same name; and `oci-dir:QA%20images@stable` pasted
  as it stands was the directory `QA%20images`. Each of those scanned another image and exited 0.

  What identifies the image is in the report, under `provenance.target.image` in a JSON report
  and `runs[0].properties.provenance.target.image` in a SARIF one: `platform`, `manifestDigest`,
  and `indexDigest` when the image was read out of a multi-platform entry. To scan an OCI layout
  again, give three things:

  ```
  assay scan "oci-dir:/srv/images/app@sha256:1c1c7e4d075a4a3fcd4b54931a38221d007766c708866a3c42f7b599bdf847d1" --platform linux/arm64 --output json
  ```

  - the layout by its absolute path, wherever it is kept now. The report does not record the
    directory the scan ran in;
  - after the `@`, the digest of an entry of the layout's top-level `index.json`: the report's
    `manifestDigest` when the report has no `indexDigest`, and its `indexDigest` when it has one
    and that index is itself a top-level entry;
  - `--platform` with the report's `platform`.

  The two scans read the same image when a `manifestDigest` was read from both reports, the
  original one and the new one, and the two values are equal in full. That comparison is the
  only confirmation. A report that cannot be read, or one with no `manifestDigest`, leaves the
  question open, and an empty value on both sides is not a match. What the new scan's exit code
  was, and whether the command ran at all, confirm nothing by themselves.

  The command is not always usable for the image that was scanned. It is refused (exit 2, no
  report) when the report's `indexDigest` is not an entry of the layout's top-level `index.json`,
  and when the report's `platform` is empty, because the image's config names none. The first
  happens to an image more than one index deep, whose `indexDigest` is the inner index; where
  the layout also lists that inner index at the top, the command selects it and works. It can also be refused when the layout's `index.json`
  gives an entry a platform its image's config does not have. In each of these nothing is
  confirmed. A `docker-archive:` target has no entry to select: scan it again as
  `docker-archive:` and the file's path, and compare `manifestDigest` in the same way. Assay
  scans an archive that holds exactly one image and refuses any other. (QA 2026-12-08)
- Other targets have no image to select, and what a report lets you compare is narrower. A file
  target (an SBOM, a Go binary, a jar) carries `provenance.target.sha256`, the hash of the file:
  equal hashes are the same file content. A directory target carries
  `provenance.target.manifests[]`, one `path` and `sha256` for each manifest the scan read: equal
  hashes say those manifests are the same, and say nothing of the rest of the directory.
  (QA 2026-12-08)
- A path on the server `localhost` is written two ways, by what reads it. A file or a directory
  is a file URI with an empty authority, `file:////localhost/share/sbom.json`, because a file
  URI's `localhost` means this machine's own path and not a share; Python and .NET open it and
  Node refuses it. An image is not a file URI: `oci-dir://localhost/share/layout@stable` and
  `docker-archive://localhost/share/image.tar` keep the server where a UNC path has it
  (`oci-dir://localhost/share/layout@stable` is about the layout `\\localhost\share\layout`).
  (QA 2026-12-08)
- In a run where any result is suppressed, every other result carries an empty `suppressions`
  array (SARIF 2.1.0 §3.27.23). A run with no suppressed result carries the property on none.

## What does not change without a major version

- **Exit codes** (D11): `0` no `--fail-on*` gate tripped (not "no findings": without a gate,
  with every finding waived, or with an empty document the exit is 0 too — read `summary`), `1`
  findings at or above a `--fail-on*` gate, `2` could not run or the result cannot be trusted,
  with `2` outranking `1`.
- **Stream discipline**: results on stdout, diagnostics on stderr.
- **Flag names.** A flag's meaning can be narrowed or extended with a release note; a flag
  is not renamed or removed.
- **Table output is for people.** Its layout can change in any release; parse JSON or SARIF
  instead.
