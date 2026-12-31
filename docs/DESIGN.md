# assay — design & status

> **Vulnerability scanner for containers, binaries, and filesystems.**

*English · [한국어](DESIGN.ko.md)* · [← README](../README.md)

`assay` generates a software bill of materials from a container image, binary, or
directory — or ingests one you already have — and reports the known vulnerabilities
affecting it.

```
  image / binary / dir / SBOM  ──▶  package inventory  ──▶  vulnerability match  ──▶  verdict
```

---

## Status

🚧 **Active development. The distro families and language ecosystems listed in the README scan end
to end; the [Roadmap](#roadmap) checkboxes are the authoritative list.**

`assay db update` downloads the published database — OSV's language ecosystems (Go, npm,
PyPI, crates.io, Maven, RubyGems, NuGet, Packagist) alongside Alpine, Debian, Ubuntu, Rocky
and Alma; Red Hat's CSAF VEX with fix states; Amazon's ALAS (core and AL2 extras); Oracle's
ELSA; Fedora's Bodhi; SUSE's CSAF VEX; Photon's, Arch's and Azure Linux's own feeds — built centrally and refreshed daily, with NVD
ratings joined on — and `assay scan` matches container images, Go binaries, directories and
SBOMs against it. It reads a container image's operating-system packages directly, so syft is
not in the loop for those; the weekly differential (D93) compares the findings with grype's
tuple by tuple — the same CVEs, not just the same count — and [the comparison](comparison.md)
classifies every family's divergence. Application packages installed inside an image are read
wherever they are (D180, 2026-12-09): installed `package.json` files under any `node_modules`
and an application's own `package.json` become npm packages, metadata in any
`python3*/site-packages` or `dist-packages` becomes PyPI packages, and any executable carrying Go build info becomes
Go packages, beside Bitnami's own `/opt/bitnami` markers (D99). Since D187 installed Ruby gems,
Composer packages and NuGet packages are read from each ecosystem's own record of installation
(`specifications/*.gemspec`, `composer/installed.json`, `*.deps.json`). Since D193 Java archives are read
by their `pom.properties`, from the layer stream, and in an image scan so is an application unpacked there. Rust crates are not read, and the report says so per ecosystem in `inventoryScope.applicationScope[]` (D70 — "Application packages inside
container images" in [`docs/deferred-decisions.md`](deferred-decisions.md) — holds the rest).
The same files, but for an unpacked application's `pom.properties`, are read whole when the
target is a directory, a jar or a binary. The cost that
motivated D160 was measured on the 2026-09-27 weekly run: all 22 tuples grype reported on
`ubi8/nodejs-18` and assay did not were npm packages under `/usr/lib/node_modules`, and all 33 on
SLE BCI 15.6 the Go standard library compiled into one binary; on 2026-11-09 those were 41 and
47, and the probes close both.

Distro packages match through their *source* package, so an `openssl` advisory reaches the
installed `libssl3`, and the report names both. That indirection is where distro scanners
silently miss things.

Go **binaries** and **directories** are read too — `debug/buildinfo` for the former,
`go.mod` for the latter, with the Go toolchain itself matched as the package `stdlib`.

Findings carry a severity band derived from the stored CVSS vector or the vendor's own severity word, and `--fail-on`,
`--fail-on-unknown` and `--fail-on-incomplete` turn that into an exit code CI can gate on.
`--output json` gives a stable machine-readable document and `--explain <id>` prints why a
single finding matched.

A finding keeps **every** database's rating rather than the first one matched, and the
verdict is the highest band across them. On a real Django 3.2.12 scan that is 15 of 19
findings described by two sources, 14 of which only one of the two rated at all — so before
this, 14 verdicts turned on which record the package index happened to list first.

An image whose distro assay does not route — CentOS 7 (D50), or an `/etc/os-release` it does
not recognise — is still read: every OS package in it is cataloged and reported not
evaluated, with the cause `coverage`. So is a release assay does route but whose key the
database lacks — Fedora 42, since the Fedora provider fetches F43 to F45 only. When nothing
else in the image could be evaluated, either one exits 2 ("none of the N component(s) could be
evaluated; this result cannot be trusted") rather than reporting a clean image it never
checked.

Everything else below is still the design target, not the build.
[`docs/superpowers/specs/2026-07-29-assay-roadmap.md`](superpowers/specs/2026-07-29-assay-roadmap.md)
carries the full design and the reasoning behind each decision.

## Scope

`assay` covers the whole path in one tool: building the package inventory, building the
vulnerability database, and matching the two. In the anchore ecosystem those are three
separate projects — `syft`, `vunnel` + `grype-db`, and `grype`.

**What a scan does not cover.** Read this before relying on a clean result. Each limit is
deliberate and recorded with what would change it. Some are announced by the scan they
affect (the first three below); the rest hold for every scan and are stated only here.

- **Application packages inside an image** (D70, revised by D160 and D180). An image scan checks
  the operating-system packages, Bitnami's `/opt/bitnami` markers, and npm packages, Python
  distributions and Go binaries anywhere in the image, and the Ruby gems, Composer packages and
  NuGet packages its records of installation name (D187), and the Maven packages the
  `pom.properties` of a Java archive or of an unpacked application names (D193). A Java archive with no `pom.properties` is read, counted not
  evaluated and named in `unidentifiedArchives[]` (D196). Rust crates are not read; the
  report's `inventoryScope.applicationScope[]` says which, and the stderr note and SARIF result
  repeat it. Scan the application's lockfile, directory or binary, or an SBOM of the image, for
  the rest. `dir:` scans go the other way — they prune `node_modules` (D26), because a checkout's
  installed tree is not its declared dependencies; an image has no lockfile to prefer, so the
  probe reads what is installed. [Recorded here](deferred-decisions.md#application-packages-inside-container-images).
- **Releases the upstream stopped publishing** (D110). Debian 11 has been frozen since
  2026-08-19 — the date its provider's oldest archive carried when the key froze; the seed was
  built 2026-08-30, so Debian's own archive was at most eleven days fresher, and a key that
  freezes today is dated by its own archive (D113 revised) — the last advisories are kept rather
  than dropped, findings on it are marked, new CVEs reach it only if the upstream still publishes
  them, and the bullseye DLAs Debian LTS issued after that data (to 2026-08-31) and every
  Freexian ELTS fix since are not in the database. The table, SARIF and `--explain` say so beside
  the date; JSON carries the date as `frozenSince`.
- **Vendor lineages.** Ubuntu Pro (ESM/FIPS) and Oracle Ksplice/FIPS builds are reported as
  not evaluated rather than judged against mainline data (D53, D79, D142). RHEL hosts on
  EUS/AUS/TUS/E4S are checked against mainline errata, which over-alarms in most measured
  cases and under-alarms in about 1.3%; a stderr note says so (D47). An ELS host's no-fix
  statements are read, an ELS-only fixed build is not, so that host is reported clean for the
  CVE (D47 revised 2026-11-06; the deferred-decisions entry has the measurement).
- **KISA's Korean notices are not in the published database** (D29). KISA's terms permit
  scanning with the data, not redistributing it, so they appear only in a database built
  with `assay db build`, and even then they only describe findings, never add them.
- **No CPE matching** (D27). Matching is by package identity (purl or ecosystem, name and
  version). Software with no package-manager identity is not matched; NVD contributes
  ratings, not matches.
- **One platform per run, and no Docker daemon source** (D119). A multi-platform image is
  scanned for the host's platform or the one `--platform` names; an image that exists only
  in a local daemon is scanned after `docker save`, as `docker-archive:`.
- **OS packages in an SBOM need their distro release.** A CycloneDX operating-system
  component, a `distro=` purl qualifier or Red Hat's `repository_id` is enough; without any,
  they are listed as not evaluated.
- **Eight language ecosystems**: Go, npm, PyPI, crates.io, Maven, RubyGems, NuGet and
  Packagist. A component of any other type in an SBOM is counted in the report as an
  unsupported ecosystem.
- **Malicious-package reports** (`MAL-*`) are not ingested (D15). Use a supply-chain malware
  tool for that class.

It started out aimed at Korean advisory data — KISA/KNVD as a first-class provider. The
first investigation said that was not viable; it had measured the wrong board. KNVD's own
disclosures are 173 records of Korean domestic software, while its **security notices** are
keyed on CVEs in Apache, OpenSSL and the like. **That is now built** (slice ⑤): KISA is not an
independent matching source, but a CVE-keyed enrichment join is, and a live walk on 2026-08-06
read **2,971 notices** naming **18,524 distinct CVEs**. What it cannot do is travel: KISA's
terms permit scanning with the data, not redistributing it, so enrichment is built locally and
stripped from the published artifact (D29).

What the code actually chases is narrower and, so far, has held up: **do not give a confident
wrong answer.** Every finding carries the evidence that produced it — which range, which
comparer, which comparison result. Everything the scan could not evaluate is counted and
named. A scan never fetches vulnerability data.

Design goals, in order:

1. **Explainable** — every finding says *why* it matched, not just *that* it did.
2. **Offline-capable** — a scan never fetches vulnerability data, and a scan of anything
   already on disk makes no network call at all. Only a remote *target* is fetched, and
   only when you name one: `assay scan alpine:3.19` reaches out, `assay scan
   docker-archive:alpine.tar` does not.
3. **Boring output** — deterministic, diffable, CI-friendly.

Configuration scanning, secret scanning, IaC, and Kubernetes posture are explicit
non-goals. They share almost no code with vulnerability matching.

## Install

The signed installers (`install.sh`, and `install.ps1` on Windows, D148) are in the
[README](../README.md#install). With Go:

```bash
go install github.com/kun9497/assay/cmd/assay@latest
```

Or build from source:

```bash
git clone https://github.com/kun9497/assay.git
cd assay
make build
```

## Usage

Working today:

```bash
# Download the published vulnerability database — the normal path, seconds not hours
assay db update

# ...or build it yourself, which is the only way to get KISA's Korean notices.
# They are on by default (D37) and stripped from anything published (D29).
assay db build --seed "$(assay db ref)"

# What is in the database, and how current is it (--output json for a monitor)
assay db status

# Scan a container image from a registry
assay scan alpine:3.19

# ...or one you already have on disk. Neither of these touches the network.
docker save alpine:3.19 -o alpine.tar && assay scan docker-archive:alpine.tar
skopeo copy docker://alpine:3.19 oci:layout && assay scan oci-dir:layout

# Scan an SBOM (CycloneDX, or SPDX 2.2/2.3 JSON), a Go binary, or a source tree
assay scan sbom.cdx.json
assay scan ./bin/app
assay scan ./my-project
```

`assay db update`, `assay db build` and `assay db push` are the only three commands that
touch the network on the database side — **a scan itself still makes no network call at all**
beyond fetching the remote *target* you named, if any (D14). `assay db build` builds from the
upstream providers directly and `assay db push` publishes the result; both are the builder's
commands now, not the everyday path — see [The database](#the-database) below for who needs
which and why.

### What a target can be

```bash
assay scan alpine:3.19                # a registry reference
assay scan docker-archive:app.tar     # a `docker save` tarball
assay scan oci-dir:./layout           # an OCI layout directory
assay scan oci-dir:./layout@2.0       # one entry of it, by ref name or digest
assay scan sbom.cdx.json              # a CycloneDX SBOM
assay scan sbom.spdx.json             # an SPDX 2.2/2.3 JSON SBOM
assay scan ./bin/assay                # a Go binary
assay scan ./my-project               # a directory: its lockfiles and jars
assay scan ./app.jar                  # a Java archive (identity from pom.properties)
```

A bare path is classified by **content**: a directory if it is one, a Go binary if
`debug/buildinfo` can read it, a jar if it is a zip archive named `.jar`/`.war` or holding a
`META-INF/` entry, a CycloneDX document if it has a top-level `bomFormat`, an SPDX one if it
has a top-level `spdxVersion`. A file that is none of those is an error naming the four file
kinds and the prefixes that override them, never a silent guess. Anything that is
not a path at all is a registry reference.

The prefixes `file:`, `dir:`, `sbom:` and `jar:` override the sniff, alongside `docker-archive:` and
`oci-dir:`. Every scan prints how it classified the target on stderr, so a wrong guess is
visible in the output rather than inferred from a confusing parse error.

*On Git Bash for Windows, a prefixed absolute path is not translated —* `dir:/c/project`
*reaches the program as* `\c\project`. *Use a relative path, or a native one:*
`dir:C:/project`.

### Binaries and directories

A **binary** scan reads `debug/buildinfo`: the main module, every dependency the linker
actually kept, and the toolchain — matched as the package `stdlib`, which the Go
vulnerability database holds 159 advisories against.

A **directory** scan reads every lockfile it finds — `go.mod`, `package-lock.json`,
`npm-shrinkwrap.json`, `yarn.lock` (v1 and berry), `pnpm-lock.yaml`, `poetry.lock`,
`Pipfile.lock`, `uv.lock`, `Cargo.lock`, `Gemfile.lock` (or `gems.locked`), `composer.lock`
and `packages.lock.json` (or `packages.<project>.lock.json`), plus `requirements.txt` — with
the standard library, and `gopkg.in/yaml.v3` for the two YAML formats (D103), and no `go`,
`npm`, `pip`, `uv` or `cargo` invocation, so it works offline and needs no toolchain.

Every `*.jar`/`*.war` found in the tree is read too — identity from its `pom.properties`
entries, including nested and shaded archives; a jar carrying none is counted and named,
never guessed from its filename.

It walks subdirectories, so a `frontend/package-lock.json` is found, skipping `node_modules`,
`vendor` and `.git` and reading six levels down. Below that it looks for names only, and a
lockfile there is named as not read and counts as incomplete, so a deeper one never just
vanishes. A `package.json` is resolved by a lockfile beside it, or by one above it that lists it
as a workspace member; a `package-lock.json` beside `npm-shrinkwrap.json` is named as ignored,
as npm ignores it. **Every manifest it recognizes but does not read is named, with the reason**, and so is every line it cannot use: `requirements.txt`
is read only for lines that pin exactly one version (D38), because `Django>=3.2` is a
constraint, not a version, and matching a range against advisory ranges would quietly answer
"not vulnerable" for anything unpinned. A lockfile that fails to parse says so rather than
disappearing. The three TOML lockfiles are parsed as TOML in full, so one that is not valid
TOML is not read, and a name its ecosystem cannot hold or a source nobody can place is counted
and not guessed at (D200).

`pnpm-lock.yaml` and yarn berry lockfiles are read since D103 (they were recognized and
refused by name from D61, when reading them would have cost a YAML dependency — D102's
yaml.v3 promotion removed that cost). pnpm is read from its `packages:` section only,
across lockfileVersion 5.4/6.0/9.0 and multi-document files; berry names come from each
entry's `resolution:`, never its key, which is what makes an aliased entry match the
package actually on disk. Workspace/link entries are shown but do not gate; git and
malformed entries are genuine incompleteness and do. A `yarn.lock` that is neither the v1
grammar nor berry is refused as an unknown dialect — the v1 parser does not fail on
unfamiliar input, it succeeds and finds nothing, which is the confusion this project
refuses everywhere. A `packages:` map written as a YAML alias is read as the map it names; a
`packages:` that is not a map is refused.

Local code is never matched as the public package whose name it borrows: an npm v2/v3 entry
keyed by a project directory (a workspace member, a `file:` target), and a Composer package
from a `path` repository, are shown and not counted, like pnpm's workspace members. An npm
dependency some entry asked for by URL is refused in v2/v3 as it already was in v1 — the
requesting entry's spec, found by Node's resolution, is the only place v2/v3 records it.
npm lockfiles and installed `package.json` files may start with a UTF-8 BOM, as npm accepts.

That disclosure is the point. A manifest that is never read produces no package, so the
summary's "not evaluated" count has nothing to count — the omission is invisible to the very
machinery built to make omissions visible (D26).

`go.mod` still reports what the module *requires*, which is not what a build links. On this
repository:

| | packages |
|---|---|
| the built binary | **12** — main module, 10 linked dependencies, `stdlib` |
| `go.mod` | **14** — including `gotest.tools/v3`, which no build links |
| `go list -m all` | **52** — the whole module graph |

The difference is named in the scan's own output, and it is why a directory scan says so:

```
$ assay scan dir:.
scanned dir:. as a directory
go.mod names 14 module(s); this is what was requested, not what a build links
  - scan the built binary for that
```

Scan the binary for what ships. The reasoning is recorded as D23.

### Verdicts

```bash
assay scan alpine:3.19 --fail-on high         # exit 1 on a high or critical finding
assay scan alpine:3.19 --fail-on-unknown      # exit 1 on an unrated finding
assay scan alpine:3.19 --fail-on-incomplete   # exit 2 if anything went unevaluated
assay scan alpine:3.19 --fail-on-incomplete=target  # ...only if YOUR data caused it
assay scan ubi8:8.9 --fail-on-unfixable             # exit 1 on a finding nothing fixes
assay scan ubi8:8.9 --fail-on-unfixable=wont-fix    # ...only the ones never getting one
assay scan alpine:3.19 --output json          # one JSON document on stdout
assay scan alpine:3.19 --explain CVE-2025-46394
```

`--fail-on` takes `none`, `low`, `medium`, `high` or `critical`. Bands come from the stored
CVSS vector at query time, so a scoring correction ships as a code change rather than a
database rebuild. Both CVSS v3.1 and v4.0 are scored; v4 needs a 270-entry lookup table and
an interpolation step rather than a formula, and both scorers are checked against every
vector in the live database.

`--fail-on-incomplete` exits **2**, not 1, and it beats `--fail-on` when both apply: a
result that cannot be trusted outranks the content of the result. It fires when packages
were never checked *or* when a check could not be completed — the same pair of counts the
report always discloses, in the summary line and under "Not evaluated", so the gate can
never fire over something the output did not show you. Since D109 a manifest the scan could
not read counts too, disclosed in its own `unread[]` / `not read:` list rather than folded
into "Not evaluated".

Flag names follow grype where the semantics match, so anything you already run against
grype should mean the same thing here. Where behaviour diverges it is documented rather than
left to be discovered:

| | grype | assay |
|---|---|---|
| lowest band | `negligible` | `none` |
| unrated findings | fold into the ordering | `unknown`, outside it — `--fail-on-unknown` only |
| partial coverage | no gate | `--fail-on-incomplete[=any\|target]`, exit 2 |
| explain | `grype explain` subcommand | `--explain <id>` flag on `scan` |
| severity source | NVD, always, via the CVE alias | stored CVSS vectors and vendor severity words, plus NVD when enabled |

The severity divergence used to be the one worth knowing about, and closing it is what slice
⑦ was for. Measured on this repository's own binary: assay and grype find **the same three
findings** — same packages, same advisory IDs, same fixed versions — but grype rated two of
them High and Medium where assay said `unknown`. Neither was wrong. All three advisories
carry **zero** severity entries in the OSV data, so `unknown` was what D13 and D17 required,
while grype reached NVD through each advisory's CVE alias and found a score there.

With `NVD_ENABLE=1` on the database build, assay now rates the same two — high (7.8) and
medium (5.3) — and reports **both** opinions rather than replacing one with the other:

```
severity: high (7.8)   [highest of 2 sources]
  GO     GO-2026-4970    unknown          fixed 1.26.5
  NVD    CVE-2026-39822  high (7.8)       fixed -  https://nvd.nist.gov/vuln/detail/CVE-2026-39822
```

The remaining difference is what happens to the third finding, and it is deliberate. It
carries no CVE, so nothing joins to it and it stays `unknown` — counted, reported, and gated
only by `--fail-on-unknown` (D17). NVD never decides *whether* a package matches, only how
bad the CVE is (D27); the advisory, the matched range and the fixed version always come from
the record assay actually compared against.


`--explain` matches on the advisory's own ID or any alias, so the CVE you were given
resolves even when the record is filed under a GHSA or a distro-prefixed ID.

Two databases routinely describe the same vulnerability and disagree about it. Measured
against the live database: of 19,715 vulnerability groups, 8,893 (45%) carry more than one
record, and in 5,693 of those the sources land on different severity bands (D25). A real scan of
Django 3.2.12 finds 19 vulnerabilities, 15 of them described by both GHSA and PYSEC, and 14
of those 15 rated by only one of the two. A finding
keeps every source's rating rather than discarding all but one, and the gate uses the
highest band across them — an `unknown` from one source never dilutes a `critical` another
source gave (D17). The table stays one row per finding, but marks the SEVERITY cell with `*`
when its sources land on different bands, with a footnote pointing at `--explain <id>` for
the detail; `--output json` carries every source in a `ratings` array rather than collapsing
to the one that won.

Since D111, `--output json` also states what the database could do with each ecosystem key,
not only the findings it produced: a `coverage[]` array (state `live`, `frozen`,
`not-in-database` or `no-comparer`, the provider and its data age, and the D110 freeze date
when the key is frozen), a `distro` object naming the recognized release or saying it was not
recognized, and — for image targets only — an `inventoryScope` object (`osPackages`,
`bitnami`, `applicationPackages`) that states the application-package limit above instead of
leaving it to this document. `summary.frozenKeys` counts the frozen states, and
`schemaVersion` moves from 11 to 12. All of it is disclosure only — no exit code changes.

### The database

Advisories are stored locally and refreshed out of band. A scan never downloads anything:
if the database is missing or its schema does not match, `assay` exits 2 and tells you to
run `assay db update` rather than silently fetching or silently reporting nothing.

| OS | Location |
|---|---|
| Windows | `%LocalAppData%\assay\db\v9\` |
| macOS | `~/Library/Caches/assay/db/v9/` |
| Linux | `~/.cache/assay/db/v9/` |

Override with `ASSAY_DB_DIR` for CI caching or air-gapped environments. The `v9` component
is the schema version — a schema change rebuilds into a new directory rather than migrating
in place. `ASSAY_DB_DIR` carries no such component, so a CI cache keyed on that path alone
survives an upgrade that changed the schema. Nothing is misread when it does: a binary that
meets a database of another schema exits 2 and says to run `assay db update`. But the cache
then fails every run until it expires. Key it on `assay db ref` instead, which prints the
tag for the schema the installed binary reads, plus the day, so the cache follows both the
schema and the nightly publish:

```yaml
- name: Name the database cache
  id: assaydb
  shell: bash
  run: |
    echo "ref=$(assay db ref)" >> "$GITHUB_OUTPUT"   # e.g. ghcr.io/kun9497/assay-db:v9
    echo "day=$(date -u +%F)" >> "$GITHUB_OUTPUT"
- uses: actions/cache@v4
  id: dbcache
  with:
    path: ${{ runner.temp }}/assay-db
    key: assay-db-${{ steps.assaydb.outputs.ref }}-${{ steps.assaydb.outputs.day }}
- if: steps.dbcache.outputs.cache-hit != 'true'
  run: assay db update
  env:
    ASSAY_DB_DIR: ${{ runner.temp }}/assay-db
```

Set the same `ASSAY_DB_DIR` on the scan step.

A build over Go, npm, PyPI, and Alpine produces **64 MB on disk holding 32,050
advisories** — measured from an actual `db build`, not estimated. Getting there downloads
roughly 248 MB: OSV publishes one archive per ecosystem with no server-side filtering, and
most of npm's archive is malicious-package reports that are discarded on ingestion.

Alpine costs only 4 MB of that. OSV publishes it as one archive whose records carry
release-qualified ecosystem keys, so a single fetch covers every release from 3.2 to 3.24.

`assay db status` reports, per provider, when the **upstream data** was current — not when
you happened to download it. A mirror serving a three-month-old snapshot should not look
fresh just because it was fetched this morning.

`db build` also runs any configured rating source — NVD today (D27) — right after the
advisory providers, writing its CVSS opinions into the same database rather than fetching
anything at scan time (D14). `assay db status` lists which authorities have rated at least
one CVE on a `ratings:` line, the same shape as `databases:`. Set `NVD_API_KEY` to raise
NVD's request rate tenfold; it is optional and never required — a build still syncs NVD
without one, just slower.

**Publishing (D28).** The database is built centrally, once a day, and published to
`ghcr.io/kun9497/assay-db` as an OCI artifact, tagged with the schema version — `assay db
ref` prints exactly the tag a given binary reads, so an outdated binary gets a clean "not
found" against an old tag rather than a database it would misinterpret.

- **`assay db update [--from <ref>] [--allow-unsigned]`** — pulls the published artifact.
  This is the everyday path: seconds, not hours, and it is what CI should run. `--from`
  points at a mirror or a pinned digest instead of the default. The artifact's signature is
  verified against the keys built into the binary before anything is written (D137): an
  unsigned artifact is refused with the `.sig` tag a mirror must copy, `--allow-unsigned`
  installs it anyway and records the database as unverified, and a signature that is present
  and does not verify is refused regardless.
- **`assay db build [--seed <ref>]`** — builds from the upstream providers directly. This is
  the publisher's command, and it is also there for anyone who wants an independently built
  database rather than trusting `ghcr.io`. A full pass over Go, npm, PyPI, Alpine, and NVD
  (`NVD_ENABLE=1`) takes about **seven hours** (measured, see slice ⑦) — `--seed <ref>`
  layers onto a previously published artifact instead, carrying its **ratings** forward but
  rebuilding every **advisory** from source, so an advisory upstream later withdraws still
  gets to disappear rather than surviving in the seed forever. Seeding is what lets the daily
  publish (`.github/workflows/db-publish.yml`) fit inside GitHub Actions' six-hour job cap: it
  seeds from the previous artifact and layers three days of fresh NVD changes on top. A
  `--seed` reference that cannot be read fails the build outright — exit 2, never a silent
  fall-through to building from empty. One that is not there falls back to the previous
  schema's tag only when it is this binary's own schema tag, the first build of a new schema
  (D60); since 2026-12-23 any other missing reference fails the build. Since 2026-12-03 so does a seed whose entries are not
  what its build recorded (D173; `--ratings-only` checks its copy); a seed without digests is
  carried with a warning.
- **`assay db push <ref>`** — publishes the local database as an OCI artifact. Prints
  `<name>@<digest>` on success.

**Local-only enrichment (D29).** `KISA_ENABLE=1` on `db build` also fetches KISA's Korean
security notices and joins them onto matched findings by CVE — a title, a summary and a
link, never a matching source and never a severity (D3). KISA's site is all-rights-reserved
with no 공공누리 mark, which restricts redistributing that data, not scanning with it — and
`db push` redistributes. So `db push` empties the `enrichment` bucket on a staged copy and
then builds the file it publishes by copying that copy's *live* data into a fresh one — a
deleted bucket leaves its records in freed pages, and the artifact is the whole file — and
`db update` therefore never delivers it: anyone who wants the Korean text runs their own `db
build`. Reversing this, if the licence question resolves, is deleting the strip rather than
moving where enrichment lives.

None of this changes what a scan does: **a scan still never fetches anything** (D14). `db
update`, `db build` and `db push` are the only three commands that touch the network on the
database side.

**Bootstrapping the first artifact.** The daily workflow seeds from an artifact that has to
already exist, so the very first one is a one-time, manual step:

```bash
NVD_ENABLE=1 NVD_SINCE_DAYS=30 assay db build   # 27 minutes, measured
assay db status                                 # check `ratings: NVD (…)` is not zero
assay db push "$(assay db ref)"       # ~6.8 MB compressed, prints repo@sha256:…
gh workflow run db-sign.yml -f digest=sha256:…  # D137: sign the digest db push printed
```

After that, the scheduled workflow keeps it current on its own — and signs what it pushes.
The hand-pushed bootstrap is the one artifact nothing signs automatically: `db-sign.yml`
signs any published digest with the repository's key, and — once D137's second half has
landed (the verification call sites in `db update` and `db build --seed`) — the first pull or
seeded build against the new tag refuses it until that has run. The same applies to any
artifact pushed by hand (a backfill slice run locally rather than through `db-backfill.yml`,
a D110 recovery seed that predates signing): push, then dispatch `db-sign.yml` with the digest.

**An unsigned digest on the tag is an outage.** Since D137's second half, `db update` and
`db build --seed` refuse an artifact without its `.sig` tag. A failed sign step (retried
three times in the workflow) or a forgotten `db-sign.yml` dispatch after a hand push therefore
stops every customer's `db update` and the next nightly's seeded build until the digest is
signed. A red sign or self-check step is never cosmetic: dispatch `db-sign.yml` with the
digest the run printed, then confirm the tag exists (`crane manifest
ghcr.io/kun9497/assay-db:sha256-<digest>.sig`). Before the second half merged (2026-10-22),
signing ran for one day with nothing refusing, so the first signed digest could be published
before any binary required it. Since D138 a failed sign step opens the pinned `ops: db-publish is failing`
issue, and `status.json` shows `"signed": false` for the live digest until it is fixed.

**When the nightly actually runs.** The publish is scheduled at `17 5 * * *` (05:17 UTC) and
the weekly scanner differential at `23 20 * * 0` (Sunday 20:23 UTC), and both crons are lower
bounds on the start, not start times: GitHub queues scheduled runs and starts them late, by
hours when the cron sits on minute 0 of an hour. Measured on the previous schedules, every one
of the twenty nightlies from 2026-10-13 to 11-02 on `0 6 * * *` began 4.2 to 7.6 hours after
it (10:12Z to 13:38Z), and the weekly on `0 21 * * 0` began 2 to 3.5 hours late (22:57Z to
00:30Z), so the Monday review routine that reads its log at 01:30 UTC had about fifty minutes
of margin on 2026-11-02. Both were moved off minute 0, where the queue is longest, on 2026-11-02 (QA #18),
and the hour pulled forward so a run that is still late lands where the old one
did. Expect the nightly's `builtAt` and `lastRun` in `status.json` between about 05:20Z and
13:00Z, and the weekly's log between about 20:25Z and 00:00Z: a `builtAt` hours after the cron
is the scheduler, not a slipped clock. Anything that reads the weekly's log — the Monday
routine lives outside this repository — should stay at least three hours after the weekly's
cron, and the nightly stays well before it.

**Bound the first pass; do not reach for the full feed.** An unbounded build is about seven
hours and there is no resume point — `db build` assembles a temporary database and installs it
only at the end, so a failure at hour five discards all five hours. Four attempts at a wide
window failed that way before a 30-day one succeeded in 27m26s with 23,433 ratings.

`NVD_SINCE_DAYS=120` is not the compromise it looks like, either. NVD keeps touching records —
rescoring, adding references — so 120 days of *modifications* covers most of the 372,628-record
feed and costs nearly as much as no window at all.

**Backfilling older ratings** (D65) is the one place the window gets an *end*:
`NVD_UNTIL_DAYS` closes it, so the full feed can be walked backwards in bounded slices, each
run seeding from the published artifact and publishing in turn — the artifact is the
checkpoint, and a failed slice costs one slice instead of the whole pass:

```bash
# each slice: [now-SINCE, now-UNTIL], walked backwards 120 days at a time.
# --ratings-only (D66) carries the seed's advisories verbatim and re-runs just
# the NVD window, so a slice costs its own NVD time and not a full rebuild.
NVD_ENABLE=1 NVD_SINCE_DAYS=240 NVD_UNTIL_DAYS=120 assay db build --seed "$(assay db ref)" --ratings-only
assay db push "$(assay db ref)"
NVD_ENABLE=1 NVD_SINCE_DAYS=360 NVD_UNTIL_DAYS=240 assay db build --seed "$(assay db ref)" --ratings-only
assay db push "$(assay db ref)"
# ...until db status shows the COVERED range reaching the feed's start
```

In CI, `gh workflow run db-backfill.yml -f since_days=240 -f until_days=120` runs one slice.

Run the slices in order. Coverage only extends backwards when a slice *touches* the range
already covered — out of order, the ratings still land but the claimed coverage stays put,
because a claim that jumps a hole would say the database covers a span it has fragments of.

The narrower coverage is disclosed rather than assumed: `db status` prints the range in a
`COVERED` column, so a 30-day database cannot pass for a complete one. Check `ratings:` before
pushing — an artifact with zero ratings becomes the seed every later delta builds on, and the
daily runs would never fill in what it is missing.

### Database build and publication safeguards

Seeded nightly NVD updates resume from the previous successful request endpoint with
one day of overlap, widening the configured window when needed. Recovery ranges over
120 days are split into contiguous API windows. Explicit `NVD_UNTIL_DAYS` backfills
keep their requested bounds. Legacy seeds use NVD's `DataAsOf` as the checkpoint;
an undated seed is refused instead of silently skipping an unknown interval.

An NVD answer of zero records is not taken as a window's content where it cannot be one
(D65 revised 2026-12-23). For a window of 24 hours or more that ends within 24 hours of the
run, and from any page after one that held records, the answer is asked for again and then
fails the build. A slice that closed longer ago may be empty at its first request: NVD
filters on each record's current `lastModified`, so an old period empties as its records are
edited again, and such a slice is recorded as covered, which is what lets the backfill reach
the feed's start.

`--ratings-only` clears seeded EPSS and KEV rows before fetching their current snapshots,
including when either annotator is disabled. NVD ratings remain incremental.

`db push` compares actual advisory counts, declared providers and ecosystems, and rating
counts per source. Missing advisory providers/releases, an empty replacement, or an
advisory drop greater than 20% overall or within an ecosystem require `--force`.
Smaller withdrawals are allowed. An EPSS or KEV snapshot may shrink by up to 5% and no
further (`store.CountFell`, D190 revised 2026-12-14), and never to nothing; losing a rating
source is refused, and so is a fall in NVD ratings that the build's recorded withdrawals do
not account for (D136). Legacy artifacts without counts are downloaded for
comparison. Registry read errors stop publication unless `--force` explicitly
overrides the check, and the forced push then says that nothing was compared. Since
2026-12-17 a published manifest whose annotation does not read is not such an error: the
comparison runs against a baseline unpacked from the published layer, and a refusal (or a
forced push's warnings) names every check that failed, not the first. Since 2026-12-23 each
check names every loss it found (the total, each missing provider and ecosystem, each key that
fell). These counts detect large losses, not every semantic regression.
Since 2026-12-03 three more losses need `--force`: a candidate built before the artifact the
same tag holds (a republish of that build is not older; the first push to a new schema's tag
is not ordered against the previous schema's), a rating window whose recorded end stops
earlier than the published one's for the same source (`dev.assay.ratings-until`), and an
end-of-life release the published catalog held a row for (`dev.assay.eol-releases`). A tag
published before either annotation is compared from its layer; a window whose end was never
recorded is not compared. And `db push` holds the snapshot it packs to the digests its build
recorded (D173), as `db update` holds the download before installing it — that refusal is not
waived by `--force`; a database built before digests were recorded passes with a warning.
Since 2026-12-23 every push states when the database's advisories were built
(`dev.assay.advisories-built-at`), and a candidate whose advisories are earlier than the
published artifact's needs `--force`: a `--ratings-only` build carries its seed's advisories
under its own build time, so the build-time check alone let older advisories replace newer
ones. A tag published before the annotation is not compared on it.
The nightly workflow passes `--force` only when dispatched with its boolean `force` input
(2026-11-05, after D157 refused two nights over a real Canonical batch); a schedule run never
does, and the D114 regression gate runs either way. Since 2026-12-23 `db-publish.yml`,
`db-backfill.yml` and `db-sign.yml` stop in their first step when dispatched on any ref but
`main`, and such a run writes nothing to `status.json` and opens no issue (D138 revised).

A build run with `EPSS_ENABLE=0` or `KEV_ENABLE=0` carries no key for that source at all —
its annotator is the only writer of those rows, and neither the seeded copy nor
`--ratings-only` preserves them — so `db push` refuses that artifact against a baseline that
held them. This is not confined to `--ratings-only`: any build does it. An annotator that
runs and rates nothing leaves a present entry with a count of 0, and that is refused as well
since the D190 revision of 2026-12-14: `db push` refuses a candidate whose EPSS or KEV count
fell by more than 5% from the published one (`store.CountFell`), and a fall to 0 is always
such a fall. Until then a present entry with a count of 0 was allowed. The nightly is
unaffected, both sources being on by default. `--force` is
the explicit escape; a build cannot fail earlier on this, because it is given no push
reference and so cannot know what it will be compared against.

Ubuntu tracker clone/fetch retries transient network errors up to four attempts, with
1/3/10-second backoff and a ten-minute timeout per attempt. Failed clones are discarded
from private staging directories. Both database workflows use `queue: max` so additional
pending runs do not replace each other; a full queue and job timeouts can still fail runs.

**Second sources asked while building (2026-12-28).** `db build` holds the epoch of each
Fedora fix against Koji and of some Arch fixes against the Arch Linux Archive (D75, D97). Both
are on by default; `FEDORA_KOJI_ENABLE=0` and `ARCH_ARCHIVE_ENABLE=0` turn them off. A builder
behind an egress allow-list needs `https://koji.fedoraproject.org` and
`https://archive.archlinux.org`. Neither can fail the build: a failed request costs the builds
it named, five in a row or ten minutes end the asking, and the log says how many were not
answered. A scan asks neither.

**What secdb's supplement is held to (2026-12-28).** `db build` refuses an Alpine secdb file
in which 10 or more fixes, and over 5%, are under versions that do not read. `db push` refuses
a candidate that lost more than 5% of the fixes secdb gave the seed under one release, over
two packages or more, not counting those OSV has taken over or secdb's files show it took back
(D190). A smaller loss is a line in the build log.

### When published data is held from an earlier build

`PHOTON_HOLD_MISSING=1` lets a build with `--seed` go on while a provider's whole feed answers
`404 Not Found` (D110). It is off by default and set in `db-publish.yml` alone. Anything else,
a 5xx, a 410, a cut body, a file that does not parse or one file missing while another
answers, still fails the build. A seed that declares keys and holds no advisory under them
fails it too.

While a key is held, its scans run and miss what the vendor published since. That is visible
in four places: `frozenSince` on the scan, `db status`, `published.held` in `status.json`, and
the pinned issue `ops: published data is held from an earlier build`. The issue is separate
from `ops: db-publish is failing`, and a publish that succeeds does not close it. It closes
when the published database holds nothing, which is the night the feed is back: the keys are
live again with nothing to undo.

Its stage is the age of the oldest held data, counted from the date the data was last current
and not from the first held night.

| Age | What happens | What is to be done |
|---|---|---|
| 7 days | The repository's owner is mentioned and assigned. | Read the failing addresses in the Build log. Find out from the upstream whether the feed moved, is down or was withdrawn, and write the answer in the issue. |
| 14 days | A comment asks for a substitute source. | Verify one while the hold goes on: compare its advisories, fixed versions and epochs with the held data and with a real image of each release. Do not publish from it until that comparison is recorded in the issue and reviewed. For Photon, `photon_oval_definitions/` is unverified. |
| 30 days | A comment asks for support to be judged again. | Adopt a verified substitute, keep the hold with a stated reason and a new date, or announce the end of support and retire the keys in a reviewed change. |

No source is switched and no key is retired automatically. A held key younger than the oldest
is listed with its age, and stages the issue has already passed are not announced again for
it. An artifact that does not say what it holds leaves the issue as it is.

### Exit codes

| Code | Meaning |
|-----:|---------|
| `0` | Scan completed; nothing tripped a gate |
| `1` | Scan completed; findings at or above `--fail-on`, unrated findings with `--fail-on-unknown`, or `--fail-on-unfixable`, `--fail-on-kev`, `--fail-on-epss` or `--fail-on-eol` tripped |
| `2` | Scan could not complete, or its result cannot be trusted — including `--fail-on-incomplete`, `--db-max-age` and `--db-max-rating-age` |

When more than one applies, **the highest wins**: `2` outranks `1` outranks `0`. An
untrustworthy result outranks the content of the result.

Separating "found something" from "could not run" matters in CI — a broken scanner should
never look like a clean build. Packages `assay` cannot evaluate are reported as skipped
with a count, never folded silently into a clean verdict.

Since D112, the same exit 2 also covers a target that did not stay inside its bounds: an
image-layer file read past 512 MiB, more than 2 GiB read in total across a scan, or — when
`--timeout <duration>` is set — a layer walk still going at the deadline. Each case names
what tripped it (the path, the limit, or the flag) on stderr, because a truncated package
database reported as a smaller but complete inventory is exactly the untrustworthy result
this exit code exists to catch.

Since D113, `--db-max-age` (D59) is scoped: its oldest-`DataAsOf` check considers only the
providers that declare an ecosystem key the scanned inventory actually holds, not every
provider in the database, and a key `Provenance.Frozen` names counts as old as its freeze
rather than as fresh as the provider's last run. A separate `--db-max-rating-age <duration>`
gates NVD/EPSS/KEV staleness on request — D59 keeps ratings out of `--db-max-age` on purpose,
so a second flag with its own scope answers for them instead of widening the first. Neither
flag has a default.

## Architecture

The pipeline is five interfaces. Each is independently testable, and supporting a new
ecosystem means writing one `Cataloger` and one `Comparer` — nothing else changes.

**Bold is built; the rest is the design target.**

| Interface | Responsibility | Implementations |
|---|---|---|
| `Source` | Open a target for file access; carries layer provenance | **registry**, **`docker save` tarball**, **OCI layout**, **dir**, **binary** |
| `Cataloger` | Files → `[]Package` | **apk**, **os-release**, **cyclonedx**, **spdx**, **dpkg**, **rpmdb**, **pacman**, **bitnami**, **go-mod**, **go-binary**, **npm**, **yarn**, **pypi lockfiles**, **cargo**, **gem**, **composer**, **nuget lockfile**, **jar** |
| `Store` | Advisory lookup | **bbolt** |
| `Comparer` | `Compare(a, b string) (int, error)` within one ecosystem | **semver**, **PEP 440**, **apk**, **deb**, **rpm**, **pacman**, **gem**, **composer**, **nuget**, **maven**, **bitnami** |
| `Provider` | Upstream feed → `[]Advisory` | **OSV**, **Red Hat CSAF VEX**, **SUSE CSAF VEX**, **Amazon ALAS**, **Oracle OVAL**, **Fedora Bodhi**, **Photon**, **Arch**, **Azure Linux OVAL** |

Two more interfaces sit beside `Provider` rather than inside it, because what they attach to
a finding is not an `Advisory`: `Annotator` rates a CVE that assay already matched (**NVD**,
D27), and `Enricher` describes one in prose (**KISA**, D29). Neither can make a package match
or fail to; both are additive to a verdict a `Provider` already produced.

The database is orthogonal to the scan. `Provider`s populate it through `assay db build`, and
`assay db update` downloads the published result (D28); a scan only ever reads, and never
repairs a stale or missing one behind your back. That is
what makes offline operation the default rather than a flag — a scanner that quietly
downloads advisories produces results you cannot reproduce or audit.

Advisories are stored in **OSV shape** — `affected[].ranges[]` carrying `introduced` /
`fixed` events. OSV is the primary provider and passes through nearly unchanged; other
sources normalize into the same form. Reusing a proven normalization target beats inventing
one, and owning the schema is what lets KISA data in at all.

Records are stored **losslessly**, with derived values computed at query time — severity
bands come from stored CVSS vectors rather than being baked in at build time. Fields that
are not needed yet are stored anyway, because adding one later means rebuilding the
database.

Two things are dropped at ingestion. **Withdrawn advisories**, because a retracted advisory
that still produces findings is a plain false positive. And **malicious-package reports**
(`MAL-*`) — not because they matter less, but because they are a different finding class:
they carry no severity, name no fixed version, and call for "remove this and assume
compromise" rather than a severity band. They also account for roughly 80% of the raw data.
See [`docs/deferred-decisions.md`](deferred-decisions.md) for what supporting them
properly would involve.

**Around half of all advisories carry no severity at all.** Coercing those to "low" would
turn a gap in the data into a passing build — exactly the failure the exit codes exist to
prevent. So `unknown` is its own band, outside the `low < medium < high < critical`
ordering rather than at the bottom of it:

- Unknown findings are **always reported**. A threshold decides what fails the build, never
  what appears in the output, and the unknown count is always in the summary.
- Unknown does **not** trip `--fail-on <band>` by itself. With half of all advisories
  unrated, the alternative would fire on every scan.
- `--fail-on-unknown` gates them **explicitly**, because the two rules above still let an
  unrated critical vulnerability exit 0 — printed, but passing.

### Three things that are easy to get wrong later

- **Distro packages carry their release in the ecosystem key** — `Alpine:v3.19`, not
  `Alpine`. The fixed version differs per release, so the release is part of the lookup key.
- **The distro belongs to the target, not the package.** An *image* is Alpine 3.19; its
  packages are not. `Target.Distro` is read from `/etc/os-release` once and applies to every
  OS package inside.
- **Packages carry their source package.** Distro advisories are written against *source*
  packages, but what is installed are *binary* packages — an advisory for source `openssl`
  will never be found by looking up `libssl1.1`. Missing this produces false *negatives*,
  which are silent. `Package.Source` exists for that lookup. This applies to Alpine as well
  as Debian and RHEL: Alpine's OSV records carry `?arch=source` in their purl.

### Why per-ecosystem version comparison

Version comparison is not universal — Debian epochs, RPM release ordering, semver
pre-release precedence, and Maven's ordering rules all disagree with each other. A single
`compareVersions` function is the bug factory this design avoids, and the reason `Comparer`
is per-ecosystem.

`Comparer` returns an error rather than only an ordering, because version strings from real
systems are sometimes malformed and treating an unparseable version as "not vulnerable"
would be a miss.

## Roadmap

Cut along working paths rather than architectural layers — a layer on its own cannot run,
and a design that cannot run cannot be validated.

**① Matching core** ✅ — CycloneDX SBOM → OSV-backed store → matcher → table output, for Go,
npm, and PyPI. Fixes the core types and interfaces.

- [x] Core types, `Store` / `Comparer` / `Provider` interfaces
- [x] OSV provider and local bbolt store
- [x] `assay db update`, `assay db status`
- [x] CycloneDX SBOM ingestion
- [x] Per-ecosystem version comparison and range matching
- [x] Table output

**②a Distro matching** ✅ — Alpine packages from an SBOM: release-qualified ecosystem
keys, source-package indirection, apk version ordering.

- [x] apk `Comparer`, checked against apk-tools' own 738-comparison test vectors
- [x] `Target.Distro` and the `Alpine:vX.Y` ecosystem key
- [x] `Package.Source` indirect matching
- [x] Alpine advisory ingestion

**②b Containers** ✅ — registry pull, layer extraction, whiteouts, `/etc/os-release`,
`/lib/apk/db/installed`.

- [x] Images from a registry, a `docker save` tarball, or an OCI layout
- [x] Layer walking with whiteout and symlink resolution
- [x] `/etc/os-release` and `/lib/apk/db/installed` catalogers

The Docker daemon is deliberately not a source: importing it takes the linked dependency
count from 9 modules to 27, and an image already present locally reaches `assay` through
`docker save`.

**③ Filesystem and binary targets** ✅ — depends on neither ② nor ④, so it can slot in
anywhere.

- [x] Go binary scanning via `debug/buildinfo`, including the toolchain as `stdlib`
- [x] Directory scanning (Go modules, `go.mod` only — no toolchain, no network)

**⑥ What a directory scan does not read** ✅ — the gap D26 measured: a directory holding
`go.mod` alongside `package-lock.json` reported the Go packages, said `0 not evaluated`, and
exited 0 while 24 findings went unmentioned.

- [x] `package-lock.json` and `poetry.lock` catalogers, over a bounded subdirectory walk
- [x] Disclose every manifest recognized but not read, by name and reason (D26)
- [x] `yarn.lock` (v1), `Pipfile.lock` and `npm-shrinkwrap.json` catalogers (D61); an
      aliased yarn entry resolves to the package installed, not the local name
- [x] `pnpm-lock.yaml` and yarn berry recognized, named and exited 2 on (D61)
- [x] pnpm and yarn berry read (D103) — pnpm 5.4/6.0/9.0 from `packages:` only, berry
      names from `resolution:`; local entries shown but not target-gating, git/malformed
      gating; rules machine-verified against ~11,000 real entries, 8/8 mutations red
- [x] `Cargo.lock` and the OSV crates.io archive (D62) — 2,725 records, 62% of them rated,
      and the first ecosystem whose key (`crates.io`) is not its purl type (`cargo`)
- [x] `uv.lock` (D63), correcting D61's claim that it needed a TOML reader — 77 of 77 packages
      on uv's own lockfile, sharing `Cargo.lock`'s scanner so the two cannot drift
- [x] Maven, RubyGems, NuGet and Packagist from OSV (D68) — four canonical-source comparers,
      the Drupal contrib fold, and SBOM scans end to end; lockfile catalogers are the next
      slice
- [x] `Gemfile.lock`, `composer.lock` and `packages.lock.json` catalogers (D69) — checkouts
      now match everywhere SBOMs do; Maven has no lockfile, its path is jar scanning; since
      2026-12-23 `gems.locked` and `packages.<project>.lock.json` are read as well
- [x] Jar and fat-jar scanning (D70) — every `pom.properties` in the archive, nested to
      depth 3; log4shell found inside a synthetic Spring Boot jar end to end; filename
      guessing refused
- [x] Rocky Linux from OSV (D71) — keys Rocky Linux:8/9/10, 84% native CVSS, module builds
      dropped-and-counted; the five RPM-family decisions recorded; a fix whose two-digit
      epoch lost a digit in OSV.dev's copy takes the one AlmaLinux states (revised
      2026-12-24)
- [x] AlmaLinux from OSV (D72) — keys AlmaLinux:8/9/10; 0% CVSS anywhere, so the summary's
      severity word ("Important: openssh security update") is stored losslessly and banded;
      the CVE lives only in `related`, read scoped to distro-authored records; ALBA/ALEA
      bugfix and enhancement errata dropped at ingestion, only ALSA carries a vulnerability
- [x] Amazon Linux 2/2023 from their own updateinfo repos (D73) — first non-OSV advisory
      provider after Red Hat; Medium/word-casing quirks measured and mapped; extras
      disclosed as unfetched
- [x] Oracle Linux 5-10 from ELSA OVAL (D74) — first OVAL criteria-tree parser; UEK
      cross-definition ambiguity dropped-and-counted; v2-only definitions fall to the NVD
      join; ksplice/FIPS lineages filtered since D79
- [x] Fedora current releases from Bodhi (D75) — prose-CVE misses counted (81.7%
      coverage when measured 2026-08-19), EOL freeze disclosed, unspecified severity stays
      Unknown; the buildable RPM family closes; a fix Bodhi gives epoch 0 takes the epoch
      the package's other updates state (revised 2026-12-24)
- [x] ndb rpmdb backend (D76) — openSUSE's and SLES's own package-database container
      format, the third alongside BerkeleyDB and SQLite (D44); cataloging only, no SUSE
      advisory feed yet, verified against a real SLES/BCI image (138 packages, 0 skipped)
- [x] SLES and openSUSE Leap from SUSE CSAF VEX (D77) — 40,221 advisories, fix states
      beyond RHEL for the first time, byte-for-byte key agreement pinned; the RPM family
      closes
- [x] AL2 extras topics enumerated and fetched (D78) — 1,414 advisories that were 29.4%
      of everything AL2 published (docker, ecs, livepatch, firefox), a zero-topic catalog
      refused as a shape change; AL2023 NVIDIA/livepatch stays disclosed
- [x] Ksplice/FIPS lineage filter (D79) — 12,174 lineage fixed versions dropped at
      ingestion, installed lineage packages reported not evaluated; the filter recovered
      24.4% of what the UEK ambiguity guard was throwing out, openssl entirely
- [x] MODULARITYLABEL matching (D80) — module streams first-class end to end: 487,796
      Red Hat module entries kept with their streams, per-stream wont-fix, stream-equality
      matching with tail-truncated comparison; ubi8/nodejs-18 matches exactly its
      installed stream out of three
- [x] Oracle module streams (D81) — 17,930 gated fixes stored across 87 Oracle-spelled
      streams, ambiguity drops 32,621→22,939 exactly as predicted; the 150 gate-less
      module EVRs stay loud
- [x] Rocky/Alma module streams from summary prose (D82) — 21,540 entries streamed
      under the one-token rule; 15+96 unresolvable records stay stream-less and loud; the
      MODULARITYLABEL trilogy closes
- [x] rpm and deb purls from SBOMs (D83) — keyed through the same Distro.Ecosystem() the
      image path uses, epoch restored from its qualifier; a rockylinux:9 SBOM and the
      image agree at 169 findings, and modern syft SBOMs stop tripping
      --fail-on-incomplete=target; since QA 2026-11-02 the `upstream` qualifier's source
      VERSION is kept too (deb's `@` half, rpm's SRPM version-release), so an SBOM's
      binary is judged on its source's version as the image's is
- [x] SPDX 2.2/2.3 JSON (D84) — the shared purl core reads syft and Red Hat vendor SBOMs
      alike (repository_id, rpmmod, arch=src); rocky9 SPDX and CycloneDX scan
      identically, and Red Hat's own ubi9-micro SBOM keys 20/20
- [x] Ubuntu fix states from Canonical's CVE tracker (D85) — stamped on the D52 seam at
      OSV conversion; grype parity exact on ubuntu:22.04 (the same 15 wont-fix pairs),
      and the build's first tool dependency (git) fails loud, never silent
- [x] EPSS and KEV (D86) — typed rating fields that band ordering cannot see,
      seed-excluded and refetched daily, --fail-on-kev and --fail-on-epss; log4j-core
      draws 2 known-exploited and Log4Shell trips both gates
- [x] Distro EOL from endoflife.date (D87) — Meta-carried with per-product phase labels,
      derived at scan time against the clock, --fail-on-eol; debian:11 draws the
      LTS-qualified line and the last grype enrichment gap closes
- [x] Wolfi and Chainguard (D88) — one Chainguard fetch covers both release-less keys,
      CGA joins by related, the usr/lib apk path probe turns a hard exit 2 into 15/15
      evaluated on wolfi-base
- [x] Batched rating writes and a cached tracker spool (D89) — EPSS 11 minutes to 2.2
      seconds (one fsync per 10,000-record chunk), the seed copy rides too, and the
      nightly stops re-cloning 193MB
- [x] The CSAF ID collision (D90) — both vendors stored bare-CVE IDs and by-id is
      last-writer-wins; a 13-target grype differential caught 91% of ubi9 findings
      silently gone; prefixed IDs with CVE aliases restore 38→415, and the differential
      ledger is on record
- [x] SLES LTSS folded with a mainline-wins tie-break (D91) — post-EOL fixes surface
      under the same key (bci-base 121→286 findings, curl shows its real FIXED IN),
      385,621 shadowed twins dropped and counted
- [x] Every image layer held to its config's diff id (D123) — read to EOF and hashed
      before its files count, the config checked against the manifest and the manifest
      (and any nested index) against its digest; covers registry,
      `oci-dir:` and `docker-archive:` (the last two were verified by nothing); a mismatch
      is exit 2 with no report.
- [x] A VEX image reference that does not parse still scopes its statement (D124) — to
      no target, with a warning; a malformed digest, tag or repository had unscoped it and
      suppressed findings on other images.
- [x] SUSE's year-prefixed CSAF VEX layout (D122) — since 2026-10-15 `changes.csv` names
      `<year>/cve-….json` and the flat URLs 404; the delta pass accepts only that shape
      (a flat row would be counted withdrawn and look complete), reads the file in either
      sort order, and the path guard is now tested to reject.
- [x] Image OS packages carry purls, and image-scoped VEX statements apply only to that
      image (D121) — syft-spelled purls per a measured namespace table; a statement that
      names an image scopes all its products; `arch=src`/`arch=source` source statements
      reach every binary of that source; Ubuntu also answers to `distro=<codename>`; one
      stderr line counts statements that matched nothing.
- [x] A scan records what produced its verdict (D120) — a deterministic `provenance` object
      in JSON (schema 14) and SARIF: tool, database (artifact digest from the database's
      own `Meta` since D127), target content identity, every gate, ignore rules and VEX
      documents with hashes and counts; `--provenance <path>` adds run time, exit code and
      report sha256, written on every exit path.
- [x] `--platform` and one platform selector for every image path (D119) — containerd
      normalisation (`arm64/v8` = `arm64`, bare `arm` = `arm/v7`), exact match then the
      runtime's compatibility ladder, nested indexes from a registry too; a single-platform
      mismatch is exit 2 when the flag was given and a warning on the host default; the
      chosen platform and digests go to stderr and the JSON `image` object (schema 13).
- [x] A scan reads registry credentials (D118) — `ASSAY_REGISTRY_AUTH_*` (bound to the target's
  registry unless an authority is named; a half-set credential is exit 2), then
  `DOCKER_AUTH_CONFIG` read by docker's rules (a value docker would refuse is passed over with a
  warning), then the docker login (`DefaultKeychain`, helpers included), then podman's
  `auth.json` read directly; 401/403 names the registry and the source tried; a stderr line
  names the source used; no message of assay's quotes a value; `db update`, `db build --seed`,
  `db push` and `cmd/dbstatus` share the chain since 2026-12-28.
- [x] The differential bounds grype-only tuples on application package types (D117) —
      `maxGrypeOnlyApp` per target, keyed by grype's `artifact.type` (every type but `apk`,
      `deb`, `rpm`, `alpm` and `bitnami`, which an image scan inventories), zero for a type
      not named; a ceiling, so the nightly gate prints
      it as `info:` and the weekly run judges it. Seeded `ubi8n18` npm 82, `bci156`
      go-module 92, `cleanstart-postgres` go-module 2; arms D70's revisit trigger.
- [x] One database writer at a time (D116) — `db build` and `db update` take an OS file
      lock on `<dbPath>.lock` (flock / LockFileEx via `x/sys`) before touching
      `<dbPath>.tmp` and hold it through the rename; a second writer exits 2 at once naming
      the lock; readers never look at it; a crashed writer releases it by dying.
- [x] A provider declares an upstream key rename (D115) — `Provenance.Renamed` from a
      static table in the provider (`Echo:PyPi` → `Echo:PyPI` first); the carry-forward
      does not freeze a declared-renamed key whose successor is live, and the publish guard
      accepts the missing key only when the candidate's annotation declares the successor
      and the successor holds at least as many records. `db status` prints `renamed:`.
      Pure retirement (no successor) stays closed.
- [x] A candidate database holds the regression floors before it is published (D114) —
      `db-publish.yml` runs `scandiff -regressions-only` against the candidate (via
      `ASSAY_DB_DIR`) between `db build` and `db push`; a `minAgree`/`minFindings`/
      `minComponents`/`maxNotEvaluated`/trivy-minimum breach or an ERROR verdict fails the
      job before anything is pushed, while ceilings stay the weekly review's. The grype/trivy
      setup is one composite action shared by both workflows. The target list gains its
      first end-of-support releases, `debian:11` and `amazonlinux:2`, seeded from a measured
      run.
- [x] Data age is judged for the keys a scan uses (D113) — `--db-max-age` folds only the
      providers that declare an ecosystem key the inventory holds (D59's stalest-wins
      inside that set), a frozen key counts as old as its freeze and the refusal names it,
      and a new `--db-max-rating-age` gates NVD/EPSS/KEV age on request while
      `--db-max-age` keeps its advisory-only meaning. The Amazon provider's floor is the
      oldest ACTIVE repository: an extras topic silent for two years is closed and listed by
      `db status`; core is never closed. Neither flag has a default. Since 2026-11-09 a
      provider that fetches several archives dates each key by its own (`Provenance.KeyAsOf`,
      D113 revised): the fold, D110's freeze date and `coverage[].dataAsOf` read the key's date
      where one was recorded, the provider's otherwise.
- [x] Every byte a scan reads from a target is bounded (D112; jar archives bounded before
      their central directory is read since the 2026-10-07 revision) — each file read out of an
      image layer and each SBOM decoded passes through a 512 MiB limit (the jar cataloger's
      cap since D61), a scan stops past 2 GiB in total, and the layer walks honour the
      scan's context, which `--timeout <duration>` now bounds; an over-limit file or an
      expired timeout is exit 2 naming the path or the flag, never a smaller inventory
      presented as complete. Found by the 2026-09-30 service review: six unbounded reads
      and a context that never reached the decompression loop.
- [x] A scan states what it covered, per key (D111) — JSON gains `coverage[]` (ecosystem,
      packages, evaluated, state live/frozen/not-in-database/no-comparer, provider,
      dataAsOf, frozenSince), `distro` (id, versionId, ecosystem, recognized),
      `inventoryScope` for image targets (osPackages, bitnami, applicationPackages) and
      `summary.frozenKeys`; the table prints the D110 footnote for a frozen key even with
      zero findings and lists every non-live state; SARIF carries `coverage` in the
      invocation properties and an `assay/frozen-data` result per frozen key. Computed in
      `scancmd.Run` from the inventory, Meta and `res.Skipped`; the Matcher is untouched.
      `schemaVersion` 12. Discloses only — no exit code changes.
- [x] A release the upstream stops serving is frozen, not lost (D110) — a seeded build
      carries forward, from the seed's JSON records, any key a provider that ran no longer
      emits (whole-key) and, for releases past their D87 `EOLFrom` under which this run added no
      record the seed lacked (flat, so the feed has really gone quiet), any key entry the upstream
      dropped from a record it still publishes (entry-level); live keys are never restored,
      a provider that did not run freezes nothing, a reappearing key heals. Measured on three
      ghcr snapshots: `Debian:11` lost 43,802 of 46,365 entries when bullseye's LTS ended
      (2026-08-31) while the key stayed — recovered by seeding once from the 08-30 digest
      (since D137 such a recovery seed is signed first: `gh workflow run db-sign.yml -f
      digest=…`, or `db build --seed` refuses it).
      Frozen keys carry `Provenance.Frozen`, are disclosed by every renderer and `db status`,
      and the guard needs no exception.
- [x] Unread manifests reach the target gate and every renderer (D109) — a lockfile that
      would not parse or a subtree the walk could not enter (#136) now counts toward
      `summary.targetIncomplete`, so `--fail-on-incomplete=target` exits 2 on it; JSON
      carries `unread[]` and `summary.unreadManifests`, SARIF an `assay/not-read` result per
      file, the table a `not read:` list — the same counted-apart shape as `skipped[]`.
      Deliberate prunes stay out (deferred-decisions). `schemaVersion` 11.
- [x] openSUSE Leap mirrored from its SLE codestream (D108) — as SUSE ages a Leap release
      out of its CSAF (a regenerated document drops the Leap product entries, leaving the
      fix only under the SLE-SP6-LTSS name D91 folds to `SLES:15.SP6`), a Leap image
      silently stops matching; the provider now mirrors each folded `SLES:15.SP{n}` /
      `SLES:16.{m}` entry onto `openSUSE Leap:15.{n}` / `16.{m}`, gap-fill so a native Leap
      entry always wins and no installed-package finding disappears (18,769 transitional
      docs measured, where native wins). Reuses the rpm comparer on the shared 150600
      codestream (no new comparer, D9); an allowlist {15.0–15.6, 16.0, 16.1 since the
      2026-10-21 census} refuses phantom keys (SLE 15 SP7 → no Leap 15.7);
      `Affected.CrossMappedFrom` discloses the SLE
      (LTSS-channel) fix version in every renderer
- [x] Leap's own `known_not_affected` stops the D108 mirror (D125) — a native Leap
      not-affected entry is SUSE's verdict on the package, not an absence; the mirror had
      emitted an SLE-derived "affected at every version" entry over it (cve-2025-61144's
      libtiff6 on Leap 15.6, a false positive on every Leap image with it installed).
      Only the no-fix mirror is declined: SUSE writes the bare id into `known_not_affected`
      for "Already fixed"/"Released" too, so a fixed SLE source still mirrors (4,363 of
      4,463 overlaps; the 100 no-fix ones are declined). Nothing is stored from the bucket
      (D1); per package and release, after native-wins, counted on the progress line
- [x] A bare SUSE status id is named by its product_id (D126) — SUSE cuts a bare product's
      purl from the product_id at the wrong hyphen (`libwmf-0_2-7` → `libwmf@0_2-7`,
      `libglib-2_0-0` → `libglib@2_0-0`), so 11,753 document-and-package
      `known_affected`/`known_not_affected` pairs (39,215 entries, 31,494 the package's
      only entry) were keyed under names no rpm
      has: a silent false negative. The bucket decides — status and no-fix remediation ids
      take the product_id, `recommended` builds keep the purl split — measured
      exception-free both ways; `BareNamedByProductID` on the progress line
- [x] The artifact record lives in the database it names (D127) — `db update` writes
      reference, digest and pull time into the verified temp database's `Meta` before the
      one install rename, so a scan can never pair one pull's database with another's
      record (the sidecar's second rename could, and an interrupted pull left it so); the
      sidecar is read by nothing and removed; `SetArtifactAt` is one bounded read-modify-write;
      `db push` strips the record from the published layer and `db status` prints it
- [x] A native Leap no-fix entry takes its SLE twin's fix (D128) — the D108 union sub-case,
      narrowly: a bare `known_affected` on Leap beside a `recommended` fixed@V on the paired
      SLE release carries SLE's fixed range as `CrossMappedFrom` instead of "affected at every
      version" (Leap 16.1's glibc, whose repo ships the fixed build, was reported affected
      with no fix); 659 cases on 15.6, 25 on 16.1, 10 on 16.0, none below 15.3; both-no-fix
      and native-with-own-fix stay native
- [x] The delta runs first and the archive walk skips what it fetched (D129) — both CSAF
      providers; a document corrected to nothing affected now leaves no record, where
      last-write-wins on top of the archive had kept the stale one for a day (SUSE) or two
      (Red Hat); a listed-but-404 document keeps its archive copy; `ArchiveSuperseded` on
      the progress line
- [x] A hardlink resolves to the inode of the layer that made it (D130) — its target is
      looked up in that layer and below, never above, and later whiteouts do not apply; a
      symlink keeps newest-first. A package database hardlinked from a scratch path a later
      layer rewrote had come back as the rewritten one. Per-query resolution also answers
      every requester of one target, where the old pass kept only the last
- [x] A SUSE recommended build with no purl version is split from its product_id (D131) —
      16,736 kernel-coco/qemu/ovmf builds on SLES:15.SP6 whose purl was the whole NEVR
      with an empty version sat unfixed under names no rpm has; now fixed under the rpm
      name, with the split build's range never crossing to Leap (its release numbering
      is the module's, not the codestream's). Verified convert → store → matcher
- [x] An npm alias is cataloged under its registry identity (D132) — the v3 entry's own
      `name` (and npm 6's `npm:<name>@<version>` spelling) names the package; the install
      path is kept as `Location.Install`. `utility-alias: npm:lodash@4.17.20` had been
      cataloged as `utility-alias`, Evaluated and clean
- [x] Lineage and module-build skips apply only where their convention holds (D133) —
      Ubuntu's `+fips`/`+esm` on Ubuntu keys, `module+el` where the comparer is RPM; a Go
      `1.0.0+fips1` was skipped as a coverage limit and passed `--fail-on-incomplete=target`
- [x] The source identity's lookup compares the source version even when the binary shares
      its name (D134) — `lookupName != p.Name` had sent util-linux itself down the binary
      branch, and its epoch sorted it above a fix the source was still short of
- [x] The archive is downloaded before the delta is consulted (D135) — both CSAF providers;
      SUSE's cutoff and `DataAsOf` come from the GET that delivered the bytes (no HEAD); an
      archive copy newer than the delta's by `current_release_date` is kept and counted; a
      download resumed onto a regenerated archive restarts from byte 0
- [x] A rating the source withdraws is removed (D136) — NVD's `metrics={}` for a returned CVE
      withdraws its seeded rating (only NVD's key); `Provenance.Withdrawn` is this build's
      count and `db push` tolerates a drop of exactly that many, never to zero. Ratings
      withdrawn before D136 need one `NVD_SINCE_DAYS=120` build (deferred-decisions)
- [x] `--fail-on-epss=NaN` is refused at parse time (2026-10-22 review #6) — it had passed
      the range check and silently disabled the gate; exit 2 before any scan
- [x] The published artifact is signed and verified on pull (D137) — cosign key-based
      signing by digest after every `db push` (`sha256-<digest>.sig`, self-checked in the
      workflow; `db-sign.yml` signs a hand push), stdlib ECDSA-P256 verification against keys
      embedded in the binary before anything is written; unsigned → refused with the tag to
      copy, `--allow-unsigned` installs and records `Unverified`, a wrong signature is
      refused regardless, `db build --seed` has no opt-out; release checksums signed and the
      installer verifies them with `openssl` (`install.sh`, pinned by commit in the README)
- [x] A failing ops workflow keeps one pinned issue open until it recovers, and the nightly
      publishes `status.json` (last run, last success, the live tag's digest, dates and
      signature) to the `status` branch (D138)
- [x] Every scan warns on stderr when its database was built more than seven days ago (D139) —
      measured from `BuiltAt`, so a dead upstream feed does not warn forever; exit code and
      stdout unchanged. Under `--fail-on-eol`, also when the end-of-life data itself was
      generated over seven days ago (a ratings-only build carries its seed's), 2026-11-02
- [x] `db update` and `db build --seed` retry a layer download cut mid-stream, three attempts
      (D140); an artifact's own defect is not retried
- [x] Every image scan discloses that application packages inside the image were not checked
      (D141) — a `note:` on stderr and an `assay/inventory-scope` note-level result and
      notification in SARIF; the D70 gap itself stays open (deferred-decisions)
- [x] Ubuntu FIPS builds spelled `.fips.N` or `<digit>fipsN` (16.04–20.04 userspace, a few
      22.04 builds) are lineage builds and are skipped, not judged against mainline (D142,
      audit A1) — measured over the full Ubuntu OSV dump: +4,658 FIPS occurrences, 0 mainline
      or Pro
- [x] A binary rpm in an SPDX SBOM takes its source rpm from a `GENERATES` / `GENERATED_FROM`
      relationship when its purl carries no `upstream` and shares the source's release or RHEL
      dist tag (D143, audit A3) — Red Hat's own rhel-9.6.z SBOM: keyed rpm candidates with a
      source 605 → 33,146 of 33,898
- [x] Oracle Linux: a non-kernel package two ELSAs fix for one CVE is held to its own train's
      lowest fix instead of being dropped (D144, audit A2) — live archive: 9,090 groups
      windowed, records 9,893 → 10,518; the kernel family keeps D74's drop; a KVM-stack fix
      opens at its own epoch line, read from issue dates and repositories (revised
      2026-12-24)
- [x] The differential's floors hold az2023 and wolfi and read the incompleteness counters
      (D145, audit A8/A17) — their zero `minAgree` / `minFindings` re-seeded at 85% of the
      2026-10-26 capture, cut where a floor tracks grype's or trivy's own feed so every
      nightly capture since 10-13 holds (wolfi `minAgree 9`, trivy informational);
      `maxIncompleteChecks` / `maxTargetIncomplete` per target, omitted = 0, judged by the
      nightly gate too
- [x] The differential bounds assay-only tuples that carry a fix (D146, audit gap 5) —
      `maxAssayOnlyFixed` per target at max(2x, x+25), a ceiling the weekly run judges;
      no-fix states left out (Red Hat's 4,884 on ubi8n18); chosen over an all-tuple
      count and an allowlist by replaying twelve captures (0 false alarms)
- [x] `db status --output json`, and `db` refuses arguments it does not take (D147) —
      one document with its own `schemaVersion`, the table's derived-count rules, held
      byte for byte; `db status`, `db ref` and `db build --seed` refuse extras with exit 2
- [x] A Windows installer, verified the way install.sh is (D148) — `install.ps1` for
      PowerShell 5.1 and 7, the checksums signature checked with .NET against the embedded
      keys; its harness runs every attack case under both editions on windows-latest
- [x] A signature that could not be read is not a signature that failed (D150, 2026-10-27
      review) — a payload blob 403/404/503 keeps dbstatus's previous description and is not
      "does not verify" in `db update`; other layers are still tried
- [x] install.sh feeds the signature to base64 on stdin (D151) — Apple's base64 takes no
      positional file; the shell harness now runs on a real Mac in CI
- [x] An SPDX source relationship keeps the source's EVR (D152, revises D143) — npm from
      nodejs is judged on nodejs's version, not its own; Red Hat's real CVE-2023-23920 no
      longer flags the fixed npm
- [x] An LTSS fix replaces a mainline no-fix instead of being shadowed by it (D149, revises
      D91, audit A5) — every SP with an LTSS track (12 SP5 4,895, 15 SP6 2,469 …): 14,731 SLE
      entries on the live archive now carry the LTSS fix, as vunnel's CSAF parser does; Leap
      keys are unchanged (`leapView`)
- [x] An image's rpm source lookup compares the SRPM's EVR, with the main package's epoch
      (D153, audit A4) — else the most common epoch among siblings at the SRPM version, else
      the same-name package of another build, else the binary's; no epoch on Azure Linux and
      Photon keys; ubi9/perl-532 −342 and ubi8/nodejs-18 −46 false positives, none added;
      since QA 2026-11-02 the same pass runs over an SBOM's rpm packages (`decodeSBOM`), so
      mod_ssl beside httpd is found through httpd on both readers
- [x] At the same version a close sorts before an open, and a window that opens and closes
      at one version is judged on its own (D154, audit A7) — a range listing a later window
      first no longer shuts it at the version the earlier one closes; 2,892 judgments over
      every tied range in the published database unchanged
- [x] A CVSS v2-only rating is banded from the v2 base score, as a fallback only (D156,
      audit A14) — NVD's v2 table, never above v3/v4/vendor words in one record; 72,405 NVD
      ratings stop being unknown; all 311 distinct vectors agree with NVD's published scores;
      JSON `ratings[].cvssV2` (schema 15) and `(CVSS v2)` in --explain
- [x] SARIF says what the cataloger could not read (D158, audit A16) — one
      `assay/not-evaluated` result per nonzero counter (no version, no purl: warning;
      unsupported ecosystem: note), where code scanning had shown a clean scan
- [x] A bare SUSE id with no leaf is named by its product_id (D159, revises D126, audit B2)
      — 3,478 ids and 142 whole documents had been dropped in a 688-document live sample;
      2,876 "affected, no fix" entries added, no fixed version changed
- [x] An image scan reads application packages at two fixed locations (D160, revises D70) —
      installed `package.json` under the three global `node_modules` roots and Go binaries
      directly in the seven standard bin directories, in one extra layer pass; `applicationPackages`
      `partial` + `applicationScope[]` (schema 18); `npm`/`go-module` inventoried in scandiff. Measured
      2026-11-09 on all 26 targets: nothing outside those locations.
- [x] Precision and recall against committed ground truth (D161) — `cmd/truthset` scans each
      labelled package through the SBOM path against the pulled artifact and judges it against
      `testdata/groundtruth/labels.json` (147 matcher-class + 6 data-class labels, nine families
      since the same-day expansion),
      Wilson 95% intervals per family, exit 0/1/2; runs weekly after the differential. First run
      2026-11-09: 78/78 once one label was corrected from SUSE's own statement (CVE-2026-34182,
      "In progress" beside the released build)
- [x] A probed location names the OS package that owns its file (D162) —
      `locations[].ownedBy` `{name, version}` from rpm's BASENAMES/DIRNAMES/DIRINDEXES (all three
      backends), apk's `F:`/`R:` lines, dpkg's `info/*.list` and pacman's `files`, the last two in
      the probes' own layer pass; exact-file ownership; schema 19 (additive). dpkg's
      `diversions` apply (QA 2026-12-03 I5): a locally diverted path is owned by no package, a
      path diverted by a package by that package alone, the diverted-to path by the package whose
      list names the original; an unreadable diversions file leaves every dpkg list owning nothing.
      Since 2026-12-24 an apk or rpm record that states a digest of the file owns it only while
      the file's content is that one (D162 revised)
- [x] An npm package installed through a link is read at its logical path (D160 revised) — a
      linked `package.json` or package directory, one `package.json` each, its target not walked;
      an unresolved candidate is unread and npm `partial`; schema 22; QA 2026-11-10
- [x] A CycloneDX distro package is keyed by the OS declared in its own branch (D166, revises
      D83) — siblings, else the nearest unambiguous OS above, none when two differ side by side;
      the purl qualifier as the fallback; QA 2026-11-10
- [x] Contradictory or ambiguous OS evidence in a CycloneDX SBOM is reported, not resolved (D168,
      extends D166) — `OSConflict` and `AmbiguousOS` are target-cause skips before coverage; an
      uncovered release stays its own listing; a contradicted Ubuntu codename voids
      codename-scoped VEX; v0.18.2 to v0.18.6
- [x] `db update` follows a tag forward only (D169) — an artifact built before the installed
      database is refused with exit 2; `--allow-older` or a digest reference lifts it
- [x] An image's inventory is the database of its own package format (D170) — a second
      package database is reported not read, never merged and never read in its place
- [x] A waiver for one CVE of an errata waives that CVE, not the errata (D171) — the finding
      stays reported with `waived` listing it, until every bundled CVE is waived; schema 23
- [x] A USN, DSA or DLA whose every CVE is reported for the package is named on those findings
      (D172) — `findings[].notices`, schema 24
- [x] The database's content can be verified whole (D173) — `assay db verify`, `scan --verify-db`
- [x] An Amazon Linux 2 build is judged by the repository that publishes its version line (D174)
- [x] A RHEL build is judged by its own minor's fix (D175) — and by a support channel's second fix
      of that minor
- [x] A Hummingbird fix stated without an epoch is read at the installed build's (D176)
- [x] A ceiling on a total finding count is information in the weekly differential too (D177)
- [x] An Alpine result states that its scope is Alpine's recorded fixes (D179, step 1) — a stderr
      `note:`, JSON `assessmentScope[]` (schema 28), SARIF `assay/assessment-scope`, a `scope:` line
      in `--explain`; no counter and no exit code changes
- [ ] Alpine tracker candidates (D179, step 2) — wait for redistributable data and never gate by
      default
- [x] An image scan reads npm and Python packages wherever they are (D180, stage 1) — any
      `node_modules/<pkg>/package.json`, a `package.json` outside `node_modules` with a name and a
      version, and metadata in or beneath any `python3*/site-packages`; hardlinked manifests read,
      symlinks followed only under the three npm roots, OS-owned manifests left to the OS
      inventory; JSON schema 29 (`reach`, `osOwned`, `archives`, `unreadable`); `ghost:5` npm rows
      118 → 527, `apache/airflow:3.4.0` PyPI rows 0 → 53
- [x] Go binaries anywhere inside an image (D180, stage 2) — every executable's build info, read
      from the layer stream without holding the file (`gobinary.ReadStream`), so a binary over
      the per-file limit is read too; OS-owned binaries outside the bin directories left to the OS
      inventory; one built before Go 1.18 outside them is listed unread; kube-state-metrics Go
      rows 0 → 39, grafana 0 → 22, vault 0 → 8
- [x] A Go record limited to a platform is held to that platform (D181) — the Go database's
      per-import `goos`/`goarch` stored and read against the binary's build settings; a match on
      another platform is `notApplicable[]` with its reason, not a finding and not dropped
      (schema 30); unknown platform applies as before; a GHSA twin still reports
- [x] An image with no OS package database is scanned for what it holds (D183) — a Go binary on
      `scratch` or busybox was exit 2 ("no supported package database"); now scanned with
      `osPackages: none`, refused only when nothing at all was read; a known distribution without
      its database is `not-read` and listed unread
- [x] A USN is the notice for the scanned release alone (D172 revised 2026-12-11) — the
      per-release CVE list Canonical states (`cves_map`), plus CVEs the tracker still calls
      affected; a jammy row no longer carries or is rated by another release's CVEs, and folds
- [x] A Chainguard or Wolfi record is held to its architecture (D184) — purl `arch` into
      `Affected.Arches`; `amd64`/`arm64` read as `x86_64`/`aarch64`; the subpackage flag is not
      honoured as written (it would drop 100,161 pairs); a record that states a fix and has
      no counterpart for the other architecture is read for both (revised 2026-12-24)
- [x] A package is not judged under a distribution that uses another package format (D198) —
      a deb under an Alpine declaration had been keyed to Alpine and counted evaluated; it is
      reported not evaluated, and the strict gates exit 2
- [x] The architecture gate reads CPU words under one ecosystem key (D195) — `arch=all` on an
      unrelated SBOM component had named the system and silently dropped every scoped record
- [x] `--list-all-pkgs` (D194) — the JSON report lists every package the scan cataloged;
      opt-in, JSON only, schema 38
- [x] The image scan reads Maven packages inside Java archives (D193) — forward from the
      layer stream by `pom.properties`, nested archives included, never held; an archive with
      no identity counted not evaluated, one unreadable listed unread; schema 37; the plain
      `pom.properties` of an application unpacked in the image is read too (revised
      2026-12-24, schema 44)
- [x] A rating says whose score it shows (D192) — a record's own severity labels kept
      (`Severity.Source`), `vendorWord` where a word set the band, "scorer not recorded" on an
      unattributed NVD rating; no band moves; schema 36
- [x] An image scan names the language runtimes no OS package installed (D191) — Node.js,
      PHP and Python executables by name, with the version the file states; listed, compared
      with no advisory; schema 35
- [x] Alpine's secdb is read for the fixes OSV's Alpine feed lacks (D190) — only triples
      the archive has no record for, under `ALPINE-SECDB-` ids; 631 pairs added on the day
      measured
- [x] Red Hat's and SUSE's severity word is that vendor's rating beside its vector (D189) —
      stored whether or not a vector exists, SUSE's read for the first time; 19 findings rise
      on the audited images, none falls
- [x] A CVE Debian's tracker calls undetermined keeps that state (D188) — read from the
      tracker at `db build`, a fifth `fixState`, reported and passed over by `--fail-on`;
      408 ranges on Debian 12 to 14; schema 34; other sources share the state since 2026-12-28,
      below
- [x] The image scan reads installed gems, Composer packages and NuGet packages (D187) — from
      each ecosystem's own record of installation (a generated gemspec,
      `composer/installed.json`, a `deps.json`), OS-owned records left to the OS inventory;
      crates.io named as not read; schema 33
- [x] A registry layer is downloaded once per scan (D186) — held compressed in an unnamed
      temporary file between the five or six passes, 2 GiB at most, streamed as before when it
      cannot be; 68.7 s to 14.3 s on a 14-layer image, report identical
- [x] A finding advises the fix that clears every grouped record (D185) — `advisedFix`, schema
      32; only ever raises a fix the finding already names
- [x] A program whose own module has no version is counted and named (D183) — an unowned Go
      binary's `(devel)` main module is one `targetIncomplete` and is listed under `unversioned`
      (schema 31); an OS package's binary is unchanged
- [ ] Reading a Go main module's version from linker flags (D183, deferred) — Trivy does;
      measured 2026-12-11 and not built: it reaches 16 of 43 `(devel)` binaries, and the
      product version it reads is not always the module's (`docs/deferred-decisions.md`)
- [x] A provider's document is held to the release its URL was configured for (D199) — Photon,
      Amazon Linux and Azure Linux refuse a file one of whose records names another release;
      a record that names no release is counted
- [x] An advised fix is one the range test clears against every record of the vulnerability
      (D197) — `fixUnverified` where none is, schema 40; a USN's rows merge in any order; SARIF
      does not call an undetermined finding affected
- [x] Each Java archive the scan could not identify is named with its reason (D196) —
      `unidentifiedArchives[]`, schema 39; the strict gate still exits 2 on one
- [x] A Java archive in a directory or jar scan is read once (D196 revised 2026-12-14) —
      packages, counts, the unidentified list and the recorded hash come from one open file; a
      jar that changes while read is unread, exit 2, where its list and count had disagreed
- [x] A manifest no tool writes is not read as an empty one, and an entry that names nothing
      is counted (D200) — deps.json, Composer, six directory lockfiles and versionless OS
      records had each scanned clean; `poetry.lock`'s `package = []` reads as empty; NuGet's
      version 3 lockfile is unread, not read
- [x] The renderers state what the JSON states (D201) — `--explain` gives the fix state, the
      EOL line, each location (none for an SBOM placeholder) and the package's architecture;
      the table counts repeated rows, findings that differ only in what it does not print; a suppressed SARIF result says it is suppressed; `unidentifiedArchives[].entryPath`,
      schema 41
- [x] A file named as a Java archive is read by its first bytes, and a hardlink under an npm
      root by what it is (D193 revised 2026-12-14) — mode 0755 in a bin directory and a
      hardlink under `node_modules` had each made findings disappear with exit 0
- [x] A malformed or lost Alpine secdb file does not pass silently (D190 revised 2026-12-14) —
      `db build` refuses a null, empty or nameless entry and a repeated key; `db push` refuses a
      candidate that lost a file the published build read, or more than 5% of the packages it
      named, or of EPSS or KEV
- [x] An rpm's source epoch is resolved inside its own system, and two systems' listings stay
      two (D195 revised 2026-12-15) — two Rocky 8 systems had read 36 or 1 findings by listing
      order, 24 now; a source stated at two epochs is not chosen by order; a Wolfi zlib 5 to 15
- [x] The purl shown with a format refusal is the purl refused (D198 revised 2026-12-15) — in
      either order of the SPDX package's purls
- [x] A null, blank or padded secdb name, version key or identifier fails the build (D190
      revised 2026-12-15) — one had built green while v3.25's community supplement lost 125 of
      198 rows; none in the 47 live files
- [x] White space around a Photon or Amazon field does not hide its release (D199 revised
      2026-12-15) — trimmed before the release check and the conversion; no live row has any
- [x] Lockfiles and fields no tool writes are not read as clean (D200 revised 2026-12-15) — a
      TOML line that is no assignment, an empty `poetry.lock` without `[metadata]`, null
      categories and frameworks, NuGet version 3, unplaced deps.json targets, and blank or
      padded names and versions, each by its format's rule
- [x] Of two rpm databases in an image, the one that holds a package is read (D170 revised
      2026-12-16) — Docker Hub's `oraclelinux:9` had exited 2 on an empty second database
- [x] An rpm database that was not read is reported not read when it holds packages or does
      not read (D170 revised again 2026-12-16) — a second one of 186 packages had gone unsaid
- [x] A lookup decodes the affected entries of its own key (D67 revised 2026-12-16) — one
      Ubuntu kernel package had cost a scan 4.5 GiB; 0.37 GiB now, the report unchanged
- [x] A secdb file that keeps its packages and loses their CVE fixes is refused at push (D190
      revised 2026-12-16) — the packages that name a CVE fix are recorded per file (10,293 of
      10,451) and held to 5%; a package that keeps one fix and loses others was not seen until
      the 2026-12-28 revision, below
- [x] A package location names its nesting levels (D201 revised 2026-12-15) —
      `locations[].entryPath`, schema 42; the matcher's key, SARIF `logicalLocations` and
      `--explain` tell `a.jar!b.jar` from `b.jar` inside `a.jar`
- [x] A package whose own qualifier names another distribution is not judged under the declared
      one (D202) — a Wolfi zlib under an Alpine declaration had 0 findings and exit 0; now not
      evaluated, except for the measured pairs (Rocky and AlmaLinux under RHEL, Chainguard/Wolfi,
      Alpaquita/BellSoft, SLES/Leap; Oracle Linux under RHEL left out, 10.5% lost on a real
      image); no real-tool SBOM of 127 changed
- [x] A lockfile is judged by what it means (D200 revised 2026-12-28) — `poetry.lock`,
      `uv.lock` and `Cargo.lock` parsed as TOML in full, in-tree; names an ecosystem cannot
      hold, unplaceable sources and lost npm requirements counted; an escaped Django name has
      its 49 findings again
- [x] The fields that name an OS package's source are weighed together (D83, D153 and D166
      revised 2026-12-28) — a contradiction is not evaluated, in any order; a package that is
      not judged lends no epoch; 87 real SBOMs unchanged
- [x] What cannot be read of a VEX statement never helps a waiver (D104 and D121 revised
      2026-12-28) — every stated hash held, a written variant kept, pinned images read in
      every spelling, and the newest of a document's revisions chosen from all of them
- [x] A waiver naming one of two advisories in a finding waives that one (D171 revised
      2026-12-28) — schema 45; an ignore rule with an empty condition is refused (D102)
- [x] `--provenance` replaces no file of the scanned project (D120 revised 2026-12-28)
- [x] Every command that asks a registry shares one credential chain, and an error prints no
      signed address, helper output or typed login (D118 revised 2026-12-28)
- [x] A `pom.properties` has a limit of its own (D193 revised 2026-12-28) — 1 MiB for one and
      64 MiB a scan; past it, counted and named with the limit
- [x] Two rpm databases are one only when their logs are equal too (D170 revised 2026-12-28)
- [x] Koji and the Arch Linux Archive settle the epochs Bodhi and the tracker leave out (D75
      and D97 revised 2026-12-28) — asked at `db build` alone; a source that does not answer
      never fails it
- [x] A build its distribution's data does not place is `undetermined` (D188, D96 and D144
      revised 2026-12-28) — Photon sub-release builds, unnamed Oracle epochs, and Red Hat's
      `under_investigation`
- [x] A Pro-only Ubuntu fix with no ESM marker reports the builds Canonical lists, and the
      table folds the rows with no fix (D53 revised 2026-12-28)
- [x] A record withdrawn for one architecture is remembered as evidence, not as an advisory
      (D184 revised 2026-12-28)
- [x] A secdb supplement that lost rows is refused at push (D190 revised 2026-12-28) — over 5%
      of a release's rows, two packages or more; a file whose versions stopped reading fails
      the build
- [x] Held data is counted after the carry and has an alert of its own (D110 revised
      2026-12-28) — `published.held`, and an issue that stays open until nothing is held
- [ ] The matcher reads one entry of a record, the first lookup name's (D188) — an
      undetermined entry under a subpackage's own name would hide its source's, so the Red Hat
      provider leaves such a name out; reading on after an undetermined hit would let it back
      in

- [ ] Java archives with no `pom.properties` (D193) — decide whether to name one from its
      manifest, file name or hash, as the peers do; measured against Maven Central, Trivy was
      right on 47 of 50 and Grype on 24; counted not evaluated until then
- [x] An image-scoped VEX statement names exactly the image it names (D121, QA 2026-12-02/03) —
      an image product's `arch`/`os`/`platform` qualifiers are held to the platform the scan
      selected, so an index digest no longer waives every platform it lists; a digest in either
      `@id` or `identifiers.purl` decides, so a tag beside it does not carry the waiver to the
      next image pushed there; `pkg://oci/…` reads as `pkg:oci/…`; a purl repeating a
      qualifier key is refused; `docker://alpine` is `docker.io/library/alpine`; the ignore
      file must be a single YAML document
- [x] A package listed in both `components` and the subject keeps its stated source version (D165)
      — whichever listing comes first; two stated versions or source names that contradict are judged
      on neither, as one target-cause skip naming both (exit 2 under the strict gate); QA 2026-11-10
- [x] The differential floors each probed ecosystem's application packages (D167) —
      `minApplicationPackages` on `coverage[].packages`, a regression floor in both modes; QA 2026-11-10
- [x] A finding's JSON carries the record's related ids (D164) — `advisory.related`, schema 20;
      the CVE an ALAS / Bodhi / OVAL finding fixes; truthset joins through it and the ratings
- [x] A finding on a released build the advisory still calls affected names that build (D163) —
      the evidence reason reads "is at or above the released fix X; the advisory also lists the
      package as affected at every version, with no fix recorded for that" when an open range holds a version that has
      cleared a fixed one; verdict, fixed and fix state unchanged, no schema change
- [x] QA 2026-10-30 fixes:
      - a line over 64 KiB no longer truncates a lockfile;
      - an opens-first range keeps its single-version windows (revises D154);
      - an HTTP/2 stream reset mid-pull is retried (revises D140);
      - VEX naming an outer index applies (revises D121);
      - go.mod's patch-level `go` directive sets the minimum for source installations and
        release builds. Each release binary is scanned by govulncheck before publishing.
- [x] A gem's platform is not part of its version (D155, audit A6) — Gemfile.lock by bundler's
      grammar, SBOM purls when Gem::Platform names an os or the purl's qualifier says so; the
      purl keeps the platform for VEX; rails/rails's Gemfile.lock: 130 incomplete checks → 0,
      26 findings on x86_64 builds no longer missed, 2 false positives gone
- [x] An empty Ubuntu tracker fails the build and a release losing its fix states fails the
      publish (D157, revises D85, audit A15) — zero tuples stop `db build` before the archive is
      fetched and zero stamps after it; `db push` refuses any Ubuntu key under 80% of its
      published fix states, counted from the database so a D110 carry passes
- [x] MinimOS and Echo (D92) — the D88 template held (CVE via upstream, no join
      changes); Echo brought a deb comparer, two custom suffixes and a "1" not-affected
      sentinel that is not safe by accident; reg.mini.dev/nginx scans 15/15
- [x] The differential runs itself (D93) — weekly, 13 digest-pinned targets then, 30
      today, against the published artifact, judged by committed floors (the tool now
      lives at `cmd/scandiff`, D105; stdlib-only); reading the ratings column revived two
      dead agreements (alma 0→106, oracle 0→37)
- [x] Severity colors (D107) — the table colors severity by band when stdout is a real
      terminal (NO_COLOR honoured; Windows VT enabled via x/sys or colors stay off);
      pipes stay byte-identical, colored post-tabwriter-Flush so alignment survives
- [x] Azure Linux off the dead feed (D106) — a dedicated provider parses Microsoft's
      daily OVAL (the D74 shape) after the audit traced 140 missing findings to
      Microsoft's stalled OSV export being served frozen by OSV.dev; all 140 recovered,
      verified live; both upstreams notified (AzureLinuxVulnerabilityData#4, osv.dev#5935)
- [x] trivy joins the differential (D105) — `cmd/grypediff` renamed `cmd/scandiff`,
      workflow `scanner-diff.yml`; 16 of the 23 targets carry an optional `trivy` floors
      block (the other 7 are distros trivy does not support), seeded
      measure-then-commit via an informational mode that prints paste-ready floors
- [x] Azure Linux and CBL-Mariner (D94) — one OSV family, two os-release IDs, the
      existing rpm comparer; scancmd's family map had carried both IDs untested since
      D43; two aged digest-pinned images joined the weekly differential (agree 132/106)
- [x] Alpaquita and BellSoft Hardened Containers (D95) — one fetch covers both families,
      and the apk `p:` provides bridge reaches the Liberica JDK names no installed
      package carries (10.74% of the corpus); a third apk db path (`var/lib`) en route
- [x] Photon OS (D96) — a new flat-JSON provider with the D90 collision avoided by
      construction (one advisory per CVE across three majors), Fixed-wins and BDSA-drop
      policies measured and counted; first differential at perfect parity (22/22, 7/7); a
      key with more than one fix opens each where its own build line starts (revised
      2026-12-24)
- [x] Arch Linux (D97) — a release-less `Arch:rolling` key, a new pacman cataloger with
      `%BASE%` as the D8 source, and a `Pacman{}` comparer that a test forbids from ever
      being aliased onto rpm (the tensorflow `2.4.0rc4` false negative, measured); a tracker
      fix without its epoch takes the one an earlier group states (revised 2026-12-24)
- [x] Hummingbird (D98) — Red Hat's hardened line, extracted from the CSAF feed assay
      already fetches: CPE-scoped, purl-read (stream labels fan out), bare rolling key;
      day-one differential traced every grype-only tuple to grype's own stale snapshot.
      Revised QA 2026-11-02: the purl's `epoch=` qualifier reaches the fixed version
      (nginx epoch 2, tomcat epoch 1 had been judged clean), in both CSAF readers
- [x] Bitnami (D99) — an app layer riding on someone else's distro: purl-type routing,
      a revision-stripping SemVer wrapper, and a marker cataloger that reuses the D84
      SPDX reader; day-one differential 497/497 with agree 485, dual inventory proven; the
      Java components' two trailing numbers and Java 8's two numberings are read since the
      revision of 2026-12-24
- [x] AL2023 NVIDIA and livepatch advisories (D100) — two fixed repos on the chain the
      provider already parses (the deferral's DNF-module premise was wrong); +592
      advisories, +58 net-new CVEs fully disjoint from every other feed
- [x] CleanStart (D101) — the first distro with no /etc/os-release: identity comes from
      the `clnstrt-baselayout` marker package in the apk db (exact name, os-release still
      wins when present), bare rolling key; the differential is a reverse check on grype's
      CPE fallback
- [x] Ignore rules (D102) — waive a finding via `.assay.yaml`, matched on
      vulnerability/package/ecosystem with a mandatory reason and optional expiry; waived
      findings are counted, shown, and SARIF-marked suppressed, never silently dropped
- [x] OpenVEX input (D104) — repeatable `--vex <path>` applies a producer's
      not_affected/fixed statements through the same suppression pipeline (Source-labelled,
      schema 10); reasonless not_affected skipped with a warning, latest statement wins,
      go-vex's whole-image subcomponent short-circuit deliberately not copied
- [x] `requirements.txt` (D38) — the lines that name exactly one version become packages;
      the rest are counted and named. Follows pip-audit, not syft, whose `guessVersion`
      rewrites `*` to `0` and takes the maximum of a `>=` bound. Measured: 23 findings on a
      seven-line file where there were none

**④ Verdicts and output** ✅ — where exit code 1 first becomes reachable.

- [x] `--fail-on` severity gating, plus `--fail-on-unknown` and `--fail-on-incomplete`
- [x] CVSS v3.1 and v4.0 scoring, checked against every vector in the live database
- [x] JSON output with a schema version and a golden-file test
- [x] Explain mode — show the matching evidence for a single finding
- [x] Per-source ratings — a finding keeps every database's assessment, the gate takes the
      highest (D25)
- [x] NVD as a second rating source, joined on the CVE (D27)
- [x] SARIF output (D55) — `--output sarif`. What the scan could not evaluate is emitted
      as results AND as tool notifications, because GitHub code scanning ignores the spec's
      own `invocations[]` channel and a partial scan must not read as a complete one.
      Note-level where assay could make no claim (the matcher's own skips, an unsupported
      ecosystem); warning-level where the target can fix it (a component with no version or
      purl, D158; a manifest that could not be read, D109)

**⑦ NVD severity** ✅ — what NIST scores a CVE, attached to findings assay already matched
through OSV.

Measured 2026-08-03: of 8,029 advisories carrying no scorable vector, a 60-CVE sample found
NVD scoring 93% and rating **48% high or critical**. The join is the CVE, never the CPE: NVD
keys match data on `vendor:product`, which no purl derives, and a learned dictionary works for
Alpine 85% but Go 11% — where Go is 4,125 of the 8,029. 1,008 unrated advisories carry no CVE
at all and stay unknown under any design (D27).

Verified against the live feed. Scanning assay's own binary, before and after:

| | before | after |
|---|---|---|
| unknown severity | 3 of 3 | **1 of 3** |
| `--fail-on high` | 0 | **1** |

```
stdlib                          high     GO-2026-4970 unknown + NVD CVE-2026-39822 high (7.8)
stdlib                          medium   GO-2026-5856 unknown + NVD CVE-2026-42505 medium (5.3)
github.com/klauspost/compress   unknown  GO-2026-5841 - no CVE, so no join reaches it
```

The third row is the 1,008 in miniature: no CVE, so nothing joins, and it stays `unknown`
rather than being guessed at. NVD sets the band; the advisory, the matched range and the fixed
version still come from the record assay compared against.

- [x] NVD provider — bulk sync via the 2.0 API, no API key required
- [x] Ratings joined on CVE, verdicts take the highest band (D25's mechanism)
- [x] Opt-in (`NVD_ENABLE`) with a bounded window (`NVD_SINCE_DAYS`), and `db status` prints
      what that window covered

Opt-in because a full pass takes about seven hours — measured, not estimated: NVD generates
each 2,000-record page in 114–136 seconds, and neither compression nor a smaller page changes
the total. Leaving it on by default would also have made a routine NIST outage fatal to
building any database at all.

`NVD_SINCE_DAYS` bounds **one build**, and is not by itself a daily delta: `assay db build`
rebuilds from empty unless it is seeded, so an unseeded bounded run's window is that
database's entire NVD coverage. `db status` prints it in a `COVERED` column rather than
letting a partial database look complete. A real delta needs the builder to layer onto an
existing database instead of starting from empty — that is `db build --seed <ref>`, shipped
in slice ⑧ below.

**⑧ A published database** ✅ — a builder runs the slow sync; everyone else downloads the
result. This was a deferred decision whose revisit trigger — "CI rebuild time
becomes the bottleneck" — the measurement above fired. grype and trivy both work this way.

- [x] Build the database centrally, publish it as an OCI artifact (`assay db push`, D28)
- [x] `assay db update` pulls the published artifact instead of rebuilding
- [x] Daily deltas layered on the previous artifact (`assay db build --seed <ref>`), so the
      scheduled publish fits GitHub Actions' six-hour job cap against the seven-hour full
      NVD pass above; the seed carries its ratings forward but rebuilds every advisory from
      source, so an advisory upstream withdraws still gets removed

Since D110, "rebuilds every advisory from source" has one carve-out: a release key a provider
declared in the seed but emitted nothing for this run is copied from the seed whole-key, and,
for a release past its D87 `EOLFrom` whose key gained no record this run (the feed has gone
quiet, whatever later support phase the catalog lists), an entry the seed held under that key
which this run re-emitted without it is restored entry-level. A live key's entries are never restored — that
would undo a legitimate upstream correction, not recover a loss. Every restored finding is
disclosed as frozen (table, JSON, SARIF, `--explain`), and `db status` lists the frozen keys
alongside the window `NVD_SINCE_DAYS` covered.

**⑤ KISA enrichment** ✅ — Korean title, description and remediation joined onto matched
findings by CVE.

The first investigation called this dead. It had measured the wrong board — KNVD's own
disclosures (173 records, Korean domestic software) rather than its **security notices**,
which are the ones telling Korean organisations to patch CVEs in software they run.

Measured against a collected corpus of 2,039 notices carrying **17,003 distinct CVEs**:
**413 of them (2.4%)** are advisories assay already holds — 279 reachable in Alpine, 56 in
Go, 56 in npm, 37 in PyPI. KISA's corpus is dominated by desktop and enterprise software
assay does not scan (MS, Adobe, Cisco); what overlaps is the server-side long tail — OpenSSL,
Apache, Exim, Mozilla. Against ~4,405 Alpine advisories that is about one finding in sixteen
gaining a Korean title and remediation.

Two things had been recorded as still open — TLS verification, and parsing the affected/fixed
tables out of HTML without taking a dependency. Measured 2026-08-05, against the live service
rather than against documentation about it, neither was real: `knvd.krcert.or.kr` verifies
strictly (`Verify return code: 0 (ok)`, a DigiCert-issued certificate), and the list response
already carries `content_text` alongside its HTML, plain, needing no parser at all. The
reference crawler parses HTML tables only to build affected/fixed *version rules*, which D3
already rules out for enrichment.

What was actually left was the licensing, and that is what D29 decides: KISA's site is
all-rights-reserved with no 공공누리 mark, which restricts redistributing a built database,
not scanning with one. So `KISA_ENABLE=1` on `db build` fetches and stores KISA's Korean
prose locally, and `db push` strips it before publishing — `db update` therefore never
delivers it, and anyone who wants it runs their own `db build`. Reversing that, if the
licence question resolves, is deleting the strip. Full findings, including how KISA's own
count endpoint turned out not to work and how it reports its own outages, are in the roadmap.

- [x] KNVD provider and CVE-keyed enrichment join

**The first full-corpus build, 2026-08-05.** Slices ⑦, ⑧ and ⑤ ran together for the first
time with no windows bounded: **6h31m**, 32,272 advisories, NVD's whole feed at **354,067**
rated CVEs, KISA at **18,523** enrichment records over 2,971 notices, published as
`ghcr.io/kun9497/assay-db:v7`. The published layer was then pulled back and read as bytes:
the local build holds **1,719,126** Hangul sequences, the published artifact **zero** — D29
checked against the file users download, not only in a test.

**⑪ Debian packages** ✅ — `debian:12` scans end to end, the way Alpine does.

The question that decided it was whether Debian has Red Hat's backport problem, and the
measurement says no: Debian *encodes* the backport in the version (`7.74.0-1.3+deb11u10`),
and 169,282 (CVE, source, release) triples joined against Debian's own security tracker
disagree zero times.

- [x] A dpkg version comparer, checked against the real `dpkg --compare-versions` in CI (D40)
- [x] `/var/lib/dpkg/status`, read as deb822 rather than RFC822, with installed-ness decided
      on the third word of `Status` — syft drops `deinstall ok installed` and trivy drops
      `purge ok installed`, both of them packages whose files are on disk
- [x] The version compared follows the name that reached the advisory (D41) — 13–15% of
      Debian packages carry a source version that differs from the binary one
- [x] Ubuntu (D53) — keyed on the mainline release, `Ubuntu:22.04:LTS` or `Ubuntu:25.10`.
      The Pro, FIPS and Realtime lineages describe the *same release* and are dropped at
      ingestion; a package whose own version carries `+esmN` or `+FipsN` is reported as not
      evaluated rather than judged against mainline data. The measurement reversed what was
      expected here: the error is a silent false NEGATIVE on a FIPS host, not a false
      positive, because Canonical appends `+FipsN` to the same base version and dpkg sorts
      it above. A CVE recorded only for Ubuntu Pro gives the mainline key an entry with no
      fix and the tracker's state (revised 2026-12-24)
- [x] Distroless images keep their database in `var/lib/dpkg/status.d` as a directory (D54).
      `Image.FilesUnder` enumerates it with the same layer rules a named path gets — newest
      layer wins, a whiteout hides lower layers but not its own, an opaque marker replaces the
      directory. A symlink under it is counted rather than followed and joins the incomplete
      count
- [x] **Layer semantics** (stated 2026-11-11, release check of main 5197df4; revised
      2026-11-12 after the independent review of v0.18.0): a layer is read as the OCI
      image-spec's changeset rules say (`layer.md`, "Whiteouts"), one rule for every layer
      whatever media type its descriptor carries. The 2026-11-11 statement had read a layer as
      the untars apply it, on moby's `go-archive` and containerd's `pkg/archive`; the review
      found that those are the runtimes' *naive* paths, that their production paths (moby's
      overlay2 driver, containerd's overlay applier) turn a whiteout into a `mknod` and refuse
      the layer outright when the same tar already wrote the file (`EEXIST`), and that every
      scanner and extractor — syft/stereoscope, grype, trivy's fanal, umoci's directory
      backend, go-containerregistry's `mutate.Extract` — keeps the file, so the untar reading
      made assay the one tool to miss a package the spec says is there. PR #295 had split the
      rule by media type; go-containerregistry's tarball reader reports every `docker-archive:`
      layer as a Docker layer whatever the manifest said, so one image read two verdicts by
      delivery path, and the v0.18.0 release review made it one rule — the wrong one — before
      this revision picked the spec's. Concretely: across layers the newest entry wins and a
      whiteout hides lower layers only; within ONE layer the LAST entry for a name wins, and a
      plain whiteout applies to LOWER layers only — a whiteout AFTER the file it names leaves
      this layer's file standing and hides the lower layers' copies, one BEFORE it is
      overwritten by it (held by `whiteout_format_test.go` on both delivery paths, the
      `layer_walk_p4_test.go` apk and status.d rows and the `npm_links_rc1111_test.go` before/after
      rows; the review's hand-made OCI images `whiteout-before-current` and
      `whiteout-after-current` both read lodash's 4 findings); an opaque marker
      hides lower children and keeps its enclosing directory; a child entry recreates a
      deleted directory without an explicit directory header; a file or link at a name
      replaces what lower layers hold beneath it, and an explicit directory entry replaces a
      lower symlink at the name while an implied one does not; a hardlink keeps the inode of
      the layer that made it (D130). No real builder is known to write a file and its whiteout
      into one layer (BuildKit, docker build, Buildah, kaniko, Jib, apko and ko read for the
      review), so the rule decides hand-made images only. Verified by reading the
      implementations, not by running the images under each runtime. A `..` inside a link
      target applies after the component before it is looked at: a symlink there is followed
      first, a directory the layers show (explicit or implied) is climbed, and a component no
      layer shows leads nowhere, as the kernel's ENOENT does (release check of main b732cac);
      one component at a time, each decided by the newest layer that speaks of it, so a link or
      a file an upper layer put at the second component is seen before the `..` after it applies
      (release check of main 60c512c)

**⑫ RHEL-family inventory** ✅ — `ubi9`, `rocky:9`, `almalinux:9`, `fedora` and
`amazonlinux:2023` are read, and **no verdict follows**. A RHEL image's packages are listed
with their NEVRAs and every one of them is reported as not evaluated, so the scan exits 2.
**Inventory done; matching deliberately not.**

The recorded objection — that Red Hat backports fixes without saying so in the version, so
comparison produces false positives — turned out to be **wrong**, and the correction is in
`docs/deferred-decisions.md`. All 588,150 fixed events in Red Hat's OSV export carry an epoch
and a release, 95.8% carry `.elN`, and against a real `ubi9` image every patched package
reads as fixed. What blocks matching is different: that feed is **errata-only** and cannot
express "affected, will not fix" — 39,372 CVEs exist only in Red Hat's VEX feed, 19,341 of
them from 2023 onwards. Matching on it would report all of them clean.

- [x] A pure-Go SQLite reader for `rpmdb.sqlite`, with overflow chains — no new dependency
      (D44). A scanner only enumerates, so the hash index and the SQL layer are dead weight;
      `modernc.org/sqlite` costs 4 modules and 3.8 MB to buy the one backend cheapest to write
- [x] An RPM header parser, and `SOURCERPM` as D8's source-name indirection
- [x] A non-empty write-ahead log and a damaged page are hard errors, and the guard reads the
      **sibling file** (D45) — rpm always uses WAL mode, so a guard on the header's version
      bytes cannot fire
- [x] Both `/var/lib/rpm` and `/usr/lib/sysimage/rpm` are probed; the first is a symlink on
      RHEL 10, Fedora and CentOS Stream 10, and an RPM distro with no database found is a hard
      error rather than an empty inventory (D43)
- [x] An `rpmvercmp` comparer, checked against the real `rpm` in CI (D46). Written and
      deliberately **not registered**: with no provider, a resolvable comparer would let an
      empty lookup report clean
- [x] A Red Hat advisory provider (D47–D49). CSAF VEX was the only source that can express
      affectedness without a fix, and the 903 CPE-derived ecosystem keys were answered by
      ingesting mainline only — the support channel has no filesystem representation, so
      EUS/AUS/E4S hosts are matched against mainline errata and the scan says so on stderr
- [x] BerkeleyDB (`Packages`) for RHEL 8 and Amazon Linux 2 (D44) — ~300 lines, still no
      dependency, and validated against ubi8's real 11 MB database: 183 packages, all 183
      shared with syft, zero source-name disagreements. Big-endian databases read too, because
      BerkeleyDB writes host order and s390x is a supported platform
- [x] ndb (`Packages.db`) for openSUSE and SLES (D76) — cataloging only, still no SUSE
      advisory source; verified against a real SLES/BCI `Packages.db`: 138 packages, 0
      skipped, source names stripped correctly. Those images now scan to completion and are
      reported not evaluated, rather than exiting 2 before the database can even be opened
- [ ] Replaying a write-ahead log rather than refusing it

**⑬ The Red Hat advisory provider** ✅ — `assay db build` ingests Red Hat's CSAF VEX feed, the
only source that can say a RHEL package is affected and **will not be fixed**. On by default
since D51, and **carried by the published artifact**, so `assay db update` delivers it too:
20.9 MB of download becomes 28.7 MB.

Measured on the real 2026-08-05 archive, streamed end to end in 89 seconds:

```
67,261 documents -> 28,907 advisories, 1,918,779 affected entries
(1,278,384 with no fix available); skipped 431,985 module builds,
3,234,355 non-mainline products, 216,790 container images, 9,430
whole-product entries naming no package, 0 unreadable products,
0 unreadable documents
```

D1 holds without a schema change, which is the result worth stating: CSAF's "affected with no
fix" is an OSV range with an `introduced` event and no `fixed` one. The store already
understood it.

- [x] A streaming CSAF VEX reader — 262 MB compressed, 17.1 GB decompressed, largest single
      document 94 MB, nothing written to disk (D49)
- [x] **No new dependency.** `klauspost/compress/zstd` was already linked, because
      go-containerregistry pulls it for zstd layers. `go mod tidy` moved one line; `go.sum` is
      byte-identical and the module count is unchanged at 52
- [x] The ecosystem key is the mainline major (D47) — 462 CPE shapes exist, and the support
      channel they encode is a subscription attribute with no filesystem representation
- [x] Affected-with-no-fix stored as a range with no `fixed` event (D48)
- [x] Checked against the LIVE feed in CI, asserting shape rather than volume: CVE-2024-6387
      must still yield a fixed `openssh` range, CVE-2005-2541 a fix-less `tar` one
- [x] Matching (D48, D50) — the RPM comparer is registered, RPM packages are keyed on the
      mainline major, and `--fail-on-unfixable` gates on findings nothing can fix
- [x] Why there is no fix (D52) — Red Hat's remediation categories separate "will not be
      fixed" from "not fixed yet", and `--fail-on-unfixable=wont-fix` gates on the first
      alone. Every one of the 1,282,093 unfixable mainline tuples carries a reason, so the
      split applies to all of them rather than to a sample: 59 of 505 on ubi8:8.9, 11 of
      416 on ubi9:9.3
- [x] EUS/AUS/E4S hosts are matched against mainline errata, and the scan says so on stderr

```
PACKAGE             VERSION          ECOSYSTEM  ADVISORY       FIXED IN
audit-libs (audit)  3.1.5-8.el9      Red Hat:9  CVE-2024-0003  3.1.5-99.el9
openssl-libs        1:3.5.5-6.el9_8  Red Hat:9  CVE-2024-0001  1:3.5.5-8.el9_8
vim-minimal         2:8.2.2637-22    Red Hat:9  CVE-2024-0002  won't fix
python3-libs        3.9.21-2.el9     Red Hat:9  CVE-2024-0004  no fix yet
zlib                1.2.11-40.el9    Red Hat:9  CVE-2005-2541  none
none = no source records a version that fixes this; mitigate or remove the package
```

`none` and `-` are different facts and the column keeps them apart: `none` means no source
names a version to upgrade to, `-` means the record that set this finding's severity carries
none while another source does. Telling a reader to remove a package they could upgrade is
worse than saying nothing.

Only `rhel` routes to `Red Hat:N` (D50); Rocky Linux routes to `Rocky Linux:N` (D71),
AlmaLinux to `AlmaLinux:N` (D72), Amazon Linux 2/2023 to `Amazon Linux:2` /
`Amazon Linux:2023` (D73), Oracle Linux 5–10 to `Oracle Linux:<major>` (D74), Fedora's
current releases to `Fedora:<release>` (D75), and SLES 15.x/16.0 plus openSUSE Leap to
`SLES:15.SPn` / `SLES:16.0` / `openSUSE Leap:15.6` (D77), each against its OWN advisory
feed, never against Red Hat's or each other's — openSUSE Tumbleweed is refused by name
rather than routed, since a rolling release has no release axis to key on. `centos` covers
one product that trailed RHEL and another that runs ahead of it — still catalogued and
reported as not evaluated, alongside Amazon Linux 1, AL2022 and any Fedora release past its
13-month EOL, a loud skip, never a clean verdict.

A Rocky verdict is clean-of-what-Rocky-published: its feed is errata-only and measured
thinner than RHSA's (no regreSSHion advisory at all), and module-build fixes are skipped and
counted rather than stream-matched. An AlmaLinux verdict carries the same errata-only caveat,
plus one of its own: 0% of its archive carries a CVSS vector, so every AlmaLinux severity is
the vendor's own word (Critical/Important/Moderate/Low) rather than a score, and its CVE
linkage runs through `related` rather than `aliases` or `upstream` — both stored losslessly
and read correctly (D72), but worth knowing when a verdict is unusually word-shaped compared
to a Rocky one. A Red Hat or SUSE rating is the higher of the vendor's word and its vector
since D189.

An Amazon verdict now reads AL2 core plus its 73 extras topics — docker, ecs, kernel
livepatches and the rest — fetched and matched the same way (D78). What stays disclosed
instead is AL2023's: its NVIDIA (306) and livepatch (286) advisories live outside AL2023
core in a repo layout D78 did not reach, and `db build` prints that gap at build time
rather than leaving it to be discovered on a scan that needed them.

A Fedora verdict inherits two disclosed limits: CVE extraction from Bodhi's update prose
reached 81.7% of updates when measured 2026-08-19 and about 65% of a sample of 600 on
2026-12-24, and an EOL'd release's advisories freeze in place rather than
stopping the scan — `db build` prints both at build time rather than leaving them to be
found later.

On SUSE, `--fail-on-unfixable` works but `=wont-fix` catches only what SUSE classifies —
99.96% of its no-fix entries state no reason (measured), the inverse of Red Hat.

- [ ] A `Red Hat:N` scan of an EUS host still quotes mainline fixed versions. Measured
      2026-08-11: the error is a false POSITIVE in 149,726 of 155,549 differing groups
      (96.3%) — the loud direction — with a 1.3% silent tail. The release suffix cannot
      close it (`.elN_M` means z-stream, and mainline uses it on 92.6% of RHEL 9 entries);
      see `docs/deferred-decisions.md`

**⑨ Versions the comparers cannot read** ✅ — a package whose version will not parse is
reported as skipped rather than clean (D20, D21), so it is loud; it is still a vulnerability
that went un-assessed, which D9 calls a miss. Measured 2026-08-06 over every range bound in
the v7 database: 96 of 29,840 semver bounds, 45 of 31,147 pep440, 61 of 53,819 apk — 0.18%,
across 86 packages. The dominant cause is a version with fewer components than the grammar
demands (`lxd` at `4.0`, `next` at `13.0`), not an exotic one. Live scans hit two the same
day: `alpine:3.14` skipped `libretls 3.3.3p1-r3` and with it CVE-2022-0778.

- [x] An unreadable entry in `affected[].versions` is skipped and counted, not fatal (D30) —
      2,411 of 1,309,665 enumerated entries do not parse, and one was enough to report a
      readable package as unevaluable
- [x] apk: a letter may carry a numeric patch level (D31) — `libretls 3.3.3p1-r3`,
      `sudo 1.7.4p6-r0`. Follows apk-tools 2.x, which every released Alpine ships; 3.x
      rejects these and answers EQUAL for `3.3.3p1-r3` vs `-r2`, calling an unpatched host
      fixed. apk bounds that will not parse: 61 -> 39; enumerated apk versions: -> 0
- [x] semver: a bare short core is padded with zeros (D32) — `lxd` at `4.0`, npm's `next`
      at `13.0`. Verbatim `golang.org/x/mod/semver`'s documented shorthand, which
      govulncheck relies on for these bounds; suffixed forms like `4.0-rc1` stay errors
      because neither reference accepts them. semver bounds that will not parse: 96 -> 40
- [x] Leading-zero cores are normalized away, not refused (D34) — `19.03.0` equals `19.3.0`,
      which is node-semver's loose mode. Acceptance and normalization are one rule:
      `compareNumeric` is length-first, so accepting without trimming would sort `4.072`
      above `4.72`. A deliberate divergence from `x/mod`, which refuses leading zeros — the
      alternative is `docker/docker`, `moby/moby` and `docker/cli` permanently unevaluable.
      semver bounds that will not parse: 40 -> 12, and `assay` now scans its own binary with
      nothing unevaluated
- [x] Say whose data is unreadable (D35) — a malformed advisory bound and an unreadable
      installed version both rendered as `not evaluated`; they mean opposite things to a
      reader and the report now says which
- [x] Repair `.rN` to `-rN` for Alpine at ingestion (D35) — 11 bounds, every apk `fixed`
      failure in the database. Not taught to the comparer: apk-tools 2.x parses the typo and
      sorts it *above* the version it is a typo for
- [x] Incompleteness carries a cause, and `--fail-on-incomplete=target` narrows the gate to
      what the caller can act on (D36) — 85 malformed advisory bounds would otherwise keep the
      broad gate red forever, and a gate that gets turned off protects nothing
- [ ] Partial evaluation of a range with one unreadable bound — **rejected**, see D35.
      Alpine's imagemagick carries `introduced 7.0.0-0` above `fixed 6.9.6.8-r0`, so treating
      the bad bound as `0` inverts the window rather than widening it
- [ ] pep440 leniency — deferred; re-measured 2026-08-27, the one recorded rule (a `p3`
      patch suffix) still rescues a single bound (buildbot's `0.7.11p3`), unchanged. The
      residue now includes `torch`'s literal `"NA"` sentinel bounds — an upstream
      data-quality gap, not a grammar-leniency question, so leniency would not rescue them
- [x] apk checked against apk-tools' own 738-comparison vector file, replayed in CI
- [x] semver replays npm/node-semver's own comparison fixtures, and rejects its 31 loose-input
      forms as a negative fixture (D39)
- [x] Both specifications' ordered chains are checked offline — every pair, not only
      neighbours, with transitivity and antisymmetry (55 + 136 pairs)
- [x] **Measured: the hand tables were not the weak point.** No conformance corpus exists;
      `x/mod/semver` orders `1.2.3` and `1.2.4` as EQUAL because it requires a `v` prefix
      (20.6% of real bounds); packaging's corpus passes a comparer that says `1.9 > 1.10`

**⑩ Which KISA notice wins** ✅ — found on first real use. The enrichment bucket keys on
`(CVE, Source)`, so a CVE named by two KISA notices keeps whichever arrived last: `convert`
emitted 20,314 records and the store kept 18,523, meaning **1,791** were decided by page
order — the tie-break D25 forbids. And 70% of stored records come from a notice claiming
more than 20 CVEs (one names 1,046), so every enriched finding met in live scanning attached
a Microsoft monthly bulletin to a non-Microsoft vulnerability. Enrichment changes no verdict
(D3), which is why this is queued behind ⑨.

- [x] Narrowest notice wins, ties broken on the notice URL (D33) — 1,791 of 20,315 records
      were being decided by page arrival order, the tie-break D25 forbids
- [x] Breadth disclosed rather than removed — after selection **70%** of records still come
      from a notice naming more than twenty CVEs, because for most CVEs the monthly bulletin
      is the only notice that names them. `--explain` now says so, and JSON carries `claims`
- [x] Summary extraction measured and left alone — of 100 live notices, 65 carry `□ 개요`, a
      looser match finds 67, and the other 33 have no overview section at all

**One manual step after the first bootstrap.** The artifact is pushed by hand the first
time, with a personal token, which leaves the ghcr package owned by the account and linked to
no repository — and a workflow's `GITHUB_TOKEN` can only touch packages linked to its own
repository. Until the link is made, the scheduled publish fails with `DENIED` however its
permissions are declared. Link it once on the package page: *Package settings → Manage Actions
access → add the repository with Write*. Pushes carry `org.opencontainers.image.source`, so a
package created by the workflow links itself; one created by hand before that does not.

Correctness is checked by **differential testing against grype and trivy** at every stage —
since D93 on a weekly schedule, extended to trivy in D105 (`scanner-diff.yml`: 30
digest-pinned targets, the published artifact, committed floors that trip on regression;
22 targets also compare against trivy — the other 8 are distros trivy does not support, or
reports nothing for: ubi10, added 2026-11-06 after Red Hat's corpus regeneration, measured 0 trivy tuples).
Exact agreement is not expected — the data sources differ — but a large divergence means
the matcher is wrong.

**The nightly publish holds the same floors before it pushes (D114).** Between `db build`
and `db push`, `db-publish.yml` points `ASSAY_DB_DIR` at the candidate and runs
`scandiff -regressions-only` over the same targets and floors file: a `minAgree`,
`minFindings`, `minComponents`, `maxNotEvaluated`, `maxIncompleteChecks`,
`maxTargetIncomplete` (D145), `minApplicationPackages` (D167) or committed trivy-minimum breach, or an
`ERROR` verdict, fails the job and nothing is pushed — the next nightly seeds from the last
good artifact and tries again. An assay scan that exits 2 is re-run once first (revision of
2026-10-06, after a registry `BLOB_UNKNOWN` transient refused a sound candidate): a target
scan is idempotent, so the retry can only produce a result that was missing, never change
one; a second exit 2 is the same `ERROR`. That catches the D90 shape, matches moving while counts hold,
which `db push`'s coverage guard cannot see. The ceilings (`maxFindings`) only print as
`info:` lines there, because they trip on upstream growth that a human re-bands; the weekly
run against the public artifact stays the one place they are judged. Since D177 the weekly run
prints `maxFindings` and `trivy.maxFindings` as `info:` lines too, and judges only the ceilings
that count a disagreement (`maxAssayOnlyFixed`, `maxGrypeOnlyApp`). Since 2026-12-28 both
workflows also put those two on the run's page as a warning and list them in its summary, so
growth is seen without opening the log; it still fails no run. D114's change also gave the
target list its first end-of-support releases, `debian:11` and `amazonlinux:2`, so a loss
like `Debian:11`'s (D110) has a floor to trip. Their floors come from one measured run on
2026-10-02 (the published v9 artifact, grype v0.116.1, trivy v0.74.0) at D93's 85% / 2x:
`debian11` measured 216 assay tuples, 226 grype and 211 agreeing — grype's own Debian 11
data had not degraded, so `minAgree` there is a real floor — and the same capture cut to
D110's surviving share trips `minAgree`, `minFindings` and `trivy.minAgree` at once.
`amazonlinux2` measured 17 / 17 / 17 over 106 components, so `minComponents` carries most
of that target's weight.

**Re-cutting a floor when a target's digest moves.** Every floor in the file is tied to the
pinned digest beside it, so a new digest means a new measurement, never an edit of the old
numbers: run `scandiff` offline over that week's capture (the `scanner-diff-*` artifact, or
`-capture` from a local run) with the target's block emptied to the informational shape, read the
printed counts, and commit them at D93's 85% / 2x for the finding floors, max(2x, x+25) for
`maxAssayOnlyFixed` (D146), and for `minApplicationPackages` (D167) half of the npm count and 1
for Go — the count itself comes from `coverage[]` in `<target>.assay.json`:

```bash
python -c "import json,sys; d=json.load(open(sys.argv[1])); print({c['ecosystem']: c['packages'] for c in d['coverage'] if c['ecosystem'] in ('npm','Go')})" ubi8n18.assay.json
```

Slice ① came out set-identical on both SBOMs it was run against:

| Target | assay | grype | missed | extra |
|---|---:|---:|---:|---:|
| PyPI SBOM (mixed-case names) | 32 | 32 | 0 | 0 |
| Go module SBOM | 4 | 4 | 0 | 0 |
| `alpine:3.19` SBOM | 10 | 10 | 0 | 0 |

Reading the image directly is checked against the SBOM path rather than against grype,
because that comparison holds the database, matcher, and comparer fixed — any divergence is
ours alone. All four routes to the same image agree exactly:

| Route | findings |
|---|---:|
| syft SBOM | 10 |
| registry pull | 10 |
| `docker save` tarball | 10 |
| OCI layout directory | 10 |

The component totals differ by one, legitimately: syft emits an `operating-system`
component that the SBOM path counts and excludes, and reading the image directly produces
no such entry.

Compared against grype's **distro-namespace** findings. Its `nvd:cpe` matches — 11 more on
the same image — come from CPE heuristics that `assay` does not implement, so folding them
in would flatter one tool or the other rather than compare them.

Six of the ten Alpine findings are only reachable through the source package:
`busybox-binsh`, `ssl_client`, and `musl-utils` carry advisories written against `busybox`
and `musl`. Without that indirection more than half the findings are silent misses, which
is why it is [D8].

Binary scanning depends entirely on what the language leaves behind. Go and Java embed
enough metadata to recover a dependency list; Rust does only when built with
`cargo-auditable`; stripped C/C++ leaves nothing reliable. Support is decided per language
rather than promised as a category.

What is still absent — crates.io packages inside container images (D187 lists them not read) and pep440
leniency — is deliberate.
[`docs/deferred-decisions.md`](deferred-decisions.md) records what was postponed, why,
what should trigger revisiting it, and which groundwork is already in place; most of its
early entries (Debian and RHEL support, VEX, the prebuilt artifact, age enforcement) have
since been built and are kept there as resolved, with the decision that closed each.

## Contributing

Issues and PRs are welcome. Before proposing a feature, check
[`docs/deferred-decisions.md`](deferred-decisions.md) — the obvious gaps are mostly
deliberate, and it records what would change the decision.
[CONTRIBUTING.md](../CONTRIBUTING.md) has what a change needs, and
[SECURITY.md](../SECURITY.md) how to report a vulnerability privately.

## Disclaimer

This is an independent personal project. It is not affiliated with, endorsed by, or
derived from any employer's product, and it carries no warranty of any kind. Do not
rely on it as your sole source of vulnerability information.

## License

[Apache License 2.0](../LICENSE)
