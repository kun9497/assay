# assay — architecture and roadmap

*English · [한국어](2026-07-29-assay-roadmap.ko.md)*

**Date:** 2026-07-29
**Status:** Agreed. Supersedes the scaffold's original framing.

This is the reference design for the whole project. Individual slices get their own
implementation plans; this document records what the system is, why it is shaped this way,
and the order it gets built in.

Deferred work, known hazards, and unverified assumptions live in
[`../../deferred-decisions.md`](../../deferred-decisions.md).

---

## 1. Goal

A single tool that takes a container image, binary, directory, or SBOM and reports the
known vulnerabilities affecting it — covering inventory generation, vulnerability database
construction, and matching.

In the anchore ecosystem those are three separate projects: `syft` builds the inventory,
`vunnel` + `grype-db` build the database, and `grype` matches. assay does all three.

**This is a personal project, built to learn how a vulnerability scanner works by building
one end to end.** Existing scanners are excellent and battle-tested; use them in production.
Nothing here is trying to replace them.

It began with KISA/KNVD as a first-class provider. The first investigation (2026-08-02)
concluded that was not viable, and **that conclusion was wrong because it measured the wrong
board** — KNVD's own disclosures (173 records, Korean domestic software) rather than its
security notices (2,422 records, CVE-keyed, about Apache, OpenSSL and the like). Corrected in
slice 5: KISA is not an independent matching source, but a CVE-keyed enrichment join does
fire, and three of three sampled notices are advisories assay already carries for Alpine
`apache2` and `openssl`.

What the build has actually produced, and what the design goals below are for, is a scanner
that does not give a confident wrong answer: it says why every finding matched, it says what
it could not evaluate, and it never fetches vulnerability data during a scan.

Design goals, in priority order: **explainable**, **offline-capable**, **boring output**
(deterministic, diffable, CI-friendly).

### Non-goals

Configuration scanning, secret scanning, IaC, and Kubernetes posture — the directions
trivy expanded into. They share almost no code with vulnerability matching; including them
would mean shipping a different tool inside the same binary.

---

## 2. Decisions

Each decision records the reasoning, because the reasoning is what makes it revisable.

### D1 — OSV is the normalization target

Advisories are stored in OSV shape: `affected[].ranges[]` carrying `introduced` / `fixed`
events.

The alternative was collecting upstream feeds directly (NVD CPE match ranges, OVAL
condition trees, distro secdb formats) and normalizing them ourselves. Each source
expresses ranges differently, and the normalization layer ends up larger than the scanner —
which is why anchore splits `vunnel` and `grype-db` into their own repositories.

Reusing a proven normalization target beats inventing one. OSV also has strong language
ecosystem coverage, which is where the first slice lives.

Reading grype's prebuilt database instead was rejected: its schema is anchore's internal
contract and changes across major versions, and — decisively — **a schema we do not own
cannot accept our own sources.** KISA rules it out.

**Revised (2026-12-04, QA A6).** One Assay extension to the stored range, approved by the user:
`ranges[].database_specific.introduced_operation`. Azure Linux's OVAL writes some lower bounds as
`greater than` (strict), which OSV's `introduced` — always inclusive — cannot say, so a build at
exactly the bound was judged affected. The provider keeps the bound in the standard `introduced`
event and the vendor's operator, verbatim, in the range's `database_specific`; the range walk opens
such a window above the bound (`greater than or equal` stays inclusive). The extension applies only
to a range that carries it — every OSV-sourced range has none, and `introduced` keeps its standard
meaning everywhere. Compatibility, measured on a two-definition fixture: a new binary on a database
built before this reads the old inclusive range (the boundary false positive remains until the
database is rebuilt); a binary built before this on a new database ignores the extension and keeps
that same false positive, and nothing else changes (it also gains the `>=` ranges the old provider
counted as unrecognized operations). The store schema is unchanged: the field is optional JSON on a
stored record.

### D2 — Provider abstraction from day one

Because KNVD data will not arrive in OSV format, some collection and normalization is
unavoidable. A `Provider` interface makes OSV a near-passthrough implementation and KISA a
second one, without committing to hand-rolling every upstream feed.

### D3 — KISA is enrichment first, not a matching source

A finding matched through OSV picks up its Korean description, KISA severity, and KNVD link
by joining on CVE ID. KVE entries do not produce findings of their own.

**The join must read both `aliases` and `upstream`.** OSV schema 1.7 records carry the CVE
link in `upstream`, not `aliases` — a sampled Alpine record has
`"upstream":["CVE-2006-20001"]` and no `aliases` at all. Reading only one field makes the
join fail silently, which is the worst kind of failure for enrichment: findings simply
appear without Korean data and nothing reports an error.

Many KNVD advisories describe domestic commercial software in prose with no ecosystem, no
purl, and no package name — CPE-style *product* matching rather than package matching. It
is also a poor fit for the current targets: container images and source trees do not
contain 한컴오피스. Deferred, with the promotion path recorded.

### D4 — bbolt for local storage

The access pattern is a point lookup by `(ecosystem, name)`, repeated once per package.
No range scans, no joins, no aggregation. That is pure key-value; SQL buys nothing.

`CGO_ENABLED=0` in the Makefile rules out `mattn/go-sqlite3`. The remaining SQLite option,
`modernc.org/sqlite`, is a machine translation of C into Go — a very large dependency for a
`go.mod` that currently has no `require` block at all.

SQLite's one real advantage is debuggability (`sqlite3 db "select ..."` during development).
That is recoverable through `assay db inspect`, which overlaps with the planned explain
mode anyway. trivy made the same call for the same access pattern.

`Store` is a small interface, so this is reversible if the reasoning turns out wrong.

### D5 — Schema version in the path

`<cache>/assay/db/v9/vulnerability.db`. A schema change means rebuilding into a new
directory rather than writing migration code. Migration code is a liability for a project
with one user.

### D6 — Distro packages key on their release

Ecosystem keys are `Alpine:v3.19`, not `Alpine`. The fixed version of a package differs per
release, so the release is part of the lookup key. This matches how OSV partitions distro
data.

### D7 — The distro belongs to the target, not the package

An *image* is Alpine 3.19; its packages are not. `Target.Distro` is read from
`/etc/os-release` once and applies to every OS package inside.

### D8 — `Package.Source` carries the source package

Distro advisories are written against **source** packages, while what is installed are
**binary** packages:

```
advisory:  source package  openssl     < 1.1.1n-0+deb11u3   vulnerable
installed: binary package  libssl1.1     1.1.1n-0+deb11u1
```

Looking up `libssl1.1` finds nothing. Matching requires knowing its source is `openssl`.
Without this the failure is a **false negative**, not a false positive — silent and far more
dangerous. Borrowed from grype's dpkg matcher.

**This applies to Alpine, not only Debian and RHEL.** A sampled OSV record carries
`"purl":"pkg:apk/alpine/apache2?arch=source"` — Alpine advisories are source-keyed too.
Since Alpine is the first distro (slice 2), indirect matching is needed there rather than
being deferrable to later distro work.

Population is per-cataloger: dpkg exposes `Source:` in `/var/lib/dpkg/status`, apk exposes
`o:` (origin) in `/lib/apk/db/installed`.

**Revised (2026-12-24), where every record names a source, the binary's name is no key.**
Both names were looked up everywhere, on the ground that they coincide for most packages. On
Debian and Ubuntu a record never names a binary package. Every purl of every family the
database holds for those keys carries `arch=source` (DEBIAN-CVE, DSA, DLA, UBUNTU-CVE, USN;
Ubuntu lists the binaries apart, in `ecosystem_specific`), and both trackers key by source
(D85, D188). A binary's own name therefore reaches a record only when ANOTHER source package
is called the same, and that record says nothing about the binary. Ubuntu 22.04 builds `runc`
from the source `runc-app` and keeps a source `runc` that builds one `-dev` package and is
never fixed, so the patched binary was reported with no fix. An SBOM of four patched packages
of that release (`runc`, `containerd`, `docker.io`, `bind9-libs`) gave 67 findings, 64 of them
reached through the binary's name alone.

A package under a Debian or Ubuntu key that states a source of another name is now looked up
under the source alone (`namesSourcesOnly`). One that states no source keeps its own name,
the only one it has, and one that is its own source is unchanged. Measured on the package
indices of Debian 12 and 13 and Ubuntu 22.04 and 24.04 (amd64; main, and universe on Ubuntu;
with updates and security) against the database of 2026-12-13:

- 82 (release, binary) pairs state another source and have records under their own name. In
  all 82 a source package of that name is in the same release's index.
- No name the database holds for those four keys is a binary's name without being a source's.
  The rule therefore cannot lose a record that is about the binary itself.
- 22 of the 82 are of the `runc` kind. The other 60 are Ubuntu's kernel metapackages, such as
  `linux-aws`, built from the source `linux-meta-aws`: they were matched against the kernel
  source of the same name, at a metapackage's version, which is not a kernel version, and for
  some against another kernel line than the one they install. They now match nothing, and the
  kernel is judged through the packages built from it.

Not for other families. 1,520 of Alpine's 33,589 OSV entries name no source, the rpm feeds name
binary packages, and Echo's records carry no source marker: of its 554 names, 184 are in no
Debian or Ubuntu index, so what they name could not be shown.

**Revised (2026-12-24), a kernel image states a signing template as its source.** A Secure
Boot kernel image is built from a template source that wraps the unsigned image. Debian's
`linux-image-6.1.0-18-amd64` states `linux-signed-amd64 (6.1.76+1)`, and Ubuntu's
`linux-image-5.15.0-91-generic` states `linux-signed`. The records are the unsigned source's:
the database held none under any of the 100 templates of those four releases, and 12,341 to
20,537 under each release's `linux`. The kernel a host installs was therefore looked up under
names that reach nothing, counted as evaluated, and reported clean: a Debian 12 kernel at
6.1.76-1 had no finding, where the same build stated under `linux` has 10,580.

The template is read as the source it signs (`unsignedKernelSource`). Under a Debian key
`linux-signed<line>-<arch>` is `linux<line>`, so `linux-signed-6.12-amd64` is `linux-6.12`,
which has 4,026 records of its own in Debian 12. Under an Ubuntu key `linux-signed<flavour>`
is `linux<flavour>`. The version compared is the package's own. Of 2,640 kernel binaries
measured, 2,625 carry a version of the source the rule names and 15 carry that version with
the `+N` of a re-signed image, which still sorts where that kernel does. The template's own
version is another string: Debian writes `6.1.76+1`, which sorts above `6.1.76-2`. The mapped
source exists for all 100 templates; for six of them the database holds no record, and those
kernels are clean as before. The finding's reason names the template and the source it stands
for (D10).

Kernels only. Ubuntu's `grub2-signed` and `shim-signed` have records of their own. Debian's
`grub-efi-amd64-signed`, `shim-signed`, `shim-helpers-amd64-signed`, `fwupd-amd64-signed` and
`systemd-boot-efi-amd64-signed` have none, and all but the last carry a version in a scheme of
their own (`1+2.06+13+deb12u1` for grub2 2.06-13+deb12u1). They are looked up under the
template's name and found clean; `docs/deferred-decisions.md` records it. Only the amd64
templates were measured; `arm64` and `i386` follow the same spelling and were not.

### D9 — Version comparison stays per-ecosystem

Debian epochs, RPM release ordering, semver pre-release precedence, and Maven ordering
genuinely disagree. A shared `compareVersions` is the specific bug this design avoids.

`Comparer` returns `(int, error)` rather than `int`: version strings from real systems are
sometimes malformed, and silently treating an unparseable version as "not vulnerable" is a
miss. Errors surface as skipped packages with a count, never as clean results.

**Revised (2026-12-23), an order is not a match.** PEP 440 orders `2.0.0+cu118` above `2.0.0`.
The range evaluator used that order where a record INCLUDES a version -- a listed version, a
`last_affected`, a window of one version -- so a locally labelled build of an affected release
(PyTorch's CUDA wheels) was "not listed" and "above the last affected version": not affected,
no error, nothing counted. PEP 440's matching rule ignores a candidate's local label when the
specifier is a public version, and `packaging` does the same for `<=`. The evaluator now takes
the label off the installed version for those three comparisons when the bound has none
(`inclusiveOperand`, PEP 440 only). `Compare` is unchanged: an exclusive `fixed` bound and the
event sort rest on the order, and `2.0.0+cu118` is still fixed by `2.0.0`. How many PyPI
records this reaches was not measured.

### D10 — `Finding` carries `Evidence`

Explainability is goal #1. If evidence is not in the type it ends up in log lines, which
means it effectively does not exist.

### D11 — Exit code precedence is contract

```
2 (could not run / cannot be trusted)  >  1 (findings at or above --fail-on)  >  0 (clean)
```

An untrustworthy result outranks the content of the result. Exit codes are a CLI contract —
changing this later breaks other people's CI, so it is fixed now even though the enforcement
that needs it is deferred.

### D12 — Freshness is measured from upstream data, not local build time

`Provenance.DataAsOf` records when the *upstream data* was current, separately from
`Meta.BuiltAt` (when the local database was assembled).

Build time measures the wrong thing. A mirror serving a three-month-old snapshot, fetched
today, produces a build time of today — so a staleness check keyed on build time reports
fresh data that is a quarter old. Air-gapped operation is a stated goal, not an edge case,
so this must be right from the first build.

Age *enforcement* is deferred; the metadata that makes it possible is not, because adding
it later means rebuilding the database.

### D13 — Providers store upstream records losslessly; derived values are computed at query time

Severity bands, for instance, are derived from stored CVSS vectors rather than baked in at
build time. This removes most future "we did not store the field we now need, rebuild the
database" situations. Storage size is not a constraint at this scale.

### D14 — A scan never fetches vulnerability data

`assay db update` is the only command that fetches advisories. A missing or
schema-mismatched database produces exit code 2 with instructions — never an automatic
download, and never a silently empty result.

**Narrowed in slice 2b, deliberately.** This was originally written as "the scan path never
touches the network", which `assay scan alpine:3.19` cannot honour: pulling the image is a
network call on the scan path. The rule it was protecting is about the *database*, not about
sockets — a scanner that quietly downloads advisories is one whose results you cannot
reproduce or audit, and that remains forbidden.

What the narrowed rule still guarantees:

- **No advisory data is ever fetched during a scan.** A stale or absent database is an
  error, not something a scan repairs behind your back.
- **A scan of a local target makes no network call at all.** SBOM files, `docker-archive:`
  tarballs, and `oci-dir:` layouts are fully offline, which is the air-gapped path.
- **Only the target is fetched, and only when the target is remote.** That is visible in the
  argument the user typed: `alpine:3.19` reaches out, `docker-archive:alpine.tar` does not.

### D15 — Malicious-package reports are excluded, but `Advisory.Kind` is not

OSV carries `MAL-*` records — reports that a package *is* malware, rather than that it
contains a vulnerability. Measured against the real dumps (§3.1), they are the overwhelming
majority of the data (see *Measured data volumes* in §3).

Excluding them takes the slice 1 database from ~430 MB to ~86 MB.

They are excluded for now because they are a **different finding class**, not because they
are unimportant. They carry no CVSS severity, so `--fail-on` has no meaning for them, and
the correct report is "remove this immediately" rather than a severity band. Supporting
them properly means designing a second finding class, which is not slice 1 work.

`Advisory.Kind` is added now regardless, because adding a field later means rebuilding the
database. Providers set it; the current filter drops everything that is not
`KindVulnerability`.

**Note that this saves storage, not bandwidth.** OSV publishes one archive per ecosystem
with no server-side filtering, so `db update` still downloads ~244 MB for slice 1 and
discards most of it after parsing.

### D16 — Withdrawn advisories are filtered at ingestion

OSV records carry an optional `withdrawn` timestamp marking a retracted advisory. In the
measured Go dump, 107 of 8,617 records (1.2%) are withdrawn; in a 4,000-record `MAL-*`
sample, 52. Ingesting them produces findings for advisories that no longer stand — plain
false positives.

Providers drop them at ingestion rather than the matcher skipping them at query time, so a
withdrawn advisory cannot leak through a code path that forgets to check.

### D17 — "Unknown" is a first-class severity band

**4,335 of 8,617 Go records (50.3%) carry no `severity` field at all.** This is not an edge
case to paper over; it is half the data.

Absent severity must never be silently coerced to `low` or `none`, because that turns a gap
in the data into a passing build. `unknown` is its own band, outside the
`low < medium < high < critical` ordering rather than at the bottom of it.

Three behaviours follow, and the third exists because the first two are not enough:

1. **Unknown findings are always reported.** A severity threshold filters what fails the
   build, never what appears in the output.
2. **Unknown does not trip `--fail-on <band>` by itself.** With half of all advisories
   unrated, the alternative makes the flag fire on every scan and therefore useless.
3. **`--fail-on-unknown` gates them explicitly.** Without it, (1) and (2) together still let
   an unrated critical vulnerability exit 0 — printed, but passing. That is the same failure
   as coercing to `low`, just louder. The flag is opt-in because defaulting it on would
   reproduce the problem in (2).

```bash
assay scan img --fail-on high                      # unknown passes; count shown in summary
assay scan img --fail-on high --fail-on-unknown    # unknown also exits 1
```

The unknown count belongs in the summary unconditionally, on both output paths — a
threshold that hides how much it could not judge is not a threshold.

Where severity is present it is a CVSS vector. The Go dump contains `CVSS_V3` (3,688) and
`CVSS_V4` (1,100), so the parser handles both from the start — and per D13, vectors are
stored and banded at query time rather than banded at build time.

**The 50% figure may not be permanent.** Records without a CVSS vector frequently alias a
CVE that NVD does score. Joining NVD severity as an enrichment source — the same mechanism
as KISA (D3) — could fill much of the gap. Recorded as a possibility, not a plan.

### D18 — CLI flag names follow grype where the semantics match

`--fail-on`, `--output`, and similar names are shared with grype deliberately. Flag naming
is close to genre convention, familiarity carries over for anyone migrating, and the
differential testing that serves as the primary correctness check (§5) is simpler to script
when both tools take the same arguments.

The risk this creates is not the shared name but **divergent behaviour under a shared name**.
Where assay differs, the difference is documented rather than left to be discovered:

| Flag | Difference from grype |
|---|---|
| `--fail-on` | Same name, same comparison, **different exit code**: 1 here, 2 in grype. grype folds "found something" together with "could not run"; D11 keeps them apart and every unevaluable path in assay already relies on that (D21). |
| `--fail-on <band>` | Band names are `none low medium high critical`; grype's are `negligible low medium high critical`. Same ordering, same positions — assay takes the name CVSS uses for 0.0 rather than the one grype invented (D21). |
| `--fail-on-unknown` | No grype equivalent. Exists because unknown is not in assay's severity ordering (D17). |
| `--fail-on-incomplete` | No grype equivalent. Exits **2**, not 1: a package that was never checked is a statement about coverage, not a finding (D21). |
| severity of a multi-source finding | grype reports one band per match; assay reports every source's and gates on the highest (D25). Measured on Django 3.2.12, 19 findings: grype agrees with assay's aggregate on 19/19 — and with assay's GHSA rating on 19/19, but with its PYSEC rating on 1/15 — counting a band as agreeing only when it is equal, so the 14 misses are grype's real band against PYSEC's `unknown`. On this sample "grype takes the highest" and "grype follows GHSA" cannot be told apart, because PYSEC rates none of them. Separating the two needs a case where a non-GHSA source rates higher. |
| `ASSAY_REGISTRY_AUTH_{AUTHORITY,USERNAME,PASSWORD,TOKEN}` | grype's `GRYPE_REGISTRY_AUTH_*` single-entry form, same token/basic exclusivity. Two differences: an absent authority binds the credential to the scan target's registry, and a half-set credential is exit 2 rather than anonymous. grype's `INSECURE_*`, TLS client certificates and multi-entry list have no counterpart (D118). |
| `--platform` | Same syntax and containerd normalisation as grype; an explicit platform that a single-platform image does not match is refused by both. Differences: without the flag, a mismatched single-platform image is scanned with a stderr warning (grype says nothing); the flag on a non-image target is exit 2; an OS-version suffix is refused; and the chosen platform and digests are recorded in the JSON `image` object (D119). |
| `--vex` (D121) | grype applies a package-purl statement whatever image the document names, and matches binary names only. assay applies a statement that names an image only to that image (its top-level and subcomponent products alike), and applies a source statement marked `arch=src` / `arch=source` to every binary built from that source. Package purls are syft's spelling, so a syft-SBOM-based statement matches either way. |
| `--list-all-pkgs` (D194) | No grype equivalent; grype's JSON always carries the matched artifacts and its SBOM output the rest. The name and meaning are Trivy's. Only with `--output json`, refused otherwise. |
| `--provenance <path>` (D120) | No grype equivalent. grype puts its descriptor (with a timestamp and local paths) inside the report; assay keeps the report byte-deterministic and puts run time and exit code in the sidecar. |

Add a row here whenever a shared name gains different semantics. A silently divergent flag
is worse than a differently named one.

---


### D19 — Registry access uses `go-containerregistry`; layer contents stay ours

The second third-party dependency, taken deliberately after measuring both sides.

**What the transport actually costs to write.** An anonymous pull from Docker Hub is three
requests — `401` carrying a `WWW-Authenticate` challenge, a token fetch against the realm it
names, then the manifest with a bearer header — and a working stdlib version of exactly that
is 93 lines. That number is what made writing it look cheap, and it is misleading: it is one
registry, anonymous, happy path. Measured across three registries the flow already differs
three ways — Docker Hub issues a 2,658-character token from `auth.docker.io`, GHCR issues a
52-character one from its own host, and Quay serves public manifests with no challenge at
all. Retries, blob redirects to CDNs that reject the registry's own `Authorization` header,
per-registry error taxonomies, and credential helpers — which are separate executables
spoken to over stdio, not a config file — are all still absent from those 93 lines.

**What it costs to adopt.** Nine modules are linked, 46 packages, and the binary grows from
6.3 MB to 6.8 MB. `go.sum` gains 47 entries, but 38 of those are test and tooling
dependencies of dependencies — `cobra`, `blackfriday`, `opentelemetry`, `testify` — that
compile into nothing. The distinction matters: they are build-time supply-chain surface, not
running code.

`docker/cli` and `docker-credential-helpers` link in even for anonymous-only use, so private
registry credentials arrive with the dependency rather than as later work. That is the
decisive point: the expensive half of writing this ourselves would have been credential
resolution, and adopting the library skips it entirely.

**The boundary.** The dependency buys the registry protocol and authentication and nothing
else. Layer walking, whiteout application, `/etc/os-release`, and `/lib/apk/db/installed`
parsing stay ours — that is the part this project exists to own, and no library does it for
us anyway.

**Layer contents are never written to disk.** A scan needs two files out of each layer, so
layers are streamed and the wanted entries read in passing. Path traversal, symlink escape,
and archive bombs are extraction vulnerabilities; not extracting removes the class rather
than defending against it.

**The Docker daemon source is excluded** (see `docs/deferred-decisions.md`). It alone takes
the linked module count from 9 to 27 and packages from 46 to 114, and it is the least
necessary of the four sources: an image already present locally can be handed over with
`docker save`, which the tarball source reads.

### D20 — The database records which ecosystems it covers

`Meta` carries the set of ecosystem keys the providers report having fetched, and a package
whose ecosystem is absent from that set is **skipped**, never evaluated.

**The failure this closes.** Without it the matcher cannot tell two situations apart: an
ecosystem was ingested and this package has no advisories, or the ecosystem was never
ingested at all. Both look like an empty lookup. Measured on a database holding
`Alpine:v3.19` and scanning the same package twice, changing only the distro release:

```
VERSION_ID=3.19.9  ->  1 finding                                     exit 0
VERSION_ID=3.25.0  ->  "No known vulnerabilities found in 1 package"  exit 0
```

The second is a confident wrong answer, and not hypothetical: OSV's Alpine data stops at
the newest release it has seen, so a release it has not begun publishing hits this.

**Not an Alpine problem.** A database built over Go alone answers a PyPI scan the same way.
The set is checked for every ecosystem, so the guarantee is uniform.

**The provider reports it, because only the provider knows both halves.** Neither obvious
source is right:

- *What the store indexed* over-claims. Records deliberately keep affected entries for
  ecosystems that were not fetched (the cross-ecosystem fix in slice 1), so a store-side set
  built from `Put` certified `Maven`, `NuGet`, `crates.io` and five others on a real database
  that fetched none of them — 9 of 35 keys. The day a Maven comparer lands, that set would
  vouch for a database holding 91 stray Maven keys and every Maven scan would report clean.
  This was written that way first and caught in review.
- *What was fetched* under-claims. `db update` fetches one archive named `Alpine` whose
  records carry `Alpine:v3.2` through `Alpine:v3.24`, so the fetch list names a key nothing
  is ever looked up under and omits the 23 that are.

The provider has both: it knows the family it asked for and sees which release-qualified
keys came back under it. It records the intersection, using the same predicate `Convert`
already filters on, and `SetMeta` unions what the providers reported.

**Coverage is presence, not completeness.** The check answers "was this ecosystem
ingested", not "is the data for it current". A release OSV has only begun populating passes
it. That is the right boundary — freshness is `DataAsOf`'s job (D12) — but it means the
guarantee is "we fetched this", not "we know everything about this".

**Partial coverage keeps the existing exit semantics.** If nothing could be evaluated the
scan exits 2, as it already did; if some packages were covered and others were not, the
uncovered ones are counted and named under "Not evaluated" and the exit code is unchanged.
Making any unevaluated package fail the run is a bigger decision — a single unparseable
version would break a build — and belongs with `--fail-on` in slice 4.

**Schema version 3.** The field is part of the on-disk shape, so a database built before it
is refused with instructions rather than read as covering nothing (D5).

**Revised (QA 2026-11-02).** `db status`'s `covers:` line misread two real key spellings. It
collapses a family's releases to `first..last (N releases)` so an operator can see whether
the release they are about to scan is inside the range, and its release parser cut at `.`
and required a bare number on both sides. An Ubuntu LTS key is `Ubuntu:22.04:LTS` (D53) and a
SUSE service pack is `SLES:15.SP7` (D77), so neither minor parsed, every such release fell
into the lexical fallback that sorts unparseable shapes last, and a real database printed
`Ubuntu:23.10..26.04:LTS (11 releases)` and `SLES:11..15.SP7 (21 releases)` while holding
Ubuntu 14.04:LTS through 22.04:LTS and SLES 16.0/16.1 — telling an Ubuntu 20.04 or SLES 16
operator their release was outside it. `--output json` listed the keys verbatim and was
right; only the table was wrong. A release is now read as a number, then optionally `.` and
either a number or `SP` and a number, then optionally a `:`-suffix that names the release's
kind and does not take part in the order; the lexical fallback stays for shapes that still
do not parse (`edge`, `stream`, `rolling`), so an unexpected key remains visible rather than
guessed at, and two spellings of one number break their tie as strings so the ends do not
depend on sort order. The same database now prints `Ubuntu:14.04:LTS..26.04:LTS (11
releases)` and `SLES:11..16.1 (21 releases)`; the count never changed.


### D21 — Verdicts: what fails a build, and what the exit code means

Slice 4 makes exit code 1 reachable. Four decisions settle what reaches it.

**`--fail-on <band>` exits 1, not 2.** grype's flag of the same name returns 2, folding
"vulnerabilities were found" together with "the scan could not run". Separating those is
what D11 exists for, and the whole project leans on it — every "we could not tell" path
built so far reaches exit 2 precisely so CI can tell the two apart. Matching grype here
would surrender that to save a line of migration notes. Recorded in the divergence table
(D18).

**`--fail-on-incomplete` exits 2, not 1.** A package that was never checked is not a
finding; it is a statement about how much of the target the scan actually covered, and D11
reserves 2 for a result that cannot be trusted. It also lines up with what already happens
when *nothing* could be evaluated — that is exit 2 today, with no flag — so the flag
extends an existing rule to the partial case rather than inventing a second one.

Opt-in, for the same reason `--fail-on-unknown` is (D17): skips are routine. An unparseable
version string, one advisory with a malformed bound, a package in an ecosystem this build
does not support — all of these produce skips on scans that are otherwise fine, and
defaulting the gate on would fire constantly and be turned off.

**Five bands, with `none` at the bottom:** `none < low < medium < high < critical`, plus
`unknown` outside the ordering (D17). CVSS maps 0.0 to None explicitly, and banding derives
from the vector (D13), so the band set follows the specification rather than a tool. grype
calls the same position `negligible`; that is a naming divergence, recorded in D18's table.

Coercing 0.0 up to `low` would be the same distortion D17 forbids in the other direction —
reporting a severity the data does not support.

**CVSS v4 is in scope, and is not a formula.** 6,531 of 27,891 stored vectors are v4 (23%),
and every recent Alpine advisory uses it, so deferring v4 would drop the newest findings
into `unknown` where `--fail-on` cannot see them. But v4 scoring is not a transliteration:
after a macrovector lookup it interpolates using severity distance, macrovector depth, and
a proportional distance averaged across the equivalence classes, with the reference
implementation — not the prose — as the authority.

That makes it the same shape as the apk comparer (D9): an algorithm where a wrong answer is
quiet and a hand-written test table proves little. It must be cross-checked against
published expected scores before it is trusted, and the check must live in the repository
rather than in a commit message.

**Measured, because D17's figure was ecosystem-specific.** D17 says half of all advisories
carry no severity; that is true of the Go dump (49.7%) and of nothing else. Across the
whole database it is 74.9%, and per ecosystem: Alpine 98.9%, npm 89.7%, PyPI 75.9%. A
container scan therefore has almost no unknowns, so `--fail-on-unknown` is far less noisy
there than D17's framing suggests — and correspondingly more useful.

### D22 — Target classification: sniff the content, and let the user override

`assay scan ./bin/assay` is a path that exists, and until now an existing path meant an
SBOM. A binary handed to the CycloneDX parser fails with a JSON error, which sends the
reader to look for a malformed document rather than a misread target.

**Bare paths are classified by content**, in a fixed order: is it a directory, then
`debug/buildinfo`, then CycloneDX. Each test is cheap — buildinfo reads a header and fails
immediately on anything that is not a Go binary — so the order is about determinism, not
cost. In fact the three are mutually exclusive on any real input, so the order is not
observable today; it is fixed anyway, because the day a fourth format is added the
exclusivity stops holding and an unordered sniff would change behaviour silently. A path
that matches nothing is an error naming all three, never a silent fallthrough to one of
them.

**Explicit prefixes override the sniff**: `file:`, `dir:`, `sbom:`, alongside the existing
`docker-archive:` and `oci-dir:`. Sniffing is a heuristic, and a heuristic with no override
is a wall. It also keeps one shape for the whole argument: the target already carries
prefixes for two image forms, and "some kinds are prefixed and some are guessed" is harder
to explain than "guessed unless you say otherwise".

The classifier returns what it decided, and the scan reports it, so a wrong guess is visible
in the output rather than inferred from a confusing error.

### D23 — A directory scan reads `go.mod`, and does not shell out to `go`

Three different answers to "what does this project depend on", measured on this repository:

| Source | Modules | What it is |
|---|---|---|
| the binary, via `debug/buildinfo` | **10** + main | what was actually linked |
| `go.mod` require blocks | **11** | what was requested |
| `go list -m all` | **52** | the whole module graph |

`go list -m all` is the accurate build list, and it is the one we will not use. It requires
the Go toolchain at scan time and, on a cache miss, the network. A scanner that needs a
build toolchain to read a directory cannot run in the environments this is for, and D14
promises an SBOM or archive scan makes no network call at all. Adding a toolchain dependency
to the *filesystem* path would break that promise from a new direction.

So the directory cataloger parses `go.mod` itself, with the standard library. That is
**11 of the 52**, and it is wrong in both directions: it misses transitive modules the graph
would name, and it includes test-only ones the binary does not link — `gotest.tools/v3` is in
this repo's own indirect requires and in no built artifact.

**This is a documented limitation, not a hidden one.** A directory scan says what it read,
and the report recommends scanning the built binary when one exists, because that is the
inventory of the thing that actually ships. Getting a build list without a toolchain means
reimplementing minimal version selection over the module cache, which is a different project.

### D24 — The Go toolchain is a package named `stdlib`

The live database holds **159 advisories against `stdlib`** in the Go ecosystem, with
ordinary version ranges (`introduced="1.16.0-0"`, `fixed="1.16.1"`). A binary built with a
vulnerable toolchain is vulnerable, and `debug/buildinfo` reports the toolchain version, so
declining to match it would be a silent false negative on data we already hold.

`GoVersion` is reported as `go1.26.4` and the advisories use `1.26.4`, so the prefix is
stripped at catalog time. That normalization is load-bearing: the semver comparer rejects
`go1.26.4` outright — measured — so getting it wrong produces a skipped package rather than a
wrong answer, which is at least loud. The pre-release forms are not: `go1.21rc1` and `go1.26`
must normalize to something the comparer orders correctly against `1.21.0-0` and `1.26.0`,
and that is where a quiet ordering bug would live.

Directory scans do not get this. `go.mod`'s `go` directive is a language-version floor, not
the toolchain that will build it, and treating it as one would report a version nothing was
ever built with.

**Revised (2026-12-03, QA J5).** The SBOM readers apply the same toolchain normalization to
`pkg:golang/stdlib` that gobinary applies to build info (J5); the normalizer lives in pkgmeta.

### D25 — A finding carries every source's rating, not one winner

Two databases routinely describe the same vulnerability, and they disagree. Measured over
440 CVE groups reachable from the packages a real scan touches:

| | |
|---|---|
| vulnerability groups (keyed by CVE) | 440 |
| **with more than one record** | **169 (38%)** |
| of those, severity differs between records | 140 |
| of those, the fixed version differs | 152 |

The disagreement concentrates in `GHSA` + `PYSEC` (161 of the 169). Django, from the live
database:

```
CVE-2022-28347   GHSA-w24h-v9qh-8gxj -> critical      PYSEC-2022-191 -> unknown
CVE-2018-6188    GHSA-rf4j-j272-fj86 -> high          PYSEC-2018-4   -> unknown
CVE-2016-2048    GHSA-46x4-9jmv-jc8p -> high          PYSEC-2016-14  -> unknown
```

**Today the matcher keeps the first record it matches and discards the rest**, and "first" is
not a decision anyone made. The package index is a JSON array built with
`ids = append(ids, id)` and never sorted, so the order is whatever order the provider walked
the OSV archives in.

On the current database GHSA happens to come first, GHSA carries CVSS vectors, and the output
is correct — a Django 3.2.12 scan reports critical 5 / high 10 / medium 4 and `--fail-on
critical` exits 1. That is luck. Flip the ingestion order and PYSEC wins: the same critical
findings report `unknown`, and because unknown never trips a threshold (D17), `--fail-on
critical` exits **0**. CI goes green on a critical vulnerability, which is the exact defect
slice 4 exists to remove, reachable through a detail nothing states or tests.

**Re-measured on 2026-08-03**, against the whole database (32,046 advisories, OSV data as of
2026-08-01) rather than the packages one scan touches, and against a real Django 3.2.12 scan:

| | whole database | Django 3.2.12 scan |
|---|---|---|
| vulnerability groups (keyed by CVE) | 19,715 | 19 findings |
| with more than one record | **8,893 (45%)** | **15 (79%)** |
| of those, the severity band differs | **5,693 (64%)** | **14** |
| …because one is rated and another is not | 5,423 | 14 |
| …with both rated, landing on different bands | 306 of 3,530 | 0 |
| of those, the fixed version differs | 2,210 (25%) | **0** |

The severity rows hold, and the split under them is worth reading: almost all of the
disagreement is one source rating what another leaves unrated (5,423), not two sources
scoring the same thing differently (306). That is why `unknown` sitting outside the ordering
(D17) is what makes the aggregate work — a source with no opinion must not be able to
outrank one with an opinion, in either direction.

The fixed-version comparison is the sorted set of every `fixed` event on every `affected`
entry, compared as strings. It over-counts where one record enumerates release branches
another collapses; it under-counts where two records write the same version differently
(`2.2.28` against `2.2.28.0`, a `v` prefix, an epoch), because it never calls a `Comparer`
(D9); and it ignores `last_affected`, so a record that bounds a range that way reads as
having no fix. A tighter definition would need the matcher, at which point it is measuring a
scan rather than the data.

**The fixed-version figure above does not reproduce.** The 152-of-169 recorded in the
original measurement is 90%; re-measured it is 25% across the database and 11% for `GHSA` +
`PYSEC` specifically (510 of 4,488) — the pairing the original sample was 161/169 made of.
Django's fifteen multi-source findings agree on the fixed version unanimously. The original
figure's scope was "the packages a real scan touches", which is not recoverable without that
package list, and the two measurements may not be comparing the same thing: one record can
carry fixed bounds for release branches another omits, which counts as a difference under
one definition and not under the other.

Nothing in D25 rests on it. Ratings carry their own fixed version because a source's
remediation belongs to that source whether or not the sources happen to agree, and the
mechanism is identical either way. The number is corrected here rather than quietly reused,
because a measured figure that reads as authoritative and is not is the same defect the KVE
entry in this document already records.

**So a finding keeps every record's rating.** Not picking a winner removes the ordering
dependency entirely, and turns a hidden disagreement into a visible one — which is what a
scanner whose first goal is explainability should do with two authorities that differ.

**The gate uses the highest band across sources.** This is the rule `severity.Highest`
already applies to several vectors within one record, extended across records: a finding is as
severe as its worst rating. `unknown` does not dilute it, because D17 keeps unknown outside
the ordering rather than below it — so a source that rated nothing cannot pull a critical
finding down to a pass.

**"Source" means the database that authored the record**, not the provider that fetched it.
Those are different: `Advisory.Source` is already `osv` for everything, and will stay that way
while OSV is the only provider. The authoring database — GHSA, PYSEC, GO, ALPINE — is today
only inferable from the identifier's prefix, and a prefix is a naming convention rather than a
field. It is stored explicitly, which is a schema change.

**NVD and KISA are not in this.** assay does not ingest NVD, so it cannot report what NIST
rates something; that is a separate ingestion decision with real cost. KISA is blocked for the
reasons slice 5 records. The mechanism works today with the sources already in hand and
accepts a new one without redesign, which is the point of building it this way rather than
special-casing two names.

**Revised (2026-12-03, QA C9).** An OSV affected[].severity is stored on that Affected entry
(Affected.Severity) and rates findings on that entry only. Advisory.Severity carries it only when
every entry states the same rating.

### D26 — A directory scan reads every lockfile it finds, and names the ones it did not

D23 settled what a directory scan reads *for Go*. It did not settle what happens to a
directory that is not only Go, and the answer turned out to be the failure this project
exists to prevent. Measured on a directory holding `go.mod`, `package-lock.json` and
`requirements.txt`:

| | components | findings | not evaluated | exit |
|---|---|---|---|---|
| the same packages as an SBOM | 3 | **27** | 0 | 0 |
| `assay scan dir:.` — before | 1 | **3** | **0** | 0 |
| `assay scan dir:.` — after, Python side is `requirements.txt` | 2 | 8 | 0 | 0 |
| `assay scan dir:.` — after, Python side is `poetry.lock` | 3 | **27** | 0 | 0 |

Measured again on 2026-08-03 against a schema-5 database (32,106 advisories, OSV data as of
2026-08-01), same fixture. With a lockfile on the Python side the directory scan now agrees
with the SBOM exactly. With `requirements.txt` it does not — Django's nineteen findings are
still not reported — but the scan says so:

```
scanned dir:. as a directory
go.mod names 1 module(s); this is what was requested, not what a build links - scan the built binary for that
not read: requirements.txt (not a lockfile: versions may be ranges, not resolved versions)
```

That line is the whole of the second half. The 8-finding row is still incomplete, and it is
the one shape where a reader can tell.

Twenty-four findings disappear, and the scan reports `0 not evaluated` while doing it. This
is not "npm and PyPI are unsupported": both are ingested, both have comparers, and both match
correctly through any other path. The directory cataloger simply never looked, and nothing in
the report said so.

That last part is what makes it a defect rather than a gap. D20 already establishes that a
package which could not be evaluated is reported as skipped with a count, so CI can tell
"found nothing" from "was broken". A manifest that is never read produces no package, so
there is nothing for the skip counter to count — the omission is invisible to the very
mechanism built to make omissions visible.

**So the directory cataloger reads lockfiles, and discloses every manifest it recognized but
did not read.** Both halves are load-bearing. Reading them removes the miss; disclosing the
rest keeps the next unread format from being silent in the same way, which is the part that
survives contact with formats nobody has written a cataloger for yet.

**Lockfiles only** — `package-lock.json` and `poetry.lock`. They carry resolved, exact
versions, so unlike `go.mod` they do not inherit D23's requested-versus-linked gap: a
lockfile *is* what gets installed. `requirements.txt` is recognized and named as not read.
It is not a lockfile — `Django>=3.2` is a constraint, not a version — and matching a range
against advisory ranges is a different question than matching a version, one that would
quietly answer "not vulnerable" for anything unpinned. That is a miss, so it waits for a
decision of its own rather than being folded in here.

**A bounded walk, not just the root.** Manifests live in subdirectories — `frontend/`,
`services/api/` — and reading only the root would reproduce this exact defect one level
down, in a repository shape that is completely ordinary. The walk skips `node_modules`,
`vendor` and `.git`, because a lockfile inside a dependency tree describes that dependency's
own requirements rather than this project's, and depth is bounded so a scan cannot be made
arbitrarily slow by directory nesting. Both limits are fixed and documented in
`docs/DESIGN.md`, and neither is disclosed at scan time: a pruned directory produces no
output of any kind, deliberately, because "we decided not to look" must not reach the exit
code the way "we looked and could not see" does. Whether to disclose them anyway is an open
decision — see *Disclosing the deliberate directory-scan prunes* in
`docs/deferred-decisions.md`.

**The disclosure names the file, not just a count.** "1 manifest not read" tells a reader
that something is missing without telling them what to do; `requirements.txt (not read: not a
lockfile)` tells them which tree is unevaluated and why. Explainability is goal #1 and it
applies to what was *not* checked as much as to what was.

### D27 — NVD is a rating source, joined on the CVE, and never a matching source

Half of what assay reports as `unknown` is not unknown to everyone. Measured over the live
database and NVD's 2.0 API on 2026-08-03: of 8,029 advisories carrying no scorable vector,
a 60-CVE random sample found NVD scoring **93%** of them and rating **48% high or critical**.
Scanning assay's own binary shows what that costs — all three findings are unrated, so
`--fail-on low`, the lowest threshold there is, exits 0, while NVD rates two of them 7.8 and
5.3.

**The join is the CVE, not the CPE.** NVD keys its match data on `vendor:product`, and for a
language package that pair is a curated string no purl can derive: `pkg:golang/gopkg.in/yaml.v3`
is `cpe:2.3:a:yaml_project:yaml`, and `django` splits across two vendors. A dictionary could
in principle be learned by joining OSV and NVD on the shared CVE, but sampled 50 ways it
teaches a trustworthy mapping for Alpine 85%, PyPI 71%, npm 50% and **Go 11%** — and Go
supplies 4,125 of the 8,029 unrated advisories. The CPE-less records are `Deferred`, NVD's
status for what it has decided not to enrich, so waiting does not help. Full findings in
`docs/deferred-decisions.md`.

So NVD answers exactly one question here: *what does NIST score this CVE?* It never decides
whether a package is affected. That stays with OSV and the per-ecosystem `Comparer`s (D9),
and it is why this is a small provider rather than a second matcher.

**It is a Rating, so D25 already defines what happens to it.** An NVD score enters
`Finding.Ratings` as `Database: "NVD"`, the verdict takes the highest band across ratings, and
`unknown` still sits outside the ordering (D17). **Verdicts will change**, and that is the
point rather than a side effect: a finding every OSV source left unrated can now reach
`--fail-on high`. The exit-code contract is unchanged; what changed is that the aggregate has
more to aggregate.

**But an NVD rating is never the displayed record.** D25 says the finding shows the record
that set its band. NVD sets a band without supplying the thing that makes a finding
explainable: there is no range we compared against, no `Evidence`, no fixed version — we
matched through OSV and asked NIST only for a score. Displaying it would put an advisory on
screen with nothing behind it, against goal #1. So D25's rule narrows by one word: the finding
shows the **matched** record that set its band, and an NVD rating can raise the aggregate
without ever being displayed. `--explain` lists it in the per-source breakdown, which is where
a reader looks for exactly this.

**Fetched by `db update`, never by a scan** (D14). ~~A full sync is 187 requests, about 20
minutes at the no-key rate limit.~~ **That estimate was wrong and the live run found it.**

It counted only the rate-limit pauses. Measured 2026-08-03, one 2,000-record page:

| | |
|---|---|
| uncompressed | 4.3 MB, **114.5 s** |
| gzip | 532 KB, **135.8 s** |
| 500 records, gzip | 178 KB, 41.6 s |

Compression cuts the bytes eightfold and does not cut the time, and the cost is roughly
linear per record — so **NVD generates these responses rather than serving a file, and page
size does not change the total**. 372,628 records is therefore about **seven hours**, of which
the 187 rate-limit pauses are twenty minutes. An earlier single sample of 33 s was an outlier
and it is what produced the wrong figure.

Two consequences, both real:

- The HTTP client timeout was two minutes. A real sync died on its first page, because 135.8 s
  leaves no margin at all. It is ten minutes now — measured, not guessed.
- **Seven hours per user is not a database anyone maintains.** So NVD is **opt-in**
  (`NVD_ENABLE`), and `Options.Since` bounds a run with `lastModStartDate`
  (`NVD_SINCE_DAYS`, capped at the API's 120-day window).

  ~~A builder runs one full pass and daily deltas.~~ **It cannot, and the review before merge
  caught this sentence being wrong in the code as well as here.** `db update` builds into a
  fresh database and renames over the live one, so nothing carries an earlier pass forward: a
  bounded run's window is the database's *entire* NVD coverage. Following the recipe as
  written — one full pass, then `NVD_SINCE_DAYS=1` nightly — leaves ~300 ratings where there
  were ~372,000, and every finding whose CVE was not modified yesterday falls back to
  `unknown` with nothing saying why.

  Real deltas need the builder to layer onto an existing database, which is the publishing
  slice's job. Until then the window is **disclosed** rather than claimed away:
  `Provenance.Window` records what a run actually covered and `db status` prints it as
  `COVERED`, because a database holding one day of NVD is otherwise indistinguishable from one
  holding all of it (D20).

### What the first real bootstrap cost, 2026-08-04

Publishing the database meant actually building one, and that took five attempts. Each of the
four failures was a different defect, and none of them was visible by reading the code.

| Attempt | Failed after | Symptom | Defect |
|---|---|---|---|
| 1 | 2m51s | `404` | the window was 120 days **plus the OSV fetch** |
| 2 | 42m | `503` | no retry at all |
| 3 | 116m | `stream error: INTERNAL_ERROR` | retry matched HTTP statuses only |
| 4 | 5h52m | `503` at `startIndex=246000` | 62-second retry budget; notices went to `io.Discard` |
| 5 | **27m26s, succeeded** | — | 30-day window, **23,433 ratings** |

Four things worth keeping:

**`NVD_SINCE_DAYS=120` is not a meaningful reduction.** Attempt 4 reached `startIndex=246000`
of a 372,628-record corpus before dying. NVD keeps touching records — rescoring, adding
references — so 120 days of *modifications* covers most of the feed. The window only shortens
the job at much smaller spans: 30 days is 27 minutes, and that is measured.

**The documented maximum could not be used.** NVD checks the `lastModStartDate`/`lastModEndDate`
span at request time. `Since` was computed when the options were read and the end when the sync
started, and `db update` runs every advisory provider in between — so `NVD_SINCE_DAYS=120`
arrived as 120 days plus minutes and was answered with a bare 404. It is clamped at request
time now, where both ends are finally known.

**A retry budget has to be measured against what giving up costs.** The first schedule totalled
62 seconds, and attempt 4 spent 5h52m before throwing all of it away over a blip. Every value in
that schedule was non-zero, so "each wait is a real pause" was never the property worth
asserting — the budget is. It is ~12 minutes now, which still fits inside the daily workflow's
60-minute timeout.

**Enumerating transient failures only covers the one already seen.** The first retry matched
HTTP status errors, because a 503 was what had just happened; attempt 3 then died on an HTTP/2
transport error surfacing during body decode, and the retry never fired. The policy is a
deny-list now: everything retries except a cancelled context and a 4xx other than 429.

The observability failures are the ones worth being embarrassed about. `Options.Progress`
existed, was documented as the answer to exactly this problem, and was never wired to a writer —
so attempt 4 logged "retries fired: 0" when four had fired. And nothing printed between
`annotating with NVD…` and the result, so the only way to tell a working sync from a hung one
was watching the temporary database grow from outside the process. Both are fixed; neither was
found by a test.

The remaining gap is structural and not fixed: **a failed sync loses everything**. `Update`
builds into a temporary database and installs it only at the end, so attempts 2, 3 and 4
discarded 42, 116 and 352 minutes of completed work. Retries make a page survivable; they do
not make the run resumable. Checkpointing is what would, and it is not built.

The deeper answer is that the full pass should not be every user's problem at all. That is
*Publishing the database as an OCI artifact* in `docs/deferred-decisions.md`, whose revisit
trigger — "CI rebuild time becomes the bottleneck" — this measurement fires. grype and trivy
both work this way: a builder builds, everyone else downloads.

98% of records carry a score. An API key raises the rate limit tenfold and is supported but
not required — it does not change the seven hours, because the bottleneck is NVD's response
generation rather than the pacing.

**Measured against the live feed, 2026-08-03.** A bounded sync — `NVD_SINCE_DAYS=30`, so
CVEs modified in the last thirty days — produced **21,460 ratings** and is enough to settle
the claim, because the findings in question are recent.

`assay scan ./bin/assay`, before and after:

| | before | after |
|---|---|---|
| findings | 3 | 3 |
| unknown severity | **3** | **1** |
| `--fail-on low` | 0 | **1** |
| `--fail-on high` | **0** | **1** |
| `--fail-on critical` | 0 | 0 |

The three findings, after:

```
stdlib                          high     GO-2026-4970 unknown + NVD CVE-2026-39822 high (7.8)
stdlib                          medium   GO-2026-5856 unknown + NVD CVE-2026-42505 medium (5.3)
github.com/klauspost/compress   unknown  GO-2026-5841 - no CVE, so no join reaches it
```

That third row is the 13% arriving in a three-finding scan, exactly as this decision said it
would. It is still `unknown`, still counted in the summary, and still trips no threshold on
its own (D17).

`--explain` shows the narrowing working:

```
severity: high (7.8)   [highest of 2 sources]
  GO     GO-2026-4970    unknown          fixed 1.26.5
  NVD    CVE-2026-39822  high (7.8)       fixed -  https://nvd.nist.gov/vuln/detail/CVE-2026-39822
```

The band comes from NVD; the displayed advisory, the matched range and the fixed version all
come from the record assay actually compared against. NVD's own `fixed` is empty because NIST
published no remediation for this package, and the report says so rather than borrowing one.

**It does not touch coverage** (D20). NVD is not an ecosystem, and `Covers()` must not report
one because NVD scores exist — otherwise a package in an ecosystem this database never
ingested would stop being reported as unevaluated, which is the exact failure D20 exists to
prevent.

**The 13% stays.** 1,008 of the 8,029 unrated advisories carry no CVE at all, so no join
reaches them under any design. That is not a gap to close later; it is the honest ceiling on
this decision, and it showed up as one of the three findings in the binary scan above.

**Revised (2026-12-04, QA H5).** "What does NIST score this CVE?" was not answerable from what
was stored. NVD's API distributes more than NIST's own score: each CVSS metric names its scorer
(`source` — `nvd@nist.gov`, or a CNA's address or UUID) and whether it is that record's `Primary`
or a `Secondary` assessment, and the provider kept only the vectors, filed under `"NVD"`, the feed
that distributed them. CVE-2023-52636 carries NIST's 5.5 (Primary) beside a CNA's 8.2 (Secondary),
and the report showed one row, `NVD 8.2 high`, with no way to recover NIST's number. Each metric
is now stored as an `Assessment` beside the rating's vectors — scorer, type, CVSS version, vector,
and the base score and severity word the feed stated (D13: stored as published, the band re-derived
from the vector at scan time). `Database: "NVD"` still names the distributing feed, and the rating's
band is still the highest across all its vectors, so the gate (D25) reads exactly what it read
before: CVE-2023-52636 still trips `--fail-on high` on the CNA's 8.2, and the single-scorer control
CVE-2024-26653 is still 7.8. The attribution is display only — JSON
`findings[].ratings[].assessments` (report schema 26, additive), indented `scored by` lines under
the rating in `--explain` and in SARIF's help text. Choosing NIST's Primary over a higher CNA score
for the gate would be a different decision, and it was not made here. A database built before the
field still scans and omits the attribution; because a seeded build carries ratings forward and NVD
is fetched by window, a published database gains attribution for a CVE only when NVD returns it
again, or on a reconciliation build (`NVD_SINCE_DAYS=120`, D136).

### D28 — The database is built centrally and published as an OCI artifact

One machine builds the database on a schedule and publishes it to `ghcr.io/kun9497/assay-db`;
everyone else runs `assay db update`, which pulls it. `assay db build` still exists and still
builds from the upstream providers — it is now the publisher's command, not the default
end-user path. The artifact's tag is the schema version (`Ref` renders it as `:v8`), so a
binary only ever asks for an artifact it can read: a schema bump produces a clean "not found"
against the old tag rather than a database it would misinterpret, the same guarantee
`store.DefaultPath` already gives the on-disk layout (D5). The artifact's `DataAsOf` is its
**oldest** component's, not its newest (`oldestDataAsOf` in `dbcmd.Push`, folding both
`Meta.Providers` and `Meta.Ratings` into one minimum — a `--seed` build carries `Ratings`
forward without touching `Providers`, so a database whose advisories were just rebuilt but
whose ratings are three months old must publish the ratings' age, not the advisories') — the
same "one stale component makes the whole thing stale" rule D12 already applies within a
single database's own metadata, extended to what gets stamped on the thing that gets
published. **A scan
still never fetches** (D14) — `db update`, `db build` and `db push` are the only three
commands that touch the network on the database side, and a scan reads only what is already
on disk.

**Why this had to happen now, not later.** D27 measured a full NVD pass at about **seven
hours** — NVD generates each 2,000-record page in 114–136 seconds regardless of page size or
compression, so the cost is the API's response generation, not anything a client can tune
away. GitHub Actions caps a job at **six hours**. A scheduled workflow cannot run the build
this decision requires; it can only seed from the last published artifact and layer a bounded
window on top (`NVD_SINCE_DAYS`), which is exactly what slice 8's seeding does and why it
exists at all — publishing without it would ship a pipeline that can never populate the
artifact it publishes. The one full seven-hour pass becomes a local, manual bootstrap: build
once, push once, and every scheduled run after that seeds from what was pushed.

**A schema bump invalidates the published artifact, and the bootstrap is owed again.** The
tag *is* the schema version, so raising `store.SchemaVersion` does not migrate what is
published — it renames the thing every client asks for. `db ref` starts printing `:vN+1` the
moment the bump merges, and until someone builds and pushes a `:vN+1` artifact, `db update`
gets a clean 404 and the scheduled workflow fails with it, because its seed step reads the
same tag. That the failure is loud is the point of tagging by schema at all; the alternative
is a database the binary would misread. But it is not self-healing, and the scheduled build
cannot repair it: that job can only layer a bounded window onto a seed, and there is no
`:vN+1` seed to layer onto. So the one full local build-and-push this decision describes as
the initial bootstrap is owed **on every schema bump**, immediately after the merge — it is a
release step, not a one-time setup step. The KISA enrichment branch is the worked example: it
bumps the schema to v7 while only `:v6` is published, so merging it leaves `db update` and the
daily workflow broken until the v7 artifact is pushed.

**Why `ghcr.io`, and why it costs nothing new.** `go-containerregistry` is already a direct
dependency — the registry `Source` (D-slice 2b) already does auth, manifest handling, and
blob transfer to pull images. Publishing a database as an OCI artifact through the same
library adds no new dependency and no new protocol; it reuses `remote.Write`/`remote.Image`
and `authn.DefaultKeychain` for a second kind of content. This is also the shape grype and
trivy already use — a builder builds, everyone else downloads — so it borrows a proven
pattern rather than inventing a bespoke distribution format.

**Why the seed carries ratings only, never advisories.** `dbcmd.Update`'s seeding step copies
every `Rating` out of the seed database (`Store.EachRating`) before the provider loop runs,
but every advisory is still rebuilt from the providers on every run, seeded or not. The
alternative — copying advisories forward too — would mean an advisory upstream later marks
`withdrawn` could never be removed from a seeded database, because nothing after the seed
step ever re-examines it: D16 drops withdrawn advisories at ingestion specifically so no code
path can forget the check, and a seed that skipped ingestion would be exactly that forgotten
path. Ratings carry no such hazard — `PutRating` overwrites by key, so a stale seeded rating
for a CVE this run's providers also rate is replaced outright, and one this run's providers
did not touch (an annotator that did not run this cycle) still shows its last real value
instead of `unknown`, which is what `db status`'s `COVERED` column is for (D20, D27).

**Revised (2026-12-03, QA B8 E7 G4).** Three further refusals, each lifted by --force: — a candidate
whose BuiltAt is before that of the artifact on the same tag (not compared against the previous
schema's tag, nor when either side has no build time); — a rating source whose recorded window end
(CoversUntil, known and non-zero) is earlier than the published one's, via the always-written
manifest annotation `dev.assay.ratings-until`; — a distro:release the published end-of-life catalog
held, via the always-written annotation `dev.assay.eol-releases`. A tag without either annotation is
compared from its unpacked layer, the D60 pattern. Gives up: an upstream that really drops an
end-of-life release, or an intended rollback, now needs a force dispatch.

**Revised (2026-12-23), every loss, and the advisories' own age.** Two changes to the
comparison `db push` makes.

A failed check names every loss it found, joined with `; `, where it named the first: the
overall total, then missing providers, missing or badly renamed ecosystems, then each key that
fell, each group sorted; rating counts and rating windows by source name. For example
`advisories dropped from 20 to 1 (more than 20%); published ecosystem "Aaa:1" is missing; Bbb:1
advisories dropped from 10 to 1 (more than 20%)`, in the refusal and in a forced push's
warning. A key whose numbers are the total's own is left to the total's line only where the
published artifact counts one ecosystem, so a one-ecosystem database reads as before. What is
refused, and the exit codes, do not change.

The manifest carries `dev.assay.advisories-built-at` (RFC 3339: the database's
`AdvisoriesBuiltAt`, else its `BuiltAt`; omitted when it records neither), and a candidate
whose advisories were built before the published artifact's is refused, `--force` lifting it.
The build-time refusal of 2026-12-03 compares `BuiltAt`, which a `--ratings-only` build sets to
its own run while it carries its seed's advisories (D66): seeded from an older artifact than
the tag holds, such a build was the newer one by `BuiltAt` and would have put older advisories
over newer ones. Equal times pass, a database's nanoseconds against the manifest's whole
seconds included. A published manifest without the annotation is not compared on it, and
neither is the previous schema's tag (D60). `db update`'s own forward-only check (D169) still
compares `BuiltAt` alone.

### D29 — Enrichment is built locally, and `db push` strips it before publishing

`db build` fills the `enrichment` bucket from KISA's security notices when `KISA_ENABLE=1`
is set; `db push` empties that bucket on a staged copy of the database and then builds the
file it packs by copying that copy's **live data out** into a fresh one, so the published
bytes never held a record at all. `db update` therefore never delivers KISA's Korean text —
anyone who wants it runs a local `db build`.

**Why.** KISA's site footer reads `Copyright(C) 2026 KISA. All rights reserved.` with no
공공누리 (KOGL) mark (recorded above, under *Terms*). That restricts **redistributing** the
data, not **scanning** with it — a database built and read on the machine that fetched it is
not a redistribution. `db push` is one: it publishes to `ghcr.io/kun9497/assay-db`, a public
registry. So enrichment stays on the machine that built it, and only that local copy ever
carries it.

**The revisit trigger is the licence question resolving** — a 공공누리 mark appearing on the
site, or KISA answering directly that redistribution is permitted. When that happens,
reversing D29 is deleting the `stripEnrichment(staged)` call in `push.go` — the compaction
that follows it copies whatever is live at that point, so with the strip gone the records
simply come across — not restructuring where enrichment lives: it was put in the same bbolt
database as everything
else, keyed `(CVE, Source)` exactly as ratings are, specifically so the reversal would be
that small. A separate file or a separate artifact for KISA data was considered and set
aside for the same reason (see *Splitting KISA data into a separate artifact*,
`docs/deferred-decisions.md`) — that shape earns its cost only once the licence resolves,
and building it now would mean un-building it later if it never does.

**A failing enricher warns; it does not fail the build.** Unlike a `Provider` or an
`Annotator`, whose failure aborts `db build` outright — an unreachable OSV mirror or a broken
NVD sync must not silently ship a partial database — an unreachable KISA endpoint costs a
reader some Korean prose and nothing else: enrichment cannot change a verdict (D3), so there
is no correctness reason to withhold a database over it.

**Six distinct routes to publishing unstripped data were found during review, none by a
test.** Each is now held by one:

1. Deleting the strip call outright.
2. Pointing the strip at the live database instead of the staged copy actually being packed
   — both halves fire at once: the artifact keeps the prose *and* the builder loses its own
   copy.
3. Downgrading the strip's failure from `return 2` to a warning, so a strip that could not
   run still lets the push complete.
4. Gating the strip on `Meta.Enrichment` being non-empty instead of always running it —
   reachable whenever the bucket holds records but nothing recorded a source for them.
5. Letting `--force` override the strip's failure, the way it already overrides `db push`'s
   other refusal (narrowing published coverage). The two guards protect different things: the
   coverage guard protects a database from getting narrower, which a publisher who means it
   may choose to override; the licensing guard protects data that may not be redistributed at
   all, which nobody may override.
6. **Deleting the bucket rather than the data.** Every guard above held — the strip ran, on
   the staged copy, unconditionally, and its failure was fatal — and the published artifact
   still carried KISA's prose. bbolt's `DeleteBucket` **frees** the pages holding those
   records; it does not zero them, and `dbartifact.Pack` reads the whole file and gzips it,
   freed pages included. Measured on this branch: a database with 200 enrichment records,
   stripped in place, still yielded **546** occurrences of their text in the 131,072-byte
   result — `gunzip` on the published layer plus `strings` recovers the Korean verbatim. The
   fix is to stop deleting in place: after the strip, `store.CompactInto` copies the staged
   copy's **live** data into a fresh file (`bolt.Compact`, already a direct dependency), and a
   freed page is not a live page. The order is load-bearing — compacting first would copy the
   records across as live data.

Route 6 is different in kind from 1–5, and so is what it says about testing. The first five
are branches *around* the call; the sixth is the call not doing what its name says.
`TestPush_NeverPublishesEnrichment` could not see it, because it pulls the artifact and asks
`EnrichmentFor`, `EachEnrichment` and `Meta` — the level *above* where the data survives, all
three of which correctly answer "nothing" while the record sits in the file underneath them.
The assertion that holds it scans the **decompressed layer bytes** for the fixture's own text,
which is the same view `gunzip | strings` takes, and no assertion in it goes back through the
bucket API. Reverting to the delete-in-place strip turns that assertion red and leaves every
bucket-level test green — which is the pairing that makes it coverage rather than
documentation.

The recorded ruling is that the current shape — a strip that runs unconditionally on the
staged copy, a compaction that rebuilds the packed file from live data only, both fatal on
failure and neither bypassable by any flag — is safe to merge. The earlier version of this
paragraph said a sixth route would mean the shape of `Push` itself was the problem rather than
its branches, and would call for restructuring rather than one more guard. That is what
happened and that is what was done: the fix changed how the publishable file is *built*, and
added no sixth branch. A **seventh** route would raise the question again, and the answer that
time is more likely to be that the enrichment must not share a file with the published data
at all (see *Splitting KISA data into a separate artifact*, `docs/deferred-decisions.md`).

### D30 — An unreadable entry in `affected[].versions` is skipped and counted, not fatal

`AffectsVersion` walks an advisory's ranges first and falls back to its enumerated
`versions[]` list. When a comparison in that list failed, the whole advisory failed with it.
The two operands mean opposite things and the code conflated them:

- **The installed version** is the left operand and is constant across the loop, so an
  unreadable one really does fail every entry. Skipping on that would turn a total failure
  into a silent clean verdict. It is checked once, before the loop, and still aborts.
- **The listed version** is the right operand and is upstream data. Measured over the v7
  database, 2,411 of 1,309,665 enumerated entries (0.184%) do not parse, poisoning 154
  affected entries. One of them was enough to report a package whose own version is
  perfectly readable as unevaluable against that advisory.

A listed version that will not parse cannot be shown equal to one that will, so skipping it
concludes nothing that aborting would have concluded — it only stops the rest of the list
being thrown away with it. `AffectsVersion` returns the entries it could not read, and the
matcher records a `Skipped` against that advisory exactly as a hard failure does. **That
record is the whole safety argument**: the verdict is now reached over data that was not
read, and without it a loud miss becomes a quiet one. It fires on the "not affected" path
too, because a clean answer computed over an unread entry is just as incomplete as an
affected one.

**The comment this replaces asserted the opposite and was wrong**, which is why it survived
review: it justified failing the advisory by claiming the failure must come from the
installed version, which is exactly the case that still aborts. Reproduced directly —
installed `3.0.0`, list `["1.0.0", "0.9-stable", "2.0.0"]`, and the package comes back
unevaluable because of an entry that is not it.

**Sized honestly.** Of the 154 poisoned entries, **2** change an outcome; the other 152
gain a computed verdict and keep their incompleteness note. What those 2 are worth is
concrete: `asterix-decoder v2.6.0` against PYSEC-2021-860 went from "0 findings, 1 check
could not be completed" to a **critical (9.1)** finding, and **335** installed versions
across the two entries move the same way. The reason to take the change at that size is that
it removes a class rather than a count — new junk arriving in PyPI's enumerated lists can no
longer take an advisory down with it.

**Dropping `versions[]` when `Ranges` is present was considered and rejected.** It would have
rescued 148 of the 154 by never reading the list, and the comment being replaced claimed the
list is redundant when both exist. The data denies it: 1,390 enumerated entries across 19,939
affected entries are not covered by their own entry's ranges. Some of that is upstream
over-breadth — ALPINE-CVE-2018-6196 lists w3m 0.5.4-r0 and 0.5.5-r0 as affected while its
range fixes at 0.5.3_git20241203-r0 — but some corrects a range this walk cannot follow:
PYSEC-2009-17 carries one `introduced` and five `last_affected` events, so the window closes
at the first and only the enumerated list still names plone 3.2 and 3.3. Trading a loud miss
for a silent one is the one thing this package exists to prevent.

**Reaffirmed (2026-11-23).** An entry whose range bound cannot be read is a reported skip even when
its `versions[]` names the installed version. The list is enumerated from the same bound. Falling
through to it was measured on PyPI (QA 2026-11-20): five more hits, about 300 false positives.

**Revised (2026-12-24), a version `last_affected` names is affected.** Some records name each
affected release as a `last_affected` after one `introduced`: PYSEC-2025-128 is introduced 0,
last_affected 3.0.0, last_affected 3.1.0. The walk closes the window at the first close in
sorted order, as OSV's evaluation is written, and this entry counted on the enumerated list
to name the rest. Most such records have no list that does: of the 21 PyPI ranges of this
shape in the database of 2026-12-13, the list holds every named version in three. 36 versions
those ranges name were judged not affected with nothing counted (in 16 records: wasmtime and
wasmtime-bin, lunasvg, plone, gstreamer-plugins and others).

osv.dev was asked what it does (2026-12-24). It returned the record for each of the 99
versions a `last_affected` event names, for 12 of 14 releases below the lowest close, for none
of 12 releases lying between two closes, and for none of 18 above the highest. So the window
still ends at the lowest close, and each later `last_affected` adds the one version it names.
`InRange` now answers the same: a version that compares equal to a `last_affected` bound
that comes after the first close of its range is affected, with a reason that says the
advisory names it. A window's own close is judged by the window as before, so a close below
its open, or at a strict lower bound (QA A6), still holds nothing.
The round-3 suggestion, to let the highest close end the window, would have reported plone
3.2.1 to 3.3.x, instack 6.0.0 and others that osv.dev does not: 28 of 3,226 verdicts over the
releases PyPI lists for these packages.

Three limits of the rule. Equality is the comparer's, so 3.1 is 3.1.0. A `fixed` event names
the first version that is NOT affected, and names nothing here: osv.dev returned none of the
versions a second `fixed` names unless the list of versions held it. And a locally labelled build (`3.1.0+cu118`) is held as the
walk holds one against a `last_affected` bound, without its label (the revision of 2026-12-23);
osv.dev did not return the record for `3.1.0+local`, and the two differ there on purpose.
The shape is PyPI's alone today: the 461 Alpine ranges with several closes hold `fixed`
events only. None of the 36 versions is a release PyPI serves at present, so this reaches a
private index or an SBOM that names an upstream version.

### D31 — An apk letter may carry a numeric patch level, and it follows apk-tools 2.x

The apk grammar gains exactly one production — digits, once, immediately after the single
letter:

```
digits ('.' digits)* [ letter [digits] ] ('_' suffix [digits])* ['~' hexhash] ['-r' digits]
                              ^^^^^^^^
```

`libretls 3.3.3p1-r3`, `sudo 1.7.4p6-r0`, `py3-* 0.12.5a0-r0` and `2.1a15-r17` are all real
Alpine package versions that the earlier grammar refused.

**The two apk-tools majors disagree, and 2.x is the one to follow.** apk-tools 2.x parses
these: `next_token()` carries an explicit `*type == TOKEN_LETTER && isdigit(...)` clause
emitting `TOKEN_DIGIT`, and its demotion whitelist names that transition. apk-tools 3.x
rejects them — `token_next()`'s digit case lists only `INITIAL_DIGIT`, `DIGIT` and `SUFFIX`
before `default: goto invalid` — and asserts so in its own vectors (`!0.1a1`, `!0.1bc1`).

Three facts decide it. Every *released* Alpine ships apk-tools 2.14.x; only edge ships 3.x.
Alpine ships the versions regardless. And 3.x's rejection is not a safe conservatism: both
sides of `3.3.3p1-r3` vs `3.3.3p1-r2` reach `TOKEN_INVALID` at the same offset, so
`apk_version_compare_fuzzy` returns **EQUAL** and an unpatched host reads as fixed.
Emulating 3.x here would import that.

**Two properties of the new token are load-bearing.** It is an `apkDigit` — the kind 2.x
uses — and the ordinal matters against `apkSuffix` and `apkRevisionNo`. And it is exempt
from `apkDigit`'s leading-zero string-sort branch: in 2.x that rule belongs to
`TOKEN_DIGIT_OR_ZERO`, the state entered after `.`, while a post-letter digit is a plain
`TOKEN_DIGIT`. So `1.0a01 == 1.0a1`, where a string sort would call them different.

**The hard constraint holds structurally, not statistically.** The new branch can only fire
when a digit immediately follows the letter, and every such string fails the current parser
at its trailing-input check. No version that parses today can reach it, so no ordering that
is correct today can change. apk-tools' own 738-comparison vector file still replays with
736 agreements, 0 mismatches and the same 2 recorded divergences.

**Scope discipline.** apk-tools 2.x accepts more than this rule does, and the extra is bugs
rather than versions: its digit loop accepts an *empty* run, so `1.18.-r2` and `0.8.21.r2`
parse there and the second sorts **above** the `0.8.21-r2` it is a typo for. A second letter
(`1.0a1b2`) and a dot after the patch level (`1.0a1.2`, which 3.x asserts invalid) stay
errors too. The rule is "a letter may carry a patch level", not "be bug-compatible with 2.x",
and the invalid-input table holds that line by name.

**One new over-acceptance, taken knowingly.** `~hash` is a 3.x feature this parser already
implements, so the combination `1.0a1~abcd` is now accepted by neither reference — 2.x has no
hash token and 3.x has no post-letter digit. It appears in no APKINDEX, secdb file or OSV
bound measured. This parser was already a 2.x/3.x hybrid; the combination is the cost of
that, and it is recorded rather than guarded.

**Measured effect.** apk range bounds that will not parse fell from 61 to **39** (30 packages
to 17), and enumerated apk versions that will not parse fell to **zero** — D31 removes the
whole Alpine share of the D30 problem. On an `alpine:3.14` inventory carrying
`libretls 3.3.3p1-r2` and `sudo 1.8.1p1-r0`, the scan goes from **0 findings and 9 checks
that could not be completed** to **6 high-severity findings and none skipped**, including
CVE-2022-0778 and CVE-2019-14287. CVE-2021-3156 correctly stays absent: 1.8.1p1 is below its
`introduced` bound of 1.8.2, which is a comparison that could not even be attempted before.

**The footprint is EOL-skewed and that is worth saying.** The 29 affected APKINDEX entries
are 13 from v3.14/main and 16 from v3.19/community; scanning v3.20, v3.21 and v3.22 across
main and community — 69,893 entries — finds **zero**. libretls is `3.7.0-r2` now. This rule
matters for scanning old images, which is most of what a vulnerability scanner is pointed at,
and it will not grow.

**Two surviving mutations, both verified equivalent rather than untested.** Typing the token
`apkInitialDigit` instead of `apkDigit` leaves the table green: the post-letter token sits at
index 2 or later, `apkInitialDigit` only ever at index 0, and a dotted `apkDigit` can never
align with it because the letter position resolves the comparison first — so ordinals 0 and 1
answer alike everywhere reachable. Likewise `ta.postLetter || tb.postLetter` versus `&&`: the
two flags cannot disagree, for the same reason. Substituting `apkSuffixNo` or `apkRevisionNo`
*does* turn the table red, which is what makes the ordinal claim tested rather than asserted.

**A gap in the upstream check, recorded so it is not mistaken for coverage.** The vector
harness reads only three-field comparison lines, so apk-tools master's validity assertions
(`!0.1a1`) are skipped. The deliberate divergence from 3.x is therefore invisible to the
strongest test this package has, and rests on the reasoning above rather than on that replay.

### D32 — A bare short semver core is a shorthand, padded with zeros

`parseSemVer` pads a core of one or two identifiers to three — but only when the string
carried no pre-release and no build suffix. Everything else is unchanged: leading zeroes
still rejected, four or more identifiers still rejected, non-numeric identifiers still
rejected.

This is verbatim `golang.org/x/mod/semver`'s documented exception — *"recognizes vMAJOR and
vMAJOR.MINOR (with no prerelease or build suffixes) as shorthands"* — and govulncheck already
relies on it to read these same bounds. The data needs it: `github.com/canonical/lxd` is
written at `4.0`, `6.0` and `6.5`, npm's `next` at `13.0`, `github.com/cosmos/cosmos-sdk` at
`0.46`, `github.com/esm-dev/esm.sh` at a bare `136`.

**The bare-form restriction is the rule, not a detail.** `parseSemVer` strips build and
pre-release off the string *before* it splits the core, so by that point `4.0` and `4.0-rc.1`
are indistinguishable; the flag has to be recorded on the way past. Both references refuse
the suffixed form — x/mod's `IsValid` is false for `v4.0-rc1` and `v4.0+meta`, and
node-semver refuses them in strict and loose alike — so padding them would be an invention
neither makes.

**The two references disagree about the bare form, and x/mod is the right one here.**
node-semver rejects `4.0` as a *version* in strict and loose both; it accepts it only as a
*range expression*, where `13.0` means `>=13.0.0 <13.1.0-0`. That reading does not apply:
an OSV `SEMVER` range event is a single version, not npm range syntax. `fixed: "13.0"` means
the release 13.0.0, which is what x/mod's shorthand and node-semver's own `coerce` both
produce. The same rule is therefore right for the Go and npm ecosystems even though one of
the two references would refuse the string outright.

**Leading zeroes were considered and deliberately not adopted.** `19.03.0` (docker/cli, via
GHSA) and `4.072` (neuvector/scanner) stay errors. node-semver throws on `4.072` even under
`loose`, and accepting the shape without also stripping the zeros would be worse than
refusing it: `compareNumeric` orders digit strings by length first, so `4.072` would sort
*above* `4.72` while denoting the same release. That is a silent reordering, which is the
trade this slice exists to avoid. `github.com/docker/cli` therefore remains a loud skip.

**Four or more identifiers stay an error** for the opposite reason to the padding: coercion
would read `1.2.3.4` as `1.2.3`, discarding a component rather than supplying a missing one.

**The OSV sentinel is excluded by name.** `"0"` is a bare one-identifier core and would
otherwise pad to `0.0.0`, which is not what it means — the range layer resolves it to
negative infinity, and a `0.0.0` reading sorts *above* every `0.0.0-prerelease` build and
would drop them out of the window. That protection used to fall out of the three-identifier
check for free, so relaxing that check has to restore it deliberately. This was found by the
existing invalid-input test, which listed `"0"` with exactly that reasoning already recorded.

**The hard constraint holds structurally.** Padding fires only where the parser errors today,
so no version that parses now can change its comparison key or its ordering against any
other.

**Measured effect.** semver range bounds that will not parse fell from 96 to **40** (42
packages to 19); what remains is the leading-zero family and genuinely malformed strings like
`2.10-rc2` and `9.6.0b1`. On an inventory of `lxd v5.0.2`, `cosmos-sdk v0.45.9` and
`next 12.3.0`, the scan goes from **29 findings with 8 advisories unevaluable** to **34
findings and none skipped** — including `next` reaching CVE-2025-29927, which is critical.

Six mutations verified red: dropping the padding, dropping the bare-form guard, dropping the
sentinel guard, padding with `1` instead of `0`, padding only two-identifier cores, and
letting a four-identifier core through.

### D33 — The narrowest KISA notice wins, and its breadth is disclosed

Enrichment is keyed `(CVE, Source)` and every KISA record carries the same source, so a CVE
named by two notices kept whichever page arrived last. Measured live on 2026-08-06, `convert`
produces **20,315** records for **18,524** CVEs: **1,791** were being decided by page order,
the tie-break D25 forbids in as many words.

The winner is now the notice naming the **fewest** CVEs, ties broken on the notice URL. The
tie-break is arbitrary on purpose — the point is that it is a rule at all rather than a
property of the network.

**Selection happens in the provider, not the store.** Only the walk knows how many CVEs each
notice named, and the rule needs the whole corpus: emitting as pages arrive cannot know a
narrower notice is still to come. So nothing is emitted until the walk finishes, and a walk
that fails part-way emits nothing rather than winners chosen from the half it read — which
would be the arrival-order defect again, wearing a rule.

**This is not the store's job, and D13's usual argument does not apply.** Lossless storage
exists so that adding a field later does not mean rebuilding — and enrichment is rebuilt from
scratch on every `db build` in under a minute, never carried forward by a seed. The rebuild
D13 protects against costs nothing here, so keeping the losers would buy nothing.

**The roundup problem is disclosed, not solved, and the measurement is why.** The expectation
recorded when this slice opened was that narrowest-wins would remove the arrival-order
dependence *and* the roundup dilution together. Only the first is true. After selection,
**12,972 of 18,524 records (70%)** still come from a notice naming more than twenty CVEs, and
only **822 (4%)** come from one naming that CVE alone — because for most CVEs the monthly
bulletin is the **only** notice that names them. There is nothing narrower to prefer.

So the mitigation is disclosure. `Enrichment.Claims` records how many CVEs the notice named,
`--explain` prints `scope: this notice covers N vulnerabilities, not only this one` above one,
and the JSON document carries `claims` (schema 3). Without it a bulletin naming a thousand
CVEs and prose written about this one render identically, and the reader has no way to tell
which they are looking at. **Dropping wide notices outright was rejected**: it would discard
70% of the corpus, including the only Korean text those CVEs have, to fix a presentation
problem.

**`Provenance.Records` reports what the database will hold**, not what `convert` produced.
Reporting the larger number would over-claim by exactly the records selection discarded,
which is the thing being fixed (D20's rule, applied to the enricher).

**A third defect turned out not to be one.** 2,202 records (12%) carried a summary beginning
from the no-overview fallback, which read as a parser failure. Measured against 100 live
notices: the exact `□ 개요` heading is present in 65, a looser `□ …개요` form finds 67, and
the remaining 33 have no overview section at all. The fallback is the correct answer for
those, not a miss, and widening the heading match buys two notices in a hundred for a
false-positive risk on every one. Left alone deliberately.

Six mutations verified red: first-notice-wins, last-notice-wins, widest-wins, treating an
unreported breadth as narrowest, reporting the pre-selection count as `Records`, and never
populating `Claims`. The report fixture sets `Claims` to a value that appears nowhere else in
it, because an int left at its zero value lets a renderer that never reads the field produce
byte-identical output.

### D34 — A leading zero in a semver core is normalized away, not refused

A core identifier with a leading zero is accepted and trimmed: `19.03.0` compares equal to
`19.3.0`. This is node-semver's loose mode, verified against 7.8.1 —
`SemVer("19.03.0", {loose:true}).version === "19.3.0"` and
`eq("19.03.0", "19.3.0", {loose:true}) === true`.

**Acceptance and normalization are one rule, not two.** D32 declined to accept the shape
precisely because accepting it alone would be worse than refusing: `compareNumeric` orders
digit strings by length before value, so `4.072.0` would sort *above* `4.72.0` while denoting
the same release — a silent reordering in place of a loud skip. Trimming is what makes the
acceptance safe, and the test table carries the pair whose lengths differ and whose values
agree, because that is the only shape that can tell the two apart.

**A deliberate divergence from `golang.org/x/mod/semver`, which refuses a leading zero
outright.** `19.03.9` is a real Docker tag that Go's own version rules cannot express — part
of why docker is carried as `+incompatible` in the first place — and the string reaches this
code as a GHSA range bound describing a release, not as a module version anything resolved.
Following x/mod here would mean `github.com/docker/docker`, `github.com/moby/moby` and
`github.com/docker/cli` stay permanently unevaluable, which is a worse answer than the one
node-semver gives.

**Not extended to D32's shorthand.** `4.072` and `01.0` stay errors. The two rules come from
different references and neither applies both at once: node-semver's loose *parser* needs
three identifiers and throws on `4.072`, and x/mod's shorthand needs no leading zero. Only
`coerce()` reads `4.072` as `4.72.0`, and coerce is a lossier entry point that also silently
truncates `1.2.3.4` to `1.2.3`. Pre-release identifiers keep the spec's own §9 rule for the
same reason: nothing in the data asks for more.

**Chosen over pep440 leniency on frequency, not on count.** The pep440 residue is larger — 45
bounds against semver's 40 at the time — but it sits on `buildbot`, `trac`, `neutron` and
`asterix-decoder`, packages a real inventory rarely carries. The semver residue sat on
`docker/docker`, `moby/moby`, `go-redis`, `argo-cd` and `grafana`. A bound is worth what it
costs when it fires, and these fire.

**Measured effect.** semver range bounds that will not parse fell from 40 to **12**, across 19
packages to **11** — a larger drop than the bound count suggests, because `19.03.x` recurs
across many docker and moby advisories. `assay` scanning its own binary now reports **no
unevaluated packages at all**, where before it skipped `github.com/docker/cli`;
`v29.5.3+incompatible` is correctly not a finding against a range bounded at 19.03.

What remains is genuinely malformed rather than merely unconventional: `9.6.0b1` (go-redis),
`2.10-rc2` (argo-cd) and `3.0-beta1` (grafana) are missing the hyphen semver requires,
`2018-05-19` is a date, and `1.0.25.1` and `0.4.4.3` carry four identifiers. Guessing where a
hyphen belongs is a different decision from reading a zero-padded number, and there is no
reference to follow for it.

Five mutations verified red: refusing leading zeros again, accepting without normalizing,
dropping the padded-core guard, trimming an all-zero identifier down to nothing, and allowing
leading zeros in pre-release identifiers.

### D35 — Name whose data is unreadable, and repair one documented typo at ingestion

96 range bounds across the three comparers still will not parse. Every one of them sits in a
range that carries another bound that does, so the question was never "is there information"
but "what may be concluded from it". Two changes, and one option rejected on the data.

**Say whose data is at fault.** A malformed advisory bound and an unreadable installed
version both rendered as `not evaluated`, and they mean opposite things to a reader: the
first is nothing they can act on, the second is usually their own inventory. The two are
already separated structurally — `sortEvents` validates every bound before the walk begins,
and it selects the field to validate with the same introduced/fixed/last_affected precedence
the walk uses to select the field to compare — so a failure inside the walk can only be the
installed version. That invariant was load-bearing and unwritten; it is now stated where both
halves can see it, because giving `eventVersion` a different precedence would send an
unvalidated bound into the walk and make the message blame the package for the advisory's
defect.

```
libdwarf 0.5.0-r0 (ALPINE-CVE-2015-8538):
  the advisory's range bound "1999-12-14" could not be read: …
github.com/gogo/protobuf 1.3-broken (GHSA-c3h9-896r-86jm):
  this package's own version "1.3-broken" could not be read, comparing it against
  the advisory's fixed bound "1.3.2": …
```

The matcher's `comparing <version>:` prefix went with it: the package and its version already
head the rendered line, and prefixing every message with the installed version put that string
in front of the ones whose cause is the advisory — the confusion being removed.

**Repair `.rN` to `-rN` for Alpine, at ingestion.** Measured on the v7 database this is
**11** bounds and every apk `fixed` failure there is one of three strings — `0.8.21.r2`
(irssi, 6), `10.2.24.r0` and `10.2.22.r0` (mariadb, 5) — on Alpine v3.3 through v3.8.

It happens at ingestion for D16's reason, so no query path can forget it, and **not** in the
comparer for D31's: apk-tools 2.x does parse `0.8.21.r2`, through a tolerance for empty digit
runs, and orders it *above* the `0.8.21-r2` it is a typo for. Teaching the grammar about the
string would mean adopting that ordering or contradicting the only reference that reads it at
all. Calling it a typo and repairing the datum is the honest description of what is happening.
D31 already recorded that reading, in this document and in the invalid-input table, so this
asserts nothing new.

Two guards carry it. The original must not parse, so nothing already valid is ever rewritten;
and the replacement must parse, so a failed repair leaves the original in place and the error
still names what upstream published rather than something this code invented.

**This does write something upstream did not publish**, which is a real cost against D13. The
alternatives were worse for eleven bounds on two EOL packages: storing both forms complicates
every reader, and threading a repair count out through `Convert`, `Fetch` and the `Provider`
interface is three signature changes. What it gets instead is that the rule is one
substitution in one pure function with the affected set pinned by a table — "what did this
change?" is answerable by reading rather than by trusting. If the repaired set ever grows past
a handful, or a second substitution is proposed, that trade stops holding and the count has to
be plumbed.

**Partial evaluation was considered and rejected on the data.** The obvious rule — treat an
unparseable `introduced` as `0`, since widening a window cannot cause a false negative — is
refuted by the largest single case. Alpine's imagemagick records, 18 occurrences, carry
`introduced 7.0.0-0` (unreadable) beside `fixed 6.9.6.8-r0` (fine): the introduced bound is
*above* the fixed one. Rewriting it to `0` does not widen the window, it inverts it, from
`[7.0.0, ∞)` to `[0, 6.9.6.8)` — losing every 7.x version it was written to cover. The same
objection defeats the more careful version, "answer only when the parseable bounds force the
answer": for imagemagick 7.0.1 the range as written does force *not affected*, and that is a
confident wrong answer, which is the one thing this tool exists not to give.

So 28 apk bounds, 45 pep440 and 12 semver remain loud skips, which is the correct behaviour
for data with no reading. Six mutations verified red; two survive as equivalents, documented
in `repair.go`: no valid apk version can contain `.r` at all, so the already-parses guard can
never change an answer, and `Index` for `LastIndex` cannot either once the second guard
rejects a repair that leaves a later `.r` behind.

**Revised (QA 2026-11-02).** The installed-version half of this decision had a hole: the
walk's `atLeast` resolves the `0` sentinel without a `Compare`, so an installed version no
comparer can read -- dpkg's empty `Version`, `(none)`, a malformed string -- walked through
every open-ended range to *affected*, with Evidence naming a comparison nobody made, and that
hit then masked the readable sibling range's refusal. `AffectsVersion` now compares the
installed version with itself once, before any range is walked, and refuses it with the
target's cause (D9's skipped-with-a-count; D30's left-operand check, moved up so both paths
share it). An entry with neither ranges nor versions is still clean without error. In the same
pass the malformed-range guard was widened: it fired only when no event carried any bound, so a
range of closing bounds with no `introduced` walked to a silent *not affected*; the OSV schema
requires an `introduced` per range, and such a range is now `ErrInvalid` like the bound-less
one. Verified at the matcher (an unreadable version against an open and a fixed advisory: two
skips with the target's cause, no finding; a readable one is judged) and at the range (open
only, fixed-then-open, open-then-fixed all refused; fixed-only and last_affected-only invalid;
the open sentinel range still walks).

### D36 — Incompleteness carries a cause, and the gate can be narrowed to what you can fix

D35 put *whose data is unreadable* in the message. D36 puts it in the type, because a CI
policy deciding whether to fail a build cannot match on prose — and the prose changed one
decision ago, which is the argument in miniature.

`matcher.Skipped` gains `Cause`, one of three:

| cause | means | can the caller act? |
|---|---|---|
| `target` | a version in the scanned artifact will not parse | yes |
| `advisory` | a bound or listed version in the vulnerability data will not parse | no |
| `coverage` | this database or this build does not handle the ecosystem (D20) | sometimes — `db update` |

The classification comes from the `version` package rather than from a string match:
`version.CauseOf(err)` answers `CauseAdvisoryData` or `CauseTargetVersion`, carried on a
wrapper type whose `Error()` delegates, so D35's wording is untouched and this is purely a
second channel for the same fact. An error the package did not classify reports
`CauseUnknown`, deliberately not one of the two real answers: a new error site that forgets
to classify itself has to show up as unknown rather than silently joining whichever side the
zero value names.

**The gate is added, not changed.** `--fail-on-incomplete` keeps meaning "anything went
unchecked", because exit codes are contract (D11) and quietly narrowing an existing flag
would stop failing pipelines that rely on it. `--fail-on-incomplete=target` is the narrow
form, and `=any` spells out the default so a pipeline can say which it means rather than
relying on the bare form continuing to mean the broad one. An unrecognized scope is an error,
not a silently disabled gate.

**Why the narrow form has to exist.** 85 range bounds in the live database are malformed
upstream data — `1999-12-14` as a version, `7.0.0-0` in an Alpine record, `9.6.0b1` missing a
hyphen — and no amount of fixing the scanned artifact changes any of them. A pipeline gated on
`--fail-on-incomplete` that meets one of those is red on every run until somebody turns the
gate off, and **a gate that gets turned off protects nothing.** Measured on `libdwarf 0.5.0-r0`
against the v7 database:

```
--fail-on-incomplete           exit 2     (an advisory bound nobody can fix)
--fail-on-incomplete=target    exit 0     (nothing wrong with the scanned artifact)
```

...and on an SBOM carrying `github.com/gogo/protobuf 1.3-broken`, `=target` exits 2.

`Summary.TargetIncomplete` carries the count and `SkippedRecord.cause` carries the per-record
value (report schema 4), so a policy that wants only its own broken input filters on
`.cause == "target"` rather than on the reason text. `TargetIncomplete` cuts across both
existing counts rather than being a subtotal of either — a whole-package skip the caller
caused must gate too, and a gate reading `IncompleteChecks` would miss it.

**An unclassified error maps to `advisory`, not `target`.** The conservative direction is the
one that does not tell someone their input is broken when we do not know that, and it also
keeps an unclassified error inside the default gate rather than quietly outside it.

Nine mutations verified red, including both directions of the mapping, tagging the uncovered
ecosystem as the caller's fault, counting every skip as the target's, reading
`IncompleteChecks` in the narrow gate, `=target` setting the broad flag, and accepting an
unknown scope silently. One initially survived — stripping the cause tag off the advisory-bound
error, which the matcher's conservative default made invisible. It is now held by asserting
`CauseOf` in the `version` package directly, since that answer is that package's contract
regardless of what any caller defaults to.

### D37 — KISA enrichment is on by default, and the publish workflow turns it off

D29 made `KISA_ENABLE` opt-in and gave a reason: the data may not be redistributed, so an
off-by-default flag is the honest shape for something a user has to choose to hold. That
reasoning protected the wrong person. `db push` strips enrichment either way, so an opt-in
flag never guarded redistribution — it only guarded against *having* the feature, and the
person it kept it from was the one who wanted it and forgot the variable. This project exists
to attach KISA's Korean prose to findings; that was off by default for everyone including its
author, which is how the question came up.

So the default flips. `db build` fetches KISA unless told not to, and `KISA_ENABLE=0` is how
you tell it. Nothing about D29 changes: `db push` still strips, `db update` still never
carries it, and the artifact is still byte-identical to what it published before.

**The publish workflow sets `KISA_ENABLE=0`, and that is the point of the flag now.** Turning
enrichment on there would mean 41 requests to a public-sector service, every day, for data
`db push` deletes seconds later — worse than pointless, since the cost lands on somebody
else's servers.

**The off switch had to be built before the default could move.** The shape being replaced was
`os.Getenv(name) != ""`, under which `KISA_ENABLE=0` means **on**. That was survivable while
both flags were opt-in and nobody had a reason to write a falsy value, and it stops being
survivable the moment a workflow depends on "0". `envFlag` reads `1/true/yes/on` and
`0/false/no/off`, case-insensitively and whitespace-trimmed, because YAML quoting varies and
`KISA_ENABLE: "0"` must not arrive as `" 0 "` and mean the opposite.

**An unrecognised value warns and takes the default rather than failing.** This is a database
build, not a scan: refusing to start over a malformed environment variable would trade a fetch
nobody wanted for a build nobody got. The warning names the variable and the value, on stderr
with the rest of the build's diagnostics.

**NVD stays opt-in**, now through the same reader. Its gate is about cost — a full pass is
about seven hours — and starting one nobody asked for is a different kind of surprise from a
fetch that takes a minute. Sharing `envFlag` means `NVD_ENABLE=0` now works too, which it did
not before.

Seven mutations verified red: KISA back to opt-in, NVD flipped to default-on, `"0"` no longer
disabling, case sensitivity dropped, whitespace not trimmed, an unrecognised value disabling
instead of defaulting, and the warning removed.

### D38 — `requirements.txt` is read, and only the lines that name one version become packages

D26 left it unread and gave the reason: `Django>=3.2` is a constraint, not a version, and
putting a range inside an advisory range would quietly answer "not vulnerable" for anything
unpinned. That reasoning is intact. What changes is the conclusion drawn from it — refusing
the *file* to avoid guessing at *some lines* threw away the ones that need no guessing.

A line becomes a package iff its specifier set is a **single** clause whose operator is `==`
(with no `*`) or `===`. Everything else is counted, named, and left unevaluated.

**A requirements file is a list of pip install arguments, not a manifest** — pip's own
framing, and the reason a parser built on PEP 508 alone is already wrong. The grammar is
argparse *around* PEP 508: options, includes, editable installs and bare paths share the file
with requirement specifiers, and each has to be recognized in order to be refused honestly.
pip's preprocessing order is reproduced rather than approximated — join continuations, then
strip comments, then drop empties — because reversing the first two lets a trailing comment
swallow the backslash and glue two requirements into one.

**`#` starts a comment only at line start or after whitespace.** pip's own `COMMENT_RE` is
copied rather than approximated with `strings.Index`, which would destroy `#egg=`,
`#subdirectory=` and `#sha256=` fragments mid-URL.

**`==3.2` is a pin and `==3.2.*` is not.** PEP 440 zero-pads the release segment before
comparing and PyPI normalizes on upload, so `3.2`, `3.2.0` and `3.2.0.0` are one release, not
three — `==3.2` names exactly one and reaches neither `3.2.1` nor `3.2.0.post1` nor `3.2a1`.
The wildcard form is a prefix match: a range wearing an `==`.

**Multi-clause sets are refused even when they do pin.** `Django==3.2,!=3.2.1` really does
name one version. Admitting it means admitting multi-clause sets, and the first draft of that
rule — "exactly one `==` clause, all others `!=`" — let `foo==1.4.*,!=1.4.1` through, because
the wildcard exclusion had been written into the single-clause branch only. A review found it;
a rule with no multi-clause case cannot have it.

**This follows pip-audit, not syft.** syft's `guessVersion` rewrites `*` to `0` and takes the
*maximum* of a `>=` bound, inventing a version the file never stated. trivy gates on the
operator. pip-audit — from PyPA itself — refuses an unpinned requirement and reports it as a
skipped dependency. A fabricated version is a confident wrong answer in both directions: too
low and a fixed package reads as vulnerable, too high and a real vulnerability reads as fixed.

**Environment markers are dropped, not evaluated.** Evaluating `python_version < "3.8"` needs
the environment the code will *run* in, and all this process has is its own — so a marker that
is false here says nothing about the deployment. Reporting a package a marker excludes is a
false positive, which is loud; refusing every marked line is a silent gap in a shape the corpus
shows is common. `${VAR}` is refused outright for the same reason inverted: pip expands it from
its own environment at install time, and expanding it here would invent a version.

**Includes are components, not options.** `-r base.txt` is reported as unevaluated rather than
ignored. A file whose every line is an include would otherwise catalog nothing and report a
clean scan — the shape a review measured at 1.8% of a sampled corpus, and exactly the silent
miss D26 exists to prevent.

**What could not be used is named, not only counted.** "3 package(s) with no version to
compare" does not say which three, and pinning them is the action being asked for:

```
not pinned: requirements.txt: flask>=2.0 (not pinned to one version: >=2.0)
not pinned: requirements.txt: -r base.txt (includes another requirements file, …)
```

**And it closes a hole D36 left.** `--fail-on-incomplete=target` counted only the matcher's
skips, so the cataloger's own — a component with no usable version or no purl, which is the
scanned artifact's data by construction — reached no gate. An unpinned requirement is the
clearest case that flag exists for, since "pin it or give us a lockfile" is precisely an action
the caller can take. `SkippedUnsupportedEcosystem` stays out: that one is assay's coverage.

**Measured.** A seven-line requirements.txt against the live database: **23 findings** where
before there were none, three lines named as unpinned, `--fail-on-incomplete=target` exiting 2
until they are pinned and 0 once they are.

Eleven mutations verified red, including the wildcard admitted as a pin, multi-clause admitted,
the naive comment cut, an environment variable silently accepted, `-r` treated as an option
rather than a component, unusable lines counted but not named, options counted as components,
requirements.txt returned to unread, cataloger skips dropped from the target scope, an
unsupported ecosystem added to it, and the disclosure removed.

**Revised (2026-12-03, QA C6 H2 H7 H11).** The parser follows pip's own reading in four more places:
optparse's attached short-option values and unique long-option prefixes are recognized (so an
include is still counted, never ignored); a line that is only a comment never continues, as in pip's
join_lines; PEP 508's parentheses around a specifier set are removed before the single-clause rule
applies; and the file is decoded by its BOM (UTF-8, UTF-16LE/BE), while UTF-32 and truncated UTF-16
are reported not read. D38's rule itself is unchanged: an include is still not followed.

**Revised (2026-12-23), lines end where Python ends them.** The file was split at line feeds
alone. pip reads it with `str.splitlines()`, which also ends a line at a carriage return,
takes CR LF as one ending, and ends one at VT, FF, FS, GS, RS, the next-line mark and the
line and paragraph separators. A file written with bare carriage returns was therefore one
line: `# pinned`, CR, `requests==2.20.0` was a comment and no package. Lines now end where
Python ends them. The text is walked by character, so a byte 0x85 inside another character
ends nothing, and a UTF-16 file goes through the same split.

### D39 — There is no upstream vector file for semver or PEP 440, and the hand tables are stronger than the corpora that exist

The apk comparer replays apk-tools' own 738-comparison vector file, and that replay caught a
defect the hand-written table had missed. semver and pep440 had no equivalent, which made them
look like the weakest of the three. **They were not, and this decision is mostly the
measurement that says so.**

**No conformance corpus exists.** There is no semver equivalent of `JSON-Schema-Test-Suite` or
`yaml-test-suite`; every implementation carries its own table, and the semver specification
repository is eleven files of which none is a fixture. Recorded so the negative result does not
have to be rediscovered.

**`golang.org/x/mod/semver` is a silently wrong oracle.** It implements *Go module* semver,
where the leading `v` is mandatory: `IsValid("1.2.3")` is false, and x/mod then orders every
invalid string as equal to every other — so `Compare("1.2.3", "1.2.4")` returns **0** where this
package returns -1. Not an error, an ordering. OSV's SEMVER bounds carry no `v` prefix, so the
class is not exotic: measured over 5,546 real strings, **1,143 (20.6%)** are accepted here and
rejected there. Importing it would also make a third direct dependency, but that was never the
deciding objection.

**packaging's `VERSIONS` list is blind where it matters most.** 92 entries yielding 4,186
ordered pairs — and only **four distinct release strings** among them (`1.0`, `1.0.1`, `1.1`,
`1.2`). Verified by mutation: a comparer that compares release segments **lexically** passes all
4,186 pairs and still says `1.9 > 1.10`. That is the most common false negative in version
comparison and exactly what a scanner meets — an advisory bounded at `< 1.10.3` against an
installed `1.9.x`. This package's own table already carries `{"1.10", "1.9", 1}`. Replaying a
corpus weaker than the table it would check is worse than not replaying it.

**What was added anyway, and what it is worth.** node-semver's `comparisons.js` is replayed
under the existing build tag: 31 pairs, ISC, parseable with one regex because the file is a pure
array literal — unlike its sibling `invalid-versions.js`, which needs a JavaScript engine. Its
`equality.js` is inverted into a **negative** fixture, because 31 of its 37 entries are npm
input-normalisation cases (leading whitespace, an `=` prefix, `v 1.2.3`) that a scanner's
comparer must refuse rather than accept. And both specifications' own ordered chains are
transcribed offline — 55 semver pairs and 136 PEP 440 pairs, every pair rather than only
neighbours, with antisymmetry asserted alongside.

**Measured yield: zero.** Every one passes on first run, and mutation says why — the pre-release
rank inversion, numeric-versus-alphanumeric rank, build metadata as a tiebreaker, the `=` prefix,
epoch, post/dev order and dev rank are each caught by the *existing* table as well as by the new
ones. Nothing added here catches anything the hand tables did not already catch.

They are kept as a **tripwire, not as coverage**: node-semver is the dialect D34 deliberately
follows, so the replay fires if npm adds a case this package gets wrong or if a future edit
diverges from it — and its divergence list is empty rather than counted with a tolerance, so the
first divergence is a decision somebody writes down. The offline chains cost no network and
check transitivity, which a table of independent pairs does not.

The README line calling these two "the weakest point of the three" is corrected: the weakness
was an untested assumption about the tables, and testing it is what this decision did.


### D40 — The Debian comparer is a transliteration of dpkg, checked against dpkg

`internal/version/deb.go` is a line-by-line transliteration of `verrevcmp` and `parseversion`
(dpkg's `lib/dpkg/version.c` and `lib/dpkg/parsehelp.c`), not an interpretation of
deb-version(7). The two agree, but the algorithm is the normative artefact and the prose is
loose exactly where it matters.

**Debian is the ecosystem where a subtle ordering bug is most likely and most costly.** `~`
sorts BELOW the end of a string, which no other ecosystem does:

```
1.0~~  <  1.0~~a  <  1.0~  <  1.0  <  1.0a
```

Getting it backwards makes every backport and release candidate compare on the wrong side of
its own base — `1.2.3-4~bpo11+1` reading as newer than `1.2.3-4` is a silent miss on exactly
the systems that took the security fix. Two more rules break intuition: every letter sorts
below every other punctuation mark (`1.0z < 1.0.0`, because `z` ranks 122 and `.` ranks 302),
and leading zeros are stripped from digit runs before comparison, so `1.09` and `1.9` are one
version.

**The oracle is the real dpkg binary, not a file.** dpkg ships no machine-readable vector file
— its vectors live inside a Perl test module and a C unit test — but `dpkg --compare-versions`
is on every ubuntu-latest runner, which is a better oracle than a file and costs no network.
Unlike the apk replay it has **no known-divergence list and must not grow one**: apk falls
back to a string sort for input it cannot parse, a guess this project deliberately refuses,
while dpkg either parses a version or rejects it. A disagreement is a defect.

Alongside it: 39 table rows (upstream dpkg vectors plus real strings from `debian:bookworm`,
`gcr.io/distroless/base-debian12` and Ubuntu 24.04), 14 invalid inputs, 15 valid-but-unusual
shapes, and the Policy chain over all 66 pairs with transitivity and antisymmetry.

**Three rows of that table were wrong on first run and the comparer was right every time**:
`1.2.3` equals `1.2.3-0` (dpkg strips the revision's leading zero, leaving both empty),
`1.0-2-3` is valid under the last-hyphen split, and `+b1` sorts BELOW `+deb11u1` because `b`
ranks 98 and `d` ranks 100.

### D41 — The version compared is the one belonging to the name that reached the advisory

D8's comment said indirect matching needed no version adjustment, "because an Alpine binary
package carries its source package's version". Debian breaks that, and the break is
systematic rather than exotic:

| binary | binary version | source | source version |
|---|---|---|---|
| `bash` | `5.2.15-2+b13` | `bash` | `5.2.15-2` |
| `bsdutils` | `1:2.38.1-5+deb12u3` | `util-linux` | `2.38.1-5+deb12u3` |

A binNMU rebuilds a binary without touching the source, and the second row drops an epoch the
binary carries. **13–15% of Debian packages differ this way**, against about 1% on Ubuntu —
Debian binNMUs where Ubuntu rebuilds with a new revision — so a fixture built only on Ubuntu
would exercise it about once.

OSV's Debian advisories are source-keyed and carry SOURCE fixed versions; every packaged purl
in the archive is `?arch=source`. Comparing a binary version against one of those is comparing
two strings from different counters that happen to look alike.

So the matcher compares `Source.Version` when the advisory was reached through the source
name, and `Version` otherwise. An empty `Source.Version` means "the same as the binary
version" — what `dpkg-gencontrol` omits the field to say, and what apk's origin always implies
— so Alpine reaches exactly the answer it did before.

### D42 — Debian only; Ubuntu needs its own decision

**Debian encodes its backports in the version**: `7.74.0-1.3+deb11u10`. 169,282 (CVE, source,
release) triples were joined against Debian's own security tracker and **zero disagree** —
OSV's Debian data is a faithful mechanical transform of the tracker, not an independent
re-derivation.

> **Correction, measured 2026-08-07 (D43).** This paragraph originally opened "The Red Hat
> warning does not transfer to Debian. Red Hat backports fixes and omits that from the
> version, which is why `docs/deferred-decisions.md` records RHEL as blocked." That contrast
> was wrong in both halves. Red Hat encodes the backport too, in the advisory's fixed version
> (`0:8.7p1-38.el9_4.1` for regreSSHion), and all 588,150 fixed events in its OSV export carry
> an epoch and a release. Debian's advantage over RHEL is not backport encoding — it is that
> `Debian:12` is derivable from `/etc/os-release` while Red Hat's key is one of 903 CPE-derived
> variants, and that Debian's feed can express an unfixed vulnerability while Red Hat's OSV
> export is errata-only. The measurement above stands; only the comparison drawn from it was
> wrong.

Ecosystem keys are the bare major, `Debian:11` through `Debian:14`, which is what both OSV and
`/etc/os-release`'s `VERSION_ID` use. **testing and sid carry no `VERSION_ID` at all** and OSV
publishes no ecosystem for either, so they are a loud skip: inventing `Debian:14` would
compare against fixed versions sid does not ship.

**Ubuntu is deliberately excluded.** OSV keys it `Ubuntu:24.04:LTS`, and its Pro and FIPS
lineages — `Ubuntu:Pro:FIPS-updates:18.04:LTS` — describe the *same release*. A release-only
key cannot separate them, so a scan of an ESM-patched system would match the non-ESM lineage's
fixed versions and report it vulnerable. That is a systematic false positive, and it needs a
decision about lineage keys rather than a second case in the ecosystem mapping. The corpus is
also 6.03 GB unpacked against Debian's 254 MB, which the provider would have to stream.
(Both figures were misquoted here until D53 measured them: Debian's 383 MB was an on-disk
block count, and the multiplier is affected entries per record, not `versions[]`.)

**Distroless images are named, not silently empty.** They keep the database in
`var/lib/dpkg/status.d` as a DIRECTORY, and `source.Image.Files` takes exact paths. Those
images reach the "no supported package database" error, which names the shape it cannot read.
Reading them needs a prefix walk in the image layer reader, which is its own change.

The cataloger reads deb822, not RFC822: whitespace before the colon is legal, field names
match case-insensitively (the exact opposite of the apk database's `P:`/`p:` rule), and
continuation is ANY whitespace — syft tests only for a leading space, so a tab-continued field
becomes a new field, fails to find a colon, and is silently dropped. Installed-ness is decided
on the THIRD word of `Status` and nothing else, which is how syft drops
`deinstall ok installed` by substring-matching and trivy drops `purge ok installed` by
scanning for a bare word. An absent `Status` means installed, because every package in a
distroless image is in that state.

### D43 — RHEL-family targets are inventoried and refused, not matched

An image whose `/etc/os-release` names an RPM-family distro has its package list read and
reaches **exit 2**. The reader, the RPM header parser and the comparer ship; no provider does,
so no RHEL finding is ever emitted.

**Why the inventory without the matching.** The obstacle recorded against RHEL — that Red Hat
backports fixes and its OSV data therefore carries upstream versions — is wrong, and D42's
correction above records the measurement. But a different property of that feed blocks
matching: **it is errata-only.** Zero of 588,150 affected entries lack a fixed version, so
"affected, will not fix", "fix deferred" and "out of support scope" cannot be represented at
all. Red Hat's CSAF VEX feed carries 62,983 CVEs against OSV's 23,668; **39,372 exist only in
VEX, 19,341 of them from 2023 onwards**, and 37–43% of two independent samples name a base-OS
RPM as `known_affected` with no fix. Matching on this feed returns a clean verdict for every
one of them. That is D20's failure one level up — not "the ecosystem was never ingested" but
"the ecosystem was ingested and cannot say the thing that matters".

Two further obstacles are recorded in `docs/deferred-decisions.md` rather than here, because
they shape the provider rather than this slice: the ecosystem key is one of 903 CPE-derived
variants and the support channel it encodes is a subscription attribute with no filesystem
representation, and the modularity label is absent from every one of the 588,150 purls.

**No new exit rule was needed, and that is the point.** `Summary.Trustworthy()` already
returns false when `Components > 0 && Evaluated == 0`, so a RHEL image whose 186 packages are
all catalogued unkeyed reaches exit 2 through the guard slice 4 wrote. Adding a RHEL special
case would have been the wrong instinct — the general rule already covers it, and a test that
proves the guard fires on this path is worth more than a second code path that agrees with it.

**"RPM distro detected but no rpmdb found" is a hard error, never an empty inventory.**
`/var/lib/rpm` is a *symlink* on RHEL 10, Fedora and CentOS Stream 10, whose real database
lives at `/usr/lib/sysimage/rpm` (Fedora 36's RelocateRPMToUsr). A reader that probes only the
traditional path finds nothing in the layer tar, and without this rule an image with 172
packages would report as having none. Both paths are probed.

**AlmaLinux and Rocky Linux are not shortcuts**, despite keying on the bare major. AlmaLinux
carries zero `aliases` and zero `upstream` across all 5,494 records — every CVE is in
`related`, which OSV defines as explicitly not an alias — so under D3 it yields **0 CVEs**, and
it has no severity data at all. Rocky's export has a median 0.29 coverage of Red Hat's runtime
package set and **no record whatsoever for CVE-2024-6387**. Neither changes this decision
(RHEL 8/9/10 still route to Red Hat's own CSAF feed, not to either rebuild's OSV export) — but
see D71 and D72, where both distros later got their own routing to their own archives instead.


### D44 — The rpmdb is read by hand, not by dependency

Both backends, in this repository, with no addition to `go.mod`: SQLite b-tree with overflow
chains for RHEL 9+, and BerkeleyDB hash for RHEL 8 and older. Roughly 750 lines plus the shared
RPM header parser.

**The argument is that a scanner only ever enumerates.** rpm's own read-only BerkeleyDB backend
is ~850 lines of C because `rpm -q openssl` is a point lookup and needs the hash index. This
never looks a package up by name, so the index, the btree backend and the entire SQL layer are
dead weight — a sequential page walk recovers every record. Validated: 185 packages from
`redhat/ubi8` and 107 from `amazonlinux:2`, each matching the count in the format's own
reserved key-0 record, and on the SQLite side all 188 blobs from `ubi9` byte-identical to what
real SQLite returns across seven images.

**The dependency is expensive exactly where writing it is cheap.** `modernc.org/sqlite` costs
4 modules, 136 packages, ~217,000 compiled lines of transpiled C and 3.8 MB of binary, and buys
only the SQLite backend — the one that is 294 lines to write. `anchore/go-rpmdb`'s BDB and NDB
backends are pure stdlib and pull nothing, which is the same conclusion arrived at from the
other direction.

**`SOURCERPM` gives D8 its indirection for free.** `audit-3.1.5-8.el9.src.rpm` yields source
name `audit` after stripping `.src.rpm` and the last two hyphen-separated fields. Across seven
images every real package resolved a source name; `gpg-pubkey` rows are keyring entries with no
arch and are filtered.

**NDB was not implemented, at this point.** It is openSUSE/SLES only, no Red Hat lineage uses
it, and there was no SUSE advisory provider for it to serve. The first half of that reasoning
stopped holding — D76 reads it — while the second half (still no SUSE advisory provider) has
not changed.

**Revised (QA 2026-11-20).** A hash page that was zeroed, or lost its type byte or item count, took
its records with it and the read returned a shorter list. Zero pages cannot be refused as such:
an unused bucket is one. The reader now refuses an overflow page that no item and no page points
at, and a page with an unpaired item. Five real images (ubi8, ubi8-minimal, amazonlinux:2,
centos:7, oraclelinux:7) read unchanged. A record stored wholly inline leaves no chain and is
still not detected by this.

### D45 — A write-ahead log or a damaged page is a hard error, and the guard reads the file, not the header

**rpm always uses WAL mode.** Every `rpmdb.sqlite` checked — ten of them — carries file-format
write and read version bytes of exactly 2, the SQLite encoding for WAL. So a guard written as
`if h[18] > 2 || h[19] > 2` can never fire, and the reader silently returns whatever the main
file held when the log was last checkpointed.

This is not hypothetical. A research prototype shipped that exact guard, with a comment above
it reading *"refuse rather than silently report a stale package list"*, and it was demonstrated
wrong: against a database with a live 28,872-byte WAL holding one newly inserted package, real
SQLite returns 189 rows and the reader returned **186, `skipped=0`, exit 0, no error**. A second
run with 40 deletions in the log returned 186 against a true 148. An installed package invisible
to a vulnerability scanner is the silent miss this project exists to prevent — and the guard
that was supposed to stop it was the CLAUDE.md antipattern in its purest form: declared,
documented as the thing that prevents the defect, and unable to fail.

**So the guard is on the sibling file.** A `rpmdb.sqlite-wal` larger than its 32-byte header
means the main file alone is not the current database, and the read is refused. This forces the
reader's signature to reach the sibling file rather than taking a bare `io.ReaderAt` — an API
consequence, not an `if` statement, which is why it is recorded rather than left to
implementation.

**Page-level damage is refused the same way.** An `ubi9` database with page 41 overwritten by
`0xFF` — the rootpage of the `Recommendname` index, one of roughly twenty tables the file
actually holds, not the one the prototype assumed — produced 186 packages and no error where
real SQLite reports the image as malformed. Structural checks cover the whole file, not only
the pages the `Packages` walk happens to touch.

**A test is not enough on its own here.** Both defects above passed a suite that named them.
Each guard added under this decision must be verified by making the failure real — a fixture
with an actual non-empty WAL, a fixture with an actually corrupted page — and confirming the
suite goes red before the guard lands.


### D46 — RPM version comparison is its own comparer, and an absent epoch is zero on both sides

A fourth `Comparer` implementing `rpmvercmp`, per D9. It is not dpkg with different separators:
`~` sorts below everything as in Debian, but `^` sorts *above*, alphabetic segments compare
below numeric ones, and the segment splitting differs. Upstream's `rpmio/rpmvercmp.cc` is a
115-line function body, and full EVR comparison adds `epoch:version-release` splitting on top.

**The highest-risk row in the table is the absent epoch, and it is absent on both sides.**
AlmaLinux omits the epoch when it is zero (52,290 of 67,076 fixed events) while Red Hat and
Rocky always emit it; on the installed side, 145 of 158 real packages in `almalinux:9`'s rpmdb
carry no `EPOCH` tag at all. So `7.76.1-23.el9_2.4` and `0:7.76.1-23.el9_2.4` are one version
and a comparer that string-compares them, or that treats a missing epoch as anything other
than 0, is wrong in whichever direction the data happens to fall. The table must also cover
`.el9_4.1` against `.el9`, `module+el8.5.0+12582+56d94c81` against
`module_el8.5.0+119+9a9ec082`, `0:208-20.ael7b_1.9` against `0:208-20.el7_1.9`, and
leading-zero stripping.

Written in the main loop with the table reviewed line by line, per CLAUDE.md's delegation
rules: a subtle ordering bug here is a silent false negative, which is the exact failure the
per-ecosystem design exists to prevent.


### D47 — The Red Hat ecosystem key is the mainline major, because that is the only one a scan can derive

`Red Hat:9`, from `/etc/os-release`'s `VERSION_ID` major, matched against the union of every
`cpe:/[oa]:redhat:enterprise_linux:9` product — bare, and at any `::baseos`, `::appstream`,
`::crb`, `::server`, `::client`, `::workstation` or `::computenode` repository below it.

**The alternative is not available, rather than merely harder.** Red Hat's VEX archive carries
**462 distinct CPE shapes** across 903 exact keys: mainline, `rhel_eus`, `rhel_aus`,
`rhel_tus`, `rhel_e4s`, and per-minor variants. Those describe the same releases with
different fixed versions — and **which one applies to a host is a subscription attribute with
no filesystem representation.** `/etc/os-release` says `9.8`; nothing on disk says whether the
subscription is EUS. Restricting to mainline drops the share of (CVE, package, major) groups
that resolve to more than one fixed version from **25.1% to 6.1%**.

**The filter is an anchored regexp, not a prefix match**, because unrelated products share the
namespace: `cpe:/a:redhat:openstack:10::el7`,
`cpe:/a:redhat:jboss_enterprise_application_platform:6` (9,118 entries),
`cpe:/a:redhat:satellite:6::el7`, `cpe:/a:redhat:ceph_storage:5`. So do near-misses that a
loose pattern would swallow: `enterprise_linux_nvidia` and `enterprise_linux_eus` are
different products whose names merely begin the same way.

**RHEL 10 uses a per-minor mainline CPE** — `cpe:/o:redhat:enterprise_linux:10.2` — where 8
and 9 use the bare major. A pattern written for the common shape drops 244,865 records
silently, so the minor is accepted and folded into the major.

**Module builds are dropped and counted**, not stored. The release string records the platform
build and a context hash but NOT the stream name, so `nodejs:18` and `nodejs:20` are
indistinguishable from `1:20.20.2-2.module+el9.6.0+24220+c44c288d` alone. 19.1% of mainline
groups are module-tagged and modules cause 69% of the fixed-version ambiguity that survives
the mainline filter. `('CVE-2021-20291', 'buildah', '8')` resolves to two fixed versions from
two streams of `container-tools`: taking the higher is a systematic false positive, taking the
lower is a false negative, and there is no third answer available from the data.

**The disclosure this owes.** An EUS, AUS or E4S host is matched against mainline errata, which
can name a fixed version that host's channel never shipped. That is a known, bounded divergence
rather than a hidden one, and it belongs in the report when RHEL findings are emitted.

**Revised (QA 2026-11-06).** Red Hat began regenerating its whole CSAF corpus on 2026-11-04/05
("Last generated version", ~800 documents an hour across every year back to 1999; 29,332 of
75,892 by 02:11Z on 11-06, still running), and the regenerated documents label the whole-product ids `red_hat_enterprise_linux_4..7` — the ids
every bare no-fix statement about those releases hangs on — `cpe:/o:redhat:rhel_els:N` where
they had carried `enterprise_linux:N`; 8, 9 and 10 keep `enterprise_linux:N`. Under the anchored
mainline pattern alone that moved every "affected, no fix" and "will not fix" statement about
RHEL 4–7 out of the feed in one night: the 2026-11-06 publish lost 4,085 (advisory, key) pairs
under the frozen keys (Red Hat:6 1,725, Red Hat:7 1,555, Red Hat:5 774, Red Hat:4 31) and
460,000 no-fix entries, with the live keys untouched and the D114 gate green. Extended
Life-cycle Support is not a channel beside a release the way EUS is: it is the whole major after
its mainline end of life. So `rhel_els:N` now resolves to `Red Hat:N` for a **statement** — a
`known_affected` id, versioned or bare, and a `fixed` id with no version — while a versioned
`fixed` id under an ELS platform is dropped and counted on its own (`SkippedELSFixed`, "fixed
builds on an ELS channel" in the nightly line) on exactly the reasoning above: a host's channel is
not readable from its filesystem, and a fix the ELS channel shipped cannot be keyed to the major.
Measured on the regenerated documents: a fixed build under `6Server-ELS` carried `rhel_els:6`
before the regeneration too, so nothing read before is read differently; `cve-2026-99999` alone
carries 71 ELS-only fixed tuples (242 product_status ids) across 45 packages, 26 of those
packages with two fixed versions in one channel, which stay unread
and are recorded in `docs/deferred-decisions.md` with their revisit trigger (RHEL 8 enters ELS on
2029-05-31). The alternative — carrying the vanished records forward under D110 — was built and
rejected: it fires only on a night the key is flat, loses everything carried on the first night it
is not, and cannot tell a re-labelled statement from a CVE the upstream withdrew. The stderr
disclosure names ELS beside EUS, AUS, TUS and E4S.


### D48 — Affected with no fix is a range with no fixed event, reported always and gated only on its own flag

Red Hat says a package is affected at every version it ships and there is nothing to upgrade
to. In CSAF that is a `known_affected` product ID carrying a **bare package name** where a
`fixed` one carries a full NEVRA:

```
cpe:/o:redhat:enterprise_linux:5   mailman                     <- affected, no fix
cpe:/o:redhat:enterprise_linux:9   openssh-0:8.7p1-38.el9_4.1  <- fixed
```

**In OSV shape that is a range with an `introduced` event and no `fixed` one**, which the
store already understood and the matcher already evaluates. Nothing in the schema changed to
accept it, and that is the second confirmation of D1's claim that owning the schema is what
makes a non-OSV provider possible — the first being KISA.

**The measurement that decided the gating.** Of the 1,995,138 mainline records this feed
yields, **1,292,054 (65%) have no fix**. Red Hat 9 alone carries 552,599 of them across 2,935
packages. But the distribution is not flat — counted per source package on Red Hat 9:

```
glibc 0   openssl 7   systemd 1   bash 0   coreutils 2   curl 27
libxml2 9 krb5 1      sqlite 2    python3 21   tar 10    zlib 1
kernel 4491
```

A container image has no kernel, so an ordinary image scan gains something in the low hundreds
— a lot, but not a flood, and every one of them is a real vulnerability a security team should
know about. A HOST scan gains 4,491 from the kernel alone, which would bury everything else.

**So these follow `unknown`'s rule exactly (D17).** They are always reported and always
counted in the summary, they never trip `--fail-on <band>` on their own, and they reach exit 1
only through an explicit `--fail-on-unfixable`. The precedent is deliberate: the mechanism is
already in the codebase, already understood, and already argued — D36 records what happens to
a gate that is red on every run and cannot be fixed, which is that somebody turns it off, and
a gate that is off protects nothing.

**Not reporting them was never an option.** That is the OSV export this provider exists to
replace.


### D49 — The VEX archive is read as zstd, which costs no dependency

Red Hat publishes one full archive, `csaf_vex_YYYY-MM-DD.tar.zst`, named by
`archive_latest.txt`. There is no gzip variant and no per-year split; the alternative is 63,071
individual document fetches.

**`github.com/klauspost/compress/zstd` is already linked into the binary.**
go-containerregistry pulls it for zstd-compressed image layers, and `go list -deps ./...`
showed the zstd package in the build before this provider existed. Promoting it costs **one
line moved from `go.mod`'s indirect block to its direct one**: `go.sum` is byte-identical, the
module count is unchanged at 52, and the binary grew 56 KB — this provider's own code. It is
the same shape as D28, where publishing the database as an OCI artifact cost no new dependency
because go-containerregistry already carried registry auth and blob transfer.

**Everything is streamed and nothing is written to disk.** The archive is 262 MB compressed and
**17.1 GB decompressed across 67,261 documents, the largest of them 94 MB**. The document
struct is deliberately narrow because `encoding/json` skips absent fields without allocating,
so the two biggest parts of a real document never materialize: `product_tree.relationships`
(2.8 MB of CVE-2024-6387's 4.7 MB, and unnecessary — a product_status entry already spells
`platform:component`) and `product_status.known_not_affected` (4,476,026 entries archive-wide,
and nothing downstream can use a not-affected claim).

**Freshness comes from the archive's name** (D12). `csaf_vex_2026-08-05.tar.zst` names the day
Red Hat built it. A name with no readable date is fatal rather than falling back to
`time.Now()` — substituting the fetch time for the data time is exactly what D12 forbids.

**The archive is a snapshot, and a delta pass follows it.** Red Hat rebuilds
`csaf_vex_YYYY-MM-DD.tar.zst` on its own schedule while individual documents change in between,
so a database built from the archive alone is behind by however long that has been. It is not a
theoretical gap: on BOTH differential runs against grype — ubi9 and ubi8 — every finding grype
had and assay did not came from documents written after the archive, and nothing else did.

`changes.csv` lists every document with its last-modified time, **newest first**, so the scan
stops at the first row older than the archive's own date rather than reading all 62,989.
Measured 2026-08-07 against a 2026-08-05 archive: **1,827 documents**, roughly 900 per day of
drift. The cutoff is the archive's DATE at midnight rather than its build time, which nothing
publishes — that over-fetches by up to a day, and over-fetching is the harmless direction
because `Bolt.Put` keys on the advisory ID. The delta is emitted AFTER the archive walk so
last-write-wins is the newer document.

Only a 404 is survivable: `changes.csv` and `deletions.csv` are written separately, so a
document withdrawn between them is a race. Everything else fails the build, because a pass that
exists to close a known gap and quietly closes part of it leaves the database looking complete
while sitting somewhere in between.

**Opt-in via `REDHAT_ENABLE`, for a third reason.** Not redistribution: the feed is TLP:WHITE
on all 67,261 documents, so unlike KISA (D29) what is built from it can be published. Not
runtime either: 90 seconds, against NVD's seven hours. What makes it opt-in is **size of
result** — roughly 1.9 million affected entries added for users who may never scan a RHEL
image. D37's argument for defaulting KISA ON was that it costs almost nothing and changes
nothing for anyone not looking at it; this is the opposite case.

**The counters are split by cause, and finding out why is worth recording.** The first run
against the real archive reported *"9,430 unreadable"*. Not one document had failed to parse.
They are `known_affected` entries from Red Hat's pre-2005 releases — `Red Hat Linux 6.2`,
`Red Hat Powertools 7.0`, `Red Hat Enterprise Linux AS (Advanced Server) version 2.1` — that
name a **product and no package at all**. A category, not a failure. One counter serving two
causes produced an alarming number that was wrong and would have been believed.


### D50 — Only `rhel` is matched against Red Hat's errata

`/etc/os-release`'s `ID` decides, and only `rhel` resolves to a `Red Hat:N`
ecosystem. Every other RPM distribution is still catalogued — the rpmdb is read and
every package listed — and every one of them is reported as not evaluated, so an
unrouted distribution is a loud skip and never a clean verdict.

Routing on `ID` rather than on the `elN` release string is the load-bearing part.
`ubi9`, `almalinux:9` and `rocky:9` all carry `el9` release strings, and only the ID
tells them apart.

**Each exclusion is a different reason, not one blanket caution:**

- **AlmaLinux and Rocky** are rebuilds, but not byte-identical ones. Alma writes module
  builds as `module_el8.5.0+119+9a9ec082` where Red Hat writes
  `module+el8.5.0+12582+56d94c81`, and its own rebuilds carry `.alma` release suffixes.
  Comparing one distribution's installed versions against another's advisory versions is
  the hazard `docs/deferred-decisions.md` records against both. They also have their own
  OSV feeds, whose separate problems that entry records: AlmaLinux carries zero `aliases`
  and zero `upstream` so D3 yields 0 CVEs from it, and Rocky has no record at all for
  CVE-2024-6387.
- **`centos`** is one ID covering two products that sit on opposite sides of RHEL.
  CentOS Linux trailed it; CentOS Stream runs *ahead* of it, so a fix that has not
  reached RHEL yet is already in Stream. The same key would be wrong in opposite
  directions for the two, and nothing in `/etc/os-release` separates them reliably.
- **Fedora and Amazon Linux** have different version schemes and their own advisory
  feeds (`FEDORA-*`, `ALAS-*`). Red Hat's errata do not describe them at all.

**Revisit when** a provider exists for the distribution in question. This is a routing
decision, not a permanent judgement: the moment AlmaLinux's own feed is ingested under
an `AlmaLinux:N` key, an `almalinux` ID routes there and nothing here changes.


### D51 — The published artifact carries the Red Hat data, and `REDHAT_ENABLE` defaults on

`db push` publishes whatever the database holds, and from now on that includes Red Hat's CSAF
VEX records. Nothing had to be added to make it publishable: the feed is **TLP:WHITE on all
67,261 documents**, so unlike KISA (D29) there is no strip step and no licence question.

**What it costs, measured 2026-08-07 on the same machine.** The download is what a user feels;
the disk figure is the bbolt file `db update` leaves behind.

| | without Red Hat | with |
|---|---|---|
| artifact download | 20.9 MB | **28.7 MB** |
| database on disk | 512 MiB | 1.07 GB |
| `db build` wall clock | ~10 min | **~28 min** |

The download grows by 37% and the disk by roughly double. The download was the number that
decided it: 8 MB more for the only source that can say a RHEL package is affected and will not
be fixed is a trade worth making for everyone, including the people who never scan a RHEL
image and pay only the 8 MB.

**`REDHAT_ENABLE` therefore defaults ON**, reversing what D49 recorded. A default that
disagreed with the artifact would mean `db build` and `db update` produce different databases,
and `db push`'s coverage guard would refuse the narrower one — a refused daily publish is a bad
way to discover a default. `REDHAT_ENABLE=0` still turns it off for a local build that does not
scan RHEL and wants to be twenty minutes shorter. The publish workflow sets it explicitly all
the same, so changing the default later cannot silently narrow what is published.

**The daily job had to be made to fit first.** The delta pass was 1,827 sequential requests and
about nineteen minutes. They are latency-bound, so fetching eight at a time takes it to about
four, and the whole build to 28 minutes; the workflow's timeout goes from 60 to 120 minutes.
Documents are still emitted IN ORDER — the store's last-write-wins is what makes a re-emitted
advisory replace its own record, so an out-of-order pass would make which version survives
depend on which request finished first.

**Two defects came out of that concurrency, and neither came out of review.** Cancelling left
the producer goroutine wedged on a semaphore token nobody would return — a leak rather than a
wrong answer, which is why nothing caught it until a mutation did. And a `select` whose cases
are both ready picks at RANDOM, so watching for cancellation only inside it made stopping
probabilistic: the test asserting otherwise failed three runs in ten, and checking `ctx.Err()`
at the top of the loop made it 12 for 12.


### D52 — A range carries why it has no fix, and the gate can be narrowed to "never"

**Decision.** `advisory.Range` gains a `FixState`. Red Hat's CSAF remediation categories fill
it: `no_fix_planned` becomes `wont-fix`, `none_available` becomes `not-fixed`. The report shows
the three cases apart, and `--fail-on-unfixable=wont-fix` gates on the first alone.

The store's schema goes to 8, which under D5 means every database is rebuilt rather than
migrated.

**Why it was worth a rebuild.** Two thirds of what Red Hat publishes about its own packages is
"affected, no fix" — 1,282,093 of 1,927,642 mainline tuples in the 2026-08-09 archive — and
until now assay printed one sentence for all of it. Inside that mass are two different
instructions. "Red Hat will not fix this" leaves mitigation or removal and nothing else; "no fix
yet" is a reason to watch the CVE. A reader who cannot tell them apart has to treat every
unfixable finding as either permanent or temporary, and both readings are wrong most of the
time.

On a real image the split is not a rounding error. Measured with grype, which already carries
the distinction:

| Image | Findings with no fix | Of those, will never be fixed |
|---|---:|---:|
| ubi9:9.3 | 416 | 11 (2.6%) |
| ubi8:8.9 | 505 | 59 (11.7%) |

On ubi8 that is roughly one line in nine, concentrated in packages an image actually ships —
`vim-minimal` (7), `ncurses-base` and `ncurses-libs` (12 between them), `openssl-libs` (3).

**The distinction turned out to be fully carryable, which was not a given.** The measurement
that decided this was not the split but the coverage: of those 1,282,093 unfixable tuples,
**every single one** is named by a `no_fix_planned` or `none_available` remediation. Zero carry
neither. Had a large fraction been uncategorised, most findings would have stayed "no fix
available" whatever the schema did, and the rebuild would have bought a label for a minority.
`stats.UnfixableUnstated` counts that bucket on every sync so the day it stops being zero is
visible rather than inferred.

**The state sits on the range, not on the package or the advisory.** A package can be fixed on
one release and permanently affected on another — `TestConvert_FixedAndUnfixedTogether` was
already a fixture for exactly that shape before this slice — and both ranges are emitted side by
side. A field on `Affected` would have to pick one of the two and silently drop the other. A
field on `Advisory` is worse still: one CVE routinely spans many packages with different
answers.

**`fixed` is derived, never stored.** A range that has a `fixed` event is fixed, and writing
that down a second time creates two copies of one fact that a later ingestion bug can make
disagree. `matcher.fixStateOf` resolves it from the evidence instead, which is D13's rule
applied to a field D13 would otherwise have no opinion about.

**Unknown is a state, exactly as D17 has it for severity.** Only Red Hat publishes a reason
today. An OSV range with no `fixed` event records that no fix is known — not that a vendor
intends one — so those stay `unknown` and render as they did before this slice. Nothing about a
non-RHEL target changed. In the store, unknown is the empty string, because it is the
overwhelmingly common case and a repeated word across a million ranges is real bytes on a
database already running 1.07 GB; `matcher.fixStateOf` is where that spelling stops, so no
renderer has to know the two are the same answer.

**Both categories on one package resolve to `wont-fix`, deliberately.** 179 of the 1,282,093
tuples carry both — 0.014%, every sampled one `kernel-rt` on RHEL 9, a package that ships many
parallel point-release variants and appears in no container image. The tie is broken by a stated
rule rather than by arrival order (D25), and toward `wont-fix` because the two errors are not
symmetric: calling something permanent when a fix later lands is a false alarm the next scan
clears, while calling it temporary when nothing is coming leaves the reader waiting on a fix
that does not exist. `stats.UnfixableBothReasons` discloses the count, so a feed that began
disagreeing with itself in bulk would show rather than be resolved 179 times in silence.

**Names follow grype (D18)** — `fixed`, `not-fixed`, `wont-fix`, `unknown`, and
`FindingRecord.fixState` in the JSON — so a differential run compares field to field. Two of
grype's own habits are not copied. Its table renders `not-fixed` and `unknown` as the same empty
cell, which throws away most of the distinction at the last step; assay prints `no fix yet`,
`none` and `won't fix` as three visibly different strings. And its one filter setting answers to
three different names (`--ignore-states`, config `ignore-wontfix`, env `GRYPE_IGNORE_WONTFIX`);
`--fail-on-unfixable=wont-fix` is spelled one way.

**The gate is a scope on the existing flag, not a new one**, following D36's
`--fail-on-incomplete=target`. Bare `--fail-on-unfixable` keeps its meaning exactly, so no
existing CI changes behaviour, and `=any` spells that out for a pipeline that would rather say
which it means than rely on a default never moving. The narrow form exists for the reason D48
gave for not making the broad one a default: Red Hat contributes 4,491 unfixable kernel findings
on RHEL 9 alone, a gate that is red on every run gets switched off, and a gate that is off
protects nothing. `=wont-fix` fires on the tenth of that where waiting is not a strategy.

**`group_ids` is counted, not expanded.** CSAF lets a remediation name a product group instead
of listing products; Red Hat does not use it — 0 of 63,152 documents in the 2026-08-09 archive,
and no `product_groups` block to resolve one against. Implementing an expansion no data
exercises would ship an untested path; `stats.RemediationGrouped` makes a feed that started
using it visible instead, and the affected packages would degrade to `unknown` rather than to a
wrong answer.

### D53 — Ubuntu is keyed on its mainline release, and a lineage build is skipped rather than judged

**Decision.** `Ubuntu:22.04:LTS` and `Ubuntu:25.10` are the only Ubuntu keys this build stores
and the only ones `version.For` resolves. The Pro, FIPS, FIPS-updates, FIPS-preview, Realtime
and Nvidia-BlueField lineages are dropped at ingestion. A package whose own version carries a
lineage marker — `+esmN`, `~esmN`, `+FipsN` — is reported as not evaluated instead of being
compared against mainline advisories.

No schema change: the key is a string in a field that already exists.

**The version scheme was never the blocker.** D40's dpkg comparer handles Ubuntu revisions
(`2.4.4-2ubuntu17.10`) unchanged, the dpkg cataloger already populates `Package.Source` from the
same field, and the matcher's source lookup is ecosystem-agnostic. Unlike Debian and Red Hat,
nothing had to arrive alongside the comparer except the key.

**The lineages are the problem, and the measurement reversed what this project expected.** The
deferred entry predicted a false positive: a release-only key matching the non-ESM lineage's
fixed versions and reporting an ESM-patched system vulnerable. Measured against the live export
on 2026-08-10, the observable direction is the opposite and it is unanimous. Of the (CVE,
package) pairs at one release carrying both a mainline and a lineage fixed version, **67 of 67
differ, and in 67 of 67 the lineage version sorts strictly higher**. The mechanism is
mechanical rather than incidental: Canonical builds a FIPS package by appending `+FipsN` to the
identical base version, and dpkg orders a `+`-suffixed string above the string it extends. So
mainline's fixed version is always the lower bar, and a mainline-only scan of a FIPS host reads
clean when it is not. On a real image that is 72 of 136 (CVE, package, lineage) triples at
22.04 and 14 of 23 at 24.04, **every one in the silent-miss direction and none in the other**.

That number proves mainline-only cannot certify a FIPS host. It is not a measurement of how
often a deployed image is misscored, because no Pro/FIPS image is anonymously pullable and none
was tested — which is worth stating plainly rather than letting the 72 read as more than it is.

**Detectability is where Ubuntu differs from RHEL, and it differs in the dangerous direction.**
D47 refused to guess RHEL's support channel because no filesystem signal exists at all. Ubuntu
writes real files when a subscription is attached — an apt source, a credential, a machine
token. But **Canonical's own documented way to build a FIPS or ESM container image deletes every
one of them**: attach, install the patched packages, detach, purge the client, all inside one
`RUN` so the token never reaches a layer. What ships is patched binaries and no trace of the
entitlement. A scanner reading "no config" as "mainline" would be wrong on exactly the images
built the way Canonical says to build them — a heuristic that looks like it works in testing and
fails quietly in production, which is worse than RHEL's flat "never available".

**So the signal is the installed version string, which the install itself bakes into the dpkg
database and no purge removes.** `[~+]esm\d` is what syft matches for the same reason, and its
own comment calls an installed `+esmN` package the durable signal. `+FipsN` comes from
Canonical's advisory data, where a FIPS fixed version is the identical base plus the suffix. The
match is case-insensitive because Canonical writes `Fips` in a version and `FIPS` in an
ecosystem key, and missing one spelling would report every FIPS package clean.

**Skipped, not guessed at.** A lineage package becomes a `SkipCoverage` entry: counted, named in
the report, and reaching exit 2 through `--fail-on-incomplete`. That is D47's answer to the same
question, and the reason it is right here too is that the alternative is not "slightly wrong" —
it is confidently clean on a compliance host, which is the one place a scan result is load
bearing.

**Realtime and Nvidia-BlueField are not covered and are not claimed to be.** Those lineages
differ by package NAME (`linux-realtime`, `linux-bluefield`) rather than by a version suffix, so
this detector cannot see them. A container image ships no kernel, so the gap is a host-scan one.
It is recorded in `docs/deferred-decisions.md` rather than papered over with a name list nothing
has measured.

**Dropping the lineage entries at ingestion is what makes the corpus affordable.** Ubuntu's
export is 601 MB compressed and 6.03 GB unpacked against Debian's 70 MB and 254 MB. The driver
is not record count — 62,751 against 62,465, near enough identical — but **38.9 affected entries
per record against Debian's 3.4**, because each record lists one entry per (lineage × release ×
binary package). Version lists are not the cause: they are 23.2% of Ubuntu's bytes against 49.5%
of Debian's.

Stripping affected entries is the thing that broke this provider once before, so the drop is
written to be safe for the reason that bug gives rather than in spite of it. What made stripping
lossy was that another PASS had already indexed the entries being dropped. No pass ever indexes
an Ubuntu lineage key: `Ecosystems` never names one, `familyMatches` can never return true for
one, and `version.For` refuses to resolve one. An entry dropped here is unreachable by
construction, not merely unreached today — and it is dropped on every fetch rather than only the
Ubuntu one, so the invariant does not depend on pass ordering.

**The lineage predicate is "Ubuntu but not mainline", not a list of the six families.** OSV's
schema documents only the bare `:Pro:` prefix; every other spelling is convention, and two
non-canonical shapes are already in the live export
(`Ubuntu:22.04:LTS:for:NVIDIA:BlueField`). A list would silently start storing whatever family
is invented next.

**The LTS suffix is read from PRETTY_NAME**, because OSV keys a long-term release
`Ubuntu:22.04:LTS` and an interim one `Ubuntu:25.10`, so the suffix is part of the key. The
tempting alternative — infer LTS from an even year and an `.04` month — is already wrong on a
shipping key: 25.04 is an April release and is not long-term. Reading a free-text field is
acceptable only because the failure is loud: a wrong key names an ecosystem the database does not
hold, and D20's coverage check turns that into a whole-package skip and exit 2, never a clean
verdict.

**Neither grype nor trivy solves this**, which is worth recording because it means there is no
prior art to follow. Both read Canonical's Launchpad tracker through their own pipelines, where
lineage is a per-package pocket annotation rather than a competing top-level key, so the
ambiguity never arises for them. Holding D1 — every provider normalizes into OSV shape — is what
gives assay a problem neither had. grype carries exactly one Ubuntu channel, `esm`, and excludes
FIPS and Realtime deliberately as separate compliance products.

### D54 — A distroless dpkg database is a directory, and the layer walk learned to enumerate one

**Decision.** `Image.FilesUnder(dir)` returns every regular file directly inside a directory,
across layers, with the same rules `Files` applies to a named path. `scancmd` uses it to read
`/var/lib/dpkg/status.d` when `/var/lib/dpkg/status` is absent, and `dpkgdb.ParseStanza` —
which already existed for this shape — parses each stanza.

**Why a new method rather than more paths.** `Files` takes exact names, which is right for the
three databases a scan wants by name. It cannot express this one: the contents of `status.d` are
named after the packages, which is what the scan is trying to find out. The set has to be
discovered, and that is a different operation rather than a longer list.

**The layer rules are not optional here either.** Newest layer wins per path; a whiteout hides
lower layers but not its own; an opaque marker replaces the directory wholesale. A distroless
image built by copying one base's `status.d` over another's is exactly where those decide the
inventory, and getting the second wrong makes an upgraded package vanish entirely — a silent
miss rather than a wrong version.

**Direct children only.** `status.d` is flat. Recursing would hand this cataloger files from
some future image shape that it would then try to parse as dpkg stanzas. A prefix match would
also pull in `status.d.old`, which is the same class of mistake the existing rule against
globbing `status*` guards — `debian:*` ships `status-old` holding a duplicate of every stanza.

**A symlink under the directory is counted, not followed**, and the count joins
`skippedRecords`, so it reaches `Summary.TargetIncomplete` (D36). Following one would mean a
resolve pass per entry against a set that is itself being discovered, and no distroless image
measured carries one. It also shadows a lower layer's regular file at that path: the link is
what the image ships, and substituting the shadowed file would report a version the image does
not have. Zero is the expected count; a non-zero one is something a reader can act on.

**Tried only when the single-file database is absent**, so an ordinary Debian image pays nothing
— `FilesUnder` is a second full pass over every layer. An image carrying both is not a shape
anything ships, and preferring the file leaves the existing path untouched.

**The known limitation is unchanged and is the one `Files` already has:** a symlink on a
DIRECTORY COMPONENT of the path is not followed. If some image made `var/lib/dpkg` itself a
link, this would find nothing and the scan would refuse with its "no supported package
database" error rather than report clean.

**Revised (2026-12-23).** `status.d` is also the inventory where a `status` file is there and
holds no package, and it is reported not read where both hold packages (D170, revision of
this date). Beside a `status` file, the pass that collects it runs only when the first pass
saw an entry beneath it.

A directory collected by name (this one, dpkg's journal, pacman's local database, Bitnami's
markers) that an upper layer replaced by a link, at the directory itself or above it, is no
longer collected from the layers below. The merged filesystem does not hold those files, and
they had been read as a stale database: an image whose pacman database moved behind a link
scanned as its old inventory, exit 0, and a stale `status.d` under a linked `var/lib/dpkg` was
listed as a second database once D170 compared the two (third review round of the same day).
An entry that is not a directory hides what lies beneath its name in the layers below, as a
whiteout does; the layer's own entries on either side of it stand; a directory written there
again in a higher layer holds only what is written from there up. What is behind the link is
not collected (deferred-decisions, Known hazards).

### D55 — SARIF puts the skips where the consumer will see them, not only where the spec says

**Decision.** `--output sarif` writes SARIF 2.1.0. Packages that could not be evaluated are
emitted **twice**: as `invocations[].toolExecutionNotifications[]`, which is the spec's own
channel for what a tool has to say about its run, and as `note`-level results under an
`assay/not-evaluated` rule. Unrated findings carry no `security-severity` at all.

**The duplication is the decision.** GitHub code scanning does not support `invocations` — the
field is absent from its supported-properties tables entirely. A document that disclosed its
skips only there would satisfy the spec and show a reader nothing, which is the shape this
project keeps finding in its own tests: something that names the right thing and cannot be
seen. The obligation is the one every renderer here carries — a partial scan must not read as a
complete one — and a `results` array is the only place the consumer that matters looks.

Verified against a real Rocky Linux 9 image, which D50 catalogues and refuses to route: 146
packages, **146 note-level results, 147 notifications, `executionSuccessful: false`, exit 2.**
Zero findings serialises to an empty `results` array, and an empty array is what a clean scan
looks like; that is the failure this shape prevents.

**An unrated finding gets no `security-severity`.** GitHub's scale starts above 0.0 and has no
room for unknown, so the only way to fill the field is to invent a band. Writing 0.1 would show
the finding as low and be indistinguishable from a real low one — the coercion D17 exists to
forbid, arriving through a format's constraint rather than through the matcher. The property is
omitted and the result still carries `level: warning`, because a finding nobody rated is still
a finding and `none` reads as informational.

**Fingerprints identify the finding, never its version.** GitHub requires
`partialFingerprints` to track a result across commits, and keying one on the installed version
or a file offset would close every alert and open an identical one the moment a package moved —
on a vulnerability that is still unfixed. The hash is (advisory id, ecosystem, package, matched
name), and the key names the scheme so a later change ships as a new key rather than silently
re-identifying everything.

**Two things grype's SARIF drops are carried here.** Its `help.text` prints an empty
`Fix Version:` for every unfixed finding and says nothing about whether one is coming; this
writes a sentence and puts D52's `fixState` in the rule's properties, so the wont-fix / not-fixed
distinction survives into the format a reviewer actually reads. And the message names the
source package when D8 matched through one: a SARIF file is read in a web UI detached from the
command, where "libssl3 is affected by an openssl advisory" is otherwise unverifiable.

**Hand-rolled structs rather than a SARIF library.** The format is large, this uses a corner of
it, and a third direct dependency is a real decision this does not justify.

**Revised (2026-12-03, QA C12 E13 J3 L7).** Fingerprints identify the finding, never its version —
except where two installs of one package that one advisory affects appear in the same run. There
each colliding result's fingerprint is rehashed with its installed version and location, so a waiver
on one install cannot share an identity with the other, still active one (QA 2026-12-02 E13); a
package installed once keeps the version-free fingerprint. Every result also carries the value under
`primaryLocationLineHash`, because GitHub code scanning matches alerts by that key alone and its
upload action cannot compute it for an image or SBOM location (QA 2026-12-03 J3). In a run that
records a suppression, every unsuppressed result carries an empty `suppressions` array (SARIF 2.1.0
§3.27.23, QA 2026-12-03 L7), and a file path in `artifactLocation.uri` is percent-encoded per
segment (QA 2026-12-02 C12).

**Revised (2026-12-23), two installs that differ in architecture, and a file target on
Windows.** Two changes to result identity and location.

Installs of one package that one advisory affects are given separate fingerprints by version
and location, then nesting levels. Two that still shared a fingerprint after that, the same
package and version at one path for two architectures, were one alert, and a waiver on one
read as a waiver on both. Results that still share a rule and a fingerprint are now separated
by the install's architecture and then by its purl, each step rehashing only the results that
differ in that property. Both `assay/pkg-advisory/v1` and `primaryLocationLineHash` change for
those colliding results and for no other, so code scanning shows them as new alerts once.

On Windows a finding, a waived finding, a skip or an unread part of a Java archive or Go
binary target named the file as one encoded segment (`C%3A%5Cwork%5Capp.jar`), which resolves
to nothing, while the same document's run-level results said `file:///C:/work/app.jar`. Those
results now carry the run-level URI, with an entry inside the archive behind it as before
(`...app.jar%21BOOT-INF/lib/x.jar`). Fingerprints are computed from the path as typed and do
not change, and every other host writes what it wrote. A target with no URI every reader
opens keeps the encoded path on its findings, because a finding without a location is one
code scanning drops.

### D56 — `db build` says where it spent its time

**Decision.** Every provider, annotator and enricher is timed, and `db build` prints a summary
to stderr: slowest first, with each stage's share of the wall clock, its record count, and the
remainder that belongs to no stage.

**Why now.** The nightly publish went from 29 minutes to 85 after Ubuntu landed (D53), and one
run was cancelled at the 120-minute timeout with nothing in the log to say which provider to
blame. Raising the timeout without that is guessing at which stage to raise it for, and the
obvious suspect is not always right — the Red Hat delta looked like the expensive part until it
was measured and turned out to be latency, which 8-way concurrency cut from 19 minutes to 4.

**Slowest first, not run order.** The question this output answers is always "what do I fix"
and never "what ran when"; run order is already visible in the `fetching`/`annotating` lines
above it.

**A failed stage is listed with its elapsed time and marked, never omitted.** A provider that
died after forty minutes is the most useful row in the table, and a summary printed only on
success is guaranteed to be missing from every run where it would have mattered. That claim had
no test until a mutation removing both failure-path calls left the package green.

**The gap between the stages and the wall clock is named.** A build whose stages sum to a
fraction of its total is saying the bottleneck is somewhere this table does not look — store
opening, seeding, coverage, the final rename — and an unexplained gap reads as the stages being
the whole story. The row is omitted when there is nothing in it, because "everything else 0s"
on every build trains the reader to stop seeing the line.

**To stderr**, with every other diagnostic: the database path on stdout is what a script reads.

### D58 — A transient delta fetch is retried; a permanent one still fails the build

**Decision.** One document fetch in the delta pass gets three attempts, 0.5s then 1s apart.
What is transient and what is not is the whole decision, and it lives in one function.

**Why.** A single closed connection killed a 42-minute build on 2026-08-13, on document
2,448 of a delta pass: `cve-2026-64179.json: EOF`. D49's rule is unchanged and is why
that hurt — only a 404 yields nil, everything else fails the build rather than quietly
closing part of the gap the delta exists for. What that rule did not do is separate "the
feed is gone" from "the socket hiccuped", and D51's 8-way concurrency made the second more
likely by raising the request count.

**Both directions of misclassification cost.** Retrying a PERMANENT error turns a changed
feed into a slow build that fails anyway and buries which document broke under three
identical failures. Not retrying a TRANSIENT one is the bug.

Retried: transport failures, 429, 5xx, and a body cut off mid-document. Not retried: 404
(D49 reads it as a withdrawal), any other 4xx, a parse error that is not truncation, and
context cancellation — which is checked FIRST, because it surfaces as a transport error
and would otherwise be retried three times per remaining document against a deadline
already passed.

**The truncated-body case was unreachable in the first version**, and that is worth keeping
rather than quietly fixing. The function returned on the HTTP status before looking at the
error, so a response cut off mid-document — which arrives as **200** with an unexpected
EOF from the decoder — was classified permanent. The test row that should have caught it
used status 0, which is not how the failure arrives. Found by reading the test back, not by
running it.

**Three attempts, not more.** The delta fetches every document changed since the archive one
at a time — tens of thousands behind a fresh archive since D135's 2026-11-06 revision, which
moved the refusal from a document count to the archive's age — so a
feed that has genuinely gone away must fail quickly rather than turn into a slow death: at
this backoff a total outage costs each document about a second and a half. The pauses are
short on purpose — this is for a connection closed mid-handshake, not for a service under
load, and an assay build is one client.

---

### D59 — A scan can refuse vulnerability data that is too old

**Decision.** `--db-max-age=<duration>` exits 2 when the vulnerability data is older than
the duration. Off by default.

**Freshness is the upstream data's, not the build's** — which is D12, and it is the only
reason this can be honest. A mirror serving a six-month-old snapshot fetched an hour ago has
a recent `BuiltAt` and an ancient `DataAsOf`, and judging by the former would call it fresh.
D12 stored the two separately from the start for exactly this.

**The age is the OLDEST provider's** *(revised by D113: the oldest among the providers that
declare a key the scanned inventory holds, and a frozen key is as old as its freeze)*. A
database is only as fresh as its stalest source, and
taking the newest would let one daily provider vouch for another that stopped updating in
March. The error names which one, because "the data is old" leaves the reader to work out
which feed died.

**An unknown age is refused, not passed.** This is D17's discipline applied to time: a
provider that could not say when its data was current has not said it is fresh. Treating
silence as "recent enough" would let through exactly the database this exists to catch —
the provider whose feed died is also the one least likely to report a date.

**Ratings and enrichment are deliberately not considered.** Both are additive. Stale NVD
means some findings carry no score, which the report already says (D17); stale KISA prose is
display copy that cannot move a verdict (D3). Only the ADVISORIES decide whether a package is
reported affected, so only their age can make a clean result untrustworthy — and folding
the others in would fail builds over prose.

**Exit 2, not 1** (D11). Out-of-date data does not mean "found nothing", it means the result
cannot be trusted, which is the same reason a schema mismatch exits 2.

**No default, and zero is not accepted from the command line.** The right number depends on
how the caller runs `db update`, and inventing one here would be a policy nobody chose.
Zero disables the check internally, so accepting `--db-max-age=0` would make a strict-looking
flag mean the opposite.

**The boundary is inclusive.** `--db-max-age=24h` against a database refreshed every 24 hours
must not fail half the time on a race with the clock.

**Revised (2026-12-03, QA G5).** Since QA 2026-12-03 G5 a recorded data date more than 24 hours
ahead of the scanning machine's clock is not an age. Under --db-max-age (any in-scope key's date or
freeze) or --db-max-rating-age (any rating source) it is refused with exit 2, naming the source and
the time, the same way an unknown age is. A day covers a zone-less upstream timestamp read as UTC
(at most 14h) and ordinary skew.

---

### D60 — A bootstrap compares against the previous schema, not against nothing

**Decision.** When `db push` finds no artifact at the tag it is publishing to, it compares
against the previous schema's tag rather than skipping every coverage check.

**The hole was structural, not a slip.** `refuseCoverageRegression` compares against the
artifact at the *same* tag. A schema bump moves the tag, so the first push to `:vN` faced no
baseline at all — and every check was skipped at exactly the moment a hand-built bootstrap is
most likely to be missing something.

**It cost 352,000 ratings.** The `:v8` bootstrap after D52 was built locally with
`NVD_ENABLE` unset and published 3,081 NVD ratings where `:v7` held 355,030. Nothing
objected, because `:v8` did not exist yet. The daily job then fetches an *incremental* NVD
window — the API caps any range at 120 days — so a rating for a CVE last modified in 2023 is
never re-requested and the gap does not close on its own.

**The previous schema is the right baseline** because it holds the same corpus one shape
earlier, which is exactly what a bootstrap must not fall below.

**Schema 1 reports that it has no predecessor** rather than constructing `:v0`, a tag nothing
has ever published — a 404 dressed as a comparison would restore the same silent skip under a
different name. A repository with nothing published at all still accepts a first push, or the
tool could never ship one.

**Revised (2026-12-23), only the schema tag falls back.** The fallback applied to any seed
reference that did not resolve: `db build --seed` given a digest, or another tag, that was not
there installed the previous schema's database and exited 0, a build seeded from an artifact
the operator had not named. It now applies only when the reference is this binary's own schema
tag, `<repository>:v<SchemaVersion>`, a mirror's repository included. Any other reference that
is not there is `error: fetch <reference>: ...`, exit 2, and nothing is written.

---

### D61 — A lockfile assay cannot read fails the scan

**Decision.** `yarn.lock` (v1) and `Pipfile.lock` are read; `npm-shrinkwrap.json` routes to
the `package-lock.json` parser. `pnpm-lock.yaml`, `uv.lock` and yarn berry lockfiles are
recognized, named, and **exit 2**.

**Recognition is the substance, not the parsers.** Before this, a repository whose only
lockfile was `pnpm-lock.yaml` scanned to completion, found nothing, and exited 0 — with
nothing in the report saying a lockfile had been passed over. "Found nothing" and "did not
look" arriving as the same verdict is the failure this project exists to prevent, and it was
sitting in the cataloger the whole time.

**Exit 2, and this is where it differs from `requirements.txt`** (D26). That file goes unread
because the FILE cannot answer the question — it carries ranges, not resolved versions, and
no tool could do better; the limit is documented and the scan is still trustworthy. These
files answer it perfectly and *assay* cannot read them, so a scan whose only manifest is one
of them has looked at none of the tree's dependencies. D11 puts 2 above both 1 and 0 for
exactly that.

**Yarn berry is detected rather than attempted.** Berry (v2+) is YAML under the same filename
as v1, and the v1 parser does not fail on it — it succeeds and finds nothing, because berry
writes `version: 1.3.0` where v1 writes `version "1.3.0"`. A clean verdict over an unread
lockfile is the worst of the available outcomes, so the format is sniffed (`__metadata:`, with
the `# yarn lockfile v1` banner settling it the other way) and refused.

**An aliased dependency resolves to the package installed, not the local name.**
`"aliased@npm:lodash@^4.0.0"` is lodash on disk and in every advisory; splitting on the last
`@` alone yields `aliased@npm:lodash`, a name no ecosystem has — a false negative, silent.

**pnpm and uv are deferred on a dependency, not on effort.** Neither YAML nor TOML is in the
standard library, and this project has two direct dependencies on purpose. Taking a third is a
decision (see `docs/deferred-decisions.md`), and until it is made, saying so loudly beats
guessing.

**Correction, measured and then fixed the same day (D62, D63).** The claim above is right about
pnpm and was wrong about uv. `uv.lock` is a flat sequence of `[[package]]` blocks whose name and
version are bare quoted scalars — the same subset `poetry.lock` has always been read with — so it
needs no TOML library. It is read as of D63. Only pnpm and yarn berry are still refused, and only
those two are a dependency question.

**Revised (QA 2026-11-20).** "`Pipfile.lock` is read" meant its `default` and `develop`
objects, the only two pipenv wrote when this was decided. Since 2022.10.9 a Pipfile may declare
its own package categories (`[docs]`, `[prod]`, installed with `--categories`), and each is
written to the lock under its own name. Those were not declared in the parser's struct, so
`encoding/json` dropped them: a vulnerable pin in a custom category scanned clean with no
count. Every top-level key but `_meta` is now read as a category — `default`, `develop`, then
the rest in name order — and one that is not an object of packages fails the file (this
decision's own rule) rather than shortening the inventory.

---

### D62 — crates.io, and the first ecosystem whose key is not its purl type

**Decision.** `Cargo.lock` is read, the OSV `crates.io` archive is ingested, and the ecosystem
key is `crates.io` while the purl type stays `cargo`.

**The two strings differ, and that is the hazard.** Every ecosystem before this one had a purl
type that either matched its key (`npm`) or differed by case (`pypi`/`PyPI`, `golang`/`Go`).
Rust is the first where they are unrelated words. Writing `cargo` as the ecosystem sends every
lookup to a bucket no provider ever writes, and a lookup that finds nothing reports **clean** —
so this is asserted on the package the cataloger produces, not left to the store.

**The archive is small and unusually well rated.** Measured 2026-08-13: 2,725 records, 3.4 MB
against npm's 203 MB. 1,518 GHSA, 1,197 RUSTSEC, 10 `MAL-*` (excluded, D15), 87 withdrawn
(dropped at ingestion, D16). **62% carry a severity**, against roughly half across OSV as a
whole — RUSTSEC rates its own advisories. 3,657 ranges are `SEMVER` and 190 `ECOSYSTEM`.

**Cargo's versions are semver, so the comparer is the one npm and Go already use.** Cargo
refuses to publish a crate whose version is not semver-compliant and `Cargo.lock` records the
resolved one, so there was nothing per-ecosystem to write. This is the first time D9's answer
was "the existing comparer, unchanged", and it is worth naming as such: the rule is that
version schemes get their own comparer *when they disagree*, not that every ecosystem gets one.

**A local crate is cataloged, not skipped.** The root crate and any path dependency carry no
`source` field. They are still components of the tree, and skipping them would put "not
evaluated" above zero on every healthy Rust scan — the defect `npmlock` hit with
`package-lock.json`'s root key, which made `--fail-on-incomplete` exit 2 where nothing was
wrong.

**A table header closes the block.** `Cargo.lock` v1 ends with a `[metadata]` table whose keys
name every package again. Reading past it lets a stray assignment complete a block whose own
version never arrived. Together with first-assignment-wins these are two guards on one hazard,
and they only differ on an incomplete block — which is what the test for the header rule uses,
because with both fields set the other guard makes the mutation invisible.

**Until the published database is rebuilt, a Rust scan exits 2 rather than reporting clean.**
`store.Covers()` already refuses an ecosystem the database does not hold, so the cataloger
could land before the data without a silent verdict. That ordering is safe by construction, not
by care.

---

### D63 — uv.lock, and the reader three lockfiles now share

**Decision.** `uv.lock` is read. The block scanner behind `Cargo.lock` moves into
`internal/cataloger/tomlblock` and both catalogers use it.

**This is a correction, not a feature.** D61 refused `uv.lock` on the grounds that it needs a
TOML library. That was reasoning from the format's *name* rather than from the file, and it was
wrong for eight hours: measured against `astral-sh/uv`'s own 1,650-line lockfile, the scanner
written for `Cargo.lock` reads **77 of 77 `[[package]]` blocks with none skipped**. Scanning the
real repository now finds 23 findings across all 77 packages, none of them not-evaluated.

**Worth recording as a failure mode, because it is cheap to repeat.** A deferred entry that
names a wrong constraint is worse than one that names none: "needs a third dependency" reads as
settled and stops anyone looking, where "nobody has written it" invites the twenty minutes it
actually took. The measurement that corrected it was one `curl` and one simulation of the
scanner in a throwaway script.

**The subset is the real boundary, not the format.** `Cargo.lock`, `uv.lock` and `poetry.lock`
are all TOML, and all three are machine-written as a flat sequence of `[[package]]` tables whose
name and version are bare quoted scalars. Anything outside that subset yields **no field** here
rather than a wrong one — `source = { registry = "..." }` and `wheels = [` are simply not quoted
scalars — so the reader degrades into a counted skip instead of a fabricated version. pnpm's
YAML has no such property: its nesting means a restricted reader parses fixtures and mis-reads
real files, which is why D61's refusal stands there.

**One scanner, not two copies.** The catalogers differ only in ecosystem, purl type and package
type. Duplicating the scanner would mean a fix to one reader silently not reaching the other,
and the defect that produces — a package that is never cataloged — is a false negative.

**uv needs no database rebuild**, unlike crates.io: PyPI has been ingested since slice 1, so
these findings work the moment the binary ships.

**Revised (2026-12-03, QA E3).** "Anything outside the subset yields no field" was true of values
and false of the structure: the scanner compared raw lines with "[[package]]", so a TOML comment
after the header, or a spaced or quoted key, closed the block and its package was dropped with
nothing counted. tomlblock.Lines now removes comments outside strings and skips lines inside
multi-line strings, arrays and inline tables; tomlblock.Header normalizes a header's key; and
poetry.lock reads through both. The subset stays the boundary for values, now including literal
strings, and an escaped basic string still yields no field. A file the reader cannot follow (an
unclosed string or bracket, or a header it cannot name) is an error and is reported not read, never
a shorter inventory.

---

### D64 — The Red Hat archive is spooled to disk before it is parsed

**Decision.** `Fetch` downloads the 261 MB archive to a temporary file, closes the connection,
then decompresses and parses from disk. The download retries with `Range` resume, and a
transfer that ends short of the promised length is an error rather than a short archive.

**This is the 2026-08-13 publish failure.** The build died at 1h3m with
`read csaf_vex_2026-08-09.tar.zst: read tcp ...: connection reset by peer`, and produced no
artifact that day.

**D56's instrumentation named the cause in the same output that reported the failure:**

```
provider  Red Hat CSAF VEX   10m23s  0 record(s) [2m4s fetch, 8m19s store] (failed)
```

Two minutes of transfer, eight of storing, one connection held open across both. Streaming the
archive while writing every record it produced kept the socket alive four times longer than the
download needed it, and the reset arrived in the extra time. Spooling first is not an
optimization — it removes the window rather than surviving it.

**D58's retry did not help, and that is the lesson worth keeping.** It was written the day
before for exactly this class of failure, and it covers the *delta documents*: a different code
path, reached after the archive. The retry was real and the reasoning was right; it was simply
attached to the half that was not failing. A transient-failure fix should name which transfers
it covers, because "we added retries" reads as covering all of them.

**Resumed, not restarted.** The server supports `Range`, so an interruption at 200 MB costs the
remaining 61 MB. A server that ignores `Range` answers 200 with the whole file, and that case
truncates the spool first — appending would produce one and a third copies of the archive, which
zstd rejects minutes later and nowhere near the cause.

**A short download is an error.** zstd and tar both stop at a truncation without complaining, so
a build would otherwise publish an artifact missing whatever was in the tail and say nothing.
`net/http` enforces `Content-Length` itself, so the only way a short body arrives with no error
is a chunked response — which a proxy in front of the archive can produce, and which the test
for this has to construct deliberately.

---

### D65 — The NVD window gets an end, so the backfill can be sliced

**Decision.** `NVD_UNTIL_DAYS` bounds the late end of the NVD window; `Provenance` records
`CoversUntil` beside `CoversSince`; and a seeded build's merged coverage only reaches further
back when the slice's window **touches** the range already covered.

**The problem it exists for.** The 352,000 lost ratings (D60's incident) cannot come back on
their own, and they cannot come back in one run either: every window before this ended at
"now", so `NVD_SINCE_DAYS=120` and `=365` cost the same near-full pass — NVD keeps touching
records, so 120 days of *modifications* is most of the feed. The unbounded pass is about
seven hours with **no resume point**: `db build` installs its temporary database only at the
end, so a failure at hour five discards five hours. Four attempts died exactly that way
before the README said to stop trying.

**The artifact is the checkpoint.** With an end on the window, the backfill becomes closed
slices walked backwards — `[now−240d, now−120d]`, `[now−360d, now−240d]`, … — each run
seeding from the published artifact and publishing in turn. A failed slice costs one slice.
No new checkpoint format, no resumable build: the mechanism that already carries ratings
forward nightly (`mergeRatingCoverage`, D-seeded builds) carries the backfill too.

**The honesty rule is the substance.** A slice's ratings always land in the database — they
are real whatever order the slices run in. The **claim** is what the touch rule bounds:
coverage only extends backwards when the slice's end reaches the seed's start, so running
slices out of order leaves the claim where it was rather than asserting a span with a hole in
it. A database claiming a year while holding four months of it is exactly the over-claim D20
exists to prevent, and the merge's default (`merged := fetched`) would have produced it —
both branches are written out because falling through *was* the bug.

**On a gap, the merged end is the seed's, not the slice's.** Leaving the slice's end in place
would say the artifact covers nothing since April — false in the direction that matters,
because tomorrow's nightly would look like it was widening coverage and the publish guard
would wave a narrower artifact through.

**The 120-day cap is on the window's width, not its start** — corrected after the first
slice ran. The pre-D65 cap applied to `NVD_SINCE_DAYS` alone, which was the same thing while
the end was always "now" and made every deeper slice unrepresentable afterwards: the first
dispatch of `[240,120]` had SINCE capped to 120, which made UNTIL=120 read as inverted, and
the two warnings composed into a `[120, now]` window nobody asked for. It happened to be the
most useful window in the feed and recovered the ratings corpus in one 51-minute run — luck,
not design, and the guards' own honesty (both warned, `db status` disclosed the real window)
is what made the accident visible. A too-wide slice now clamps to 120 days above its own end
and says so.

**An end with no start is ignored.** `NVD_UNTIL_DAYS` without `NVD_SINCE_DAYS` is a window
from 1999 to a date in the past — the seven-hour pass with extra steps, requested by someone
reaching for a bounded slice. An inverted window (end at or before start) is refused with a
warning rather than sent to NVD, which answers it with a bare 404 an hour in.

**What it deliberately does not do.** The API key stays optional and nearly irrelevant here:
the rate-limit pause is 20 minutes of a seven-hour unbounded pass — the time is NVD serving
2,000-record pages, and no key changes that. And each backfill slice still rebuilds OSV and
Red Hat (~77 minutes) today; a ratings-only build mode is the next slice, not this one.

**Revised (QA 2026-11-20).** The pinned end stops records entering the window during a walk but
not leaving it: a record NVD modifies mid-walk moves past the end. If it sat at an offset
already read, the next page began one record late and the record that crossed the cursor was
never emitted or withdrawn, under a window recorded as covered. When `totalResults` falls
between pages, the page just read is discarded and the cursor steps back by the difference;
a window that shrinks more than 50 times is refused. A departure and an arrival are not
confused, because nothing can arrive. A record the walk reads twice is written twice, which
both `emit` and `withdraw` absorb.

**Revised (2026-12-23), zero records is an answer only where it can be one.** A 200 with
`totalResults: 0` was read as the window's content: nothing was emitted, `CoversUntil` moved to
the request's end, and the next delta resumed past ratings nobody had read. Three rules now
stand in `fetchPage`, beside the other 200s that are not the page asked for, so a refused
answer is asked for again on the page retry schedule before the build fails.

- Zero is refused for a window of 24 hours or more that ends within 24 hours of the run. NVD
  modifies records every day, and every scheduled delta is at least that wide, because
  `ResumeFrom` steps back 24 hours from the seed's checkpoint.
- Zero is accepted at the first request of a window that closed more than 24 hours before
  the run. NVD filters on each record's current `lastModified`, so a closed period empties as
  its records are edited again: every window sampled between 2022-01 and 2023-08 answered 0 on
  2026-12-23. Refused, one such slice ended the backfill for good, which is what the first
  form of this rule did for a day. The run reads the clock once, so a retry cannot turn a
  refused window into an accepted one.
- Zero is refused from any later page. No window empties between two requests, so after an
  earlier page of the same walk counted records it is refused whatever the window's length or
  end. Taken as content, the shrink rule above stepped back to nothing and the walk ended as
  complete with the pages after it unread.

A request with no start date is the whole feed and is refused when empty, whatever its end.
Gives up: a failed empty answer to the first request of a window closed in the past is
recorded as covered, because nothing in the answer tells it from a truly empty one.

---

### D66 — A build that re-rates without re-fetching

**Decision.** `db build --ratings-only --seed <ref>` carries the seed's advisories verbatim —
a file copy, not a record copy — and runs only the rating annotators on top. The advisory
providers do not run.

**It exists to make D65's slices affordable.** A backfill slice needs the NVD window and
nothing else, but every build rebuilt OSV (~54 minutes, almost all of it store) and Red Hat
(~21 minutes) regardless — 75 minutes per slice of work whose output is identical to the
seed's. Three slices would have spent nearly four hours rebuilding the same advisories three
times inside a 2-hour job cap.

**The advisories' provenance is carried too**, because it is true: this build did not fetch
them, so their `DataAsOf` is the seed's, and `db status` says so. A ratings-only publish
therefore never claims fresher advisory data than it has — the freshness that regressed is
the freshness that was already published.

**Two refusals, both the D60 class.** Without a seed there are no advisories at all, and an
empty-advisory database published over a real one is the bootstrap incident again. Without an
annotator enabled the build would change nothing, and "changed nothing" arriving as success
trains the operator to trust a no-op.

**The withdrawal caveat is the cost, and it is bounded by the nightly.** A full build drops
advisories withdrawn upstream since the last run (D16 at ingestion); a ratings-only build
carries them, because it does not consult the providers at all. Acceptable when the seed is at
most a day old — the next nightly rebuild sweeps them — and wrong for anything older, which is
why the flag's own usage text says so rather than leaving it to this document.

---

### D67 — One index key per (package, advisory)

**Decision.** The `advisories` index maps `<eco>\x00<name>\x00<advisoryID>` to nothing,
one key per pair, replacing per-package JSON arrays of IDs. Schema 8 → 9.

**Why.** Measured three times: the OSV stage spends ~47–54 minutes storing against ~1.5
fetching, after D57's batching. The cost was `appendID`'s read-modify-write — every insert
re-read, unmarshalled, scanned and re-wrote its package's whole ID list, quadratic on hot
packages. A composite key is one blind `Put`: no read, no marshal, dedup free because a
re-Put lands on the same key.

**Lookups walk a cursor from `Seek(prefix)`, and the prefix ENDS with the separator** —
without it `openssl` prefix-matches `openssl-foo`, the substring-collision class CLAUDE.md
documents, moved into the key space. The prefix is built in exactly one function shared by
every writer and the scan, so they cannot disagree.

**The bootstrap does not repeat the v8 incident.** `OpenSeedRatings` reads schema N−1 for
the RATINGS bucket alone (its shape did not change); the ratings-only path refuses an old
seed entirely, because it carries advisories verbatim and the advisories are what changed.
D60's guard compares the first `:v9` push against `:v8`, so 357,678 ratings is the floor a
bootstrap must carry.

---

**Revised 2026-12-16: a lookup decodes the entries of its own key.** The record is stored
whole, once, and `Lookup` decoded it whole for every key that reaches it. One Ubuntu kernel
CVE holds an entry for every kernel flavour of every release, each listing its versions: a
lookup of `linux` under `Ubuntu:24.04:LTS` decoded 12,341 records, 1,085 MiB of JSON, into
1,897,954 affected entries and 43,631,920 version strings, to use the 12,341 entries of its
own key (0.65%); `kernel` under `Red Hat:9` used 0.52% of 2,166,237. A scan of one Ubuntu
kernel package held 4.47 GiB and took 11.7 s, and five passed a 9 GiB cap, on the database of
2026-12-14; Grype on the same two SBOMs held 0.43 GiB and 1.9 GiB. Found when a crafted
150-package SBOM took 44 GiB; every release has it. The rule: `decodeForKey` splits a record's
`affected` array without decoding it, passes over an entry that `json.Marshal` wrote for
another ecosystem on its opening bytes, reads any other for its two names, and decodes in
full only an entry whose ecosystem and normalized name are the key's, in stored order. The
matcher read no other entry (its own filter is the same test), so the report is the same:
one kernel package 0.37 GiB and 7.1 s, five 1.75 GiB and 33 s, the 12,290 findings identical.
What stays: the record is stored whole (D13) and `Advisory(id)` returns it whole; the index
and the database are unchanged, so no rebuild. Three options were measured. Caching decoded
records by id did not lower the memory (4.67 GiB and 7.14 GiB). Storing a trimmed copy of the
record under every key would take the 4,503 MiB of record JSON to 9,804 MiB (16,972,138 keys,
5,834 MiB of repeated headers). Storing the header once and each key's entries in its index
value adds no size and answered a kernel name in 0.17 s where this takes 7.1 s, but it changes
the database schema, the published artifact and what a released binary can read: not built,
recorded in `docs/deferred-decisions.md`. Tests: `TestLookup_AnswersWithTheKeysOwnEntries`,
`TestLookup_DoesNotBuildOtherPackagesEntries` (an allocation bound), and
`TestDecodeForKey_NamesAndSpellings`; seven mutations, all caught, one of them after a row
was added for an entry of another ecosystem that is not spelled as Marshal spells it.

### D68 — Four language ecosystems, and the comparers that carry them

**Decision.** Maven, RubyGems, NuGet and Packagist are ingested from OSV and matched with
per-ecosystem comparers ported from each ecosystem's canonical implementation: Maven's
ComparableVersion (3.9.x — the line GHSA ranges were authored against, not Maven 4),
rubygems' Gem::Version, NuGet.Versioning's VersionComparer.Default, and composer's
VersionParser over PHP's version_compare.

**Measured before built** (2026-08-18): 6,948 / 4,656 / 1,877 / 6,938 records; RubyGems is
75% MAL-* (excluded, D15) so its real corpus is ~1,078; ranges are almost entirely
ECOSYSTEM-typed, so the comparers carry the whole matching burden — which is why each was
specified by research against the canonical source, oracle-validated (composer 98/98 against
its own test data; Maven replaying its entire ~600-assertion suite), and implemented in the
main loop per D9's delegation rule. All four tables passed on first run.

**The Drupal fold.** The Packagist archive carries 521 records keyed
"Packagist:https://packages.drupal.org/8" — Drupal contrib advisories, all drupal/* names
with pkg:composer purls. They are ingested with the key REWRITTEN to plain "Packagist":
no lookup can ever construct the qualified key, so preserving it stores unreachable data,
and the drupal vendor is reserved on packagist.org so the fold cannot collide. Packagist
only — a distro's release qualifier (Alpine:v3.19) is part of its key by design (D6), and
the fold's own test pins that it must NOT generalize.

**Name plumbing the purls forced.** Maven's OSV names are group:artifact (12,457 of 12,457
measured) while its purls are pkg:maven/group/artifact, so the CycloneDX namespace join is
":" for maven and "/" for everything else. NuGet package IDs are case-insensitive (98%
of advisory names are mixed-case), so NormalizeName lowercases NuGet — one definition,
shared by store and matcher, as always.

**Recorded divergences from the canonical implementations**, all in the refusing direction:
an empty version errors everywhere (rubygems reads it as 0, Maven as equal-to-0 — both
would mark a package clean on corrupt input); NuGet's internal-whitespace tolerance
("1. 2 .3") is rejected; Maven digits are ASCII-only (Maven 4's rule; 3.x accepts Unicode
digits via Character.isDigit). Faithful oddities kept: NuGet's int32 label overflow falls
back to string comparison, composer's patch > stable and uppercase-STABLE-below-dev, and
Maven's BigInteger-zero outranking int zero.

**Verified end to end** on a seven-probe SBOM: log4shell at critical 10.0 through the Maven
namespace join, Spring's .RELEASE alias resolving in a live lookup, Newtonsoft.Json through
the NuGet case fold, DRUPAL-CONTRIB-2017-082 through the Packagist fold, and nokogiri's
1.13.0.rc1 caught inside its vulnerable range through Gem prerelease ordering. SBOM scans
work today; lockfile catalogers (Gemfile.lock, composer.lock, packages.lock.json) are the
next slice.

**Revised (QA 2026-11-20).** "NuGet is lowercased because NuGet IDs are case-insensitive" left
Packagist and crates.io returned unchanged, on a premise nobody measured: that they are
case-sensitive. They are not. Composer requires a lower-case vendor/name and `composer.lock`
records it that way; crates.io refuses a name that differs from an existing one only by case.
OSV's records are inconsistent about it — in the local database 2 of 1,394 Packagist names and
5 of 1,581 crates.io names carry capitals (KnpLabs/knp-snappy, WWBN/AVideo, SurrealDB, Deno,
Tauri, mdBook, Simple-Wayland-HotKey-Daemon) — so a lockfile's own lower-case name reached
none of their advisories: `knplabs/knp-snappy@1.7.0` scanned clean against GHSA-vpr4-p6fq-85jc.
`NormalizeName` now lower-cases both, on the store index and on both sides of the matcher.
crates.io's `-`/`_` equivalence is not folded; one crate has one published spelling and both
sides carry it. **npm is left alone:** the same symptom exists (`openclaw` against an advisory
filed under `Openclaw`), but the npm registry still holds legacy mixed-case packages distinct
from their lower-case namesakes, so a fold would join two packages. **Takes effect** with a
database built by this version: the index key is written at build time, so this binary against
an older database, or an older binary against a newer one, misses the seven capitalised names
from the side that was not folded.

---

### D69 — Lockfile catalogers for the D68 ecosystems

**Decision.** A directory scan reads `Gemfile.lock`, `composer.lock` and `packages.lock.json`,
completing the path D68 opened: the ecosystems matched from SBOMs now match from checkouts.
Maven deliberately has no entry here — it has no lockfile; its path is jar scanning, still
deferred.

**Gemfile.lock is indentation-sensitive and the indentation is the parser.** In the `GEM`
section's `specs:` block, a 4-space line is an installed package and a 6-space line is that
package's dependency CONSTRAINT (`actionpack (= 7.0.4)`) — cataloging the 6-space lines
would invent packages at versions nothing installed. The distinction is pinned by its own
test. `GIT` and `PATH` specs are counted and skipped, not cataloged: their source is not
rubygems.org, and a fork at version X need not carry the fix that rubygems' X carries —
the same treatment Pipfile's VCS entries get, for the same reason.

**composer.lock keeps versions verbatim, `v` prefix and all.** The Composer comparer owns
normalization; a cataloger that stripped the prefix would be a second definition of that
rule, one drift away from disagreeing with it. `dev-*` versions are counted and skipped —
the comparer refuses branches by design, and the skip is the honest surface for that
refusal. Both `packages` and `packages-dev` are read: a dev dependency is still installed
in CI, which is where a scan runs.

**packages.lock.json walks every framework and dedupes on (name, resolved).** One package
restored for net6.0 and net8.0 is one component, not two. `"type": "Project"` entries are
project references with no resolved version — counted, skipped, never guessed at. Names
keep their case verbatim; `NormalizeName` lowercases NuGet at match time, in the one
definition store and matcher share.

**What this does not change.** The exit-2 contract for recognized-but-unreadable formats
(D61) is untouched: pnpm and yarn berry still refuse. And the counted-skip invariant —
Components == Cataloged + skips, held by every cataloger since slice ⑥ — is asserted for
each of the three by the caller-first tests, before the parsers' own.

**Revised (2026-12-23), the other name each tool writes.** Bundler names the lockfile of a
`gems.rb` project `gems.locked` (`shared_helpers.rb`, `default_lockfile`, rubygems v3.5.0).
NuGet writes `packages.<project>.lock.json` where several projects share a directory (NuGet's
PackageReference page, and `PackagesLockFileUtilities.GetNuGetLockFilePath` in NuGet.Client).
Both were read on 2026-12-23. Neither name was looked for: a `gems.locked` with 39 findings
scanned as nothing, exit 0. Both now go to the existing readers, with the same refusals,
counts and depth limit. The match is case-sensitive, and an empty project name is no match.
Where a directory holds both names of one format, both are read.

---

### D70 — Jar scanning: identity from pom.properties, never from the filename

**Decision.** `assay scan app.jar` (and every `*.jar`/`*.war` a directory scan finds) reads
Maven identity from `META-INF/maven/<group>/<artifact>/pom.properties` entries — every one of
them, recursing into nested archives to depth 3 with a 512 MiB per-entry cap. A jar with no
pom.properties is a counted, disclosed skip. Nothing is ever guessed from the filename or
MANIFEST.MF.

**The refusal to guess is the decision.** `foo-1.2.3.jar` names a file, not a package: a
fabricated GAV is wrong in both directions — a false positive against coordinates nobody
ships, or a false negative clearing coordinates they do. Other scanners take the filename
heuristic; assay takes the loud skip, and the summary line ("2 components seen, 1 evaluated,
1 not evaluated") is that refusal made visible.

**Every pom.properties in an archive is a component.** A shaded jar embeds its dependencies'
entries, and surfacing all of them is the only way a shaded log4j is caught. A nested jar
with no identity of its own still recurses — an anonymous shell around identified contents
is the ordinary Spring Boot shape (`BOOT-INF/lib/*.jar` needs no special casing; it is just
a zip entry ending in .jar).

**The caps refuse loudly.** Depth past 3 and entries past 512 MiB are counted skips, never
silent truncation — a zip-bomb guard that quietly dropped the tail would read as coverage.

**Verified end to end**: a synthetic fat jar — anonymous outer, log4j-core 2.14.1's
pom.properties nested under BOOT-INF/lib — reports log4shell at critical 10.0 with the outer
shell counted as not evaluated. This closes the Maven checkout path D69 could not (Maven has
no lockfile): SBOM, jar and fat jar all match now.

**Deferred, recorded**: jars inside container images need a whole-tree walk the Source
interface does not expose yet — the image path still catalogs OS packages only.
**Revised by D160 (2026-11-09):** the image path reads two fixed locations — installed npm
packages under the global `node_modules` roots and Go binaries in the standard bin
directories — in one layer pass; jars inside images and everything at unnamed paths stay
unread and disclosed.

**Revised (QA 2026-11-20).** "A jar or war" was two extensions, asked in three places that did
not agree in effect: the directory walk matched `.jar` and `.war` by name and passed over
everything else, while a file named as the target was read by its contents (ZIP magic and a
`META-INF/` entry). `app.ear` holding log4j-core 2.14.1 scanned clean inside a directory and
was read correctly when named directly. One list now answers all three (`.jar`, `.war`, `.ear`,
`.par`, `.sar`, `.nar`, `.hpi`, `.jpi`, `.kar`, `.lpkg`), case-insensitively, for the walk, for
nested archives and for the target's name check. `.rar` is left out: a JCA adapter shares the
extension with RAR archives, which are not ZIPs. In the same pass the walk reads
`requirements-*.txt`, `requirements_*.txt` and `requirements.*.txt` as it reads
`requirements.txt` (D38), and names on stderr the manifests it recognizes and has no reader
for — `pom.xml`, `gradle.lockfile`, and a `package.json` with no lockfile beside or above it —
as not read. Those notes are not incompleteness (`Unread.Failed` is false): no gate reads them
and they are not in the JSON `unread[]`, the standing `requirements.txt` had before D38.

**Revised (2026-12-04, QA L6).** A jar is inventoried only when it is whole. `archive/zip` takes
the first end-of-central-directory record it meets in a file's last 64 KiB, wherever it sits, and
the nested jars of a Spring Boot jar are stored uncompressed, so their own end records lie intact
inside the outer file. A jar with its last 200 bytes cut therefore opened as its last nested jar:
the application's own component missing, the nested one reported, exit 0. That held for a plain
jar since this decision, and for a jar with a launch script in front since QA 2026-12-03 L6 let
the bare path classify one by structure. Every archive the cataloger opens — the target, by bare
path or `jar:`, the classifier's structural test, and every nested jar — now goes through
`source.OpenZip`, which refuses it as damaged unless the end record ends the file (its comment
length accounts for exactly the bytes after it), the central directory sits immediately before it
and begins with a central header holding as many entries as the record counts, and no local-header
signature appears before the archive's lowest local header. The last rule is what catches a file
cut exactly where a stored nested jar ends, which is otherwise a whole zip behind the outer
archive's entries; a launch script contains no such signature, and directory offsets either
relative to the archive or rebased onto the file (Spring Boot writes the latter) both pass. A
damaged target is an input error, exit 2; a damaged nested jar is a counted skip, as an unreadable
one already was. A file under a Java archive's name that holds an end record but not a whole
archive is now said to be damaged rather than "not a jar". The cost is that bytes appended after
an archive are refused too — `java` tolerates them when it can re-anchor the directory, but a scan
cannot tell appended bytes from a cut that landed on an inner end record. A zip64 archive (past
65,535 entries under D112's 512 MiB bound) keeps the end-of-file rule and leaves the directory's
place to `archive/zip`'s zip64 reading. D112's bounds are unchanged and are checked before any of
this is read.

---

### D71 — Rocky Linux, and the five decisions the RPM-family research fixed

**Decision.** Rocky Linux 8/9/10 are ingested from OSV's `Rocky Linux` archive (measured
2026-08-19: 3,941 records, 84.1% carrying CVSS v3 vectors, CVE linkage via `upstream` at
99.3%) under release-qualified keys `Rocky Linux:<major>`; an os-release `ID=rocky` routes
there, and the existing RPM comparer applies. Rocky leaves D50's not-evaluated list; Alma,
Fedora and the rest stay on it until their own slices land.

**The research fixed five decisions at once, recorded here because the next four slices
reuse them:**

1. **`related` joins the CVE read (D3 revised), scoped to distro-authored records.** Alma
   keeps its CVEs ONLY in `related` — under D3 as written it would ship with zero ratings,
   silently. The scope stays narrow because `related` on GHSA records carries genuinely
   related-but-different advisories, and a global read would fabricate alias joins.
   Implemented with the Alma slice, which cannot ship without it; Rocky does not need it.
2. **A feed without CVSS stores its vendor severity word losslessly AND joins NVD** — both,
   not either: the word is what the vendor asserted (D13: store upstream, derive at query
   time), the NVD join is what D25 aggregates. Alma/Amazon/Fedora need this; Rocky mostly
   does not (84% native vectors).
3. **Module builds are dropped and counted (D47's answer), not stream-matched.** Rocky 8 is
   86% module entries, 9 is 28%, 10 is 0% — so Rocky 8's coverage through this provider is
   thin and the skip counts say so on every scan. Reading rpmdb's MODULARITYLABEL and
   matching stream-qualified is its own future slice; until then the loud skip beats a
   stream-blind match that would be wrong in both directions.
4. **OSV is the primary feed where it exists.** Confirmed against the alternatives by
   measurement: Alma's own errata API is missing 38% of release-10 records the OSV export
   carries; Rocky's Apollo API adds module metadata but no coverage. Enrichment later,
   primary never.
5. **SLES stays deferred behind the ndb rpmdb backend** — and the research removed the
   recorded justification for deferring ndb itself (modern SLES/BCI images cannot even be
   cataloged today). openSUSE Leap is the clean subset if SUSE-family value is wanted first.

**The hazard this ships with, disclosed rather than hidden:** Rocky's feed has measured
coverage holes — no advisory for regreSSHion at all, and 2023–24 output running 41–57% of
RHSA's. A Rocky scan's "clean" is clean-of-what-Rocky-published, a weaker statement than the
RHEL verdict, and — like every feed this research measured — errata-only, so
`--fail-on-unfixable` has nothing to gate on. The README's Rocky line says both.

**Revised (QA 2026-11-20), the stated word.** Decision 2's rule now covers a GHSA record with no CVSS
vector, whose word is `database_specific.severity`; no other database's word there is read. A
record that rates nothing at its top level takes the ratings on its affected entries, where
Bitnami publishes all of its own (D99).

**Revised (2026-11-23), Ubuntu's priority.** A record whose only severity is OSV's `Ubuntu` word
(critical, high, medium, low, negligible) is banded from it, after every vector, v2 included
(D156). Canonical states that its priority schedules fixes and is not a severity, so it never
enters the maximum beside a vector in the same record; another source's rating still can exceed
it (D25). `negligible` is Low, because None would say it was rated harmless. Derived at query
time, so no rebuild is needed.

**Revised (2026-12-11), a word beside a vector.** Decision 2 spoke of a feed without CVSS. A
feed with both now stores both for Red Hat and SUSE as it has for Oracle since D74: the word
is that vendor's rating beside its vector, per product where the vendor rates per product
(D189).

**Revised (2026-12-24), a cloud kernel record is read at the build it was rebuilt from.** OSV's
Rocky archive carries 28 RXSA records, the advisories of the SIG/Cloud rebuild of the kernel.
Each names `kernel` under the plain Rocky key and states its fix as the cloud build, the
mainline release with `.cloud` or `.cloud.N.N` after it
(`0:4.18.0-553.180.1.el8_10.cloud.0.1`); no other record of the 5,476 in the archive has
such a bound. rpm orders the mainline build that carries the same fix just below its cloud
rebuild, so a patched mainline kernel was reported: `kernel-headers`
4.18.0-553.180.1.el8_10, the build RLSA-2026:92209 names as the fix of the same four CVEs,
carried RXSA-2026:92209 as a critical finding. 21 of the 28 have such an RLSA at the same
version.

A package that is not a cloud build is now held against such a record at the build the cloud
one was rebuilt from: the tail is cut from every version compared (`rockyMainlineComparer`,
Rocky keys only). Nothing else moves. A version below that build is below the cloud build
too and is reported as before, which keeps the CVEs of the four RXSA records that have no
RLSA of their number. A package that is a cloud build is compared as written, with both kinds
of record.

One thing stays as it was. An RXSA record and its RLSA twin are two findings on a mainline
kernel below both, because their CVEs are in `upstream` and upstream is not identity (D171
revised), and the RXSA one still names the cloud build as its fix.

---

### D72 — AlmaLinux, spending the two D71 decisions it could not ship without

**Decision.** AlmaLinux 8/9/10 are ingested from OSV's `AlmaLinux` archive (measured
2026-08-19: 5,606 records — 4,405 ALSA (security), 979 ALBA (bugfix), 222 ALEA (enhancement),
1 withdrawn) under release-qualified keys `AlmaLinux:<major>`; an os-release `ID=almalinux`
routes there, and the existing RPM comparer applies. AlmaLinux leaves D50's not-evaluated
list, the second (and so far only other) distro to do so after Rocky in D71.

**Where D71's research paid off directly.** Two of the five decisions D71 recorded were
written FOR this slice, not for Rocky, which needed neither:

1. **`related` joins the CVE read (D3 revised).** AlmaLinux's archive carries zero `aliases`
   and zero `upstream` on every one of its 5,606 records — the CVE lives ONLY in `related`.
   Implemented scoped to distro-authored records (`osv.distroAuthored`): ALPINE, DEBIAN,
   UBUNTU, RLSA (Rocky) and AlmaLinux's own ALSA/ALBA/ALEA qualify; GHSA, RUSTSEC and every
   other language-ecosystem namespace do not, because their `related` names genuinely
   different, merely similar advisories, and a global read would fabricate an alias join
   between two distinct vulnerabilities.
2. **Vendor severity words, stored losslessly (D13).** 0% of the archive carries a CVSS
   vector anywhere — severity exists only as the summary's leading word ("Important: openssh
   security update", following Critical/Important/Moderate/Low, the RHSA convention Alma
   inherits byte-for-byte). Stored as a `VENDOR_WORD` severity entry at ingestion and banded
   by `internal/severity` at query time (D13's usual split), never banded at ingestion.
   Critical→critical, Important→high, Moderate→medium, Low→low; an unrecognized word bands
   Unknown rather than a guessed default (D17).

**ALBA and ALEA are dropped at ingestion, not stored and filtered later.** Bugfix and
enhancement errata name no vulnerability at all — a different reason from `MAL-*` (D15),
which IS a security finding, only of a different class. Mirrors the withdrawn/`MAL-*`
pattern: dropped in `osv.Convert`, so no query path can forget the check (D16).

**The module-build guard needed no new code, only a wider key.** D71's guard
(`internal/matcher`'s `moduleBuildBound`) is gated on the RPM comparer, not on any ecosystem
string, and already recognized both spellings — Red Hat/Rocky's `module+el` and AlmaLinux's
own `module_el` — because `rpmModuleBuild` was written against both from the start. Routing
`AlmaLinux:N` to `version.RPM{}` was the only change the guard needed; it is proven by a
caller-first test (an Alma module-build fix reaches the same skip-and-count path), not by new
production code.

**Disclosed rather than hidden:** an AlmaLinux verdict carries Rocky's errata-only caveat
(measured against the same OSV pipeline) plus a shape of its own — every severity is a vendor
word rather than a score, and unlike Rocky's 84.1% native CVSS coverage, AlmaLinux has none at
all. The README's AlmaLinux line says so next to the feature.

---

### D73 — Amazon Linux, the first updateinfo provider

**Decision.** Amazon Linux 2 and 2023 are ingested from their own repos' `updateinfo.xml`
(repomd indirection followed live — the final URLs carry rotating hashes), keys
`Amazon Linux:2` / `Amazon Linux:2023`; `ID=amzn` routes on VERSION_ID, and AL1
("2018.03") and AL2022 stay not-evaluated with the version named. `AMAZON_ENABLE` is on
by default, like Red Hat: the published artifact should carry it.

**D71/D72's decisions applied unchanged**: CVE references land in `Related`
(distro-authored), severity is a VENDOR_WORD stored losslessly and banded at query time.
Two facts the feeds forced: Amazon spells the middle band **Medium** (never RHSA's
Moderate — both words now map), and AL2 writes the words lowercase while AL2023
capitalizes them, so the provider canonicalizes case before storing (the severity map
stays deliberately case-sensitive; normalization is the provider's job, verified by
mutation both ways).

**Core-only is a known partial view, disclosed** (the one new decision): AL2's 73 extras
repos (964 advisories — docker, ecs, kernel livepatches) are not fetched. Fetch prints
one line saying so, and the usage text carries the same sentence. Extras become their own
decision when someone scans an image that uses them.

**No modularity in Amazon's release strings** — the RPM module-build guard is inert here
by construction, noted in the package doc rather than tested against nothing.

---

### D74 — Oracle Linux, and the first OVAL parser

**Decision.** Oracle Linux 5–10 are ingested from Oracle's ELSA OVAL feed
(com.oracle.elsa-all.xml.bz2, spooled per D64, streamed through stdlib bzip2+xml): the
criteria tree (AND/OR over rpminfo tests) is walked per major, one Advisory per
(ELSA, major) under keys `Oracle Linux:<major>`. `ID=ol` routes; `ORACLE_ENABLE` on by
default. 9,796 definitions, the richest severity data of the family: CVSS v3 vectors parsed
natively, the vendor word stored beside them (D71 decision 2, both arms).

**The v2 decision.** 8.8k pre-2016 definitions carry CVSS v2 only. A v2 parser was
considered and rejected: their band comes from the NVD join via the CVE in `Related` —
the same fallback arm decision 2 already names, and one less scoring implementation to
keep faithful.

**The UEK guard is cross-definition, corrected from the design.** The brief assumed the
multi-train ambiguity lives inside one definition's criteria; measured against the real
archive it does not — three separate ELSAs fix the same CVE's `kernel-uek` at three
different EVRs for one major. The guard therefore indexes (CVE, major, package) across the
whole corpus and drops-and-counts collisions: matching a version against the wrong kernel
train is wrong in both directions, and 857 OL8 / 817 OL9 groups collide. Module-stream
conflicts fall out of the same guard for free.

**Disclosed, not fixed here:** ksplice- and FIPS-lineage packages are not filtered — the
Ubuntu-D53-shaped hazard, recorded in the package doc and this entry as the follow-up
decision Oracle still owes.

**Revised (2026-12-03, QA L4).** Since QA 2026-12-03 L4 the system-architecture gate ('Oracle Linux
arch is X', an <arch> state on the oraclelinux-release object) is read. A fix's scope is (stream,
architecture), so each architecture's fixes group, window and supersede among themselves. Agreeing
architectures merge into one Affected entry naming them in Affected.Arches, and an ungated fix names
none. The matcher applies an arch-scoped entry when the system architecture is among them, or when
it cannot be told. That architecture comes from the package's own arch when it names a system (not
noarch, src or 32-bit x86), else from the one architecture the inventory names; a 32-bit x86 package
on an unnamed system matches x86_64 or 32-bit x86 scopes.

---

**Revised (QA 2026-11-20).** "One `advisory.Advisory` per (ELSA, major)" put two records under
one id, and the store keeps one record per id, the last written (D90's hazard, which this
decision predates and was never checked against). An ELSA covering OL8 and OL9 kept its OL9
record alone; the index rows for OL8's packages survived and pointed at it, the matcher
filtered its entries on ecosystem and found none, and the package was judged clean with no
skip. Measured on the live archive 2026-11-20: 759 ids emitted more than once, 841 records
overwritten, 4,838 affected entries unreachable (OL8 1,507, OL9 299); `bpftool@5.15.0-0` on
OL8, below ELSA-2026-500643's fix, returned no finding and exit 0. Nothing at record level
differs between two majors of one ELSA, so `normalize` now emits one record per definition
carrying every major's entries, the shape Red Hat's records have. After the change the same
archive yields 10,038 records under 10,038 distinct ids. `SkippedNoPackages` is still counted
per (definition, major). `Fetch` also refuses an archive that would emit an id twice (two
definitions calling themselves one ELSA) instead of publishing it. The test that pinned the
colliding shape now demands the joined one, and a second holds both majors through the store
and the matcher. **Not done:** `dbcmd.Update` still accepts a repeated id from any provider.
A general refusal there would also refuse Red Hat's and SUSE's deliberate second copy of a
document (D129, D135), so it needs a rule for which repeats are intended.

### D75 — Fedora, shipped with its hazards counted

**Decision.** Fedora's current releases are ingested from Bodhi's REST API (security
updates, `FEDORA-` ids only so EPEL cannot fold in) under keys `Fedora:<release>`;
`ID=fedora` routes; `FEDORA_ENABLE` on by default. The research ranked Fedora last on
value-per-effort, and the answer is not to skip it but to ship every weakness loud:

1. **The API is slow and bot-fronted** — sequential pagination, descriptive User-Agent,
   and up to three attempts per page for 429/5xx, a reset or truncated transfer, or the
   individual HTTP request timing out. A cancelled or expired build stops immediately.
2. **CVEs come from prose** — regex over title+notes, measured ceiling 81.7%. Every update
   with no extractable CVE is COUNTED and the build log says so; the miss is never silent.
3. **The 13-month EOL freeze** — an EOL'd release gets no new advisories, so its lower
   bound silently freezes. Fetch names which releases were fetched and says exactly that;
   the usage text repeats it. The scan side cannot know a release went EOL, so the
   disclosure lives where the knowledge does.

Bodhi's severity ladder (urgent/high/medium/low/unspecified, measured lowercase) maps
faithfully as its own VENDOR_WORD entries — Urgent→critical, High→high, the shared
Medium/Low, and `unspecified` deliberately unrecognized: it is Bodhi's own "nobody set
one", which is Unknown, never a defaulted Low (D17). 0% CVSS in the feed; the NVD join
carries the rest (D71 decision 2).

This closes the buildable RPM family: Rocky, Alma, Amazon, Oracle, Fedora (D71–D75).
SLES remained behind the ndb rpmdb backend until D76.

**Revised (QA 2026-11-20).** Two gaps. (1) The release list is kept by hand and had fallen
behind: Fedora 45 was current in Bodhi (with F43 and F44, read 2026-11-23) and was not fetched,
so its packages were reported not evaluated. F45 is added, and the build log no longer calls the
list Bodhi's own. Reading Bodhi's release list at build time was not chosen here; the revisit is
in `docs/deferred-decisions.md`. (2) The walk stopped on each response's own `pages`, so an
empty or reshaped page ended the release early with the release declared covered. Page 1's
`total` is now compared with what the walk received, and more than 2% short is refused.

**Revised (2026-12-03, QA F1 F5 F6 K4).** Since QA 2026-12-03 F1/F5/F6/K4: CVE ids are also read
from security=true bugs[] titles. Each release key is dated by its own updates (KeyAsOf). An update
whose release.name or release.version contradicts the queried release fails the release. Bodhi's
total is compared against distinct update aliases, not rows.

---

### D76 — The ndb rpmdb backend: cataloging only, SLES's own advisory feed still open

**Decision.** `internal/cataloger/rpmdb/ndb.go` reads rpm's third on-disk container format —
openSUSE's and SLES's own, `/usr/lib/sysimage/rpm/Packages.db` — and feeds the same
format-agnostic header parser (`header.go`) the BerkeleyDB and SQLite backends already share
(D44). `scancmd.go`'s RPM routing switch, which used to refuse an `ndb` database BY NAME
(`"...which this build does not read; there is no SUSE advisory source for it to serve"`),
now reads it exactly like the other two. This is cataloging only: `pkgmeta.Distro.Ecosystem()`
still has no key for `sles` or `opensuse-*` (D50 routes only `rhel`), so an ndb image's
packages are catalogued unkeyed, and the matcher reports them not evaluated — the same shape
D43 gives every unrouted RPM family. A SUSE advisory provider is the next slice, not this one.

**Why now.** D44 deferred ndb with two reasons bundled into one sentence: "openSUSE/SLES
only, no Red Hat lineage uses it, and there is no SUSE advisory provider for it to serve."
`docs/deferred-decisions.md`'s SLES research (feeding D71–D75, measured 2026-08-19) split
that sentence and found only the second half still true: modern SLES/BCI images could not be
**catalogued at all**, independent of any advisory question. That half of the justification is
what this closes; the advisory half is exactly as open as it was.

**The format, verified against the source, not the sketch that opened this slice.** Every
on-disk fact came from `rpm-software-management/rpm@master`,
`lib/backend/ndb/rpmpkg.c` (`rpmpkgReadHeader`, `rpmpkgReadSlots`, `rpmpkgReadBlob`,
`rpmpkgWriteBlob`), then checked against a REAL `registry.suse.com/bci/bci-base:latest`
`Packages.db` pulled with a throwaway `go-containerregistry` program (not committed — see
below). Two things the opening sketch had only approximately right:

- **Every integer is little-endian, unconditionally.** Unlike BerkeleyDB (`bdb.go`), which
  writes host order and uses its magic as a byte-order probe because s390x is a supported RHEL
  platform, ndb's own source has no such probe anywhere — it was written once, for x86, and
  the format never grew one.
- **A block is 16 bytes**, confirmed both in `rpmpkg.c`'s `BLK_SIZE` and by recomputing a real
  blob's block count from its stored length and getting the slot's own `blkcnt` back exactly.

The full layout: a 32-byte header (`RpmP` magic, version, generation, `slotnpages`,
`nextpkgidx`, all little-endian `uint32`) occupies the byte range of the slot table's first two
entries; the slot table proper is `slotnpages × 4096` bytes of 16-byte slots (`Slot` magic,
pkgidx, block offset, block count), stamped with the magic on every slot — occupied or not —
so a missing magic anywhere means the table itself is damaged; a deleted or never-allocated
slot has the magic but a zero block offset, nothing else; each occupied slot's blob starts with
a 16-byte head (`BlbS` magic, pkgidx, the database's own generation counter, byte length), the raw rpm header
(the same bytes `parseHeader` already reads out of the other two backends), zero padding to a
whole number of blocks, and a 12-byte tail (adler32 checksum, byte length again, `BlbE` magic).
rpm's own reader skips the adler32 check on an ordinary read and verifies it only when
explicitly asked; this reader always verifies — the cost is one pass over bytes already being
read, and D45's SQLite/BerkeleyDB backends both do full structural validation before trusting
anything, for the same reason.

**Corruption is split the same way the other two backends split it (D45).** A damaged slot
table — a slot without its magic — fails the WHOLE read: the table is what makes every
pkgidx/block-offset pair trustworthy, so once it is suspect nothing downstream can be either. A
damaged individual blob — wrong magic, a length mismatch, an adler32 mismatch, a pkgidx beyond
what the header's own `nextpkgidx` says was ever allocated, two slots claiming the same pkgidx —
is a counted, per-package skip, the same way one unreadable header blob is on the BerkeleyDB and
SQLite paths. A truncated file is refused at both the slot-table and the per-blob level. None of
this is theoretical: mutation-tested by deleting each guard in turn and confirming the relevant
test goes red (the deleted-slot skip, the slot-magic check, and the adler32 check each turn a
passing test red when removed), and the scancmd routing line was mutation-tested the same way —
removing the `case rpmFound.ndbPath != "":` arm turns both the cataloging test and the
end-to-end `Run` test red.

**Verified against the real file.** `registry.suse.com/bci/bci-base:latest`, pulled
2026-08-20, single layer, `Packages.db` 5,595,120 bytes, `slotnpages` 1, `nextpkgidx` 146 (145
package-index numbers ever allocated), 144 occupied slots. `ReadNDB` recovers **138 packages,
0 skipped, 0 corrupt** — the gap from 144 is 6 `gpg-pubkey` keyring entries this build filters
(D44's rule, reached from ndb through the shared header pipeline) and the one already-deleted
slot the header's own bookkeeping implies (145 allocated − 144 occupied), which is a real,
in-the-wild instance of the deleted-slot path the fixture tests exercise synthetically. Three
samples, byte for byte as read: `sles-release 15.7-150700.67.6.1` (source `sles-release`),
`rpm-ndb 4.14.3-150400.59.19.1` (source `rpm-ndb` — rpm's own ndb-aware tooling, installed on
the image whose database this slice now reads), `zypper 1.14.98-150700.13.6.1` (source
`zypper`). Every sampled package's `SOURCERPM` stripped correctly (D8), confirming the shared
header pipeline is genuinely reached, not reimplemented.

The pull program and the real `Packages.db` are not committed — a multi-MB binary is not a test
fixture (see `docs/deferred-decisions.md`'s note on this same tradeoff for the BerkeleyDB
fixture). The committed tests instead hand-build a ≤20 KB synthetic ndb file in Go, covering two
packages, one deleted slot, a corrupt slot-table magic, a truncated file, and a damaged blob
(adler32 mismatch) — both at `internal/cataloger/rpmdb` (`ndb_test.go`, sharing the package's
own `buildHeader` test helper) and, independently reimplemented from the same source facts
because it is a different package, at `internal/scancmd` (`rpm_test.go`, `buildNDBFixture`) for
an end-to-end `Run` test: an ndb-backed SLES image now scans to completion — one package
catalogued — and fails only because nothing keys `sles` to an ecosystem yet, not because the
database could not be opened at all.

**What is still open**, and belongs to a future slice, not this one: a SUSE advisory source
(there still is none — `docs/deferred-decisions.md`'s SLES entry is otherwise unchanged), and
therefore `pkgmeta.Distro.Ecosystem()` keys and `version.For` comparer routing for `sles` and
`opensuse-*`. This slice deliberately does not touch either.

---

### D77 — SLES and openSUSE Leap from SUSE's CSAF VEX, closing the RPM family

**Decision.** SLES and openSUSE Leap are ingested from SUSE's CSAF VEX feed (the 445 MB
`csaf-vex.tar.bz2`, spooled per D64, delta'd via an oldest-first `changes.csv`), reusing the
Red Hat CSAF machinery's shape. Keys: SUSE's per-module product names (393 measured raw)
fold to `SLES:15.SPn` / `SLES:16.0`; Leap maps 1:1 to `openSUSE Leap:15.6`; Tumbleweed is
refused by name — rolling, no release axis to key on. `ID=sles`/`opensuse-leap` route;
`SUSE_ENABLE` on by default. This closes the research's six-distro RPM family (D71–D77,
over D76's ndb backend).

**The byte-for-byte key agreement is the slice's load-bearing test.** The cataloger derives
keys from os-release VERSION_ID (verified against real bci-base 15.6, Leap 15.6 and
Tumbleweed images) and the provider from product-name folds; a one-character disagreement
is a silent clean verdict, so a dedicated test asserts both sides produce identical strings
— and a mutation planting a spurious `.SP0` on the GA key goes red.

**CSAF chose itself over the OSV buckets**: the buckets were measured 13,432 records behind
their own source, and CSAF carries what they cannot — fix states. SUSE's spelling quirks,
all measured at full scale (63,784 documents): `product_status.recommended` is its word for
"fixed" (`fixed` itself is 18 stray typos in 12.8M entries); one colon per product id, no
Red-Hat-style module context; freshness comes from the archive's HTTP Last-Modified because
the filename never changes.

**The fix-state finding worth a caveat**: of 567,501 unfixable SUSE entries, **99.96% state
no reason** — the inverse of Red Hat, where unstated is zero. `--fail-on-unfixable` works
on SUSE, but `=wont-fix` catches only the 201 entries SUSE bothered to classify; the README
says so next to the feature.

**Revised (QA 2026-11-02).** `packageOf` discarded a purl's `epoch` qualifier. `purlRE` read
`pkg:rpm/suse/<name>@<version>` and stopped at the `?`, so an `epoch=N` qualifier never reached
the stored fixed version while the rpmdb cataloger writes the installed build `N:version-release`
and `version.RPM` orders the epoch first — the fix sorted below every installed build. Latent on
this feed: every one of the 10,031 epoch-qualified purls in the archive is a Liberty Linux build
`foldKey` refuses, but it is one SLES package with an Epoch away from the P1 the same gap was
live as on Hummingbird (D98's reader was copied from this one). `packageOf` now reads the purl
through `pkgmeta.ParsePURL` and takes the version from `pkgmeta.EVROf`, the rule the scan side
has applied to SBOM purls since D83: a non-zero epoch is prefixed `epoch:`, a zero or absent one
is not (rpmdb's `evr()` omits it the same way), an empty version never gains one. A purl with no
`@` at all, which the regex refused, reads as a bare package — unmeasured on this feed, and the
statement D47 already reads from a Red Hat bare purl. `RecommendedWithEpoch` counts epoch-carrying
recommended ids on a folding key on the progress line, so the day SLES ships one is visible in the
nightly rather than in a differential. Held by `TestConvert_EpochQualifierReachesTheFixedVersion`
and, through the real store and matcher, `TestEpoch_InstalledBuildBelowTheFixIsAffected`.

---

### D78 — AL2's extras topics, enumerated rather than hardcoded

**Decision.** The Amazon provider enumerates AL2's 73 extras topics from the feed's own
catalog (`extras-catalog-x86_64.json` — the topic name is `"n"`, not `"name"`) and fetches
each through the identical mirror.list → repomd.xml → updateinfo.xml.gz chain core already
uses, onto the same `Amazon Linux:2` key: a package installed from extras runs on the same
OS core does. This closes the gap D73 shipped disclosed — and it was 29.4% of everything
Amazon had published for AL2, exactly where AL2 lives: docker 138, ecs 124,
nitro-enclaves 116, firefox 61, tomcat9 27, livepatch 297. Measured at ingestion
2026-08-20: 1,414 extras advisories (the 964 of 2026-08-19 plus a day of feed growth;
every per-topic sample matched exactly).

**Two guards, scoped by what a zero means.** A CORE repo yielding zero advisories is still
the hard error D73 made it. An extras topic yielding zero is the feed's normal shape — 28
of 73 measured, half publishing no updateinfo entry at all, half an empty one — so both
zero flavours are counted in the stats line, never fatal. One level up, a catalog that
parses but names zero topics is refused: a renamed `"n"` decodes cleanly to nothing, and
shipping past it would rebuild the silently core-only database this slice exists to close.

**Livepatch is a measured non-issue, with the trigger on record.** ALAS2LIVEPATCH is
ksplice's hazard family, so it was measured before being ingested: all 277 distinct package
names across its 297 advisories are `kernel-livepatch-<version>`-qualified — none is a bare
mainline name, so an advisory can only ever match an actually-installed livepatch package.
Ingested normally; the package doc records the trigger (a bare mainline name appearing)
and the shape the guard would take (oracle's drop-and-count, D74, since this feed
distinguishes lineages by name — Ubuntu's suffix convention, D53, does not apply).

**What stays open.** AL2023 keeps NVIDIA (306) and livepatch (286) advisories outside its
core in a different repo layout (its extras catalog URL answers 403); the Fetch disclosure
line now names that remainder instead of the closed AL2 gap. And the slice's E2E surfaced a
pre-existing hole one layer up: CycloneDX SBOM ingestion maps no `rpm` purl type, so an
SBOM naming an RPM-family package cannot reach the matcher at all — recorded in
`docs/deferred-decisions.md`, verified instead at the matcher seam: containerd
`2.1.7-1.amzn2.0.1` on `Amazon Linux:2` draws 17 findings across three extras namespaces,
`ALAS2DOCKER-2026-139` (high, fixed `2.1.9-1.amzn2.0.2`) among them.

**2026-11-12, Mock2 RPM.** Amazon ships RPM 4.11.3 in AL2 Core and RPM 4.14.3 in the
Mock2 Extra under overlapping binary package names. The pinned Core image reported
`CVE-2026-103242` on four installed 4.11.3 packages when a Mock2 range started at zero.
Amazon identifies Core RPM as unaffected and publishes the 4.14.3 fix for Mock2 RPM.
The DB builder now sets the lower bound of the observed Mock2 RPM 4.14.3 build family
to `4.14.3`, the first upstream version in Amazon's x86_64 and aarch64 Mock2 RPM
package histories. Core advisories and the separate Mock2 `compat-rpm-411` source
keep their own ranges. Existing v9 readers apply this bound after updating their DB.
[Amazon's product verdict](https://explore.alas.aws.amazon.com/CVE-2026-103242.html)
· [Core advisory](https://alas.aws.amazon.com/AL2/ALAS2-2026-4076.html)
· [Mock2 advisory](https://alas.aws.amazon.com/AL2/ALAS2MOCK2-2026-003.html)

---

### D79 — Ksplice and FIPS are lineages, not versions

**Decision.** Oracle's Ksplice- and FIPS-lineage builds are handled the way D53 handles
Ubuntu's ESM/FIPS lineages, on both sides of the store. At ingestion, a fixed EVR carrying
a lineage marker is dropped and counted (12,174 measured 2026-08-20) before D74's
ambiguity guard ever groups it. At scan time, an installed package whose version carries
the marker is reported not evaluated — mainline bounds do not order soundly against a
lineage release in either direction. The markers are the corpus's own two spellings,
measured across every fixed EVR: `.ksplice<N>.` inside the release (92 distinct
`.ksplice1.`, one `.ksplice2.`) and `_fips` ending it (33 distinct, all `el<major>[_minor]_fips`).
The provider and matcher each carry a copy of the marker with cross-referencing comments —
the isModule/rpmModuleBuild pattern — because one decides what enters the store and the
other what gets judged against it, and drift between them is a silent wrong verdict.

**The measured surprise: the filter pays for itself in recovered mainline fixes.** A
lineage EVR colliding with the mainline fix for the same (CVE, major, package) made D74's
guard throw BOTH out. Filtering lineage first recovers 10,502 of the 43,123 entries D74
dropped (24.4%) — openssl's entire ambiguity was lineage noise. Predicted from a
reproduction of dropAmbiguous against the archive, then confirmed live to within 0.03%:
158,119 ambiguous groups and 32,621 dropped entries, both exactly as computed.

**What the remainder is made of** (recorded with the train question in
`docs/deferred-decisions.md`): kernel* is 83.4% of remaining groups but 40.7% of entries;
nodejs/postgresql/qemu re-fixes are module streams — D71 decision 3's territory, not
UEK's. The genuinely open train-aware question is kernel-and-kin only, and only for
host/rootfs scans.

---

### D80 — MODULARITYLABEL: the stream is data, so stop refusing it

**Decision.** Module streams become first-class on both sides of the store. The cataloger
reads RPMTAG_MODULARITYLABEL (tag 5096) into `Package.ModuleStream` — the label's first two
fields only, because VERSION and CONTEXT vary between builds of ONE installed stream
(measured on real ubi8/ubi9 AppStream images), and the module name is not derivable from
the package name (perl-Mozilla-CA carries `perl-libwww-perl:6.34`). `Affected.ModuleStream`
carries the advisory side, additively (D71's Related pattern, no schema bump). The Red Hat
provider keeps the 487,796 module-scoped entries D47 dropped — the `::module:stream`
context parses structurally in 100% of the corpus — with flatpak pseudo-streams excluded
(4,999, own counter) and the context-less module-tagged guard kept at its load-bearing
zero. Module known_affected entries (22,888) now flow too: per-stream will-not-fix reaches
`--fail-on-unfixable`.

**Three matching rules, each measured before it was written.** ① Stream equality: a module
package is judged only against its own stream's entries, a non-modular package only against
stream-less ones — inequality is silent inapplicability (a different stream's fix says
nothing), while a stream-BLIND module-tagged bound (Rocky/Alma OSV until D82) stays loudly
skipped through the D47/D71 guard. ② A module-tagged version with no readable label is
reported not evaluated at the package level, never mistaken for non-modular — the release
marker and the tag agreed 13/13 and 0/1,049 on real images, so their disagreement is the
anomaly. ③ Stream-matched comparison truncates both EVRs at the module tail: the
`+platform+context` trailer differs per architecture within one advisory (2,256 of 2,279
multi-EVR Rocky tuples differ only there), so ordering it would decide verdicts by MBS
hash — D25's forbidden tie-break wearing version clothing. The comparer is wrapped rather
than the strings rewritten, so Evidence still quotes the real fix build (D10).

**E2E, the whole point in one line.** ubi8/nodejs-18 catalogs 289 packages, 8 with streams;
CVE-2021-35065's advisory carries three separate entries — nodejs:14, :16, :18, each with
its own fixed EVR — and the scan matched exactly the installed stream's, `0 not evaluated`,
no leakage from the other two. D81 attaches Oracle's streams (OVAL module criteria,
structural), D82 Rocky/Alma's (summary-prose tokens, 98.7%/98.8% convention).

**Revised (2026-12-24), a rebuild orders, and the tail around it still does not.** Rule 3 said
that everything after the module marker carries no order. That holds for the platform, the
build number and the context hash. It does not hold for what follows them. A later rebuild of
one release appends a number after the hash, `2.4.37-51.module+el8.7.0+18499+2e106f0b.5`, and
that rebuild is the fix of a later advisory: Red Hat's CSAF names it as the only fixed build
of CVE-2023-25690 on RHEL 8.7. With the whole tail cut, the build before it compared equal to
it and was reported clean. Of the 221,102 module builds the database of 2026-12-13 states as
fixed, 8,862 carry a rebuild (Red Hat 5,900, AlmaLinux 1,543, Oracle 871, Rocky 548).

A stream-matched pair is now compared on what precedes the marker, and then on what follows
the hash (`moduleTailSplit`, `moduleTailComparer`). The tail is taken to end at the last
`+<build number>+<eight hex digits>`: all 221,102 read that way, Red Hat's `el8.0.0.z` and
Oracle's `el8.3.0+el8` platforms among them, and a tail that does not is cut whole as before.
Of the 6,207 pairs of fixes that one release of one stream holds with different rebuilds, the
order agrees with the advisories' dates in 6,158; 32 share a date, 12 tie and 5 go against
the date. Those five are all squid: four where a Rocky record published later lists older
builds, and one where AlmaLinux's later fix carries no rebuild. The
advised fix (D197) follows, because it is settled with the same comparison: of two records
fixing one release, the one with no rebuild had been advised, and a scan at that build was
clean.

Two shapes in the data each needed a rule of their own.

- **One record, two rebuilds.** AlmaLinux builds each architecture on its own, and a record
  can name two rebuilds of one release as fixed with no architecture on either:
  ALSA-2022:1915 fixes httpd at `...+2872+fe0ff7aa.1.alma` on x86_64 and at
  `...+2935+fb177b09.2` on ppc64le. Held to the higher, the patched x86_64 package would be
  reported until its next update. A build the record itself names as fixed is therefore at
  that record's fix for its release (`moduleNamedBuild`), and any other build is held to the
  highest. 104 groups have the shape, 25 of them AlmaLinux's and 79 Rocky's; Red Hat and
  Oracle have none.
- **A label written twice.** Rocky's rebranding ran twice over 26 fixed builds:
  `...+1815+5fe7415e.rocky.0.2.rocky.0.2` is the OLDEST toolbox build of its release, and the
  later ones end in `.rocky.0.2`. A label written twice is read once (`writtenOnce`); as
  written it would sort above every later build, and each of those would be reported against
  the first advisory.

What is still not ordered is two builds of one release with the same rebuild.
`docs/deferred-decisions.md` records the three cases measured: Oracle's successive errata
that differ in the build number alone, a Rocky record that lists every build of a release as
fixed, and one AlmaLinux pair whose later fix carries no rebuild.

---

### D81 — Oracle's module gates, read structurally

**Decision.** The Oracle provider resolves module streams from the OVAL module-enablement
gates D80's matcher already knows how to consume: `textfilecontent54_test` criteria
("Module nodejs:24 is enabled"), extracted BOTH from the comment and structurally (the
object's `/etc/dnf/modules.d/<name>.module` path plus the state's `stream = ...` regex,
unescaped) — the two agreed on all 763 gates, disagreement counts exist anyway and the
structural pair wins. The stream propagates down the criteria tree exactly as the platform
major does, and `dropAmbiguous` gains it as a key part: collisions within one stream still
drop (D74 unchanged), different streams stop colliding.

**Live, against the predictions from the decision-sheet reproduction**: ambiguous groups
158,119 → 143,015 (predicted 143,014), dropped entries 32,621 → 22,939 (predicted 22,938),
lineage drops 12,174 untouched, extraction disagreements 0 — and 17,930 gated fixes stored
across 87 Oracle-spelled streams (38,998 raw criterion hits, ÷~1.95 arch fan-out, −2,063
within-stream collisions). The 150 module-tagged EVRs with no resolvable gate (four
definitions, not the two first measured) stay stored stream-less and counted; the D80
matcher skips them loudly. Store spot-check: ELSA-2026-55603 carries `nodejs:24` verbatim —
Oracle's spelling, never normalized toward Red Hat's.

**The review round earned its keep**: the recovery test's first fixture put the gate and
the fix side by side, and severing the stream's inheritance into child criteria stayed
green — while the real feed, where every gate is an AND-sibling of the OR holding the fix
branches, would have lost all 17,930. The fixture now nests the way the data does, and
that mutation goes red.

---

### D82 — Rocky and Alma's streams live in prose, so read the prose carefully

**Decision.** The last stream source: Rocky/Alma OSV records carry the module stream ONLY
in the record's `summary` (the RHSA title convention — "Moderate: python38:3.8 security
update"), so the OSV provider extracts name:stream tokens from it — severity prefix
stripped first, so "Important: idm:DL1 ..." yields idm:DL1 and a summary whose only colon
pair IS the prefix yields nothing. Attribution is record-level, because affected names are
module COMPONENTS (Judy under mariadb) and OSV never says which component belongs to which
module. The rule is deliberately conservative: **exactly one distinct token attaches to
every module-tagged entry in the record; zero or two-plus leave them stream-less** — and
stream-less module bounds stay loud through D80's matcher guard, never silent.

**Live**: 21,540 entries streamed; 15 records stream-less for zero tokens (the measured
convention breakers — "Moderate: go-toolset security update"); 96 for two-plus tokens
(the 3 idm two-stream advisories plus the two-different-modules shape the conservative
rule refuses to guess about). Store spot-checks: RLSA-2020:4641's babel carries
`python38:3.8`; ALSA-2022:8832's entry `nodejs:18`. rockylinux:9 scans unchanged.

**The trilogy closes.** D80 (schema, cataloger, matcher, Red Hat: 487,796 entries),
D81 (Oracle: 17,930 gated fixes, ambiguity −29.7%), D82 (Rocky/Alma: 21,540 entries) —
every module stream the four feeds can express now reaches the matcher, and every one
they cannot express is counted and loud. What remains stream-less by design: SUSE (no
Fedora-modularity), Amazon (no module streams, measured in D73), and the residues each
slice named (150 gate-less Oracle EVRs, 15+96 unresolvable OSV records).

**Revised (2026-12-23), a module name may begin with a digit.** The token had to begin with a
letter, so in `389-ds:1.4` it was matched from the first letter on and read `ds:1.4`, a stream
no installed package states: 389-ds-base on AlmaLinux 8 or Rocky Linux 8 with the module
`389-ds:1.4` installed matched none of its module records. A name may now begin with a letter
or a digit. On the archives of 2026-12-22 (AlmaLinux) and 2026-12-23 (Rocky Linux), 24 records
change their token, every one from `ds:1.4` to `389-ds:1.4`: 11 AlmaLinux records with 66
entries and 13 Rocky Linux records with 33. The split of module-tagged titles into one token,
none and several is identical before and after (AlmaLinux 687 / 7 / 45 of 739, Rocky Linux
712 / 8 / 51 of 771), and `389-ds:1.4` is the only token that begins with a digit. The
one-token rule is unchanged.

---

### D83 — rpm and deb purls reach the matcher, and the SBOM path stops lying

**Decision.** CycloneDX `rpm` and `deb` components map the way `apk` always has: bare
component name (never the purl namespace — syft renamed `rhel`→`redhat` between
generations, so the namespace is not identity), keyed through the same `Distro.Ecosystem()`
the image path uses — the document's operating-system component first, the purl's own
`distro` qualifier as fallback (split on the LAST hyphen: `opensuse-leap-15.6` is ID
`opensuse-leap`), and neither → catalogued unkeyed, reported not evaluated (D17). The OS
component wins a disagreement: a document's declaration outranks one package's qualifier,
and it carries the PrettyName Ubuntu's LTS key needs. Epoch is a qualifier on syft purls,
never in the version — prefixed back iff non-zero (8.3% of measured packages carry one, and
epoch dominates rpmvercmp). Source (D8) from the `upstream` qualifier through the same
stripping core rpmdb's SOURCERPM read uses, now shared. gpg-pubkey pseudo-packages are
filtered by name, as the image path always did.

**Three bundled fixes the measurement surfaced.** ① The qualifier parser decoded `+` as a
space (url.ParseQuery semantics), shredding module EVRs and SLES `+git` versions in
pre-2024 syft purls — replaced with percent-decoding that leaves `+` literal. ② Modern
syft emits thousands of purl-less `type:"file"` components (6,161 of 6,306 on a bare
rockylinux:9) that all counted as skipped packages and drove `--fail-on-incomplete=target`
to exit 2 on every such SBOM — files are not packages and are now excluded like the OS
component. ③ syft ≥1.x writes `syft:metadata:modularityLabel` as a component property —
read into `Package.ModuleStream` (first two fields, D80's rule), so SBOM scans of module
packages stream-match; older SBOMs carry nothing and D80's loud not-evaluated stands.

**E2E, both generations.** rockylinux:9 as SBOM and as image: **169 findings both ways**.
ubi8/nodejs-18 as a syft-1.51 SBOM: module packages stream-match (5,477 findings, 2 not
evaluated); the same image as a syft-0.84 SBOM: 8 module packages loudly not evaluated —
the honest degradation. `--fail-on-incomplete=target` exits 0 on modern SBOMs again.

**Revised (QA 2026-11-02).** "Source (D8) from the `upstream` qualifier" had kept the source's
NAME and dropped its version, on both readers: deb's `upstream=util-linux@2.38.1-5+deb12u2`
lost the `@` half, and rpm's `upstream=httpd-2.4.62-1.fc40.src.rpm` was stripped to `httpd`
with `SourceRPMVersion` never called. The matcher compares a source-name lookup against
`Source.Version` only when it has one (D41), so on SBOM input the binary's own version, epoch
included, was compared with a source-keyed fix. Verified end to end: bsdutils
`1:2.38.1-5+deb12u3` built from util-linux `2.38.1-5+deb12u2`, against util-linux fixed at
`2.38.1-5+deb12u3` on Debian:12 — the image's dpkg status gave exit 1 and one finding; the same
package as CycloneDX and as SPDX gave exit 0, no findings, no skips. The air-gapped path was the
one that lied. Now deb keeps the version half (`ParsePURL` has decoded the epoch's colon), and
the CycloneDX cataloger fills it from `syft:metadata:sourceVersion` when the purl named the
source without one, never over a version the purl carries. rpm keeps the SRPM's version-release
and the file name as `Package.Upstream`, and `decodeSBOM` runs `rpmdb.ResolveSourceVersions`
over the whole document, so the source's epoch is placed by D153's rule for both readers (see
D153's revision). VEX's deb source comparison (D121) reaches the source version instead of its
binary fallback. `Source.Version` already had its place in the JSON report (`source.version`,
omitempty), so no schema change. Held through `Run` on both readers: the bsdutils shape yields
the finding and the same document with the source at the fix is clean; mod_ssl
`1:2.4.62-1.fc40` beside httpd is found through httpd; perl-B at epoch 0 beside perl
`4:5.32.1-484.el9` is clean against a perl fix at `4:5.32.1-481.el9`; a source statement at the
source version suppresses and one at the binary's version does not. Ten mutations, nine caught
at the caller or the cataloger; the tenth — the rpm branch setting the name without the version
— is caught at the cataloger and is an equivalent through `Run`, because the D153 pass
recomputes the version from `Upstream`; the code says so.

**Revised (QA 2026-11-20).** The qualifier is syft's spelling, and it was the only one read.
Trivy states the source in its own CycloneDX properties (`aquasecurity:trivy:SrcName`,
`SrcVersion`, `SrcRelease`, `SrcEpoch`) and never writes `upstream`, so a Trivy document's
`libssl3` was keyed to its release, looked up under the binary name alone, judged clean and
counted as evaluated. Measured on Trivy's own golden (`fluentd-multiple-lockfiles.cdx.json`,
Debian 10.2): 105 deb packages, none with `upstream`, 69 whose source has another name; 70 of
99 Debian findings were missing, exit code unaffected under every incompleteness gate. The
CycloneDX cataloger now reads those properties for deb and apk when the purl named no source,
joining the three version parts back into `[epoch:]version[-release]` for deb and keeping the
name alone for apk, as D84 does. The purl's own statement is never overridden. Held through
`Run`: source below the fix is found and the same document with the source at the fix is clean,
an epoch-bearing source clears an epoch-less fix, and the apk join. Trivy's SPDX output and
generators that state no source at all are a recorded gap (`docs/deferred-decisions.md`).

**Revised (2026-12-23), rpm.** "For deb and apk" left rpm out with no reason recorded, and the
same properties are on every rpm Trivy lists: on a real `trivy vm` document of Rocky 9, 421 of
421 rpm packages state `SrcName` (221 a name other than their own) and none was read. A
subpackage was looked up under its own name alone: `openssl-libs` 3.0.7-24.el9 under Rocky 9
showed 2 of the 12 findings its source has, counted evaluated. rpm is now read the same way.
The version is Trivy's own `[epoch:]version-release`; D153's pass, which infers a source epoch
from the other listings, is not asked, because Trivy states the epoch (`Upstream` stays
empty). On the keys whose fixed versions carry no epoch (Azure Linux, Photon) the epoch is
dropped, as D153 drops it. Held through `Run` on a Rocky document: below and at the fix, the
purl's `upstream` kept, the stated epoch, and no epoch on an Azure Linux key.

**Narrowed (2026-12-16, D202).** The OS component wins a disagreement only within one
distribution family or a pair D202's relation lists (a Rocky purl under RHEL still keys
`Red Hat:9`); a qualifier naming another covered distribution is now not evaluated. That
includes this entry's own Oracle example: an Oracle purl under RHEL is not evaluated, because
a real Oracle Linux 9 image loses 43 of its 409 findings (10.5%) under Red Hat's records.

**Revised (2026-12-23), a file component that states a purl is a package.** The exclusion
above was written for syft's purl-less `type:"file"` components and was applied to every `file`
component. One that states a purl was dropped with them, uncounted: a document listing a
library under `"type": "file"` gave 0 findings and exit 0 where its `library` twin gave
findings. A `file` component is now passed over only when it states no purl, or one of type
`generic`. With any other purl it is cataloged, or counted as a skip, exactly as its `library`
twin, at the top level, nested, as the document's subject and under it. `pkg:generic` is left
out because cdxgen writes one for each executable it lists, which is a file listing in another
spelling: a real cdxgen document reads 1,196 components, 599 evaluated and 597 not evaluated
before and after. A purl that does not parse is a counted skip either way.

**Revised (2026-12-23), a Go module is the one the document names.** A Go package was named
from its purl alone, and two producers write a purl that is not the module's path. Trivy
lower-cases it, as the purl library does (`pkg:golang/github.com/azure/azure-sdk-for-go/sdk/azidentity`
for `github.com/Azure/...`), while Go module paths and the advisories' names are
case-sensitive. syft's source at 1.3.0 and at 1.20.0 puts the path past its third element in
the purl's subpath (`pkg:golang/github.com/go-git/go-git@v5.4.2#v5`), so the name read was a
prefix of the module's. Either way the package was looked up under a name no advisory uses and
counted evaluated. The component's own name (CycloneDX `group` joined to `name`, SPDX `name`)
is now the module when it agrees with the purl: it is the purl's path with its subpath
appended, or the purl's path in another letter case and of the same length. Any other name
keeps the purl's, and a purl with no namespace is left alone, so a document cannot rename
`stdlib`. Measured on a ten-module `go.mod` against the names a directory scan gives: Trivy
0.74.0's CycloneDX and SPDX documents had 4 of 10 names wrong and 45 findings, and now have 10
of 10 and 47, the directory scan's count. syft 0.84.1 and 1.50.0, the binaries on hand, write
the whole path and are unchanged at 47, so the subpath form is held by documents written to
syft's source and not by one syft wrote. `Package.PURL` stays as the document wrote it. A VEX
product is held to the module the finding is judged under: where the name is not the purl's
path, a product matches when its own path, with its subpath joined on, is exactly that name,
or when it is the document's own purl path and differs from the name in letter case alone.
Compared with the purl as before, a statement about `github.com/containerd/containerd`
suppressed the finding of `.../containerd/v2`, another module, in a document of syft's
subpath form (third review round of the same day).

**Revised (2026-12-23), Trivy's source epoch is the binary's.** The "rpm" revision above took
Trivy's `SrcEpoch` for the source package's epoch and for that reason did not ask D153's pass.
Trivy's rpm analyzer writes the binary package's epoch there (`pkg/fanal/analyzer/pkg/rpm/rpm.go`
at v0.74.0: `SrcEpoch: pkg.EpochNum(), // NOTE: use epoch of binary package as epoch of src
package`), so a subpackage whose epoch is not its source's was compared at the wrong one. On a
patched `ubi8/php-74`, perl-IO and perl-Errno (epoch 0, their source perl at epoch 4) carried
10 findings saying the installed build was below itself. For rpm the property is no longer
read. The source is `SrcName` at `SrcVersion-SrcRelease`, given to D153's pass as a syft
`upstream` name is: the pass places the epoch from the document's other listings and leaves
it off on the keys that carry none. That document goes from 7,586 findings to 7,576, which
are the rpm findings of the image's own scan, and the Rocky 9 document of the revision above
keeps its 90. The test that held the stated epoch as the source's was replaced by one that
holds the placed epoch. deb is unchanged: there the property is the source's own epoch, read
from dpkg's `Source:` field.

---

### D84 — SPDX, the format vendors actually publish

**Decision.** SPDX 2.2/2.3 JSON is the second SBOM parser, stdlib-only (no fourth
dependency), sniffed by its top-level `spdxVersion` key through the same classify seam —
the "fifth format" that seam's comment predicted. The purl→Package mapping D83 built moved
to `pkgmeta` as the shared core; every CycloneDX test passed unmoved, which is the proof
the extraction preserved behavior. The move also fixed a discovered gap on both parsers:
the apk branch had no per-purl distro-qualifier fallback (and no Source from `upstream` —
the D8 libssl3→openssl join was silently absent from any document without syft's
originPackage property).

**SPDX lies where CycloneDX told the truth, so the rules are inverted.** `versionInfo`
lies three ways (Red Hat containers omit the release, product SBOMs write ""/"UNKNOWN",
syft includes the epoch the purl omits) — the purl is the only version read.
`referenceCategory` is spelled both `PACKAGE-MANAGER` and `PACKAGE_MANAGER` by the same
vendor — only `referenceType=="purl"` is matched. There is no operating-system entity, so
every package keys from its own qualifier; Ubuntu's LTS suffix derives from the even-year
.04 cadence ONLY when no PRETTY_NAME exists to say so (a statement beats a policy). The
document-root pseudo-package is excluded via the DESCRIBES relationship, files[] ignored,
multiple purls per package deduped on the mapped tuple.

**Red Hat's own SBOMs carry their signals in their own spelling**: no `distro` qualifier
at all — `repository_id=rhel-9-for-x86_64-baseos-rpms` derives `Red Hat:9` (prefix-only,
anything else stays loudly unkeyed); `rpmmod=NSVC` carries the module stream D80 matches
on; `arch=src` SRPM packages are skipped and counted. Live: a real ubi9-micro vendor SBOM
scans 20/20 rpm packages keyed via repository_id, 57 findings; a delve module SBOM
stream-matches `go-toolset:rhel8` from `rpmmod`.

**E2E and the honest degradation.** rocky9 SPDX ≡ CycloneDX (144/144/169/0 identical);
ubi8/nodejs-18 SPDX loses syft's modularityLabel property (SPDX has nowhere to put it), so
its 8 module packages are loudly not evaluated where the CycloneDX twin stream-matches —
D80's refusal doing exactly its job. debian:12 SPDX scans keyed, with the one
`distro=Debian` versionless ELF-note purl correctly refused rather than guessed.

**Revised (QA 2026-11-02).** The DESCRIBES exclusion read "whatever the document describes"
where the decision meant "the pseudo-package the document describes". The parser took the
first DESCRIBES anchored at the document and dropped that entry before cataloging it, with
no check that it was a pseudo-package — so a document describing the one real, versioned,
purl-bearing package it inventories (lodash@4.17.20 under `pkg:npm`; the project's own
`tiny.spdx.json`, one rpm openssl 3.0.7-1.el9) scanned as "no components": not cataloged,
not counted, in no skip bucket, exit 0 under `--fail-on low --fail-on-incomplete`, where
the same document without the relationship gave 3 findings and exit 1. Two DESCRIBES
(lodash and django) kept only django. `TestParse_TinyFixture` had asserted the zero and
called it "not a bug".

The exclusion is now by what the entry is, as the CycloneDX twin's is (`c.Type ==
"operating-system"`): every DESCRIBES target the document names is cataloged into a scratch
inventory and kept when that yields a candidate; one that yields none — no purl (syft 1.51's
`SPDXRef-DocumentRoot-*`, Red Hat's cpe-only product package), `pkg:oci` (Red Hat's
container package), or a versionless purl — is dropped uncounted, as before. Every DESCRIBES
target is examined, not the first alone. The counters in the ubi9-micro and syft-1.51
fixtures are unchanged, and a described real package is now one component, one cataloged.

**Revised (QA 2026-11-04).** The CycloneDX reader had the same gap one slot over. It walked
`bom.components` only, and `metadata.component` — the slot the specification reserves for
the thing the SBOM is about, which for a library's own SBOM is the library — was never read,
nor were the components a generator nests under it. lodash 4.17.20 written there scanned
against the public v9 artifact as 0 components, 0 findings, exit 0 under `--fail-on low
--fail-on-incomplete=target`; the same package in `bom.components` gave 5 findings including
CVE-2021-23337; beside a clean `is-number` in `bom.components` the document reported 1
evaluated, 0 findings, exit 0. The subject is now cataloged after `bom.components` under the
rule above: a root shape — no purl (syft's container, every image SBOM syft writes),
`pkg:oci`, a purl without a version — is dropped uncounted exactly as before, so the syft
fixture still counts four components; any other subject gets what a top-level twin would
have got, a candidate or a counted skip. The subject's nested components are inventory and
are walked like top-level ones, every skip counted, into a scratch inventory that carries the
document's distro, so a deb, rpm, apk or alpm purl there is keyed exactly as its top-level
twin — the document's operating-system component first, the purl's qualifier second. A
package listed both as subject (or under it) and in `bom.components` is one package, one
finding: the identity is the one the matcher judges — type, name, version and ecosystem key —
not the purl string, because a purl without `@version` takes the component's version, so one
bare purl can name two versions (deduping on the string dropped a vulnerable subject whose
`bom.components` twin sat at the fixed version), while a qualifier-only difference (syft's
`package-id`, two install paths) is one package. The dropped listing's locations are kept on
the reported package (D10), and a source identity, SRPM name or module stream only it carried
fills the kept one's (D8). The dedupe is the subject tree against what `bom.components`
yielded and nothing else: two top-level listings, or two both nested under the subject, were
never read as one package and stay two, so where a generator put its inventory does not change
how many packages it holds. `TestRun_CycloneDXSubject*` in scancmd hold these shapes through
`Run` — the subject itself, a child, a grandchild, beside a clean component, duplicated in
both places, at the fixed version, the three root shapes, a distro package as subject, and a
bare purl at two versions.

**Revised (2026-12-03, QA C11 F2).** `X DESCRIBED_BY <document>` is read as `<document> DESCRIBES X`
(SPDX 2.3 relationship table; C11). `.nosrc.rpm` and `arch=nosrc` are source rpms like `.src.rpm`
and `arch=src` (F2).

**Revised (2026-12-23), Trivy's module label.** Trivy states an rpm's module label as the purl
qualifier `modularitylabel` and again as the property `aquasecurity:trivy:Modularitylabel`.
Neither was read, so a modular rpm in a Trivy document had no stream and was not evaluated
(D80's skip): 8 of the 291 rpms of `ubi8/nodejs-18`, Trivy 0.74.0. A label is now taken from
the first of four places that states one: syft's property (CycloneDX), the `rpmmod` qualifier,
the `modularitylabel` qualifier, Trivy's property. SPDX has the two qualifiers. On that image
the 8 are evaluated and the scan gains 6 findings (8,094 to 8,100). A component that states
two different labels is judged on neither and is reported not evaluated; whole labels are
compared, so two builds of one stream differ as well. A purl whose `rpmmod` and
`modularitylabel` differ is such a component in both formats. One pair is not compared, as
before: where a component carries syft's property and its purl an `rpmmod`, the property is
the label whatever the `rpmmod` says. No producer writes both.

**Revised (2026-12-23), Trivy's SPDX states the source in sourceInfo.** Trivy's SPDX documents
carry no `upstream` qualifier. Each OS package's source is in `sourceInfo`, as `built package
from: <name> <version>`. It was not read, so a subpackage was looked up under its own name
alone and counted evaluated: `debian:12.4-slim` gave 370 findings from Trivy's CycloneDX and 40
from its SPDX (Trivy 0.74.0; the deferral that called this unmeasured is closed). With Trivy's
family names read (D166), a CBL-Mariner SPDX document had also gone from refused, exit 2, to
evaluated with 60 of its 151 findings missing. An SPDX package of type deb, apk or rpm that
states no source another way (an `upstream` qualifier, or a GENERATES edge, D143) and whose
`sourceInfo` is exactly that sentence now takes its source from it: deb the name and version,
apk the name, rpm the name and version-release with the epoch placed by D153's pass, the
written one being the binary's (D83, revision of this date). Any other wording is not read.
Both formats of one image then give the same findings: Debian 370, Mariner core 151,
`ubi8/php-74` 7,576. Not closed: Trivy writes `distro=3.18.2`, a release with no distribution
name, on apk purls, and SPDX has no operating-system component to say which distribution, so
those packages have no key and are reported not evaluated (79 in a gitea image, 17 in
traefik), as before.

---

### D85 — Ubuntu fix states, from the tracker Canonical actually maintains

> **Revised by D157 (2026-10-30):** a tracker that parses to no tuple, or stamps no fix
> state, now fails the build, and `db push` refuses a candidate in which any Ubuntu release
> holds under 80% of its published fix states. The "degrade rather than fail" choice below
> is superseded.

**Decision.** Ubuntu findings stop reporting `unknown` fix state. The OSV Ubuntu export
cannot say it — "needed" and "ignored" are byte-identical there (a fix-less range, nothing
more) — so the OSV provider consults Canonical's ubuntu-cve-tracker at conversion time and
stamps `Range.FixState` on fix-less mainline ranges: the exact D52 seam Red Hat and SUSE
already write, so the matcher, renderers and `--fail-on-unfixable[=wont-fix]` carry it with
zero new code, and the published artifact ships it (D51). The alternatives measured
themselves out: Canonical's OVAL collapses ignored into the same sentence as needed (wont-fix
is unrepresentable in 260MB of it), and the Security API caps pages at 20 with 10–52s
each — a delta source at best, not a bulk one.

**The fetch is the project's first build-time tool dependency.** The tracker exists only as
a Launchpad git repository (cgit snapshots answer 400), so `db build` shells out to `git` —
shallow clone into the D64 spool (~193MB transferred, 2.2GB tree), delta fetch afterwards,
HEAD commit time as DataAsOf (D12). No `git` fails the build naming
`UBUNTU_TRACKER_ENABLE=0` as the off switch — never a silent narrowing. The scan path is
untouched (D14).

**Mapping, as confirmed**: `ignored` → wont-fix wholesale — Canonical's own state, grype's
own mapping — with the parenthesized reason parsed but not stored, mirroring how Red Hat's
remediation categories resolve to a state and nothing else; most mainline ignored lines
carry no reason at all (5,352 bare vs 194 with prose), the divergence from Red Hat's
every-tuple-has-one documented in place. `needed`/`needs-triage`/`pending`/`deferred` →
not-fixed-yet. The `^codename_` anchor drops every lineage-prefixed row (esm-infra/,
fips/) exactly as D53 requires — one regexp, no blacklist. The kernel-variant ignored
flood (~418k tuples of "superseded by linux-*" bookkeeping) rides in honestly and touches
no container scan: images carry no kernel.

**E2E: grype parity, exactly.** ubuntu:22.04 scans 95 findings, `15 will not be fixed` —
the same 15 package/CVE pairs across the same 8 CVEs grype flags, coreutils'
CVE-2016-2781 among them; `--fail-on-unfixable=wont-fix` exits 1. 22.8M tuples load from
the tracker; 1,415,900 ranges stamp wont-fix and 192,727 not-fixed across the corpus.

---

### D86 — EPSS and KEV: exploit likelihood is data, not severity

**Decision.** FIRST.org's EPSS scores (362,881 CVEs, daily) and CISA's KEV catalog (1,673
entries) join at db build as CVE-keyed annotations riding the D27 ratings bucket — with
their values in TYPED Rating fields, never in Severity[]. A probability is not a severity
opinion: encoded as a Severity.Score its safety would rest on severity.Of failing to parse
it, one vendorSeverityWords entry away from a silent band. Typed fields are invisible to
band ordering, the disagreement marker and beats() by construction; opinionless rows are
flagged (NoSeverityOpinion) so the marker cannot fire on "EPSS differs from GHSA".
KEV's dueDate is deliberately not stored — a US federal compliance deadline, not a
technical fact. Absent stays absent (D17): MaxEPSS answers (0, false), never probability
zero, which would mean "safest possible" rather than "unscored".

**Perishable data inverts the seed rule.** NVD ratings ride the seed forward because they
are cumulative facts; EPSS re-scores its whole corpus daily, so EPSS/KEV are EXCLUDED from
the seed copy and re-fetched every build — seconds, not NVD's hours, which is also why
both default ON where NVD is opt-in, and why a fetch failure fails the build rather than
silently narrowing. Join coverage measured: 98.5% of our stored CVEs have an EPSS row;
only 380 of KEV's 1,673 are reachable at all (the rest are appliance CVEs outside every
ecosystem catalogued) — a number to quote honestly, never as "KEV coverage".

**Gates and surfaces.** `--fail-on-kev` (any finding on the list) and
`--fail-on-epss <0..1>`; the summary line counts "N known-exploited"; `--explain` renders
EPSS (probability, percentile, model version) and KEV (date added, ransomware verbatim) as
labeled lines below the ratings table, never as rows pretending to be severity sources;
JSON carries the typed fields (schema 7), SARIF a properties bag. Live: log4j-core@2.14.1
draws "2 known-exploited", Log4Shell scores 0.99999, both gates exit 1.

**Revised (QA 2026-11-20).** A database built with `KEV_ENABLE=0` or `EPSS_ENABLE=0` holds no
such source, so `--fail-on-kev` and `--fail-on-epss` could never fire against it, and nothing
said so: the gate the caller typed passed every scan. D87, written after this decision, made
the sibling gate loud ("every no-answer case is loud when the flag asks"). The same rule now
holds here: with the flag given and the source absent from `Meta.Ratings`, the scan warns on
stderr that the gate cannot fire. A warning, not exit 2, as for `--fail-on-eol`: the absence is
the database's state, and `--db-max-rating-age` is the flag that refuses a database without
ratings. The published artifact was never exposed (`db push` refuses the loss of a source);
this is a local build's hazard.

**Revised (2026-12-23), a padded cveID.** The catalog's `cveID` was stored as written, so one
with a space before or after it became a rating under an id no finding names, and
`--fail-on-kev` passed the CVE over. The id is trimmed before it is stored.

---

### D87 — end of life is a fact about the target, and the scan now says it

**Decision.** Distro EOL data from endoflife.date closes the last grype enrichment gap —
keyed on (product, release), not CVE, which shaped everything. One bulk fetch at db build
(the v1 `/products/full` endpoint, 2.7MB, 464 products of which our 11 distro families are
kept via a mandatory static slug table — the API's aliases cover neither `amzn` nor `ol`).
Storage is Meta-carried, ~219 rows, no schema bump: dates and per-product phase labels
stored losslessly (D13), the `isEol` boolean deliberately NOT stored — it is computed at
the feed's generation time and goes stale inside a shipped artifact, so EOL derives at
scan time against the clock, with the boundary exclusive (endoflife.date's own
semantics, pinned by its own test). The fetch is a third source shape — `EOLSource`,
beside Provider/Annotator/Enricher — because Ratings are CVE-keyed and the Enrichment
bucket is D29-stripped and failure-tolerant, both wrong for data that feeds a gate.
EOL_ENABLE defaults on; failure fails the build.

**The phase labels are the honesty mechanism.** "EOL" is per-product vocabulary: Debian 12
reached end of Debian Security Support in July 2026 yet is maintained under Debian LTS
until 2028 — an unconditional "EOL ⇒ untrusted" would misfire on every oldstable. The
table line names the phase and the still-maintained fact:
`EOL: debian 11 reached end of Debian Security Support on 2024-08-14; still under Debian
LTS until 2026-08-31`. The cycle is parsed back out of the ecosystem key's own release
suffix — the same truncation Ecosystem() applied, so the two reads cannot drift — with
SLES's `.SP` fold reshaped to endoflife.date's dotted names (the review round closed what
first shipped as an honest no-data gap for SLES 15.x).

**Gate and absences.** `--fail-on-eol` exits 1 through verdict() (D11: the scan RAN
correctly against real data — this is policy, not untrustworthiness, so never exit 2).
Every no-answer case is loud when the flag asks: a distro-less SBOM (D84), an unknown
release, an old database with no EOL table each print WHY there is no answer and never
false-trip. Live: debian:11 draws the line and exit 1; debian:12 draws the maintained
fact and exit 0; rockylinux:9 draws nothing.

**Corrected 2026-10-30 (audit A9).** The code did not keep the exclusive boundary this entry
promises. `now.After(EOLFrom at 00:00 UTC)` is true from the first instant of the EOLFrom day,
so `--fail-on-eol` went red a whole day early: from 09:00 KST on the day itself. The one
boundary test pinned exactly midnight, the single instant the comparison got right. Extended
support had the mirror defect: the EOESFrom day itself read as unmaintained. A release is now
EOL from the first instant of the day after EOLFrom, and extended support covers the whole
EOESFrom day; days are UTC, the calendar the dates are written in. Tests drive `Run` at 00:00
plus one nanosecond, at noon, at the last instant of the day and at the next midnight. Seven
mutations of the two comparisons were all caught. D110's carry-forward (`pastEOLKeys`), whose
comment said it made the same comparison, made the same off-by-one, and keyed a release on its
EOLFrom day as past EOL; it now begins the day after too, held by a test of the build itself.

**Revised (QA 2026-11-20).** The coverage guard fired only when every wanted product was gone.
One renamed slug, or one product with no releases, built green, and `--fail-on-eol` then
answered that distribution with a warning and exit 0. Each wanted product must now yield at
least one release, or the build fails naming it.

**Revised (2026-12-03, QA C14 J1).** IsMaintained is trusted as published for the day the catalogue
was current (EOLProvenance.DataAsOf). Past EOLFrom it means extended support only if that day is
itself past EOLFrom; a snapshot taken before is the ordinary support that has since ended (QA
2026-12-02 C14). An unexpired EOESFrom still means maintained. A release with no advisory key is
read through an EOL row of its own distro that names its VERSION_ID exactly (QA 2026-12-03 J1).

---

### D88 — Wolfi and Chainguard: one feed, two keys, and the first release-less distro

**Decision.** Both distros scan end to end from one fetch: `Chainguard/all.zip` is a
measured strict superset of `Wolfi/all.zip` (every CGA-* record byte-identical; one record
carries affected entries for both ecosystems), so only it is fetched and `familyMatches`
deliberately one-directionally marks a Wolfi entry as covered by a Chainguard fetch —
fetching both would double-ingest 23,961 identical records. `related` joins the CVE: CGA
records carry aliases on 0.2% and upstream on 0%, but a CVE in `related` on 95.9% — so
"CGA" joined `distroAuthored`, extending D71 decision ① exactly in its own spirit.

**The keys are bare "Wolfi" and "Chainguard" — the first release-less distro keys**, and
that SATISFIES D6 rather than violating it: D6 exists because fixed versions differ per
release, and here the publisher keys advisories to exactly one rolling stream per
ecosystem — there is no release axis to omit. Distinct from Tumbleweed's refusal (a
rolling TARGET against a release-keyed feed), now documented at both code sites. os-release
routing ignores the frozen `VERSION_ID="20230201"` every cgr.dev image ships;
`ID=chainguard` routes symmetrically but is marked unverified — no public image carries it.

**Two measured traps closed.** The apk database physically lives at
`usr/lib/apk/db/installed` behind a `lib → usr/lib` symlink the image walker does not
follow — so before D88 every wolfi scan was a hard exit 2, not the "loud refusal"
deferred-decisions claimed (that misstatement is corrected there). The path probe now
covers both, rpmDBDirs-style, and reverting just that probe reproduces the old error
verbatim against the live image. And `fixed:"0"` — 20.2% of affected entries — is
Chainguard's not-affected sentinel (verified 99.5% against Wolfi's own secdb): safe today
because an (introduced 0, fixed 0) window is empty under the apk comparer, now pinned by a
matcher-level test and named in comments at both the ingestion and comparison points so no
later change can reinterpret it as a remediation version.

**Live**: 10,098 CGA records after D16 (76.9% of the corpus is withdrawn — a 2026-01 mass
prune); `db status` covers both keys from the one fetch; `cgr.dev/chainguard/wolfi-base`
scans 15/15 evaluated, exit 0 — zero findings being honest for an actively-rebuilt image,
and the D16/zero-severity realities (no CVSS anywhere in the feed; ratings only via the
NVD join through related) recorded with it.

---

### D89 — one fsync per batch, not per rating

**Decision.** `Writer.PutRatings` writes a whole batch in one bbolt transaction; dbcmd
accumulates emissions in 10,000-record chunks at both call sites — the annotator loop and
the seed copy (NVD's ~357k seeded ratings were paying the same per-record fsync). Semantics
are pinned identical to per-record writes: order preserved, same-key replaces, within and
across batches. Measured: EPSS's annotator step fell from ~11 minutes to **2.217 seconds**
(363,376 records, 37 transactions) — the whole build now runs in the time OSV alone takes.
The existing dbcmd suite already held the wiring (severing the final flush turned three
tests red before any new test was written), plus a batch-semantics unit test.

Alongside: the nightly db-publish workflow caches the D85 Ubuntu tracker spool
(actions/cache, deliberately rolling key so a hit is never exact and the post-job save
always uploads the refreshed clone) — an ephemeral runner re-cloned ~193MB nightly;
now it delta-fetches. The cache path is /tmp, where Go's os.TempDir() actually points on a
Linux runner (RUNNER_TEMP is a different directory).

---

### D90 — two vendors, one CVE, one bucket: the collision the differential caught

**The bug.** Both CSAF providers stored advisories with `Advisory.ID` = the bare CVE, and
the store's by-id bucket is last-writer-wins on ID — so on any full multi-provider build,
SUSE's record clobbered Red Hat's for every shared CVE (or vice versa by run order). The
index rows for both ecosystems survived; the record behind them held only one vendor's
affected entries. Measured by the 13-target grype differential that found it: ubi9 lost
377 of 415 tuples (91%), ubi8/nodejs-18 lost ~4.6k findings. Every E2E to date had built
single-provider databases — the exact blind spot — and the nightly full-provider artifact
is presumed affected since D77. The differential run was priced as a parity check; it paid
as a bug hunt.

**The fix.** Both providers now emit vendor-prefixed IDs — `REDHAT-CVE-*`, `SUSE-CVE-*`,
the DEBIAN-CVE-*/UBUNTU-CVE-* convention — with the bare CVE moved from Upstream to
ALIASES, which is what keeps everything else standing: D25 grouping reads ID+aliases, so
the two vendors' records for one CVE still merge into one finding, and the NVD/EPSS/KEV/
KISA joins walk identifiers that now reach the CVE through the alias. The downstream audit
found nothing else to change — every join was already identifier-based, every renderer
treats the ID as opaque. A store-level collision regression test (both vendors' records
for one CVE, each ecosystem's Lookup returning its own affected entries) reproduces the
bug verbatim when the prefix is reverted.

**Verified live**: a two-provider build scans ubi9 at **415 findings where the broken
build gave 38**; bci-base holds its 121; `--explain` on a shared CVE resolves
`REDHAT-CVE-2026-18477` and `SUSE-CVE-2026-18477` independently, each with its own
version, severity and evidence. The next nightly publish self-heals the artifact.

**The differential's full ledger** (13 targets, recorded in deferred-decisions): parity is
excellent everywhere the data allows — alpine 10/10 with identical fixed versions, ubuntu
96/96 with wont-fix 15/15, rocky 99.4% on fixables, alma exact set-equality on fixables,
fedora 30/30 at advisory level, amazonlinux/wolfi genuine 0=0, leap an outright win (grype
carries no Leap data). The remaining divergence classes are grype's CPE-fallback false
positives (a matcher assay deliberately lacks), syft's binary-classifier duplicates, and
four data facts now on record: one defective Rocky OSV record (RLSA-2023:6699), the
zlib1g/CVE-2023-45853 curated-exclusion question, Fedora's bidirectional CVE-extraction
gaps, and SLES SP6 fixes shipping through a post-EOL LTSS channel our feed slice does not
carry (a research candidate).

---

### D91 — LTSS is the same release after the lights went out

*Revised by D149: a mainline entry shadows its LTSS twin only when it carries a fix. The
vunnel rule cited below is its legacy OVAL path; its current CSAF parser borrows the LTSS fix.*

**Decision.** `SUSE Linux Enterprise Server <N>[ SP<M>]-LTSS` folds onto the same key as
its bare form — and ONLY that shape: Teradata, Extended Security, HPC-LTSS and the other
26 LTSS-family variants stay refused, which is why the regex anchor is load-bearing (an
unanchored count over-matched by 12,958 through `-LTSS-TERADATA`). A separate key was
impossible on the merits: LTSS fixed versions continue mainline numbering with no marker
(150600.4.28.1 → 4.40.1 → 4.46.1), so an installed package cannot say which channel built
it — the D53/D79 lineage treatment has nothing to hook.

**The tie-break is what makes the fold safe.** The corpus carries 11,955 same-document
bare+LTSS pairs for one (SP, package), 9,308 with DIFFERING fixed versions
(kernel-dominated) — folded naively, that is the same-CVE-two-EVRs collision D25/D74
forbid. Within one document, a mainline entry shadows its LTSS twin (dropped and counted:
385,621 across the archive); when only the LTSS entry exists — the post-EOL situation
this slice exists for — it becomes the fix. grype's vunnel documents the identical rule.

**Live, before/after against one archive**: unfoldable platforms 7,453,989 → 7,250,375
(the plain-Server-LTSS share exactly); bci-base:15.6 goes 121 → 286 findings — not +3 but
+165, because LTSS-only entries were previously not even no-fix rows, they were ABSENT:
every SP6 package whose only post-EOL fix lives under -LTSS now surfaces, the three curl
CVEs showing FIXED IN 8.14.1-150600.4.46.1/.43.1 where the scan said "no fix available".
Three findings also disappeared, and the trace made them an improvement: an upstream
authoring quirk writes `pkg:rpm/suse/libglib@2_0-0` for libglib-2_0-0, so the mainline
entry never occupied its own key and the old result was a stale source-bridge no-fix —
the correctly-authored LTSS leaf now supersedes it with the real fixed version. The
misleading-remediation finding from the 2026-08-24 differential is closed.

---

### D92 — MinimOS and Echo: one template, one exception per distro

**Decision.** Both boutiques scan from their OSV feeds via the D88 template — bare
release-less keys, VERSION_ID ignored, zero-record guards — and neither needed the CGA
related-join: both carry their CVE in `upstream` (94.9% / 98.9%), the field D3 has always
read, now pinned by an adversarial "MINI/ECHO are NOT distro-authored-related" row.

**MinimOS is the clean clone**: MINI-* 129,979 records, apk `-rN`, the `fixed:"0"`
sentinel at 5.7%, live-verified routing (ID=minimos, frozen VERSION_ID="20241031") and the
usr/lib apk path already covered by D88's generic probe. One business fact rides in the
routing comment: Minimus announced shutdown for 2026-10-22 — the registry stops, the feed
freezes, and coverage still ships because images pulled before then keep their scan value.

**Echo is the exception collection**: dpkg-based (`pkg:deb/echo/*`), the Deb comparer with
two custom build suffixes pinned in its table (`+eN`, `+echo.N`); the routing is UNVERIFIED
(no public image exists — registry demands real credentials, the Docker Hub org is empty),
marked exactly like D88's chainguard case; the language-qualified `Echo:PyPi/Maven/npm`
keys (545 entries) ingest harmlessly and are unreachable by construction. And its
not-affected sentinel is **`"1"`, not `"0"`** — a constant that is NOT safe by accident
the way apk's zero was: an epoch-less 0.x version would falsely match an
(introduced 0, fixed 1) window. Dropped at conversion, Echo-scoped, counted (2,134 live),
with the epoch negative pinned: a genuine `1:1.0-1` fix survives, only the bare string is
the sentinel.

**The review round closed a D88 leftover**: `--explain`'s comparerName mirror had no
release-less cases, so Wolfi and Chainguard printed "comparer: unknown" since D88 — all
four now name their comparer, with exact-name table rows.

**Live**: 128,671 + 7,959 records after D16; db status covers both keys;
`reg.mini.dev/nginx` scans 15/15 evaluated through the anonymous-token registry with zero
puller changes. Echo verifies feed-side only, and says so.

---

### D93 — The differential runs itself: weekly, floored, against the published artifact

**Decision.** The 13-target grype differential becomes a weekly GitHub Actions workflow
(`grype-diff.yml`, Monday 06:00 KST + `workflow_dispatch`) driven by `cmd/grypediff`, a
stdlib-only tool that reduces both scanners' JSON to (package, CVE) tuple sets and judges
each target against a committed floors file (`.github/grype-diff-targets.json`): `minAgree`
on |assay ∩ grype|, `minFindings`/`maxFindings` on assay's own count, `maxNotEvaluated`
(omitted = must stay 0). Floors are seeded from a real run at 85% of measured (2× for the
ceiling), refs are pinned by digest, and the database is the published OCI artifact via
`assay db update` — never a local build.

**Why floors, not snapshots or reports.** The two databases legitimately diverge and both
move weekly, so an exact-snapshot gate would demand a refresh PR every run and stop being
read — while a report with no gate is exactly as silent as the nothing that let D90 sit in
the published artifact until a manual differential caught it. A floor only trips when a
number regresses past the worst it was seeded to tolerate: agreement collapsing (the D90
shape — ubi9 went 415 → 38 against a healthy grype), findings draining away (a provider
falling out of the build), an FP explosion (the inverse), or packages silently going
unevaluated. `minAgree` is the load-bearing one: D90 would have tripped it on the first
Monday.

**Why the published artifact.** A scan-time regression and a publish-time corruption are
different failures; building fresh in the workflow would test only the former. D90 lived in
the *published* artifact — `db update` is the only path that would have seen it.

**The seeding run found a real extraction gap.** ALSA/ELSA advisories spell their CVE only
in OSV `related` (D71), which the JSON document does not expose — so the first seed
measured agree=0 on both AlmaLinux and Oracle Linux. The CVEs are in the document anyway:
the NVD/EPSS annotations that attach *through* `related` carry them as their own
`advisoryId`, so `grypediff` reads the ratings column too. That turned alma9 0 → 106
(onlyAssay 0), ol9 0 → 37, fedora agree 12 → 31, and made both previously-dead floors live.
Exit contract mirrors assay's own: 0 clean, 1 floor breach, 2 untrustworthy, 2 > 1 > 0.

**Out of scope, recorded.** grype's exit-0-with-findings default is relied on but probed:
output that parses as JSON is authoritative over the exit code. The tool never classifies
divergence (CPE fallback, binary-classifier dupes) — floors absorb known noise, humans read
the uploaded capture artifact when a floor trips.

**Revised (2026-12-03, QA A5 B9 G6 G10).** An assay capture must carry every summary count
the gate judges, the targets file refuses unknown keys, and a capture pair that read different
children of one index (by manifest digest, or by platform when grype's manifest is the docker
daemon's) is an ERROR before anything is measured; a local-layout target's scheme-less grype
userInput is accepted when the manifests agree.

---

### D94 — Azure Linux: the rename is cosmetic, the release axis is not

**Decision.** CBL-Mariner 2.0 and Azure Linux 3.0 (one lineage, renamed mid-2024) scan end
to end through the existing OSV generic path in the D71/D72 shape: ecosystem "Azure Linux"
added to the fetch list (url.PathEscape already handles the space, as with "Rocky Linux"),
os-release IDs `mariner` AND `azurelinux` both routed to `Azure Linux:<major>`, the
existing RPM comparer reused via one prefix clause, and the zero-record guard extended on
Rocky/Alma's terms. No new provider, no new comparer, no cataloger work at all.

**Why this shape.** Measured 2026-08-26: 12,016 AZL-* records; `affected[].package.ecosystem`
is release-qualified on every one ("Azure Linux:2" 6,614 / "Azure Linux:3" 5,402, bare
never) — D6 applies with full force, unlike the release-less D88/D92 boutiques. CVE linkage
is `upstream` on 100% of records, so D3's existing read covers it and no related-join was
needed (unlike Alma, D71). The OSV export strips both the epoch (measured "0" on 15,105 of
15,105 raw OVAL evr values) and the `.azl3`/`.cm2` dist tag from fixed bounds; rpmvercmp's
trailing-segment rule orders an installed `1.42.0-7.azl3` at-or-above a stripped `1.42.0-7`
correctly, held by a both-directions boundary test.

**What the slice surfaced.** `scancmd`'s rpm-family map has carried `mariner`/`azurelinux`
since D43 — seeded years before any routing existed and never tested until now; the
caller-first pass closed that as a byproduct. Live E2E on both mcr base images (both SQLite
rpmdb at `var/lib/rpm`) found one genuine upstream defect: AZL-31332 ships `"fixed": " 1.57.0-1"`
with a leading space, which the comparer refuses to guess at (D9) and the scan surfaces as
one incomplete — the correct verdict, recorded here in case it ever becomes a measured
pattern worth a D35-style repair. EOL enrichment is impossible today: endoflife.date has no
azure-linux/cbl-mariner product at all (checked live), so D87's slug map is deliberately
untouched.

**The differential holds it from day one.** Two digest-pinned aged images joined
`grype-diff-targets.json`: cbl-mariner 2.0.20230107 (assay 198 / grype 134 / agree 132 —
98.5% of grype's tuples) and azurelinux 3.0.20240727 (114 / 246 / agree 106). Non-vacuous
by construction — both images carry real findings, so a keying regression cannot hide
behind a clean 0=0.

---

### D95 — Alpaquita, and the name only a sibling's provides clause can reach

**Decision.** BellSoft Alpaquita Linux and BellSoft Hardened Containers scan via the OSV
generic path — one fetch ("Alpaquita", 13,627 records; BHC's 635-file archive re-verified a
byte-identical subset, covered via familyMatches, the D88 shape) — release-qualified keys
(`:stream`/`:23`/`:25`, bare never occurs), both os-release IDs (`alpaquita`,
`bellsoft-hardened-containers`) routed, apk comparer unchanged, `upstream` 100% CVE. Plus
one genuinely new mechanism: **the apk `p:` provides bridge.** `Package.Provides` (+
`ProvidesVersion`) is populated by the apk cataloger only — bare names, `so:`/`cmd:`/`pc:`
capabilities dropped; the matcher looks advisories up under each provide (deduped against
Name and Source), compares the provide's own `=version` when carried and the package's
version otherwise, and both Evidence and the report say the join was via provides —
`Finding.MatchedViaProvides`, carried by explain, SARIF and the JSON document alike, so a
provides join can never be mislabelled as D8's source indirection.

**Why the bridge.** Measured: Liberica advisories name `openjdk26-lite`-shaped packages
that are never an installed Name and never an `o:` origin — reachable ONLY through a
sibling package's `p:` clause (`p:java-jdk java26-jdk openjdk26-lite-jdk=26.0.2.1_p1-r0`,
verbatim from a real image), 10.74% of the corpus. Without it every Liberica JDK package
scores zero findings, silently, while ordinary apk packages look perfectly healthy — a
false-negative class no name/origin test would ever see.

**What review added.** Two guards found unheld by independent mutations and closed: the
provide-equals-Source dedup was invisible to a fixture whose provide equaled Name AND
Source (a discriminating Name≠Source row now pins it), and nothing asserted a D8 source
join does NOT carry the provides annotation (widening the condition survived the suite; an
inverse-assertion test now holds it). A third genuine find: the apk db lives at
`var/lib/apk/db/installed` with no `/lib` sibling at all on these images — a third
`apkDBPaths` entry, alongside Alpine's `lib/` and Wolfi's `usr/lib/`.

**Recorded, not built.** No LTS-tagged (`:23`/`:25`) base image exists on Docker Hub to
pull, so LTS routing is held by the archive's own keys, not a live image (the D92 honesty
gap, again). The old-Liberica probe surfaced the LTS backport semantics working as
designed — a 2023 `:23`-line image's packages sit above that line's 1.35.0-rN backport
fixes and correctly report clean, while grype reads the same image as `alpine:23` through
ID_LIKE and answers from CPE fallback. Two digest-pinned targets joined the weekly
differential (alpaquita agree 2/2 of assay's, liberica21 agree 2) — floors are small but
the keying and cataloging guards (`minFindings ≥ 1`, `notEvaluated == 0`) are the point;
the bridge's live-data guard arms itself with BellSoft's next Liberica CVE wave.

---

### D96 — Photon: a feed with six keys, and the collision D90 already taught

**Decision.** VMware/Broadcom Photon OS 3.0/4.0/5.0 scans via a new provider
(`internal/provider/photon`) reading Broadcom's flat per-major JSON feeds (189,368 rows,
six keys per row, no dates, no nesting). Only `status=="Fixed"` rows become advisories —
the schema has no affected-no-fix state; "Not Affected" means never-affected and produces
no range. One advisory PER CVE merged globally across majors and packages, ID
`PHOTON-<CVE>` with the bare CVE in Aliases: 5,865 of 14,341 CVEs span more than one major
and the feed reuses one bare cve_id everywhere, so per-major emission would last-writer-win
collide with ITSELF — the D90 hazard avoided by construction this time, not repaired after
a differential caught it. Existing RPM comparer (0 epochs measured on 165,850 Fixed rows),
`photon` os-release routing to `Photon OS:<major>`, EOL slug wired (endoflife.date names
releases "3.0" where the key says ":3" — the SLES `.SP` reshape precedent, applied at the
read side).

**The three user-decided policies, measured.** Fixed beats Not-Affected on a conflicted
(cve, pkg) key — 1,019 conflicts (1,008 of them in the 5.0 feed); leaning the other way
would silently drop real fixes. BDSA-* rows (783, no CVE anywhere, no public URL) and
sentinel ids ("Re"/"UNK-*", 17) drop with counts — a BDSA advisory would sit permanently
unjoinable in a store whose grouping is D25's shared-identifier join. One shape the
policies did not anticipate, resolved by precedent: 14,939 (cve, pkg) keys carry more than
one distinct fixed version — multiple Range entries per Affected, redhat.convert's own
fixed[k] pattern, keeping ingestion comparer-free (D9).

**What the data cannot say.** cve_score is a bare CVSS number with no vector — never
stored, never banded (D13/D17, the KNVD precedent): Photon findings are severity-unknown
until NVD/OSV ratings join through the CVE alias, exactly as designed. No date field exists
anywhere, so Provenance.DataAsOf reads the HTTP Last-Modified of the stalest major
(verified live on all three endpoints); the no-fix blind spot is structural — a CVE
Broadcom has acknowledged but not fixed is indistinguishable from one never triaged.

**Differential, day one, exact.** photon:4.0 and photon:5.0 (digest-pinned, current)
seeded at **perfect parity** — 22/22/22 and 7/7/7 agree/assay/grype, zero one-sided tuples
on either image, the cleanest first differential any provider in this project has posted.
Independent review mutations 5/5 red (bare-CVE ID, Not-Affected-wins, EOL reshape prefix,
full-VERSION_ID key, dropped aliases).

**Revised (QA 2026-11-20).** The zero guard was across the three files together while all three
majors were declared covered. Each major must now yield an advisory or the build fails, before
anything is emitted.

---

### D97 — Arch: a distro with no release axis, and a comparer that only looks like rpm

**Decision.** Arch Linux scans end to end under the release-less sentinel key
`Arch:rolling` (vunnel's and syft's shared convention — os-release carries no VERSION_ID at
all): a new provider reading security.archlinux.org's AVG groups, a new pacman cataloger
(`/var/lib/pacman/local/*/desc`, via the new `source.FilesNamed` one-level-deeper walk that
excludes ALPM_DB_VERSION by construction), `%BASE%` → `Package.Source` (D8's exact
analogue, 25 of 137 live packages differ, six of them reachable ONLY through their base),
and a NEW `Pacman{}` comparer written in the main loop per D9's delegation rule.

**The comparer is not RPM, and a test now enforces that.** libalpm's vercmp shares rpm's
ancestry and disagrees in exactly the places that decide fix reachability: a remaining
alpha tail LOSES (`1.0rc < 1.0`; rpm's own `2.0.1a > 2.0.1` rules the other way — the
measured tensorflow `2.4.0rc4` false negative that forbade aliasing), separator run length
decides when it differs (`1..0 > 1.0`, no rpm equivalent), `~`/`^` are ordinary separators
(`1.0~1 > 1.0` — the tilde direction FLIPS against rpm), and the pkgrel leg runs only when
both sides carry one (`1.0-2 == 1.0`). vercmp(8)'s documented chains replay in both
directions, and `TestPacman_DivergesFromRPMWhereMeasured` calls both comparers on the same
inputs asserting the signs DIFFER — a future refactor that quietly aliases one onto the
other goes red on the divergence itself.

**Status policy, measured.** Fixed 2,151 / Not-affected 193 / Vulnerable 85 / Unknown 15.
Fixed and Testing (documented by the tracker, zero live occurrences — implemented per spec,
flagged as synthetic-only) emit a fixed range; Vulnerable is a fix-less range with
FixState not-fixed — the tracker's own status word is D52's positive evidence; Not-affected
and Unknown skip with counts. Severity is a word, never a vector — the Photon/KNVD
precedent, bands arrive via NVD through the CVE aliases (100% CVE-shaped, 8,036/8,036).
AVG ids never nest a CVE, so no D90 prefix is needed — recorded in the comment rather than
assumed.

**Recorded tensions.** The feed has no Last-Modified and no date field anywhere — the only
provider whose Provenance.DataAsOf falls back to time.Now() on EVERY run, a real D12 gap
owned by upstream (revisit if the tracker ever adds a header). The SBOM path landed too:
syft's `pkg:alpm` purls (upstream = BASE, unconditional) route through the same generic
qualifier machinery as apk/deb/rpm. Differential seeded at agree 9 of assay's 11 tuples
against grype's own arch namespace (20 targets now); the archlinux tag is digest-pinned but
the tracker is rolling, so maxFindings carries 4× headroom where other targets carry 2×.

---

### D98 — Hummingbird: Red Hat's boutique, already inside a feed we fetch

**Decision.** Red Hat's Project Hummingbird (the minimal hardened container line, April
2026, `ID=hummingbird`) scans end to end by EXTENDING the existing Red Hat CSAF provider —
no new provider, comparer, or cataloger. The same per-CVE documents assay already downloads
carry Hummingbird content scoped by `cpe:/a:redhat:hummingbird:1` (~1,200–1,400 of 49,462
documents); a new CPE-scoped extraction path reads name and version from each product's
`purl` — the SUSE D77 pattern — because Hummingbird's product ids are STREAM LABELS
(`perl-main` fans out to `perl` AND `perl-Attribute-Handlers`), not NEVRAs, and
splitNEVRA would parse them wrong. The ecosystem key is bare `Hummingbird`: VERSION_ID
(`20251124`) is a dated build snapshot that changes per rebuild, not a release axis —
keying on it would fragment one rolling stream into phantom releases (the MinimOS frozen-
VERSION_ID reasoning, and grype's own rolling flag).

**Measured hazards, held by tests.** The platform label spells itself BOTH
`"Red Hat Hardened Images"` and `"red_hat_hardened_images"` — in one document, even — so
resolution keys on the CPE alone. One CVE's document carries mainline AND Hummingbird
entries; convert() already merges them into one REDHAT-CVE-* record (proven, not assumed —
a second record would be D90's last-writer-wins against ourselves). Bare purls (no
@version) follow D47's affected-at-every-version convention; `pkg:oci/...` leaves are
rejected by the namespace regex. rpmdb (SQLite at `usr/lib/sysimage/rpm`), the
os-release symlink (`etc → usr/lib`), the RPM comparer (`.hum1` EVRs) and the SBOM purl
qualifier (`distro=hummingbird-20251124`) all ride existing machinery — the last one
test-proven rather than claimed.

**The differential explains itself on day one.** quay.io/hummingbird/nginx joined the
weekly targets (21): assay 3 / grype 22 / agree 3, onlyAssay 0. The 19 grype-only tuples
were traced to their live documents: every one is a CVE Red Hat has since marked FIXED at
exactly the installed build (glibc 2.43-8.2.hum1, openssl 3.5.8-0.1.hum1) — a rolling
line that rebuilds on fix means a current image sits at-or-above every fix, and grype's
2026-08-25 snapshot still carries the pre-fix no-fix rows. assay's smaller answer is the
correct one, verified against the feed itself. Independent review mutations 3/3 red
(CPE→mainline key, fabricated package on missing purl, VERSION_ID fragmentation).

**Revised (QA 2026-11-02).** The purl's `epoch` qualifier was discarded, and the differential
above could not see it. `hummingbirdPurlRE` took the `@version` and stopped at the `?`, so the
live documents' `pkg:rpm/redhat/nginx@1.30.4-2.hum1?arch=x86_64&epoch=2&…` (cve-2026-42533,
-56434, -60005) stored the fix as `1.30.4-2.hum1`, while the rpmdb cataloger writes the installed
build `2:1.30.4-1.hum1` (header.go's `evr()`; only Azure Linux and Photon keys drop the epoch,
D153) and `version.RPM` orders the epoch first: `Compare("2:1.30.4-1.hum1", "1.30.4-2.hum1")`
is 1, so every vulnerable epoch-carrying build — 67 of the 403 distinct Hummingbird purls in the
160 newest documents, nginx* at epoch 2 and tomcat10/11 at epoch 1 — was reported clean, on
exactly the image the weekly differential scans (quay.io/hummingbird/nginx:1.30.4). The reader
now parses the purl with `pkgmeta.ParsePURL` and takes the version from `pkgmeta.EVROf`, the
rule the scan side has applied to SBOM purls since D83: a non-zero epoch is prefixed `epoch:`, a
zero or absent one is not, a bare purl keeps its empty version. `HummingbirdFixedWithEpoch`
counts the entries on the progress line. Held by
`TestConvert_HummingbirdEpochQualifierReachesTheFixedVersion` (the mainline entry in the same
document, whose NEVRA spells its epoch inline, does not count) and, through the real store and
matcher, `TestHummingbirdEpoch_InstalledBuildBelowTheFixIsAffected`: `2:1.30.4-1.hum1` is told
the fix, `2:1.30.4-2.hum1` is clean. The published artifact's Hummingbird nginx and tomcat
records are wrong until the next nightly rebuilds it; grype-only tuples on the `hummingbird`
target in the weekly diff are the trace to look for. SUSE's reader, which this one was copied
from, had the identical gap (D77's revision of the same date).

**Revised (QA 2026-11-20).** The qualifier is read, and the feed stopped writing it on part of
its documents. Fetched 2026-11-20: cve-2026-95101 and cve-2026-97629 (both revised 2026-11-06)
list nginx `1.30.6-1.hum1` with no `epoch=` and `nginx-0:` in the product id, while
cve-2026-120993 (revised 2026-11-19) lists the same build as `nginx-2:` with `epoch=2`. The
installed build on the project's own differential target (`hummingbird/nginx:1.30.4`) reads
`2:1.30.4-2.hum1`, so the epoch-less documents are the wrong ones, and each stored a fix every
installed nginx sorts above: clean, no skip. The counter did not collapse to zero, which is all
the tripwire above watched for. One document cannot settle its own epoch, so the provider now
holds every record carrying a Hummingbird entry until the feed has been read and restores the
epoch in two steps: the epoch another document states for the same name and version-release
(a build is one rpm), then, failing that, the single epoch every epoch-carrying statement in
the feed gives the package. A package seen at two epochs is left as written and counted.
**Gives up:** the second step errs toward reporting. A package whose early builds truly had
no epoch would have those fixes raised, and an installed epoch-less build reported against a
fix it carries; whether the feed holds such a package was not measured. Three counters on the
progress line say how often each step ran, and a second copy of a held document is held too,
so two copies still reach the store in the order D129 and D135 emit them. Held through `Fetch`
off an archive with all four shapes, and by eight mutations.

---

### D99 — Bitnami: an app layer riding on someone else's distro

**Decision.** Bitnami-packaged applications scan end to end: OSV "Bitnami" ingestion
(9,059 records, bare release-less key), a `Bitnami{}` comparer, and a new image cataloger
for the `/opt/bitnami` SPDX markers. Bitnami is NOT a distro — no os-release of its own
(current images are Photon 5.0-based since Broadcom's 2025 "Secure Images" transition;
frozen `bitnamilegacy/*` images are Debian 12) — so it routes purl-type-keyed like a
language ecosystem (`pkg:bitnami/<name>` → "Bitnami"), never through Distro.Ecosystem(),
and the cataloger runs ALONGSIDE the distro cataloger: one scan reports Photon (or Debian)
OS packages AND Bitnami app packages — the dual inventory D7 was written for.

**The comparer is SemVer plus one measured convention.** An installed Bitnami component
carries a trailing numeric build revision its advisory bounds do not (`18.6.0-3` installed
vs fixed `18.6.0`); under plain SemVer the `-3` would read as a PRE-release and rank the
patched build below its own fix. `Bitnami{}` strips one trailing `-<digits>` from EITHER
side (31 of 4,375 advisory strings carry the shape too), orders same-core revisions
numerically, and treats a bare bound as naming the whole build train. The 44 build-train
labels SemVer refuses ("7.4-update41.0") surface as skipped-with-count (D9) — and the E2E
run proved the class live, unprompted: json-c's `"0.15-20200726.0"` bound skipped with
cause=advisory rather than silently clean. 86 records carry no aliases at all (CVE only in
the ID text) — left unjoined by D3's discipline, counted, not parsed.

**The cataloger reuses D84 nearly whole.** Markers are SPDX 2.3 JSON despite the `.spdx`
extension; `spdx.Parse` runs per marker unmodified (purl-only versions, bundled libs like
geos/proj/gdal included), filtered to Bitnami purls. One new source primitive —
`FilesMatching(dir, prefix, suffix)`, any depth, FilesUnder's layer semantics verbatim —
because real images put several markers in one directory and the sibling `.spdx-*.json` is
a symlink the suffix filter alone excludes. The legacy `.bitnami_components.json` is read
alongside and deduped by (name, version), SPDX winning — a real legacy image carries the
identical pair in both places.

**Differential, day one.** The frozen bitnamilegacy/postgresql (digest-pinned, Debian 12 +
Bitnami apps, 51 Bitnami findings) joined the weekly targets (22): **assay 497 / grype 497
/ agree 485**, a symmetric 12/12 residue — the largest-corpus near-parity any target has
posted. Independent review mutations 5/5 red (asymmetric strip, lexicographic revisions,
unregistered purl key, dropped suffix check, replaced-not-appended inventory).

---

### D100 — AL2023's NVIDIA and livepatch repos, and a deferral whose premise was wrong

**Decision.** AL2023's NVIDIA and kernel-livepatch advisory repos join the Amazon provider
as two fixed `DefaultRepos` entries under the existing "Amazon Linux:2023" key. The
2026-08-27 trigger-audit measured the layout the deferral had left unresearched and
overturned its premise: these are NOT a DNF-module layout needing new code — they use the
IDENTICAL mirror.list → repomd.xml → updateinfo.xml.gz chain the provider already parses
for AL2/AL2023 core, reused 100% unmodified. AWS ships exactly two named extra repos for
AL2023 (no enumerable catalog, unlike AL2's 73 topics), so this is two `Repo{}` literals,
not catalog-fetch work — cheaper than D78 was.

**Why not Extras.** Both carry hundreds of advisories every measurement (306 NVIDIA / 286
livepatch), so they are `Extras: false` like the two core entries: a zero must FAIL the
build (the family match broke), not be tolerated the way an empty AL2 topic legitimately
is. They ride the existing AMAZON_ENABLE gate, on by default, carried by the artifact.

**Measured, live 2026-08-27.** Full DefaultRepos vs a core-only baseline: +592 advisories
(306+286 exact), **+58 net-new distinct CVEs**, 0 core advisories changed. NVIDIA's 58 CVEs
(cuda-*, nvidia-driver*, libnvidia-container*) are fully disjoint from every other feed —
invisible to a core-only database. The audit's "61-CVE gap" corrected to 58 in the build:
the 3 livepatch CVEs it counted as core-absent already arrive through AL2's own separate
ALAS2LIVEPATCH topic (kernel CVEs shared across the AL2 and AL2023 livepatch builds), so
they were never truly missing from the full artifact. Livepatch package names stay fully
qualified (`kernel-livepatch-<kernelver>-<patchver>`) — no bare-`kernel` collision, the AL2
livepatch finding already in amazon.go's own doc comment. aarch64 mirror.lists resolve but
their repomd.xml 403s for both repos (no live data), so x86_64-only, the provider's
standing convention. Independent review mutations 3/3 red.

---

### D101 — CleanStart, and a distro with no os-release to read

**Decision.** CleanStart (apk-based hardened containers) scans end to end — the first distro
assay supports that ships NO `/etc/os-release` at all. Identity comes from a marker package
in the apk installed database, `clnstrt-baselayout` (measured present by that exact name in
11/11 real images): when the image carries no os-release, `scancmd` probes the apk db for
the marker via a new `apkdb.HasPackage`, and on a hit sets `Distro{ID:"cleanstart"}` so the
ordinary `Distro.Ecosystem()` path resolves the bare, release-less "CleanStart" key
(D88/D92 rolling template — the OSV feed is 1988/1988 bare, no version axis). The OSV half,
apk comparer, and D95 provides bridge are all reused unchanged.

**The seam keeps os-release authoritative.** The marker probe is an `else if hasAPK` branch
reached ONLY when no os-release entry exists — a real os-release always wins, so the
heuristic can never override a positive statement an image made about itself (CleanStart
ships neither-both, but the precedence is decided and tested regardless). The probe matches
`clnstrt-baselayout` exactly, not any `clnstrt*` prefix, so a plain Alpine image with no
such package is never misrouted — the adversarial test that a bare apk db is NOT CleanStart
holds it, and prefix-matching it is a caught mutation. `Distro.Ecosystem()` stays the single
source of ecosystem-key truth; the probe only supplies an ID.

**Measured.** The GCS bucket serves 1,988 records today (the live GitHub tree is larger, but
`db build` gets the bucket — recorded, not chased), 90.3% CVE / 9.66% GHSA-only in upstream
(the GHSA ids are lowercase — a measurement trap, no code impact). The provides bridge fires
for real: `postgresql18`'s apk package declares `p:postgresql`, the name 11 advisories are
written against and that no installed name or D8 origin carries — D95's apk-generic bridge
caught it with zero CleanStart-specific matcher code. E2E on three real images (postgres,
nginx, kafka): marker detected, every package evaluated, 0 not-evaluated, 0 findings (the
current images are patched past every fix — spot-checked, a genuine clean, not a gap).

**The differential is a reverse check.** cleanstart/postgres joined the weekly targets (23):
assay 0 / grype 55 / agree 0 — but all 55 grype tuples are `nvd:cpe` fallback matches
(grype misidentifies the distro as `busybox` and answers from CPE/NVD, the FP class assay
deliberately lacks). assay's 0 is the correct distro-aware answer. The floor that matters is
`notEvaluated == 0`: a regression breaking marker detection would catalog the apk packages
unkeyed and they would surface as not-evaluated, tripping it. Independent mutations 3/3 red
(prefix marker match, if-not-else-if precedence, fragmented ecosystem key).

---

### D102 — Ignore rules: a waiver is counted and reasoned, never silent

**Decision.** A user waives a finding through a `.assay.yaml` ignore file (grype's
convention; yaml.v3 was already in the module graph, so promoting it added no code). A rule
matches on `vulnerability` (a CVE/advisory id, checked against the finding's identifiers so
an alias counts), `package`, and `ecosystem` — all it names must match (AND within a rule,
OR across). `reason` is MANDATORY and `expires` (YYYY-MM-DD, inclusive) is optional. The
matcher never sees the rules: suppression is a scancmd step AFTER Match that moves waived
findings from `Result.Findings` into `Result.Suppressed`, so the matcher stays a pure
function of (target, store).

**The discipline that makes it assay's, not a suppress-list.** A waived finding is never
silently dropped — the project's whole spine is that a scan must not confuse "found
nothing" with "was waived" (D11, D36). So: an unexplained rule is refused at load
(`reason` required); a rule that names no match field is refused (it would waive the whole
scan); a mistyped key is refused (KnownFields); an expired rule stops waiving AND warns on
stderr (a waiver cannot outlive its justification unnoticed). And every renderer SHOWS the
suppression — the table counts "N suppressed" and prints a block naming each finding and
its reason, JSON carries a `suppressed[]` array (schema 9) with the reason, and SARIF emits
the finding as a result with a standard `suppressions` entry so the file keeps it rather
than losing it. (Corrected 2026-12-04, QA L8: this said GitHub shows such a result dismissed.
GitHub code scanning does not document honouring `suppressions`, and the waived result is an
open alert; whether to close it is GitHub's decision, and `docs/integrations.md` shows how to
upload only the active results.) A suppressed finding does not trip `--fail-on` precisely because it left
Findings, but it stays visible.

**Scope.** Local ignore rules only — the OpenVEX document-input half (a producer-signed VEX
the scanner reads and applies) is a later slice, deliberately, so the 80% case ships
self-contained. `--config <path>` names the file; the default discovers `.assay.yaml` in
the working directory and runs without one if there is none, so a project that has never
written one scans exactly as before. Independent review: 5/5 core guards delete-goes-red
(no-apply, reasonless-accept, expiry-ignored, table-hidden, sarif-active-mismarked).

**Revised (2026-12-23), a file with no rules in it.** An `.assay.yaml` that holds no YAML
document, because it is empty or its last rule was commented out, failed to parse with `EOF`.
The file is found by itself in the working directory, so every scan there exited 2 until it
was deleted. Such a file is now a configuration with no rules, as `ignore: []` is: the same
exit code, the same stderr, and the same provenance record apart from the file's hash. A file
of comments and blank lines is recognised before the YAML reader sees it, because that reader
refuses a tab at the start of such a line. The check uses the reader's own notions: a line
ends at a carriage return, a line feed, a next-line mark, a line separator or a paragraph
separator, and only a space and a tab are white space. With Go's notions instead, a file
written with bare carriage returns and opened by a comment was one long comment and its rules
were dropped without a word. Everything refused before is refused still: a rule with no
reason, an unknown key, a second document, a tab before a key.

### D103 — pnpm and yarn berry: the two lockfiles refused by name are read

**Decision.** `pnpm-lock.yaml` (lockfileVersion 5.4, 6.0 and 9.0, dispatched by RANGE on
the parsed version, never equality) and yarn berry's YAML `yarn.lock` (v2+, `__metadata`
versions 4/6/8/10 — one entry shape across all four) are parsed, in one slice, replacing
the by-name refusals D61 recorded. The deferral's only substance was the YAML-parser
dependency, and D102's yaml.v3 promotion dissolved it — what remained was the parser work
itself. Non-registry entries are a THREE-way classification: `local`
(workspace/link/portal/file/exec/directory — nothing published to evaluate, shown via
Unusable but never counted into Stats, so it cannot reach `--fail-on-incomplete=target`),
`git`/non-registry (a real package the matcher could not place in an advisory range —
counted, target-gateable), and `malformed` (counted, target-gateable). That split is D36's
cause discipline applied to lockfiles: workspace noise must not spam the target gate, and
an unevaluated git dependency must not hide behind a clean verdict.

**The rules are measured, not recalled.** Every parsing rule was machine-verified against
~11,000 entries from real lockfiles (pnpm/pnpm, yarnpkg/berry, babel/babel, syft fixtures)
before implementation. The five that prevent false negatives: read pnpm's `packages:`
section ONLY (importers never adds a package, snapshots is a strict subset — 0 misses in
3,322 entries); take the berry NAME from `resolution:`, never the key (the key carries
aliases that do not exist on npm — `@babel-baseline/cli` naming `@babel/cli` is real);
stream pnpm with `yaml.NewDecoder` in a loop (multi-document lockfiles are real, and
`Unmarshal` silently reads document 0 only — losing the entire project); walk `yaml.Node`
mappings by hand, never decode into a map (yaml.v3 hard-errors on duplicate keys, which
real merge-damaged berry files carry — one repeated key would discard the whole file); and
classify from the `resolution` object, never a version-shape heuristic (a git commit hash
starting with a digit passes every guard the key alone offers). syft was checked and three
of its behaviours deliberately NOT copied: it emits berry workspace members as packages (163
of them from babel's lockfile), takes the berry name from the key via a regex that fails on
`$`-prefixed names, and emits pnpm v5 git deps as bogus packages. `patch:` entries are the
one silent skip: the patched package is always present as its own `npm:` entry (17/17
verified — an empirical invariant, noted as such in the code). A `yarn.lock` carrying
neither the v1 banner nor `__metadata` is refused as an unknown dialect rather than
guessed at — the old fall-back-to-v1 default was itself a silent-zero-packages path.
Independent review: 8/8 mutations red (packages discarded, berry-as-v1, name-from-key,
v5 suffix uncut, git-as-registry, local-counted, later-documents-dropped, dedupe-by-name),
each caught by a caller-level or table test.

**Revised (QA 2026-11-20).** The tarball's host alone decided registry from foreign, so every package
of a lockfile written against a mirror was refused. An entry on another host is a registry release
when it carries integrity, its key's version is a whole semver version, its name is a package
name, and the host is not a git host.

**Revised (2026-12-04, QA B5 follow-up).** `package-lock.json` now gives its workspace links the
answer this decision gives pnpm's and berry's: project code, never counted. Since QA 2026-12-02 B5
(#407) the member directory (`packages/local-impl`) was disclosed rather than cataloged as the
public package it borrows a name from, but its `node_modules/<name>` link entry was still counted
as a component nobody could evaluate, so a monorepo whose lockfile held only its own workspaces
exited 2 under `--fail-on-incomplete` (and `=target`), and exited 2 outright when the lockfile
held nothing else. A link is now **confirmed** only when the lockfile and the checkout both say
so: `resolved` is a relative path that stays inside the lockfile's directory and is not an
install path, the lockfile holds an entry keyed by it, and that directory exists with a
`package.json` whose real location, after symlinks, is still inside the project. A confirmed
link reaches no count and no gate; stderr names it (`local link: <lockfile>: <name> -> <dir>`),
and a lockfile that yielded no component at all says `local only: <lockfile>: public
dependencies: 0, evaluated: 0`. Registry packages installed beneath or beside a workspace are
separate keys and are evaluated as before. A link that fails any condition — no `resolved`, a
target outside the project or absolute, a target the lockfile or the checkout does not hold —
keeps the old answer (counted, not evaluated, now with its reason named), and a lockfile that
does not parse is still unread. No JSON report field changed. Requiring the directory on disk
means a lockfile scanned without its checkout keeps the incomplete answer: the strict gate
passes only on what the scan could see.

**Revised (2026-12-23), a key under a registry host.** The key grammar above assumed a leading
`/` before the name. pnpm up to lockfile version 6 writes `registry.npmjs.org/lodash/4.17.20`
(no leading `/`) for a package resolved from another registry than the project's own, and its
own dep-path parser drops the host. Read as written, the host stayed in the name: lodash
4.17.20 was cataloged as `registry.npmjs.org/lodash`, counted evaluated and matched by nothing.
The key alone cannot tell this from a URL dependency, whose key has the same three parts, so
the entry's own `name:` decides: the key must be a host (a first part holding `.` or `:` and
no `@`), that name, and the version, and a `version:` the entry states must be the key's. An
entry that would be cataloged under a name no registry can hold (`a/b`, a host left in it) is
a counted skip instead. That pnpm writes `name:` on every such entry is from its source as
remembered, not from a lockfile measured here; an entry without one is the counted skip, so a
wrong memory costs an exit 2, not a miss.

### D104 — OpenVEX input: a producer's exoneration, applied with assay's discipline

**Decision.** A repeatable `--vex <path>` reads OpenVEX documents — both v0.2.0 and the
legacy v0.0.1 shape (string vulnerability, `[]string` products), because vexctl's own
testdata still carries the latter; an unknown `@context` is exit 2, an unreadable waiver
file being "cannot be trusted", never "nothing waived" (D11) — and suppresses the findings
they exonerate through D102's pipeline: `Result.Suppressed`, counted and shown in every
renderer, never tripping `--fail-on`. `Suppressed` gained a `Source` field
("ignore-file" | "vex") so provenance is a per-suppression fact — the table names each
line's source and the JSON document carries it (schemaVersion 10); the table's block
header no longer attributes every waiver to `.assay.yaml`. Ignore rules apply first;
a finding they waived is not re-evaluated. Only `not_affected` and `fixed` suppress —
`affected`/`under_investigation` report normally, with no annotate path.

**Where assay deliberately diverges from the reference implementations, each verified
against their source.** go-vex short-circuits an empty subcomponent query to a MATCH — a
statement that narrowed itself to one library would suppress a whole image; assay treats
nothing-to-offer as no match. grype resolves conflicting statements by taking the
EARLIEST; the spec's de-facto rule (go-vex's own EffectiveStatement) is latest-wins, and
assay takes the latest — a vendor's most recent judgment — with equal timestamps broken
toward document order. grype suppresses a `not_affected` that carries neither
justification nor impact_statement; assay skips that statement with a warning, D102's
reasonless-waiver discipline applied per-statement while the rest of the document still
stands. Vulnerability identity is matched case-insensitively across name, `@id` and every
alias against the finding's whole identifier set — Chainguard's real feed names a CGA id
with the CVE only in aliases, so name-only matching (grype passes one ID) misses it.
Product matching is package-purl-as-product with go-vex's pattern rules (version-less
document purl matches every version — the reason string discloses that — qualifiers as a
one-directional subset, subpath ignored); a non-purl `@id` matches only by exact string;
an unparseable document purl warns and never becomes a wildcard. Independent review: 8/8
mutations red — the eighth (blanking `Source`) survived until a caller-level anchor on
the table's per-line source label was added, the round doing exactly what it exists for.

**Revised (2026-11-23).** "Latest statement wins" holds across every `--vex` document, not within
each. Applied one after another, a finding the first document suppressed was gone before the
second was read. A tie goes to the last document given. The author is not weighed: whichever
document is passed is trusted equally.

**Revised (2026-12-03, QA L2).** Two documents with one `@id` and one author are revisions of one
document, and only the newest is read: by `version` when both carry one, else by `last_updated`
(the issue timestamp when absent). Given a withdrawn v1 (`fixed`) after its v2 (`affected`), the
tie on statement timestamp had gone to v1 and the waiver came back. The superseded revision is
named on stderr and its statements match nothing. Two revisions equal on both and different in
content conflict: their statements still take part, but none suppresses, so the order the files
were given in cannot decide it. Documents without both an `@id` and an author, and documents of
different authors, keep the rule above.
**Revised (2026-12-03, QA L3).** A product's `hashes` scope it to one build. It matches a package
only when the scan computed a hash of that package's own bytes under an algorithm the product
names, and every such algorithm agrees; with none in common it matches nothing. The scan computes
one only for a jar's own packages (SHA-256 of the jar file); a nested archive's packages, an
SBOM's components and an image's packages have none, so a hash-scoped statement never reaches
them. Two jars of one Maven coordinate had each suppressed the other's Critical.

### D105 — trivy joins the weekly differential, and the tool stops lying about its name

**Decision.** The weekly differential (D93) gains trivy as a second comparison scanner.
`cmd/grypediff` is renamed `cmd/scandiff` (git mv, history kept), the workflow becomes
`scanner-diff.yml` ("scanner differential") and the floors file
`.github/scanner-diff-targets.json` — a tool named after grype comparing trivy would be a
permanent confusion, and the rename is cheapest now. Each target's entry may carry an
optional `trivy` block: absent means trivy is not run for that target (the honest state
for the seven distros trivy does not support — Fedora, Arch, Alpaquita and the Liberica
image on it, Photon 5, Hummingbird, CleanStart — verified against trivy's own docs), and
sixteen targets carry one. One file stays the single source of truth for the digest pins.

**Floors are measured, never guessed (D93's own rule, applied to the new scanner).** An
empty `trivy: {}` block is INFORMATIONAL: scandiff measures agree/findings against
trivy's output and prints them as a ready-to-paste JSON snippet, but never breaches — so
the first workflow_dispatch run seeds real floors, which then get committed and gate from
the next weekly run on. trivy's own `minFindings`/`maxFindings` bound trivy's tuple count
(a stale or broken trivy DB is what that catches), not assay's, which the grype-side
floors already hold. The join stays CVE-only with no bare-ID fallback — a trivy-only
advisory ID can never agree with anything and would only inflate noise — but "trivy
normalizes its IDs to CVEs upstream" turned out FALSE for SUSE: SLE findings are keyed by
SUSE-SU patch advisory with the CVE only inside References URLs, and the first seeding
run's 58 real bci156 findings joined as zero tuples, misread as "trivy found nothing"
until the capture was re-examined (2026-08-28). The normalizer now extracts CVEs from a
non-CVE entry's references — D93's ALSA/ELSA lesson again, the CVE living in a column the
primary ID does not carry — which took bci156 from an informational zero to a gating
agree of 182/188. Leap 15.6 remains a genuine empty: trivy flags it EOSL and returns no
vulnerability list at all where assay reports 12. trivy is pinned
(v0.74.0, bumped deliberately in the same commit as any floor re-seed) with its DB cached
per version+week. Independent review: 5/5 mutations red — one first attempt was a sed
no-op that "survived" until re-applied properly, the check-your-mutation-mutates trap
CLAUDE.md records, not a coverage gap.

### D106 — Azure Linux moves off a dead feed: OVAL direct, like the scanners that were right

**Decision.** Azure Linux/CBL-Mariner leaves the OSV.dev ecosystem dump (where D94 put
it) for a dedicated provider parsing Microsoft's own OVAL files
(`azurelinux-3.0-oval.xml` → `Azure Linux:3`, `cbl-mariner-2.0-oval.xml` →
`Azure Linux:2` — the D94 family keys unchanged, so the scan path notices nothing). The
audit's 140 doubly-confirmed missing findings traced to a THREE-party chain: Microsoft's
own OSV export bot ran exactly once (2026-03-10, "Added latest version of OSV files")
and stopped; OSV.dev onboarded that directory as a production source three weeks later
(google/osv.dev#5175) and has served the frozen snapshot since — its importer sees "no
new commits" and fails silently; assay inherited the freeze. The living feed is the
OVAL the bot still updates daily — what grype and trivy consume, which is why they were
right and assay was not. Both upstreams were told, with the evidence chain
(microsoft/AzureLinuxVulnerabilityData#4, google/osv.dev#5935). The first fix attempted
— consuming Microsoft's native `osv/` files — was caught mid-implementation by
verification: that directory IS the dead snapshot, older than OSV.dev's copy.

**The provider is D74's shape with Azure Linux's measured facts.** Flat criteria (zero
nesting live, recursed anyway and counted if it appears), one CVE per definition, fixed
bounds verbatim with epoch and dist tag (more precise than OSV.dev's old stripped
form), `less than or equal` → last_affected (cbl-mariner only), Microsoft's
`patchable=false` as D52's positive no-fix evidence (106 stamped NotFixed) and
`patchable=Not Applicable` as a vendor retraction dropped at ingestion (139, D16's
discipline). Record IDs follow D90 (`AZURELINUX-<release>-<advisory_id>`, CVE in
Aliases) because one CVE spans multiple definitions per file (325/364 measured) and D25
regroups them at match time. DataAsOf from each file's own generator timestamp, oldest
wins (D12). Verified live end to end: 12,535 records fetched, and all 140 audit tuples
recovered — 83 under the exact package name, 57 under the source name the D8 bridge
resolves at scan time, 0 absent. Independent review: 5/5 mutations red (bound-kind
confusion, retraction kept, CVE moved off Aliases, NotFixed unstamped, provider
defaulted off).

### D107 — severity colors: the demo's look becomes the product's truth

**Decision.** The table renderer colors severity by band (critical bold red, high red,
medium yellow, low/unknown dim; low is cyan since the 2026-12-09 revision below), bolds a non-zero finding count, and dims the
suppressed/not-evaluated headers — prompted by a user running the real binary next to
the README demo and seeing an all-white table. Colors are strictly gated at the CLI
layer, which owns the real stdout: on only when stdout is a character device AND
`NO_COLOR` is unset/empty (the no-color.org convention — presence disables, "0" is not
special-cased) AND, on Windows, virtual-terminal processing could actually be enabled
(`golang.org/x/sys` promoted from indirect to direct — the fifth dependency, the same
already-in-the-graph promotion as compress and yaml.v3; if SetConsoleMode fails, colors
stay off, never garbage in cmd.exe). Piped and redirected output is byte-identical to
before — the stream discipline holds, and the default-off renderer parameter means
every pre-existing test passes unchanged, which is the proof.

**The implementation detail that matters:** coloring happens AFTER tabwriter's Flush,
on the already-padded text. tabwriter counts bytes to decide column widths, so an
escape sequence injected before Flush inflates its cell by invisible bytes and
misaligns every column after it, differently per row by band. Post-flush, each row's
bytes land inside a line whose tab stops are already fixed. Independent review: 5/5
mutations red — the third first appeared to survive twice, once as a compile error
counted as zero failures and once behind Go's test cache, both re-run properly
(CLAUDE.md's check-your-mutation-mutates trap, again), landing at 9 red tests including
the caller-level scancmd anchor.

**Revised 2026-12-09 — low takes cyan, and the summary gains a line by band.** A user reading
a real scan asked for the count of each severity and for a color per severity. Low and unknown
had shared dim, so a finding nobody could rate looked like a low one: D17's coercion, done in
color. Low is now cyan and unknown stays dim. Under the summary line the table prints
`by severity: 1 critical, 2 high, 0 medium, 4 low, 0 unknown` whenever there is a finding: the
five bands always, zero included, and `none` only when a finding carries it, so the line adds
up to the finding count above it. On a terminal a non-zero count takes its band's color. The
line is the same text in a pipe, and it is new there too: table output of a scan with findings
is one line longer than before. Nothing on the summary line moved, no exit code reads the new
line, and the JSON report is unchanged (count `findings[].severity`). The demo SVG was
regenerated the same day from a captured run (`scripts/make-demo-svg.py`): stderr and stdout as a
terminal shows them, nothing added or left out, so it shows this line, the `ALIASES` column and
the EOL and coverage lines the 2026-08-27 capture predated. The `db status` half was dropped
rather than abridged.

**Revised (2026-12-23), the colour sits on the severity cell.** The severity cell was found by
the header's byte offsets, and `text/tabwriter` pads by character. On a row with non-ASCII
text before SEVERITY (a package name with an accent, Hangul) the codes landed inside the cell
or past it. The positions are now read as character columns on each row. A row of ASCII gives
the bytes it gave, and output with colour off does not pass through this code.

---

### D108 — openSUSE Leap is the SLE codestream it was built from, even after Leap ages out

**Decision.** A folded `SLES:15.SP{n}` / `SLES:16.{m}` affected entry is mirrored onto the
corresponding `openSUSE Leap:15.{n}` / `16.{m}` key, because openSUSE Leap 15.x is
binary-built from SLE 15 SPx on the shared 150600 codestream with the same EVR numbering —
the installed Leap `curl 8.14.1-150600.4.40.1` and the SLE-SP6-LTSS fix `...4.51.1` sort
under the same rpm comparer (no new Comparer, D9). Prompted by the first live weekly
routine flagging leap156's minFindings floor (8 < 10, PR #130): the drop was not a
regression but SUSE aging Leap 15.6 out of its CSAF — regenerating the CVE-2026-5773 and
-7168 documents (09-09/09-11) dropped their `openSUSE Leap 15.6` product entries, leaving
the SP6 curl fix only under the `-LTSS` name D91 folds to `SLES:15.SP6`, which a Leap image
keyed `openSUSE Leap:15.6` no longer matches. The mirror closes exactly that gap.

**Gap-fill, not union — and the census made native-wins the correct policy, not just the
cheap one.** The mirror emits only where a document has no native Leap entry for the package
(native wins), so no installed-package finding disappears. Measured across the archive
(67,110 docs): 24,091 carry a native Leap 15.x entry and 18,769 of those are transitional —
they also carry an SLE-15 entry for the same package family. In a transitional document a
native Leap entry saying "affected, no fix" while SLE SP6 is fixed is SUSE stating that
Leap's own repos have not shipped the fix yet even though SLE's have; unioning the SLE fixed
range onto it would overstate fix availability to a free Leap user. Native-wins reports
Leap's actual patch state; enriching the no-fix-native/fixed-SLE subset by union is deferred
(deferred-decisions), a subset this census did not size separately.

**Scope and disclosure.** For Leap 15.6 specifically, 14,781 documents drop the Leap entry
while keeping SLE SP6 data (10,815 distinct package families) — the mirror restores every
one whose package is installed, so a leap156 scan recovers far more than the two curl CVEs
that surfaced it (T8 re-bands the floor after the DB rebuild; the ceiling may rise too). The
fix version a mirror carries is the SLE, often LTSS-channel, build a free Leap user may not
pull directly, so `Affected.CrossMappedFrom` records the origin and every renderer discloses
it (a `~` marker and footnote in the table, `crossMappedFrom` in JSON, a line in SARIF and
`--explain`). An allowlist {15.0–15.6, 16.0}, confirmed by the census (the `NonFree` and
`Leap Micro` product names it also saw are refused, as the existing fold already refuses
them), keeps the mirror from fabricating a phantom key: SLE 15 SP7 exists but Leap jumped to
16.0, so `SLES:15.SP7` mirrors nowhere. The scan path is unchanged (D14) — this is a
db-build change; a mirrored advisory reaches the store like any other.

**Allowlist revisit, 2026-10-21 — 16.1 added.** The revisit trigger fired as written: D125's
review found the feed naming `openSUSE Leap 16.1` (3,165 documents of the 2026-10-19 archive;
native entries `known_affected` 3,059 and `known_not_affected` 1,487, no `recommended` — a
release still being built, not yet on endoflife.date, its `distribution/leap/16.1/` tree
present). That is the gap-fill shape exactly: Leap's own entries carry no fixes while
`SUSE Linux Enterprise Server 16.1` (25,387 documents) does, on the shared `160100`
codestream (`kernel-default-6.12.0-160100.7.2`). Adding the key mirrors 279,603 fixed and
19,459 no-fix `SLES:16.1` entries across 22,078 documents (2,323 native-wins). Held through
`convert` as well as `leapMirrorKey`; the refused row in the test table moves to 16.2, the
next revisit.

Of those 2,323 native-wins, 2,298 are no-fix on both sides and **25 are the union sub-case the
D108 deferral describes**: SLES 16.1 names a fixed build (`glibc-2.40-160100.3.1`,
`gdb-16.3-160100.3.1`, `NetworkManager-1.54.3-160100.3.1`, `wget-1.25.0-160100.4.1`, …) while
Leap 16.1 carries only a bare `known_affected`, and the live `distribution/leap/16.1/repo/oss`
listing ships those exact builds. Native-wins keeps the no-fix range, so a Leap 16.1 image at
the shipped build is reported affected with no fix on `glibc` while `glibc-devel`, mirrored
from the same document, is clean — the deferral's revisit trigger, met on 2026-10-21 with the
subset sized. Not changed here; recorded in deferred-decisions for its own decision.

---

### D109 — A manifest the scan could not read is the target's incompleteness, and every renderer names it

**Decision.** A `Manifests.Unread` entry with `Failed: true` — a lockfile that would not
parse, and since #136 a subtree `ReadDir` could not enter — counts toward
`Summary.TargetIncomplete`, so `--fail-on-incomplete=target` exits 2 on it exactly as the
broad `--fail-on-incomplete` already did. And it reaches every renderer, not only stderr:
JSON gains a top-level `unread[]` (`path`, `reason`) and `summary.unreadManifests`; SARIF
gains an `assay/not-read` rule, declared in `driver.rules` (the D55 lesson) with one result
per file; the table prints a `not read:` list beneath the findings. `schemaVersion` 10 → 11,
because both additions are always present, not `omitempty`.

**Why target.** D36's test is whether the caller can act. Everything `Failed: true` denotes is
the scanned artifact's own state — a truncated or hand-edited lockfile, a directory the
scanning user cannot open — and the caller fixes it by regenerating the file or granting the
permission, the same shape as D38's "pin it or give us a lockfile". A parser limitation is
not this case: "we did not look" is `Failed: false` (the requirements.txt-class limits) and
stays out of both gates. The residual is a parser bug on a supported format being reported
as the target's fault — a mis-attribution in the reason text, not a missed finding, and the
exit code is still 2. The alternative of counting only OS-level errors as target (A2 in the
discussion) would let a damaged lockfile pass `=target` with exit 0, which is the false
negative #136 closed for the broad gate reopening for the narrow one.

**Why every renderer.** Stream discipline: `--output json | jq` and a CI job reading SARIF
never see stderr, so a scan that could not read half its manifests looked identical to a
clean one in the only channel the consumer reads — the "found nothing" versus "was broken"
confusion the CLI contract forbids (D20, D21). A count alone (B1) tells a consumer how many
files, not which, and the action is per file. The channel takes the shape `skipped[]` and
`suppressed[]` already have: counted apart, never folded into `findings`, populated when
zero, and rendered by all three renderers rather than by the one someone happened to test.

**What stays out.** Deliberate prunes — `node_modules`, `vendor`, `.git`, the depth cap — and
symlinked directories the walk does not follow are not `Unread` and do not enter this channel.
That is #136's distinction, "we decided not to look" against "we looked and could not see",
and disclosing the former remains the open entry in `docs/deferred-decisions.md`; if it is
ever taken, this channel can carry it under its own kind rather than as a second list.

---

### D110 — A release the upstream stops serving is frozen, not lost

**Decision.** A seeded build no longer lets a release key's advisories vanish because the
upstream stopped emitting them. Two carry-forward rules run after the providers, reading the
seed's `by-id` records (JSON, never the index — so a schema bump that reshapes the index cannot
drop what was frozen): **whole-key** — a key a provider that ran declared in the seed and
emitted nothing for this run is copied from the seed and marked
`Provenance.Frozen[key] = <first freeze time>`, except a record that also affects a key the
same provider still serves and was not re-emitted: its absence is a withdrawal the provider
made observable (D16), not the key going quiet; and **entry-level, past EOL and flat only** —
for a key whose release is past `EOLFrom` in the D87 catalog (matched by building the key
through `Distro.Ecosystem()` from each catalog row, never by string surgery) AND under which
this run stored no record the seed did not already hold there, an advisory the seed carried
under that key which this run re-emitted WITHOUT the key's `Affected` entry gets that entry
restored from the seed. `EOLFrom` is read in whatever shape the catalog gives it, and no later
phase is consulted: endoflife.date reshaped the Debian product between the 08-30 and 09-20
artifacts — bullseye's `EOLFrom` moved from the end of security support (2024-08-14) to the
end of LTS (2026-08-31), and `EOESFrom` from the end of LTS to Freexian's ELTS (2031) — so a
rule that pins meaning to a column or label per distro breaks on the next reshape. Whether
the feed still serves the release is asked of the data instead: a provider still adding
records under a key is still publishing for it, whatever the dates say. A live key's entries
are never restored: a record narrowing on a release the provider still serves is the upstream
correcting itself. A provider that did not run, or
whose fetch failed, freezes nothing — the guard's refusal is the right answer to a broken run.
A key that reappears takes the fresh data and drops `Frozen`. Two providers declaring one key
is refused at build time, so "the key is live" always means one provider's word. Merges are
batched (D57's `putBatchSize`). Every renderer discloses a finding under a frozen key with the
freeze date, the way D108 discloses a mirrored origin; `db status` lists frozen keys; the
nightly log prints each key's advisory count against the seed's, so erosion on a live key is
visible even though it is deliberately not reversed.

**Why.** A scan does not know which image it will be pointed at, and an image of a release
whose upstream went quiet still runs — the principle behind D108, which handled one upstream
(SUSE) by substitution. The general case has no substitute; what it has is yesterday's
artifact. D16's reason for rebuilding advisories every night — a withdrawn record must not
linger — is about records the upstream withdrew, and neither rule touches those: whole-key
carry-forward moves a key nobody publishes for any more, and entry-level carry-forward moves
an entry out of a record the upstream is still publishing today. The census below is what
made the second rule safe to state.

**Measured (2026-09-28/29, three ghcr daily snapshots 08-30, 09-20, 09-27, all schema 9).**
Erosion is entry removal, not record removal: over 28 days the distro keys lost 913 records
outright and 45,603 key entries. Of the entries, 43,802 belong to ONE event — `Debian:11` went
from 46,365 to 2,562 between 08-30 and 09-20 (`[Debian:11,12,13,14] → [12,13,14]` on every
record, e.g. `DEBIAN-CVE-2022-22844`), which is bullseye's LTS ending on 2026-08-31 and OSV's
Debian export dropping it: the key stayed and 94% of its advisory records left. What that
cost a given Debian 11 image was not measured — the 94% counts records, not CVEs or
detections. The 20% guard (#135) would have refused it, but it merged on 09-21, one day after
the loss became the baseline. Every other live-key entry removal —
901 in 28 days, spread across the Ubuntu LTS keys — is Canonical's tracker narrowing a record
from every release to the one or two still affected (D85): legitimate, and the reason live
keys are never restored. Past-EOL keys lost 171 entries in 28 days, all small aging-out. No
two providers share a key today (136 keys, 9 providers, disjoint). Whole-key carry-forward
was prototyped and tested through `Update`/`Push` before this text was written: retirement
carried and the publish accepted without `--force`, flapping healing, a provider that did not
run still refused, the freeze time stable across generations, live keys untouched. Cost:
a release key of 40k records walks and merges in about ten seconds; the largest key in the
database (Chainguard, 1.02M, not a release) cannot be merged in one transaction, which is why
merges are batched. The first recovery run (36541185015, 2026-09-29) restored nothing on
`Debian:11` and 190 entries on live keys, because the gate had been changed to the latest of
a row's three dates on an unverified claim about Debian 12 (its `EOLFrom` is 2028-06-30; only
`EOASFrom` had passed). That run's own data separates the two: `Debian:11` was flat at 2,562
records, while `Amazon Linux:2` (+119), `Ubuntu:16.04:LTS` (+2,526), `Red Hat:6` (+752),
`SLES:15.SP3` (+1,799) and `openSUSE Leap:15.6` (+14,963) were all still growing past their
`EOLFrom` — and a dates-only rule restored corrections on, and froze, every one of those five.

**Recovery.** The 08-30 snapshot (`sha256:54a29e02…`) still carries `Debian:11` intact, and
`db-publish.yml` gained a `seed` `workflow_dispatch` input so a build seeded from it runs on the
nightly's own runner and token rather than an operator's machine — it selects the seed only,
never `--force`. The first dispatch (36541185015) restored no `Debian:11` entry, for the reason
the Measured paragraph gives. The second (36651409018, 2026-09-30, on `e103a6f`, seeded from
`ghcr.io/kun9497/assay-db:snapshot-2026-08-30`) did: "restored its entry on 43802 advisories
re-emitted without it, frozen since 2026-08-19; 1 not re-emitted at all, left withdrawn (D16)".
`Debian:11` went from 46,365 advisories in the seed to 46,364, and the 36m25s build published
as `sha256:ba60414f…` without `--force`. The freeze date is the seed's osv `DataAsOf`
(`freezeSince`, `internal/dbcmd/carry.go:148`), not the 2026-08-30 this paragraph had planned —
and since 2026-11-09 the key's own archive date where the seed recorded one (D113 revised:
2026-08-19 was the CleanStart archive's `Last-Modified`, not Debian's), an existing freeze
carried unchanged.
`Debian:11` was that run's only restore line: none of the twelve keys whose 190 entries the
first run restored got one.

**Revised 2026-11-24: a withdrawal under a frozen release is not taken.** On that day OSV withdrew
1,360 Debian records holding a `Debian:11` entry, 1,172 of them with no other, because Debian's
tracker lists bullseye no more. The CVEs stand: all but one of the 1,172 keep their NVD rating, and
Debian's own CVE list still has them. "Not re-emitted at all, left withdrawn (D16)" removed them, so
gpac, asterisk, openjdk-11 and python2.7 on Debian 11 read clean of what they have. A record not
re-emitted is now kept under a key the seed already held frozen, whose release is past its EOLFrom,
and of which this run holds less than half the seed's records, by the whole-key and the entry-level
rule alike; only that key's entries come back, so D16 holds on every live key. Frozen alone is not
enough (branch review): one restored entry freezes a key, and Ubuntu:25.10 has stayed so since
2026-10-07 while the upstream serves 13,500 records under it. grype keeps its legacy Debian releases the same way. **Gives up:** a CVE
really retracted after a release froze stays reported on it. The count floors could not see this
(2.9% of the key, none of it on the differential's image); the rebuild of 2026-11-24 is seeded from
`sha256:5b3e4a5e…`, which holds them.

**Revised (2026-12-04, QA I4): a retraction is told from an end-of-support cleanup.** The OSV
provider now hands carry-forward its explicit withdrawals — id, keys and the upstream's withdrawal
time. A seed advisory withdrawn under a release the upstream still served is a retraction and is
never restored, by the whole-key rule or the entry-level one; that holds when it was the key's last
advisory, a 100% loss by count, so a count never decides it. Such a key is **retired**, not frozen:
it leaves `Ecosystems`, a scan reports its packages not evaluated exactly as an unseeded build does,
and `Provenance.Retired` keeps the withdrawals that emptied it. A withdrawal is read as an
end-of-support cleanup, and the record kept as above, when the key was already frozen in the seed and
is past its EOL (the 2026-11-24 shape), or when it comes in bulk under a release past its EOL — at
least ten under the key in one run and at least half of what the seed held there. Every freeze now
records its basis (`Provenance.FrozenBasis`: reason, `uncertain`, the withdrawals involved), carried
into the next seeded build so the evidence survives an upstream that stops shipping the withdrawn
record. A basis is **uncertain** where the evidence cannot separate the two: withdrawals kept as
cleanup (a genuine retraction among them is indistinguishable), records gone from keys the provider
still serves with no withdrawal to say why, and providers that report no withdrawals at all (every
provider but OSV); the build log and `db status` mark such a key `[basis uncertain]`. Measured on the
QA's own round-8 replay: the withdrawn Debian 6.0 advisory is absent seeded and unseeded alike (scan
exit 2 both), a release that vanished with no withdrawal stays frozen (exit 1), and a withdrawn
sibling beside a live one leaves exit 0. The basis is database metadata; the JSON report is
unchanged.

**Revised (2026-12-04, independent cross-check of the I4 revision).** Two defects, both measured
on the cross-check's own replay. First, the bulk rule counted every withdrawn id naming the key, so
one real retraction of a seed advisory plus nine ids the seed never held read as a cleanup and the
retraction was kept. Both sides of the bulk measure now count the seed's advisories under the key:
at least ten of them withdrawn, and at least half of them. The 9/18, 10/20 and 10/21 edges are
unchanged. Second, the next seeded build rewrote an uncertain basis as certain ("withdrew none of
the advisories carried") on a night with nothing new withdrawn, while the same advisories and the
same withdrawal record were still carried. A basis now carries forward unchanged until a build
brings evidence of its own. A build that withdraws more states the newer reason, and an uncertain
basis stays uncertain with the earlier reason after it. A basis also names the rule that kept a
withdrawal: a bulk count, or a key already frozen. Each withdrawal it records says whether it was
kept or left out. `db status` prints the basis and every retired key, and its JSON is schema 2. A
withdrawal under a key already frozen past its EOL is still kept, however few. The 2026-11-24 Debian
11 cleanup withdrew 1,360 of some 46,000 advisories, under half, so only the freeze rule reaches
it. The basis now says that this rule, and not a count, kept the withdrawal.

**Revised (2026-12-04, third cross-check): a key with nothing left to carry is not covered.** A
whole key the upstream stopped serving was retired only when its seed advisories were explicitly
withdrawn. The cross-check gave a seed two advisories under Debian:6.0 that also affected Debian:12,
and a next feed that served Debian:12 without them and named no withdrawal. Both are read as
withdrawn (D16), so nothing was carried, yet the key was frozen and declared. A strict CI gate
(`--fail-on high --fail-on-incomplete=target`) judged both packages evaluated and clean, exit 0,
where the same feed with no seed says not evaluated, exit 2. The fault predates I4 (ac0710a
reproduces it). The coverage a key is declared under must mean the provider has data for it
(D20), so a whole key under which carry-forward restores nothing is retired, whatever took its
advisories: withdrawals, vanished advisories, or both. The basis records the two apart --
`Withdrawn` and `Vanished` -- because an explicit retraction and an unexplained absence are
different evidence; a basis that holds vanished advisories is uncertain, and one that said
"every advisory ... was withdrawn upstream" over a mix of the two said more than it knew. A key
that keeps even one advisory is frozen and covered as before, with its vanished advisories in its
basis. The rule is per key, never "an empty index retires every key": a key the provider served
tonight, or one another provider serves, is not a whole key and is untouched (Update refuses a key
two providers declare, so the second case is the first). The published database of 2026-12-04 held
no covered key with an empty index (137 checked).

**Revised (2026-12-04, third cross-check): a re-issued advisory leaves the basis.** The
cross-check withdrew the only withdrawn advisory of a frozen key and then had the upstream publish
it again under the same key with a new fix. The scan read the fix, but the basis kept the id as
withdrawn, kept and uncertain for fourteen nights, because the key's other advisories stayed
frozen and carriedBasis merged the seed's evidence unconditionally. Before carry-forward writes
anything, each id an earlier basis recorded as withdrawn or vanished is looked up in tonight's
upstream records; one the key's own provider emits under the same key leaves that key's basis, the
seed's reason is not inherited, and what remains of the earlier evidence is restated from the ids.
Evidence for other ids, and for the same id under another key (whose basis is that key's), stays.
This is new evidence, distinct from D110's rule that a withdrawal under an already-frozen key is
kept however few: that rule still keeps a genuine single retraction, and the basis still says it
cannot tell one from a cleanup. Reasons now date the withdrawals they count ("withdrawn upstream
on 2026-12-01") and count an earlier build's apart, because a quiet night inherits the reason word
for word and a cumulative "withdrawn 2" had stood beside a sentence naming one and no period. The
build log states the stored basis rather than this run's alone, so a night with nothing new still
logs the uncertainty the database carries. The entry-level line no longer says a key "is served no
more" on a night the upstream re-issued part of it.

**Revised (2026-12-07, fourth cross-check): the basis says what it can show.** Four cases where
the stored basis, the log and the evidence disagreed. A seed that was uncertain and recorded
nothing that could be why -- no withdrawal it kept, no vanished id, which is every seed built
before `Vanished` existed and recorded a vanishing only in its reason -- keeps its doubt when an id
it did record is re-issued: nothing shows that id was the doubt's only cause. An id recorded as
vanished with no withdrawal that the upstream later withdraws with a date moves to `Withdrawn` with
that date, on a frozen key and on a retired one, and the doubt it alone caused goes. An entry-level
freeze records the ids it dropped under D16 as `Vanished`, uncertain, as the whole-key basis does;
the log had said one was left out while the stored basis said none. A retirement's log counts and
names tonight's ids, and the ones earlier builds recorded apart, and a re-issued id that only ever
vanished is not said to have had a withdrawal. None of the three frozen keys in the public
databases of 2026-12-04 to 12-06 showed the upgrade case; the reproductions are synthetic.

**What this does not do.** A frozen record is never refreshed: the upstream stopped, so there
is nothing to refresh it from, and the disclosure is the honest substitute. A schema bump that
changes the advisory RECORD's JSON (not the index) would need a converter before the frozen
keys survive it; the test that reads a previous-schema seed pins the index case, and the
comment beside `SchemaVersion` names the other. Erosion on a live key is reported, not
reversed. A live key that gains no record on the same night it narrows one reads as flat, so
that narrowing is restored and the key marked frozen for a night; the next record it gains
makes it live again and the restored entry is not carried — accepted. The retirement-list
idea and the `force` dispatch input (deferred-decisions,
"Normal retirement and the publish guard") are superseded: the guard needs no exception when
the key never disappears.

**Revised 2026-11-23.** "Gained a record" was the test for "the upstream still serves this
key", and it failed on Debian:11 itself. On 2026-11-20 OSV rewrote its Debian export (16,920
records modified that day) and 202 DLA records published between April and August 2026 gained
a Debian:11 entry they had been missing. Each is a record the seed did not hold under the key,
so the key read as live, the entry-level rule stood down, and none of the 43,600 entries the
export has withheld since August was restored: `Debian:11: 46364 -> 2764 advisories`. The
promotion gate (D114) refused the candidate, correctly, and went on refusing it every night,
because the seed a candidate is compared with is the last published artifact and cannot move
while the publish fails. The limit accepted above ("the next record it gains makes it live
again") assumed a live key; applied to a key the upstream had abandoned it was not a one-night
cost but a lock.

A key that grew is now judged a second way before it is left alone: if this run holds fewer
than half the records the seed holds under it, it is a **remnant**. The upstream is not
serving the key, whatever it added tonight, and the seed's entries are restored exactly as on
a flat night; records new to the key keep this run's own entry. Debian:11 on 2026-11-20 is
2,764 of 46,364. A live key that narrows a record on a quiet night still heals the next
night, because it holds all of its seed's records, not a fraction. The count is taken from the
seed's records in one extra pass, paid only on a night a past-EOL key grew. The stderr line
names the reason (`this run holds N of the seed's M records under it`) in place of
`no record new to it this run`.

**Gives up.** A remnant key's genuine narrowing is restored, the same cost the flat rule
already carries. Half is a judgement, not a measurement: the one event measured is 6%, and a
key between a remnant and a live one has not been seen. A key that recovers past half is live
again and its restored entries are no longer carried, which is right only if the upstream
brought them back; the per-key count lines show it either way.

**Held by** a seventh row in the entry-level table (two of seven records, restored, with the
record that gained the key keeping its own entry) beside the existing row at exactly half,
which stays live and holds the comparison strict; five mutations.

**Revised (QA 2026-11-20).** "A provider whose fetch failed freezes nothing" did not hold for the
eight language archives. The OSV zero-record refusal named the distribution families only, so an
npm archive that came back empty, or with its ecosystem respelled, looked like a retired key and
was carried forward as frozen under a green build. Every fetched archive that yields no record
for its own ecosystem is now refused.

---

### D111 — A scan states what it covered, per key, whether or not it found anything

**Decision.** Every renderer discloses, for each ecosystem key the inventory touched, what the
database could do for it — not only on the findings it produced. The JSON document gains a
top-level `coverage[]`, one record per key the scanned inventory holds: `ecosystem`,
`packages` (how many of the inventory sit under it), `evaluated` (how many the matcher
judged), `state` — `live`, `frozen`, `not-in-database` or `no-comparer` — `provider` (the
`Meta.Providers` entry that declares the key), `dataAsOf` (that provider's `Provenance.DataAsOf`,
D12 — since D113's 2026-11-09 revision the key's own `Provenance.KeyAsOf[key]` where the
provider recorded one, the provider's `DataAsOf` otherwise; schema 17) and `frozenSince`
(`Provenance.Frozen[key]`, D110; omitted when the key is live). It also
gains `distro` — `id`, `versionId`, `ecosystem` and `recognized` — so an `/etc/os-release` assay
does not route (CentOS, D50) is named in the result instead of collapsing into the same
`cause=coverage` as a routed release the database happens to lack (Fedora 42). For image
targets it gains `inventoryScope` — `osPackages`, `bitnami`, `applicationPackages` — each
`read`, `none` or `not-read`, so the deliberate limit D70 recorded ("Application packages
inside container images", deferred-decisions) reaches the reader of the document instead of
only the reader of the docs. `summary.frozenKeys` counts the frozen states. The table keeps
one line for the covered keys and lists every other state, and prints the D110 footnote for a
frozen key whether or not a finding sits under it; SARIF carries `coverage` in the invocation
properties beside `eol` and, for each frozen key, a note-level `assay/frozen-data` result
declared in `driver.rules` plus the matching notification (D55's both-places rule, because
GitHub shows only results). `schemaVersion` 11 → 12: the new fields are always present. No
exit code changes: this decision discloses; D59's revision (a target-scoped `--db-max-age`
that also reads `Frozen`) is where a stale key becomes a failure, and only on request.

**Why.** The 2026-09-30 service review reproduced the hole: an image whose only key is frozen
and whose packages carry no finding scans as `findings 0`, `targetIncomplete 0`, exit 0, with
the table reading "No known vulnerabilities found" — indistinguishable from a clean scan on
current data, because D110's `frozenSince` is a property of a finding and a clean scan has
none to carry it. The same review found that the data's age reaches no renderer at all (only
`db status` and a failed `--db-max-age` say it), that an unrecognised distro is visible only
as the reason text `no version comparer for ecosystem ""` (which D36 forbids a policy to match
on), and that an image scan's silence about application packages is the one incompleteness
the output cannot express. All four are the same shape — a fact about the TARGET's coverage
with no field to live in — and D87 already set the precedent of a target-level object (`eol`)
for exactly that shape. The states reuse vocabulary the matcher already has:
`covered[key]` and `SkipCoverage` (D20), `version.For` (D9), `Provenance.Frozen` (D110).

**Where it is computed.** In `scancmd.Run`, from what it already holds when the renderers are
called — the inventory, the `Meta` it read for `--db-max-age`, and `res.Skipped` — threaded to
the three renderers the way `eolStatus` is. The Matcher is untouched: a `Result` field would
have been the natural home, but the Matcher is a core type and the facts here are the
target's, not the match's.

**What stays out.** A key that is alive but has not changed since its release went EOL
(Alpine 3.19: `Alpine:v3.19` moved by zero records between 08-30 and 09-27) cannot be told
from a live one at scan time — `Meta` records when a key was frozen, not when it last grew.
That is a build-side addition (`Provenance.LastGrew[key]`, which the nightly's own per-key
count pass can set) and its own small decision. The census of application manifests an image
scan saw but did not read is also out: naming them is half of the application-inventory
decision D70 defers, and `inventoryScope` states the limit without it. No gate: `--fail-on-eol`
exists for lifecycle, D59's revision will exist for data age, and a third flag for the same
question is what D18's divergence table warns against.

**Addendum (D160, 2026-11-09).** `applicationPackages` gained a fourth value, `partial`, and a
sibling `applicationScope[]` per ecosystem (`read` / `none` / `not-read`, with the roots a probe
reads), because the image path now reads two fixed locations and none of the three values was
true of the half. Schema 18, breaking for a consumer switching on the three.

---

### D112 — Every byte a scan reads from a target is bounded, and a scan can be told when to stop

**Decision.** Three bounds, all failing closed. (1) **Per file:** every file a scan reads out
of an image layer — the package databases `Files` resolves (`internal/source/walk.go`) and
everything `FilesUnder`, `FilesNamed` and `FilesMatching` collect (`internal/source/under.go`)
— and every SBOM a scan decodes (`internal/cataloger/cyclonedx`, `internal/cataloger/spdx`)
is read through a limit of **512 MiB** of decompressed bytes, the cap the jar cataloger has
used since D61 (`jar.go` `maxEntrySize`). A file past the limit is an error that names the
path and the limit, and the scan exits 2: the result cannot be trusted, which is the CLI
contract's word for it (D11). (2) **Per scan:** the bytes those reads return are summed across
every layer pass, and a scan that collects more than **2 GiB** stops with the same kind of
error. (3) **In time:** the layer walks take the scan's `context.Context` and check it between
tar entries, so a cancelled or expired context ends the walk at the next entry rather than at
the end of the layer; `assay scan` gains `--timeout <duration>` (none when unset, so the CLI
behaves as before), which derives the context `main` hands to `Run` from `context.Background`
today and turns expiry into exit 2 with a message naming the flag. Both size limits are
package-level variables, not constants, so a test can lower them and prove the bound without
a half-gigabyte fixture — the `carryNow` pattern.

**Why these numbers, and why exit 2 rather than skipping.** The largest legitimate reads are
rpm databases on big enterprise images (tens of megabytes, a Berkeley DB `Packages` file in the
low hundreds at the extreme), dpkg `status` on a full Ubuntu (a few megabytes), and an SBOM of
a large image (tens of megabytes); 512 MiB clears every one by an order of magnitude and is
already the number one cataloger lives with. 2 GiB per scan is four such files and far more
than any image this project has measured — the weekly differential's 23 targets stay inside a
fraction of it — while still ending a layer built to exhaust memory. An over-limit file is
not folded into `targetIncomplete` and reported as a partial scan, because for the only file
kinds this path reads a partial answer is worse than none: a truncated package database is
a smaller inventory presented as complete, and the D43 rule already refuses an image whose
package database could not be read rather than reporting it clean. Loud and early is the
contract (2 > 1 > 0); the fix for a legitimate over-limit file, should one ever appear, is to
raise the number with the measurement that justified it, the way the jar cap was set.

**Why now.** The 2026-09-30 service review read the four `io.ReadAll` sites and the two
decoders and found no bound of any kind between them (`walk.go:137`, `under.go:94`, `:200`,
`:308`, `cyclonedx.go:52`, `spdx.go:64`), no total across a scan, and a context that reached
the registry fetch (`remote.WithContext`, `image.go:131`) but never the decompression loop —
`image.go:86-91` had already written the gap down ("The plumbing is here; the policy is
not"). None of that is a documented decision: the CLI was designed for a developer's own
images, where a hostile layer is not a threat model. An externally supplied target makes it
one, and it is the one class of input-safety defect that belongs in this repository rather
than in a service wrapper: a wrapper can bound a process's memory and time, but only the
reader knows which file it was reading when it stopped. The jar caps (`jar.go:37`, `:45`) do
not help here — `jar.Parse` runs only for a `jar:` target, never inside an image.

**What stays out.** No bound on the number of layers or on the number of full layer passes a
scan makes (`Files` through up to 40 links, the 2026-10-22 audit's bound, then `status.d`, then Bitnami's two — four full
passes on a minimal Alpine image); those multiply time, which `--timeout` now bounds, not
memory, which the two size limits bound. `--timeout` reaches the registry fetch and the layer
walks and nothing else: an SBOM, directory, binary or jar target never consults the context,
so a deadline that expires after the walk has finished does not fail the scan — the flag
bounds the one phase an untrusted layer can stretch, and the usage text says so. No per-file limit on `dir:` targets: a directory the
operator points at is theirs, and D109 already reports what in it could not be read. No
configurable limits: a number that moves per deployment is a number nobody can reason about
in a bug report; the service wrapper that needs a smaller envelope sets it on the process.
Registry-side controls — which hosts a target may name, DNS resolution to private ranges, the
first request of a chain — stay with the deployment: the library already refuses redirects to
private IP literals, and the rest needs a notion of "internal" only a deployment has
(deferred-decisions, "Safe handling of externally supplied targets").

**Revised 2026-10-07 — a jar archive is bounded before its central directory is read.** The
jar cataloger's own caps (D61) bound what it reads *out of* an archive — each entry's
decompressed bytes, the nesting depth — but nothing bounded the archive itself:
`zip.OpenReader` reads the whole central directory into memory first, one header per entry,
and a crafted archive can carry millions of entries in a few hundred megabytes, so the
memory `jar.Parse` committed was proportional to a file size no limit had looked at. The same
open runs in the classifier's content sniff for a file whose name does not say `.jar`. Both
now check the archive's size on disk against `MaxFileBytes` before opening it, and a file
past the limit is the same `FileLimitError` any other over-limit file produces — for a `jar:`
target that is exit 2 naming the file and the number; for a jar met inside a `dir:` scan it is
the counted skip D109 reports, because a directory the operator points at is still theirs.
The entry cap the cataloger has carried since D61 now reads the same variable instead of a
constant of equal value, so there is one number, not two that happen to agree. The
`dir:` exemption above stands for everything but archives: a plain file in a directory is
read by a cataloger that knows its format; an archive is opened by a library that trusts its
index.

**Revised (QA 2026-11-02).** Two reads were bounded less than the text above says. (1) **A jar
is bounded per entry, per depth, and per archive in total.** The entry cap and the depth cap
bounded each read; nothing bounded their sum, and a 784 KB jar of twelve deflated 64 MiB
entries — each under the cap — inflated 768 MiB in 293 ms, the same shape reaching hundreds
of GiB at the archive cap. One `jar.Parse` now spends a budget of `MaxScanBytes` (2 GiB, the
per-scan figure, read as the same variable rather than a third number) across every entry and
every nested archive, charged with what each read actually inflated, refused entries included;
the read of an entry is bounded by the smaller of the entry cap and what the budget has left,
so a parse with a kilobyte left never inflates half a gigabyte to learn it is over. Running out
is `ArchiveLimitError`, naming the archive, the budget and the entry it ran out at, and the
parse returns nothing else: for a `jar:` target that is exit 2, and for a jar in a `dir:` scan
the counted, failed skip an oversized archive already is (D109's `unread[]`,
`--fail-on-incomplete=target`), never a partial inventory presented as the archive's.
`--timeout` still does not reach `jar.Parse` — "What stays out" stands — because the budget
bounds the work directly. (2) **The image config is bounded by its declared size before it is
fetched.** The library reads a config blob whole and bounds the read only by the size the
manifest declares, which on the registry path is the registry's word: a manifest declaring a
256 MiB config streamed 256 MiB and allocated 573 MiB before the digest mismatch was noticed.
The manifest is already in memory when the config is first wanted, so every config read —
`checkSingle`, `collectCandidates` and `configDiffIDs` — refuses a declared `Config.Size` above
`MaxConfigBytes` (16 MiB, a constant beside the two variables: a real config is kilobytes, and
a test declares a size past it in a forged manifest rather than lowering it) with
`ConfigLimitError`, and never asks for the blob.

**Revised 2026-11-18 (review of v0.18.4 and v0.18.5).** Local image metadata is bounded
before it is parsed, where the entry above bounded files, layers and the registry path's
config only.

- A local OCI layout's `index.json`, each image manifest and each nested index is read under
  100 MiB (`maxArchiveManifestBytes`), and a manifest or nested index is also held to the size
  its descriptor declares: the read stops one byte past it, and a longer blob, a negative size
  and a digest mismatch are refused. A descriptor that omits its size declares 0 and is
  refused. The image spec requires the field, and it is what bounds the read.
- A Docker archive's `manifest.json` is bounded at 100 MiB and its image config at 16 MiB
  (`MaxConfigBytes`), from the tar header, before the body is read. The checked bytes are kept
  and reused, so a later open of the archive cannot swap them.
- An image index is walked to at most 4 levels and 4,096 descriptors (`maxIndexDepth`,
  `maxIndexDescriptors`). Archive metadata links are followed for at most 40 hops.
- `index.json` may be a symbolic link to a regular file; the bound and the regular-file
  requirement apply to the target. v0.18.5 refused the link while still following links for
  blobs, and v0.18.6 restored it.

100 MiB is the registry library's own manifest limit, so a layout or an archive is held to
what a registry pull of the same image already was.

**Revised (2026-12-23), the deadline inside an entry, names no Linux path has, and two more
bounds.** Four things a crafted layer or database could still cost.

- The deadline was asked only between tar entries. An entry that declares 2^62 bytes, as a Go
  binary's data segment, a Java archive's entry or a runtime's version text, was read or
  skipped without the context being asked: `--timeout 2s` returned after 26 s on a 1 TiB entry
  and not at all on a larger one. Every layer pass reads through `readLayer`, which now wraps
  the layer and each entry in a reader that asks the context at least once per MiB
  (`ctxReadBytes`). The same inputs return in 2.0 to 2.4 s from a docker-archive, an OCI
  layout and a registry. No size limit was added. An archive already held in memory is still
  parsed to the end of its budget, as the revision of 2026-11-02 says: a nested jar that
  inflates to the 2 GiB budget ended at 27.9 s under a 500 ms deadline, bounded and not
  interrupted.
- Long names. Resolving a path costs time that grows with the square of its length, and a
  link's target or an entry's name can be megabytes. A link target longer than 4,095 bytes,
  the longest Linux follows, is not followed: the wanted path is listed in `unread[]` (`a link
  whose target is N bytes long, past the 4095 Linux allows, so it was not followed`), as a
  chain past 40 links is. An entry whose cleaned name is longer than 4,096 bytes is handed to
  no reader; such entries are counted per layer and reported once, as the unread path
  `(entries with very long names)`. A target of 80,016 bytes had cost 13.7 s and a name of
  160,000 bytes 38.2 s; neither is measurable now.
- File lists. The paths an rpm or apk database's file lists spell (D162) were built without a
  bound. `rpmdb.MaxFileListBytes` and `apkdb.MaxFileListBytes`, 512 MiB each, bound the sum
  over one database, checked before the paths are built. Past it the database does not read
  (`its packages' file lists spell more than N bytes of paths, the most this reader builds
  from one database`): exit 2, or an `unread[]` entry where a second database holds the
  inventory.
- Shared overflow pages. BerkeleyDB and SQLite records may point at one chain of overflow
  pages, so 100 records of a 200 KB database each decoded the same 197,000 bytes, 20.7 MB in
  all and growing with their number. The records of one database may now hold at most as many
  bytes as its file, and past that the file is refused. The BerkeleyDB reader also no longer
  allocates the length an item claims before following its chain: 18 to 37 MB for 90 to 180
  such items in a 209 KB file, now 25 to 53 KB.

Gives up: a chain of links each under the limit can still build a long path, and without
`--timeout` its resolution takes minutes (deferred-decisions, Known hazards).

---

### D113 — Data age is judged for the keys a scan uses, a frozen key is as old as its freeze, and ratings get their own gate

**Decision.** `--db-max-age` (D59) is revised in two ways and joined by a second flag; the
provider that sets the published artifact's floor is corrected underneath them. (1) **Scope:**
the age is the oldest `DataAsOf` among the providers that declare an ecosystem key the
scanned inventory holds — D59's stalest-wins rule applied inside that set rather than across
every provider in the database. A key no provider declares is not measured (D20 already
reports it). (2) **Frozen:** a key `Provenance.Frozen` names is as old as its freeze, so inside
that set a frozen key contributes `min(DataAsOf, frozenSince)`, and the refusal names the key
and the freeze date. (3) **Ratings:** a new `--db-max-rating-age <duration>` exits 2 when the
oldest `DataAsOf` among the rating sources (NVD, EPSS, KEV — the fold `db push` already
performs for the artifact's `data-as-of` annotation) is older than the duration; off by
default, and `--db-max-age` keeps D59's advisory-only meaning unchanged. A database with no
rating source at all is refused under that flag too: its rating age is not fresh, it is
absent, and nothing else in the scan would name the cause (D17's rule for silence). (4) **Amazon:** the
provider's `DataAsOf` is the oldest among its *active* repositories; an extras topic whose
updateinfo has published nothing for more than two years is *closed* and does not set the
floor, while the core repository is never closed — if core stops, the floor falls, which is
the failure D59 exists to catch. `db status` lists the closed topics. Neither flag gains a
default (D59's reasoning stands), and the documentation for CI and service callers says to
pass both.

**Why.** The 2026-09-30 service review measured all three gaps against the published
artifact. The global scope made the flag unusable: the artifact's floor is Amazon's
2023-09-25 — one extras topic, `selinux-ng`, with a single lifetime advisory — so an Alpine
scan with `--db-max-age 24h` exited 2 for a feed it never consulted. The Frozen blindness
contradicted the store's own invariant ("a frozen key must not read as fresher than its
data", D110): a key frozen a hundred days passed a 24-hour gate because the provider's
`DataAsOf` was that morning's. And a service that promises "severity and exploitability no
older than N" had no flag to enforce it, because D59 kept ratings out of `--db-max-age` for
a reason that still holds — stale prose must not fail a build — which is why the answer is a
second flag with its own scope rather than a wider first one.

**Why the Amazon rule is not the hole D59 warned about.** D59's fear is a provider whose
feed died vouched for by the others; here the provider is alive — its core repository was
current within a day on every artifact measured — and the number is set by an add-on channel
that finished, not failed. The 2026-08-27 investigation listed the six topics by name and
found no advisory from any of them since the same date; a channel with one advisory in its
lifetime is not a channel that will publish tomorrow. Two years is the line because the
longest gap any *active* Amazon repository showed in that investigation was days, and
because a rule that closes a channel after a year would have to reopen it on the first
late advisory — at two years, reopening is the surprise, and a reopened topic simply counts
again. Core is exempt by construction so the rule cannot be used to hide the one failure
that matters.

**Why a frozen key counts against the gate rather than beside it.** D110 and D111 disclose
a frozen key and leave the exit code alone, because the default posture is to show the
reader the age and let them judge. `--db-max-age` is the reader having judged: an operator
who asked for data no older than a day has said what they think of a key frozen in August,
and a scan of Debian 11 under that flag should exit 2 naming `Debian:11` and
`2026-08-19` — which D111's `coverage[]` also prints — rather than pass on the provider's
fresh-looking date. The operator who wants EOS images through a freshness gate sets the gate
to the age they accept; a third flag for the same question is what D18's divergence table
warns against, and D111 already declined one.

**What stays out.** A per-key `DataAsOf` in the store (the Amazon core/extras split would
still land on one key, so it would not have fixed the floor; it waits for a provider whose
keys genuinely age at different rates). A recommended duration in the artifact's
annotations. Enrichment age (D3's display copy, as D59 said).

**Revised (2026-11-09).** The per-key `DataAsOf` that stayed out is in, as
`Provenance.KeyAsOf`, because the provider it waited for turned out to exist twice over. The
amazon provider declares `Amazon Linux:2` and `Amazon Linux:2023` with one `DataAsOf`, and on
the 2026-11-09 artifact that date is 2025-03-06 — one open AL2 extras topic, `ansible2`,
twenty months quiet and so not yet closed by the two-year rule above (it will be after
2027-03, when the next-quietest topic takes the floor; AL2's core, which never closes, was
current within days) — so every AL2023 image scan under `--db-max-age=168h` was refused for a
date that was not its data's, with the remedy "run `assay db update`", which could not help.
And osv's `DataAsOf` is the minimum across its nineteen archives: D110's `freezeSince` read it
as `Debian:11`'s freeze date and recorded 2026-08-19, the CleanStart archive's stale
`Last-Modified`, while Debian's own archive was at most eleven days fresher (the seed was built
2026-08-30 and recorded no per-key date, so the exact gap is not recoverable). Now osv dates each key by
the archive that declared it (one archive per key, by `familyMatches`), amazon each release by
the stalest of its own active repositories (a closed topic dates neither; a release one of
whose repositories carried no date is left out, the same "unknown, not min(known)" rule
`DataAsOf` follows), and three readers take the key's date where one was recorded and the
provider's otherwise: the scan's fold here, D110's `freezeSince`, and D111's
`coverage[].dataAsOf`. Carry-forward writes the freeze into `KeyAsOf` for a whole-key frozen
key as well, because the provider did not fetch it this run and a reader would otherwise date
it by the provider's stalest live archive. `DataAsOf` itself is unchanged — still the
provider's minimum, so the artifact's `data-as-of` annotation and the publish guard read as
before. An existing freeze is carried unchanged (D12), so `Debian:11` keeps 2026-08-19 — up to
eleven days older than Debian's archive was, a date that errs old — and the next key to freeze
is dated by its own archive. The store field is additive Meta JSON (Frozen's precedent): a
database built before it reads as before until the next build. The report's `schemaVersion`
is 17 (additive, no new field — the Schema 16 shape): `coverage[].dataAsOf` keeps its type
but no longer always equals `db status`'s provider date, which docs/compatibility.md's rule
counts as a change. Open, measured but not decided: AL2023's `kernel-livepatch` repository
is core (never closed) and publishes only when a kernel CVE warrants a livepatch — 2026-09-30
when measured on 2026-11-09 — so it dates the release and a 168h gate still refuses AL2023
on a livepatch-quiet week; whether an event-driven core channel should date its release is a
decision this revision does not take.

**Revised (QA 2026-11-20).** Azure Linux was left out of `KeyAsOf`. Its two files feed two keys,
and CBL-Mariner 2.0's stopped being regenerated on 2026-05-06 while Azure Linux 3's is daily, so
`--db-max-age` refused Azure Linux 3 scans for CBL-Mariner's date. Each key now carries its own
file's date.

**Revised (2026-11-23).** The age flags, `--timeout` and `--config` are accepted once. D113 had pinned
"last one wins" for the rating age; a later, looser value silently replacing a gate is what
`--fail-on` refuses.

---

### D114 — A candidate database holds the differential's regression floors before it is published

**Decision.** The nightly publish gains a gate between `db build` and `db push`: the
candidate database the build just wrote is scanned through `cmd/scandiff` against the same
25 targets and the same committed floors the weekly differential uses (D93, D105), and
a breach of a **regression** floor — `minAgree`, `minFindings`, `minComponents`,
`maxNotEvaluated`, a trivy minimum, or an `ERROR` verdict — fails the job before anything is
pushed. The **ceilings** (`maxFindings`, trivy's `maxFindings`) are not consulted by the gate:
`scandiff` gains a `-regressions-only` mode for it, because a ceiling measures upstream growth,
which the weekly review re-bands by hand and which must never stop a nightly from shipping
new advisories. The scanner setup the two workflows share (pinned grype and trivy, their
database caches) moves into one composite action so a version bump happens in one place. The
differential's target list gains its first end-of-support releases — `debian:11` and
`amazonlinux:2`, digest-pinned — seeded the way D93 seeds every target: one measured run,
floors at 85% of the measurement, ceilings at twice it.

**Why.** Until now a defective candidate reached the public tag the moment `db push` accepted
it, and the first thing that could notice was the weekly differential — up to six days later,
after six nightlies had each seeded from the bad artifact. The publish guard (#135) catches a
database that *shrank*; it cannot catch one whose counts held while its matches moved, which
is the D90 shape (`agree` collapsing toward the other tool while findings stayed flat) and the
reason `minAgree` exists. The 2026-09-30 service review listed the missing gate as the one
operational gap with no recorded deferral at all. It is cheap: the weekly run takes nine to
twelve minutes against a thirty-minute build and a 120-minute timeout, and it needs no new
code in `scandiff` beyond the mode — `store.DefaultPath` reads `ASSAY_DB_DIR`, `scandiff`
spawns `assay` with its own environment, so pointing the gate at the candidate is one
variable.

**Why regressions only.** A ceiling breach is the nightly saying "upstream published more
than the floor file expected" — the wolfi and photon5 cases of 2026-09-28 — and every one of
them so far has been benign growth that a human confirmed and re-banded on Monday. Letting it
block the publish would turn a review signal into an outage: the database would stop updating
until someone edited a JSON file, which is the retirement-shaped failure D110 was built to
avoid. The weekly job keeps judging ceilings; the gate judges what a bad candidate would
break.

**Why EOS targets now.** None of the 23 targets was a release past its upstream's support,
so a loss like `Debian:11`'s (46,365 → 2,562, D110) had no floor to trip — the differential
would have stayed green through it, and did. `debian:11` and `amazonlinux:2` are the two the
review named first: the one that already lost its data and was recovered, and the one whose
upstream is past EOS yet still publishing. Their floors are seeded from a measured run, not
estimated; a measured run is also what tells whether grype's own Debian 11 data degraded the
same way, which would make `minAgree` on that target a weak floor and `minFindings` the one
that matters.

**What stays out.** No automatic re-band on a ceiling breach, and no automatic retry of a
*verdict* — a breach is final. The gate's failure is loud (the job fails, the capture is
uploaded like the weekly's), and the remedy is a human reading the breach line.

**Revised 2026-10-06 — one retry for an assay scan that exits 2.** The third gated nightly
(2026-10-05, run 37318964276) was refused by the gate on no defect at all: `mirror.gcr.io`
answered `BLOB_UNKNOWN` for one layer of `bitnami-legacy-pg`, assay exited 2 as D11 requires
of an untrustworthy result, scandiff recorded the target as `ERROR`, and the publish stopped
with a candidate that was fine. The same nightly saw the mirror refuse a trivy-db blob and
recover on its own. The artifact was a day stale for a transient. So `scandiff` in live mode
now re-runs an assay scan that exited 2 exactly once, after a short pause, and says so on
stderr (`retry: target=<name> assay scan exited 2, retrying once`); a second exit 2 is the
same `ERROR` as before. Only assay's exit 2 is retried: it is the one code that means "could
not finish", and a target scan is read-only and idempotent, so repeating it cannot change
what the gate measures — it can only let a result that was never produced be produced. A
launch failure (`could not run`), an unexpected exit code, and malformed JSON are not
transients and are not retried; grype's and trivy's hard failures are left as they were,
because the gate's question is about assay's candidate and the comparison tools have their
own caches — if a comparison-tool transient blocks a publish, that is the trigger to extend
the retry to them, not a reason to pre-empt it. The weekly run gains the same retry, since
it is the same code path. One retry rather than a budget, because the measured failure was
a single blob on a single pull: the second attempt is what shows whether it was a
transient, and a third would only mean the first two were not. No gate on `db-backfill.yml`: a backfill is an
operator action with its own eyes on it. No second publish tag (`candidate`/`staging`): the
gate makes the candidate pass before the one tag moves, which is the same guarantee with one
fewer moving part.

---

### D115 — A provider declares an upstream key rename, and the carry-forward and the publish guard both honour the declaration

**Decision.** A provider may declare that an ecosystem key it used to emit has been
*renamed* upstream: `Provenance.Renamed` maps the old key to the new one, filled from a
static table inside the provider (the OSV provider's first entry is `Echo:PyPi` →
`Echo:PyPI`), never from a flag. The declaration has effect in exactly two places. (1) The
seeded build's carry-forward (D110): a key the provider declared in the seed and emits
nothing for this run — the whole-key condition, the one that would otherwise freeze it — is
*not* carried when the provider declares it renamed and the new key is live under the same
provider this run; the per-key count line says so, with the seed's record count and how many
of those records also sit under the new key. (2) The publish guard (#135): a key the
published artifact covers and the candidate lacks is accepted — not refused as a narrowing —
only when the candidate's coverage annotation declares it renamed, the new key is present in
the candidate, and the new key's record count is at least the old key's. Every other missing
key is refused exactly as before. `db status` prints a `renamed:` line; the key leaves the
`frozen:` line on the first build that applies the declaration. The artifact's
`advisory-coverage` annotation gains the `renamed` map (additive; no schema bump on either
side).

**Why.** OSV renamed Echo's language-qualified key from `Echo:PyPi` to `Echo:PyPI` in
August; the provider stopped emitting the old spelling and D110, seeing a declared key with
nothing emitted, carried it forward as frozen since 2026-08-19 — the mechanism working as
designed on a case it was not designed for. The result is a key that `db status` reports as a
stopped feed when it is a spelling, 467 records that are dead weight (both spellings are
unreachable from a scan: a Python package catalogs as `PyPI`, never as `Echo:PyPi`), and a
guard that would refuse any build without it. Measured on the 2026-10-04 artifact: of the
467 records under the old key, 445 also sit under the new key by the same ID; of the 22 that
do not, 21 are records the upstream either no longer emits at all (gitpython, last modified
before the freeze) or re-homed under the bare `Echo` key with the deb package name
(`Echo/python-aiohttp`, the key an Echo image scan actually reaches), and 1 is covered
elsewhere in its own record. Nothing a scan can reach is lost by retiring the old key.

**Why a declaration and not a merge, a force, or a drop list.** Merging the old key's
entries into the new one (the first shape considered) would re-add entries the upstream
withdrew or moved, against D16's spirit — the measurement above is what ruled it out. A
one-time `db push --force` would solve this instance and record nothing; the next rename
would be manual again, and #135 exists so that force is never the routine. A provider-side
drop list alone would stop the carry but still trip the guard, because the guard reads the
artifact's annotations, not the provider's code. The declaration is one fact written once
in the place that knows it (the provider), read by both mechanisms that need it, and
auditable in the published annotation.

**Why the guard's condition is narrow.** The guard accepts the missing key only when the
candidate names its replacement and the replacement holds at least as many records: a
rename that lost records would be refused like any other narrowing, and a declaration
pointing at a key the candidate does not hold is a narrowing with a label. The condition
the carry-forward applies — old key declared in the seed, nothing emitted for it, new key
live — is the same "upstream stopped serving the old spelling" fact the guard is checking
from the other side.

**What stays out.** Pure retirement — dropping a key with no successor — is not opened by
this decision. D110's position stands: a database that must scan images of unknown age
keeps every release it ever covered, and `Ubuntu:23.10`'s 28 records are not a cost worth
a mechanism that could also drop `Debian:11`'s 46,364. A rename declares a successor; a
retirement would not, and that is the line.

---

### D116 — One database writer at a time: a lock beside the database, held by the operating system, refused rather than waited for

**Decision.** Every command that writes the database — `db build` (`dbcmd.Update`) and
`db update` (`dbcmd.Pull`) — takes an exclusive lock on `<dbPath>.lock` before it touches
`<dbPath>.tmp`, and holds it until the rename over the live database has happened or
failed. The lock is the operating system's own file lock (`flock` on Unix,
`LockFileEx` on Windows through `golang.org/x/sys`, already a direct dependency since
D107), so a writer that crashes releases it without cleanup and no stale lock can ever
outlive its process. A second writer that cannot take the lock does not wait: it exits 2
at once, naming the lock file and saying another writer holds it. Readers are untouched —
a scan opens the database read-only and never looks at the lock. `PullSeed` is untouched
too: it already writes into a private temporary directory. The temp name stays
`<dbPath>.tmp`; under the lock nothing else can be writing it, and a `.tmp` a crashed
writer left behind is removed by the next one exactly as today.

**Why.** Two writers pointed at one `ASSAY_DB_DIR` used the same temporary filename with no
lock between them (deferred-decisions, "Concurrent `db build` and `db update` writers
share `<dbPath>.tmp`"), and every traced outcome was quiet: whichever process renamed last
won, and the loser printed its own success line; on Linux the second writer's `os.Remove`
could unlink a file the first was still filling; on Windows that remove fails silently and
the second writer's `bolt.Open` then waits on the first's lock with no timeout — forever.
Scans stayed fail-closed throughout (`ErrIncomplete` refuses a database with no metadata
record), so no wrong result was ever read; what was at risk was a thirty-minute build
discarded without a word, or a process that never returns. A lock the OS holds closes all
three paths with one mechanism: a writer that cannot take it never reaches the temp file,
and a writer that dies leaves nothing for the next one to interpret.

**Why refuse rather than wait.** A build runs for half an hour or more. A second process
that quietly queued behind it would look hung for exactly as long as the first takes, and
the operator who started it would have no way to tell that from the Windows deadlock this
decision removes. A refusal that names the lock file and the holder is something a person
or a CI step can act on in a second; if a use ever needs queuing, a `--wait` flag is a
later, smaller decision than a default that blocks.

**Why not a lock file created `O_EXCL`.** It is pure standard library, and it leaves a
lock behind whenever its holder crashes. Every remedy for that — a pid written inside and
checked for liveness, an age after which the lock is presumed dead — is a second rule
whose failure mode is the first problem back: two writers racing because one of them
decided the other's lock was stale. The OS lock has no such rule because it has no such
state. Why not a unique temp name per process: under the lock there is no second writer
to collide with, and the one case a unique name helps — a crashed writer's leftover —
is already handled by the remove at the start of every run.

**What stays out.** No lock for readers (a scan's read-only open needs none and must never
wait on a build). No cross-machine lock: a shared filesystem between two machines is a
deployment the project has never run, and file locks on network filesystems are their own
problem; the lock documents its scope as one machine. No `--wait`.

---

### D117 — The differential bounds what grype finds inside an image's application packages, per package type

**Decision.** A target in `.github/scanner-diff-targets.json` gains an optional
`maxGrypeOnlyApp` map, keyed by grype's `artifact.type`, and `cmd/scandiff` judges it:
for every artifact type an image scan does not inventory — every type but the OS package
types `apk`, `deb`, `rpm`, `alpm` and `bitnami`, whose markers assay reads (D99) — the
number of grype-only tuples matched under that type must not exceed the map's value, and a
type the map does not name has a ceiling of **zero**. A tuple grype matched under more than
one type counts once under each application type it carries. The breach line names the
type — `floor=maxGrypeOnlyApp.npm`. It is a ceiling in D114's sense: the weekly
differential judges it, and the nightly gate's `-regressions-only` mode prints it as an
`info:` line. The loader refuses a map that names one of those inventoried types (a ceiling the judge would
never consult), a negative value or an empty key. The seeds are twice the 2026-10-12
weekly measurement, the precedent every `maxFindings` re-band has followed: `ubi8n18`
`npm` 41 → 82, `bci156` `go-module` 46 → 92, `cleanstart-postgres` `go-module` 1 → 2.
Every other target carries no map, so any application-type grype-only tuple on it trips.

**Why.** An image scan inventories OS packages and Bitnami markers, not the language
packages installed inside the image (D70), and since D111 says so in JSON; but the
differential could not see the gap at all. `judge` floored components, agreement, the
findings range and not-evaluated, and nothing about tuples only grype reported — so on the
2026-09-27 weekly run `ubi8n18`'s 22 npm tuples (a Critical in `tar` among them) and
`bci156`'s 33 Go-standard-library tuples were judged `ok`. Deferred-decisions' D70 entry
named this ceiling as one of its revisit triggers, because the third trigger — a user
reporting a missed application CVE — is D26's mistake, a trigger that waits for a report.
Measured on the 2026-10-12 capture, the split is clean: application-type grype-only tuples
exist on exactly the three targets above (`npm` 41; `go-module` 46 and 1), and the other 22
targets' grype-only tuples are all OS types.

**Why per type, and why zero for an unnamed type.** One application-wide number would let
a new kind of in-image inventory hide inside an old one's headroom: an image that starts
shipping a Python tree next to its npm tree would be absorbed by the npm allowance. A ceiling
of zero for a type nobody measured is what makes the trigger fire on the case D70 is
actually waiting for — application packages appearing where none were — while the seeded
types only trip on growth past twice today's count.

**Why only application types.** Grype-only tuples on a type assay inventories are a
data-source divergence,
not an inventory one, and they are large and already classified: Rocky's 631 and Alma's
592 are Red Hat data grype substitutes for the rebuild, Oracle's are FIPS lineages assay
refuses on purpose (D79). A ceiling on them would re-band every week and say nothing the
audit has not. `bitnami` sits on the same side: grype emits it as an artifact type for
the SPDX markers Bitnami images carry, which assay reads into its dual inventory (D99), so a
grype-only `bitnami` tuple is a data divergence, not the gap D70 waits for (all 96 of
`bitnami-legacy-pg`'s were agreed on 2026-10-12). The judge refuses an OS key rather than accepting it silently, because a
ceiling that is written down and never consulted reads as a guard.

**Why a ceiling, not a regression floor.** The number grows when grype's database learns a
new advisory for a package assay does not inventory — upstream growth, exactly what D114
keeps from blocking a nightly. It cannot be moved by the candidate database the gate is
judging, because assay never reaches these packages to match them.

**What stays out.** No ceiling on assay-only tuples (that is `maxFindings`), no ceiling on
OS-type grype-only tuples, and no change to the summary table's columns. When the
ceiling trips, D70's entry is revisited; the ceiling itself decides nothing about how the
gap is closed.

**Addendum (D160, 2026-11-09).** `npm` and `go-module` are inventoried types now — the image
probes read the global npm tree and the Go binaries in the bin directories — so a grype-only
tuple of either is a divergence the floors judge, a ceiling on either is refused, and the
three seeds (ubi8n18 npm 82, bci156 go-module 92, cleanstart-postgres go-module 2) are
removed. `python` and `java-archive` stay on the judged side.

---

### D118 — A scan reads registry credentials: the environment first, then the docker and podman logins, never the value in any output

**Decision.** When the scan target is a registry reference, `assay scan` resolves
credentials for the target's registry through one chain, first answer wins:

1. `ASSAY_REGISTRY_AUTH_USERNAME` + `ASSAY_REGISTRY_AUTH_PASSWORD`, or
   `ASSAY_REGISTRY_AUTH_TOKEN` (a bearer token), optionally scoped by
   `ASSAY_REGISTRY_AUTH_AUTHORITY`. The names are grype's (`GRYPE_REGISTRY_AUTH_*`, D18)
   with assay's prefix. Without an authority the credential is bound to **the target's own
   registry**, not to every host the process might reach; with one, the two are compared
   after both go through `name.NewRegistry`, so `docker.io` and `index.docker.io` are one
   host. A half-set credential — a username without a password, a password without a
   username, or a token together with either — is exit 2 naming the variables, never a
   silent fall back to anonymous: a misconfiguration that degrades to anonymous fails later
   as a 401 that points at the registry rather than at the variable.
2. The docker login: `go-containerregistry`'s `authn.DefaultKeychain` —
   `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`, including `credHelpers` and
   `credsStore`, which run the named `docker-credential-*` executable from `PATH`.
3. The podman login: `$REGISTRY_AUTH_FILE`, else `$XDG_RUNTIME_DIR/containers/auth.json`,
   read by assay itself (its `auths` map; the file is docker's format).

A 401 or 403 from the registry is still exit 2, worded for the person who has to fix it:
it names the registry, says whether credentials were offered and from which of the three
sources, and names `docker login` and the variables. When credentials were used, one stderr
line says which source supplied them for which registry. No credential value — username,
password, token or the encoded `auth` field — appears on stdout, stderr or in any report.
`db update` and `db push` keep their existing `DefaultKeychain` resolution unchanged.

**Why.** The scan path passed no authenticator at all, so a private image could not be
scanned even after `docker login` — while `db update` and `db push`, in the same binary,
already resolved the docker login. The workaround was `docker save` and a `docker-archive:`
scan, which needs a docker daemon the scanning host may not have. D19 took
go-containerregistry partly because credential resolution came with it; the scan path was
simply never connected to it.

**Why this order, measured.** On 2026-10-13, against a throwaway `registry:2` with htpasswd
auth and a real `docker login` into an isolated `DOCKER_CONFIG`, every source resolved and
three behaviours of `DefaultKeychain` set the design:

- **A stale docker login shadows anything after it.** With the environment second, a
  config carrying an old password for the same host failed 401 while the right password
  sat in the environment; with the environment first it succeeded. The environment is the
  credential a job states for itself, so it goes first.
- **`DefaultKeychain` reads podman's file only when no docker config exists at all.** A
  `~/.docker/config.json` for any other registry was enough for `REGISTRY_AUTH_FILE` to be
  ignored (401). A CI host with both tools is the ordinary case, so assay reads podman's file
  itself as the third source rather than relying on the library's fallback.
- **A per-job `DOCKER_CONFIG` does not fall back to the home directory.** With root's own
  `~/.docker/config.json` holding a valid login and `DOCKER_CONFIG` pointed at an empty
  directory, the pull was 401. That is the isolation a multi-tenant service needs, and it
  is the library's behaviour, not something assay adds.

A wrong password produced `UNAUTHORIZED: authentication required` with no trace of the
password in the error text; the test asserts that rather than trusting it.

**What a credential can reach.** A registry that answers with a bearer challenge names a
token realm, and the credential is sent there — docker does the same, and that is how the
protocol works. go-containerregistry v0.21.7 refuses a realm that is a private or link-local
IP literal unless it is the registry's own host, but not a DNS name, so the binding to the
target's registry in (1) narrows which registry's credential is offered, not which hosts can
receive it. A credential helper is an executable named by the config file; reading the
config is consent to run it, the same consent `docker pull` assumes.

**What stays with the deployment.** Deferred-decisions' service-hardening entry keeps
"per-customer credentials" outside the repository, and this decision does not move it: a
service that scans for several customers on one host must give each job its own
`DOCKER_CONFIG`, `REGISTRY_AUTH_FILE`/`XDG_RUNTIME_DIR` and `ASSAY_REGISTRY_AUTH_*`, or
one customer's login answers for another's image. What assay adds is that the isolation is
now testable — the source line on stderr says which login was used.

**What stays out.** Plain-HTTP and TLS-verification overrides (grype's
`GRYPE_REGISTRY_INSECURE_*`), client certificates, a multi-entry credential list, and cloud
SDK keychains (ECR, GCR, ACR): a credential helper already reaches each cloud, and an SDK
would be a sixth direct dependency for what a helper does. The air-gapped path is
untouched — an SBOM, `docker-archive:` or `oci-dir:` scan never consults the chain. No
schema change.

---

### D119 — `--platform` chooses an image's platform the way the container runtime would, and the scan records what it chose

**Decision.** `assay scan` gains `--platform os/arch[/variant]` (grype's name, D18), and
every image path — a registry reference, `oci-dir:` and `docker-archive:` — resolves the
platform through one selector:

- **Normalisation, containerd's.** `x86_64`/`x86-64` are `amd64` and `amd64/v1` is `amd64`;
  `aarch64` is `arm64`, and `arm64/v8` is `arm64` with no variant; `armhf` is `arm/v7`,
  `armel` is `arm/v6`, and `arm` with no variant is `arm/v7`; `i386` is `386`. Both the request
  and every candidate are normalised before they are compared. An OS version on a candidate
  (`linux/arm64:cbl-mariner-2.0`) is not compared; a request carrying one, or anything past a
  variant, is refused.
- **Exact first, then the runtime's compatibility order.** If no candidate matches exactly,
  a 32-bit arm request falls back down its ladder — `v8` → `v7` → `v6` → `v5`, starting at
  the requested variant — and an `amd64/vN` request falls back towards `amd64`, because that
  is the image a host of that kind would actually run. Nothing else falls back.
- **The whole index, nested included.** An index whose children are indexes is walked
  (depth 4, as `oci-dir:` already did), on the registry path too. Attestation entries
  (`unknown/unknown`) are skipped; a descriptor with no platform is judged by its image's
  config.
- **A miss is exit 2** naming what the index offers, as today.
- **A single image** (a registry manifest that is not an index, a `docker-archive:` tarball, a
  one-image layout) is compared by its config. If it does not match and `--platform` was
  given, the scan is exit 2: the caller asked for a platform this image is not. If it does
  not match and the platform was the host default, the scan proceeds with a stderr warning
  naming both platforms and the flag: the image offers nothing else, so it is the image that
  would be deployed. A config with no OS or architecture is scanned with a warning that it
  could not be checked.
- **The default stays the host**: `linux/` plus the binary's `GOARCH`, normalised (so an
  arm build asks for `arm/v7`). One function supplies it to both the registry and the layout
  path; until now the layout path read `runtime.GOARCH` directly and the test seam did not
  reach it.
- **What was scanned is recorded.** One stderr line — `image <ref>: <platform>, manifest
  <digest>` with `, from index <digest>` when an index was resolved and `(compatible with
  <request>)` when the ladder chose it — and a top-level `image` object in the JSON report
  carrying `platform`, `requestedPlatform`, `match` (`exact`, `compatible`, `unchecked` or
  `mismatch`), `manifestDigest` and `indexDigest`. Schema 13. `--platform` on a target that
  is not an image (an SBOM, a directory, a binary) is exit 2 rather than ignored.

**Why.** Measured on 2026-10-13 against an in-memory index, against fixtures pushed to a
throwaway `registry:2` and pulled by docker 29, and across the indexes of 44 real images
(the 25 differential targets and 19 common ones), go-containerregistry's own
`remote.WithPlatform` is wrong in four ways that each scan a different image from the one
that runs, or refuse one that runs:

- `linux/arm` takes the **first** arm entry. On `alpine`, `node` and `registry` that is
  `v6`; on `nginx`, `python`, `postgres` and `busybox` it is `v5`. docker and grype take `v7`.
  An arm host scanning with today's default (`linux/arm`, no variant) scans a v5 or v6 image
  while a v7 one runs.
- `linux/arm64/v8` — what `docker` prints and what people copy — **misses** an index whose
  arm64 entry carries no variant, which is 10 of the 44 surveyed: `ubi8/nodejs-18`,
  `wolfi-base`, `alpaquita`, `liberica`, `hummingbird/nginx`, `bitnamilegacy/postgresql`,
  `chainguard/static`, `node-exporter`, `dotnet/runtime` and `cbl-mariner`. docker and
  grype both match it.
- An index nested in an index **fails from a registry** — remote.Image looks only at the top
  level — while `oci-dir:` already walked it. docker resolves it.
- A single-platform image is returned for **any** requested platform. docker warns even when
  the platform was explicit; grype refuses when it was explicit and says nothing by default.

docker also chose `arm/v6` for an `arm/v7` request on an index offering only `v6`. That is
the compatibility order this decision adopts, and it is the measured basis for the one
fallback the selector allows: a v7 CPU runs a v6 image, so that image is what a v7 host
would deploy.

**Why refuse on an explicit mismatch but warn on the default.** An explicit
`--platform linux/amd64` that resolves to an arm64-only image answers a question the caller
did not ask — grype refuses it too. Without the flag, an amd64 CI runner scanning an
arm64-only image is scanning the only image there is, and refusing would turn today's correct
answer into exit 2 for every such pipeline, which D11's contract does not allow without a
reason that strong. The warning and the recorded `match: mismatch` keep the fact visible.

**What stays out.** `--platform all` (scan every platform in one run, one result each)
waits for a request: it changes the report from one target to many. Windows images and an
OS-version request are refused rather than half-supported. Host variant detection
(`amd64/v3` from CPU flags, as docker does) is not done — the default asks for the base
variant, which every amd64 index carries.

**Revised 2026-11-18 (review of v0.18.4 and v0.18.5).** Two rules for a local layout's index
walk. A nested index is expanded once: an index digest reached again through another index is
not re-read. And descriptors that name one digest must agree on size and media type across every
index read during the walk, including entries that are not selected. A disagreement is
refused (exit 2) and the error names the digest and both declarations. The consequence is
that a layout listing one manifest once with a media type and once without is refused, where
v0.18.4 scanned it when the typed entry came first.

**Revised (2026-11-23), a tie in a layout.** A layout whose different top-level entries hold
different images for the chosen platform is refused, naming each entry; walk order had picked the
first. `oci-dir:<path>@<which>` names an entry by its ref name or the digest in `index.json`. A
path that exists as written keeps its `@`. Several images inside one index stay that index's own
order, and a registry index is unaffected.

---

### D120 — A scan records what produced its verdict: the deterministic part in the report, the run itself in a sidecar written on every exit

**Decision.** One provenance record, built once per scan from what the scan already holds,
is written in two places:

- **The JSON report gains a top-level `provenance` object (schema 14)** carrying only facts
  that are the same every time the same inputs are scanned:
  - `tool` — name, version, commit and build date (the ldflags values `assay version`
    already prints; a `dev` build says so rather than inventing one).
  - `database` — store schema, `builtAt`, the published artifact's reference and manifest
    digest when the database came from `db update` (absent for a local `db build`), the
    data-as-of of every rating source (NVD, EPSS, KEV) and of the EOL catalogue, and the
    frozen and renamed keys by name.
  - `target` — the argument as typed, its kind, and its content identity: the sha256 of a
    file target (SBOM, Go binary, jar); an SBOM's own `serialNumber` (CycloneDX) or
    `documentNamespace` (SPDX); for a directory, every manifest read, by root-relative path
    and sha256; for an image, the registry-credential source name (D118) next to the
    existing D119 `image` object.
  - `policy` — every input that can move the exit code: each `--fail-on*` gate,
    `--db-max-age`, `--db-max-rating-age`, `--timeout`, and `--platform` with whether it was
    given or defaulted.
  - `waivers` — the ignore file (path as given or `.assay.yaml`, whether it was
    auto-discovered, sha256, and per rule its expiry, whether it had expired and how many
    findings it matched) and each `--vex` document in order (path as given, sha256,
    document `@id`, statements read, applied, skipped and matching nothing).
- **`--provenance <path>` writes a sidecar** holding the same object plus the facts that
  differ per run: `startedAt` and `finishedAt` (UTC), the exit code, the error message of an
  exit 2, and the sha256 of the report bytes written to stdout. It is written on **every**
  exit path that follows argument parsing — an age-gate refusal, a missing VEX file, a
  timeout, a 401 — and failing to write it is itself exit 2, since the caller asked for a
  record and did not get one.
- **SARIF** carries the same object in `run.properties.provenance`, and
  `tool.driver.semanticVersion`; no timestamps, so it stays deterministic too. The table
  renderer is unchanged.
- **`db update` records what it pulled**: reference, manifest digest and pull time, so a
  scan can name the artifact a database came from; a database with no record reports none
  rather than guessing. Written as `<dbPath>.artifact.json` beside the database until D127
  moved the record into the database's own `Meta` (2026-10-21), after the sidecar's second
  rename proved to pair one pull's database with another's record.
- **Nothing that identifies the machine or its user**: no absolute path that was not typed,
  no database path, no hostname, no username, no working directory, no upstream error text
  (`Provenance.Error` can carry internal addresses), and no credential value (D118).

**Why, measured.** On 2026-10-13 twenty verdict-changing scenarios were run twice each
with the v0.8.0 and v0.9.0 binaries. The report answered "why did these two runs differ"
in almost none of them:

- `--fail-on critical` and `--fail-on low` produced **byte-identical JSON** with exit 0 and 1.
- An ignore rule past its expiry produced JSON **byte-identical to having no ignore file**,
  with exit 1 where the unexpired rule gave 0.
- Two VEX documents with the same file name, one suppressing and one not, left the second
  run byte-identical to a run with no `--vex` at all.
- An SBOM or a lockfile changed in place produced different findings and nothing that
  identified the input.
- Neither binary's JSON names the tool, and no output names the database's build time,
  schema or artifact: `db update` neither prints nor keeps the digest it pulled.
- Seven exit-2 paths (age gates, a missing VEX file, a broken config, no database, a
  timeout) wrote **zero bytes of report**.

**Why both places.** Six designs were scored against those scenarios. The JSON-only design
(provenance with a timestamp inside the report) solved everything except two things it
cannot: it loses the report's byte-determinism — today the same inputs produce the same
bytes, which is what made the gate scenarios diagnosable at all — and it has nothing to say
about a run that ended before a report existed. The sidecar alone keeps both, but a consumer
handed only the report would learn nothing. Only time and outcome differ between two runs of
the same inputs, so they are the only things moved out of the report. A SARIF-only design
fails every JSON consumer, and `--output` cannot be given twice; relying on CI logs keeps
the exit-2 cause but no content identity.

**What stays out.** A signed attestation (in-toto / cosign vulnerability predicate) is the
same record plus a signature and key management; it is decided with the database-signing
entry in deferred-decisions, not here. A record of a configuration file `--config`
overrode is not kept: both runs used the same file, so it explains no difference.

**Revised (QA 2026-11-20).** Three defects around the record and the lines it is built from.
(1) **A valued flag took another flag as its value.** `--provenance $OUT --fail-on-incomplete`
with `OUT` empty wrote a sidecar named `--fail-on-incomplete` and ran without the gate: exit 0
where the caller asked for 2. Every valued scan flag now refuses a next argument that begins
with `--` (as `db update --from` already did); `--flag=value` still carries any value. (2)
**`--provenance` may not name the scan target**, which it would overwrite. (3) **`run.error`
could be written by the target.** The record takes the first stderr line beginning `error: `,
and the `not read:` lines printed a path from the image raw; a tar entry name holding a newline
started such a line. Paths and reasons on those lines, and every string the table and
`--explain` print, now go through `report.Text`, which spells out control characters, the
Unicode line separators, the bidirectional overrides and invalid UTF-8. JSON and SARIF were
not affected. Separately, an SBOM file holding anything but whitespace after its JSON document
is refused (`cyclonedx.DecodeOne`, shared with the SPDX reader): two concatenated documents
were scanned as the first alone while `target.sha256` hashed both.

**Revised (QA 2026-11-20), the truncated database.** "On every exit path" did not hold for a
database file cut short: bbolt reads through a memory map and checks only its two meta pages, so
the first page past the end was a Go runtime fault inside `store.Open`, with no error line and no
sidecar. The file's size is now compared with the extent its meta page records before a bucket is
read. This catches a short file only; a page overwritten in place is not detected by it.

**Revised (2026-12-03, QA B4).** --provenance is refused (exit 2, no sidecar) when its path is the
same file as the target, the ignore file or a --vex document, compared with os.SameFile, not by
spelling (QA 2026-12-02 B4).

---

### D121 — An image's OS packages carry purls, and a VEX statement that names an image applies only to that image

**Decision.** Four changes, made together because the first alone opens a false-suppression
path:

1. **Every OS package an image scan catalogs gets a purl in syft's spelling** —
   `pkg:<type>/<namespace>/<binary name>@<version>?arch=…&distro=<id>-<VERSION_ID>`, where
   `<id>` is the os-release ID (`alpaquita-stream`, `opensuse-leap-15.6` — not grype's distro
   name), plus `upstream=<source>` (apk: the origin, when it differs from the binary; deb: the
   source, as `name@version` when the source version differs from the binary's; rpm: the SRPM
   file name, `openssl-3.5.5-2.el9_8.src.rpm`; alpm: `%BASE%`, always) and, for rpm, `epoch=`
   when the epoch is non-zero — syft also writes `epoch=0` for an explicit zero, and VEX
   matching treats the two as one epoch. deb keeps its epoch inside the version, rpm
   never does. The namespace comes from a per-distro table matching syft's (`alpine`,
   `debian`, `redhat`, `rocky`, …), each row measured against a syft run before it is
   added; a distro without a row gets no purl rather than an alias. A purl is generated only
   where none exists, so an SBOM's own purl and a Bitnami marker's stay verbatim. The purl is
   reported in JSON and SARIF. VEX namespace comparison is case-insensitive for `apk`, `deb`
   and `rpm`.
2. **A statement whose products include an image** (a `pkg:oci` or `pkg:docker` purl, or an
   image reference) **is scoped to that image as a whole**: none of its products — top-level
   or subcomponent — apply unless one of its image products matches the scanned target's
   reference or digest. A statement scoped to another image, or any image-scoped statement
   in a scan of something that is not an image, is skipped.
3. **A source-package statement applies when it marks itself as one** — `arch=src` (Red Hat)
   or `arch=source` (Canonical) — to every installed binary built from that source, at the
   source version. Ubuntu packages additionally answer to `distro=<VERSION_CODENAME>`, which
   os-release parsing starts reading. An unmarked source name is not treated as a source.
4. **No silent non-application**: one stderr line per scan says how many statements matched
   no finding and how many findings carried no purl to match against, and D120's waiver
   record carries the same counts per document.

**Why, measured.** Before this decision no image cataloger except Bitnami's set a purl, so a
`not_affected` statement about an image's OS package never applied, warned about nothing,
and left the output byte-identical to a scan without `--vex` (2026-10-13). Fixing only that —
the grype behaviour — was measured against three live feeds the same day:

- **Canonical's OpenVEX** names every product with `distro=<codename>` (`jammy`, `noble`,
  `esm-infra/focal`, …) and versions it; syft's `distro=ubuntu-22.04` matches **none** of
  its 1,163 sampled products. Hence the codename form.
- **Docker Hardened Images' OpenVEX** (2,358 statements in the Python image's document)
  lists every package purl both under the image and **again as a bare top-level product**,
  binary names only version-less: `pkg:deb/debian/libgssapi-krb5-2`, `not_affected`,
  justification `inline_mitigations_already_exist` — a claim about DHI's own build. With
  package-purl-as-product matching (D104, and go-vex's second pass in grype) that statement
  suppresses the same package on a stock Debian image. Image scope is what stops it, and
  scoping only subcomponents would not, because the bare duplicates name no image.
- **Red Hat's CSAF** marks source packages `arch=src`; Canonical marks them `arch=source`.
  A marked source statement cannot be mistaken for a binary one because no binary carries
  those arch values.

The `upstream`, `arch` and `distro` values are syft's so that a statement written against
a syft SBOM, the most common producer input, matches the image scan of the same image.

**Why an unmarked source name is not a source.** DHI versions its statements under source
names (`pkg:deb/debian/glibc@…`, `pkg:apk/alpine/openssl@…`) and lists binaries only
version-less. Where a source name is also an installed binary — `openssl` on Rocky,
`busybox` on Alpine, `openssl`, `perl` and `bash` across Debian — a statement can mean the
binary or every package built from the source, and reading it the wider way hides
`libssl3`'s finding behind a statement about the `openssl` command. Not applying it errs
toward reporting; the deferred-decisions entry records the guarded rule that could apply
it later.

**Divergence.** grype applies a package statement whatever image the document names, and
matches only binary names. Both differences are rows in D18's table.

**What stays out.** Reading Red Hat's or SUSE's CSAF as `--vex` input: a CSAF statement's
scope lives on its product-tree relationship (`red_hat_ceph_storage_5:openssh.src`), and
flattening it to the leaf purl turns "not affected in Ceph Storage 5" into "not affected
anywhere" — recorded as a hazard in deferred-decisions. Namespace aliases (`redhat` on a
Rocky image, `wolfi` for Chainguard): a vendor's statement about its build is not a
statement about a rebuild.

**Revised (QA 2026-10-30).** A statement naming the outer index of a nested one did not apply.
The index walk kept only the index that listed the image, so the outer digest was dropped.
That is the digest a registry reference by digest names, and the one `buildx imagetools`
prints.

Each candidate now carries every index above its parent on the path from the index that was
asked for, outermost first, copied per child. `PlatformChoice.OuterIndexDigests` reports them
and the VEX target matches them. A sibling index, an image for another platform and an
`oci-dir:` layout's own `index.json` are not on the path. The JSON `image` record is unchanged
(no schema bump); the chain is used for VEX scope only.

Verified through `Run`, for an `oci-dir:` layout (descriptors without platforms) and for a
registry by digest and by tag (descriptors with platforms):
- **Applied.** Statements naming the outer index, the inner index or the manifest.
- **Not applied.** Statements naming the sibling index, the other platform's manifest or an
  unrelated digest.
- **Mutation.** Seven mutations, all caught.

**Revised (2026-12-03, QA B1 E5 E9 H3 I1).** Four changes. (1) An image product's arch, os and
platform qualifiers are kept and held to the platform the scan selected (ImageRecord.Platform,
containerd-normalised). The earlier reading, that a digest fixes the platform, held only for a
manifest digest; an index digest names every platform it lists. A product that names a platform
matches no target whose platform is unknown, and none when its qualifiers contradict each other. (2)
A product that names its image by both @id and identifiers.purl is judged by the digest if either
identifier carries one; two different digests must both be present; a tag or repository beside a
digest adds nothing. A document-IRI @id is not an image and leaves the purl's reading unchanged. (3)
After a transport (docker://, oci://, docker-daemon:), a bare name is a repository-only reference:
docker://alpine is docker.io/library/alpine. (4) VEX purls are parsed strictly: a repeated qualifier
key makes the product unreadable, and pkg:// is read as pkg: (ECMA-427 §5.6.1 and §5.6.6).

**Revised (2026-12-03, QA B2 B3).** A statement that names several images scopes each image's
subcomponents to that image: an image product that is not the target contributes none of its
subcomponents, even when another image product of the same statement is the target; its bare
top-level products still apply whenever one of its images is the target (B2: an index with amd64 >
busybox and arm64 > libssl3 in one statement had suppressed libssl3 on amd64). A marked rpm source
statement's epoch is compared with the source epoch D153 resolved (the installed main package of the
same SRPM first), not with the binary's; the binary's epoch is used only on epoch-less feed keys
(Azure Linux, Photon) or where the source version is not the SRPM's version-release (B3: mod_ssl's
epoch 1 had matched a statement about httpd 1:2.4.62, a build that is not installed).

**Revised (2026-12-03, QA F7).** Arch with no VERSION_ID spells distro=arch-<BUILD_ID> (QA
2026-12-02 F7), syft's BUILD_ID fallback as recalled, not re-measured; Arch only.

**Revised (2026-12-23), a tag on either identifier narrows the product.** Of an image
product's two identifiers, `@id` and `identifiers.purl`, the tag was taken from the purl
alone. `"@id": "ghcr.io/org/app:1.0"` beside a repository-only purl therefore applied to every
tag: a `not_affected` written for 1.0 suppressed the finding on 2.0. With no digest on either
identifier, a tag either one states now narrows the product, and two different tags can match
no target, the way two different digests cannot (counted with the statements that name an
image other than this target). The `@id`'s tag counts only when its repository, normalised, is
the purl's: a product label (`myproduct:release`), another repository's tag, or a `pkg:oci`
purl with no `repository_url` adds nothing, and the purl stands as it did. An `@id` purl
whose scheme is spelled in capitals is read for its tag and digest. The narrowing holds for
`affected` statements too. Digest handling and platform qualifiers are unchanged.

---

### D122 — SUSE's CSAF VEX feed is year-prefixed: the delta pass reads the new path, and only the new path

**Decision.** A `changes.csv` row is accepted only as `<year>/cve-<year>-<n>.json` — the
same shape as Red Hat's — and the document is fetched at `csaf-vex/<row>` exactly as the row
spells it. The flat `cve-<year>-<n>.json` that D77 verified is **rejected**, not kept as an
alternative. `changes.csv` is still read start to finish, now because its sort order is not
one SUSE has kept.

**Why, measured.** On 2026-10-15, around 09:36 UTC, SUSE moved the whole per-document tree
into year directories (`csaf-vex/2023/` … `csaf-vex/2026/`). `index.txt` and `changes.csv`
started naming documents with that prefix, and the flat URLs began to return 404. The
directory is the year a document was first published, not the CVE's year
(`2023/cve-2004-2541.json` is live), so a path cannot be rebuilt from the advisory ID; it has
to come from the row. The 10-15 nightly (38723622339) was the first to see a row newer than
its archive, and failed on D77's flat-name check: `changes.csv row 1 names
"2026/cve-2026-79609.json", which is not a document path`. The 10-16, 10-18 and 10-19
nightlies passed only because SUSE's archive happened to be newer than every row, so the
delta was empty and the check never ran. With no change, the next nightly that ran while the
archive lagged would have failed the same way.

**Why the flat form is not still accepted.** The flat URLs 404, and `document()` reads a 404
as "listed, then withdrawn before it could be fetched", which is a race it tolerates. A flat
row would therefore be counted gone, and the delta would look complete while having fetched
nothing. Rejecting it fails loudly instead. If SUSE ever goes back to flat names, that is a
layout change to re-verify, not something to absorb quietly.

**What did not need changing.** The bulk archive walk keeps any regular `.json` entry and
never parses its path, so it already read the year directories. Measured on 2026-10-20, the
archive (Last-Modified 2026-10-19 09:17 UTC) holds 71,711 documents: every one is under a
year directory, no basename appears twice, and there are no flat leftovers. So no document
can be emitted twice, and no stale copy can overwrite a newer one. It also holds 119
documents that `index.txt` does not list; those are old CVEs whose documents are still served
with 200. The archive, not the index, is the complete set, which is what the provider already
reads. The 10-16, 10-18 and 10-19 databases each read the full archive with the delta empty,
and their SUSE counts rose with no drop (71,142 → 71,489 → 71,711 documents), so no
published database is missing SUSE data.

**Sort order.** `changes.csv` was oldest first when D77 verified it, and has been newest first
since 2026-10-15. An early exit is correct for at most one of those orders. The full read
costs nothing at about 71,600 rows, so it stays, and the test feeds both orders.

**Found by.** The 2026-10-19 weekly review, while it was ruling out an ingestion loss behind
`p11-kit` CVE-2026-13757 leaving bci156 and leap156. That turned out to be SUSE moving SLE 15
SP6 to `known_not_affected` on 10-15 (revision 9), an upstream change and not a loss. Before
D122, nothing tested the path guard rejecting anything at all.

---

### D123 — Every image layer is held to its config's diff id before anything read from it counts

**Decision.** An image scan accepts a layer only once its whole uncompressed stream has been
read to EOF and hashed to the diff id the image config lists for it. The config is accepted
only once its bytes hash to the digest the manifest names. The manifest and any nested index are held to the digests they
were read under. A mismatch at any link is an error, so the scan exits 2 (D11) and prints no
report. This applies to every image path:
registry, `oci-dir:` and `docker-archive:`.

**Why, measured.** An external review on 2026-10-20 reported that a registry serving
different bytes under a pinned layer digest scanned clean, and it was re-measured here.
`readLayer` returned at the tar end-of-archive marker. go-containerregistry verifies a blob
only on the Read that returns the blob's own EOF, which comes after that marker, so the check
never ran. The re-measurement found the hole wider than reported:

- **No padding is needed.** A forged layer of the same length scanned clean for uncompressed,
  gzip and zstd layers alike, including the ordinary output of stdlib tar.
- **`oci-dir:` and `docker-archive:` are verified by nothing.** The library calls its
  verifying reader only on the registry path. Its `v1.Layer.DiffID()` for such a layer is
  computed from the layer's own bytes, so a forged blob reported the forged content's hash as
  its diff id. Checking the bytes against that value checks them against themselves.

A digest-pinned scan therefore reported "this digest is clean" about layers it had never
checked. The report's `manifestDigest` (D120) and D121's image-scoped VEX both key on that
claim. The direction that matters is a false negative: exit 0 where the real layers would
give exit 1.

**Why the diff id, and why from the config.** The diff id closes every path with one rule:
manifest → config (checked here, because the library does not check it locally) → diff id →
the uncompressed bytes. It is also what containerd checks when it unpacks a layer, so an image
this rejects is one docker would not run either. Taking the diff id from `rootfs.diff_ids`
rather than `l.DiffID()` is what makes the check mean anything on the local paths. On the
registry path, the drain also lets the library's own blob-digest check fire, and that error is
usually the one reported first.

**Cost.** The rest of each layer is read after the archive end. In an honest image that is
only padding. A hostile tail is bounded by `--timeout`, because the drain checks the context
between 32 KiB chunks and discards the bytes, so it takes no memory and no `MaxScanBytes`
budget (D112). A layer that is never opened, because no wanted file lives in it, is never
read and so is never trusted.

**The top of the chain.** The manifest read is hashed against the digest recorded for it (the
digest the report states), and a nested index is hashed against the digest it was listed
under. On the registry path this repeats a check the library already makes. On `oci-dir:` it
is the only check, because the library reads `blobs/<alg>/<hex>` without hashing it. A review
of this slice found that a layout whose manifest blob had been swapped for a self-consistent
forgery (its own config and layer, each under its real hash) passed every check below the
manifest and was reported under the genuine digest. A `docker-archive:` manifest digest is
computed from the manifest's own bytes, so there it has nothing outside to disagree with.

**What stays out.** Whatever names the top digest is the root of trust: the reference the user
typed, a layout's `index.json`, or an archive's own manifest. Signature verification (cosign
and the like) is a separate decision.
### D124 — An image reference that does not parse still scopes its statement, to no target

**Decision.** D121's rule — a statement that names an image applies only to that image — now
also holds when the image is named by a reference assay cannot parse. A product `@id` shaped
like an image reference (it contains `/`, `:` or `@` and is not a CPE, URN, purl or URL) whose
digest, tag or repository go-containerregistry rejects is an image product that matches no
target. Examples: `app@sha256:truncated`, `app@sha512:bad`, `Org/App`, `app:3.13!`, or a
`docker://` reference whose remainder is any of those. Its statement is reported out of
scope, with one stderr warning naming the product and the parse error.

`name@version` is not image-shaped. An image's `@` is always followed by `algo:hex`; an `@`
followed by anything without a `:` (`lodash@4.17.21`, `github.com/org/mod@v1.2.0`,
`app@latest`) is how npm, Go and Python spell a package, so it stays a plain identifier and
the subcomponents it groups still apply everywhere. The first cut of D124 read these as
misspelled images and silently lost their suppressions; the review of #167 caught it before
merge.

**Why, measured.** An external review on 2026-10-20 reported it, and it was re-measured here.
`imageFromReference` returned "not an image" on every parse failure. The caller then kept the
product as a plain identifier, so the statement had no image product at all. In the Docker
Hardened Images shape (an image product plus bare package duplicates), the bare duplicate
then suppressed its package on every image: exit 1 became exit 0 on an unrelated image, and
there was no warning. D121 already closed the same hole for a malformed `pkg:oci` purl and for
file transports. This is the same case reached through the reference spelling.

**Why fail closed.** An identifier with `/`, `:` or `@` that is meant as an image and is
misspelled has only two readings. Applied everywhere, it falsely suppresses findings on
other images, the failure D121 exists to stop. Applied nowhere, it reports findings that the
author meant to waive, with a warning that says why. The second error is visible and the
first is not. A non-image identifier spelled that way and used only to group subcomponents
also stops applying. That cost was accepted for the same reason: such an identifier never
matched a finding itself, since `exactID` compares against purls, and only its unscoped
subcomponents did.

**Divergence.** grype applies package statements whatever image the document names (D121's
row in D18's table already says so), so this changes no shared behaviour.

**Revised (2026-12-04, QA K2).** "The subcomponents it groups still apply everywhere" is
withdrawn. A product that is not an image — a purl, a `name@version`, a bom-ref — groups its
subcomponents as a claim about the package *inside that product*, and the claim now applies
only where the scanned SBOM shows it there. The QA reproduced the defect without any image:
two CycloneDX documents each list lodash 4.17.20 under a different application, and a
statement that lodash inside `vendor-console` is `not_affected` waived the Critical finding in
`other-console` too (exit 1 became 0, no warning). The rule, decision A: the SBOM's own
relationships are read into a component graph — CycloneDX nesting (`components[].components`)
and `dependencies[]` (`ref` → `dependsOn`), SPDX `CONTAINS`, `DEPENDS_ON`, `DESCRIBES` as
written and `CONTAINED_BY`, `*DEPENDENCY_OF`, `DESCRIBED_BY` from the other end; every edge
runs parent to child, transitively. The product names nodes by purl (as a pattern: version and
qualifiers only when it states them), bom-ref or SPDXID, a purl verbatim, or `name@version`; a
bare name identifies nothing. The subcomponent applies when every listing of the finding's
package is reachable from the product and every component that reaches it without passing
through the product is itself inside the product — put the other way, no root of the document
and no component outside the product reaches the package except through it. Otherwise the
finding stays, and stderr says why once per statement and package: the scan states no
relationships (an image, a directory, a binary, an SBOM without them), the product is not in
the SBOM, or the package is also reached through a named component outside the product. A
package two applications share is one finding reached two ways, so a statement about one
application does not suppress it; scoped to a parent both applications sit under, it does.
The suppression's reason ends `(inside <product> per this SBOM's component relationships)`,
the evidence it was held to. Unchanged: a statement naming the package directly, an image
product (D121's statement-level scope, and its subcomponents apply on the image whatever the
graph says), and the report's shape (no schema change — the graph is internal and the
evidence is in `reason` and on stderr). The cost, accepted for D124's own reason: a scan with
no relationships to read (an image scan, a lockfile directory) no longer applies a non-image
product's subcomponents — the error that remains is a reported finding with a warning, not a
silent suppression.

**Revised (2026-12-23), the edges repeated references add are bounded.** K2's graph links
every node that carries a reference, so a relationship between a reference m components share
and one n components share adds m x n edges where the document states one. A few thousand
components under one `bom-ref`, named by a few relationships, was a document of kilobytes that
asked for gigabytes. The edges added beyond the ones stated are now summed over the document
before any is linked, and a document whose sum passes 1,048,576 (`pkgmeta.MaxRepeatedRefEdges`)
is not read: exit 2 with `the document's component references are repeated: following its
relationships would add N edges or more beyond the ones it states, and the limit is 1048576;
the document was not read`, in CycloneDX and in every relationship spelling of SPDX. A document
with no repeated reference sums to 0 and reads as before, and the order of the edges is
unchanged. A Bitnami marker inside an image goes through the same reader, so one past the
bound fails that image's scan as any unreadable marker does. Gives up: a document under the
bound can still allocate up to that many edges.

---

### D125 — A native Leap `known_not_affected` entry stops the D108 mirror's no-fix range

**Decision.** D108's gap-fill reads "native" as a native Leap *affected* entry only;
`known_not_affected` was unread, on the premise (D77) that nothing downstream could use it.
The mirror pass added in D108 is the consumer that premise missed. The SUSE provider now reads
the bucket for that one consumer: when a document lists a package under `known_not_affected`
for an openSUSE Leap release, and the SLE codestream entry that would mirror onto that release
is *unfixed* (a `known_affected` with no fix — the range OSV spells "affected at every
version"), the mirror declines for that package on that release. Nothing is stored from the
bucket (the store has no not-affected shape, D1, and must not grow one for a claim only this
tie-break consumes); the decline is counted as `SkippedLeapNotAffected` and printed on the
progress line beside D108's two counters. It is checked after native-wins, so a key the
document lists as both affected and not affected keeps its native affected entry.

**Why, measured.** The 2026-10-20 external review reported it (#6) and `cve-2025-61144`
reproduces it live: SLE 15 SP6 lists `libtiff6` as `known_affected` with no fix, openSUSE
Leap 15.6 lists it as `known_not_affected`, and the mirror emitted a Leap "affected at every
version" range over SUSE's own verdict — a false positive on every Leap 15.6 image with
`libtiff6` installed. Across the 2026-10-19 archive (71,711 documents, of which 13,549 carry a
Leap `known_not_affected` entry) the overlap — an SLE entry with a Leap mirror target whose
package the same document marks not affected on that release, and no native Leap affected
entry — is 4,463 entries in 633 documents, against 1,203,546 mirrors emitted. Only 100 of
them, in 67 documents, are the no-fix shape this declines (Leap 15.6: 45, 16.0: 33, 15.5: 22;
`kernel-source` 30, `kernel-source-azure` 17, the `pgadmin4` trio 15, the `libtiff` quartet 8
across cve-2025-61143/61144).

**Why only the no-fix range — the first cut was wrong.** The first implementation declined on
any Leap `known_not_affected`, and review showed what the other 4,363 overlaps are: SUSE's
generator writes the *bare* package id into `known_not_affected` for the tracker states
"Already fixed" and "Released" as well as "Not affected", while the shipped build goes to
`recommended` (`cve-2024-0450`: `openSUSE Leap 15.6:python311` not affected beside
`SUSE Linux Enterprise Server 15 SP6:python311-3.11.9-150600.1.7` recommended; 878 such
same-platform pairs in a 490-document sample). A Leap not-affected beside an SLE `fixed@V` is
therefore consistent with the mirror, not contradicted by it: a Leap build at or past V gets no
finding either way, and the mirror is the only range that flags an older build of the same
150600 binary. Declining it would have made assay judge `SLES:15.SP6` and
`openSUSE Leap:15.6` differently for one binary. A no-fix mirror has no such reading: it says
every build is affected, SUSE says the shipped one is not, and assay cannot name the version
at which Leap became unaffected — so the derived claim yields to the native one.

**Why fail toward the vendor's verdict.** A no-fix mirror declined over a wrong not-affected
hides a finding on an older Leap build; a no-fix mirror kept over a right not-affected reports
a finding SUSE denies on every Leap image. The second is the common case (every scanned image
runs the shipped build or an older one), the first requires SUSE's own tracker to be wrong
about its own distribution, and D108 already chose "native wins" for the same reason. The
count on the progress line is the trace: the weekly leap156 floor [100, 500] is not at risk
(0.008% of mirrors), and a jump in the counter is the signal to re-measure.

**Hazards recorded, not fixed here.** (1) D110's entry-level carry restores a seed's entries
for a past-EOL key on a night that key gains no new advisory id; it judges per *key*, so a
record that keeps any other Leap entry is "fresh wins", but a record whose only Leap entry
D125 removes can have it restored for that night's artifact — the restoration line names the
key, and it recurs only on quiet nights. (2) The feed now publishes `openSUSE Leap 16.1`
(`cve-2026-7168`, 2026-10-16), which is the allowlist revisit trigger deferred-decisions
records for D108; `SLES:16.1` entries mirror nowhere until it is added (added the same day —
see D108's 2026-10-21 amendment). (3) `packageOf` splits
a bare product purl whose name ends in a version-like segment (`libwmf-0_2-7` →
`pkg:rpm/suse/libwmf@0_2-7`) into the wrong name, so bare entries for such packages — affected
or not affected — key under a name no installed rpm carries. Pre-existing since D77; it is a
false-negative class of its own and is listed in deferred-decisions (resolved the same day
by D126).

**Revised (QA 2026-11-20).** An SLE entry holding both a fix and a no-fix statement lost its whole
mirror. Only the no-fix range is declined now; the fix still crosses to Leap.

---

### D126 — A bare SUSE status id is named by its product_id; only a recommended build is named by its purl

**Decision.** In the SUSE CSAF provider the *bucket* an id comes from decides how its package
name is read. An id from `known_affected`, `known_not_affected` or a no-fix remediation names
a bare product, and its component (the leaf's `product_id`) is the rpm package name, carrying
no version. An id from `recommended` names a shipped build, and its purl carries the name and
the fix version, as before. The leaf must still exist with a readable purl — an id naming no
leaf, or a leaf with no purl (the `java-1_7_0-openjdk` gap), stays a counted skip rather than
a name guessed from the raw string. (Revised by D159: a bare id naming no leaf at all is named
by its product_id.) `BareNamedByProductID` counts every bare id whose purl
would have given a different name and is printed on the progress line — per id, before D91's
LTSS shadowing: 70,463 on the 2026-10-19 archive (69,697 status ids, 766 remediation ids),
which are the 11,753 distinct document-and-package pairs the survey below counts in.

**Why, measured.** D125's review found that SUSE's generator cuts a bare product's purl *from*
the `product_id` at the first hyphen-digit boundary: `libwmf-0_2-7` carries
`pkg:rpm/suse/libwmf@0_2-7`, `libglib-2_0-0` carries `pkg:rpm/suse/libglib@2_0-0`,
`typelib-1_0-WebKit2-4_0` carries `pkg:rpm/suse/typelib-1_0@WebKit2-4_0`, while each one's
build leaf (`libwmf-0_2-7-0.2.12-150000.4.4.1`) carries the correct name. `packageOf` trusted
the purl for every leaf, so the bare entries landed under `libwmf`, `libglib`, `typelib-1_0`
— names no installed rpm has. Two independent surveys of the 2026-10-19 archive (71,711
documents, 5,160,430 leaves), reconciled: of 726,722 distinct (document, package) status ids
that resolve to a leaf, 714,969 have an empty purl version and a purl name equal to the
`product_id`, and **11,753 are mis-split** (404 products, 190 wrong names, 2,862 documents;
every number in this paragraph is in that unit); every one of them
reconstructs `purl_name-purl_version == product_id`, which is how the D77 measurement ("100%
reconstruct their own product_id") was true and misleading at once. The damage: **39,215
entries in 2,794 documents keyed under a wrong name, 31,494 of them (80%) the package's only
entry on that key** — a silent false negative of D8's class on `libwebkit2gtk-4_0-37` and
`libjavascriptcoregtk-4_0-18` (3,318 each), the `typelib-1_0-*` family, `libMagickCore-6_Q16-1`
(1,785), `libsoup-2_4-1`, `libglib-2_0-0`/`libgio-2_0-0`/`libgmodule-2_0-0` (228 each).
Twenty-eight of the 190 wrong names (`libsoup`, `libwmf`, `libyaml`, `librsvg`, `Mesa`,
`pipewire`…) are real bare packages elsewhere, so 311 of those status ids — 1,284 entries on
folding keys, `libsoup` alone 676 — attached a status to a different real package.

**Why the bucket, not a smarter split.** The bucket is the only signal measured exception-free
in both directions: 0 of the 726,722 status ids names a build (none passes either build-shape
regex without a sibling proof; none of the 376,832 distinct recommended components appears as
a status component anywhere), and 0 of the 4,396,450 recommended ids names a bare product.
The same holds for no-fix remediation ids, which must take the same name or the won't-fix
reason never attaches (230,566 of 541,090 name a component the same vulnerability's status
buckets name, 5,400 of them the identical id on the same platform; 0 name a build). Every
syntactic rule on the version string fails somewhere: a one-hyphen rule separates nothing; a
dotted-or-datestamp release rule matches all 66,615 real build versions and exactly one
mis-split (`typelib-1_0-Vte-2.91`, whose real name ends in a dotted release); a digit-initial
rule matches no mis-split but rejects 577 real builds (`cdparanoia-IIIalpha9.8-691.22`,
texlive's `svn15878.0-45.el7`). A same-document sibling proof (a build leaf whose purl name
equals the bare `product_id`) exists for only 7,144 of the 11,753. "Refuse unknown shapes,
never guess" (D77's own discipline) points at the signal with no fitted pattern. What the rule
would get wrong — a build published under `known_affected` — happens 0 times today, would be
named by its full `product_id` and reach nothing, and would show on the progress line, since
a build leaf's purl name never equals its `product_id`.

**Not fixed here, recorded.** 89,598 `recommended` ids carry the whole NEVR in the purl *name*
with an empty version (`pkg:rpm/suse/kernel-default-2.6.32.54-0.155.TDC.1@`). The fold refuses
Liberty Linux (≈46,000), Teradata (≈29,000), HPC 12 SP3 (16,597) and Micro 6.1 (27); the
Confidential Computing Technical Preview 15 SP6 module (16,736 ids in 2,077 documents) folds to
`SLES:15.SP6`, where those entries are stored unfixed under a NEVR-shaped name and reach
nothing. Listed in deferred-decisions as a known hazard with its own measurement to do.

---

### D127 — The artifact record lives in the database it names, written before the install rename

**Decision.** What `db update` pulled — reference, manifest digest, pull time — is recorded
in the database's own `Meta` (`Meta.Artifact`), written by `store.SetArtifactAt` into the
unpacked, verified temp database *before* the single rename that installs it. A scan reads
the record in the same open as the rest of `Meta`; `report.NewDatabaseProvenance` takes
`Meta` alone. `db build` writes a fresh `Meta`, so a built database never carries a record,
even when its advisories were file-copied from a pulled seed (D66). The D120 sidecar
`<dbPath>.artifact.json` is written by nothing and read by nothing; `db update` and `db build`
remove one left by an earlier binary so it cannot be taken for current. `SetArtifactAt` is a
read-modify-write of the `Meta` blob in one transaction, not a `SetMeta` call (which decodes
every stored advisory to re-derive `Databases` — a build's cost, not a pull's), opens the file
read-write for this one write (`Open` stays read-only), refuses a record naming no digest and
an unfinished database, and waits a bounded two seconds for bolt's file lock.

**Why.** The 2026-10-20 external review (#7) showed the sidecar's two renames — database,
then record — leave a window in which a scan reads the new database with the previous pull's
digest, and that a pull dying between the renames, or the manual move the install-failure
message tells the user to make, leaves that pairing in place for good. The writer lock (D116)
does not help: scans do not take it, and were never meant to. The sidecar's reason for
existing — the database inside the artifact is sealed before publishing and cannot know its
own digest — is true of the *publisher*, but the pull unpacks and opens the database to verify
it before installing it anyway, and a record written there is installed by the same rename as
the data it describes. One file, one rename, no generation to mismatch. The alternative of
stamping a generation id in both files and checking it at scan time would have kept two files
and added a check that can fail; moving the record removes the pairing instead of guarding it.

**Why no fallback to a sidecar.** A pre-D127 database with a sidecar beside it is exactly the
pairing nothing can vouch for. Reading it would carry the hazard forward for the one `db
update` cycle it takes to retire it; reporting no artifact for that cycle is the rule D120
already states — none rather than a guess — and the next pull writes the record where it
belongs. The sidecar is removed, not read.

**Verified.** Caller-level: the installed database carries the record and the legacy sidecar
is gone; with the install rename forced to fail (`renameFn`), the temp database the failure
message points at already carries its own record — the manual-move case; a refused pull leaves
the installed record alone; a built database over a pulled one names none; the scan names
`Meta.Artifact` and ignores a sidecar that disagrees; the end-to-end `db update` → `scan` test
writes no sidecar. Mutations caught: the record written into the live database after the rename
instead of the temp one, the write skipped, the legacy removal dropped, provenance ignoring
`Meta.Artifact`, the digest check dropped; dropping the lock timeout hangs the test, which is
how the timeout was found — a mutation of the digest check blocked the store tests for 600 s
on a handle the test still held.

**Review additions, the same day.** `db push` strips the record from the published layer
(`StripEnrichment` clears `Meta.Artifact` on the staged copy): a mirror operator's `db update`
then `db push` would otherwise publish a layer naming the *upstream* artifact, which a
pre-D127 `db update` installs without touching `Meta`, and a D127 scan would then name the
wrong artifact. `db status` prints a `pulled:` line (`reference@digest at time`), absent for a
built database. `SetArtifactAt` stats the path first, since a read-write bolt open creates a
missing file. And three guards the review showed held by nothing now have tests: an artifact
annotated with this binary's schema whose database inside is another is refused by Pull's
`store.Open(tmp)` (the lying database is made by rewriting the metadata record directly —
the one thing `pushable` cannot do); a record that cannot be written fails the pull with the
live database intact and no temp file (through a `setArtifactFn` seam, since nothing else can
make the write fail); the install-failure message names the temp file it tells the user to
move.

---

### D128 — A native Leap entry with no fix takes its same-codestream SLE twin's fix

**Decision.** D108's native-wins yields in exactly one shape. When a document's native
openSUSE Leap entry for a package is a bare `known_affected` — affected, no fix, nothing else —
and the SLE entry `leapMirrorKey` pairs with that Leap release is `recommended` fixed at V, the
Leap key carries SLE's fixed ranges, disclosed as `CrossMappedFrom`, in place of the native
"affected at every version" range. An image at or past V is clean; an older one is affected
with the fix version named rather than no fix at all. Only the fixed ranges cross: an SLE twin
that is both fixed and bare-affected (all 10 of Leap 16.0's cases, 12 of 16.1's 25) lends its
fix, never its no-fix range. Everything else stays as D108 left it: both sides no-fix (the
native has nothing to gain), a native entry with Leap's own fix (Leap's patch state is the
truth for a Leap image), and D125's not-affected verdicts. Counted as
`LeapNoFixReplacedBySLEFix` on the progress line, carved out of `SkippedLeapNativeWins`.

**Why, and whose verdict this is.** This is the D108 deferral's "union sub-case", whose revisit
trigger was met on 2026-10-21 (D108's amendment): `cve-2026-18374` lists `glibc` fixed at
`2.40-160100.3.1` on SLES 16.1 and bare `known_affected` on Leap 16.1, Leap 16.1's repository
ships exactly that build, and a Leap 16.1 image at it was reported affected with no fix while
`glibc-devel` from the same document mirrored clean. The decision, taken with the user: the
installed build's state is what the verdict is about, and Leap's advisory not yet carrying a
fix version is a fact about the advisory, not the build. The information exists in the same
document and assay already uses it for every package Leap does not name; declining it for the
one it names as "affected, no fix" produced the only loud false positive on Leap. Neither
grype (no Leap data at all) nor trivy (SUSE's patch CVRF only, so no "no fix" state exists to
contradict) can produce this shape; assay can, and should say the right thing.

**Measured (2026-10-19 archive, D126 naming, D91 fold).** Native-wins per Leap release, and the
sub-case within it: 15.0 30,869/0, 15.1 17,501/0, 15.2 32,373/0, 15.3 50,828/6 (one kernel
document), 15.4 56,297/0, 15.5 69,467/4, **15.6 112,360/659 (129 documents; MozillaFirefox's
four packages 128, go1.26's three 30)**, 16.0 116,716/10, 16.1 2,323/25. The rest of native-wins is
both-fixed (the native fix stays) or both-no-fix. Against the live Leap repositories
(`download.opensuse.org`): 15.5's four all ship *below* the fix on the shared codestream, so the
verdict is unchanged and the fix version is now named; 16.0's four (`php8`, `rpm`, `swtpm`,
`qemu`) all ship *at or above* it — false positives today, clean under D128; of 15.6's 163
packages 156 ship below the fix, 2 (`erlang`, `erlang-epmd`) at or above, 4 (`podman` and its
three siblings) mixed — above one of their two fixes, below the other, so one tuple stays
affected — and 1 is a Leap-own build (below) — 648 of the 659 fixes are SP6-LTSS builds and
Leap 15.6 is past EOL, so there the change mostly names the LTSS fix on a verdict that stays
"affected", which is D108's disclosure case. Across all 163 of 15.6's packages exactly one
Leap-own build appeared, `perl-Text-CSV_XS-1.34-1.19`, and rpm orders it *below* the SLE fix
(release `1.19` < `150000.3.3.1`): the hazard's bad direction occurred zero times.

**Why no codestream-marker guard.** The narrower rule considered — cross the fix only when its
release carries the Leap release's own marker (`150600` for 15.6) — would have excluded all
659 of 15.6's cases: every one carries an *older* SP's marker (150200 ×354, 150000 ×182, 150400
×55, …), because SUSE builds a package once on the SP it entered and ships that build to every
later SP, Leap included. They are shared SLE builds all the same, and the rpm comparer orders
them correctly. The residual hazard — a Leap-own build (`lp156.x`) at a *higher* upstream
version than SLE's fix, which the comparer would call clean without the patch being present —
was found in none of the packages checked and is recorded in deferred-decisions with the
measurement rather than guarded against with a rule the data contradicts.

**Why the native no-fix range is dropped, not kept beside the fix.** OSV's "affected at every
version" range matches every installed build; kept beside [0, V) it would keep the false
positive. The nuance it carried — Leap's own repos may not have shipped V — is what
`CrossMappedFrom` already discloses on every renderer (D108's `~` footnote), so nothing the
user could act on is lost.

---

### D129 — The delta runs first, and the archive walk skips every document the delta fetched

**Decision.** In both CSAF providers (Red Hat, SUSE) the delta pass — the documents
`changes.csv` lists as changed since the archive was built — runs *before* the archive walk,
and the walk skips the archive's copy of every document the delta actually fetched, whatever
that copy converted to. A document the delta listed but could not fetch (a 404: the
withdrawn-between-files race, or SUSE's stuck `.json.new`) keeps its archive copy. Matched by
the document's own CVE id — what `convert` keys the record on — never by file name: the first
cut matched base names, and its review showed that inverts the failure direction, since any
spelling drift between a `changes.csv` row and the archive entry (a case change, a year
directory) would make the walk emit the archive's stale copy *after* the delta's, where the old
order had let the delta win by id regardless. Keying on the id means the archive walk decodes a
superseded document before dropping it, a few hundred documents' worth. Counted as
`ArchiveSuperseded` on the progress line. The delta also fails before the archive is spooled
now, which is the fast-failing order.

**Why.** The 2026-10-20 external review (#5) showed the old order — archive first, delta
emitted on top, last-write-wins by ID — has nothing to win with when the newer document
converts to nothing: a finding SUSE or Red Hat corrected to `known_not_affected` emitted no
record, so the archive's stale affected range stood until the archive was regenerated, about a
day for SUSE and two for Red Hat. A correction the provider received over HTTP 200 and then
discarded. The alternatives were a tombstone (a record with no affected entries) or a delete
channel from provider to store; both add a store operation and a new shape for D110's carry to
misread — a tombstone counts as "re-emitted without the key" and would have the seed's old
entries *restored* on a quiet night, which is worse than today. Skipping the archive copy needs
neither: the corrected document simply leaves no record, exactly as it will once the archive
catches up.

**Why only a fetched document supersedes.** Superseding on the listing alone would drop a live
advisory for a night on every transient 404 — and SUSE's feed has shown stuck `.json.new`
publishes (D122's review) that 404 the `.json` path for hours. A document that is listed and
gone keeps the archive's copy, which is what the build did before; a document that is fetched
and converts to nothing is a correction, and leaves none.

**Verified.** Both providers, through `Fetch` with a served feed: a correction to nothing
affected leaves no record; a listed-but-gone document keeps the archive's copy; the newer
document is the only copy emitted (Red Hat's order test now expects the delta's records first,
then the archive's). Mutations caught: the skip removed, the skip keyed on listed rather than
fetched documents, the counter dropped.

---

### D130 — A hardlink resolves to the inode of the layer that made it, not to the newest file of that name

**Decision.** When `Files` meets a hardlink in layer *i*, it resolves the link's target in
layers ≤ *i* only — that layer and the ones beneath it, never a later one — and whiteouts
written above layer *i* do not apply to that lookup. A symlink keeps the newest-first lookup it
always had. Each pending path is a query carrying the caller's name and that layer ceiling; one
tar entry may answer several queries.

**Why.** A symlink is a name resolved at runtime, so the file a later layer put at that name is
the file the image runs with — newest wins. A hardlink is a second name for an inode, fixed
when the link was made: a later layer that whites out and rewrites the *target's* name has
changed that name, and the hardlinked name still holds the old bytes. `Files` re-queued the
target as a fresh path and resolved it newest-first, so a package database hardlinked from a
scratch path that a later layer rewrote came back as the rewritten database, with versions the
image does not ship (2026-10-20 external review, #4; the reviewer called it rare and did not
size it — it is a valid layer construction, and the fix is narrow). A target in a *lower* layer
than the link is resolved too: the OCI image-spec says a layer's hardlink to a file outside the
layer "may fail" to extract and that a builder records such a file in full rather than as a
link, so no known builder (docker, buildkit, buildah, kaniko, umoci — each keeps its inode map
per tar) produces the shape; meeting it anyway is a harmless superset. Lower is allowed, higher
never.

**A hardlink to a relative symlink.** The hardlinked name is a second name for the symlink
*inode*, and the kernel resolves the symlink's relative target against the directory of the
name being opened — the hardlink's directory, not the symlink entry's. So a query carries the
directory it was reached through: a symlink follow-up resolves its relative target from that
directory and continues from the target's; a hardlink follow-up keeps it. For every chain
without a hardlink the two coincide, so nothing else changes. Found by D130's review; latent
for the paths assay wants, fixed so the walk agrees with the kernel.

**What the restructuring also fixed.** The old pass keyed its pending targets by path and kept
one requester per target, so two wanted names that resolved to the same file left one of them
unanswered — "no such file" for a path the image has. Per-query resolution answers every
requester from the one entry.

**Verified.** The review's shape keeps the base inode while the scratch path itself, asked for
directly, is the top layer's; the symlink contrast follows the newest; a hardlink in an upper
layer resolves within it (the one test that observes the ceiling's *value*); an opaque whiteout
above the link's layer is ignored like a plain one; a dangling link shadows a lower layer's
file; a target in a lower layer resolves; two names to one target both resolve; a hardlink to a
relative symlink resolves from the hardlink's directory; the root-relative hardlink test is
unchanged. Mutations caught: a hardlink given a symlink's ceiling, the ceiling mistyped as the
base layer, plain and opaque whiteouts above the ceiling applied, only the first requester
answered, the ceiling check dropped, the link not marking its query done.

---

### D131 — A SUSE recommended build whose purl carries no version is named and versioned by splitting its product_id

**Decision.** In `resolveProduct`, a `recommended` id whose leaf purl has an *empty* version is
split by rpm's rule — the release is everything after the last hyphen, the version everything
after the one before it, the name the rest — when, and only when, the purl's name is the
product_id verbatim and the result reads as a build: a non-empty name, a version that starts
with a digit, a release that contains a dot. The entry is stored under that name, fixed at
`ver-rel`, and counted (`RecommendedNamedByNEVRSplit`). An empty-version id that fails either
check keeps the behaviour it had — stored as the purl spelt it, unfixed, never dropped — and is
counted too (`RecommendedEmptyVersionKept`). Bare ids (D126) and well-formed builds are not
touched: the branch runs only after the bucket and the platform fold and only on an empty purl
version.

A split build's range never crosses to openSUSE Leap. D108's mirror and D128's lend both drop
it (`withoutSplitBuilds`); an SLE entry with nothing else to offer is not mirrored at all and
counted (`SkippedLeapMirrorSplitBuild`), one that also carries a codestream fix mirrors those
ranges alone. An entry with a native Leap twin is counted native-wins as before, even when
D128 declines to lend for the same reason — native-wins is why it was not mirrored, and the
Leap counters stay a partition of the mirrorable entries (the first draft counted such an
entry under both; D131's review).

**Why.** SUSE's generator fails to split some builds' purls at all: the whole NEVR becomes the
purl's name and the version is empty — `pkg:rpm/suse/kernel-coco-6.4.0-15061.9.coco15sp6.1@`.
Stored as spelt, the entry sat on `SLES:15.SP6` under a name no installed rpm has, with no fix,
reaching nothing: not a wrong finding but no finding at all. The bucket says the id is a build
(0 of 4,396,450 `recommended` ids name a bare product, D126's measurement), and a build's
product_id is `name-ver-rel` by construction, so the information was there the whole time; the
purl just did not carry it. The two shape checks are what keep a bare name that happens to hold
two hyphens from being cut: `typelib-1_0-Vte` and `libwmf-0_2-7` fail on the release,
`cdparanoia-IIIalpha9.8-691.22` on the version. Measured against the generator's own
well-formed splits (4,347,013 leaves with a version, the whole 2026-10-19 archive): 4,334,151
are digit-led version and dotted release; the 6,942 digit-led/undotted and 5,342
non-digit/undotted are D126's mis-split bare shapes; 578 real builds carry a non-digit-led
version (`IIIalpha9.8`, `s20121221`, `R14B`) and would be refused — visibly, into the kept
counter — if one ever arrived unsplit. None has.

The Leap exclusion is the lineage rule D108 already rests on, applied where it was about to
be broken. The mirror's premise is that an SLE codestream and its Leap twin share one release
numbering (`150600.N`), so an SLE fix version orders a Leap build correctly. A split build's
release is its module's own — `15061.N.coco15sp6.1` for the Confidential Computing Technical
Preview — and `15061` sorts *below* `150600`, so every Leap build would read as fixed by it.
Nothing on Leap ships kernel-coco today; the rule is cheap, and the day something does, the
verdict is on Leap's numbering, not the module's. The reviewer's condition for this slice was
exactly that no install be judged fixed by another lineage's version.

**Measured (2026-10-19 archive, 71,711 documents).** Empty-version `recommended` ids:
108,440 in all (the deferred entry's "89,598" was a mis-sum of its own parts). On folding keys
16,736, every one `SLES:15.SP6` through the Confidential Computing Technical Preview 15 SP6
module, in 2,077 documents (one CVE each). The other 91,704 sit on platforms `foldKey` refuses
— Liberty Linux 8 (37,003), SLES 12 SP3-TERADATA (16,604), HPC 12 SP3 (16,597), 11 SP3-TERADATA
(7,233), Liberty 9 (6,041), 11 SP1-TERADATA (5,247), Liberty 9.6 EMS (2,943), Micro 6.1 (27),
Liberty 7 (9) — and never reach the rule. Under the exact rule all 16,736 split and 0 are kept.
Names, 52: the kernel-coco family (kernel-coco, -devel, _debug, _debug-devel, kernel-devel-coco,
kernel-source-coco, kernel-syms-coco, reiserfs-kmp-coco: 2,071 each, 16,568), qemu and its 41
subpackages (4 each, 152 — two at `8.2.71.16.3_3_ga95067eb`, the rest `8.2.7`), ovmf, ovmf-tools,
qemu-ovmf-x86_64 and its -debug (2 each, 8, at `202308`). Versions: `6.4.0` 16,568, `8.2.7` 152,
`202308` 8, `8.2.71.16.3_3_ga95067eb` 8.

Coexistence: the 16,568 kernel-coco ids are the only entry their CVE carries for the package
on the key — nothing else ships kernel-coco. The 168 qemu/ovmf ids each sit beside a
codestream build of the same package in the same document (44 distinct pairs, e.g. qemu
`8.2.7-15061.6.coco15sp6.1` beside `8.2.7-150600.3.20.1`), and in every pair the split
build's release orders below the codestream's. The matcher takes the union of an entry's
ranges, so a range that lies inside the codestream one changes no verdict: a codestream qemu
below its fix is still found, one at its fix is clean, a module build below the module's fix
is found. (A module build at the module's fix was judged affected by the codestream range
before D131 and still is — pre-existing, not widened.) Leap: 0 of the 16,736 have a native
Leap bare `known_affected` (D128 never fires), 168 have a native Leap *build* (native wins,
no mirror), 16,568 have no native Leap entry at all — D108 mirrored the junk no-fix entry
onto `openSUSE Leap:15.6` before and now mirrors nothing, counted.

Before and after, the whole archive: 16,736 unfixed entries under NEVR-shaped names on
`SLES:15.SP6` become fixed entries under 52 rpm names; `UnfixableUnstated` drops by 16,736;
`MirroredToLeap` drops by 16,568 and `SkippedLeapMirrorSplitBuild` reports them;
`RecommendedEmptyVersionKept` is 0. The 2,077 CVEs are the ones the restored records belong
to — what a SLES 15 SP6 host with the Confidential Computing module's kernel-coco installed
was being told nothing about — not a count of findings missed on every image; a container
image does not carry a kernel, and no image in the weekly differential is affected.

**Verified.** Convert: the kernel-coco shape splits and stores fixed, the NEVR-named entry
gone; a one-hyphen id, `typelib-1_0-Vte` and `cdparanoia-IIIalpha9.8-691.22` stay as spelt,
unfixed, counted kept; a build-shaped product_id whose purl names something else is kept; a
well-formed build and a bare id beside the rule are untouched; a split build alone is not
mirrored and a mixed entry mirrors only the codestream range; a native Leap no-fix does not
take a split build's fix; the progress line carries all three counters as a triple.
Convert → real store → matcher: kernel-coco `15061.8` is found and told `15061.9`, `15061.9`
and `15061.21` are clean, the old NEVR name matches nothing; qemu `150600.3.15.1` is found,
`150600.3.20.1` clean, `15061.5.coco` found. The whole-archive run
(`TestD131_AgainstAnExtractedArchive`, opt-in via `ASSAY_SUSE_ARCHIVE_DIR`) asserts no
NEVR-shaped name remains on a folded key, no split range reached a Leap key, every split
stored its version, and nothing was kept. Mutations caught, fourteen: the verbatim-purl guard,
the dotted-release and digit-led checks (each at the caller), the split itself (the verdict
test), both counters, the split record, the mirror's skip, the mirror aliasing unfiltered
ranges, D128 lending them from a split-only twin and from a *mixed* one, the filter keeping
everything, the split entry also stored unfixed, and the D128 path counted under the split
counter. One survivor is a documented equivalent: the `version != ""` half of the split-record
guard, whose twin is `withoutSplitBuilds`' own `e.Fixed != ""`.

**Review (wf_b6d19909-404, two lenses, one refuter per finding: 5 found, 4 confirmed).** Three
of the four were test gaps the first draft's "eleven caught" did not cover: the mixed-twin
D128 lend was held by no test (reverting it to the pre-D131 line left the suite green); the
verdict harness mapped "affected, no fix" to the same `""` as "no finding", so every clean row
would have passed under a store that kept the no-fix range beside the split one; and the
equivalent mutation above was unrecorded. The fourth was the counter overlap now fixed. The
rule, the Leap exclusion, the LTSS pending path (probed: an LTSS kernel-coco splits, stores,
and is not mirrored), the rpm ordering of `15061.N` below `150600.N`, and the unchanged qemu
verdicts and `Evidence.Fixed` all held under attack.

**Remaining uncertainty.** The rule is measured on one product; a second empty-version shape
would land in `RecommendedEmptyVersionKept`, visible on the progress line, and keep the old
behaviour. Confidential Computing module builds of qemu/ovmf are still judged by the codestream
range (pre-existing). Whether the module's builds are ever installed where assay scans is not
known — the beneficiary is a host or VM SBOM, not a container image.

**Revised (QA 2026-11-02).** `packageOf`, the purl reader this rule sits behind, moved from a
regex to `pkgmeta.ParsePURL` + `pkgmeta.EVROf` so a purl's `epoch` qualifier reaches the fixed
version (D77's revision of the same date). The split rule is untouched: `ParsePURL` leaves
`pkg:rpm/suse/kernel-coco-6.4.0-15061.9.coco15sp6.1@` with the whole NEVR as its name and an
empty version, and `EVROf` never prefixes an epoch onto an empty version, so `resolveProduct`
sees the same `""` it always did and splits as before. A split build's version comes from the
product_id, which carries no epoch, so it never reaches the new `RecommendedWithEpoch` counter
either. `TestPackageOf` holds the row (`…coco15sp6.1@?epoch=1` → empty version); the D131 suite
is unchanged and green. Left open: a split build whose purl carried a non-zero epoch would lose
it, since the product_id has nowhere to spell one — none of the 16,736 does.

### The 2026-10-22 external review — six conditional defects, all reproduced, all fixed

A second external review of `0164c94` (the D131 merge) reported six defects with fixtures and
probes. Every one reproduced on that commit before anything was changed; none was already
fixed. Five became decisions D132–D136 below; the sixth was a plain bug — `--fail-on-epss=NaN`
parsed (`strconv.ParseFloat` accepts it), passed `v < 0 || v > 1` because NaN compares false
against everything, and the gate's `score >= threshold` never fired: the finding printed, exit
0, under a flag the user had set. It is refused at parse time now, with the infinities, and
exits 2 before any scan runs; 0 and 1 stay valid boundaries. The review's probes, which
asserted the *wrong* behaviour and passed, were rewritten to assert the intended result and
live in the suite (`internal/scancmd/review_2026_10_22_test.go`, `cmd/assay/epss_nan_test.go`
and the per-package tests each decision names). Mutations across the six: 29 caught, one
documented equivalent (the explicit `math.IsNaN` beside the inside-the-range check). The
response document is `docs/reviews/2026-10-22-source-review-response.md`.

### D132 — An npm alias is cataloged under its registry identity; the install path is kept beside it

**Decision.** `npmlock` reads the v2/v3 entry's own `name` field and, when it differs from the
install path's last segment, catalogs the package under that name — the registry identity —
with the purl spelt from it. The install path (`node_modules/utility-alias`) is kept as
`Location.Install`, a new field beside the lockfile's `Path`, so the report can still say
where the aliased copy lives; `Install` is part of the matcher's location key and of the JSON
report's `locations[].install`. npm 6's spelling of the same alias — the v1 entry keyed by the
alias with `"version": "npm:lodash@4.17.20"` — is read too, split on the *last* `@` so a scoped
target keeps its scope; a spec with no version part is counted with the other versionless
entries rather than cataloged under a made-up version. An entry with no `name` field keeps its
path name exactly as before.

**Why.** `npm install utility-alias@npm:lodash@4.17.20` installs lodash under
`node_modules/utility-alias`, and the lockfile npm 11.16.0 writes records `"name": "lodash"`
on that entry. The cataloger named the package by its install path alone, so the scan held a
package `utility-alias` that no advisory is written against: Evaluated 1, NotEvaluated 0,
zero findings, exit 0, with the vulnerable lodash installed and `--fail-on-incomplete` unable
to object because nothing was incomplete. The registry identity is what npm itself documents as
the package; the alias is where it was put.

**Verified.** The generated lockfile, a scoped alias and a plain entry through `Parse`; the
v1 shape with a nested alias (whose `Install` is its real path under its parent) and a
version-less spec; the whole path through `Run` with a lodash advisory fixed at 4.17.21 —
regular, v3 alias and v1 alias each one finding and exit 1 with purl `pkg:npm/lodash@4.17.20`.
Mutations caught: ignoring the v3 name, dropping `Install`, ignoring the v1 spec, splitting on
the first `@`, and the location key ignoring `Install`.

### D133 — A lineage or module-build skip applies only where its version convention holds

**Decision.** D53's Ubuntu detector (`+fipsN`, `+esmN`, `~esmN`) runs only on `Ubuntu:` keys,
the way D79's Oracle detector already ran only on `Oracle Linux:` keys. D80's module-build
detector (`module+el`, `module_el`) runs only where the ecosystem's comparer is `version.RPM`
— the registry `version.For` resolves is the authority on which versions are RPM ones, so
no second list of RPM ecosystems exists to drift. Everything else about both skips is
unchanged: reason text, `SkipCoverage`, exit 2 through `--fail-on-incomplete`.

**Why.** Both detectors read the version string and nothing else. A Go module at
`1.0.0+fips1` (legal semver build metadata) was reported "an Ubuntu FIPS build" and skipped;
`1.0.0-module+el9` (a legal semver pre-release) "a modular RPM build with no readable stream".
Each skip is `SkipCoverage` — a limit of the database, which `--fail-on-incomplete=target`
deliberately does not gate — so a vulnerable package left the scan with zero findings and exit
0 under `--fail-on critical --fail-on-incomplete=target`. A marker means a lineage only under
the convention that coined it.

**Verified.** Through `Match`: Go `1.0.0+fips1`, `1.0.0+esm1`, `1.0.0+Fips1.2` and
`1.0.0-module+el9`, npm `1.0.0-module+el9.6.0` all judged (one finding, no skip); the controls
— Ubuntu 22.04 `+esm1` still the ESM skip, Rocky 9 `module+el9` with no stream still the
module skip — held. Through `Run` with a clean sibling: Evaluated 2, one finding, exit 1.
Mutations caught: each gate removed.

### D134 — The lookup under the source identity compares the source version, whatever the binary is called

**Decision.** D41's choice of version per lookup name is now about identity, not spelling:
the lookup under `Source.Name` compares `Source.Version` when the cataloger recorded one, and
the lookup under the binary's own name compares the binary version — whether or not the two
names coincide. When they coincide, the names list dedups them into one lookup, and that one
lookup serves the source identity, because the advisory it reaches is written against the
source. Provides keep their own version (D95). Catalogers that record no source version
(apk's origin, pacman's base, rpm's SOURCERPM, which carries the binary's own) are unaffected.

**Why.** The rule was written as `lookupName != p.Name`, so a binary that *shares* its
source's name — util-linux itself, bash, every package that is its own source — took the
binary branch. With dpkg's `Source: util-linux (2.38.1-5+deb12u2)` saying the source was still
short of a fix at `2.38.1-5+deb12u3`, the binary's `1:2.38.1-5+deb12u3` sorted above the fix
on its epoch alone and the finding vanished: zero findings, zero skips, exit 0 — through the
real dpkg catalog and an image. The differently named `bsdutils` from the same source was
judged correctly the whole time, which is why the test that held D41 never saw this.

**Verified.** Through `Match`: same-name util-linux found on the source version, clean when
the source is at the fix; `bsdutils` under its own name keeps the binary version (an
advisory keyed on the binary name at its fix stays clean); the D95 provides test holds.
Through `Run` and the dpkg catalog: both `bsdutils` and `util-linux` one finding, exit 1.
Mutations caught: the old inequality restored, and the source version applied unconditionally.

### D135 — The archive is downloaded before the delta is consulted, and an archive copy newer than the delta's is kept

**Decision.** Both CSAF providers spool the bulk archive *first*, then run D129's delta, then
walk the spooled archive. SUSE's delta cutoff and the provenance's `DataAsOf` are the
`Last-Modified` of the GET response that delivered the bytes — the pre-flight HEAD is gone,
because its header and the GET's can describe different generations of a file SUSE rebuilds in
place under one URL. Each delta copy records its `current_release_date`; the walk skips an
archive copy only when the delta's copy is at least as new, and otherwise converts and emits
the archive copy *after* the delta's (last write wins with the newer one) and counts it
(`ArchiveNewerThanDelta`, "kept, D135" on the progress line). Dates absent or unreadable on
either side keep D129's skip. A resumed download whose response names a different
`Last-Modified` than the bytes already on disk is the archive rebuilt under the transfer: the
partial file is discarded and the download restarts from byte 0 rather than splicing two
generations (Red Hat's archive is dated by name, so its check fires only when both responses
carry the header).

**Why.** D129 ran the delta before the 445 MB spool so a failing delta failed fast, keyed on
a HEAD's `Last-Modified`. An archive regenerated between that HEAD and the GET carried
documents newer than the delta's copies, and the walk, trusting that a fetched copy supersedes,
dropped them: the review's fixture had revision 1 of a CVE (01:00, fixed `9.6p1-1.0`) in the
delta and revision 2 (02:00, fixed `9.6p1-1.1`) in the archive, and installed `9.6p1-1.0`
was affected by the archive alone and clean once the delta had spoken. Downloading first makes
every delta document a fetch *after* the snapshot it is compared with, so a delta copy cannot
be the older one by construction; the revision comparison then covers the one way it still
could (an individual document served stale from a cache in front of the feed). The cost
accepted: a delta that fails now fails after the spool, not before it. D129's property is
intact — the delta is still emitted before the walk, and a delta copy at least as new still
supersedes, including when it converts to nothing.

**Revised (QA 2026-11-06).** The delta pass had refused more than 20,000 changed documents
outright, on the reading that nothing but an archive that had stopped being rebuilt could
produce that many (about three weeks of the ~900-a-day drift measured 2026-08-07). On
2026-11-05 Red Hat regenerated its corpus — 20,514 documents changed that day, from every
year 1999 to 2026, each with a new "Last generated version" revision — behind a 2026-11-01
archive that Red Hat rebuilds weekly, and the 2026-11-06 publish failed on 27,679 changed
documents with the archive five days old and healthy. The count measured what Red Hat did
that week; the archive's age measures what the guard is about. Both providers now refuse an
overlarge delta only when the archive is also more than 21 days old (the three weeks the
count had stood for), and otherwise fetch it with a progress line saying how many and how old
the archive is. The cost the count was guarding is small: the 9,341 delta documents of
2026-11-05 took 5m18s, so even the whole corpus is under an hour, inside the publish job's
budget. The clock is read for the feed's health only; `DataAsOf` stays the archive's own
date (D12). Held by the stale and fresh archive cases in each provider's delta tests.

**Verified.** SUSE: with a HEAD saying 00:00, a changes row at 01:00 and the archive served at
02:00, the archive GET precedes the changes GET, the row is never fetched, openssh's fix is
the archive's `9.6p1-1.1` and `DataAsOf` is 02:00; with the row on the cutoff and the served
document older than the archive's copy, the archive copy is the last word and counted; the
D129 control (delta copy equally dated, superseding) holds; a mid-download regeneration
restarts from zero and the provenance names the new generation. Red Hat: the archive GET
precedes `changes.csv`; the newer-archive and equally-dated cases as above; the regeneration
restart. Mutations caught: always skip, never skip, a zero delta revision (both providers), the
regeneration check removed (both), and the delta cutoff ignoring the GET.

**Remaining uncertainty.** A document changed after the archive was assembled but before the
file's `Last-Modified` is in neither the archive nor the delta until the next rebuild — the
pre-existing window D129 had, a day at most. When the archive copy is the newer one and
converts to nothing, the delta's record stands until the next build (the inverse of the
D129 hole, reachable only through a stale cache). A non-zero `ArchiveNewerThanDelta` on a
nightly is the signal to look.

**Revised (QA 2026-11-20).** The archive download did not retry a 5xx or 429 in either CSAF
provider: the status was lost in formatting, so one 503 failed the build on the first request
under a message that claimed four attempts. The status now reaches the retry decision, and the
message counts the requests made. A 404 is still not retried.

**Revised (2026-12-23), an empty changes.csv is a failed download.** `changes.csv` lists every
document the feed publishes, so it is never empty. A zero-byte answer, or one of blank lines
alone, was read as "nothing changed since the archive": the build went on from the archive
alone and printed `delta: 0 changed since the archive`. Both CSAF providers now fail the fetch
with `changes.csv lists no documents; the feed lists every document it publishes, so an empty
file is a failed download and not an archive with nothing newer`. A file whose every row is
older than the archive is still an empty delta. The request has no retry in either provider,
and the archive is downloaded first, so the failure comes after that download.

### D136 — A rating the source withdraws is removed, and the publish guard tolerates exactly that many

**Decision.** `provider.WithdrawingAnnotator` is an Annotator that can also say a CVE it
returned no longer carries its rating. NVD implements it: a record the API returns with an id
and no CVSS metrics at all — Rejected, or reset to Awaiting Analysis — is withdrawn, and only
records the API actually returned are; a CVE outside the window is not mentioned and keeps
what it had. `db build` prefers that method when offered, removes only the source's own
`(CVE, Source)` key through the new `store.Writer.WithdrawRating` (a queued put for the same
CVE is flushed first, so the source's later word wins), and counts the removals that found a
stored rating as `Provenance.Withdrawn` — this build's number only, never carried forward from
a seed, zeroed on every seed copy including a ratings-only build's. `db push` reads it as
`RatingWithdrawals` on the candidate (derived from the database, never an annotation) and lets
a source's count drop by exactly that many — and never to zero, whatever the withdrawals say.
The progress line says `N returned without a score (rating withdrawn)`, and the build prints
the stored count it removed — its zero too, so a reconciliation run that found nothing is a
measurement and not a silence. The real provider's satisfaction of the interface is held at
compile time (`var _ provider.WithdrawingAnnotator = (*Provider)(nil)`), because the dbcmd
side is tested with a fake and the nvd side with a direct call, and nothing else bound them.

**Why.** A seeded build carries NVD's ratings forward (D66). A delta that returned a CVE with
`metrics={}` converted to nothing and emitted nothing, so the seed's CVSS 9.8 for it rode
forward under every later artifact while the checkpoint advanced: a critical NVD had withdrawn,
presented as current, and gating a build on it. The publish guard refusing *any* drop in a
source's count (the hole it was written for) would then have refused the fix, so the drop a
build can justify is now exactly the number of stored ratings it removed on the source's word.

**Verified.** At the call site: a seed with NVD and KISA ratings on one CVE, an annotator
that withdraws it plus a never-rated CVE plus one it rated earlier in the same run — only
NVD's rating goes, KISA's stays, the rated-then-withdrawn CVE ends absent, `Withdrawn` is 2
and the artifact-side view agrees; a seed's `Withdrawn` of 7 is 0 after a run that withdrew
nothing, after a run with no NVD annotator, and in a ratings-only build re-running another
source. At the provider, Rejected and Awaiting Analysis: the seeded NVD rating gone, KISA's
kept, the rated CVE on the same page not withdrawn, the matcher's finding carrying no NVD
rating; `Annotate` without a callback still rates. At the store: the exact key, not a prefix
(`CVE-2026-1` does not reach `CVE-2026-10`), and existence reported. At the guard: a drop
covered by withdrawals passes, one larger is refused, one with none is refused, another
source's withdrawals do not excuse NVD's, and all-withdrawn is still a vanished source.
Mutations caught, eleven: every withdrawal counted, the seed's count kept (both copy paths),
the guard ignoring withdrawals, the guard allowing zero, the artifact view dropping them, NVD
never withdrawing, `db build` ignoring the interface, the store reporting existence always,
withdrawing without flushing, and the override lost.

**What the code alone does not repair.** Ratings NVD withdrew *before* D136 are still in the
published artifact, and a nightly window re-requests only CVEs modified since the last
checkpoint — a CVE rejected in September is not modified again. One build with
`NVD_SINCE_DAYS=120` (the API's maximum window, which reaches behind the 2026-08-14 start of
the seed chain) re-returns every CVE modified since and withdraws the stale ones; its
`withdrawn` line is the first measurement of how many there were, and the publish guard admits
the drop by that number. Recorded in `docs/deferred-decisions.md` as the one operation this
review leaves to run.

### The branch's own review (wf_1e5a025c-6f2: three lenses, one refuter per finding — 16 found, 12 confirmed, 4 refuted)

Three of the twelve were one defect: D135's walk compared `!archive.After(delta)` alone, so a
zero *delta* date — a correction whose `current_release_date` was missing or unreadable — lost
to any dated archive copy, and the archive's stale record came back labelled "kept": D129's
hole through the undated side, while three comments and the decision text said the opposite.
Fixed to skip on a zero either side, with the undated-correction case now a test in both
providers. The rest: a SUSE 206 resume without `Last-Modified` had become fatal where the
generation was already known from the 200 (now read as the same generation); the same-name
D134 finding's Evidence named a version the package line never shows with no renderer
disclosing why (the Evidence now says which source version was compared and which binary
version was not); nothing bound `*nvd.Provider` to `provider.WithdrawingAnnotator` (a
signature drift kept every direct call compiling and made `db build` withdraw nothing — now a
compile-time assertion); the "stored rating(s) withdrawn" line printed only when non-zero, so
the reconciliation's measurement could be a silence; the JSON `locations[].install` write and
the "name equal to the folder is not an alias" guard were held by no test; the deferred entry's
revisit trigger cited a clamp warning the resume path never emits; and `Location.Install`'s
comment promised `--explain` something only the JSON report does. Refuted: a Red Hat resume
hazard unreachable because the download loop breaks on the status the finding assumed it
retried; two readings of the tolerance counting a rated-then-withdrawn CVE, which is the
decision as written and cannot exceed the net drop on the real path; and "no runnable path"
for the reconciliation, which `db-backfill.yml` is. Mutations after the round: 36 caught, one
documented equivalent.

---

### D137 — The published artifact is signed, and a pull verifies the signature before it writes

**Decision.** The database artifact is signed with cosign's key-based mode, by digest, after
every `db push` — `db-publish.yml` and `db-backfill.yml` sign what they pushed and self-check
the signature in the same run, `db-sign.yml` signs any digest a human pushed by hand, and the
key never leaves the repository's secrets (a human holds the private key only for rotation
and for the one retro-signature of v0.10.0's release checksums). The signature is what cosign
writes: a second tag beside the artifact, `sha256-<digest>.sig`, one layer per signature, the
base64 DER ECDSA-P256 signature over the raw simple-signing payload in the layer's
annotation, no transparency log (`--tlog-upload=false`). Verification is the standard
library's (`internal/dbcmd/trust`): the public keys are embedded in the binary via `go:embed`
under `keys/<id>.pub`, where `<id>` is the first sixteen hex characters of SHA-256 over the
PKIX DER and a file whose name is not its key's id refuses to build; `Verify` fetches the
`.sig` tag with the pull's own options, refuses more than sixteen layers unread, reads each
payload through a 64 KiB cap, checks the signature over the raw bytes *before* parsing them,
and only then requires the payload's type and digest to be the pulled manifest's. `db update`
and `db build --seed` call it after the schema check and before anything is written or
locked: an unsigned artifact is refused with the tag a mirror must copy; `db update
--allow-unsigned` installs it anyway, with a `WARNING` and `Unverified: true` in the
artifact record (so `db status` prints `signed: NO (--allow-unsigned)` and every report's
provenance carries it); a signature that is present and verifies under no trusted key is
refused regardless of the flag; a transport failure on the `.sig` fetch is reported as what
it is, never as "not signed". `--seed` has no opt-out. Release checksums are signed by the
same key (`cosign sign-blob`), the release carries a build-provenance attestation, and
`install.sh` — pinned by commit SHA in the README, rewritten by the release job — embeds the
same public keys and verifies the checksums signature with `openssl` (or `cosign`) before the
SHA-256, refusing a release without one; `ASSAY_ALLOW_UNSIGNED=1` reaches the checksum alone
only when neither verifier exists on the host.

**Why.** Everything a scan concludes rests on a database that, until now, anyone able to
write `ghcr.io/kun9497/assay-db` could replace — and the 2026-09-30 readiness review named
"the artifact is unsigned" as the first of its six blockers for offering this as a service.
Key-based over keyless because the measured cost of sigstore-go was two new modules, a
`go.sum` that grew from 30 to 384 lines, a binary that grew from 7.2 to 20.0 MB, an offline
TUF path that did not work in v1.3.0, and an identity tied to the workflow's file path; the
key-based verifier is 143 lines on the standard library, 34 KB of binary and two
milliseconds. Keys are embedded, not fetched, because a key fetched from the place the
artifact came from verifies nothing a compromise of that place cannot forge. Signing shipped
in one PR and verification in a second because three workflows build from `main` and pull:
had both landed together, every build and every customer's `db update` would have failed
until the first signed artifact existed. The installer is pinned by commit rather than by
tag or branch because a branch moves and `git tag -f` moves a tag; a commit cannot.

**Measured.** Spike A (key-based): 0 new dependencies, +34 KB, 143 lines, 2 ms per verify.
Spike B (keyless): +2 modules, go.sum 30→384, 7.2→20.0 MB, 6 ms warm, TUF offline broken.
Installer: tag URLs mutable, commit SHA immutable; api.github.com was 403 rate-limited from
the test host, `/releases/latest` redirects fine; `openssl dgst -verify` accepts cosign's
`sign-blob` DER signatures. The first production signature (`db-sign.yml` run 39748772150,
digest `sha256:7300827b…9e4c6`) verified under the embedded key with `openssl`, type and
digest bound, before the second PR was started.

**Verified.** PR 1: a real cosign v2.4.3 signature as a fixture (regenerated opt-in); the
cap stops the read (a counting transport); seventeen layers refused unread; a cancelled
context without an option; signature before parse; RSA, P-384, two-block and CERTIFICATE
keys refused; the key file names held against the embedded files; the installer's embedded
keys held against `keys/*.pub`; the installer harness (twelve cases, three Linux-only: a PATH
with no verifier refuses, `ASSAY_ALLOW_UNSIGNED=1` installs, and still refuses a tampered
archive). Nine mutations caught, one rerun after it had broken the build instead of a test.
PR 2, at the call sites first: an unsigned artifact refused before the temp file exists and
the live database untouched; a signed one installed with its key recorded; a wrong key
refused *with* `--allow-unsigned`; the opt-out installed, warned, recorded and shown by `db
status`; a 403 on the `.sig` reported as a 403; an unsigned seed refused with no flag to
offer; `--allow-unsigned` parsed in any position and never implied by `--from`; and the
dispatch from `db update` held by a run()-level test that differs only in the flag. Nine
mutations caught: each call replaced by trust, the flag excusing a wrong signature,
`Unverified` and `SignedBy` dropped from the record, `--from` implying the flag, a transport
failure spelled as "not signed", the check moved after the unpack, and the dispatch dropping
the flag.

**Remaining uncertainty.** Rotation has never been exercised end to end: adding `keys/<new>.pub`
and the installer's key block, releasing, then switching the secret, is a runbook
(`docs/DESIGN.md`), not a test. `--allow-unsigned` is recorded but not gated: a scan against
an unverified database exits as it would against a verified one, and whether CI should be
able to refuse that (`--fail-on-unverified-db`) is deferred until someone asks. The
transparency log is off, so a signature's time cannot be proven independently of the
registry; D127's artifact record carries the pull time, not the signing time.

**Revised 2026-11-17 (shipped in v0.18.4).** "Unsigned" is established only by an HTTP 404
answered to the GET of the signature tag's own manifest, on the artifact's own registry host
(`internal/dbcmd/trust/verify.go`). A 404 from an auth request, from a child manifest, or from
another host after a redirect is a fetch failure, not `ErrNotSigned`, so `--allow-unsigned`
cannot reach it. Before this, any 404 during the signature fetch read as "not signed".

**Revised (2026-12-03, QA F14 F15 H9).** Since QA 2026-12-02/03 (F14, F15, H9) the binary release is
created as a GoReleaser draft. scripts/verify-release.sh reads README.md back out of every archive
(written by a before hook, scripts/release-pins.py archive-readme, pinned to the release commit
rather than the release before it). It then runs the tagged install.sh, taken with `git show
<commit>:install.sh`, against dist/: signature, checksum, the binary, and the binary's commit. Only
then is the draft published, with GitHub's latest marker computed from the tags. A signing secret
rotated to a key the tagged installer does not carry fails before publication; a prepared rotation
passes because that release's installer carries both keys. The README/CI-example pin on main goes
through scripts/release-pins.py pin, which leaves a file whose pin names a newer release and
re-plans after a rejected push, so an older release finishing late never rolls the pins back.

**Revised (2026-12-04, release check).** The published notes are the tag's CHANGELOG.md section,
extracted by scripts/release-notes.py and handed to GoReleaser as `--release-notes`, not GoReleaser's
list of commit subjects. Before this every release's notes were pasted in by hand after publication,
and nothing carried a section's schema statements (JSON report 25, provenance sidecar 2) to the
release page. A tag whose section is missing -- `[Unreleased]` not renamed when the release is
prepared -- fails before anything is built.

---

### D138 — A failing ops workflow pins an issue, and the nightly publishes status.json

**Decision.** Five ops workflows (`db-publish`, `db-sign`, `db-backfill`, `scanner-diff`,
`release`) end with an `alert` job that runs `scripts/ops-alert.sh` on the watched job's
result. On a failure it comments on the open issue titled `ops: <workflow> is failing`, or
opens one, labels it `ops-alert` and pins it. On the next success it comments which run
recovered, unpins it and closes it. A cancelled run is alerted on as "cancelled or timed out":
a job that hits `timeout-minutes` reaches the alert job as `cancelled`, and these workflows
never cancel a running job through their concurrency group, so a cancel is a hang or a person.
A skipped run does nothing. A lookup that fails fails the alert rather than reading as "no
open issue". The issue is found
by its whole title, so a week of failed nightlies is one issue with seven comments.
`db-publish`, `db-sign` and `db-backfill` also end with a `status` job, and their alert job
watches it too: `cmd/dbstatus` reads the live tag
(digest, schema, `builtAt`, `dataAsOf` and its source, and whether the signature verifies under
the embedded keys) and writes `status.json`, which `scripts/publish-status.sh` commits to an
orphan `status` branch, served at
`https://raw.githubusercontent.com/kun9497/assay/status/status.json`. `lastRun` and
`lastSuccess` are `db-publish`'s alone; the others refresh only `published`. A tag that cannot
be read, or whose signature cannot be fetched, keeps the previous description beside
`publishedError`; `signed: false` is published only for a signature that is absent or wrong. `signed` is never omitted.

**Why.** Nothing paged anyone: two nightlies failed unseen on 2026-08-04 and 08-05, and since
D137 a failed sign step is an outage for every customer's `db update`. A customer had no signal
either: `db status` shows a date, which cannot tell "publishing stopped" from "the data is that
old". The issue reaches the maintainer through GitHub's own notifications with no secret to
configure; the status file gives a monitor one URL and one field (`lastSuccess.finishedAt`) to
alert on. The tag is read rather than the run's log because the tag is what `db update`
fetches: after a failed night it is the previous artifact, and that is the truth to publish. A
manual `db-sign` must not move `lastSuccess`, or one hand-run success would hide a week of
failed nightlies.

**Verified.** The alert script through a harness with a fake `gh` (first failure creates, labels
and pins; a repeat comments; recovery comments, unpins and closes; cancelled, skipped and an
unknown result; the exact-title match and the run URL), run in CI. `cmd/dbstatus` against an
in-process registry: a signed artifact described as signed by the trusted key, a failed run
keeping the previous `lastSuccess`, an unreadable registry keeping the previous description,
an unsigned artifact reported `signed: false` with its reason, a `db-sign` run leaving the run
fields alone. `publish-status.sh` run twice against a local bare origin: the first run created
the orphan branch, the second added a commit, and the live ghcr tag was read as signed by
`9b71ca8e11cf3bcf`. Nine mutations caught (pin dropped, cancelled alerting, recovery not
closing, prefix title match; a failure moving `lastSuccess`, an error dropping the description,
`signed:false` omitted, any workflow moving the run fields, the previous status ignored).

**Remaining uncertainty.** The alert job cannot report a workflow that never started (a
disabled schedule, an Actions outage); a monitor on `lastSuccess.finishedAt` is what catches
that, and none is configured yet. GitHub allows three pinned issues; a fourth failing workflow
is opened and notified but not pinned.

**Revised (2026-12-23), only main speaks for main.** "The next success closes it" did not say
which run. `scanner-diff` is dispatched on branches to try a change against the floors, about
forty times in two weeks, and its issue has one title. A green run on a re-band branch, which
carried its own ceilings, closed #507 while `main` was still red; a red run on a documentation
branch opened #479 about a `main` that was fine. The `scanner-diff` alert job now runs only
for `refs/heads/main`, and `internal/ciguard` holds that condition. The other four alert jobs
are unchanged: their workflows run on `main` or on a tag.

**Revised (2026-12-23), the publishing workflows run from main only.** `db-publish`,
`db-backfill` and `db-sign` can be dispatched on any ref, and each writes to the registry under
the production tag: dispatched on a branch, one would have built or signed that branch's code
there. The first step of each publishing job, before checkout, now exits 2 unless `github.ref`
is `refs/heads/main` (`this workflow publishes, so it runs from refs/heads/main only, not from
'<ref>'`). The status and alert jobs of the three run only for `refs/heads/main` as well, so a
refused dispatch writes no failure into `status.json` and opens no issue. `internal/ciguard`
holds both: every job whose effective permissions include `packages: write` must begin with
exactly that step, with no `if:` or `continue-on-error:` on it, in `.yml` and `.yaml`
workflows alike, and the status and alert conditions are compared whole. `release.yml` has no
`packages: write` and runs on a tag, so it is unchanged. The step is the dispatched ref's own
copy of the workflow: it stops a dispatch made on the wrong ref by mistake, not a ref that
edits the step out.

### D139 — A scan warns when its database was built more than seven days ago

**Decision.** After the `--db-max-age` and `--db-max-rating-age` gates and before matching,
every scan prints `warning: this database was built N days ago (date); advisories published
since are missing` and the command to run, on stderr, when `Meta.BuiltAt` is more than seven
days old. Exit code and stdout are unchanged. An undated database is not warned about.

**Why.** The published database is rebuilt nightly, so a week-old one means the caller's
`db update` stopped, or the publish did, and the scan is quietly missing a week of advisories.
Before this nothing said so unless the caller had chosen a `--db-max-age`, which has no default
on purpose (D59). The audit proposed measuring the advisory data's age; that would fire on every
Amazon Linux 2 and Debian 11 scan forever, because those feeds are dead upstream (the live
artifact's `dataAsOf` was 2025-03-06 from Amazon ALAS on 2026-10-23), and a warning that always
fires is read by nobody. `BuiltAt` answers the question this warning asks, because a pulled
database carries the nightly's build time, not the pull's.

**Verified.** At the caller: a ten-day-old database scans with exit 0, warns on stderr, and
leaves stdout a clean JSON report; a two-day-old one is silent. The boundary: exactly seven days
is silent, seven days and an hour warns, an undated database is silent. Four mutations caught:
the call removed, the boundary moved, the undated check removed, the warning sent to stdout.

**Addendum (2026-11-02).** The end-of-life catalog gets its own age. `BuiltAt` is the right
clock for advisories, but the catalog can be older than the build that carries it: a
ratings-only build with `EOL_ENABLE=0` keeps its seed's (the audit P4 closed the same day), and
the build's stderr line was the only place that said so. A scan run with `--fail-on-eol` now
warns when `Meta.EOLProvenance.DataAsOf` -- endoflife.date's own `generated_at`, D12 -- is more
than seven days before the scan, naming the date and what to run. Gated on the flag like the
"EOL unknown" disclosure, because only a caller gating on the catalog is misled by its age; not
the dead-feed hazard above, because endoflife.date is live and a current database cannot warn
forever. Undated data is not called old, and a database with no rows is the "EOL unknown" case.
Verified at the caller (ten days old warns and exits 0 with clean JSON stdout; two days, no flag,
no provenance are silent) and at the boundary (seven days silent, seven days and an hour warns).

**Revised (QA 2026-11-20).** A `--ratings-only` build stamps its own `BuiltAt` over its seed's
advisories, so a chain of them kept the warning quiet at any age. `Meta.AdvisoriesBuiltAt` carries
the seed's date through such a build and the warning reads it.

### D140 — A layer download cut mid-stream is retried, three attempts

**Decision.** `db update` and `db build --seed` unpack the database layer through
`unpackWithRetry`: up to three attempts while the failure is an interrupted transfer (an
unexpected EOF, a reset or closed connection, a network timeout), each re-requesting the layer
and rewriting the temp file from empty, with a line on stderr per retry. Any other failure fails
at once.

**Why.** The audit said `db update` had no retry. That was half right: go-containerregistry
already retries each request three times on a 5xx, a 429 or a dropped connection. What it cannot
retry is a response body cut after the request succeeded, which is how a large layer download
fails on a flaky link; one such cut failed a whole pull, and the nightly's seed pull with it. An
artifact's own defect (not gzip, a digest mismatch) is not retried, because repeating it only
triples the download.

**Verified.** A registry that sends half the layer and drops the connection: once, `db update`
succeeds on the second fetch and says so; three times, it fails after exactly three fetches and
says how many; `db build --seed` gets the same retry; a layer of garbage is fetched once and
not retried. Four mutations caught: nothing retried, everything retried, two attempts instead
of three, the seed path without the retry.

**Revised (QA 2026-10-30).** An HTTP/2 registry that resets the stream mid-body was not
retried. The read fails with net/http's unexported stream error (`stream error: ...;
INTERNAL_ERROR; received from peer`), which matched none of the checks above. Pull and PullSeed
then failed on the first GET, while a second manual run succeeded.

The registry transport now wraps every response body, and an error read from one is a
`bodyReadError`, which is retried. Tagging is by where the bytes come from, not by each
protocol's error text, and that is what keeps the artifact's own defects out. go-containerregistry
checks the digest and the size above that reader, and gzip reads its header and checksum above
it, so a corrupt layer is never tagged and still fails on the first fetch. A pull whose context
is done, by cancellation or `--timeout`, is not retried. Before this, a deadline read as a
network timeout and was retried into a context that could not succeed.

Verified over a TLS HTTP/2 test registry:
- **A reset stream.** Retried once; Pull and PullSeed both install.
- **Three resets.** Exactly three fetches, after which the previous database is byte-identical
  and no temp file is left.
- **The controls.** A corrupt layer, a cancelled pull and a pull past its deadline are each
  fetched once and not retried.
- **Mutation.** Six mutations, all caught.

---

### D141 — Every image scan discloses that application packages inside it were not checked

**Decision.** When an image scan's inventory scope reports application packages as not read
— every image scan today, and no other target kind — `Run` prints a `note:` on stderr naming
what was not checked (npm, Python, Java, Go binaries) and what to scan instead (the lockfile,
directory or binary, or an SBOM of the image), and the SARIF renderer adds a note-level
result under a declared `assay/inventory-scope` rule plus a matching notification, located at
the scanned target and fingerprinted on the rule alone, so a per-commit tag or a per-run archive
path does not close and reopen the alert on every upload. The verdict, the exit code and stdout's table and
JSON are unchanged.

**Why.** D70's gap is silent: an image whose `node_modules` or Go binary carries a Critical
scans to exit 0 with "No known vulnerabilities found" (measured: `tar` in `ubi8/nodejs-18`,
GO-2026-4337 in SLE BCI 15.6). D111 put the fact in the JSON's `inventoryScope`, which a
person reading a terminal or the GitHub security tab never sees. This is the deferral's own
small option, shipped first because the 2026-10-22 audit ranked a loud blind spot ahead of
closing it: the fixed-location probe that would actually find those packages is a separate
decision. A result, not only a notification, because GitHub code scanning displays results
and ignores notifications (the frozen-data block's reasoning, D111). Note level and not
warning, because it describes the scan's scope on every image, not a failure.

**Verified.** At the caller: an image scan's stderr carries the note with each ecosystem and
both remedies, and stdout does not; its SARIF declares the rule, carries the note-level result
and the notification; a directory scan carries neither, in table or SARIF. Six mutations
caught: the stderr note removed, the note sent to stdout, the SARIF block off, the rule not
declared, the notification dropped, the disclosure emitted for a target with no scope. The
branch review added the result's location, the stable fingerprint and the notification's level
to the SARIF test.

### D142 — Ubuntu's older FIPS builds are recognised as a lineage

**Decision.** D53's Ubuntu lineage detector matches three FIPS spellings, not one, none
of them tied to a release: `+FipsN` (as before: 22.04 userspace and 20.04's FIPS kernels),
`.fips.N` (16.04 to 20.04 userspace and a few 22.04 builds: `1.1.1f-1ubuntu2.fips.20`,
`1.1.1-1ubuntu2.fips.2.1~18.04.23.4`, `1:8.9p1-3ubuntu1.fips.0~ppa3`) and `<digit>fipsN` with
no separator (`1.0.3-2fips3`). Each spans more than one release, so none is scoped to one. The dot form requires a digit after it. ESM spellings are
unchanged. D133's scoping still applies: the detector runs only on `Ubuntu:` keys.

**Why.** The 2026-10-22 audit (A1) found a 20.04 FIPS host judged against mainline. dpkg
orders `fips` above the empty string, so `1.1.1f-1ubuntu2.fips.12` compares newer than the
mainline fix `1.1.1f-1ubuntu2.18`. The result was 0 findings and 0 skips, a clean report on a
vulnerable host, which is the direction D53 exists to prevent. The live OSV record
`UBUNTU-CVE-2024-0727` shows the dot spelling on all three releases.

**Measured.** The full Ubuntu OSV dump of 2026-10-23 (792 MB, 95.2M version strings across
every `Ubuntu*` ecosystem, counted per occurrence). The new pattern matches 4,658 more
occurrences in FIPS ecosystems, 135 distinct version strings.
It matches none of the 53.7M mainline versions and none of the 34.4M Pro (ESM) versions
beyond what the old pattern already matched. After the change, no version in a FIPS ecosystem
that mentions `fips` goes unmatched. What remains unmatched in FIPS ecosystems is almost all
kernels whose versions carry no marker (`4.4.0-1021.26` under `linux-fips`, and some 20.04
`linux-fips` builds), plus libkcapi's `0.13.0-0ubuntu1~ppa1`/`~ppa2` on 16.04. That lineage
lives in the package name, which this detector does not read. A few ESM spellings (`~esm` with no
digit, `+actuallyesm2`, `esm2` with no separator) also stay unmatched; they are outside A1
and recorded here for a later look.

**Verified.** At the caller: the audit's exact 20.04 host (`libssl1.1`
`1.1.1f-1ubuntu2.fips.12`, source `openssl`, against a mainline fix at `…2.18`) gives 0
findings and one coverage skip naming FIPS and the installed version. Before the fix it was
0 and 0. The detector table covers every live spelling plus adversarial negatives
(`.fips` with no digit, `.fipsy.2`, `.nofips.3`, `.fips-2`, `.fips.beta`). Three mutations
caught: the dot form dropped, the separator-less form dropped, and the dot form without its
trailing digit. The last one survived the first table, which led to the `.fips.beta` row.
The branch review (wf_eb4773e3-9be) added negatives for the digits around the separator-less
form (`ubuntunofips3`, `1fipsy`; two more mutations caught) and corrected the release lists
and the unmatched remainder above against the dump.

### D143 — An SPDX binary rpm takes its source from the document's relationships

*Revised by D152: the source now keeps its EVR. The "with no version" premise below was
audit finding A4, not a control.*

**Decision.** The SPDX reader builds, before cataloging, a map from each package to the
source rpm it was built from. It reads every `SRC GENERATES BIN` and `BIN GENERATED_FROM SRC`
relationship whose source end is an rpm package with `arch=src`. An rpm candidate whose own
purl names no source (no `upstream` qualifier) takes that name as `Package.Source`, with no
version, as the SPDX `upstream` path does. The matcher then compares the binary's own version,
which is the same EVR the image path's SOURCERPM records as `Source.Version` (D8, D134). An
explicit `upstream` qualifier wins. Only rpm candidates take it, and only from an `arch=src`
rpm. An edge counts only when the binary shares the source's release, or at least its RHEL
dist tag (`el9_2`). A source rpm also `GENERATES` the test-data rpms vendored in its tree, and
those share neither. The source rpm itself stays out of the inventory (D84).

**Why.** The 2026-10-22 audit (A3) found that Red Hat's own SBOMs carry the binary→source link
as a relationship, not as a purl qualifier. D84 read only the qualifier. Every binary rpm in a
Red Hat SBOM therefore had `Source == nil`, and Red Hat's advisories, written against the source
name, were unreachable. A vendor SBOM of an image reported `openssl-libs`, `krb5-libs` and
`glibc-common` clean where the image scan of the same content found them. The audit described
the edge as `GENERATED_FROM`. Red Hat's product SBOM uses the inverse, `GENERATES`, so both
are read.

**Measured.** Red Hat's `rhel-9.6.z.json.bz2` product SBOM (2026-10-23, 265,033 packages):
44,854 binary rpm packages, 970 with an `upstream` qualifier, and 44,206 reachable through a
source rpm's `GENERATES`. A source rpm also `GENERATES` the cargo, npm, Python and Go packages it
bundles (106,299 cargo and 73,748 npm edges), and binary rpms `GENERATES` Go and NuGet modules.
That is why only rpm candidates take the name, and only from an `arch=src` rpm. Of the
source-to-binary rpm edges, 43,105 share the release and 28 more share the dist tag (nodejs
builds `npm 8.19.3-1.16.19.1.1.el9_2` from `16.19.1-1.el9_2`). The 1,073 that share neither are
fixtures vendored by dnf, libdnf, rpm-ostree, libabigail, rpmlint and others (`glibc 2.17-157`,
`kernel 3.10.0-514`), which would otherwise have drawn the bundler's advisories. Parsed by the
cataloger itself, the rpm candidates (one per purl) that get an ecosystem key and so reach the
matcher went from 605 to 33,146 of 33,898 with a source. Not covered: 645 rpm entries that the
SBOM's embedded images reach only through `CONTAINS`, with no `upstream` and no `GENERATES`
edge, still get no source (recorded in `docs/deferred-decisions.md`).

**Verified.** Through `Run`: a Red Hat-shaped SPDX document (product root, `arch=src` openssl,
`openssl-libs` binary, `GENERATES`) against a database whose only record names `openssl` reports
that record on `openssl-libs`. At the cataloger: `GENERATES` and `GENERATED_FROM` both give the
source; a bundled npm package gets none; an `upstream` qualifier wins; a `GENERATES` parent that
is a binary rpm gives none; a vendored fixture gets none; a subpackage with its own release but
the same dist tag keeps its source, with no version. The `Run` test holds the advisory, the
binary and the matched source name on one decoded finding. Nine mutations caught: the call site
passing no source (caught by the `Run` test), the relationship source ignored, `GENERATED_FROM`
not read, any rpm counting as a source, non-rpm candidates taking it, the relationship overriding
`upstream`, the release guard off, the dist-tag allowance removed, and the source given a version.
The fixture guard, the keyed counts and the `CONTAINS` remainder came from the branch review
(wf_b62c1d24-f0a).

**Addendum (D160, 2026-11-09).** The note and the SARIF result are emitted whenever
`applicationPackages` is not `read` — `partial` on every image today — and say what the probes
read and where ("npm packages under usr/lib/node_modules, … and Go binaries under usr/bin, …")
and what is still not read ("Python packages and Java packages, node_modules elsewhere and Go
binaries elsewhere"), from one sentence builder the two renderers share.

**Revised (2026-12-03, QA C3).** Every qualifying edge is read, not the first. When the
release-matching `arch=src`/`arch=nosrc` edges of one binary name two different source rpms (name or
EVR), the binary is reported not evaluated with a reason naming both, sorted. It is not judged on
whichever edge the document lists first (QA 2026-12-02 C3: 12 findings one way round, 0 the other,
both counted evaluated). Edges that agree are one statement. An explicit `upstream` qualifier still
wins over the edges.

---

### D144 — Oracle Linux: a non-kernel package fixed twice for one CVE is windowed by train

**Decision.** D74's guard groups every fixed EVR by (CVE, major, package, stream) and dropped
every contributor of a group holding more than one. That drop now applies only to the kernel
family: a package named `kernel*`, the seven packages Oracle builds from a kernel's own source
(bpftool, perf, python-perf, python3-perf, libperf, rtla, rv), and any group with a UEK build
among its fixes. Every other multi-fix group is cut into trains. A train is the
`epoch:version` plus the release's leading number, because a RHEL z-stream branch keeps the
version and moves the release (glibc `2.34-60.0.3.el9_2.7` for 9.2.z, `2.34-83.0.1.el9_3.7` for
9.3). A train's boundary is its lowest fix, and a record gets one window per train in which its
own fix is that lowest one. The lowest train's window opens at `0`. Every other train's opens
at the coarsest boundary that separates it from the train below: its `epoch:version` when that
changed, else its release branch (`0:2.34-83`). rpm orders either below every build it names.
A record whose fix sits above a lower fix of the same train in another surviving definition is
superseded and emits nothing for that package. A record's entry sits in one group per CVE it
names. A dropped group outranks a windowed one, and when its windowed groups give it different
windows it keeps its own statement, `[0, its fix)`, which contains every group's window. A
group holding an EVR the RPM comparer refuses is dropped as before.

**Why.** The 2026-10-22 audit (A2) found the drop reaching ordinary packages: openssh's
CVE-2024-6387, glibc's CVE-2023-4911 and 389-ds-base's CVE-2025-2487 had no Oracle record at
all. Two fixes for one CVE are usually not a tie. Oracle's own early regreSSHion build
`openssh 8.7p1-38.0.2.el9` (ELSA-2024-12468) and the RHEL sync `8.7p1-38.0.2.el9_4.1`
(ELSA-2024-4312) are two fixes of one train. `389-ds-base 2.5.2-9.el9_5` (9.5.z) and
`2.6.1-8.el9_6` (9.6) are two trains. Keeping the highest fix, as the audit proposed, would
tell a host that installed Oracle's July 2024 openssh build to upgrade. Keeping the lowest
would call an unfixed 2.6.1 build fixed. Windows hold each host to its own train's fix. The
user chose this rule, and its non-kernel scope, on 2026-10-26. The kernel-source names and the
release-branch train came from the branch review (wf_38126279-80d): the RHEL kernel has one
version per major (5.14.0 on OL9), so a version-only train had made 611.49.1 the boundary for
an unfixed 5.14.0-687.x perf in 573 groups.

**Measured.** Oracle's live archive (2026-10-26, 10,452 definitions): 188,194 groups with two
or more fixes; 179,104 kernel-family groups still dropped; 9,090 windowed, across 1,564
packages. By shape: the same version with only the release differing, 5,164; version and minor
dist tag both differing, 1,046; version differing under one tag, 2,365 (dotnet-*, olcne
1.1/1.2, container-tools); epoch differing, 515 (qemu/libvirt, 10 for RHEL against 15 for
Oracle's KVM). The comparer refused none of their EVRs. Records went from 9,893 to 10,518 and
affected entries from 95,896 to 104,009; dropped entries from 23,634 to 14,889; 632 entries
were superseded and 1,825 kept at their own fix. ELSA-2024-12468 (openssh), ELSA-2023-12850 and
ELSA-2023-5453 (glibc), ELSA-2025-4491 and ELSA-2025-7395 (389-ds-base) now have records;
ELSA-2024-4312 has none, superseded by ELSA-2024-12468. The scanner-diff `ol9` image (pinned
digest) gave the same 59 Oracle findings before and after: a current image is above every fix
this adds. No older Oracle image was reachable from the measuring machine, so the change was
not seen on a real vulnerable image.

**Gives up.** An unfixed build between two trains (a `2.6.0` built before the 2.6.1 fix) falls
in neither window. A superseded ELSA's id is no longer in the database, and the finding names
the lower fix's ELSA. A record kept at its own fix still reports to a host on another
definition's lower fix, for every CVE it names: ELSA-2023-5453 does so for glibc
`2.34-60.0.3.el9`, which is right for the three CVEs only it fixes. The kernel family is
unchanged (`docs/deferred-decisions.md`).

**Verified.** Through the store and the matcher: openssh at `38.el9` is told `38.0.2.el9`, and
`38.0.2.el9` and `38.0.2.el9_4.1` are clean. 389-ds-base `2.5.2-8` is told `2.5.2-9.el9_5`,
`2.5.2-9` is clean, `2.6.1-3` is told `2.6.1-8.el9_6`, `2.6.1-8` is clean. glibc
`2.34-83.el9_3` is told `2.34-83.0.1.el9_3.7` while `2.34-60.0.3.el9_2.7` is clean. qemu-kvm at
epochs 10 and 15 is each held to its own fix. The RHEL `kernel`, all seven kernel-source names,
a UEK-built group and a group with an unreadable EVR are still dropped, and so is an invented
name whose group carries a UEK build. An entry with one dropped and one windowed group is
dropped, and the fix it would have superseded keeps its own window. An entry whose windowed
groups disagree keeps its own fix. Two D74/D81 tests were rewritten to the new rule. Twenty
mutations caught, among them the call site ignoring the windows, each part of the kernel
test, the orderable check, each window-start rule, the highest fix as boundary, the train
ignoring the epoch, ignoring or keeping the whole release, supersession, the conflict
fallback, the drop's precedence and a dropped carrier still superseding.

**Revised (2026-12-23), equal is by rpm's order.** Two ELSAs that fix one package for one CVE
at EVRs rpm reads as equal (`5.el9_4` and `5.el9.4`) were compared as text. Which of the two
was its train's lowest fix then hung on Go's map order, taken anew for each definition, and
the other was dropped as superseded: over 2,000 conversions of one such pair, one ELSA alone
was emitted 1,559 times, both 240 times and neither 201 times. The fixes are now read in rpm's
order, equal ones by spelling so that nothing hangs on the map; a record owns its train's
boundary when its own fix compares equal to it, and is stored under the spelling its own
advisory gives. Neither ELSA is dropped, and a host below the pair gets one finding for each.

A train is one by rpm's order too, and so is the epoch:version two trains are told apart by:
`1.0-5` and `1.00-5`, or `1.0-5` and `1.0-05`, are one train under two spellings. Told apart as
text, the train above such a pair opened at the bare version, as if the version had changed,
and its window held the build the train below had fixed; a higher fix of a train spelled the
other way was given a window of its own in the same way. The round-2 review found no such pair
in the published database it searched, and Oracle's archive was not converted again for this
change, so this closes a latent defect and moves no count that was measured.

---

### D145 — The differential's floors hold az2023 and wolfi, and read the incompleteness counters

**Decision.** Two holes in the gate's floors, both from the 2026-10-22 audit. (A8) `az2023` and
`wolfi` carried `minAgree 0` / `minFindings 0` from the 2026-08-28 seeding. They are re-seeded
from the 2026-10-26 weekly capture at D93's 85% / 2x, except where a floor measures grype's
or trivy's own database more than assay's candidate: those are cut to hold every nightly
capture since 2026-10-12, because the nightly gate judges them and a bad day in another
scanner's feed must not withhold the publish. az2023: `minAgree 90`, `minFindings 104`,
`maxFindings 246`, trivy 90 / 90 / 244 (trivy's count stood at 106 from 2026-10-13 to 10-24 and
read 122 only on 10-25). wolfi: `minFindings 32`, from its native tuples (38) because the
bare-ID bridge adds tuples from grype's GHSA coverage and moves with it; `minAgree 9`, 85% of
the native agreement of 11 measured on 2026-10-12, when grype's Wolfi data was half its later
size (35 since 10-13); its ceiling stays 148; its trivy block stays informational, because
trivy's own Wolfi count fell from 33 to 1 for one night on 2026-10-12 against the same image
digest. (A17) scandiff read `summary.notEvaluated` alone. It now also
reads `incompleteChecks` and `targetIncomplete` and holds each against an exact per-target
allowance, `maxIncompleteChecks` and `maxTargetIncomplete`, where omitted means 0, the shape
of `maxNotEvaluated`. Both are regression floors, so the nightly gate judges them.
`bitnami-legacy-pg` gets `maxIncompleteChecks 1`: Bitnami's json-c record has a bound,
`0.15-20200726.0`, that its semver comparer refuses.

**Why.** A candidate that lost every Amazon Linux 2023 or Wolfi match passed the D114 gate and
the weekly run with `ok`, the D90 shape the gate exists for. A candidate whose advisory bounds
stopped parsing reports every affected check incomplete and no finding; of what the gate read,
only the finding counts moved, and a target with a low floor does not hold those.

**Measured.** The 2026-10-26 weekly capture: az2023 123 assay tuples, 108 grype, 107 agreeing,
trivy 122 / 122; wolfi 71 / 113 / 68, of them 38 / 35 native, trivy 34 / 34. az2023 had stood
at 107 since 2026-10-13 and rose to 123 on 2026-10-25, one under its old ceiling of 124. Every
target's `incompleteChecks` and `targetIncomplete` is 0 except bitnami-legacy-pg's one. The
capture replays with exit 0 against the new file, with and without `-regressions-only`, and so
do the gate's own captures from ten nightlies, 2026-10-13 to 10-25. The 2026-10-12 nightly would
breach az2023, all four of its floors at 83: assay, grype and trivy read 83 that night, before
Amazon's 2026-10-13 advisories reached all three, so that is the data itself, which the floor is
meant to hold.

**Gives up.** wolfi's `minAgree` catches losing nearly every agreed match, not a quarter of
them, and no trivy floor guards Wolfi. Several other targets' floors were seeded months ago and
sit well under 85% of today's counts (debian12 `minAgree` 143 against 242, ubi9 350 against
634), while debian11 and mariner2 are at 85%; a re-seed of the rest needs the same per-floor
look at which scanner moves it. The floors file still accepts unknown keys, so a misspelled
floor is silently absent.

**Verified.** A test loads the committed floors file and judges every target against a
document that still catalogs the image but holds no finding; each must breach, except
cleanstart-postgres, whose honest count is zero and whose floor is `minComponents`. It failed on
az2023 and wolfi before the re-seed. Caller tests drive `run` offline under
`-regressions-only` with each counter at and over its allowance, and read both counters and
both allowances from their literal JSON spellings. Thirteen mutations caught: the call site,
either comparison made inclusive, the wrong counter or allowance in either comparison, either
breach demoted to a ceiling, each of the four JSON tags, and each target's floors returned to
zero.

**Revised (2026-12-23), the rest re-seeded, and a line that says when a floor drifts.** "A
re-seed of the rest needs the same per-floor look" was left above as given up, and D177 then
stopped judging `maxFindings`, the one breach that had made a human look at a target again. On
2026-12-22 `photon5` held `minFindings` 5 against 162 findings, `hummingbird` 2 against 190,
`alpaquita` and `liberica21` 1 against 132 and 164. That night's capture, replayed with photon5
cut from 162 findings to 8, was judged `ok` in both modes: the D90 collapse the gate exists to
stop (found by the source review of 2026-12-23 and reproduced).

The per-floor look was taken from the grype table of the 37 successful nightly gates of
2026-11-16 to 2026-12-22. Counts on a pinned image mostly grow. The largest fall below the low
of the previous fourteen captures was `ubuntu2204`'s 12.8% on 2026-12-11 (312 to 272, a real
Canonical batch), and nothing else fell more than 6%. A floor kept at 85% of the low of the
previous fourteen captures would not have breached once in 1,196 judgements.

So every `minFindings` and `minAgree` under half of the lowest count the last fourteen captures
showed (2026-12-10 to 12-22) is re-seeded to 85% of that low, D93's figure: 30 floors on 16
targets (`ubuntu2204`, `ubi9`, `rocky9`, `alma9`, `ol9`, `fedora`, `az2023`, `leap156`,
`bci156`, `alpaquita`, `liberica21`, `photon4`, `photon5`, `archlinux`, `hummingbird`,
`amazonlinux2`). A floor at or above half is left: it still stops a collapse of that size, and
every tighter floor is one more way a real upstream retraction withholds a publish. Not
re-seeded: `wolfi` and `cleanstart-postgres`, whose floors are low for the reasons recorded
above and at `Target.MinComponents`, and which now say so in a `lowFloors` string in the file;
`leap156`'s `minAgree`, because grype holds no Leap 15.6 data and the agreement is 0; and the
trivy floors, because the nightly log does not print trivy's counts and there was no history to
seed them from (assay's own count is held by `minFindings` whichever second scanner runs).

So that it is seen next time, scandiff prints `info: target=… floor=minFindings N is under half
of the M measured (not judged: re-seed it, D145)` for a set floor under half of the capture's
count, in both modes, unless the target states `lowFloors`. Information only: the re-seed stays
a human's decision.

**Gives up.** A floor at 85% of a fourteen-night low withholds a publish when an upstream
really retracts more than that in a night. It did not happen in the 37 nights measured; the
remedy is a re-band by a human, as for any floor. The trivy floors are as they were.

**Verified.** A caller test drives `run` offline in both modes: both lines, each alone, exactly
half, unset floors and a target with `lowFloors`, the exit code unchanged. A second test holds
the committed file to the measured lows: no re-seeded floor under half of its low or above it,
and the two exempt targets state their reason. Eleven mutations, eleven caught: the call site,
an unset floor speaking, exactly half counting, `lowFloors` ignored, the two lines swapped,
either floor held against the other counter, the two counts swapped at the call, one floor
returned to its old value, an exempt target's reason removed, and the JSON tag.

---

### D146 — The differential bounds assay-only tuples that carry a fix

**Decision.** A per-target ceiling, `maxAssayOnlyFixed`, on the assay-only tuples that carry a
fix. A tuple counts when it is in assay's set and not grype's, after the bare-ID bridge, and
at least one finding producing it has `fixState` `fixed`: the finding-level state, fixed
when any of its ratings names a fix, not the displayed evidence, which shows only the
rating that won on severity. It is a ceiling, like `maxFindings`: the nightly gate prints it as `info:` and the
weekly run judges it. Each target is seeded at max(2x, x + 25) of its 2026-10-26 count;
omitted means 0, and a test requires the key on every committed target.

**Why.** The 2026-10-22 audit (gap 5) asked for an assay-only ceiling. Those tuples are the
false-positive candidates that ship to customers, and nothing bounded them: an FP regression
must reach 30% to 100% of a target's findings before `maxFindings` trips (debian12 +102,
ubuntu2204 +187, ubi8n18 +4,425). The user asked for whichever option tested out, so all of
them were measured on twelve captures: the nightly gate runs of 2026-10-12 to 10-25 and the
10-26 weekly. Counting every assay-only tuple at 2x raised 20 alarms over six weekly
intervals across the 25 targets, and max(2x, x + 10) raised 9. All of them were benign
upstream batches grype had not yet picked up (BellSoft's on alpaquita and liberica21,
Amazon's on az2023). An allowlist of known tuples saw new tuples on 142 of 630 target-days.
Counting only tuples that carry a fix, at max(2x, x + 25), raised none, weekly or over any
pair of days. It trips at about 26 injected tuples on most targets, and at 504 on ubi8n18,
where 4,884 of the 5,387 assay-only tuples are Red Hat `not-fixed` and `wont-fix` statements
grype never reports. Those states are policy, not candidate false positives, and counting
them would bury the signal.

**Measured.** The 2026-10-26 counts: ubi8n18 503, leap156 189 (grype carries no Leap 15.6
data), mariner2 53, azl3 43, fedora 41, ubuntu2204 39, alpaquita, liberica21 and az2023 16
each, hummingbird 7, and 0 to 2 on the rest. Seeded ceilings run from 25 to 1,006. All twelve
captures replay with the same verdicts as before, with and without `-regressions-only`.

**Gives up.** A false-positive regression confined to the no-fix states is not bounded here;
`maxFindings` still bounds it, at its coarser threshold. The classification the audit also
asked for, saying which of today's tuples are false positives, is not done. The ceiling says
when the count moves, not which tuple is wrong.

**Verified.** Caller tests drive `run` offline on a literal assay document with seven
findings, of which two count: a fixed finding, and a fixed finding whose displayed evidence
names no version because another of its ratings carried the fix. The no-fix states (one of
them naming a version), `unknown`, and a tuple grype shares do not count. The branch review
(wf_ae5d4af9-5a3) found the first version reading `evidence.fixed`, which missed that second
case; the rule was changed, and the 2026-10-26 counts, and so the seeds, came out identical.
The ceiling breaches the weekly run, holds at its value, and is `info:` under
`-regressions-only`. The loader refuses a negative value. Nine mutations caught: the call
site, every state counted, `not-fixed` counted, shared tuples counted, the breach not
demoted, `>=` for `>`, both JSON tags, and the loader's check. A tenth, dropping a membership
check in `aSet`, was an equivalent, and the check was removed.

---

### D147 — `db status` speaks JSON, and `db` refuses what it does not take

**Decision.** `assay db status --output json` (or `--output=json`) writes one JSON document
with its own `schemaVersion` (1): path, schema, build time, the pulled artifact and its
signature state (`verified` with the key, `unverified`, or `unrecorded`), covered ecosystems,
databases, EOL coverage, and one entry per provider, rating source and enrichment source,
each with its date, count and source. Frozen keys, renames and closed topics sit on their
provider. `--output table` is the default and unchanged. Every `db` subcommand now refuses an
argument it does not take, with exit 2 and the argument named: `db status` anything but
`--output table|json`, `db ref` anything, and `db build --seed <ref>` anything after the
reference other than `--ratings-only` (which `db-backfill.yml` passes there).

**Why.** The 2026-10-22 audit listed both as cheap items before a first customer. A monitor
had no machine-readable way to ask the database's age short of parsing the table, and `db`
ignored unknown flags: `db status --output json` printed the table, exit 0, so the monitor's
parser failed on output it could not have expected, and `db build --seed <ref> --rating-only`
(a typo) built without the flag it meant.

**Rules the document keeps.** The table's: a rating or enrichment source's count comes from
the stored bucket, not its self-report, and one that ran and produced nothing keeps its row
with `records` 0; a provider's `records` is its own report for the run, as in the table, so
records carried forward from a seed (D110) are in no provider's count. Every unknown date is
left out, never written as year 1 (a freeze date can be unknown: osv leaves its `DataAsOf`
zero when any ecosystem had none, and carry-forward freezes at it). Lists are sorted and
never null, so one database gives one byte sequence. A refusal (no database, another schema) is the table's, on stderr,
with nothing on stdout. `docs/compatibility.md` lists it as a contract, and a test holds its
row to the constant.

**Verified.** Caller tests drive `run()`: `--output json` gives one document with schema and
coverage; no flag, `--output table` and `--output=table` give the table; six refusals (an
unknown flag, an unknown format, a missing value, a trailing argument, `db ref extra`, a
trailing argument to `db build --seed`, refused before any pull) exit 2 with stdout empty;
`--output=json` gives the document too.
`TestStatusJSON_TheWholeDocument` pins the document byte for byte on a fixture holding every
section.

---

### D148 — A Windows installer, verified the way install.sh is

**Decision.** `install.ps1`, run as `irm <pinned commit>/install.ps1 | iex` in Windows
PowerShell 5.1 or PowerShell 7, installs a release's `assay.exe` after the same checks
`install.sh` makes. The checksums file's signature is verified against the keys embedded in the
script, a missing `.sig` is refused, and the zip must match its line in the checksums file.
It verifies with .NET alone, so nothing is installed first and there is no unsigned fallback.
It installs to `%LOCALAPPDATA%\Programs\assay` and prints the command that adds that to the
user's PATH rather than editing PATH itself. Options come from parameters when it is run as a
file, and from `ASSAY_INSTALL_DIR` / `ASSAY_VERSION` when piped. A refusal is a terminating
error, never `exit`, so a piped install that refuses leaves the caller's window open. The
whole script is one script block invoked with its own arguments, because `iex` runs text in
the caller's scope: a top-level `param()` would overwrite the caller's `$Version` and leave
the script's functions in their session. TLS 1.2 is added to the process's protocol list only
where that list is pinned below it, and the list is put back afterwards.
`scripts/prepare-release.sh` sets its `$DefaultVersion` beside `install.sh`'s `VERSION`, and
the release job pins both README lines to the release commit.

**Why.** The 2026-10-22 audit listed "the installer has no Windows path". Releases have shipped
`windows_amd64` and `windows_arm64` zips since v0.1.0, so a Windows user's only verified path
was by hand: cosign, which Windows does not have, or `go install`. A Git Bash branch in
`install.sh` was the smaller change, but it would help only users who already have Git Bash
with openssl. The user chose the PowerShell script.

**Constraints the script meets.** Windows PowerShell 5.1's .NET cannot read a
SubjectPublicKeyInfo or a DER signature. So the key is taken from P-256's fixed 91-byte SPKI
layout, after its 26-byte header is checked, and imported as a CNG public blob. cosign's DER
`SEQUENCE { r, s }` is converted to the 64-byte r||s form by hand, accepting only canonical
DER, the encoding openssl and .NET's own reader accept: no negative integer, no redundant
leading zero, no bytes after `s`. Anything else is a refusal. The script is ASCII only,
because 5.1 reads a script without a byte-order mark in the system code page (cp949 on the
machine it was written on).

**Verified.** `scripts/install_test.ps1` is the counterpart of `install_test.sh`. It serves
fake releases signed with test keys and runs every case under both editions:
- a clean install, with the installed bytes checked;
- a tampered zip;
- rewritten assets with a stale signature;
- a deleted signature, refused by its own guard;
- an attacker's key;
- a signature that is not DER;
- the genuine signature padded inside its DER, and re-encoded with a redundant zero;
- an archive missing from a signed checksums file;
- a temp path with a space;
- key rotation, both ways;
- a version that is not a release tag;
- a keyless copy;
- the piped form, where the caller's variables, function table and TLS setting must come
  out unchanged and a refusal leaves the session alive, and a caller pinned to an old TLS
  list gets it back;
- `install.sh` and `install.ps1` defaulting to the same release;
- no `api.github.com` call.

CI runs it on windows-latest and fails if either edition is missing. Nineteen mutations
were run against `install.ps1` in two rounds. Two are equivalents, and the code says so: P6,
the SPKI header check, for every key the script carries; and Q5, adding TLS 1.2
unconditionally, which given the restore differs only during the script's own downloads.
The rest are caught, four of them only after cases were added for them (padded DER, a
redundant zero whatever the draw, the TLS restore). Run by hand against the real v0.11.0
release, the script verified its cosign signature with the production key and installed
`assay.exe` under 5.1 and 7. After the canonical-DER change, its own functions verified the
same signature again under both editions.

**Revised (2026-12-03, QA C13 H8).** Since QA 2026-12-02 C13 / 2026-12-03 H8 the extracted assay.exe
must be a non-empty file and the destination must not be a directory. The copy is staged beside the
destination and moved over it, so any refusal keeps the existing install.

---

### D150 — A signature that could not be read is not a signature that failed

**Decision.** `trust.Verify` tells three outcomes apart instead of two. A layer is invalid
only when what it carries was read and is wrong: no annotation, no key verifies, wrong payload
type or digest, over the size cap, or a blob that ggcr reports does not match its digest or
size. Every other failure to read the payload leaves the layer unread: a registry error after
the client's retries (403, 404, 503), a network error, a stream cut short over HTTP/1 or reset
over HTTP/2, a cancelled context, or an error of a kind not foreseen. The
layers are still tried in order, and any one that verifies accepts. When none verifies and at
least one was unread, the result is the new `ErrSignatureUnreadable`, never `ErrNoKeyVerifies`.
Both callers already treat any other error as a transport failure. `db update` refuses with the
registry's own error, `--allow-unsigned` cannot reach it, and it does not say the signature is
wrong. `cmd/dbstatus` keeps the previous description and records `publishedError`.

**Why.** The 2026-10-27 source review (item 3) found every `verifyLayer` error filed as "no
key verifies", including a payload blob the registry refused. The manifest case was handled,
and D138's test covered it; the blob case was not. On a 403, 404 or 503 for the blob, `dbstatus`
replaced a signed observation with `signed:false` and a fresh `observedAt`, which is the
outage signal D138 exists to raise. It also emptied `publishedError`. `db update` told the
operator the signature did not verify under any trusted key. Nothing unsigned was ever
installed, so this was a classification and reporting defect, not a verification bypass.

**Verified.** Callers first. Through `dbstatus`'s `run`, a signed artifact whose signature blob
answers 403, 404 or 503 keeps the previous signed description and records the registry's text.
Through `Pull`, the same 403 is refused with and without `--allow-unsigned`, carries the
registry's text, and says neither "does not verify" nor "not signed". At `Verify`: each status
is unreadable; an unreadable layer beside a genuine one still accepts, in either order; an
invalid readable layer beside an unreadable one is unreadable, both reasons named; a blob whose
bytes do not match its digest, or whose length is not the descriptor's, stays invalid; a stream
cut mid-body, an HTTP/2 stream reset, a context ended mid-fetch, and a registry error whose body
quotes ggcr's own wording are unreadable. The reviewer's own probe
(`status_blob_independent_test.go`), which failed three of four subtests before, passes all
four. The first version listed the transport errors it treated as unread, and the branch review
(wf_724fb3e1-bb3) found an HTTP/2 stream reset, which is none of them, still filed as invalid.
So the rule was inverted to "invalid only on ggcr's checks of the bytes it was sent". ggcr's
check types are internal, so they are recognised by their messages, and a test fails if an
upgrade changes the wording. Mutation testing ran twice. The first version got nine: seven
caught and two mutual equivalents, in clauses since removed. The inverted rule got four, all
caught, one only after the digest case was given the payload's own length.

---

### D151 — install.sh feeds the signature to base64 on stdin, and runs on a real Mac in CI

**Decision.** `install.sh` decodes the checksums signature with `base64 -d <file`, not
`base64 -d file`. The shell installer harness now runs on the macOS CI leg against the real
tools: Apple's base64, LibreSSL's openssl, shasum and BSD tar. It is portable, with no
`base64 -w0` and no `sha256sum --text`. Each case that sets environment variables runs in a
subshell and records a failure in a file. A new case, C8, puts a base64 with Apple's argument
parser first on `PATH` on every platform. Through it a genuine release installs and an
attacker's signature is still refused.

**Why.** The 2026-10-27 source review (item 2): Apple's base64 (text_cmds `bintrans.c`) takes
input only on stdin or `-i`, and a positional file is a usage error. On every Mac a genuinely
signed release failed to decode, was reported as "does not verify", and was refused. The review
showed it with a shim and Apple's source, not on a Mac. The harness was GNU-only too. Its first
run on a real Mac installed the genuine release with the fixed installer (C1) and then failed
eight cases on the harness itself. macOS's `/bin/sh` is bash 3.2 in POSIX mode, where
`VAR=x f` before a shell function keeps the assignment after `f` returns. POSIX leaves that
unspecified, and dash does not keep it. So `ABSENT`, `ASSAY_RELEASE_BASE` and
`ASSAY_ALLOW_UNSIGNED` leaked from one case into the next.

**Verified.** C8 fails on the unchanged installer and passes after the fix, on Windows Git Bash
and in CI. On macOS-latest the whole harness passes after the subshell change: clean install,
tampered archive, stale, deleted and attacker signatures, a space in the temp path, no verifier
on `PATH` (refused, and with `ASSAY_ALLOW_UNSIGNED=1` the SHA-256-only path), key rotation, and
C8. The signature check is not weakened. No case installs without a verified signature unless
`ASSAY_ALLOW_UNSIGNED=1` is set and no verifier exists, as before.

---

### D152 — An SPDX source relationship keeps the source's EVR (revises D143)

**Decision.** A binary rpm that takes its source from a `GENERATES` / `GENERATED_FROM` edge
(D143) takes the source's EVR too. The EVR is the source purl's own `@version` with its `epoch`
qualifier prefixed when present and non-zero. That is the rule binary rpm purls already used,
now shared as `pkgmeta.EVROf`. The epoch is never borrowed from the binary or guessed, and a
source purl with no epoch qualifier gives none. The matcher is unchanged. It already compares
a lookup under the source's name against `Source.Version` when there is one (D41), and against
the binary's own version otherwise. Everything else D143 decided stands:
- which edges count;
- that an explicit `upstream` qualifier wins, still name-only;
- that only rpm candidates take a source;
- the binary-name, source-name and versioned-provides lookups.

**Why.** D143 kept the name and dropped the version, on the premise that the image path's
SOURCERPM records the same EVR. That premise is audit finding A4: rpmdb fills `Source.Version`
with the binary's EVR, which is a defect, not a control. A subpackage's version is often not
its source's, so with the name alone a source-name lookup compared across namespaces. The
2026-10-27 source review (item 1) showed it both ways:
- **A false positive, on real data.** In Red Hat's CSAF document for CVE-2023-23920, converted
  by this provider, nodejs is fixed at `1:16.19.1-1.el9_2` and npm at
  `1:8.19.3-1.16.19.1.1.el9_2`. An SPDX npm built from that nodejs reported one Medium finding
  through nodejs, because npm's 8.19.3 was compared with nodejs's 16.19.1 fix.
- **A false negative, synthetic.** Fedora's mod_ssl carries epoch 1 and its source httpd none.
  `1:2.4.62-1.fc40` sorted above an httpd fix of `2.4.63-1.fc40`, and the scan returned exit 0
  with nothing incomplete.

**The namespace question.** The source EVR is right only if a record under the source's name
describes the source's versions. Fedora Bodhi's fixed versions are source NVRs (D75). Red
Hat's fixed lists name binary rpms with an arch as well as the `.src`, so a record under a name
can come from the binary of that name. In the real CVE-2023-23920 document, every
same-platform pair of a `.src` and the binary sharing its name carries the same EVR (7 of 7,
once module-stream builds are set apart). That is one rpmbuild, and D80 keeps module entries
off non-modular packages. The source EVR is therefore the right counter for a lookup under the
source's name.

**Not in scope: A4.** The image path still records the binary's EVR as `Source.Version`
(`rpmdb/header.go`), because SOURCERPM is a filename with no epoch. Correcting it needs the
epoch from elsewhere, or a decision not to guess it. That is a separate change with its own
measurement over real images. This decision fixes only what the SPDX document states
explicitly.

**Verified.** Through `Run`:
- the fixed npm builds report nothing (exit 0);
- npm built from a nodejs short of the fix is reached through nodejs on the source's EVR
  (exit 1);
- mod_ssl from httpd is reached through httpd (exit 1).

With Red Hat's real document (testdata, sha256 `9f6b64f0…`): no finding and no skip on the
fixed builds, and one finding on the builds before the fix. At the cataloger:
- the D143 test that required an empty source version now requires `1:16.19.1-1.el9_2`;
- the source epoch is the source purl's only (none, 0 and 2, never the binary's 1);
- an `upstream` qualifier still wins, name-only;
- a versionless source gives no EVR.

The reviewer's three probes, written to pass on the bad behaviour, now fail on it. Six
mutations, all caught; the sixth (a bare `1:` from a versionless source) only after its case
was added.

**Revised (QA 2026-11-02).** "An explicit `upstream` qualifier wins, still name-only" no longer
holds in its second half: the qualifier's Source now carries the SRPM's version-release too, and
its epoch is placed by D153's rule over the document (D83's and D153's revisions). It still
wins over the relationship. `TestParse_A3_UpstreamQualifierWinsOverTheRelationship` asserts the
qualifier's own version-release, at `-17` against the relationship source's `-18`, so the two
cannot be confused.

---

### D149 — An LTSS fix replaces a mainline no-fix instead of being shadowed by it (revises D91)

**Decision.** D91's tie-break keeps a mainline entry over its LTSS twin for the same release and
package only when the mainline entry carries a fixed version. When the mainline side says only
"affected", the LTSS fix replaces that range on the SLE key. This covers a `known_affected` entry,
or a `recommended` entry with no version to compare, which `store` already reads as affected. The
key then carries the fix and no "affected at every version" range beside it, which would still
match the fixed build. An LTSS entry with no version of its own is still shadowed. An SLE
`known_not_affected` is still not stored (D125 reads that bucket for Leap only), so it neither
competes with nor blocks an LTSS fix, as before. A replaced no-fix range's stated reason
(usually no_fix_planned on the EOL'd product) goes with it, and the drop is counted as D128
counts its own. Two counters print on the sync line: `LTSSFixReplacedMainlineNoFix` and
`LTSSFixReplacedWithReason`.

**SLE keys only.** Leap never ships an LTSS build. The Leap passes (the D108 mirror, D125 and
D128) therefore read a replaced key through `leapView`, which gives the entry as it was before
this decision: the mainline no-fix range with its stated reason. The first version let the LTSS
fix cross. That lifted D125's decline over SUSE's own Leap `known_not_affected` and flagged every
Leap image with the package (branch review wf_18101bb4-1e1, cve-2025-61144's libtiff6 shape).

**Why.** The 2026-10-22 audit (A5). When a service pack leaves general support, SUSE's documents
keep the EOL'd product in `known_affected` beside the SP-LTSS recommended fix. D91 had assumed the
shadow case was fix against fix. In this shape it dropped the only fix, so an LTSS image with
the fix installed (`php8-8.2.35-150600.3.39.1` on 15 SP6) was reported "affected, no fix
available". The audit found 167 such shapes in the 400 most recent documents. D91 cited grype's
vunnel as using the identical rule. That is vunnel's legacy OVAL path, now off by default. Its
CSAF parser (default since 2026-09-23, `_borrow_ltss_fixes_into_plain`, vunnel `3dd80d6`)
does what this decision does on the SLE side: a plain no-fix, declared won't-fix included, is
overwritten by the LTSS fix, and a plain real fix wins. One difference: a plain "not affected"
outranks the LTSS fix there, while assay does not store SLE not-affected at all (pinned by
`TestConvert_D149_SLENotAffectedDoesNotCompete`).

**Measured.** SUSE's live CSAF archive and delta on 2026-10-27, 72,934 documents, converted with
and without this change:
- 14,731 mainline no-fix entries now carry their LTSS twin's fix, 5 of them with a stated reason
  dropped. By key: SLES 12 SP5 4,895, 15 SP5 2,822, 15 SP6 2,469, 15 SP4 2,124, 12 SP4 1,477,
  12 SP2 619, 15 SP1 143, 15 SP3 119, 15 SP2 61, and 1 each on 11 SP1 and 12 SP3. It is every
  service pack with an LTSS track, not SP6 alone.
- D91's shadow counter fell by exactly that number, from 583,925 to 569,194.
- Entries with no fix available fell by exactly that number too, from 765,479 to 750,748, and
  ranges with a fix rose by it.
- Every Leap counter (D108 mirrored, native-wins, D125, D128) is identical with and without the
  change.

**Gives up.** A host on the same service pack without an LTSS subscription now reads "fixed in"
an LTSS build its channel does not ship. The verdict does not change: its installed build is
below that fix, as it was below "every version". Only the claim that a fix is available
changes. vunnel's README states the same trade: "We would rather sometimes advertise a fix
that turns out to be paywalled than emit that false negative." Leap is not affected by this.

**Verified.** Through `convert`, with the archive's own shapes:
- a mainline `known_affected` beside an LTSS fix gives exactly one fixed range;
- with `no_fix_planned` on the mainline side, the dropped reason is counted and no won't-fix
  remains on the SLE key;
- LTSS and mainline both no-fix stays shadowed;
- a versionless mainline `recommended` yields;
- a versionless LTSS `recommended` does not replace;
- an SLE `known_not_affected` neither competes nor blocks;
- D91's own test (a mainline fix shadows the LTSS one) still holds;
- the progress line names both counters.

On the Leap side, for a replaced key:
- a Leap `known_not_affected` still declines the mirror;
- the mirror carries the no-fix range, with the mainline's won't-fix;
- a native Leap no-fix is not given the LTSS build.

Mutation testing:
- Against the SLE rule, nine mutations: eight caught, and one, dropping the reason-category
  test, is an equivalent because `remedy` holds only those two categories. The code says so.
- Against `leapView`, six: five caught, and the sixth broke the build and is the same path as
  the second.

**Revised (2026-12-23), measured and left as it is: an LTSS product listed as affected beside
its own fix.** The source review of 2026-12-23 read "an LTSS entry with no version of its own
is still shadowed" as a silent miss in one combination: the LTSS build under `recommended`,
the bare LTSS package under `known_affected`, and the EOL'd mainline product under
`known_affected` as well. The LTSS fix replaces the mainline entry, and the LTSS product's own
"affected" is then dropped as shadowed by the entry that was just replaced. Without the
mainline line the same document stores the fix and an open range beside it, which D163 reads
as the vendor's "still affected".

It was built and measured before deciding. On SUSE's archive of 2026-12-23 (81,880
documents), keeping the LTSS statement adds an open range to 1,602 entries in 276 documents:
SLES 12 SP4 657, 15 SP6 310, 12 SP5 221, 15 SP1 153, 15 SP4 91, 15 SP5 69, 15 SP2 56, 15 SP3
45; 112 of the documents are CVEs of 2020. Each was then held against SUSE's own CVE page, 316
(CVE, release) pairs. On none does the page call the package Affected or In progress on the
LTSS product. For 273 pairs every row of the LTSS product reads Released, Already fixed, Not
affected or Unsupported. For the other 43 the product has one Affected row and it is another
source package (`kernel-source-azure` beside `kernel-default`, `netty3` beside
`netty-tcnative`, `postgresql13` beside `postgresql10`). Nor is it how SUSE writes a fixed
product in general: of 504,619 LTSS fixes on a key no mainline entry covers, 5 carry the bare
id as well.

So in this combination the bare LTSS id is the same listing this decision exists for, and it
stays shadowed. Storing it would have reported 1,602 released builds as affected at every
version, against the vendor's own page each time. The change was not merged.
`TestConvert_D149_AnLTSSListedAffectedBesideItsOwnFixStaysShadowed` now holds the combination,
with the document it was first seen in (docker `20.10.9_ce-156.1` on 15 SP1-LTSS,
CVE-2021-41089).

**Gives up (2026-12-23).** A document in which the LTSS product is truly still affected after
a first build, with the EOL'd mainline product listed beside it, cannot be told from the above
by the document alone and is read as fixed. None was among the 316 pairs measured. The
measurement is of one day's archive; SUSE's CVE page is what the shape should be held against
again if it is ever reported.

---

### D153 — An image's rpm source lookup compares the SRPM's EVR, with the main package's epoch

**Decision.** For a package read from an image's rpmdb, `Source.Version` holds the source rpm's
EVR, not the binary's. The version-release is the SOURCERPM filename's. The filename carries no
epoch, so the epoch comes from the first of these that exists:
1. The installed package named like the source and built from the same SOURCERPM: the spec's
   main package, which carries the spec's top-level Epoch.
2. The most common epoch, the lower on a tie, among the installed packages from the same
   SOURCERPM whose version-release is the SRPM's. A subpackage that keeps the spec's version
   keeps its Epoch, and one with an Epoch of its own (mod_ssl's `Epoch: 1`) is outvoted.
3. The package named like the source from another build (a partial update). It comes after
   step 2, so an Epoch bump between the two builds cannot lend the new build the old epoch.
4. The binary's own epoch, as before.

For Azure Linux keys (CBL-Mariner's included) and Photon keys, the source version carries no
epoch at all. Their feeds write none that can be used: Azure writes `0:` on every fix and
Photon writes nothing. An epoch on the source side would otherwise sort perl-Errno, and perl
itself, above every fix. A SOURCERPM that does not parse leaves the binary's EVR. `rpmdb.ResolveSourceVersions` does this
once the whole database has been read, called from `catalogFromImage` for all three backends.
The matcher is unchanged: a lookup under the source's name already compares `Source.Version`
(D41). VEX keeps its own source comparison, the SRPM version with the binary's epoch, which errs
toward reporting.

**Why.** The 2026-10-22 audit (A4): `toPackage` set `Source.Version` to the binary's EVR. D143
then relied on that as a control, which D152 corrected for SPDX. Three shapes are wrong on real
images:
- mod_ssl `1:2.4.62` built from httpd `2.4.62` sorts above every httpd fix: a silent false
  negative on source-keyed feeds (Rocky's OSV, Fedora's Bodhi).
- perl's subpackages carry their own versions at epoch 0 while perl is at epoch 4, so `1.80-484`
  sorts below every perl fix and never clears.
- npm `1:8.19.3` is compared with nodejs fixes.

The user chose the rule from a measurement against the alternatives. The SRPM version with no
epoch made a permanent false positive of every epoch'd package. The binary's epoch left both the
mod_ssl miss and the perl false positives. Turning the lookup into "not evaluated" without a
main package added tens of incomplete checks per image. The sibling fallback was the user's
second call, after it was validated on the data.

**Measured.** 19 real images, by an overlay over `catalogImage` (2026-10-27):
- The base targets are almost untouched; ubi8/nodejs-18 has 5 affected packages.
- 92 perl subpackages on ubi9/perl-532 have the reverse epoch shape.
- mod_ssl has the binary-epoch shape on Fedora's and UBI9's httpd images.
- The sibling rule matched the main package's epoch in 338 of 338 SRPMs where the main package
  was installed. Taking the lowest sibling epoch instead got perl wrong, because perl-doc is
  epoch 0. Checked per subpackage instead (each subpackage, against its own SRPM's main
package), the vote matched in 710 of 710 cases.

Scanned with the published database, before and after:
- ubi9/perl-532: 8,731 → 8,389 findings. 282 perl-* findings through perl and 60 npm findings
  through nodejs are gone, and none were added.
- ubi8/nodejs-18: 6,764 → 6,718. npm 40, perl-Errno and perl-IO 6 gone, none added.
- ubi9/httpd-24: unchanged. Red Hat's feed names mod_ssl itself, which masked the miss.
- The Fedora httpd image is Fedora 42, which the nightly does not fetch, so mod_ssl's Fedora
  miss is held by the test rather than shown on data.

**Gives up.** With neither the main package nor a sibling at the SRPM's version-release
installed, nothing on the image states the source's epoch. The binary's is used, and a source
epoch above it still reads as below the fix: a false positive, pinned by a test. SBOM paths are
not changed here: an upstream-qualified purl still gives the binary's EVR, and D152 covers
SPDX relationships.

**Not in scope, recorded as a hazard.** Azure Linux's OVAL writes epoch `0:` for every fix and
Photon's feed writes none. For a package whose lookup goes through its source (its name is the
source's, or it is a subpackage), this decision drops the epoch on those keys, which is
correct for those feeds. A binary looked up under a name of its own still compares its own
epoch, and may never sort below a fix. Measured the same day on the published database, the
real base images and every Photon 3.0, 4.0 and 5.0 spec: no such binary was found. Azure
Linux names source packages only. Of the two epoch'd Photon specs named in the feed,
ImageMagick is named only as its own source, and nginx lists its subpackages in nginx's own
advisories, which the source lookup reaches. Both shapes are held through `Run`;
`docs/deferred-decisions.md` keeps the numbers and the revisit trigger.

**Verified.** Through `Run` on a docker-archive image with an ndb rpmdb, whose fixture builder
now writes EPOCH, against source-keyed records:
- mod_ssl is found through httpd's fix;
- perl-B and npm are clean at their sources' fixed builds;
- with httpd-core and httpd-filesystem but no httpd, mod_ssl is still found;
- with perl-interpreter but no perl, perl-IO is clean;
- with neither, the residual false positive is pinned.

Unit tests hold:
- each step of the order, where the steps disagree;
- the most common epoch over the lowest;
- the tie-break;
- no epoch on Azure Linux and Photon keys;
- an unparsable SOURCERPM;
- a package with no Source.

The branch review (wf_8d3f5559-cf7) found the image fixtures agreeing on every step. Rule 1
could be deleted with the suite green, and the stated mutation tally predated the sibling
step. It also found two behaviour defects:
- rule 1 matched by name across builds;
- on Azure Linux, perl's epoch reached every subpackage.

Both are fixed, and the mutation table was re-run from scratch: fourteen mutations, all
caught. They cover each step removed or reordered, the vote taking the lowest, the tie taking
the higher, the version-release filter, both epochless prefixes, the call site, the
unparsable and nil guards, and the SRPM version-release ignored.

**Revised (QA 2026-11-02).** "SBOM paths are not changed here: an upstream-qualified purl still
gives the binary's EVR" described the defect QA finding #1 then confirmed, not a boundary. The
SBOM catalogers now set `Source.Version` to the SRPM's version-release and keep the file name as
`Package.Upstream`, and `decodeSBOM` runs `ResolveSourceVersions` over the whole document for
both readers, so a syft SBOM of an image and the image itself place mod_ssl's epoch the same
way: httpd's. The residual is this decision's own: a document holding mod_ssl and nothing else
from its SRPM keeps the binary's epoch (step 4) and the httpd fix stays hidden, pinned by
`TestRun_SBOMLoneRPMSubpackageKeepsItsOwnEpoch`; an SPDX `GENERATES` edge states the source's
epoch and has no such gap (D152).

**Revised (2026-12-03, QA H1).** every candidate (same build, siblings, same name) is drawn from the
package's own ecosystem key, one release. An SBOM listing several releases built from one SRPM file
name no longer lends one release's epoch to another. Image rpmdbs are one release and are
unaffected.

---

### D154 — At the same version a close sorts before an open; a window that opens and closes at one version is judged on its own

**Decision.** `InRange` still sorts a range's events and walks them, as OSV's reference
algorithm does, with two changes:
1. **Degenerate windows come out first.** A window is the run of events from one `introduced`
   to the next, in file order, and its close is the first `fixed` or `last_affected` in that
   run. When the close compares equal to the open, the pair is taken out of the walk and the
   window is judged on both of its own bounds: at or above the open (`atLeast`, so the
   sentinel stays negative infinity), and below a `fixed` close or at or below a
   `last_affected` one. Under a comparer whose equality is transitive, that makes `[X,X)` hold
   nothing and `[X,X]` hold X. A taken-out window is consulted only when the walk found
   nothing, so a version inside a wider window keeps that window's evidence. Evidence names
   the advisory's own spelling of both bounds.
2. **At the same version a close sorts before an open.** The rank is by event kind, which
   keeps the comparator a strict weak ordering whenever the comparer's equality is
   transitive.

`splitDegenerate` and the tie rule in `sortEvents` live in `internal/version/rangeeval.go`.
The matcher is unchanged.

**Why.** The 2026-10-22 audit (A7): `sortEvents` ordered by version only, and a tie between
one window's close and another's open fell to file order. With the later window listed first
(`introduced 2.0, fixed 3.0, introduced 1.0, fixed 2.0`), its open sorted before the earlier
window's close. The close shut the window just opened, so every version inside it was judged
clean with empty Evidence, while the same events in order returned affected. OSV does not
require sorted events.

The obvious fix, a close before an open at a tie, breaks degenerate windows. Ordered close
first, `[X,X)` and `[X,X]` both open at X and never close: a false positive on every version
from X up. Ranking each tie by which window its events belong to fixes both shapes. But two
degenerate windows at the same version then form a cycle, and that is not a valid sort order.
Taking the degenerate windows out first leaves only ties between different windows, which the
kind rank orders. The user chose this over pairing windows in file order without sorting
(wrong when a close precedes its own open, which OSV allows) and over recording the defect as
a hazard only.

The first version judged a taken-out window by equality with its close alone. The branch
review (wf_6ce5dff7-2de) showed that this is wrong under Bitnami's comparer, whose bare
`1.0.0` equals every revision of it while `1.0.0-1` sorts below `1.0.0-3`. `[1.0.0, 1.0.0-3)`
holds `1.0.0-1`, and the first version dropped it: a new latent miss. It also matched
`1.0.0-1` against `[1.0.0-3, 1.0.0]`, a false positive. Judging both bounds fixes these. It
also keeps the advisory's spelling in the evidence, and surfaces an unreadable installed
version as an error when every window of a range is taken out. Both were lost in the first
version.

**Measured.** On the published database (2026-10-27), 14,641,480 non-git ranges.

By the code's own rule (comparer equality), 888 windows are taken out:
- 244 empty: Bitnami 239, fifteen of them spelled differently, such as golang's
  `1.24.0-0` / `1.24.0`; crates.io 5.
- 644 single-version: Bitnami 624, Packagist 20.

Ties between different windows after the split: 74 (Bitnami 73, PyPI 1), every one listed in
order. The defect had no live instance; it is a latent miss on valid input. A survey by string
identity also counts 49,170 `last_affected` ties in Bitnami's liferay records. Those are ties
between repeated degenerate windows, and the split takes them out.

A whole-database differential found no change in any verdict or any error. It judged each of
the 536 ranges that hold any tie at every one of its own bounds, on main and on this change,
2,892 judgments in all. The change cannot touch a range without a tie, because nothing is
taken out and no tie is ranked. 255 results that were not affected changed only the evidence
fields left over from the walk, which nothing reads on a miss.

**Gives up.** Which close belongs to which open is read from file order. On a malformed
window the pairing is a guess. The published database has such windows: 392 closes below
their own open (Alpine 380) and 123 windows with two or more closes (Alpine 100, PyPI 23).
Under both mutations that change the pairing, the differential still showed no change in any
verdict. Bitnami's comparer also has non-transitive equality, so no tie rule gives its events
a consistent order. That was so before this change.

**Verified.** In `internal/version/rangeeval_ties_test.go`:
- **The cross-window tie** for `fixed`, for `last_affected`, and for a point window at a
  close. Each is listed both in reverse and in order. The reverse-listed cases were red before
  the change.
- **Degenerate windows keep their meaning:** an empty window, a point window, a repeated point
  window, Bitnami discourse's empty newest window, an empty window over a close, and a point
  window inside a wider one.
- **Sentinel-opened windows:** the PEP 440 sentinel window `[0, 0.0)` still holds `0.dev0`.
- **Taken-out windows are judged on both bounds**, under Bitnami's comparer.
- **The evidence keeps the advisory's spelling.**
- **An unreadable installed version is an error naming the target** when every window is
  taken out, and at a sentinel-opened window's close.

Fifteen mutations against the final code. Twelve were caught:
- the tie rule removed, or reversed;
- the split not applied;
- the taken-out windows never judged;
- the split blind to `last_affected`;
- the open bound not consulted;
- taken-out windows overriding the walk;
- every taken-out window made inclusive, or none;
- either comparison error swallowed;
- the evidence spelling its open as its close;
- the inclusive flag inverted.

Two survivors are equivalent on well-formed windows and documented in `splitDegenerate`:
looking past the next `introduced`, and pairing every later close. The differential shows no
change in any verdict under either.

Two earlier parts were removed as equivalents:
- the sentinel's exclusion from the split, because `atLeast` already reads it as negative
  infinity;
- a validation pass before the split, because `sortEvents` validates the same bounds.

**Revised (QA 2026-10-30).** File order still left a single-version window in the walk when
the range listed both opens before both closes: `[introduced 1, introduced 3, last_affected 1,
last_affected 3]`. Neither open had its close before the next `introduced`, the sort read the
range as `[1, 3]`, and 2.0.0 was affected (4.0.0 in another order). OSV only recommends
sorted events.

After the file-order pass, `pairByVersion` walks the remaining events in version order and
tracks whether a window is open just below each version X:
- **No window open below X.** A close at X can end only an open at X, so each open at X takes
  one, and the pair is judged on its own.
- **A window open below X.** One close is left in the walk to end it, which is this
  decision's tie rule for windows that meet, unchanged. Only the closes beyond it pair.

The pass changes nothing that file order already paired, and the evidence for windows that
meet is unchanged.

Verified:
- **Every ordering.** All 24 orderings of six four-event ranges give the same verdicts. The
  ranges are two single-version windows, an empty and a real window, two empty windows, an
  empty window above a closed one, and the two controls.
- **Through `Run`.** An SBOM scan of 2.0.0, 3.0.0 and 4.0.0 finds 3.0.0 alone, opens-first
  and in order.
- **The published database.** Of 2026-10-27, 536 tied ranges were judged at 2,892 bounds. The
  output was byte-identical before and after.
- **Mutation.** Seven mutations, all caught:
  - the call removed;
  - the reservation removed;
  - the state never set, or always set;
  - groups of one;
  - the walk unsorted;
  - any close taken.

One limit remains. Where a file lists [X,X) as its own window inside two windows that meet, the
evidence for a version below X names [open, final close) rather than [open, X). That has been
so since D154; the verdict is the same.

---

### D155 — A gem's platform is not part of its version

**Decision.** An installed gem is compared on its version alone, without the platform a native
build carries. The PURL keeps the input's own spelling.
- **Gemfile.lock** follows bundler's own grammar (`lockfile_parser.rb`, `NAME_VERSION`). The
  version is the text up to the first hyphen, and the platform is the rest. `specLine` returns
  both. The version goes to `Package.Version`, and the whole locked text goes into the purl.
- **SBOMs**, CycloneDX and SPDX alike, run a `pkg:gem` version through
  `pkgmeta.InstalledGemVersion`. It drops the suffix after the first hyphen only when the
  whole suffix is a platform. Either the purl's own `platform` qualifier names it, or it is a
  CPU RubyGems writes followed by an operating system that Ruby's own
  `Gem::Platform#initialize` patterns recognise (linux, darwin, mingw, mswin, java, freebsd,
  wasi and the rest), or it is a bare operating system (the legacy `java` form). A hyphenated
  prerelease is not a platform, even with one after it (`3.0.0-rc1`, `3.0.0-rc1-arm64-darwin`).
  It is left as written, so it still sorts below its release.
- The `Gem` comparer is unchanged.

**Why.** The 2026-10-22 audit (A6): `specLine` kept `nokogiri (1.13.8-x86_64-linux)`'s
platform in the version, on the reasoning that the comparer owns equivalence (D9). The Gem
comparer follows `Gem::Version`, which rewrites a hyphen to `.pre.`. `1.13.8-arm64-darwin`
therefore sorted as a prerelease below 1.13.8, and the underscore in `x86_64` made the version
unreadable. So:
- an advisory introduced at the installed version found nothing;
- one fixed at it was a false positive;
- every comparison against an x86_64 build was an incomplete check.

syft writes the same text into an SBOM's version and purl, so SBOM scans had the same defect.

The platform is not a version, by RubyGems' own definition. `Gem::Version` turns any hyphen
into `.pre.`, so a real gem version never holds one, and bundler splits there. That makes the
lockfile split exact.

Stripping in the comparer instead, as grype does with a CPU-name list, was rejected.
Advisories spell prereleases with a hyphen too: 10 range bounds among the 78,698 RubyGems
version strings in the published database of 2026-10-27, such as `7.0.0-rc3` and
`1.4.0-beta.1`. And the comparer would be cleaning its input, which
D9 keeps it from doing. The user chose the lockfile-and-SBOM scope over the lockfile alone and
over the comparer.

The purl keeps the platform for D121's reason: a VEX statement written against a syft SBOM
names that purl.

**Measured.** rails/rails's own `Gemfile.lock`, scanned with the published database on main
and with this change:
- 130 incomplete checks became 0.
- 102 findings became 126:
  - 26 new findings on the x86_64 builds whose every check had been incomplete (nokogiri 20,
    sqlite3 6);
  - 2 false positives gone (nokogiri 1.19.1 on aarch64 and arm64, against GHSA-wx95-c6cv-8532's
    fix at 1.19.1).
- Nothing else changed.

**Gives up.** An SBOM gem version keeps its suffix when its purl carries no `platform`
qualifier and the suffix is not a known CPU followed by an OS that `Gem::Platform` recognises.
A CPU outside the list stays a version, too. Ruby's `java` pattern, `^java`, has no end anchor,
and the Go pattern keeps that, so `1.0.0-javascript` reads as java, as it does in Ruby. A gem
inside a container image is still not read at all (D70).

**Verified.**
- **The lockfile through `Run`:** `TestRun_A6_GemfileLockPlatformIsNotPartOfTheVersion`
  covers an advisory introduced at the installed version, one fixed at it, an x86_64 build,
  and a prerelease.
- **CycloneDX and SPDX through `Run`:** `TestRun_A6_SBOMGemPlatformIsNotPartOfTheVersion`
  covers the same shapes, plus a platform known only through the purl's qualifier.
  `TestRun_A6_CycloneDXVersionFallbackLosesThePlatform` holds a purl with no version, whose
  version comes from the component.
- **Lockfile parsing:** `TestSpecLine` and `TestParse_NativeGemVersionAndPURL` hold the
  version and the purl.
- **The helper's branches:** `TestInstalledGemVersion` covers the ones the scans do not reach.

The branch review (wf_257e6542-a9a) found four problems:
- a prerelease followed by a platform lost its prerelease (`1.0.0-rc1-arm64-darwin` read as
  `1.0.0`), now held by requiring a known CPU;
- the CycloneDX fallback was untested;
- the report category named here as "not evaluated" was really incomplete checks;
- the advisory-bound count was mislabelled.

All four are fixed.

Sixteen mutations were run, and all were caught. One test was added for the lockfile purl
dropping its platform, which had survived. The mutations were:
- the lockfile keeping the platform;
- the purl dropping it;
- either SBOM call removed, or its qualifier dropped;
- no OS recognised, or every suffix treated as one;
- linux or darwin missing;
- the qualifier ignored;
- an empty core accepted;
- the legacy bare-OS form unread;
- the CPU read as the OS;
- any CPU accepted;
- CycloneDX stripping before its fallback.

---

### D156 — A CVSS v2-only rating is banded from the v2 base score, as a fallback only

**Decision.** `severity.HighestDetail` scores a record's vectors as before, taking the
highest of its CVSS v3, v4 and vendor words. Only when none of them scores does it fall
back to CVSS v2. In that case it computes each v2 base vector's score with the
specification's own formula (§3.2.1) and bands it on NVD's v2 table:

| Band | v2 base score |
|---|---|
| Low | 0.0–3.9 |
| Medium | 4.0–6.9 |
| High | 7.0–10.0 |

v2 has no Critical band, and 0.0 is Low there, not None.

A v2 vector is read only as NVD stores it: the six base metrics in order, upper-case,
nothing before or after. Anything else stays unscorable. `severity.Of` still refuses a v2
vector, so no caller can put one beside v3 in a max. A rating banded this way says so:
`matcher.Rating.FromCVSSv2`, the JSON report's `ratings[].cvssV2` (schema 15, additive),
and `(CVSS v2)` on its `--explain` line (D10).

Two consequences outside the scorer:
- **Bands outrank scores.** A finding's ratings rank by band first and score second
  (`matcher.beats`). For every other scorer the two orders agree. v2's do not, because 10.0
  is High in v2 and 9.0 is Critical under v3 or a vendor word.
- **SARIF stays in the band.** `security-severity` never goes above the top of the finding's
  band, so a High is written as at most 8.9. GitHub code scanning reads anything above 8.9
  as critical.

**Why.** The 2026-10-22 audit (A14). NVD rates a CVE it has never re-scored with a v2
vector only. The vector was stored (D13), but nothing scored it, so the finding stayed
`unknown`: counted as rated, banded as nothing.

On the published database (2026-10-27), 72,405 of 391,806 NVD ratings are v2-only. All but
215 of them are CVEs from before 2016, by CVE ID year. With the fallback they band as high
29,227, medium 37,895 and low 5,283.

D17 is not in tension with this. It forbids coercing an *absent* severity, and a v2 score
is one NVD actually published.

v2 is a fallback and not a peer because a plain max would raise 2,272 NVD ratings that
carry both, on the strength of the older and coarser metric. Across sources D25's
highest-wins rule still applies, on bands. The user chose the fallback over keeping v2 as
unknown, and over taking it into the max.

The first version ranked a finding's ratings by score alone, as every finding had been
ranked until then. Under that ranking an NVD v2 High of 10.0 outranked another source's v3
Critical of 9.8, the finding dropped to high, and `--fail-on critical` stopped firing. The
branch review (wf_11dec29e-171) found it, together with the SARIF mismatch and a `-0.0`
score.

**Measured.** All 311 distinct v2 vectors among those ratings were cross-checked: each was
scored for one of its CVEs and compared with the base score and severity NVD's API
publishes for that CVE. All 311 agree, score and band, with 0 differences.

**Gives up.** A v2 vector with temporal or environmental metrics appended is refused rather
than scored on its base alone; NVD stores the base vector, so none was seen. A band from v2
can be higher than the same CVE's later v3 band would have been. The rating says it came
from v2, and the finding's other ratings are unchanged.

**Verified.**
- **The matcher.** `TestMatch_D156_*` covers a v2-only NVD annotation banding the finding,
  v3 beating a higher v2 in the same rating, and an advisory's own v2 vector banding its own
  rating. The memo is checked too: a cache hit keeps the v2 origin.
- **The severity package.** 21 known v2 base scores, including the band edges 6.9, 7.0 and
  4.0 and every metric weight, plus +0 for a vector with no impact. Malformed vectors are refused, among them a misnamed metric and
  one out of order with every value valid where it sits. The fallback's rules are covered:
  v3 and vendor words win, unscorable vectors do not block it, and the higher of two v2
  vectors wins in either order.
- **Bands outrank scores.** A v3 Critical of 9.8 beats a v2 High of 10.0, and a vendor
  Critical beats a v2 High of 9.3. A v2 Low beats a v3 None at the same 0.0, whichever
  database name sorts first.
- **The report.** JSON carries `cvssV2` on the v2 rating only, and `--explain` marks that
  line only. SARIF writes a High of 9.3 or 10.0 as 8.9, and leaves 7.5, a Critical and a
  Medium as they are.

Seventeen mutations were run and sixteen caught:
- the fallback removed, or v2 made a peer;
- the first v2 taken instead of the highest;
- the flag never set;
- no f(Impact);
- High starting at 6.9;
- trailing metrics accepted;
- metric names unchecked;
- the AV:A weight changed;
- rounding truncated;
- the flag lost on a record's own rating, on an annotation, or on a cache hit;
- the JSON field dropped, or the explain mark dropped;
- `Of` scoring v2.

The survivor moves Medium's lower edge to 3.9. It is an equivalent: no v2 base vector
scores 3.9 (all 729 computed), and the code says so.

Seven more mutations were run on the review's fixes, and all were caught:
- the band-first ranking removed;
- the SARIF cap removed, or set to 9.0;
- -0 restored;
- High's edge made exclusive;
- the last v2 taken, or the first.

**Revised (QA 2026-11-20).** Red Hat's reader stores `cvss_v2` and, where no v3 or v4 vector is, the
`impact` threat as the vendor's word (D71). Documents from before v3 were stored unrated.
Since D189 (2026-12-11) the word is stored beside a v3 or v4 vector too.

---

### D157 — An empty Ubuntu tracker fails the build, and a release losing its fix states fails the publish (revises D85)

**Decision.** Canonical's CVE tracker is held in two places.
1. **Build.** `db build` fails when the tracker clone parses to zero tuples, checked before
   the Ubuntu archive is fetched. It also fails, once the archives are converted, when the
   tracker loaded tuples but stamped no fix state on any of the fix-less Ubuntu ranges it
   was asked about. Both errors name the counts and `UBUNTU_TRACKER_ENABLE=0`, the switch
   that builds without Ubuntu fix states on purpose.
2. **Publish.** `db push` counts, per covered Ubuntu key, the ranges the database holds with
   a wont-fix or not-fixed state. It reads them from the records, so ranges D110 carried
   forward from the seed count like ranges this build stamped. The counts ride on the
   artifact as the annotation `dev.assay.ubuntu-fix-states`, which is always written (`{}`
   with no Ubuntu coverage). A candidate in which any key holds less than 80% of the
   published count for that key is refused. A key the candidate lacks counts as zero, and
   `--force` overrides. A published artifact without the annotation is unpacked once and
   counted, as the advisory and rating annotations already are, so the first nightly after
   this lands is held too.

**Why.** The 2026-10-22 audit (A15). D85 let a tracker that parsed to nothing build on,
because the unconditional progress line made a zero visible in the log. Nobody reads the
log of a green nightly. A tracker Canonical restructures would publish an artifact with
every Ubuntu wont-fix and not-fixed state turned to `unknown` and nothing failing. On the
2026-10-29 nightly that was 2,094,636 ranges, 86% of them wont-fix.

The build check catches a total loss. A partial loss still stamps something, for example
`active/` moved while `retired/` stays, or a codename table that has gone stale. Only a
comparison with the published artifact sees it. That comparison is per release because a
floor on the total misses most single releases. The 2,041,922 fix states in the 2026-10-27
database split by key as follows:

| Key | Fix states | Share |
|---|---|---|
| 22.04 | 712,232 | 35% |
| 20.04 | 551,143 | 27% |
| 24.04 | 366,109 | 18% |
| 18.04 | 288,821 | 14% |
| 26.04 | 60,628 | 3% |
| 25.10 | 31,057 | 1.5% |
| 16.04 | 30,786 | 1.5% |
| 14.04 | 1,146 | 0.1% |

Only the first two exceed a fifth of the total. A stale codename table drops the newest
release, which is among the smallest. The 80% leaves room for a release whose fixes land
in one batch.

The count is read from the database rather than from the provider's report. The first
version counted what this build stamped. Under D110 that refused a nightly whose carried
release had lost nothing, and the branch review (wf_4cdf11d7-722) reproduced it. The user
chose per-release counting from the database over a database total, which still misses
most single releases, and over dropping the publish floor.

**Gives up.** A nightly stops when Canonical restructures the tracker, which is the intended
behaviour. `UBUNTU_TRACKER_ENABLE=0` still builds, and it still says so on stderr. Its
artifact holds no Ubuntu fix states, so publishing it over one that does needs `--force`.
Counting reads every record at push time: 153 s for the 1.8M records of the 2026-10-27
database on a workstation. A release that genuinely loses more than a fifth of its states
in one night, for example a large batch of fixes, also needs `--force`.

**Revised (QA 2026-11-04).** The batch case happened first. The 2026-11-03 and 11-04 nightlies
were both refused on `Ubuntu:26.04:LTS` (65,507 → 45,221, then 45,977): Canonical's resolute
kernel SRU moved 20,264 tuples from a fix state to `fixed`, which the stamp ratio
(99.98% → 99.99%) and the tracker's own counts showed to be a real upstream change, not a
tracker that stopped parsing. The workflow had no way to carry that reading — its only
dispatch input was `seed`, and the D110 note said "never `--force`" — so an operator's
override meant a local build and push on a workstation holding the signing key. Since
2026-11-05 `db-publish.yml` takes a boolean `force` dispatch input, default false, which the
Publish step reads through `env` and turns into `--force` only when it is the literal `true`;
a schedule run has no inputs and so never forces. The D114 gate still runs and still refuses
before Publish: the override covers `db push`'s count comparisons, nothing else. The refusal
stays the default behaviour and the override is a decision a human records in the run's
dispatch, which the log and `status.json` then show. `internal/ciguard` holds `--force` to
that one site behind that one test.

**Verified.**
- **Build, through `Provider.Fetch` against a real git clone:**
  - a moved layout and a respelled header both fail, without fetching the archive;
  - a tracker whose keys meet no range fails;
  - a not-fixed-only tracker and an archive with nothing fix-less both build.
- **Publish, through a live in-memory registry** (`TestPush_D157_*`):
  - one release lost while the total barely moves, and one release under its floor: refused;
  - exactly the floor, growth, and an added release: accepted;
  - an artifact without the annotation is counted from its layer;
  - a database with no Ubuntu key records an empty count;
  - a D110 carry of a whole release publishes.
- **The annotation:** round-trip, and refusal of a malformed or negative value.

Seventeen mutations were run, and all were caught:
- the guard removed;
- the floor moved to 70% or 81%;
- the annotation not written, not read, or a negative value accepted;
- every range counted, or not-fixed left out;
- the floor taken on the total instead of per key;
- the baseline not unpacked for the count, or not taken from it;
- a nil count with no Ubuntu;
- either build check removed;
- the fix-less gate removed;
- not-fixed left out of the stamp check;
- the denominator never counted.

---

### D158 — SARIF says what the cataloger could not read

**Decision.** SARIF output carries one `assay/not-evaluated` result for each nonzero
cataloger counter, with its count, in the table's own words. The three counters are:
- no version to compare (`warning`);
- no usable purl (`warning`);
- an unsupported ecosystem (`note`).

Each also gets a notification, the D55/D109 shape. The level follows D36's split. The first
two count toward `targetIncomplete`, because the caller can fix them. The third is assay's
own coverage. The rule is declared once whether or not the matcher also skipped something.
A result's location is the scanned target, and its fingerprint is the kind of skip, not the
count, so the alert stays one alert while the number moves.

**Why.** The 2026-10-22 audit (A16). SARIF's not-evaluated results came only from the
matcher's skips. A component the cataloger could not turn into a package produced none, so
GitHub code scanning showed a clean scan where the table said "N not evaluated" and the
JSON counted them. Code scanning reads only results; D55 learned that once.

The user chose aggregate results now and per-component results later. Per-component results
need every cataloger, about twenty of them, to keep the names of what it skipped. That is a
cross-cataloger change with its own schema question. It is recorded in
`docs/deferred-decisions.md`.

**Verified.** `TestRun_D158_SARIFCarriesComponentsTheCatalogerCouldNotRead` runs a CycloneDX
SBOM with one component of each kind through `Run`. It checks exactly three results, their
levels and texts, and the declared rule. A report-level test holds the rule to one
declaration when both kinds of skip are present.

Eight mutations were all caught:
- the call removed;
- the rule left undeclared, or declared twice;
- each counter dropped;
- each level swapped.

---

### D159 — A bare SUSE id with no leaf is named by its product_id (revises D126)

**Decision.** A `known_affected`, `known_not_affected` or no-fix remediation id whose
component has no `product_version` leaf in the document is named by its `product_id`, as
D126 names every bare id, instead of being skipped. Two cases keep D126's skip:
- a `recommended` id with no leaf, because the fixed version comes from the leaf's purl;
- a bare id whose leaf exists but carries no readable purl (the `java-1_7_0-openjdk` gap),
  because that leaf is one SUSE wrote and this reader could not read, not one SUSE left out.

`BareNamedWithoutLeaf` counts each id named this way, per id like `BareNamedByProductID`,
and the progress line prints it beside D126's counter. The same line now also prints
`SkippedNoPurl`, which was counted and never shown.

**Why.** The 2026-10-22 audit's contested B2, re-verified on 2026-11-02. SUSE leaves the
leaf out for a package it has shipped no build of on that release yet. The bare id is then
the document's only statement about the release, and D126's leaf requirement dropped it. In
the worst case nothing in the document resolved, and the whole document was lost. D126's
reason for the requirement was to avoid "a name guessed from the raw string". For a bare id
that reason does not apply, because D126 already takes the name from that raw string, so
the leaf's absence carried no information. The drop was a silent false negative of no-fix
states on current releases, and it left only a progress-line counter behind.

Measured on 688 readable documents fetched from the live feed on 2026-11-02 (the 300 most
recently changed 2026 CVEs among them):

| | before | after |
|---|---|---|
| ids skipped as naming no readable leaf | 3,478 | 0 |
| ids named by product_id without a leaf | — | 3,478 |
| documents yielding a record | 455 | 597 |
| affected entries | 53,014 | 55,890 |
| entries with no fix available | 13,854 | 16,730 |

The 2,876 added entries are all no-fix. On SLES 15 SP4–SP7 and 12 SP5 they are mostly
MozillaFirefox, kernel, terraform and apache2, and through D108 they mirror onto each Leap
codestream like any SLE entry. Of the 10,737 `known_affected` ids on SLES 15 SPx and 16.x in
the first 699-document sample, 686 named no leaf. None was a no-purl leaf, a
`full_product_names` entry or a relationship reference. None had a recommended build of the
same package on the same platform, so each was the only statement for its key.

**Scope.** No fixed version changes: SUSE ships a fix through a `recommended` build, which
has a leaf. The added findings are "affected, no fix" (wont-fix when a `no_fix_planned`
remediation names the same id). D146's `maxAssayOnlyFixed` does not count them. The weekly
`maxFindings` ceilings on leap156 (500, at 342 on 2026-11-01) and bci156 (880, at 462) are
where growth would show. The nightly gate reports ceilings only as information. It is a
database change: it reaches `db update` with the first nightly after merge.

**Verified.**
- `TestD159_LeaflessBareIDIsJudgedAffectedNoFix` drives the live shape through `convert`,
  the real store and the matcher. An installed MozillaFirefox on SLES 15 SP6 is reported
  affected with no fix, carrying the remediation's wont-fix.
- `TestConvert_BareIDNamingNoLeafIsNamedByProductID` replaces D126's skip row and holds the
  D108 mirror, the D125 not-affected id and the counters.
- `TestD159_RecommendedAndNoPurlLeavesStillSkip` holds the two skips D159 keeps.

Six mutations were all caught:
- the new branch removed;
- the no-purl skip removed;
- the no-purl leaf left out of the map;
- the counter not bumped;
- each of the two counters dropped from the progress line.

---

## 3. Architecture

### Measured data volumes

Measured 2026-07-29 against the live OSV dumps. These numbers are what D4 (bbolt),
D15 (excluding `MAL-*`), and D17 (unknown severity) rest on — re-measure before revisiting
any of them.

| Ecosystem | Vulnerability records | Size | `MAL-*` records | Size |
|---|---:|---:|---:|---:|
| Go | 8,599 | 22.1 MB | 18 | 0.0 MB |
| npm | 7,004 | 19.2 MB | 216,865 | 323.2 MB |
| PyPI | 13,010 | 44.9 MB | 11,579 | 20.1 MB |
| **Slice 1 total** | **28,613** | **86.2 MB** | **228,462** | **343.3 MB** |

Sizes are uncompressed JSON. Compressed download for slice 1 is ~244 MB regardless of
filtering.

For later slices: Alpine 4,401 records (3.8 MB compressed), Debian 64 MB compressed,
Ubuntu 570 MB compressed. All 46 ecosystems total roughly 1.5 GB compressed.

At 28,613 advisories and 86 MB, bbolt with JSON values is comfortably within range. Even
the unfiltered 257,075 records at 430 MB would work — the decision has substantial headroom
either way.

**Red Hat data does exist in OSV** (25 MB compressed), contradicting an earlier assumption
that it was absent or negligible. Whether it is backport-aware enough for accurate RHEL
matching is a separate question, open until that work starts.

### Pipeline

```
target (image | binary | dir | SBOM file)
  │
  ├─▶ Source      open the target for file access; carries layer provenance
  ├─▶ Cataloger   files → []Package, one per ecosystem
  ├─▶ Target{Distro, []Package}          ◀── normalized inventory
  ├─▶ Matcher     Package × Store → Finding, using per-ecosystem Comparer
  ├─▶ Enricher    join KISA data by CVE ID
  └─▶ Reporter    table / JSON / SARIF, --fail-on
```

The database is orthogonal to this flow and read-only during a scan:

```
Provider(OSV)  ─┐
                ├─▶ []Advisory ─▶ Store          written only by `assay db update`
Provider(KISA) ─┘                    ▲
                                     └── Matcher reads
```

### Interfaces

| Interface | Responsibility | Implementations |
|---|---|---|
| `Source` | Open a target for file access | image, dir, file, binary |
| `Cataloger` | Files → `[]Package` | apk, dpkg, cyclonedx, go-mod, go-binary, npm, jar |
| `Store` | Advisory lookup | bbolt |
| `Comparer` | Version ordering within one ecosystem | semver, PEP 440, apk, deb, rpm |
| `Provider` | Upstream feed → `[]Advisory` | OSV, KISA |

Supporting a new ecosystem means writing one `Cataloger` and one `Comparer`. Nothing else
changes — that is the property the whole decomposition exists to provide.

```go
type Store interface {
    Lookup(ecosystem, name string) ([]Advisory, error)
    LookupBySource(ecosystem, sourceName string) ([]Advisory, error)  // D8
    Enrichment(id string) (*Enrichment, error)
    Meta() (Meta, error)
    Close() error
}

type Comparer interface {
    Compare(a, b string) (int, error)  // D9
}

type Provider interface {
    Fetch(ctx context.Context) ([]Advisory, Provenance, error)
}
```

### Core types

```go
type Target struct {
    Distro   *Distro    // from /etc/os-release; nil for language-only targets  (D7)
    Packages []Package
}

type Package struct {
    Name, Version, Type string        // Type: apk | deb | golang | npm | pypi | maven
    PURL      string
    Source    *SourcePackage          // source package, for indirect matching  (D8)
    Locations []Location              // which file and layer it came from
}

type Advisory struct {                // OSV shape  (D1)
    ID       string                   // CVE-… | GHSA-… | GO-… | ALPINE-… | KVE-…
    Aliases  []string                 // OSV `aliases`  ─┬─ both carry the CVE↔KVE join (D3)
    Upstream []string                 // OSV `upstream` ─┘
    Source   string                   // "osv" | "kisa" — provider provenance
    Kind     Kind                     // vulnerability | malicious  (D15)
    Affected []Affected
    Severity []Severity               // stored as CVSS vectors, banded at query time (D13)
}

type Affected struct {
    Ecosystem string                  // "Go" | "Alpine:v3.19"  (D6)
    Name      string
    Ranges    []Range                 // introduced / fixed events
}

type Finding struct {
    Package  Package
    Advisory Advisory
    Evidence Evidence                 // which range, which comparer, what result  (D10)
}
```

### Storage layout

```
<os.UserCacheDir()>/assay/db/v9/vulnerability.db      override: ASSAY_DB_DIR

buckets:
  advisories   "<ecosystem>\x00<name>"     → []AdvisoryID  primary lookup
  by-source    "<ecosystem>\x00<source>"   → []AdvisoryID  indirect matching (D8)
  by-id        "<advisory-id>"             → Advisory      the record itself, stored once
  enrichment   "<cve-id>"                  → Enrichment    KISA (D3)
  meta         "schema" | "built-at" | "providers"
```

**The lookup buckets hold advisory IDs, not records.** One advisory routinely affects
several packages — measured across the Go dump, 1,452 of 8,510 advisories name more than one
package, up to 22 — so keying records directly by package stores them repeatedly. Measured
blowup is 1.44×, and combined with `by-id` holding its own copy the naive layout turns
21.9 MB of data into 53.6 MB. Resolving an ID through `by-id` costs a second point lookup,
which is microseconds.

| OS | Path |
|---|---|
| Windows | `%LocalAppData%\assay\db\v9\` |
| macOS | `~/Library/Caches/assay/db/v9/` |
| Linux | `~/.cache/assay/db/v9/` (honours `XDG_CACHE_HOME`) |

Values are JSON to start. At a few hundred lookups per scan, bbolt reads are microseconds
and decoding dominates — still tens of milliseconds. Encoding is hidden behind `Store`
and can change without touching callers.

`db update` builds into a temporary file and renames over the live database, so a
concurrent scan never observes a partial write. **Windows rename fails when the target is
open** — see known hazards.

---

## 4. Delivery slices

Cut along working paths rather than architectural layers. A layer on its own cannot run,
and a design that cannot run cannot be validated.

### Slice 1 — Matching core ← first implementation plan

```
CycloneDX SBOM ──▶ Package ──▶ Store(bbolt) ──▶ Matcher ──▶ table
                                   ▲
                           OSV provider (Go / npm / PyPI)
```

**Done when**

- `assay db update` builds a local database from OSV language-ecosystem dumps
- `assay db status` prints each provider's `DataAsOf` and record count
- `assay scan sbom.cdx.json` prints matched CVEs as a table
- A missing database exits 2 with instructions — never an empty clean result
- `Comparer` has table-driven tests covering semver and PEP 440 edge cases
- Differential check against grype on the same SBOM (see §5)

**Fixed here:** all core types, the `Store` / `Comparer` / `Provider` interfaces, exit code
precedence, provenance recording.

### Slice 2 — Containers

`assay scan alpine:3.19`. Registry pull → layer extraction → `/etc/os-release` →
`/lib/apk/db/installed` → `Alpine:vX.Y` lookup.

**Highest design risk.** `Target.Distro`, release-qualified ecosystem keys, and layer
provenance in `Location` all meet reality for the first time here. That is the reason it
comes early rather than late — if the design is wrong, finding out sooner is cheaper.

**Done when** an Alpine image scans end to end, layer digests appear in `Location`, the apk
`Comparer` passes table-driven tests, and the differential check against grype holds.

### Slice 3 — Filesystem and binary targets

`assay scan ./bin/assay` via `debug/buildinfo` (standard library only), and
`assay scan dir:./project` via `go.mod`.

**Insertable anywhere.** It depends on neither slice 2 nor slice 4, costs very little, and
validates the `Source` / `Cataloger` abstraction against a second implementation. If slice 2
stalls, this is the detour.

**Done when** assay scans its own binary.

### Slice 4 — Verdicts and output

`--fail-on`, `--fail-on-unknown`, JSON / SARIF, explain mode. **Exit code 1 first becomes
reachable here.** Severity banding from stored CVSS vectors lands here (D13), which is why
slice 1 stores vectors it does not yet use.

**Done when** output is deterministic and diffable, and explain mode prints a single
finding's `Evidence`.

### Slice 5 — KISA enrichment

KNVD provider → `enrichment` bucket → CVE ID join → Korean descriptions and severity in
reports.

**The prerequisite was investigated on 2026-08-02 and did not resolve.** The blocking
question was whether KNVD offers a machine-readable interface and whether its terms permit
redistribution. Both answers are unfavourable, and a third finding matters more than either:

**Corrected 2026-08-03. The measurement above answered the wrong question.**

It asked whether KNVD could be an independent *matching* source — whether KNVD's own
vulnerability disclosures cover packages assay scans. They do not, and that part stands.

But KNVD has two boards, and the slice looked at the smaller one. `공개된 취약점` is KISA's
own disclosures: 173 records, Korean domestic commercial software. `보안공지` is its security
notices — **2,422 records** — telling Korean organizations to patch CVEs in software they
actually run. Sampled from that board:

```
Apache 제품 보안 업데이트 권고    CVE-2026-23918   Apache HTTP Server 2.4.66 -> 2.4.67
OpenSSL 취약점 보안 업데이트 권고  CVE-2025-11187   OpenSSL 3.4.x/3.5.x/3.6.x
                                CVE-2025-15467   OpenSSL 3.0.x - 3.6.x
```

CVE-keyed, with affected and fixed versions and a Korean title and body. Checked against the
live database, all three are advisories assay already carries, for packages that are in real
containers:

| KISA notice | our record | packages |
|---|---|---|
| CVE-2026-23918 | `ALPINE-CVE-2026-23918` | `apache2`, Alpine v3.20–v3.24 |
| CVE-2025-11187 | `ALPINE-CVE-2025-11187` | `openssl`, Alpine v3.22–v3.24 |
| CVE-2025-15467 | `ALPINE-CVE-2025-15467` | `openssl`, Alpine v3.17–v3.24 |

So a **CVE-keyed enrichment join fires**, which is the shape D27 already builds for NVD:
assay matches through OSV, then attaches what another authority said about the same CVE. What
KISA adds is the Korean title, the Korean description, and the fact that KISA told Korean
organizations to act on it — none of which any other scanner carries.

What has not changed: KNVD as an independent matcher is still not viable, the access story is
still poor (`knvd.krcert.or.kr` deep links 404 for a plain fetch; `boho.or.kr` serves the same
notices and does read), and the licensing question is unresolved — the footer is
all-rights-reserved with no 공공누리 mark, which matters for redistributing a built database
(see *Splitting KISA data into a separate artifact*).

What is not yet measured: how many of the 2,422 notices intersect a typical scan. Three of
three sampled did, but they were the three that surfaced from a search, not a random draw.

**Measured 2026-08-03, against a collected corpus.** ssk had already scraped the 보안공지
board into structured JSON — 2,039 notices, each carrying `cve_id`, `product`,
`problem_version` and `solved_version` already parsed out, plus the Korean title and body.
That answers the access question the first investigation left open, and it supplies the
number that one could not: **17,003 distinct CVE ids**.

Joined against the live database (32,046 advisories):

| | |
|---|---|
| KISA CVEs also carried by assay | **413 (2.4% of KISA)** |
| of those, reachable in `Alpine` | 279 |
| `Go` / `npm` / `PyPI` | 56 / 56 / 37 |
| everything else | 16 |

So the join fires, and it is smaller than the board's size suggests. KISA's corpus is
dominated by desktop and enterprise software — MS 9,968 product entries, Adobe 1,985, Cisco
921 — which assay does not scan. What overlaps is the server-side long tail: OpenSSL, Apache,
Exim, Mozilla.

Against roughly 4,405 Alpine advisories, 279 is about one finding in sixteen carrying a
Korean title and remediation. That is a real feature and a modest one, and it is worth
stating as such rather than as "Korean advisory data" in the abstract.

**The access path is solved, by ssk's own crawler** (`make-kisa-rule/main.py`), which is
where the corpus above came from. KNVD's SPA has an undocumented but working JSON API:

```
POST /api/core/pu/view/count/get        -> total notice count
POST /api/core/pu/view/vuln-notice/get  -> paginated list
     {"collectionType":"VULNOTICE","tabs":"ko","skipCount":N,"limit":50, ...}
```

The list response already carries `content` and `content_html`, so no per-notice detail fetch
is needed — which is why the `detailSecNo.do` deep links returning 404 never mattered. The
publication date is not exposed as a field; the crawler recovers it from the first four bytes
of the Mongo ObjectId, which is the document's creation timestamp.

Two things in that crawler were recorded as not porting to this repo as they stand, and both
were treated as decisions rather than details:

- It disables TLS verification (`verify=False`). A vulnerability scanner turning off
  certificate checking needs a reason stronger than "it worked", so whether the endpoint
  actually requires it has to be established first.
- It parses the affected/fixed version tables out of `content_html` with BeautifulSoup.
  This repo takes no third-party dependencies and Go's standard library has no HTML parser,
  so that looked like the same choice `poetry.lock` forced: a narrow hand-rolled reader over
  the shapes KNVD actually emits, or a dependency decision made deliberately.

**Neither turned out to be real, and the way that was found is worth stating once: calling
the service, not reading about it.** Measured 2026-08-05, against the live endpoint:

- `https://knvd.krcert.or.kr/` verifies strictly — `Verify return code: 0 (ok)`, a
  DigiCert-issued certificate, HTTP 200. The reference crawler's `verify=False` was
  defensive, not required; this repo uses ordinary TLS and never sets
  `InsecureSkipVerify`.
- The list response carries `content_text` alongside `content_html` — already plain text, no
  tags, no parser needed at all. The reference crawler's BeautifulSoup pass over
  `content_html` exists to build the affected/fixed *version tables* into structured rules,
  and D3 already rules that out for enrichment: a title, a summary and a link, never a
  matching source.

Two more things the live service settled, neither anticipated going in and neither found by
reading documentation:

- **KISA's own count endpoint does not work.** `POST /api/core/pu/view/count/get` was probed
  with the list request's own body and three shorter ones; all four answered
  `{"resType":"RES_ERROR","resMsg":"…"}`. There is no total to page against — unlike `nvd`,
  which pages against `totalResults` — so the walk has to detect its own end from the list
  responses alone: it stops on the first empty page after the first, and refuses (rather than
  retrying forever) an empty page at `skipCount` 0, which cannot be the true end of a corpus
  of thousands of notices.
- **KNVD reports its own failures as HTTP 200 with an empty list** — the exact shape the end
  of the corpus takes. Without checking the response's own `resType` field, a service outage
  mid-walk is indistinguishable from having reached the end, and would silently truncate the
  sync rather than fail it loudly.

**KNVD's own vulnerability records number 173, and none of them is in an ecosystem assay
scans.** The `공개된 취약점` corpus is 173 records total, published at roughly one or two a
month since 2024. Every one of the ten most recent describes Korean domestic commercial
software — ipTIME routers, 한컴오피스, 알집, 지니언스 NAC, 나다텔 DVR, 한비로 그룹웨어. Not one
is a Go, npm, PyPI or Alpine package. A CVE-ID join against a container image or a Go module
tree would essentially never fire.

The record *quality* is better than this slice assumed: each carries a CVE ID, a CVSS score
and band, affected and fixed versions, a CWE, and a Korean description. The obstacle is not
the format. It is that the subject matter and assay's targets barely intersect.

**KVE identifiers exist, but nothing on the portal resolves them.** This was checked
specifically, because §1 names KVE as part of why this project exists.

KVE is real: KISA assigns the numbers, and third parties cite concrete ones — a networking
vendor's own patch notice references `KVE-2023-6187`, and bug-bounty trackers list
`KVE-2024-0770` and `KVE-2024-0771`. What could not be found is any public KNVD record under
one. Measured through the portal's own integrated search:

| query | 공지사항 | 보안공지 | 공개된 취약점 |
|---|---|---|---|
| `KVE-2024-0771` | 0 | 0 | 0 |
| `KVE` (bare string) | 0 | 0 | 0 |
| `CVE-2026-24498` *(control)* | 0 | 0 | **1** |

The control matters: without it, zero results would be indistinguishable from a broken
search. The search works; the string `KVE` simply does not occur anywhere in the portal's
published content, and every published record is titled and keyed on its CVE
(`CVE-2026-24498 | EFM-Networks ipTIME …`).

The reading that fits: a KVE number is assigned during the report-handling workflow
(신고 → 분석·검증 → 개발사 전달) and travels in correspondence and vendor patch notices, while
the portal publishes under CVE. Secondary sources still describe KVE as "checkable on KNVD",
but the portal was rebuilt — `resultList.do`, `detailSecNo.do` and `rewardExplain.do` all
return errors now — so those descriptions may predate the rebuild.

**Not established:** whether the previous portal published KVE records, whether a logged-in
account sees them, and whether a KVE→CVE mapping exists anywhere retrievable. Each would need
asking KISA directly.

**What this means for the design.** §1's premise stands as written — KISA does publish KVE
identifiers — but D3's `Aliases`/`Upstream` "CVE↔KVE join" has no public KVE side to join
against today. That join is not load-bearing: reading both fields was independently confirmed
necessary *within OSV* (Go records carry the CVE in `aliases`, Alpine records in `upstream`),
so D3 survives on its own evidence regardless of KVE.

**Access.** Two documented RSS feeds exist — `/rss/security/notice` and
`/rss/security/info` — and each returns only the latest **10** items, with no bulk export,
no date range, and no pagination. The site is a Vue SPA served by an undocumented POST API
(`/api/core/pu/view/…`) which does paginate, but it is not a *published* interface: the
portal was rebuilt recently and its previous deep links (`detailSecNo.do?IDX=…`) now return
a server error, so nothing about it was ever a stable contract. No corresponding dataset was
found on 공공데이터포털. `internal/provider/knvd` is built to survive exactly that
instability rather than assume it away — a `resType` check on every page (the count-endpoint
and empty-list findings above), a repeated-first-ID guard against a service that stops
honouring `skipCount`, and a retry policy that treats anything not definitely permanent as
transient.

**Terms.** The site footer reads `Copyright(C) 2026 KISA. All rights reserved.` with no
공공누리 (KOGL) mark. Korean public bodies that permit reuse label content with a KOGL type;
its absence alongside an all-rights-reserved notice is not permission. This is what D29
resolves: built locally, stripped before publishing, until that changes.

**Shipped 2026-08-05.** `internal/provider/knvd` fetches the notices, `internal/advisory`
and the `enrichment` bucket (schema 7) hold one record per CVE a notice names,
`Matcher.annotate` attaches them to a finding by CVE exactly as NVD's ratings are, and the
table, `--explain` and JSON all render them. `KISA_ENABLE` gates the fetch in `db build`, the
same shape `NVD_ENABLE` already has. What D3 said from the start held all the way through:
enrichment changes no verdict, no severity and no exit code — it is prose for a reader.

**Revisit whether KNVD could become an independent matching source when** assay's targets
include hosts or workstations rather than container images and source trees, which is when
한컴오피스 and ipTIME firmware become things a scan could encounter — the same trigger
`docs/deferred-decisions.md` already records for that question. That question is separate
from enrichment and remains open; enrichment itself does not wait on it and already has a
user.

### The first full-corpus build, 2026-08-05

Slices ⑦, ⑧ and ⑤ were merged and then run together for the first time, on a build server
rather than in CI, with every window unbounded: **6h31m**, 32,272 advisories, NVD's whole
feed at **354,067** rated CVEs, KISA at **18,523** enrichment records drawn from 2,971
notices, 256 MB on disk. Published as `ghcr.io/kun9497/assay-db:v7`.

Three things it measured that no test could:

- **The timeout fix is load-bearing.** The run before it died at 3h50m and 262,000 records
  on a client timeout classified as permanent — `net/http`'s `timeoutError.Is` answers true
  for `context.DeadlineExceeded`, so the deny-list let it through as fatal. The v7 run hit
  the same family once, an HTTP/2 `stream error`, and recovered in **5 seconds**. The
  identical failure cost 116 minutes before the fix and 5 seconds after it.
- **D29 holds on the real artifact, not only in the test.** The published layer was pulled
  back into a clean directory and read as bytes: the local build carries **1,719,126**
  Hangul sequences and 18,524 `knvd.krcert.or.kr` occurrences, the published artifact
  **zero** of each. That is the check route 6 above defeated, run against the file users
  actually download.
- **A scan against the pulled artifact behaves identically** apart from the absent Korean —
  same findings, same bands, same exit codes across `--fail-on critical|high|medium|low`.
  D3's "enrichment changes no verdict" is now checked end to end rather than only in a unit
  test.

### Slice 9 — Versions the comparers cannot read ← next

A package whose version will not parse is reported as **skipped** and never folded into a
clean verdict (D20, D21), so this is loud rather than silent. It is still a vulnerability
that went un-assessed, which is what D9 says directly: *treating an unparseable version as
"not vulnerable" is a miss.*

Measured 2026-08-06 against the v7 database — every range bound of every advisory, fed to
the comparer that owns its ecosystem:

| comparer | bounds it cannot parse | bounds | packages |
|---|---:|---:|---:|
| semver (Go, npm) | 96 | 29,840 | 42 |
| pep440 (PyPI) | 45 | 31,147 | 14 |
| apk (Alpine) | 61 | 53,819 | 30 |

0.18% overall, and the cause is not exotic. The dominant shape is a version with **fewer
components than the grammar demands**: `github.com/canonical/lxd` at `4.0`, `6.0` and `6.5`,
`next` at `13.0`, `github.com/cosmos/cosmos-sdk` at `0.46`. Semver requires three
components; upstream advisory text routinely writes two. The rest are genuine oddities —
`libdwarf` at `1999-12-14` (a date), `buildbot` at `0.7.11p3`, `neutron` at `7.2.0-12.1`.

Two were met in live scans the same day. `alpine:3.14` skipped `libretls 3.3.3p1-r3`, and
with it CVE-2022-0778; a scan of assay's own binary skipped `github.com/docker/cli` because
a GHSA range bound reads `19.03.0`, whose `03` is the leading-zero numeric identifier semver
forbids.

**The open question is per-ecosystem leniency, and D9 forbids answering it once for all
three.** Whether `4.0` may be read as `4.0.0` in a semver ecosystem, whether apk should
accept a letter followed by digits (`3.3.3p1`) as Alpine's own package versions imply
apk-tools does, and whether pep440 should accept a `p3` patch suffix are three questions with
three different upstream authorities. Each needs its own decision, its own table-driven
cases, and its own check against that ecosystem's published vectors — the apk comparer
already stands against apk-tools' 738 comparisons, and that is the bar. One shared "be
lenient" rule is precisely the collapse D9 exists to prevent.

Nothing here may make a version compare **lower** than it does today. The failure being
fixed is a miss, and a lenient parse that reorders versions already handled correctly would
trade a loud miss for a silent one.

### Slice 10 — Which KISA notice wins

Found on first real use, 2026-08-06, and measured against the v7 database. Two defects, one
cause.

**The store resolves a tie by arrival order, which D25 forbids.** The enrichment bucket is
keyed `(CVE, Source)` and every KISA record carries the same source, so a CVE named by two
notices keeps whichever arrived last. The build's own log holds the number: `convert` emitted
**20,314** records and the store kept **18,523**, so **1,791** were overwritten by page
order. D25 settled this for ratings — *never resolve a tie by arrival order; that was the
defect, not a harmless coin flip* — and the enrichment bucket repeated it.

**Most notices are monthly roundups, and they win those ties by volume.** Of 1,935 distinct
notices, 804 name exactly one CVE, while 38 name more than a hundred and `MS 7월 보안 위협에
따른 정기 보안 업데이트 권고` alone names **1,046**. **12,997 of 18,523 stored records (70%)**
come from a notice claiming more than 20 CVEs. Every enriched finding met in live scanning —
`openssl` CVE-2024-5535 on `node:14-alpine`, `curl` CVE-2024-6197 on `nginx:1.25.3-alpine` —
attached a Microsoft monthly patch bulletin to a non-Microsoft vulnerability. The specific
notices that make the feature worth having do exist (`OpenSSH 제품 보안 업데이트 권고` for
regreSSHion, `XZ-Utils 보안 주의 권고` for CVE-2024-3094, `BIND DNS 취약점 보안 업데이트 권고`)
and lose to a roundup whenever both name the same CVE.

The likely rule is **the narrowest notice wins** — fewest CVEs claimed, ties broken on the
notice ID so two runs agree — which removes the arrival-order dependence and the roundup
dilution together. A third defect rides along: 2,202 records (12%) carry a summary that
begins from the `제목없음` fallback because the `□ 개요` heading was not found.

Enrichment changes no verdict (D3), so none of this can produce a wrong answer. That is why
it is queued behind slice 9 rather than ahead of it.

---

## 5. Verification

**Differential testing against grype is the primary correctness check**, repeated every
slice. The same SBOM or image goes through both tools and the results are compared.

Exact agreement is not expected — the data sources differ. The signal is magnitude: a large
divergence means our matcher is wrong. This is the cheapest strong oracle available, and it
costs nothing to run.

### Measured: `registry.access.redhat.com/ubi9/ubi`, 2026-08-07

Run against grype 0.104 (database built 2026-08-02) and assay's own database built from the
2026-08-05 CSAF VEX archive. Both tools read the same image digest, `sha256:73f6c558`.

| | |
|---|---|
| grype findings | 418 |
| assay findings | 415 |
| in both | **415** |
| assay-only | **0** |
| grype-only | 3 |
| fix-state disagreements on shared findings | **0** |

**assay was a strict subset of grype here, and the difference was entirely data recency.** All
three grype-only findings came from two CVEs whose VEX documents were created on 2026-08-06,
the day AFTER the archive assay read: `changes.csv` timestamps them
`2026-08-06T03:46:10` and `2026-08-06T12:51:52`, and neither document is present in
`csaf_vex_2026-08-05.tar.zst`.

**Re-run the same day with the archive delta (D49): 418 grype, 418 assay, 418 in both, zero on
either side.** Exact agreement, which the section above says is not expected — and it is worth
being precise about why it happened rather than treating it as a target. The two tools read the
same image and, once the recency gap closed, the same statements from the same vendor. It will
stop being exact the moment either side's data moves.

Both tools also agree on the substance: assay evaluated all 186 packages with none skipped,
found 415 findings and rated **all 415 unfixable**; grype's fix state for those same 415 is
404 `not-fixed` plus 11 `wont-fix` — no fix available, unanimously. A ubi9 image is fully
patched against everything Red Hat has actually fixed, which is what makes it a good test of
D48 specifically: without the VEX provider every one of those 415 would have been reported
clean.

**The run earned its keep.** It found a false positive nothing else had: assay reported
CVE-2022-2309 against `python3`, where Red Hat's document names
`python3-lxml::inkscape:flatpak`. The `::` module context was being read as an epoch
separator, truncating package names across 828 CVEs. See D47's `splitContext`.

### Measured: `registry.access.redhat.com/ubi8/ubi`, 2026-08-07

The same comparison against RHEL 8, once the BerkeleyDB backend landed (D44). Before it, this
image produced **0 findings against grype's 504** — the format refusal came before any matching.

| | |
|---|---|
| grype findings | 504 |
| assay findings | 517 |
| in both | 496 |
| assay-only | 21 |
| grype-only | 8 |
| fix-state disagreements on shared findings | **0** |

**Every divergence has an answer, and neither side is wrong.**

The 8 grype-only findings were recency again: CVE-2026-8458 and CVE-2026-18839 written
2026-08-06 and CVE-2026-12143 on **2026-08-07**, all after the 2026-08-05 archive. **With the
delta they are gone: 504 grype, 526 assay, all 504 in both, zero grype-only.**

The 21 assay-only findings are **D8 doing its job on data grype's source does not carry**. Red
Hat's `known_affected` lists name SOURCE packages — `python-chardet.src`, `python-idna.src`,
`python-urllib3.src` — at mainline RHEL 8 with no fix, and assay reaches them through the
installed binary's `SOURCERPM`. Eighteen of the twenty-one are that; `--explain` says so on
every one:

```
package:  python3-chardet 3.0.4-7.el8 [Red Hat:8]
matched:  python-chardet (source package, D8 — installed package is python3-chardet)
result:   3.0.4-7.el8 is at or above any earlier version, with no fixed version recorded
```

The other three are `subscription-manager-rhsm-certificates`, named by Red Hat under its own
name for three bundled JavaScript dependencies. Each of the twenty-one was checked against the
VEX document it came from: all named, all mainline RHEL 8, all `known_affected` with no fix.

**This is the first divergence where assay reports MORE than grype and is right to.** It is
not a claim to be better — it is the source-package indirection D8 exists for, reaching a
statement Red Hat publishes and grype's upstream does not expose.

Beyond that:

- `Store` is an interface, so `Matcher` is tested against an in-memory fake — no database
  needed to test matching logic.
- **`Comparer` carries the highest test density.** Table-driven, per ecosystem: deb epochs,
  apk `-rN` suffixes, semver pre-release precedence, PEP 440 `.post` / `.dev`. This is where
  false negatives originate.
- The bbolt implementation is tested separately against a small fixture database.

### D160 — An image scan reads application packages at two fixed locations (revises D70)

*Revised 2026-11-10 (QA): the unit is the logical install candidate, not the regular file. A
`package.json` under a root that is a symlink or a hardlink, and a package directory under
`node_modules` (`x`, or a scoped `@s/x`) that is a symlink, are installed packages at that logical
path: the probe pass records the link, and the one `package.json` it leads to is read through the
image's own resolver -- layers held to their diff ids (D123), a hardlink by the inode of the layer
that made it (D130), an upper layer's entry shadowing a lower one (A10), the link bound and cycles
-- within the per-file budget (D112). A directory link's target is resolved through the links
the pass records (the npm-root links and the top-level layout links such as `lib -> usr/lib`),
component by component; a link elsewhere in the target's path is not followed. Only
`<target>/package.json` is read and the target is never walked, so `x -> /opt/x` adds one package
and `/opt/x/node_modules` -- the linked package's own dependencies -- stays unread, as
"node_modules elsewhere" in the scope sentence. A target already read at its own path under a root
(pnpm's `node_modules/x -> .pnpm/x@v/node_modules/x`, or a link from one root into another) is that
package and is not counted twice. A candidate that does not resolve (a broken link, or one behind an
unrecorded link) and a linked scope directory (`@s -> ...`, which would need a walk) are listed in
`unread[]` with the path and reason, so `--fail-on-incomplete=target` exits 2, and the npm
`applicationScope` entry is `partial` rather than `none`. An error reading the image during this
step (the budget, the deadline, a layer) fails the scan with exit 2, as the probe pass's own errors
do. Links in bin directories are not npm candidates. Before, all three link shapes read 0 findings, exit 0, npm `none` on an image where
the same package as a regular file was 4 findings. Five corrections from the PR #271 review: a
target's `..` is applied after the links before it, the way the kernel walks it (`/lib64/../qa-pkg`
through `lib64 -> usr/lib` is `usr/qa-pkg`); a link at a `package.json` is a candidate only where
a regular file would be an installed package (`npminstalled.IsInstalledPackageJSON`), so a dangling
`examples/package.json` changes nothing; a target is "already read" only when the probe
inventoried it as an installed package, so lodash linked into another package's resources is still
lodash; the logical path's layer for D162 is the later of the link's and the bytes', so an upper
layer that replaces an OS-owned manifest with a link to its own file is unowned, as a copy is (a
hardlink's bytes are already its creating layer's, D130); and a global root that is itself a link
is recorded unread with the reason and npm `partial`, its packages not enumerated. A second review
round: a target is also already inventoried when its manifest is a link candidate (pnpm's store
hardlinks) or its first landing place is another package-directory link (counted once); a root
linked to another root the pass read in full is an alias with nothing unread; and a root replaced by
a link drops the older layer's tree under its name, which is gone from the filesystem. QA 2026-11-11, six more: a root linked to a directory UNDER another
root re-homes what the pass already read there, so the install shape is judged at the root's own
name (a root linked to another root's `vendor/assets` had read 0 of lodash's 4 findings, exit 0; a
root linked to a directory of installs leaves them counted at their own paths; a root linked to a
missing directory is unread); package-directory links are grouped by where their chain ends, a
chain that leads nowhere -- a cycle, a missing target -- leaving every link in it unread (two links
pointing at each other had each taken the other for an install already made); a manifest link's
target is walked through the layout links a component at a time, as a directory link's is, so
`/lib64/../qa-pkg/package.json` and `/lib64/qa-package/package.json` read the right file; an upper
layer's file or link at a name hides a lower layer's entries beneath it, as the OCI changeset rules
say (a package directory replaced by a symlink had kept its old manifest, 6 findings for 2); a
logical path's layer is the latest of the file's, the link's and every link followed on the way
(`source.FileFromLayer.ViaDiffID`), so a middle link retargeted in an upper layer un-owns the path;
and npm's own dot directories (`.bin`, a link to `/usr/bin` on some images) are never packages. Its
review added: every symlink under a root is recorded, so a package directory or manifest that is
itself a link under a re-homed directory is an install at the logical path too (a hardlink's twin
points at the physical name, D130); several links to one install are one package located at every
name; a file or link at a name hides lower layers beneath it even when a later layer puts a
directory back; and one link crossed twice on different remainders is not a cycle. The release
check of 2026-11-11 (main 42b0c09) added five more. The image's own resolver (`source.Files`) now
follows a symlink at an INTERMEDIATE component of a queried path, re-rooting the query at the
link's target as the kernel does -- the limitation this paragraph had recorded: a package
directory linked to `/opt/current`, with `/opt/current` itself re-pointed at `/opt/version2` by
an upper layer, read the lower layer's old manifest (4.17.21 for 4.17.20, CVE-2021-23337 lost);
RHEL 10's `var/lib/rpm -> ../../usr/lib/sysimage/rpm` now reaches the database under the
traditional name too, and the two-directory probe stays for an image with no link entry. A file
at an ancestor in an upper layer hides the lower tree (A10), and a hit by name in the SAME layer
as an ancestor link wins, since the untar writes such an entry through the link. In the probe
pass, an in-scope entry the match declines -- a regular file put over `node_modules/lodash` --
replaces what lower layers hold beneath the name as a wanted one does (4 findings had remained
for a package the image no longer has). A package-directory link whose target's `package.json` is
itself a link is walked through the recorded links as a manifest link at the logical path is, so
`/lib64/../qa-pkg/package.json` reads the same file from either shape (the combined shape had
lost all 4 findings), and a re-homed relative manifest link is spelled from its physical
directory unfolded, so `hop/../meta.json` applies the `..` after following `hop` (4.17.21 had
been read for 4.17.20). Each alias of an install is located in the layers its own chain changed
in, so an alias re-pointed in an upper layer sheds the OS package that owned the representative's
path, and a re-homed root's logical links carry the root link's layer; every alias of an install
whose target is missing is unread, not only the representative. What was NOT changed: a whiteout
AFTER the file it names in the same layer still removes the file. The release check read the
OCI spec's "whiteouts apply to lower layers only" as a defect; the resolver's rule (audit
2026-10-22 P4) follows what the untars do, and both were re-read on 2026-11-11: moby's
`go-archive` `UnpackLayer` calls `RemoveAll(originalPath)` when it reaches a `.wh.` entry, and
containerd's `applyNaive` does the same while its overlay converter `Mknod`s the whiteout
device and fails on an existing file. No container built from such a layer has the file; a scan
that reported it would report a package the image does not have.*

*Revised again 2026-11-11 (release check of main 5197df4). Three layer rules and one root rule.
(1) An explicit directory entry at an ancestor of a wanted path in an upper layer REPLACES a
lower layer's symlink at that name -- the changeset rules keep an existing path under a new entry
only when both are directories -- so the link is not followed: `lib/apk/db` a link to an old
database below and a directory above had read the old database through the replaced link
(BusyBox's 7 findings lost, CVE-2022-48174 Critical among them, in JSON and SARIF alike); the
same shape on an npm package-directory link had revived a deleted package's 4 findings. A
whiteout beside the directory reads the same; a directory over a directory still merges; an
IMPLIED directory (entries beneath a name with no entry for the name) does not replace a link,
since the untar creates the path through it; a hardlink keeps its layer's inode (D130).
(2) A `..` that follows a component of a link target is applied only once that component is
known (`source.lazyDotDot`): a symlink entry there re-roots the path (`/opt/route/../qa-db` with
`opt/route -> /srv/nested/deep` reads `srv/nested/qa-db`, and climbs again when `deep` is itself
a link), a file there ends it, and when no layer has an entry at it the `..` folds after the pass
and the path is queued once more. `resolveLink` folds a `..` only against the link's own
directory; the probe's `resolveChain` folds one only over a component it can vouch for (under a
root, a root or root-ancestor name, a layout name) and otherwise leaves it for the resolver. This
closes the `directory-to-manifest-relayout` shape (an npm manifest link through `/lib64/..`
behind an unrecorded directory link) and its apk twin (`apkdb-dotdot`, 0 of 7 findings).
(3) The pass records the strict ancestors of the npm roots as exact names, so a root whose
parent is a link (`/usr/local/lib -> /opt/new-global`) is known to live elsewhere; such a root,
and a root that is itself a link to a directory outside every root, is read where it physically
is by ONE more pass over those directories (`readPhysicalRoots`) and re-homed under the root's
own name -- the fixed path is what the scan reads, the physical directory is where it led (4
findings, were npm `none`; a root linked outside had been listed unread, now read). A parent
link to a missing directory leaves the root unread with the reason, so the strict gate exits 2.
No wider search of the image: the extra pass covers only the directories the fixed paths lead
to. (4) The same-layer whiteout order is held as above, and its semantics are now stated as a
rule in `docs/DESIGN.md` ("Layer semantics"): a layer is read as the untars apply it.*

*Revised a third time 2026-11-11 (release check of main b732cac). Four corrections to the root
and `..` rules above. (1) A physical root is resolved through the links at its OWN ancestors too:
each pass records them as exact names (so a link there is seen and the tree under the old name
shadowed as replaced) and the roots are resolved again until the directories stand still, at most
four passes -- `/opt/active -> /opt/runtime` above a root linked to `/opt/active/node_modules` had
never been looked at, and the lower layer's stale copy under the old name was read as the install
(0 findings; now 4, and 0 when the stale copy is the vulnerable one). (2) A root linked to a
directory that CONTAINS it (`/usr/local/lib/node_modules -> /usr/local`) is read where it is: the
cleanup of physical names leaves logical ones alone (it had deleted the re-homed install), the
root's own link and the root ancestors under the physical directory are not installs (walking
them had varied one image's incomplete count between 1 and 8 by map order; links are now walked
in name order), and a physical file that is an install under another root is that one package,
this root's name an alias. Two roots to one physical install are likewise one package with both
names (4 findings had counted as 8). A root whose own or whose parent's chain cycles is unread
with the reason, so the strict gate exits 2 (a parent cycle had read as npm `none`, exit 0).
(3) A `..` inside a link target folds only over a component the layers show as a directory --
an explicit entry or an entry beneath the name -- and every such `..` folds at once, not as a
link hop: `/data/absent/../qa-db` with no `absent` anywhere leads nowhere, as the kernel's ENOENT
says, and the apk scan falls back to the next database path (BusyBox's 7 findings, were 0); a
regular file or a whiteout in its place reads the same; a present directory, explicit or
implied, reads the preferred one. Forty-four `a/..` over one real directory and one symlink is
one link, not forty-five (the 40th had failed the scan as too many links). The probe leaves
every inner `..` to the resolver for the same reason (`managed/absent/../x` had read x through
an `absent` no layer has); a relative target's leading `..` still climbs the link's own
directory. (4) The one-pass re-homing of a root alias now records which physical file was
re-homed first (`homes`), the basis of the alias rule in (2).*

*Revised a fourth time 2026-11-11 (release check of main 60c512c). Three corrections to the
revision above. (1) A `..` inside a link target folds ONE component at a time, and the layers'
newest word on that component decides it: the resolver records, per component a `..` follows,
what the newest layer that speaks of it says -- a directory (an explicit entry or entries beneath
the name), or not one (a file, a link, a whiteout of it or of an ancestor, an opaque marker in
its parent) -- folds the leading `..`s over plain directories left to right, and stops at the
first component that is not one, which the next pass looks at as it looks at any ancestor: a
symlink there is followed, a file or a deletion ends the path. Folding every `..` at once over
directories seen in ANY layer had skipped the look at the second component:
`/data/marker/../route/../packages` with `route` a symlink read nothing, and with `route` deleted
or replaced by a file in an upper layer folded over the lower layer's directory and read a
database the link no longer reaches -- BusyBox's 7 findings, one Critical, lost each way, and
missing from SARIF. A fold is still no link hop: twenty-one folds between twenty-one links are
twenty-one links. Two refinements from the PR #290 review: a path holding a `..` that an upper
layer hid from the lower ones -- a whiteout or an opaque marker, or a directory put over the lower
layer's link at the component -- still folds when that upper layer's own word on the component is
a directory (`RUN rm -rf /data/marker && mkdir /data/marker` above the link's layer had left the
path unanswered where the kernel reads `/data/packages`); and a directory a newer layer only
implies (entries beneath the name, none for it) does not override an older layer's explicit entry
at the name -- the untar writes such entries through a standing symlink, so the link is followed,
and a file there is no directory -- while an older deletion does not undo the newer directory. (2) The physical directory an npm root resolves to is an exact name of the
second pass, not only its ancestors: a link an upper layer put at that name is the next hop
(`/usr/local/lib/node_modules -> /opt/current`, `/opt/current -> /opt/release` over the lower
layer's directory of that name), and a file there replaced the lower layer's tree -- the stale
copy under the old name had been read in both shapes, 0 findings for the install the image has
and 4 for one it does not; a root whose target holds nothing readable is unread with the reason,
so the strict gate exits 2. (3) Every name an install is given under a re-pointed root is located
in its own layer, the latest of the root link's chain and the file's: the second logical name
had carried none, and the OS package that owned the path before the root was re-pointed above
was reported as its owner.*

**2026-11-12 revision.** A child can recreate a deleted directory, and an opaque directory
retains its own name. Resolving `..` checks every ancestor before climbing. Roots reaching the
same physical manifest denote one install, including when the manifest is a symlink or a
hardlink. The same day's first cut had also keyed the same-layer whiteout order on the layer's
media type (an OCI layer keeping its own entry in either order, a Docker layer deleting in
stream order); the release review of v0.18.0 withdrew that: go-containerregistry's tarball
reader reports every `docker-archive:` layer as a Docker layer whatever the image's manifest
said, so one OCI-typed image read exit 0 through `oci-dir:` and exit 2 through
`docker-archive:` of the identical bytes. The release review made it one rule, the untars'; the
independent review that followed the same day showed the untars' deletion to be their naive
paths only — the production paths (moby overlay2, containerd's overlay applier) refuse such a
layer with `EEXIST`, and syft, grype, trivy, umoci and go-containerregistry's extract all keep the
file, so assay alone had missed a package on the review's OCI layout. The rule is the OCI image
spec's for every layer (`docs/DESIGN.md`, "Layer semantics"): a plain whiteout hides lower layers
only, and a scan-level test holds both delivery paths to one verdict.

**Decision.** An image scan runs one more pass over its layers, over ten fixed locations
together: the installed `package.json` files under the three global `node_modules` roots
(`usr/lib/node_modules`, `usr/local/lib/node_modules`, `opt/app-root/src/node_modules`)
become `npm` packages — nested copies included, each at its own path, a version-less one a
counted skip — and the ELF executables directly inside the seven standard bin directories
(`usr/bin`, `usr/local/bin`, `bin`, `sbin`, `usr/sbin`, `usr/libexec`, `usr/local/sbin`) that
carry Go build info become the `Go` packages the `file:` path already derives. A non-ELF
executable is declined after its first four bytes and never read; a Go binary is read whole
under D112's existing limits, with no new budget. Nothing else inside an image is read.
`inventoryScope.applicationPackages` says `partial` — a fourth value beside D111's three, a
breaking bump to schema 18 for a consumer switching on them — and a new
`inventoryScope.applicationScope[]` says per ecosystem whether it was `read`, `none` (probed,
nothing there) or `not-read`, with the roots a probe reads; D141's stderr note and SARIF
result say the same sentence. In `cmd/scandiff`, `npm` and `go-module` join the inventoried
types, so a grype-only tuple of either is a data-source divergence to judge, not D70's gap to
ceiling; the three `maxGrypeOnlyApp` seeds they carried (ubi8n18 npm 82, bci156 go-module 92,
cleanstart-postgres go-module 2) are gone. Design record:
`2026-11-09-image-app-probe-design.md`.

**Why now, and why these two shapes.** The 2026-11-04 QA named the gap a blocker for the
service (§8, S-1), and on 2026-11-09 every layer of all 26 scanner-diff targets was streamed
to see where the gap sits: every installed `package.json` on every image is under
`usr/lib/node_modules` (ubi8/nodejs-18's 236 — npm's own bundled tree, 233 of them nested, 24
names at two or more paths, 22 of those at two or more versions) and none anywhere else; every Go binary found sits directly in a
bin directory (bci156's `container-suseconnect`, cleanstart's `gosu`, archlinux's `captree`)
and none under `/opt`, `/app`, `/usr/lib*`, `/usr/share` or `/usr/local`; lockfiles 0; jars 4
on two images with 0 grype-only java tuples; `*.dist-info` 21 across six images (20 on five
RHEL-family images, 1 on archlinux) and `*.egg-info` 39 across eight, all inferred OS-owned
from grype's 0 grype-only python tuples. The same day's weekly had 89 grype-only application
tuples on three targets — ubi8n18 npm 41, bci156 go-module 47, cleanstart 1 — and 0 of any
other type. Two shapes account for everything measured, and both sit at paths that can be
named in advance, which is exactly what the Source interface already offers: `FilesMatching`
matches at any depth under a named directory and returns bytes with their layer.

**Why not the whole tree.** D70's reason still holds for it. A `node_modules` or a jar at a
path nobody named needs a walk the interface does not expose, and reading every file under
`/` for ELF magic collides with D112's per-scan budget on a large image — the budget is
"error, not truncation", so the application pass would cost the OS verdict. The measurement
says the whole tree is not where the gap is. Python and Java stay out for the same measured
reason, plus one of their own: the dist-info files found are RPM-owned, and reading them
without the package manager's file ownership would report every RPM-installed Python module
twice. The day a `python` or `java-archive` ceiling trips (D117) is the next increment, on the
same primitives.

**One pass, not ten.** Every pass reads each layer to EOF (D123), so ten locations probed one
at a time would have multiplied an image's layer reads by ten; the first cut did, and the
pass-counting test (`TestCatalogFromImage_EveryLayerPassHonoursTheContext`) caught it at 15
passes where an Arch image took 5. `collect` therefore grew a multi-root form with the tar
header in its match and a four-byte sniff before the read (`FilesProbed`), and the probes
share one pass: six on an Arch image now. A declined executable costs its four bytes, which
are not charged to the budget; `/usr/bin/bash` is not read.

**Three rules the branch review added.** (1) An entry under a probed root that the header
match declines — a symlink, a `chmod -x` copy, a wrapper script under the size floor — shadows
a lower layer's Go binary at the same name (A10), exactly as a sniff-declined one does; without
it the lower layer's binary surfaced as the image's, located in a layer the filesystem no
longer shows. (2) An executable larger than the per-file limit is declined at its header and
never read: it cannot be a Go binary this scan may read, and reading it only to fail the whole
scan would have turned a 600 MiB C++ program in `/usr/bin` into exit 2 for the image. (3) A
binary's unversioned `(devel)` main module — what every distro-built binary reports — is not
a component for the probe: the binary is identified by the OS package that installed it, and
counting the module added one `targetIncomplete` per Go binary to every image that ships one
(the branch's own differential dispatch breached `maxTargetIncomplete` on bci156, cleanstart
and archlinux at once). A `file:` target keeps counting it (D36): there the binary IS what
the caller asked about. The archlinux floors moved for the probe's real findings — captree's
Go 1.26.1 standard library carries CVEs grype does not report for an alpm-owned binary —
`maxFindings` 44 → 106 and `maxAssayOnlyFixed` 25 → 84, D93's 2× of the measured 53 and 42.

**What the probe does not say.** The RPM that owns a tree. ubi8n18's `node_modules` is the
`npm` and `nodejs-nodemon` RPMs' bundled tree, and 3 of grype's 41 npm tuples are CVEs assay
already reports under the owning RPM. A `locations[].ownedBy` field was designed and then
deferred to a follow-up on finding that neither the rpmdb nor the dpkg cataloger reads file
lists today (rpm's `BASENAMES`/`DIRNAMES` tags, dpkg's `info/*.list`) — not the one-field
addition it was first described as. Until then the npm package's path says where it sits and
the reader infers the owner.

**Verified.** At the caller, through docker-archive images: the nested dependency under the
global root is a finding at its nested path with its layer, while `esm/package.json` and a
tree under `app/` are not packages; a linux/amd64 Go binary in `usr/bin` yields its linked
module, while the same bytes under `/opt`, in `usr/bin/plugins/` and without the execute bit
yield nothing; a version-less `package.json` is one `notEvaluated`; the note and the SARIF
result name what was read and what was not; `applicationPackages` is `partial` and
`applicationScope` carries npm read / Go none / PyPI and Maven not-read with the roots.
`FilesProbed`: one layer open for three roots, a declined entry not returned, not charged and
still shadowing (A10) a lower layer's file, A10 held for every root of the pass. `npminstalled`'s
installed-package rule, skips and path order; `gobinary.ParseBytes` against `Parse`.
`scandiff`: an npm or go-module ceiling refused as an inventoried type; grype-only tuples of
both types never trip. **Sixteen mutations, sixteen caught** (two first needed a compilable
mutation; one — shadowing only the first root — needed the test that reaches it).

**Still open.** `ownedBy` (above). Python and Java inside images. Trees outside the three
roots and Go binaries outside the seven directories, disclosed as not read. An executable over
the per-file limit is declined silently — not a package, and nothing says it is a Go binary.

---

### D161 — Precision and recall are measured against committed ground truth (`cmd/truthset`)

*Revised 2026-11-10 (QA): a comparison the scan skipped can leave a label's CVE unjudged. A label is
UNEVALUATED when its package has a skip that names its CVE (by advisory id or, since report schema
21, `skipped[].cves`), a whole-package skip, or a skip the report cannot identify (a non-CVE id with
no `cves`, as in a capture from before schema 21); a skip naming other CVEs only changes nothing.
A finding that proves the CVE keeps its verdict (TP, or FP for a clean label); a fix the label
demands past such a skip is FIX-UNKNOWN, counted with UNEVALUATED. PREDATES still comes first.
Truthset report schema 3 (a new `outcome` value). The QA's capture read TN, exit 0; it now reads
UNEVALUATED, exit 1, live and `-offline` alike. An `-offline` capture is held to the SBOM its case's
label generates: the capture's `provenance.target.sha256` (D120) must equal the digest of that SBOM,
else every label of the case is UNEVALUATED with the reason -- a capture chosen by case name alone
judged a clean label at v1.0.0 TN against a v2.0.0 capture, where the live scan says FP (PR #268
review). A capture that records no target digest cannot be proven and is treated the same way. Such a
capture is set aside before the run-wide database check, so it neither fixes the database the run
is held to nor is held to it (review round 2: a stale capture sorting first had turned every proven
case into a digest mismatch, exit 2). The run's database is whatever the FIRST trusted capture
recorded, an empty digest -- a locally built database -- included (QA 2026-11-11): a local-database
capture sorting first had set no digest, so a published-database capture after it set the run's
and both passed as the published database's; the other order was exit 2. Either order is now the
same ERROR, and two local captures are one run.*

**Decision.** A second measuring tool beside the differential. `cmd/truthset` scans each
labelled package the way the SBOM path scans it — a one-component CycloneDX document carrying
the purl the image path would spell (D121) — against the pulled, signed database, and judges
the finding against a committed label: affected with this fixed version, affected with no fix
demanded, or clean. Labels live in `testdata/groundtruth/labels.json` (its own
`schemaVersion`, 1), one row per (package, version, CVE), each carrying the upstream statement
it was read from, its URL and the fetch time; a `class: matcher` row feeds precision and
recall, a `class: data` row names a known data gap (Debian 11 frozen before a DLA, D110) and is
judged and printed but kept out of the metrics, so the figure says what the matcher does with
the data it has. The figure is per family (alpine, debian, leap) and in total, each with a
Wilson 95% interval: a perfect run over 35 labels supports "at least 0.90", not "1.0". Exit 0
when every matcher label holds, 1 when one does not (a false positive, a false negative, a
fixed-version mismatch, or a package the scan could not evaluate), 2 when a scan could not run
or its output could not be read — D11's precedence. A fixed-version mismatch counts against
both rates (a wrong report, and the right verdict not produced), so a run that named every fix
wrong cannot print 1.000 on the boundary the tool exists to measure; two findings for one CVE
that disagree on the fix are a mismatch naming both, not whichever arrived first (D25). The scan
runs with `--config none`, so a `.assay.yaml` in the working directory never turns a waiver
into a verdict, and every case must carry the first case's database digest or the run is
untrusted. `-keep` writes each case's SBOM, scan output and exit code, `-offline` re-judges from
them with no scan (a kept exit 2 stays fatal), `-out` writes a JSON report
(`schemaVersion` 1, with the database digest and tool version). Stdlib-only, `package main`
under `cmd/`, not shipped by `make build`, `run(args, stdout, stderr, exec)` the testable seam
— `cmd/scandiff`'s shape. It runs in the weekly `scanner-diff.yml` after the differential,
against the same anonymously pulled artifact, and fails the job on exit 1 or 2.

**Why.** The differential (D93) is a proxy. grype shares assay's upstreams, so a feed error
both read is invisible to it, and its (package, CVE) tuple carries no version and no fix
state, so the fixed-version boundary — where the comparers' false negatives originate (D9) —
is outside what it can test. The 2026-11-04 QA ran a 32-case boundary harness by hand and
named a committed, repeatable version of it a release condition (§8, S-3). The seed is that
harness's 84 checks: 78 matcher-class, 6 data-class.

**What the first run found.** 77 of 78 held, and the one that did not was the label, not the
matcher. The seed had labelled Leap 15.6's `libopenssl3` 3.1.4-150600.5.53.1 clean for
CVE-2026-34182, reading the CSAF's `vendor_fix` alone. SUSE's document (revision 29,
2026-10-21: "more updates released, more updates marked as affected") lists the SP6-LTSS and
SAP 15 SP6 bare package ids under `known_affected` beside that released build under
`recommended` — ten of the document's 33 fixed products carry that shape — and the CVE page
shows "In progress" beside the released build (bugzilla 1266344). The key therefore carries a
fixed range and a no-fix range, the released build matches the second, and the verdict —
affected, no complete fix recorded, mirrored onto Leap 15.6 by D108 — is SUSE's statement. The
label was corrected to affected with no fix demanded, with that evidence. The seed's reading
had been circular: it took the then-current database's verdict as the truth, and the database
of 2026-10-28 had read the document from before the SUSE delta feed's stall (D122) cleared.
Two rules follow, both held by the labels file's validation: a label names its upstream
statement, URL and fetch time, and a `data`-class row says which gap it records.

**Expanded the same day: 140 labels, nine families.** 56 labels in six new families — rhel (ubi9's
RHEL 9: sudo, glibc, libxml2 from Red Hat's security data API and RHSA CSAF), alma (ALSA errata and
their OSV records: openssl-libs, curl, libxml2), amzn (ALAS2023: openssl-libs, curl, expat), wolfi
(the secdb and CGA advisories: openssl, curl, glibc), npm (OSV/GHSA: minimatch, brace-expansion,
tar) and go (OSV GO records: golang.org/x/net, x/crypto, x/text) — researched by one agent per
family from the upstream's own statements, never from assay, and re-fetched by a second,
adversarial agent per family (56 of 56 kept). The first live run held every verdict (0 FP, 0 FN)
and showed 11 fixed-version MISMATCHes that were all spelling: a finding's `evidence.fixed` is the
provider's own string — Red Hat's CSAF writes the epoch (`0:2.34-168.el9_6.19`), AlmaLinux's OSV
only a non-zero one (`1:3.2.2-6.el9_5.1`), OSV's Go records no `v` (`0.45.0`) — and the brief had
asked for the purl's epoch-less spelling. `expect.fixed` is spelled as the provider spells it; the
labels file's description says so. After the respelling: 126 judged, precision and recall 1.000
(0.937–1.000). The eight amzn labels read `PREDATES` against the 2026-11-08 artifact because that
database's Amazon Linux 2023 key is dated 2025-03-06 by the pre-revision KeyAsOf; the first
artifact built after D113 revised (PR #254) dates it by its own repos and judges them — the
validFrom rule doing its job on the day it landed. Their `expect.fixed` spelling is therefore
unverified against assay's string until that run; the Amazon provider writes a non-zero epoch the
way AlmaLinux's OSV does (`1:3.2.2-1.amzn2023.0.2`), and the two openssl-libs labels spell it so.
The loader reads a purl's name the way the CycloneDX reader does — a distro purl's last segment,
every other type's namespace joined into the name, `:` for Maven — so a label can never be named
in a way the finding's `package.name` is not.

**Gives up.** 140 labels over nine families is still a small set: a per-family lower bound near
0.5–0.8 is what it supports, and it says nothing about the families it does not cover (Fedora,
Oracle, Azure Linux, Photon, Arch, Ubuntu, PyPI, Maven, RubyGems and the rest). Labels age: an upstream that
revises its statement turns the run red until a human re-adjudicates — the intended failure,
the one the differential cannot produce, and why `source.fetchedAt` is mandatory. `validFrom`
is held against the key's own date since the same day: a label whose key `coverage[].dataAsOf`
(schema 17, D113 revised) is before its `validFrom` is listed as not judged — `PREDATES`, in the
report's count, out of the judged-label count, the metrics and the exit code — because a
database older than the day the expectation is known to hold at is evidence of nothing; a
document with no coverage date judges as before, a frozen key is dated by its freeze (the earlier
of the two dates, as `dbage.go` does), and a run in which every label predates the database
exits 2 rather than passing an empty table. The Debian:11 matcher labels therefore carry
`validFrom` 2026-08-19, the freeze they were verified against; the six data-class rows keep
2026-10-28 and read `PREDATES` while the key is frozen, which is the gap they record. The report
is schema 2 for the new count and outcome. An affected label with
no fix demanded is held by the finding's presence alone. The evidence line at a released-but-
still-affected build said "no fixed version recorded" while the key held the released build's
range beside it; D163 names that build there.

**Revised (2026-12-03, QA E12 F10 F11 F12 J4).** A run is one database (its whole provenance
record, not only the artifact digest), one assay build (version and commit), and one sample per purl
and CVE; an -offline capture whose scan applied a waiver is not judged; the labels file must be a
single JSON value. Report schema 4 adds databaseBuiltAt and toolCommit.

---

### D166 — A CycloneDX distro package is keyed by the OS declared in its own branch (revises D83)

**Decision.** The operating-system component is read where it sits. A distro package (apk, deb,
rpm, alpm) is keyed by the one OS declared among its own siblings; with none there, by the nearest
unambiguous one above it; and two different OS components side by side are no context at all for
the packages beside them. The subject (`metadata.component`) is keyed in the document's top-level
context and its children in theirs. An applicable OS still outranks a purl's `distro` qualifier
(D83); with no context the qualifier identifies the package; with neither, the package is cataloged
unkeyed and reported not evaluated with its reason — never keyed to a guess. The Target's own
distro (what the report, the EOL line and coverage name) is the top-level context's, else the one
the subject itself declares (as `metadata.component`, or one OS among its own children), else none
— an OS declared only in some other branch keys that branch and does not name the whole target.
Two OS components are one declaration when they resolve to the same ecosystem key (alpine 3.19.9
and 3.19.1 are both `Alpine:v3.19`). Two that differ side by side leave every package beneath
that level without context: the branch declares both, so inheriting from further up would key a
package to an OS its own branch contradicts. A package listed both at the top (unkeyed, no OS
there) and under a subject that keys it is one package, keyed by the listing that can be judged.
Without context, a purl's `distro` qualifier or an rpm's `repository_id` identifies a package even
when the document declares a distro elsewhere — the qualifier fallback this decision asks for.

**Why.** QA 2026-11-10: an Alpine OS component and busybox 1.36.1-r20 scanned to 2 findings at the
top of `components`, and to **0 findings, not evaluated 1, exit 2** under
`--fail-on-incomplete=target` when both were moved under `metadata.component` — the reader looked
for the OS in `bom.components` only. Checking the cross-branch case found a worse one: a document
with Debian 11 at the top and Alpine under the subject keyed busybox to `Debian:11` and reported
**51 false findings** on the public DB.

**Verified.** Against the QA's public DB (`sha256:1be2281a…`): `public-top-os` 2 → 2;
`public-subject-os` 0 / not evaluated 1 / exit 2 → **2 / exit 0**; Debian-top + Alpine-subject 76
findings (busybox as `Debian:11`) → 27 (busybox `Alpine:v3.19` 2, libc6 `Debian:11` 25). Through
`Run`: OS and package at the top, under the subject, and nested a level below the OS all key
`Alpine:v3.19`; the mixed document keys each package to its own branch; two OS side by side with no
qualifier → no finding, not evaluated 1, exit 2; the same with `distro=alpine-3.19.9` → keyed by the
qualifier.

**Revised (PR #270 review).** Two corrections, both found on the review's own inputs. An
operating-system component's children are keyed by it: Alpine as `metadata.component` with busybox
directly under it read not evaluated alone and **51 Debian findings** beside a Debian declared at
the top; it now reads Alpine 2 either way, and an OS among the children still comes first. And an
unkeyed listing merges into a keyed twin at the top only when that twin is unique: busybox keyed to
Alpine 3.19 and to 3.20 at the top plus an unkeyed busybox under a subject declaring both releases
had attached the third listing's install path to whichever release came first -- 3.19 one way
round, 3.20 the other, exit 0. That listing now stays its own package, unkeyed, not evaluated
(exit 2 under `--fail-on-incomplete`), its path on no finding; with one keyed twin it is that
package, as before. A second review round found the mirror case -- the unkeyed listing at the top
and the two keyed ones under the subject -- still merging into whichever came first: the check now
counts the releases an identity is keyed to across the whole document (a dry run of the subject
tree), not only the top level. And an OS parent that resolves to no key (no version, or `linux`)
no longer overrides what its children inherit or switches off their purl qualifier.

**Revised 2026-11-11 (QA).** An OS component naming a known distro with no release at all declares
the family and nothing more: it keys nothing itself, it refuses an inherited context of another
family (Alpine with no version as the subject under Debian 11 at the top read its qualified busybox
as Debian, 51 findings), and it leaves the purl's `distro` qualifier to identify the package -- as a
sibling of busybox it had switched the qualifier off (not evaluated). An ID this build routes nothing
for (`linux`) declares nothing. A release no key is built from (`edge`) is the document's identity as
before: the qualifier may not contradict it.

**Gives up.** Two OS components that describe the same distro and release count as one; two that
differ only in a field other than ID and VERSION_ID are not told apart. A document that declares
its OS only on some unrelated branch gives no context to packages elsewhere.

**Revised (2026-12-23), Trivy's names for five distributions.** Trivy names an operating
system by its own family word, and five of those are not the os-release id this entry keys on:
`alma`, `oracle`, `amazon`, `cbl-mariner` and `redhat` (measured on `trivy image --format
cyclonedx`, Trivy 0.74.0, twelve images pulled anonymously). The first four were no known
distribution, so by this entry's rule the component declared nothing, the `distro` qualifier
that carries the same word resolved nothing, and every OS package was not evaluated: 159 on
`almalinux:9`, 188 on `oraclelinux:9`, 106 on `amazonlinux:2023`, 107 on `amazonlinux:2`, 69 on
CBL-Mariner 2.0. Each is now read as the distribution it names (`almalinux`, `ol`, `amzn`,
`mariner`, `rhel`), in the component's name and in the qualifier's vendor half, before D198's
format check, D202's vendor check and this entry's own rules, all of which still apply.
Amazon's release is a sentence in Trivy's spelling, and exactly the three that were measured
are read: `2023.N.YYYYMMDD (Amazon Linux)` and `2023 (Amazon Linux)` as 2023, and `2 (Karoo)`
as 2. Any other text gives no key. The second was missed at first: Trivy writes it for the
images 2023.0.20230315.0 and 2023.3.20240108.0, whose documents stayed at 0 of 103 evaluated,
exit 2, until the third review round found them; they now give the image scan's 292
findings. `redhat` was already read in the qualifier (revision of 2026-12-21); read in the
component's name as well, a Trivy report of a RHEL image now names its distribution and its
end-of-life date, where its keys were right and its distribution was null. Rocky, Azure Linux,
Photon, SLES, Leap and Wolfi documents keep the keys they had. Over 2,036 saved SBOMs, 2,034
reports are identical before and after apart from provenance; the two that differ are RHEL
documents that now name their distribution.

---

### D165 — One package listed twice in an SBOM keeps the source version it states, and two that contradict are not judged

**Decision.** When a CycloneDX document lists one package both in `components` and in the subject
tree (`metadata.component` or under it — the duplicate the reader merges), what either listing
states about the source is kept, whichever listing came first. A source named without a version
(deb `upstream=glibc`, no `@version`) states the name only, so a version the other listing gives is
kept. Two listings that state different source names, or the same source at two versions, are a
contradiction the document makes: the package is judged on neither, as one target-cause skip whose
reason names both versions (sorted, so it reads the same either way round), so
`--fail-on-incomplete=target` exits 2 (D11). Carried on `pkgmeta.Package.Unevaluable`, which the
matcher reports as that skip after its comparer and coverage checks (so a package the database
could never judge stays a coverage skip with its remedy, D36) and before looking up anything.

**Why.** QA 2026-11-10: Debian 11 `libc6 2.31-13+deb11u14` listed in `components` with
`upstream=glibc@2.31-13+deb11u13` and as the subject with `upstream=glibc` scanned to 25 findings,
and the same two listings swapped to 20 — CVE-2026-4046 among the five lost — with no incomplete
mark either way. The merge kept the first listing's source and took the second's only when the first
had none, so a name-only source shadowed a versioned one. The rule it replaces was D25's own
anti-pattern: a verdict that depended on arrival order. Choosing the lower version instead was
considered and rejected — it would pick a side the document did not.

**Verified.** Through `Run` with a Debian 11 store whose glibc advisory is fixed in deb11u14: both
orders find it; two stated versions contradicting, in both orders, give no finding, one skip with
cause `target` naming both versions, and exit 2. Against the QA's public DB (`sha256:1be2281a…`):
`public-dupe-top-detailed` 25 → 25, `public-dupe-subject-detailed` 20 → **25** with CVE-2026-4046,
the contradiction variant 25 findings / exit 0 → 0 findings / targetIncomplete 1 / exit 2.

**Revised (PR #269 review).** Two stated source versions are compared with the package
ecosystem's own comparer (D9), not as strings: Debian's `2.31-13+deb11u13` and
`0:2.31-13+deb11u13` are one version, and listing both had left libc6 unjudged (0 findings, exit 2)
where either alone gives 25. A real epoch difference (`1:`) is still a contradiction; a key with no
comparer, or a version the comparer cannot parse, falls back to the strings.

**Revised 2026-11-11 (QA).** The key the document gives an identity -- known from the dry run over
the whole document -- is adopted by both listings BEFORE their source versions are compared, so
Debian's `0:` spelling is one version whichever listing carries the `distro` qualifier: three
libc6 listings, one keyed, read 25 findings in one order and 0 (exit 0 under `--fail-on low`) in
the other. And the architecture a purl states is part of the dedupe identity: two listings of one
name and version at `x86_64` and `aarch64` are two installs, the second its own not-evaluated
package rather than a path on the first's findings; a listing stating no architecture merges with
either -- unless the document keys its arch-less identity to two releases through two
architectures, which is the mirror case again and is refused. The key a merge adopts comes from the
subject tree alone, never from a second top-level listing: two top-level listings stay two
packages, and an unkeyed third under the subject must not carry one's key to the other (PR #277
review).

**Revised 2026-11-11 (release check of main 42b0c09).** Four corrections to the above. An OS whose
ecosystem keys from its ID alone -- Wolfi, Arch, the other release-less ecosystems -- declared with no
version beside its packages is a context as a versioned OS is, not a family: `wolfi` as a sibling
of openssl read 0 of its 84 findings, exit 0, while the same OS as openssl's parent or with a
version read all 84. Two known families declared with no release beside one package refuse the
context whichever was declared last: `debian 11`, `alpine`, `debian` had keyed busybox to Debian (51
findings) while `debian 11`, `debian`, `alpine` left it to its `distro=alpine-3.19` qualifier (2);
now both orders read the qualifier, and both leave an unqualified busybox not evaluated. The key a
merge adopts, for a listing stating an architecture whose twins of that architecture state none,
is what the document says of the name and version without one: the QA shape with the arch left
off the keyed record had read 25 findings in one order and 0, incomplete 1, in the other. And a
listing stating no architecture that joins one stating an architecture takes it, so a bare
top-level busybox beside an x86_64 and an aarch64 install of one release joins the first and
leaves the second its own install (2 components, 4 findings; it had absorbed both: 1 and 2). The
dry run's per-identity recount is gone too: it had made the subject walk quadratic, a
1,000-package subject tree taking 544 ms and 490 MB where it takes 4 ms and 3.4 MB; a test holds
the allocation count linear.

**Revised again 2026-11-11 (release check of main 5197df4).** Two of the corrections above went
too far, and one shape they created is now settled. The key an arch-stating listing falls back
to is what records stating NO architecture key its name and version to -- not what every
architecture's records together key theirs to: an Alpine 3.19 stated only for aarch64 had keyed
a separate x86_64 install whose records state no release (4 findings and no not-evaluated for a
document that keys x86_64 to nothing; now 2 ARM findings, 1 not evaluated, exit 2 under
`--fail-on-incomplete=any`, in either order). A bare listing still meets every architecture's
keys, since it may be any of them. And a bare listing beside listings stating an architecture is
evidence about the name and version, not a claim about one install: beside two or more
arch-stating twins of one release it is lent to every twin it does not contradict and counted as
no package of its own; beside exactly one it IS that install, takes its architecture and its purl
(so a VEX statement scoped by `arch=` reaches it -- it had kept the bare purl and missed), and
what it stated before the join is lent to any later twin of the identity it agrees with. A twin
it contradicts is not joined: that twin is its own install, and the bare listing waits for one it
agrees with; one that contradicts every twin is its own listing, marked with the contradiction
(D165), while the installs are judged on their own statements. Before this, the bare listing
joined whichever twin came first: the same Debian 11 SBOM read 45 findings with amd64 listed
first and 25 with a contradiction and exit 2 with arm64 first; an x86_64-scoped OpenVEX
suppressed 1 finding in one order and 0 in the other. Now both orders read 45 and 3+1.

**Revised a third time 2026-11-11 (release check of main b732cac).** The revision above walked
its candidates in Go map order, and the rule it stated was not the rule it applied. Four
corrections. An arch-stating install that states no source version takes the bare records of its
identity as candidates TOGETHER, judged against the install as listed: candidates that contradict
each other leave the install unjudged with the reason naming both versions (the document states its
source two ways and the install states none), and only candidates that agree lend. Before, the
first candidate the map walk reached was lent and the next dropped as contradicting it: one Debian
11 SBOM read 70 findings in 53 of 64 runs and 65 in 11, both with nothing incomplete; now 45
findings, the i386 install unjudged, exit 2, identically in 64 independent processes. A bare listing
joined by an arch-stating twin lends what it STATED -- the snapshot is taken before the join gives
it the twin's key -- so an aarch64 install the document keys to nothing stays not evaluated whether
listed before or after the keyed x86_64 one (2 findings, 1 not evaluated, exit 2 under
`--fail-on-incomplete=any`; one order had read 4 and 0). A bare listing that contradicts its ONE
arch-stating twin is not that install: it is its own listing, keyed as the install is and marked
(D165), and the install's own finding stands wherever the two are placed (the typed-top placement
had marked the install itself and lost its 20 findings: 0, exit 0 under `--fail-on low`). And a
join keeps every qualifier either listing stated (`mergePURL`, `pkgmeta.PURL.String`): a VEX
statement scoped by `distro=` reaches an install whose arch came from the other listing (the
twin's purl had replaced the kept one whole, and the statement no longer matched).

**Revised a fourth time 2026-11-11 (release check of main 60c512c).** Two corrections to the
revision above. (1) The bare listings of an identity are weighed against each install once the
whole document is read (`weighBareListings`), not as each install is met: a join had weighed no
candidate at all and an own only those joined by then, and the pair named was the first two
candidates -- one of which stated no source and so marked nothing -- so three bare listings (two
at different source versions, one stating none) left the sourceless install judged in one
placement (90 findings, exit 0) and unjudged in another (70, exit 2). Every install now takes
the evidence of every bare listing it does not contradict, lent in the document's order through
`keepEvidence`, which marks the contradiction between two of them with both values sorted in the
reason; the installs that state a source version keep their findings, and the three placements
agree. The pool is the listings an install joined and, since the PR #288 review, the bare listings
under the subject that met arch-stating twins at the top (`dedupe.pooled`): lent as each was met,
the first had given its source version to the install stating none and the next was skipped as
contradicting what had just been lent, so the mirror placement -- installs at the top, bare
listings under the subject -- was judged by document order with exit 0, and with one twin the
contradiction was pinned on the second listing while the install stood; the top-level installs
are weighed too. A pooled listing lent to no install is a package of its own, marked when an install it could be
-- one of its own release, or unkeyed -- contradicts it, and otherwise judged on what it states
(2026-11-13 revision below). A
bare listing no install could join stays a package of its own, as before. (2) The merged purl spells the INSTALL's qualifiers where the two
listings disagree -- a bare twin's `distro=alpine-3.20` had overwritten the install's 3.19, and a
VEX statement written for 3.20 exonerated the 3.19 install (2 findings hidden, exit 0) -- and a
`distro=` that names another release than the one the package is keyed to is left off; a
top-level purl written without `@version` takes the version its joined listing states, so a
version-scoped statement still reaches the install. An OS package must satisfy the statement's
`distro=` at the precision the statement specifies (D121). The evaluated key establishes the
advisory release. A narrower qualifier also requires evidence from the installed PURL or the
package's local OS declaration. RHEL 9.4 and 9.6 share a database, so a 9.6 statement cannot
exempt the 9.4 installation. A statement finer than the installed evidence does not apply. The
v0.18.0 release review had relaxed that for an installed purl naming the major alone, because a
Debian image's purls spelled only os-release's `VERSION_ID` (`debian-12`) while a VEX document
written from the image's syft SBOM spells `debian-12.11`, so every such statement had been
dropped; the independent review the same day found the root cause instead: syft reads
`/etc/debian_version` (`supplementDebianVersion`) and the image path did not. Since v0.18.1 the
image path reads it too (`Distro.PointRelease`, D121 parity), the purl spells `debian-12.11`,
the strict rule stands, and a statement for 12.10 does not exonerate a 12.11 image. Since the main QA
of 672fe7a (2026-11-13) the file is asked for on a Debian image only, in the exact-path pass every
image makes for Bitnami's legacy marker: asked for in the first pass it had been read and charged
on every image. Conflicting
point releases leave only their shared advisory key
available for matching -- the Mixed scope two merged listings reach, and, since the 2026-11-13
Linux QA of v0.18.1, the same for one listing whose local OS component and purl declare two
(12.10 beside `distro=debian-12.11`): v0.18.0 and v0.18.1 had let the OS component's point
release pass as the install's and a 12.10 statement suppress the finding. The main QA of 672fe7a the
same day found the contradiction lost again when a second listing of the install was merged onto
the first: the scope had kept the local OS on a contradiction and the join keeps the kept
listing's purl, so apt listed as 12.15 at the top level and 12.14 under the subject was
suppressed by a 12.15 statement while the other way round it was kept. A listing whose purl
contradicts its local OS is Mixed from the start, as two contradicting listings merge to, in
every position. A Debian or Ubuntu codename in a purl's `distro=` (`bookworm`; the purl spec's own deb
example is the codename `jessie`) names the major -- in the statement, in the install's purl and in
the key an OS-less document is given: it confirms a local point release of that major and proves none of
its own (main QA of 672fe7a). Ubuntu codenames must agree with the evaluated Ubuntu release. A
language package matches an OS-qualified product through its explicit PURL qualifier and
the local OS evidence when available. Conflicting sibling OS families prevent this exemption.
Compatible descriptions of one installation, such as Oracle Linux 9 and 9.8, retain the
more specific release when both map to the same advisory key.

**Gives up.** Two listings of one package inside `components`, or both inside the subject tree,
are not merged at all (as before) and are each judged on what they state. A contradiction makes the
whole package unevaluated, including findings every reading of the document would have produced
and advisories keyed on the binary name: without `--fail-on-incomplete` such a scan shows the skip
and the notEvaluated count, but no finding for that package, and can exit 0. Judging both readings
and reporting the union was considered (PR #269 review) and not taken: the requirement was that no
reading be chosen, and a union is a reading the document does not state either.

**2026-11-12 revision (v0.18.1, review of the release's fix branches).** A bare listing that names
its release is placed with that release's installs however many releases the document holds. The
ambiguity rule -- a listing the document keys to two releases belongs to neither provably -- had
been applied through the document's aggregate to listings that state their own `distro=`, which
sent them down the first-match path: one name and version under Debian 11 and Debian 12 read 3
packages and exit 0 in one order of the installs and 4 packages with a spurious not-evaluated
listing and exit 2 under `--fail-on-incomplete=target` in the other; two Debian 12 bare listings
beside a Debian 12 install were judged on a contradicted source in one order only; a reason named
whichever same-release install came first. An unkeyed bare listing beside installs of two
releases now stays unkeyed in every order (the same rule, where it belongs), where it had taken
whichever release came first. The unlent listing's key and reason twin are taken per listing from
the installs of its own release (the "2 and 2" reason the independent review found).

**2026-11-13 revision (Linux QA of v0.18.1).** The pooling above places a bare top-level listing
beside whichever subject install took its twin's slot, which may be an install of another
release. When no install of the listing's own release exists -- one name and version listed bare
under Debian 11 and Debian 12, installed on Debian 11 alone -- v0.18.1 had fallen back to that
other release's install for the reason and reported the Debian 12 listing contradicted "7 and 7",
not judged, exit 2 under `--fail-on-incomplete=target`, where v0.18.0 judged it (2 of 2). Only an
install the listing contradicts names its reason; a listing no install of its release could join
is a package of its own, judged on what it states (the rule sentence above now says so).

**Revised (2026-12-03, QA A2 F3).** The same rule holds inside one listing. An SPDX package's purls
that resolve to one installed package merge what each states: source, a source version only one
states, SRPM file name, module stream. Two different values leave it unjudged (A2). A CycloneDX
component's repeated `aquasecurity:trivy:Src*` properties are read in full; two different values of
one property leave it unjudged (F3). An unjudged listing stays unjudged through the
subject/component merge.

**Revised (2026-12-21, the owner's decision, on cdxgen's real output).** An operating-system
component declares an operating system by an identity, and a name is one only when this build
knows it as a distribution. A component whose name it does not know and that carries no
`syft:distro:id` declares nothing, with or without a version: before, one with a version was
the document's identity and switched the purl qualifier off. cdxgen's `-t os` lists the running
kernel image that way (`os-image`, `5.15.0-203-generic`) beside packages that each state
`distro=debian-12`, and none of 413 was evaluated (measured 2026-12-18 on cdxgen 13.10.1,
exit 0 with no gate). An ID Syft states is os-release's own and stays the identity, known or
not; so does a known distribution at a release no key is built from (`debian` `sid`,
`alpine` `edge`). Such a component gives back the qualifier fallback and nothing else: beside a
real declaration the level is still ambiguous, and a branch that holds one among its children,
or whose parent is one that states a version, takes no outer branch's key (a Debian build under
a display-named branch inside an Ubuntu document had otherwise been keyed Ubuntu and judged
clean). A parent of that kind with no version at all states no release either and leaves what
its children inherit as it was, the rule PR #270 set and
`TestRun_PR270_AmbiguousTwinAndOSParent` holds (corrected 2026-12-23: this paragraph had said
"as its parent" without the condition). The rule is the
same for the subject's children; the report's `distro` field still names a subject as written.
An epoch contradiction is read from the component's version too when the purl has none. With it,
`distro=redhat-<version>` is read as `rhel-<version>` (the purl namespace written as the
vendor), an epoch written in a purl's version and again in its qualifier is one epoch and two
different ones leave the package unjudged, and the source is read from `cdx:deb:source` and
`cdx:rpm:sourceRpm` on the terms Trivy's properties are (QA 2026-11-20): only where the purl
names none, two values unjudged. Both 13.10.1 documents then agree with a scan of their image
(390 of 390 deb, 295 of 301 rpm; six module builds state no stream and are not evaluated).
cdxgen up to 13.4.0 writes purls with no qualifier, source or rpm release and is not read
(`docs/deferred-decisions.md`).

---

### D167 — The differential floors each probed ecosystem's application packages (`minApplicationPackages`)

**Decision.** A target in `.github/scanner-diff-targets.json` may name `minApplicationPackages`, a
floor per probed ecosystem (`npm`, `Go`) on the candidate's `coverage[].packages` under that key.
Go counts the package entries the probed binaries yield (each binary's `stdlib` included, a module
in two binaries twice), not the binaries; a key absent from `coverage` counts 0. It is a regression floor,
judged by the weekly run and by the nightly `-regressions-only` gate alike. A key outside the probed
ecosystems, and a floor below 1, are refused when the file loads. Committed: `ubi8n18` npm 118;
`bci156`, `archlinux` and `cleanstart-postgres` Go 1. No CVE count is pinned.

**Why.** QA 2026-11-10 removed every npm and Go package from four weekly captures (2026-11-09) and
both modes still said `ok`. The finding floors are dominated by OS packages: `ubi8n18` lost 236 of
525 components but only 53 of 7,025 findings, and `minComponents` is set on one target. D160's
probes could stop producing packages and nothing in the gate would notice.

**The numbers.** `ubi8n18`'s capture holds 236 npm packages. The floor is half of that, 118: low
enough that the npm tree's own churn under a digest-pinned image never reaches it, and high enough
that losing the probe, a root, or the nested copies trips it. The three Go targets hold 1, 3 and 3
Go package entries. Their floor is presence, 1: a Go count that small has no meaningful half, and what the floor
guards is the Go probe running at all. To re-measure, read `coverage[]` from a weekly capture's
`<target>.assay.json` (the `scanner-diff-*` artifact):

```bash
python -c "import json,sys; d=json.load(open(sys.argv[1])); print({c['ecosystem']: c['packages'] for c in d['coverage'] if c['ecosystem'] in ('npm','Go')})" ubi8n18.assay.json
```

**Verified.** On the 2026-11-09 weekly capture: the four originals hold every floor in both modes,
and all 26 targets stay `ok` in both; each removal variant breaches `minApplicationPackages.<eco>`
with exit 1 in both modes, where the v0.17.0 `scandiff` said `ok`. 8/8 mutations caught.

**Revised 2026-11-11 (QA).** `scandiff -offline` holds each capture to the floors file's pinned ref:
the capture's `provenance.target.argument` (D120) must name the ref's digest, else the target is an
ERROR with the reason -- a BCI capture kept under a target re-pinned to an Alpine digest had passed
both modes. A capture from before D120 records no target and is taken as it was. The grype capture
(`source.target.userInput`) and the trivy capture (`ArtifactName`) are held the same way, so a
target re-pinned with only its assay capture regenerated is not judged on the old image's other
two (PR #276 review); a trivy mismatch on an informational block is a warning.

**Revised 2026-11-11 (release check of main 42b0c09).** Three gate holes. A comparison scanner's
diagnostic JSON is the failure its exit says: grype exiting 2 with `{"error": ...}` had decoded to
zero matches, 101 agreements collapsing to 0 and the gate passing; a grype document is now one that
carries a `matches` field and an assay document one that carries `summary`, judged by shape live and
offline (`malformed … JSON: no "matches" field`), and a nonzero grype exit with any other JSON is the
hard failure. A scan that failed -- assay still exiting 2 after its retry, grype or trivy a hard
failure -- has its capture filed as `<name>.<tool>.failed.json`, with any good capture of that
name from an earlier run removed, so a human can still read it but `-offline` finds nothing to
replay: assay's well-formed document beside its exit 2 had failed the gate live and passed it from
the capture that run wrote. And an offline capture whose argument field is absent is identified by
the digests the tool recorded of the image it read -- assay's `provenance.target.image` index and
manifest digests, grype's `source.target` manifest, repo and image digests, trivy's `Metadata`
repo and image digests -- which a digest-pinned ref must be among; a stripped capture of the BCI
image had passed under an Alpine pin. The policy for a capture that records neither: under a
digest-pinned ref it is accepted with a warning saying so (nothing in it contradicts the ref), and
under a ref with no digest silently, since nothing could be checked.

**Revised again 2026-11-11 (release check of main 5197df4).** Four edges of the above. A grype
report's `matches` must be a JSON array: grype's diagnostic object can carry `"matches": null`,
which had decoded to zero matches and passed the gate live and offline (`[]`, what every real
capture with nothing to report carries, stays a valid empty result). trivy's diagnostic object is
judged by shape too (`SchemaVersion`, which every trivy report carries): with a nonzero exit it is
the hard failure -- on a committed floor an ERROR, exit 2, where it had been measured as 0 findings
and reported as a BREACH; on an informational block a warning that the measurement failed, with no
numbers to paste, where it had printed 0 as the measurement -- live and offline alike. A failed
run's capture marker (`<name>.<tool>.failed.json`) outlives a success capture the run could not
remove -- on Windows a reader holding the file open keeps it in place -- and a replay that finds
the marker no older than the success capture fails as that run did; the next successful run
removes the marker, so each replay reflects the last run (the sequence held by a test: success,
failure under a lock, replay, unlock, replay, recovery, replay). And a capture's identity is read
from the report's top-level `image` record as well as `provenance.target.image`: a capture
stripped of its provenance had passed under another image's pin although its `image.indexDigest`
named the BCI image.

**Revised a third time 2026-11-11 (release check of main b732cac).** The failed-run marker above
was placed in time by the files' modification times, and those are not the run's: a capture that
moved through a ZIP kept its bytes and lost its times, and replayed a failed run as a success. A
state file is now the replay's authority -- `<name>.<tool>.state.json`, written LAST by every live
run: `ok` with the SHA-256 of the capture's bytes, `failed` (output filed in `.failed.json`), or
`unsaved` when the scan succeeded but its capture could not be written (the old file held open on
Windows, so an earlier success's bytes must not stand in for this run's -- before, the marker was
removed first and the replay read the old 528 findings as the run that had breached live). A
replay reads the state first: `failed`/`unsaved` is that run's verdict whether or not a capture
lies under the good name; `ok` is honoured only for bytes whose SHA-256 the state names; a capture
with no state beside it (the weekly archive's shape) replays as before, except that a stray
failed-run marker beside it is refused rather than placed by time. The write seam
(`writeCaptureFile`) lets a test deny the write without a platform lock. And trivy's `SchemaVersion`
must be a number: its diagnostic object can carry the key with `null`, which had been measured as 0
findings (a BREACH on a committed floor, a measurement on an informational one); `[]` for grype's
`matches` and an empty trivy report remain valid results of nothing.

**Revised a fourth time 2026-11-11 (release check of main 60c512c).** The per-tool state file
above is not enough on its own, twice over. A second run in a reused capture directory, killed
while trivy ran, left its new assay and grype captures beside the first run's trivy capture, each
with a state saying ok, and the replay judged the three together as a pass. And a failed grype
run whose state file was held open on Windows -- with the earlier success capture it could not
remove either -- left the earlier run's `ok` state beside its own failed-run marker, and the
replay took the earlier success for the run's result. Every live run of a target now writes
`<name>.run.json` (`runRecord`): incomplete before the target's first scan, complete with every
tool's outcome and SHA-256 after its last, on every path out of the target. A replay reads the
record first: an incomplete run, a tool the run did not record, a failed or unsaved outcome, a
failed-run marker the run could not remove, or bytes other than the recorded ones each refuse
with the reason, and a record that does not parse is an error. The state files remain for a
reader. A capture from before the record (the weekly archive's shape) still replays using its
original states and hashes. Writing a record can fail, for example when a Windows reader holds
the file open. This produces a warning. Each new tool state carries the run ID and requires
the matching completed record, even when two runs produce identical bytes. If the starting
record cannot be written, scandiff marks the participating tools pending before scanning. A
replay during that run can then detect the interruption as soon as a state write succeeds.
Archive the entire directory so the record, states, reports and failure markers travel together.
A directory in which the interrupted run could leave no evidence can still look like the
earlier run. Likewise, reports copied without any metadata can only be read as legacy reports.

**Gives up.** A partial loss above the floor (ubi8n18 down to 118 npm packages) is not caught by
this floor; the finding floors and D117's ceiling see some of it. A floor is re-cut by hand when a
target's digest moves.

**Revised 2026-12-14: every probed ecosystem has a floor (Codex review, R8).** The image scan
probes seven ecosystems (`probedEcosystems`: npm, Go, PyPI, RubyGems, Packagist, NuGet, Maven),
and only npm and Go were floored: a candidate that lost every PyPI, RubyGems, Packagist, NuGet or
Maven package passed both modes, because no committed target held one (bitnami-legacy-pg's capture
held 3 Maven packages with no floor). The rule now: every probed ecosystem has a
`minApplicationPackages` floor on at least one committed target, held by
`TestCommittedTargets_EveryProbedEcosystemHasAFloor`, which loads the committed file and failed
on those five before the targets below were added. bitnami-legacy-pg gains `Maven` 1 (presence,
this entry's rule for a count too small to halve). Four digest-pinned targets join, each measured
by a live `scandiff -capture` run on 2026-12-14 (anonymous pulls, grype 0.116.1, trivy 0.74.0)
and banded by the existing rules: D93's 85% for `minAgree`/`minFindings` and 2x for
`maxFindings` (information since D177), D146's max(2x, x + 25) for `maxAssayOnlyFixed`, D117's
2x for `maxGrypeOnlyApp`, half rounded down for the application floor, the exact count for an
allowance, and a committed trivy block at the same 85% / 2x, as the Alpine, Debian and Ubuntu
targets carry:

| target | ref | measured (assay / grype / agree; trivy / agree) | floors |
|---|---|---|---|
| `fluentd` (RubyGems) | `mirror.gcr.io/fluent/fluentd@sha256:e9f2dc78e476d0368b2f9ab40e0ac0d6a29104075cefbb84dee54913f589b75d` (v1.16.5-1.0, Alpine 3.19) | 51 / 66 / 50; 50 / 50; RubyGems 31; assay-only fixed 1; notEvaluated 2, targetIncomplete 2 | minAgree 42, minFindings 43, maxFindings 102, maxAssayOnlyFixed 26, maxNotEvaluated 2, maxTargetIncomplete 2, RubyGems 15, trivy 42 / 42 / 100 |
| `phpmyadmin` (Packagist) | `mirror.gcr.io/library/phpmyadmin@sha256:600514171e264a2d447a7c136f0b88a21e3211e195f38f8d4160eca6e7f02ce8` (5.2.1-fpm-alpine, Alpine 3.21) | 326 / 508 / 321; 341 / 326; Packagist 56, npm 1; assay-only fixed 5; grype-only `binary` 92 | minAgree 272, minFindings 277, maxFindings 652, maxAssayOnlyFixed 30, maxGrypeOnlyApp binary 184, Packagist 28, trivy 277 / 289 / 682 |
| `mealie` (PyPI) | `ghcr.io/mealie-recipes/mealie@sha256:b56da41cf17850ede8557a60ff4041843b943fb473d6c9c1a020718490988e52` (v1.4.0, Debian 12) | 1,038 / 1,026 / 898; 917 / 917; PyPI 135, Go 1; assay-only fixed 131; grype-only `binary` 86 | minAgree 763, minFindings 882, maxFindings 2,076, maxAssayOnlyFixed 262, maxGrypeOnlyApp binary 172, PyPI 67, trivy 779 / 779 / 1,834 |
| `kavita` (NuGet) | `ghcr.io/kareadita/kavita@sha256:bd163e1051da7d2d64b52485bca1f35860340766bde7a19d2adf226ab2e680c0` (0.8.0, Ubuntu 20.04) | 1,283 / 1,070 / 157; 1,230 / 1,230; NuGet 85; assay-only fixed 1,126; grype-only `binary` 137 | minAgree 133, minFindings 1,090, maxFindings 2,566, maxAssayOnlyFixed 2,252, maxGrypeOnlyApp binary 274, NuGet 42, trivy 1,045 / 1,045 / 2,460 |

kavita's numbers are its end-of-support Ubuntu 20.04 side's, not its NuGet tree's: 1,206 of its
1,279 findings are Ubuntu's, and roughly 1,074 of the 1,126 assay-only fixed tuples (a finding-level
estimate) sit there, where grype agrees on 157 tuples and trivy on 1,230. It is banded by the
rules all the same; its floor on what R8 is about is `NuGet` 42. scandiff also prints, in every
mode, `info: target=<t> ecosystem=<eco> packages=<n> (not judged: no minApplicationPackages floor
names it)` for a probed ecosystem a target's capture holds that the target does not floor; it never
breaches and never moves the exit code. On the committed file it names phpmyadmin's npm 1 and
mealie's Go 1, left unfloored because each ecosystem is held elsewhere. The four targets added
272 s of scanner time to a local run (assay / grype / trivy: fluentd 6.6 / 13.5 / 3.6 s,
phpmyadmin 19.3 / 21.3 / 7.3 s, mealie 43.4 / 27.4 / 15.7 s, kavita 53.2 / 37.5 / 23.5 s; 278 s
wall for scandiff over the four), on images of about 1.2 GB together by grype's reported image
size, each pulled once per tool.

**Verified (R8).** The 2026-12-14 capture of the 26 existing targets plus the four new ones
replays `ok` on all 30 in both modes with the edited file, the 26 rows byte-identical to the run
before it; the only change in stderr is the Maven info line on bitnami-legacy-pg, which the floor
replaces. Removing one ecosystem's coverage and findings from a copy of the capture (run record
and state re-sealed) gives exit 1 in both modes with `minApplicationPackages.<eco>` named, for
Maven (bitnami-legacy-pg, `want=>=1 got=0`), RubyGems (fluentd, 15), Packagist (phpmyadmin, 28),
PyPI (mealie, 67) and NuGet (kavita, 42); on Maven and Packagist it is the only floor that trips.

**Not done (R8).** Two join defects stay as they are, so agreement on Maven and PyPI tuples is
understated: grype names a Maven package by its artifactId alone, and grype lowercases PyPI names
while assay keeps the distribution's case. No keycloak target (a larger Maven tree) was added.
The trivy floors were cut from one night; D145's look at whether a floor tracks another scanner's
feed more than the candidate's needs nightly history the new targets do not have yet. The
workflow comments that still say 25 targets (`scanner-diff.yml`) were not touched.

---

### D164 — A finding's JSON carries the record's related ids (schema 20)

**Decision.** `findings[].advisory.related` is the record's own `related` identifiers, omitted
when empty — schema 20, additive. `cmd/truthset` joins a label's CVE through the record id,
`aliases`, `upstream` and `related`, and falls back to the ratings' `advisoryId` only when the
record names no CVE at all -- so a document from before schema 20 joins too when an annotation
source rated the CVE, and an annotation for another CVE cannot make a finding answer for it.
`cmd/scandiff` forms CVE tuples from `related` as well (its bare-id bridge is unchanged, because
widening it moves the column `maxFindings` judges).

**Why.** Several record families name the CVE they fix only in `Related`: Amazon ALAS, Fedora
Bodhi and Oracle OVAL through their own providers, and the distro-authored OSV records `osv` keeps
`related` for -- Rocky RLSA, AlmaLinux ALSA/ALBA/ALEA, Chainguard CGA (D71) -- whose `aliases` and
`upstream` are empty. The matcher looks advisories up through it (it does not group on it:
`identifiers` reads ID and aliases) and `--explain` prints it; the JSON did not, so a JSON consumer
could reach such a finding's CVE only through `ratings[].advisoryId`, and only when an annotation
source (NVD, opt-in; EPSS; KEV) had rated that CVE. D161 found it on 2026-11-10, the first night the amzn labels were
judged (the first artifact built after D113 revised): the four affected amzn labels read FN
although assay reported every one — `ALAS2023-2025-1225` with fix `1:3.2.2-1.amzn2023.0.2` for
CVE-2025-9230/9231 — and the weekly truthset step would have failed from 2026-11-15. The user
asked for both fixes, each tested.

**Verified.** `TestJSON_AdvisoryCarriesRelated` (an ALAS finding renders both CVEs, a record
without `related` omits it); `TestRun_ALASFindingJoinsItsCVE` (related alone, ratings alone,
neither = still FN). Live against the 2026-11-09 nightly: 134 judged, 0 FP, 0 FN with the
schema-20 build, and the same with the schema-19 build through the ratings join (every amzn CVE
there is NVD-rated). Mutations 5/5 after the review (truthset's last-resort rule, scandiff's
related tuples).

**Gives up.** Nothing in the table or SARIF changes; a consumer pinned to schema 19 sees one
more optional field.

---

### D163 — A finding on a released build the advisory still calls affected names that build

**Decision.** When the window that holds the installed version is an open `[0, ∞)` one and the
same entry carries single `[0, X)` windows the installed version has cleared — the shape a CSAF
provider writes, one window per shipped build beside the bare id still under `known_affected` —
the finding's evidence reason reads "`<v>` is at or above the released fix `<X>`; the advisory
also lists the package as affected at every version, with no fix recorded for that" — `X` the
highest such fix — instead of "with no fixed version recorded". Nothing outside that shape is
rewritten: an open window that opens above 0 belongs to another release line (a multi-branch OSV
record), a fix of `0` is D88's never-affected sentinel, `[X, X)` is an empty window, and a range of
any other shape is one the walk may have refused (PR #264's review found all four reading "released
fix" in the first draft). Nothing else changes: the verdict is still
affected, `evidence.fixed` is still empty, the fix state is still the open range's own (D52), no
JSON field is added. A version below a fix the advisory still offers is told about that fix, as
before; a `last_affected` bound is not a released fix. Implemented in `version.AffectsVersion`
after the range walk, so every provider's data and every caller — table, JSON, SARIF,
`--explain` — reads the same sentence.

**Why.** D161's first run (2026-11-09) corrected a label on exactly this shape: SUSE lists SLES 15
SP6-LTSS's and SAP 15 SP6's bare `libopenssl3` under `known_affected` beside the build it released
for CVE-2026-34182, `3.1.4-150600.5.53.1`, while its CVE page says "In progress" (bugzilla
1266344) — ten of that document's 33 fixed products carry the shape. The key therefore holds a
fixed range and an open one, and at the released build only the open one holds. The verdict was
right and the reason was misleading: a reader with `5.53.1` installed was told no fix was
recorded about a package whose fix they could see they had. Red Hat's CSAF produces the same
shape between an erratum and a reopened flaw. The user chose, on 2026-11-10, to change the words
and not the verdict: the distro's "still affected" is its statement, and assay reports it.

**2026-11-12, CVE-2026-34182.** The June security advisory shipped
`libopenssl3-3.1.4-150600.5.53.1` for Leap 15.6. The November recommended
update shipped `3.1.4-150600.5.70.1` and added an optional compatibility
setting to the protection already present in the June build. In VEX revision 32
the outstanding affected status had cleared. Using the later recommended
EVR as the security boundary made the default June build appear vulnerable.
For the verified SU/RU package lines the DB records the earlier security fix
when the current document supports that reconciliation. An explicit unresolved
product status still follows the rule above. The package-version verdict
assumes the vendor's default configuration.
[June security advisory](https://www.suse.com/support/update/announcement/2026/suse-su-20262393-1/)
· [November compatibility update](https://www.suse.com/support/update/announcement/2026/suse-ru-20265150-1/)
· [SUSE VEX record](https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-34182.json)

**Verified.** At the caller through `Match` (Leap 15.6 `libopenssl3`: below the released build
the fixed range still names the fix with state fixed; at it the reason names the released build
and the state stays unknown) and at `AffectsVersion` (at and above the build; an open range
alone, a fix still above the version and a `last_affected` below it all keep the old sentence; a
version below a later fix is not rewritten about an older released build; the highest cleared
fix of several is the one named; the review's four non-CSAF shapes keep the walk's own sentence).
Mutations: six, six caught — the open-range-only guard first
needed the test that reaches it (a version below a later fix), and `last_affected` counted as a
fix is caught by the old-sentence table.

**Gives up.** The released build is in the reason text, not a field: a consumer that wants it as
data reads the key's own ranges through `--explain`, or waits for a `releasedFix` field, which
would be a schema bump this change did not need. "Released" is the fixed range's word for the
build; whether the distro has since withdrawn it is not knowable from the data.

**Also closed on 2026-11-10, no change: livepatch dating.** The question held open on
2026-11-09 — whether Amazon Linux 2's livepatch topic should take part in dating its key at all
(D113 revised) — closes without a change: KeyAsOf now dates each release by its own repositories,
the livepatch topic no longer drags AL2023's date, and D100's measurement that every livepatch
advisory names a `kernel-livepatch-<version>` package (so none can match a mainline kernel) still
holds. The trigger to reopen is an AL2 scan whose `coverage[].dataAsOf` is set by that topic.

**Revised (2026-12-04, QA C8).** A Go finding's advised fix keeps to the installed version's own
release line (major.minor). The Go database splits one module into several entries, one per import
path or per release line, each open from 0: GO-2025-3442 lists CometBFT as `[0, 0.38.17)` for
`.../blocksync` and `[0, 1.0.1)` for `.../internal/blocksync`, a package the 0.38 line does not
have; GO-2025-3448 lists one wasmvm/v2 import path three times, fixed in 2.0.6, 2.1.5 and 2.2.2.
Since QA 2026-12-03 C8 an advisory's entries for one package are judged as one union, so the order
they are written in changes nothing; the union clears only at the last line's fix, and 0.38.16 was
advised 1.0.1 while 0.38.17 — the vendor's fix for that line — was still found and advised 1.0.1.
Now, when an entry holding the version is fixed on another line and some entry names a fix on the
installed line: below that line's fix, the line's fix is advised; at or above it, `evidence.fixed`
is empty and the reason says no version is advised because the module version alone cannot show
whether the install is still affected. Either way the reason names the other entry's fix and, when
the database recorded them, its import path (`Affected.Imports`, read from OSV's
`ecosystem_specific.imports` at build — a database built before this change says it does not record
them). The verdict is unchanged — the scan does not know which packages of a module a build imports,
so the union still decides affected — and the record's own clearing fix stays on the rating
(`ratings[].fixed`), so the finding is not unfixable and `--fail-on-unfixable` reads it as before.
Other ecosystems keep the union's advice. No JSON field is added. **Gives up:** a split by import
path whose entries are plain successive minors (path A fixed in 1.5.0, path B in 1.6.0, 1.5.3
installed) is told "no version advised" where 1.6.0 would have been right; the data cannot tell that
shape from a release line, and the reason still names 1.6.0. Reading the paths a binary actually
imports (govulncheck's symbol reachability) is not built.

---

### D162 — A probed location names the OS package that owns its file (extends D160)

*Revised 2026-11-10 (QA): an owner path is spelled only through the image's own top-level directory
links (bin -> usr/bin, Fedora's and Arch's sbin -> usr/bin, lib64 -> usr/lib), each resolved from /
the way the kernel resolves it, instead of a twin table assumed for every image. Before, it was tried on every image, so on an
image whose /lib and /usr/lib are two directories an APK owning only lib/... was named the owner of
the independent usr/lib/... copy. The probe pass observes the top-level bin/sbin/lib* entries
itself (no extra pass); the exact path is still tried first and the layer-order rule is unchanged.
A link spells a twin only for an ownership record no older than the layer that made the link: an
upper layer that deletes a real lib64 and relinks it to usr/lib leaves the older record's lib64/...
paths naming the deleted directory's files, not the independent usr/lib/... copy (PR #267 review).
A top-level link is resolved through the other top-level links a component at a time, as the
kernel walks it (QA 2026-11-11): `lib64 -> lib -> usr/lib` lends the owner, and `/sbin/../usr/lib`
through `sbin -> usr/bin` is `usr/usr/lib`, not `usr/lib`, so it lends nothing to the independent
`usr/lib` file; the link's layer is the latest on the chain.*

**Decision.** Every location of an image's probed application packages (D160) carries
`ownedBy` — the `{name, version}` of the OS package whose file list names that path — when
one does. The four package databases all record their files, and each is read where it already
is: rpm's `BASENAMES`/`DIRNAMES`/`DIRINDEXES` header tags (file *i* is `DIRNAMES[DIRINDEXES[i]]
+ BASENAMES[i]`) by all three backends into `Result.Files`; apk's inline `F:`/`R:` lines from
the `installed` database already in hand; dpkg's `var/lib/dpkg/info/<pkg>[:<arch>].list` and
pacman's `files` beside each `desc` as two more roots of the probes' own layer pass — the pass
count stays six. Two rules make a match an ownership claim rather than a path coincidence.
Exact file: the package that owns `usr/lib/node_modules` says nothing about the files under
it, so an image author's globally installed module under the RPM-owned root stays unowned, and
a `.list` for a package the inventory does not hold (removed, not purged) owns nothing. Layer
order: a package manager writes a file and its database (or list) in the same layer, so a file
in a LATER layer than the record that names it — `npm install -g npm@latest` over the npm RPM's
tree — was put there by something else and is unowned, whatever its path says (the review's
first finding; the location's `layerDigest` and the record's layer are both known). A deb's list
on a merged-`/usr` system may say `/bin/foo` for the regular file the probe found at
`usr/bin/foo`; both spellings are tried. Ownership is additive information, so nothing about it
fails a scan: an unreadable `.list` (a line past the scanner's bound) owns nothing and the scan
goes on, where the first draft exited 2. JSON only — `findings[].package.locations[].ownedBy`, schema 19,
additive; the table, `--explain` and SARIF print no locations today and gain none. Nothing is
suppressed: the npm finding and the owning RPM's finding both stay, now visibly about one file.
The design record `2026-11-09-image-app-probe-design.md` proposed one string
(`"npm-1:8.19.4-..."`); two fields spare a consumer parsing a NEVR.

**Why.** D160's probes said where a tree sits and not who put it there, and on the measured
images the answer is mostly the distro: ubi8/nodejs-18's whole `node_modules` is the `npm` and
`nodejs-nodemon` RPMs' bundled tree, and 3 of grype's 41 npm tuples there are CVEs assay already
reports under the owning RPM. A reader deciding whether to act on the npm finding or the RPM's
advisory had to infer the owner from the path. D160 deferred the field on finding that no OS
cataloger read file lists; this is that follow-up, with all four rather than the two named.

**Measured, 2026-11-09, on three differential targets with the branch build.** ubi8/nodejs-18:
15 of 15 probed locations with findings owned — 11 by
`npm 1:10.8.2-1.18.20.8.1.module+el8.10.0+23091+f8fc3a53`, 4 by `nodejs-nodemon
3.0.1-1.module+el8.10.0+23091+f8fc3a53` (BerkeleyDB). bci-base:15.6: `usr/bin/container-suseconnect`
owned by `container-suseconnect 2.5.5-150000.4.75.1` (ndb). archlinux: `usr/bin/captree` owned by
`libcap 2.78-1` (pacman) — the binary D160's archlinux re-band was about is libcap's, not a
standalone package's. The SQLite backend has no live target among the three; it is held by a
generated fixture whose headers carry the tags, because the committed `rpmdb.sqlite` fixture's
headers do not. The real BerkeleyDB fixture does: `passwd 0.80-4.el8` owns `/usr/bin/passwd`.

**Verified.** Caller first, through the image path: dpkg (a `.list` names npm's bundled
minimatch, the same package at an unlisted path has no owner, a `.md5sums` beside the list is
never read) and apk (`F:`/`R:` lines own the Go binary at `usr/bin/tool`, a second binary is
unowned) through `Run`'s JSON at schema 19; rpm (the BerkeleyDB fixture's passwd, a Go binary
at `/usr/bin/passwd`) and pacman (a `files` whose `desc` is in the inventory owns, one whose desc
is not does not) through `catalogFromImage`. The readers' own tables: a header whose three tags
disagree (missing, count mismatch, index past `DIRNAMES`, negative) owns nothing; a truncated
store is unreadable as a whole; apk's `R:` before any `F:` and a record with no `P:` own nothing;
dpkg's `/.` is not a file; pacman's directories are not files; a dpkg list whose `:arch` no
package carries owns nothing; a location spelled with a leading slash still matches. From the
review (eight findings, eight fixed): a package.json the author's later layer replaced over
the deb's is unowned while its sibling stays npm's; a deb list's `/bin/tool` owns the probe's
`usr/bin/tool`; an unreadable list owns nothing and the scan still exits 0; an apk record
whose `R:` precedes its `F:` cannot inherit the previous record's directory. Mutations after the
review's changes: 32 judged, 30 caught, 2 documented equivalents (an unreadable list's `return`
against nil files; `strArray`'s stated bound against the loop's own failure); 26 of 26 before them.

**Gives up.** Ownership reaches the JSON only. A hardlinked or symlinked copy of an owned file is
not the owned path and is unowned. dpkg's lists are read for every Debian-family image whether
or not a probe found anything there (a few hundred small files in one pass). An owned file whose
package is in the inventory under a different name than the list's (a dpkg rename mid-upgrade)
is unowned rather than guessed.

**Known limit (QA 2026-11-20).** rpm and apk keep one database file, so a later package operation
rewrites every record into its own layer. A file the image's author replaced between the two is
then labelled as owned by the package. JSON only; no verdict reads it. Closing it means comparing
the file with the digest the record holds.

**Revised (2026-12-03, QA I5).** dpkg diversions apply (QA 2026-12-03 I5): a locally diverted path
is owned by no package; a path diverted by a package is owned by that package alone; the diverted-to
path is owned by the single non-diverting package whose list names the original; an unreadable
diversions file leaves no dpkg list owning anything.

---

### D168 — Contradictory or ambiguous OS evidence in an SBOM is reported, not resolved (extends D166)

*Decided 2026-11-19, recording what v0.18.2 through v0.18.6 built.*

**Decision.** When a CycloneDX document's operating-system evidence does not place a package
in one release, the package is reported not evaluated with the reason, and nothing is
guessed. Five fields on `pkgmeta.Package` carry it, none of them in the JSON report:

- `OSConflict` — the OS declaration beside or above the package contradicts itself, for
  example with two version ids, two ids, a name against an id, or Ubuntu pretty names that
  disagree on LTS.
- `AmbiguousOS` — an unqualified package sits beside more than one OS release.
- `UncoveredRelease` — the package is placed in a release no advisory key is built for
  (`debian-sid`), by an OS declaration or by its own `distro=` qualifier. It is part of the
  listing's identity, so it does not merge into a covered twin. A listing that states no
  release at all joins such a twin when that is the only release its name and version state.
- `VEXDebSource` — a deb listed once under a named vendor and once with none keeps a
  VEX-only view of its source: only the named vendor's listing supplies it.
- `MixedDebVendors` — a deb listed under two different vendors is identified by neither
  purl, so no purl-scoped VEX statement is applied to it.

`Package.Source` (D8) is unchanged and still drives advisory lookup.

The matcher skips `OSConflict` and `AmbiguousOS` as target-incomplete, so
`--fail-on-incomplete=target` reaches exit 2, before any coverage check.

Ubuntu codenames follow the same rule. A codename that contradicts the declaration's own
version, or another declaration's codename, voids codename evidence for the document, so a
codename-scoped VEX statement (`distro=JAMMY`) is not applied. A generic display name
(`linux`) lends no codename and can still contradict one.

**Why.** A wrong release key is a silent false negative (D6), and a waiver applied on
contradictory evidence hides a finding. Reporting the package as not evaluated is the only
outcome that is loud in both directions.

**Not decided here.** Whether these reasons should appear in the JSON report as a field of
their own, which is a schema bump, rather than only as the skip reason.

---

### D169 — `db update` follows a tag forward only

Decided 2026-11-23, from the 2026-11-20 QA audit. `db update` installed whatever the reference
resolved to, provided it was signed. The signature (D137) is key-based with no transparency
log and is made over the digest, so it says who built an artifact and nothing about when it
stopped being the current one: every artifact ever signed verifies for ever. A registry or
mirror serving last month's tag therefore passed every check and replaced a newer database with
exit 0. D139's warning covers only part of it — a database more than seven days old, on stderr,
at scan time.

**Decision.** An artifact whose database was built before the one it would replace is refused,
exit 2, with the previous database left in place and both build times in the message. Two
things lift it, both named by the operator: `--allow-older`, or a `--from` reference that names
the artifact by digest. A digest names one artifact, which is how a bad publish is rolled back,
so that use keeps working without a flag. An equal build time is not older, a first install has
nothing to be older than, and a database that states no build time on either side is not
ordered at all.

**Compared on** the two databases' own `Meta.BuiltAt`, after the download and the signature
check, not on the manifest's `built-at` annotation before it. The same field is read on both
sides, and an annotation is a second statement that a hand-packed artifact need not keep in
step with what it holds. The cost is one download on the path that ends in a refusal.

**Gives up.**

- A database built locally (`db build`) is newer than the published one, so going back to the
  published artifact needs `--allow-older`. That is the flag's ordinary use, and the message
  names it.
- `db build --ratings-only` rewrites `BuiltAt` (the audit's separate finding), so a database
  refreshed that way reads as newer than an artifact holding newer advisories.
- This is not freeze protection. A registry that keeps serving the artifact already installed
  is not refused; `--db-max-age` and D139 are what notice that.
- `db build --seed` is unchanged: a seed is a baseline to carry forward from, and D60's guard
  compares what was built against what is published.

Other tools, from memory and not re-read against their current source: grype replaces its
database only with one built later, ClamAV's freshclam declines a mirror behind the local
version, and TUF makes both rollback and freeze part of the metadata.

**Held by** five tests through `Pull`/`PullWith` (refusal with the database and no temp file
left; the flag; the digest; a newer and an identical artifact need no flag), one through
`run` for the dispatch, and eight mutations.

---

### D170 — An image's inventory is the database of its own package format

Decided 2026-11-23, from the 2026-11-20 QA audit. `catalogFromImage` read the first package
database it found in a fixed order — apk, dpkg status, status.d, rpm, pacman — and nothing
else. No decision recorded that order; it was the order the formats were added in. An image
carries one database, so it was right on every image measured, and wrong on the two shapes
that carry a second:

- A Debian 12 image with a one-record `lib/apk/db/installed`: the apk record was the whole
  inventory, the three dpkg packages and their findings were gone, and the scan printed "No
  known vulnerabilities found in 1 package(s)" with exit 0 under every gate. One file, added in
  any layer, hid an image from the scanner.
- Fedora's `dpkg` rpm ships an empty `/var/lib/dpkg/status`. The dpkg branch read nothing and
  the scan failed with "none of [...] holds an rpm database" while the rpmdb held every
  package.

**Decision.** The database read is the one of the format the image's own identity implies.
The format is read off the comparer the image's ecosystem key resolves to (`version.For`), so
the table that orders a distro's versions also names its inventory, and an RPM distro this
build has no key for (centos, openEuler) is still an RPM distro. When the identity implies no
format, or its database is absent, the old order decides, except that an empty dpkg status
never outranks a database holding something. Every other database found with something in it
is reported not read — stderr, JSON `unread[]`, SARIF `assay/not-read`, and
`--fail-on-incomplete` in both scopes, since an image is the caller's to fix (D36, D109).

**Not merged.** Reading both and joining them was considered and refused. The packages are
keyed by the image's one ecosystem (D7), so an apk package beside a Debian inventory would be
looked up under `Debian:12` and ordered by the deb comparer: a wrong answer in either
direction, presented as an evaluated package.

**Gives up.** An image whose os-release lies gets the database its lie names; the real one is
then the second database and is reported, so the scan is loud rather than right. Without
`--fail-on-incomplete` that is a stderr line and an `unread[]` entry beside exit 0, the same
standing every unread path has. A genuinely dual image (an rpm base with a full Debian chroot)
has one of its two inventories reported, not scanned. No JSON schema change: `unread[]`
already exists.

**Held by** two tests through `Run` (the Debian shape, and the gate), a table of seven images
through `catalogFromImage`, the Fedora shape in two spellings, and eight mutations.

**Revised (2026-12-03, QA C1 C2).** When the identity implies a format and its database is absent, the
old order still decides which database is read, but that database's packages are not keyed by the
image's ecosystem: they are reported not evaluated and get no purl in the distro's namespace, which
is the 'Not merged' reasoning applied to the fallback. The missing native database is reported not
read (unread[], stderr, SARIF assay/not-read, --fail-on-incomplete in both scopes) with the image's
ID and the database read instead. An image with no identity keeps the old order with its packages
keyed as before. No schema change. In the same pass, the identity is read from usr/lib/os-release
when etc/os-release is absent (os-release(5) order, C1).

---

**Revised 2026-12-16: of two rpm databases, the one that holds a package.** D44 and D76 read
the rpm database from the first of `usr/lib/sysimage/rpm` and `var/lib/rpm` that has one,
SQLite before the older backends. Docker Hub's `oraclelinux:9` of 2026-12 (manifest
sha256:ea46b7a1...) ships an `rpmdb.sqlite` with no package in it at `usr/lib/sysimage/rpm`
(212,992 bytes) beside the real one at `var/lib/rpm` (18,427,904 bytes). The empty one was
preferred, and the scan ended "none of [...] holds an rpm database", exit 2: an official base
image could not be scanned, on every release. Found while measuring D202 on real images; the
differential's Oracle target is pinned to an older digest and did not show it. The rule: where
an image holds more than one rpm database, the candidates are read in the order of preference
and the first that lists a package is the image's (`findRPMDB`, `holdsAPackage`); with one
database nothing more is read, and with none that holds a package the first is kept and the
scan is refused as before. The image now reads 186 of 186 packages from `var/lib/rpm`, exit 0.
Tests:
`TestCatalogFromImage_ADatabaseWithNoPackageDoesNotHideTheOneThatHasThem` (six shapes, with
that image's own empty database as the fixture); three mutations, all caught.

**Revised again 2026-12-16: the rpm database that was not read is reported.** The revision
above left two databases that both hold packages unreported, and said so. Measured the same
day on images built from real databases (no official image of 25 has the shape): with a
second database of 186 packages the preferred one's 105 were read and nothing was said on
stderr, in `unread[]`, in SARIF or by `--fail-on-incomplete`, exit 0; where a later layer
rewrote `var/lib/rpm` the report was the earlier layer's inventory. And the revision had made
one thing worse: a preferred database that does not read stops the scan when it is alone
(exit 2), and beside a second one that holds packages it was passed over in the same silence.
The entry's own rule covers both: "every other database found with something in it is
reported not read". So each rpm database that was not chosen is reported not read, with the
one that was (`rpmDBNotRead`: stderr, `unread[]`, SARIF `assay/not-read`,
`--fail-on-incomplete` in both scopes), when it holds package records or does not read. Two
are not a second inventory and are not reported: one that reads and lists no package
(`oraclelinux:9`'s, still exit 0), and one whose bytes are the chosen one's, which is the same
file reached through the `var/lib/rpm` link of every relocated image (RHEL 10, Fedora, SLES).
Which of two real inventories is the image's is still not decided here: the preference
stands, rpm's own `%_dbpath` is not consulted, and the report now says a second one exists.
No schema change: `unread[]` gains an entry. Tests:
`TestCatalogFromImage_ASecondRPMDatabaseIsReportedNotRead` (eight shapes),
`TestRun_ASecondRPMDatabaseTripsTheIncompleteGate`,
`TestCatalogFromImage_TwoRPMDatabasesBesideAnotherInventory`,
`TestCatalogFromImage_NoRPMDatabaseHoldsAPackage_ThePreferredOneAnswers`; eight mutations,
all caught.

**Revised (2026-12-23), two databases of one format: dpkg and apk.** The rpm rule of
2026-12-16, that the first database holding a package is read and another holding one is
reported, had no twin for the two other formats that keep a database in more than one place.

- dpkg. `status.d` was looked for only where there was no `status` file (D54). A distroless
  image with a one-package `status` file written over it lost every package it came with: 119
  findings became 0, nothing unread, exit 0. An empty `status` file made it an image with no
  package database at all, exit 2.
- apk. The first of the three paths that existed was read. A one-record
  `lib/apk/db/installed` over a Wolfi image, whose database is at `usr/lib`, took it from 123
  findings to 0 with nothing said.

Both formats now follow the rpm rule. Of `status` (with its journal applied) and `status.d`,
and of the three apk paths in their order, the first that holds a package is the inventory;
where none does, the first stands and the read reports it as before. Another one is listed in
`unread[]` when it holds a package record, holds a link where a record should be, or did not
read: `a second dpkg database holding N package record(s); the one at <path> was read as this
image's inventory and this one was not`. A `status` file with no package whose journal dpkg
refuses, or whose journal entries are links, is one that did not read. Where the database
chosen holds no package, or none was used, the reason says what the other one is and names no
inventory.

Three are not listed, because nothing is lost with them: an empty one; for apk, one whose
bytes are the chosen one's, the same file reached through the `lib` link; and, for both
formats, one that read whole and whose every record has the name, version and architecture of
a record in the inventory. The last is the dpkg form of "the same bytes": `status` and
`status.d` can never be equal byte for byte, and Bazel's `rules_distroless` writes both from
one package list. It also covers an apk database that one layer wrote through the `lib`
link's name, which leaves the lower layer's copy under `usr/lib`, because a layer's entry is
read under the name it was written by. rpm keeps its rule as it was.

Cost: the first layer pass, which already visits every entry, now says whether anything lies
beneath `status.d`, so an image with a `status` file and no `status.d` pays nothing (5 layer
opens on a Debian image before and after), and one with both pays one pass (6).

Gives up, both in deferred-decisions, Known hazards: `status.d` is found where a layer spells
it, so one that is itself a link, or sits under a linked `var/lib/dpkg`, is neither looked
for nor reported, as before; and a layer that rewrites the apk database through the link's
name with a version changed leaves a lower copy that is no longer covered, which is listed,
so `--fail-on-incomplete` exits 2 on an image whose inventory is complete.

### D171 — A waiver for one CVE of an errata waives that CVE, not the errata

Decided 2026-11-23, from the 2026-11-20 QA audit. An errata record — an ALAS, ELSA, RLSA, ALSA
or Bodhi update — lists the CVEs it fixes in `related` and is one finding. D71 and D72 put
`related` into `Finding.Identifiers` so `--explain`, a CVE search and the rating join could
reach it; D102 and D104 match a waiver against "the finding's whole identifier set", reasoning
about aliases, which are other names for one vulnerability. Together they made a waiver naming
ONE bundled CVE suppress the whole errata: an ignore rule or VEX statement for CVE-A took CVE-B
out of the verdict with it, exit 1 became exit 0, and nothing said the waiver had covered more
than it named. One VEX document saying `not_affected` for CVE-A and `affected` for CVE-B gave
exit 0 or 1 by statement order, because "latest statement wins" was resolved across both.

Other scanners, as read on 2026-11-23: grype matches an ignore rule against the match's own id
and reaches related ids only with `include-aliases: true`, where it too drops the whole match;
its OpenVEX path matches the match's own id alone. trivy reports per CVE (from memory, not
re-read), so the question does not arise. assay was the most permissive of the three.

**Decision.** A finding records the CVEs it **bundles**: CVE-shaped ids a joined record lists
only in `related`, less any the finding also carries as its own id, alias or upstream
(`Finding.Bundled`). A waiver is read against the finding's own names first and suppresses it
as before — the errata id, an alias, a package-only ignore rule. A waiver naming a bundled CVE
waives that CVE alone (`Finding.Waived`): the finding stays in `findings[]` and keeps gating,
and is suppressed only when every bundled CVE is waived, with each CVE's own reason. A finding
that also carries a CVE as a name of its own is not suppressed by its bundle being waived.
VEX precedence is resolved per CVE. The two waiver passes add up: an ignore rule for one CVE
and a VEX statement for the other suppress the finding between them.

**Shown everywhere.** JSON `findings[].waived` (schema 23, additive), a `waived:` line per CVE
under the table, a clause in the SARIF message, a `waived:` line in `--explain`, and a stderr
line counting the CVEs waived on findings still reported.

**Gives up.** The finding's severity is the errata's, so waiving its worst CVE does not lower
the band: an errata record carries one rating, not one per CVE. A pipeline that waived an
errata finding by one CVE sees it reported again on upgrade — what it had been hiding. Grype's
opt-in to the old behaviour is not offered; naming the errata id does the same thing and says
what it does.

**Held by** five tests through `Run` (ignore rules; VEX, including four orderings of a mixed
document; the two mechanisms together; a CVE that names the finding; every renderer) and
fourteen mutations.

**Revised (2026-12-03, QA A1, K1, A4, I6).** Three shapes had kept a bundled CVE a name of the
notice's own, so its waiver suppressed the notice: a USN's `UBUNTU-CVE-...` spelling (a
distributor's per-CVE id is now read as the CVE it names, in the bundle and in a waiver), and a
record that is no CVE itself but aliases several (Arch's AVG lists its group's CVEs as aliases;
two or more distinct CVE aliases are now read as a bundle, one alone is still the record's own
name). A waived CVE's KEV listing and EPSS score no longer trip `--fail-on-kev` or
`--fail-on-epss`, nor count in `knownExploited`; the notice's severity is unchanged. SARIF says a
result "is reported for the other CVEs it bundles" only when one is left.

**Revised (2026-12-23), a bundle is cut record by record.** K1 held for a record alone and was
undone as soon as a second record joined the finding. Findings group on any shared identifier,
so the record that bundles CVE-A and CVE-B and a record that IS CVE-A are one finding. The
bundle was cut from the finding's names as a whole ("less any the finding also carries as its
own id, alias or upstream"), the second record made CVE-A such a name, and the bundle lost it:
a waiver for CVE-A was then read against the finding's own names and suppressed the finding,
CVE-B with it. With both per-CVE records joined the bundle was empty and any one waiver
suppressed everything. Found by the source review of 2026-12-23 and reproduced through `Run`;
in the published database two pairs have the shape, both Arch (`openssl` with AVG-154 and
AVG-67, `lib32-openssl` with AVG-155 and AVG-68), where a rule for CVE-2016-7055 alone moved
the whole AVG-154 finding, CVE-2017-3731 and CVE-2017-3732 included, to `suppressed[]`.

The bundle is now what each joined record bundles by itself (`bundleOf`): only what one record
says of itself is subtracted, a CVE it carries as its own alias and lists again in `related`.
A name a joined record gives the one CVE it is — its own id, an alias that is no CVE — is read
as that CVE when the finding bundles it (`soleCVE`, `Finding.aliasOf`), as A1 reads a
distributor's per-CVE spelling: naming AVG-67 waives CVE-2016-7055 and nothing else. A name
two records give two different CVEs names neither, whichever record came first, and stays a
name of the finding.

**Unchanged, and still given up.** A waiver naming the bundling record's own id suppresses the
finding, as decided above. So does one naming a CVE that is a name of the finding and that no
joined record bundles (a record that is CVE-C, joined to a group of CVE-A and CVE-B by a name
that is no CVE): D171 reads the finding's own names first, and that rule is not revisited
here.

**Held by** one test through `Run`, each row under an ignore rule and under a VEX statement:
the group beside one and beside both per-CVE records, each CVE named, either per-CVE record
named by its own id, every CVE waived, two groups folded into one by a third record, a name
two records give two CVEs, and the controls that were right before (the group alone, the
group's own id, a record that is one CVE, two unrelated records, a joined CVE nothing
bundles, a record's own CVE that it also relates to). `soleCVE` and the alias map have tables
of their own. Sixteen mutations, sixteen caught, two of them only after a row was added (the
names of a finding folded into another, and the subtraction within one record).

**Revised (2026-12-23), CVEs in upstream, and what a GHSA id still takes.** The third review
round of the same day held this entry against the published database and found two more
shapes.

An AlmaLinux or Rocky Linux errata carries its CVEs in `upstream`, which is where OSV writes
them (D3), and a record's upstream was counted among the names of what the record itself is.
Such an errata therefore bundled nothing, and a waiver naming one of its CVEs named the
errata: a rule for CVE-2022-4203 suppressed ALSA-2023:0946 with CVE-2023-0286 and six more.
This entry names ALSA and RLSA among the errata it covers, and they were not covered. A
record that is no CVE itself and names more than one distinct CVE, in its aliases and its
upstream together, now bundles them (`bundlesCVEs`). 3,232 ALSA and 2,870 RLSA records of the
published database do, and so do the RXSA, DTSA, CGA and CLEANSTART records that name two or
more. One CVE named alone is still the record's own name. Which records join into one finding
does not change: upstream is not identity (`identifiers`), so an errata and the record that
is one of its CVEs stay two findings.

Not closed: a GHSA record that OSV lists as an alias of another GHSA record. OSV exports
aliases as a closure, so where one Go report covers two advisories, each GHSA record carries
both CVEs and the other record's id. The two join into one finding, each reads as a record
that bundles both CVEs, and the id of either is a name of the whole finding. In
`github.com/swaggo/http-swagger` a rule for GHSA-49w7-5r33-jm9m (moderate) suppresses the
finding whose displayed record is GHSA-xg75-q3q5-cqmv (high). 175 pairs of live GHSA records in
the Go, PyPI, crates.io, RubyGems, Packagist and Maven archives share a package and several
CVEs. Naming the CVE waives that CVE alone, as above; naming the GHSA id does not. Which CVE a
GHSA record is cannot be read from closed aliases, so either the record becomes the unit of a
waiver or two records of one database stay two findings. Both change how findings group
(D25); neither is made here, and the shape is recorded in deferred-decisions, Known hazards.
The CHANGELOG sentence that a GHSA id waives its CVE alone holds for a record that names one
CVE.

### D172 — A distributor notice whose every CVE is reported is not a second finding

**Decision (2026-11-23).** A finding that is only a USN, DSA or DLA is removed when every CVE its
`upstream` names is already reported for the same package, and the notice is named on those
findings (`Notices`; JSON `findings[].notices`, schema 24; `--explain`).

**Why.** OSV publishes an Ubuntu or Debian update twice: one record per CVE and one for the
notice, linked by `upstream`, which is not identity (D3). Each vulnerability was reported again
under the notice, with the same fix and no severity: 13 of 56 findings for jammy's openssl
(QA 2026-11-20), all unknown, so `--fail-on-unknown` failed on a set whose every vulnerability
was rated.

**Nothing may be lost.** The notice stays if it names no CVE, if its upstream holds anything that
is not one, if any of its CVEs is not reported for that package (which includes a record that
could not be evaluated), or if it states a fix and one of its CVEs' findings states none.

**A kept notice bundles its CVEs (D171).** Its upstream had been read as names of its own, so a
waiver for one CVE suppressed the notice and the CVEs beside it.

**Gives up.** A waiver naming a USN id matches nothing once the notice is folded. The id is not
made a name of the CVE findings, because the same waiver would then suppress them.

**Revised (2026-12-03, QA F4).** "Nothing may be lost" now covers the notice's band and fix: it
stays when it is rated above a CVE finding it would fold into, or states a fix above that finding's
(by the package's comparer; a pair that cannot be ordered keeps it). A High USN fixed in 3.0 had
folded into a Low CVE fixed in 2.0, and the scan passed a High gate at a version the notice still
covered. An unrated notice that says nothing else folds as before.

**Revised (2026-12-11): a USN is the notice for the scanned release alone.** Found by the
comparison with Trivy and Grype of 2026-12-10: on three Ubuntu images 82 USN rows stayed
unfolded, 66 of them naming CVEs, and 109 of the 279 tuples assay alone reported came from
them. A USN covers several Ubuntu releases, and its record's `upstream` is the union of every
release's CVEs. A CVE that does not apply to the scanned release has no record for it, so it is
"not reported for the package", and the rule above could never fold the notice. The row then
took the NVD rating of every CVE on it: seven rows were banded by a CVE that is not that
release's (focal's libsqlite3-0 critical through one). Of 65 unreported (release, source, CVE)
pairs checked against Canonical's tracker, 63 were not-affected.

Canonical's record says which CVEs are each release's: `affected[].database_specific.cves_map`.
The provider keeps that list on the entry (`Affected.NoticeCVEs`, with `NoticeScoped` so an
empty list and no list stay apart), and the matcher narrows a scoped notice's `upstream` and
`related` to it before anything reads them: the fold, the ratings joined by CVE, the report.
An identifier that names no CVE is kept, and so is the stored record, which other packages
share.

One addition keeps what the map alone would lose. With the tracker loaded (D85), a CVE the
record's upstream names and the map leaves out stays on the entry when the tracker still calls
the source affected in that release (`ignored`, `needed`, `needs-triage`, `pending`,
`deferred`). CVE-2024-26720 on focal's `linux` is the case: USN-6767-1 fixed it, the fix was
reverted, Canonical took the CVE out of the notice's map, and the tracker says "ignored (end
of standard support, was needed)". The notice is the one place that CVE shows for the package.

Measured by simulation on the saved outputs (not on a rebuilt database): of the 66 CVE-bearing
rows 62 fold, and all 16 notices that name no CVE stay. jammy 497 findings to 458, kavita
1,213 to 1,197, miniforge 111 to 104; no per-CVE finding is removed. Weighed and not taken:
also removing a map CVE the tracker calls not-affected, which would trust the tracker over the
notice on seven focal kernel pairs where they disagree. Without the tracker
(`UBUNTU_TRACKER_ENABLE=0`) the list is the map alone. A database built before this reads as
it did.

### D173 — A database records what it holds, and can be checked against it

**Decision (2026-11-23).** The build stores a sha256 of each data bucket's entries in `Meta.Digests`.
`assay db verify` reads the whole database and compares (exit 2 when it differs); `assay scan
--verify-db` does it before scanning. Off by default.

**Why.** bbolt checksums no data page, and nothing re-reads the database after the download is
verified. Damage on disk makes lookups miss without an error, and the scan reads clean: 2 KB of
zeros turned 3,000 findings into 80 with exit 0 (QA 2026-11-20). Reading it all costs 10.5 s on a
3.2 GB database (6.4 million entries, measured 2026-11-23), too much to add to every scan.

**Over the entries, not the file.** `db push` compacts and strips, and `db update` writes the
artifact record into what it pulled (D127), so a file hash names a file nobody else has. The
metadata record is not covered for the same reason. `StripEnrichment` re-records the bucket it
empties. The build pays the same read once. Additive metadata, so no store schema bump.

**A panic or a memory fault while reading is damage.** `Verify` and the first read in `Open` return
both as `ErrDamaged`; a damaged root page used to crash the process. Lookups during a scan are not
guarded.

**Gives up.** A database built before this has nothing to compare and is refused by both commands.
This is a check against corruption, not tampering: whoever can write the file can write the digests.
The signature (D137) covers the artifact up to its installation.

**Revised (2026-12-03, QA E6 G1).** The digests are also checked at three points: `db build --seed`
checks the seed (`--ratings-only` checks its copy), `db push` checks the snapshot it packs, and `db
update` checks the download before installing it. A mismatch is refused at all three, and `db push`
does not waive it under `--force`, because --force accepts a narrower artifact on the operator's
word and no word makes a damaged one what its build recorded. A database with no digests passes all
three with a warning. The 2026-11-17 artifact is one, so this is the path today's artifact takes
until one built with digests is published.

### D174 — An AL2 build is judged by the repository that publishes its version line

**Decision (2026-11-23, revises D78).** AL2 core and its extras topics ship different version lines
under one package name, all keyed `Amazon Linux:2`. A repository that publishes advisories for a
name is the judge of its own builds of it: the span between its first and last fix is cut out of
every higher repository's `[0, fixed)` for that name. A repository that publishes none for the
name is nobody's line, and its builds keep the reports of the lines above.

**Why.** A fully patched core kernel (4.14.355) was reported for 367 advisories of kernel 5.4, 5.10
and 5.15, postgresql 13.22 for 17 of postgresql 14, each naming another line's fix. Measured on the
live feeds of 2026-11-23, over every published build: 4,734,669 (package, CVE, repository pair)
reports of a CVE the build's own repository had fixed, to 1,376, over 13 names whose repositories
ship one line side by side (docker, golang) and so are not cut. Those patched builds draw none now.

**A lower bound on every range was rejected.** It also clears the lines nobody publishes for: 16
repositories (kernel-ng, php 7.2 to 7.4, postgresql 9.6 and 10) would have read clean. php 7.4.33
keeps its 33 reports.

**The span is the fixes', not the repository's package list,** so nothing more is fetched. It is
never wider than the line: no published build of a cut range's own repository falls in a span
below it (0 of 646 cuts). A build from before its line's first fix is in no span and still draws
the lines above. In a gap the window closes with `last_affected`, so no fix is named: the next
line's first fix is not one for a build under it.

**Two spans meeting at one upstream version are one line** (revised 2026-11-23, on the first
database built with this). Core ships each kernel-livepatch's 1.0-0 and the livepatch topic its
1.0-2 and later; 1.0-0 was cut out of 263 of the topic's entries and read clean of every fix the
topic has for it. The measurement above missed it because it counted only advisories of the build's
own repository. No other name of the 7,778 narrowed entries has that shape.

**Gives up.** On a line that publishes advisories, a CVE Amazon has fixed only in another line is no
longer reported. That report was never Amazon's statement about the line, but it was right
whenever Amazon had simply not fixed it yet. AL2023 is not covered: 364 of its entries would have
been narrowed, and whether those are separate lines was not examined.

### D175 — A RHEL build is judged by its own minor's fix

**Decision (2026-11-24).** Where a Red Hat record holds several fixes for one package and the
installed release names a RHEL minor (`.el10_2`), only the fixes naming the same minor are
compared, if the record has one. Otherwise every fix counts, as before. An open range (D48) is
kept. The version is the one compared, so a binary judged on its source is judged on the source's
minor (D134). Red Hat's keys only, at match time.

**Why.** Red Hat fixes a CVE once per live minor and its CSAF keys each build to the major. curl's
CVE-2026-1965 is 8.12.1-4.el10_2.3 and, since 10.3, 8.12.1-9.el10_3; 4.el10_2.7 carries the fix and
was reported for being below 10.3's build. The shape is common, 15,935 (CVE, package) entries of
Red Hat:10 and 16,317 of Red Hat:9, and shows on every image until it is rebuilt on a new minor.

**Measured** on the pinned images and the database of 2026-11-24: ubi10 513 findings to 457, ubi9
728 to 720, ubi8/nodejs-18 unchanged. grype reports none of the 64 removed. 40 findings now name
their own minor's fix, the one grype names. The truthset holds 143 of 143.

**What other scanners do.** grype pins the fix of the host's minor, from its database since
2026-07; trivy compares the highest fix and reports the 8 on ubi9; Clair's matcher compares each
record whose repository CPE matches. The package's own release was chosen over the host's: it is
evidence about the build, it is in an SBOM, and a 10.3 host that still has 4.el10_2.7 has the fix.

**D144's windows were rejected here.** Cutting the range below the next minor's fix clears an
unfixed 8.12.1-7.el10_3.

**A support channel's second fix of the same minor is kept.** The branch review found 8 CVEs (193
entries) whose minor was fixed on mainline and again in EUS, E4S or TUS: CVE-2026-93520 is
xorg-x11-server 34.el9_8.5 and later 34.el9_8.6. D47 does not key a channel's builds, so the rule
would have cleared the first. The provider now adds such a build to the fixes, only where another
minor's mainline fix is above it, so that no build is reported that was not before this decision. It
takes effect in databases built from this version.

**Gives up.** A CVE Red Hat fixed in one minor and fixed again only in a later one is no longer
reported on the first, and nothing in the feed tells that from an ordinary fix: by dates, about 18
CVEs. CVE-2022-32885 is the one channel refix left out, 2.46.3 being above every mainline fix. With
a database from before this version the 8 CVEs above are cleared as well.

### D176 — A Hummingbird fix stated without an epoch is read at the installed build's

**Decision (2026-11-25).** On the Hummingbird key, a fix that states no epoch is given the epoch of
the installed version it is compared with, when that has one above 0. A fix that states an epoch
keeps it, and a build without one stays below such a fix. Every other key keeps rpm's reading, a
missing epoch is 0.

**Why.** The feed writes part of its fixes without the epoch the builds have. The provider restores
what another document states (QA 2026-11-20), but libpng, nodejs20, xz, perl-Socket and
perl-Storable are stated with one nowhere, and nodejs24-npm with two. Every installed build of those
was above every fix: clean, with nothing skipped.

**Measured** against Red Hat's public Hummingbird repositories on 2026-11-25: of the database's
37,927 fixed entries all 12,396 that carry an epoch have the repositories' own, the ones the
provider inferred among them, and 353 that carry none have one there. Over the 3,342 x86_64 builds
with an epoch, findings go 95,366 to 95,994, none lost, and none of the 628 is on the newest build
of its package. libpng 1.6.56 gains 13 CVEs and nodejs20 14. mod_ssl and mod_proxy_html, epoch 1
under httpd's 0, gain 22 from httpd's entries. On nodejs24-npm 195 findings name another of the
record's fixes.

**What other scanners do.** grype compares epochs only where both sides state one. trivy has no
Hummingbird support that a search of its code finds.

**Reading the repositories at build time was rejected**: it adds a feed to the nightly, and 72
entries name builds the repositories no longer hold. This needs no new database.

**Gives up.** A package whose fix truly had epoch 0 and whose version went down when the epoch was
added is reported on a fixed build. The measurement above holds none.

### D177 — A ceiling on a total finding count is information, not a breach

**Decision (2026-11-30).** `maxFindings` and `trivy.maxFindings` are printed as an `info:` line
(`not judged: growth, D177`) in every mode, the weekly differential's included, and never fail a
run. The ceilings that count a disagreement, `maxAssayOnlyFixed` (D146) and `maxGrypeOnlyApp`
(D117), are still judged weekly and demoted only under `-regressions-only` (D114). Every floor is
unchanged. The Monday review routine runs at 05:30 UTC, not 01:30.

**Why.** Both count every finding on a digest-pinned image, and that number grows whenever a feed
publishes a fix for a package the image holds. 18 of the 29 changes to
`.github/scanner-diff-targets.json` since 2026-09-01 were re-bands, and every `maxFindings` breach
in that time was benign growth. `trivy.maxFindings` counts trivy's own findings and so says
nothing about assay: on 2026-11-30 it went 126 to 191 on `ubuntu2204`, 68 of them USN-9202-1,
which assay and grype already reported. The FP explosion `maxFindings` was meant to catch is an
assay-only fixed tuple, which `maxAssayOnlyFixed` counts. The routine read the 2026-11-30 log
before the run had started: the weekly began at 02:01 UTC and the routine fires at 01:30.

**What other scanners do.** grype's release quality gate compares its results with labelled
matches (yardstick) rather than holding a count, and fails on a drop in quality or on unlabelled
matches. A count's growth is not a defect there either.

**A relative ceiling (assay at most k times grype) was rejected for now**: it needs k chosen and
measured per target, and the 2026-10-13 wolfi case shows grype's growth reaching assay's column
through the bridge, so the ratio would move with grype's feed too.

**Gives up.** An explosion of assay-only findings with no fix (wont-fix, not-fixed), which
`maxAssayOnlyFixed` leaves out, now fails nothing; it shows as an `info:` line and in the table's
`ONLY_ASSAY` column. The routine reads that column each week.

### D178 — An image's Python distributions in the standard site directories are read

**Decision (2026-12-07).** The application probe pass (D160) also admits a Python distribution's
core metadata directly in a site directory: `<site>/<x>.dist-info/METADATA`,
`<site>/<x>.egg-info/PKG-INFO` and the single file `<site>/<x>.egg-info`, where `<site>` is
`python3` or `python3.N` `site-packages` or `dist-packages` under `usr/lib`, `usr/lib64`,
`usr/local/lib` or `usr/local/lib64` (`internal/cataloger/pythoninstalled`). Only `Name` and
`Version` are read; nothing is imported or run. A distribution whose every metadata file an OS
package owns (D162) is dropped: it is that package's files, judged by the distro's advisories. The
scope record names `PyPI` `read` or `none` with its roots, where it was `not-read`; JSON report
schema 27, additive.

**Why.** The 2026-12-07 cross-check built an OCI image holding the requests 2.20.0 wheel in
`usr/lib/python3.11/site-packages`. Grype and Trivy each reported its four CVEs; assay reported
PyPI `not-read`, `targetIncomplete` 0, and exited 0 under `--fail-on-incomplete=any`, the strict
gate a customer would set. The same package as an SBOM matched all four with the same fixed
versions, so the data was there and the inventory was not. D160 had left Python out because the
21 dist-info files measured on the scanner-diff targets were all RPM-owned, and reading them
without file ownership would report every OS-packaged module twice. D162 has since given the probe
the owner of every file in all four OS databases, which is the condition that deferral named.

**What other scanners do.** Trivy reads site-packages and skips files an OS package installed;
this follows the same line. Grype reports both the OS package and the Python package.

**Gives up.** A virtual environment (`/opt/venv`, `/app/.venv`), a site directory behind a
symlink, Python 2 and an application that vendors its dependencies outside a site directory are
still not read. They are disclosed as "Python packages elsewhere", never as `partial`. An OS
package that installs a distribution it does not list in its file list is reported once as PyPI
too.

**Revised (2026-12-23), an egg directory.** `setup.py install` and `easy_install` leave a
distribution as `<site>/<name>-<version>-py3.N.egg/EGG-INFO/PKG-INFO`, a third shape beside
`.dist-info` and `.egg-info`. It was not read: requests 2.20.0 installed that way was no
package, exit 0. It is read now, in the standard site directories and by D180's anywhere
rule. The name test is the `.egg` suffix, which also admits the platform-tagged name a
compiled extension gets. The distribution's directory is the one that holds the `.egg`, so
an egg beside a dist-info of the same name and version is one package with two locations,
and an OS-owned egg is left to the OS inventory as the other two shapes are. A zipped `.egg`
file is not read and not counted (deferred-decisions).

### D179 — An Alpine result states that its scope is Alpine's recorded fixes; tracker candidates are a separate list that never gates by default

**Decision (2026-12-07; step 1 built the same day, step 2 not built).** One rule for a supported and an end-of-support
Alpine release, in two steps. The first does not wait for the second.

1. **Scope statement, first.** Every target with packages keyed to an `Alpine:` ecosystem says
   where assay's Alpine assessment comes from and where it stops: the fixes Alpine has published
   — aports `secfixes`, carried through secdb into OSV Alpine — so a CVE for which the
   distribution has recorded no fix may exist. The statement describes the scope of the data, not
   the outcome of this scan; it never says the packages were evaluated. Whether they were — fully,
   partly or not at all — stays with the existing counters and reasons: `summary.evaluated` and
   `notEvaluated`, `skipped[]` with its cause, and an advisory-scoped skip, which the table shows
   even when its package is otherwise evaluated (`TestTable_AdvisoryScopedSkipIsAlwaysShown`). A
   package can be evaluated while one advisory for it could not be judged. A release the database
   does not carry shows why the two must not be mixed: the Node 22 image's 19 APKs, relabelled
   Alpine 3.99, evaluate 0 of 19 and exit 2 (`ecosystem "Alpine:v3.99" is not in this database`),
   and the statement there must not read as if an assessment had happened. The customer text is
   "Assay's Alpine assessment covers the fixes the distribution has published. A CVE with no
   recorded fix may exist." Every renderer carries it: the table run on stderr beside D141's
   inventory-scope lines (stdout stays byte-identical), JSON as a field, SARIF as a note-level
   result, and `--explain` for an Alpine package. Until step 2 the supplementary state is always
   `none`. The statement is not a skip and not incompleteness: it changes no
   `summary.notEvaluated`, no `targetIncomplete` and no exit code. As built: `assessmentScope[]`
   in the JSON (`distribution`, `ecosystems`, `basis`, `supplementary`, `statement`; report
   schema 28, additive), the rule `assay/assessment-scope` in SARIF with a notification beside
   its result, a `note:` line on stderr for the table, JSON and SARIF runs, and a `scope:` line
   under an Alpine finding in `--explain`, whose run prints no target-wide note. A key is
   Alpine's when it starts with `Alpine:`, so Alpaquita is not included.

2. **Tracker candidates, under conditions.** Before anything is built:
   - the redistribution terms of the data are confirmed — secdb is CC BY-SA 4.0 and the tracker
     program ISC, but no terms were found for the aggregated tracker data;
   - the data comes from a source that can be reproduced: a tracker instance run by the project,
     or a snapshot whose use is permitted. Bulk queries against the public
     security.alpinelinux.org are never an operational dependency; Alpine's security team pointed
     bulk users at secdb or their own instance in 2021;
   - it is collected only at `db build` (D14), and the scan reads it offline.

   Once built, the rules are:
   - **Stored, never matched as `affected`.** A candidate is kept in OSV shape (D1) but in a place
     the matcher does not read as an affected range, so it never becomes a finding. It is kept
     whole (D13): source, the tracker's state URI (`state[].id`, for example
     `…/vuln/CVE-2025-60876#state/416499`), observation time, branch, repository
     (`main`/`community`), installed origin, full APK version with its revision, the state's raw
     `fixed` value, and its uncertainty. The CPE evidence is kept as found: the tracker attaches
     `cpeMatch` to the CVE, not to a state, and a state names no match that produced it. A match's
     `package` and version range sometimes let the link be inferred; some matches name no package
     (`srcpkg/n/a`, an empty `cpeUri`). Where the link cannot be shown it is recorded as
     "link unconfirmed", never guessed.
   - **The distribution's own record decides first.** Where Alpine has a record for the same
     release, repository, package lineage and CVE, the installed version is judged by that record
     with the apk comparer. Below its fix it is the existing finding; at or above the fix, the
     candidate is closed. A fix recorded on another branch never closes a candidate: 3.25 records
     zlib `1.3.2-r0`, 3.19 records nothing, and 3.19's `1.3.1-r0` is vulnerable.
   - **A not-affected record needs its own input.** Closing a candidate because Alpine says the
     package was never affected needs an explicit statement from the supplier. Three things are
     kept apart:
     - *What the source holds.* secdb lists such CVEs under `secfixes["0"]`. Counted over main
       and community, 3.19 has 64 rows, 62 distinct row strings, 67 distinct whitespace-separated
       identifiers and 62 distinct CVEs; 3.25 has 155 rows, 150 strings, 172 identifiers and 148
       CVEs. One row can carry several identifiers (`CVE-2020-29568 XSA-349`) and some carry no CVE
       at all (`TS-2024-007` in 3.25). The row is kept as written, each identifier in it is indexed
       so a lookup by CVE finds it, and a row without a CVE is kept too.
     - *Why the active database has none.* OSV's Alpine archive of 2026-12-05 holds 34 `affected`
       entries for Alpine 3.19 with `fixed: "0"` (busybox `CVE-2021-42373` among them), every one in
       a withdrawn record; it holds none for 3.25, withdrawn or not. assay drops withdrawn records at
       ingestion (D16, `internal/provider/osv/record.go`), so the 2026-12-06 database has no
       `fixed: "0"` for either release. A withdrawal is not a not-affected statement and never
       closes a candidate.
     - *What closing needs.* `db build` reads secdb's negative record, or an equivalent explicit
       statement from the supplier, and keeps it with its source per branch, repository, origin and
       CVE — a new input, decided with step 2. Another branch's record, the absence of a record and
       a withdrawn OSV record close nothing.

     A negative record and a fix can stand on the same key. 3.25-main's zlib lists
     `CVE-2026-22184` under both `secfixes["0"]` and `secfixes["1.3.2-r0"]`, and the active OSV
     record carries `fixed: 1.3.2-r0`. Both records are kept with their sources. The recorded fix
     decides the existing finding; the negative record can only close a supplementary candidate and
     never suppresses a finding that a fixed version on the same key still holds. The rule is for
     every key of this shape, not for that CVE. No false positive from these gaps was observed in
     the three images; they are design issues to settle before the build.
   - **`fixed=false` reads "unconfirmed by the distribution"**, not "affected".
   - **One candidate per origin and CVE** unless the evidence separates the APK that carries the
     implementation from a link to it (`busybox-binsh`) and a package that depends on it
     (`libssl3` on `libcrypto3`). A candidate is never counted once per subpackage of the origin.
   - **Three supplementary states**, distinct from each other and from a scan-level skip, kept
     per installed build:
     - `none` — the database carries no supplementary data (an older database, or not collected).
     - `searched`, with a count. `searched` with 0 is allowed only where the snapshot shows, for
       that branch, repository, origin and full APK version, which states it covers and that the
       lookup succeeded. The tracker's public branch list cannot show that: it selects CVEs that
       have a potentially vulnerable published, not yet superseded version on the branch
       (`published`, not `succeeded`, `is_vulnerable()`), each item embedding the CVE's states on
       every branch, so a missing row is not 0 candidates. And a CVE's detail still holds states
       for builds the list no longer reaches (CVE-2025-60876 lists 3.19-main busybox from `r2` to
       `r21`).
     - `unavailable`, with its reason — data exists but whether the installed version was
       assessed cannot be shown (the branch is not in the snapshot, or the snapshot holds no state for the build once
       its coverage has been checked).

     One image can hold confirmed candidates for some APKs and `unavailable` for others; neither
     state is lifted to the whole image. Builds on different branches, or different builds, are
     never merged because they share an origin and a CVE. The public branch list alone cannot vouch for
     the coverage of an older installed build — a CVE's detail can still hold its state
     (CVE-2025-60876 keeps 3.19-main busybox `1.36.1-r20`) — so a build missing from the list is
     neither `searched` with 0 nor `unavailable` until its state and the snapshot's coverage have
     been checked. None of these is
     called "not evaluated", because that is the D21/D36 skip that `--fail-on-incomplete` gates
     on.

**The gate.** By default a candidate trips none of `--fail-on`, `--fail-on-unknown` and
`--fail-on-incomplete`. Three things are kept apart: impact unconfirmed (a candidate),
CVSS severity unknown (a finding with no rating, D17), and a scan that could not be done (exit 2,
D11). `--fail-on-eol` keeps its end-of-support rule and applies independently. If a customer
later makes the supplementary assessment explicitly required and it cannot be done — the
snapshot is missing or damaged, or the target's branch cannot be assessed — the scan exits 2
with the reason, which outranks 1 and 0 (D11). A policy under which a customer chooses to fail
on candidates themselves is left to a later decision.

**Why.** Alpine's secdb and aports `secfixes` record two things: the version that fixed a CVE,
and under `"0"` a statement that the package was never affected — busybox `CVE-2021-42373` is
there in 3.19 and 3.25, with no patch. A CVE Alpine has neither fixed nor declared not affected
is in neither. The active OSV Alpine data carries the fixes only (the not-affected rule above
says why), so assay, reading OSV Alpine, has no record of a CVE without a recorded fix. Trivy has
the same gap. Grype also matches apk packages against NVD CPEs and reports such CVEs with no
fixed version: in
the three images' 17 `nvd:cpe` rows every `fix.versions` is `[]`, while `fix.state` is `"unknown"`
on the two zlib rows and `""` on the fifteen busybox rows. A comparison selects these rows by
`matchDetails[].searchedBy.namespace == "nvd:cpe"` with an empty `fix.versions`, never by
`fix.state == "unknown"`, which would miss busybox.
The 2026-12-07 measurement on main b335890 read three digest-pinned OCI
layouts on linux/amd64 and compared two ways of finding what OSV Alpine does not hold: (A)
Grype 0.116.1's `apk-matcher` rows with namespace `nvd:cpe`, and (B) the Alpine security
tracker's branch lists joined to the installed origin and full APK version where the state is
`fixed=false`. Each count excludes the APK–CVE pairs assay already reports.

| Image | Installed APK / origin | A adds, APK–CVE / origin–CVE | B adds, APK–CVE / origin–CVE |
|---|---:|---:|---:|
| Alpine 3.19.9 | 15 / 10 | 4 / 2 | 6 / 3 |
| Node 22 (Alpine 3.25.0, supported) | 19 / 11 | 9 / 3 | 9 / 3 |
| Python (Alpine 3.19.9) | 15 / 10 | 4 / 2 | 6 / 3 |

The Python image's installed-APK ledger hashes the same as the first image's, so there are two
independent bases, not three: A adds 13 APK–CVE pairs over 5 origin–CVE pairs, B adds 15 over 6.
A found nothing B did not; B's two extra rows are one OpenSSL origin. Every one of those pairs
was judged statically against the installed source (the aports commit of the installed APK, its
patches, upstream fixes, CNA and NVD ranges):

| Base, origin–CVE | Found by | Static verdict |
|---|---|---|
| 3.19 zlib 1.3.1-r0, CVE-2026-27171 | A, B | `zlib` TP: no backport at the installed aports commit, inside the CNA range (< 1.3.2) |
| 3.19 busybox 1.36.1-r20, CVE-2025-60876 | A, B | `busybox` TP; `busybox-binsh` and `ssl_client` carry no implementation. Upstream fix commit not identified |
| 3.25 busybox 1.38.0-r9, CVE-2026-38753 and CVE-2026-38755 | A, B | `busybox` TP for each: the fixes apply forward only to the installed source, with awk and ash built in. The merge commit of the upstream proposed fix was not confirmed |
| 3.25 busybox 1.38.0-r9, CVE-2026-38754 | A, B | FP on all three APKs: the installed `0040` patch's 24 changed lines match upstream `a448b6d5`, though `secfixes` names no CVE |
| 3.19 openssl 3.1.8-r1, CVE-2025-15467 | B only | `libcrypto3` TP by our own comparison (OpenSSL did not analyse end-of-support 3.1); `libssl3` depends on it and carries no implementation |

Over the two bases B is TP 5 / FP 1 by origin–CVE and TP 5 / FP 10 by APK–CVE; A is 4 / 1 and
4 / 9. The FPs by APK are mostly subpackages that carry no implementation, which is why a
candidate is one per origin; the one FP by origin is a patched build with no `secfix`, which
grouping by origin does not remove. These are counts for two chosen bases and their candidates,
not a rate for Alpine at large or for customers' CI. Hiding candidates misses 38753, 38755,
15467 and the zlib CVE; promoting every candidate to a finding fails a build Alpine has already
patched (38754) and multiplies one defect by its subpackages.

**What CI would see.** The three images already exit 1 under `--fail-on high`, so promoting
candidates changes 0 of 3 exit codes there — a number that says nothing about customers. The
control that does show the effect is the Node image's 19 installed APKs alone as an SBOM: 19 of
19 evaluated, 0 findings, exit 0 under `--fail-on high`; promoting A's candidates at Grype's High
would make it 1 (a hypothetical policy, computed from stored values, not a built matcher). The
image's 49 npm findings had hidden that. Severity is a separate axis from confidence: all 21
tracker rows carry no vector, so as findings they would trip `--fail-on-unknown` on all three
images; joining the database's own ratings instead rates the OpenSSL CVE Critical (9.8) and trips
`--fail-on critical` on both 3.19 images. Grype's High for the 3.25 busybox CVEs is CISA-ADP's
7.5, where the CNA gives 4.9, 5.1 and 2.9.

**Direct CPE matching (A) is deferred.** In this sample it found nothing the tracker did not,
and it would make assay answer for CPE naming, NVD configuration logic and the product-to-origin
mapping. The tracker itself derives its state from NVD CPEs and `secfix` data (its importer,
v0.9.1), so agreement between A and B is not two independent confirmations.

**Scope: Alpine only.** In the 2026-12-06 public database every Alpine 3.19 and 3.25 `affected`
entry carries a real fixed version: no `fixed: "0"`, no open range. Wolfi, Chainguard and MinimOS
carry open ranges (23,699, 245,682 and 136,762 entries): their feeds state what is unfixed, so the
apk format does not imply Alpine's gap. CleanStart held no open range in that snapshot, which is
not generalised; Alpaquita (D95) was not measured.

**Relation to earlier decisions.**
- **D27 holds.** NVD is a rating source and assay never matches on it. A candidate is the
  tracker's state, computed by the tracker; assay stores and shows it and does not match CPEs.
  Adopting A would revise D27; this decision does not.
- **D1, D13, D14** as above: OSV shape, kept whole and judged at query time, collected at
  `db build` only.
- **D17.** A candidate is not an unknown-severity finding and carries no band into a gate.
- **D11.** 2 > 1 > 0 is unchanged; a required supplementary assessment that cannot be done is a 2.
- **D93, D114, D117, D146, D177.** `cmd/scandiff` reads findings, so it counts no candidate:
  alpine319's `minAgree` 8, `minFindings` 8, `maxFindings` 25, `maxAssayOnlyFixed` 25 (trivy
  8 / 8 / 20) and the nightly regression floors (D114) are unchanged. D117 leaves apk out anyway,
  D146 counts only assay-only tuples that carry a fix, and D177 reports total ceilings as
  information, so none of them would notice candidates growing either. Candidates are measured
  on their own instead, never folded into a floor: the weekly run records per-branch origin–CVE
  candidates, those only A or only B finds, patched-build FPs, subpackage duplication, TPs and
  the undetermined; the nightly checks the snapshot's integrity, that expected branches are
  present, parse errors, and that default gate results are unchanged.

**Acceptance criteria for the build.**
1. **Existing CLI verdicts are kept.** On the same database and thresholds, every exit code,
   finding count and summary on the differential targets and the three fixed layouts is
   unchanged (at main b335890 under `--fail-on high`: Alpine 3.19 10 findings, Node 22 49,
   Python 14, each exit 1); candidates add 0 findings. The Alpine 3.99 control still evaluates
   0 of 19 and exits 2, and the scope statement there claims no assessment.
2. **Backport.** A patched build with no `secfix` (the 38754 shape) is an unconfirmed candidate,
   never a finding.
3. **Subpackages.** `busybox`, `busybox-binsh` and `ssl_client` yield one origin candidate (or the
   owner plus named relationships), not three counts.
4. **Another branch's fix.** 3.19's zlib candidate is not closed by 3.25's `1.3.2-r0`.
5. **Old versions.** An installed end-of-support version the snapshot does not list is
   `unavailable` with its reason — neither clean nor a skip.
6. **No data, nothing found, cannot tell.** `none`, `searched` with 0 and `unavailable` are
   distinct in the table, JSON and SARIF, and `searched` with 0 appears only with the per-build
   coverage evidence above; a branch list without the row is not enough.
7. **Mixed image.** One image with confirmed candidates on some APKs and `unavailable` on others
   reports both, per build, without merging builds across branches.
8. **Explicit not-affected.** A candidate on busybox `CVE-2021-42373` closes on that branch and
   repository's secdb `secfixes["0"]` record, or an equivalent explicit statement from the
   supplier, and on nothing else — not another branch's record, not the absence of a record, not
   a withdrawn OSV record (3.19's withdrawn `ALPINE-CVE-2021-42373` carries `fixed: "0"`). A row
   with several identifiers is found by each CVE in it.
9. **Tracker evidence.** A candidate keeps its `state[].id` URI and raw `fixed` value; one whose
   CPE match cannot be shown says "link unconfirmed".
10. **The scope statement** appears on every Alpine target whatever the supplementary state, and
    the scan's success, partial evaluation or failure is still read from the existing counters.
11. **A negative record beside a fix on the same key** — required before step 2 ships. The input
    is Alpine 3.25-main zlib, which lists `CVE-2026-22184` under both `secfixes["0"]` and
    `secfixes["1.3.2-r0"]`:

    | Fixed input | That CVE at main 525570e | What step 2 must hold |
    |---|---|---|
    | Alpine 3.25, zlib 1.3.1-r0 | active, High | closing a supplementary candidate leaves the finding, its severity and the default CI verdict as they are |
    | Alpine 3.25, zlib 1.3.2-r0 | not active | supplementary matching does not reactivate a CVE whose fix the installed version has reached |

    Both inputs carry other findings and exit 1 under `--fail-on high` (4 and 2 findings), so the
    test asserts that CVE's presence and severity and the overall exit code separately. Both
    supplier records are kept with their sources. The rule is held on every input of this shape,
    not on this CVE.
12. **The closing itself is shown, not inferred.** As measured, criteria 8 and 11 cannot fail on
    a build whose closing step does nothing, because the public tracker holds no open state on
    either key: `CVE-2026-22184` has 29 states, all `fixed: true`, none on 3.25-main;
    `CVE-2021-42373` has 5, all `fixed: true`, none on 3.25-main and on 3.19-main only for
    busybox `1.33.0-r5`. The real inputs hold the half that needs no candidate — the existing
    finding is neither suppressed nor revived. The closing is held by a constructed fixture in
    which the same branch, repository, origin and CVE carries a `fixed: false` state for the
    installed build:
    - with the negative record, the candidate is reported closed and names that record and its
      source as the reason;
    - with the negative record removed and nothing else changed, the same candidate stays open;
    - with the negative record on another branch only, or only a withdrawn OSV record, it stays
      open;
    - with a negative record and a fix on the key (criterion 11's shape), the candidate closes
      while the finding below the fix stays.

    A test that still passes with the closing step deleted is not this test.

Individual CVEs and versions are regression inputs only; no build or matcher carries a CVE or
version exception.

**Revised (2026-12-11).** "Carried through secdb into OSV Alpine" took the carry to be
lossless. OSV's conversion drops fix rows secdb has, 713 pairs on the day it was measured,
and Trivy, reading secdb itself, has those. `db build` now reads secdb for them (D190). The
gap this decision is about, a CVE with no recorded fix, is unchanged, and Trivy shares it.

**What other scanners do.** Trivy reads secdb alone: the same gap, not disclosed. Grype adds NVD
CPE matching for apk; across the 17 NVD rows in the three images none overlapped a `secfix` on the
same branch, origin and CVE and none was printed twice, and busybox 1.36.1-r20 was correctly not
reported for the four CVEs 3.19 fixed in r16–r19 (CVE-2023-42363 to 42366). It does report the
patched 38754.

**Gives up.** Until step 2 an Alpine scan still misses a CVE Alpine has not recorded; it now says
so. By default a candidate does not fail CI, so a customer who reads only the exit code is not
stopped by a real miss like CVE-2026-38753 until the opt-in policy exists. The public branch list alone
does not vouch for older installed builds, so an end-of-support build needs its per-CVE state and
the snapshot's coverage checked, and some will end `unavailable`. See
`docs/deferred-decisions.md`, "Alpine tracker candidates".

---

### D180 — an image scan reads npm and Python packages wherever they are

**Decision.** `assay scan <image>` finds npm packages and Python distributions anywhere in the
image, not only at the fixed roots of D160 and D178. Stage 1 of two: Go binaries outside the
standard bin directories and Java archives were left to stage 2, to be measured first. The
measurement showed the two are not alike: Go needs no whole file at all (below), and a Java
archive needs one and, more to the point, a name. This revises D70, D160 and D178, which
kept the image path to named roots.

**Why now.** A customer expects one CI command to check what is deployed. On 2026-12-09 the same
three scanners were run on two images a team would ship. `ghost:5`: assay read 884 npm packages,
the tools under `usr/local/lib/node_modules`, and none of the 1,556 that are Ghost itself; it
reported 112 of the 470 (package, version, CVE) tuples Trivy 0.74.0 and Grype 0.116.1 both
reported. `apache/airflow:3.4.0`: assay read no Python package at all, with the PyPI scope
`read`, because the three distributions in the standard directory are Debian's and the 444 the
application runs on sit in a virtual environment under `/home/airflow/.local`. Both scans exited
0 under `--fail-on-incomplete`. The scope note said so on stderr; nothing a gate reads did. D70's
revisit trigger was a user reporting application CVEs outside the probes, and this is that.

**The rules.**

1. One package per manifest path, as before and as both peers do. The same name and version at
   two paths is two packages, each located at its own.
2. npm: inside a `node_modules` directory at any depth, a package root is a package
   (`node_modules/<pkg>/package.json`, `node_modules/@scope/<pkg>/package.json`); a
   `package.json` elsewhere inside it (a module-type marker, a test fixture, build output) is
   not read. Outside every `node_modules`, a `package.json` with both a name and a version is a
   package: the application itself, or a standalone tool. On `ghost:5` that one file,
   `ghost@5.130.6`, carried 28 of the 470 tuples, two of them critical. A `package.json` outside
   `node_modules` without a name or a version is neither a package nor a counted skip; inside,
   a package root without a version is a counted skip, as under the roots (D36).
3. Python: a distribution's metadata (`*.dist-info/METADATA`, `*.egg-info/PKG-INFO`, a
   single-file `*.egg-info`) in or beneath any `python3` or `python3.N` directory's
   `site-packages` or `dist-packages`. "Beneath" is deliberate: on airflow, ray carries
   `aiohttp 3.14.3` in its own `thirdparty_files`, with 17 tuples, 11 of them high, while the
   top-level `aiohttp` is 3.14.5. Python 2 stays out, as in D178.
4. Symbolic links are followed only under the three npm roots, by the rules those roots already
   had; everywhere else a manifest is read as a file at its own path and nothing is followed. A
   tree with a second name (`/var/lib/ghost/current -> versions/5.130.6`, a virtual
   environment's `lib64 -> lib`, Debian's `usr/share/node_modules -> nodejs`) is read once. A
   tar HARDLINK entry at a manifest's name is read: pnpm links package files from its store and
   uv from its cache, and when the store sorts first in the layer every manifest name is the
   link entry. Measured, the same pnpm tree read as 73 packages with the application under
   `/app` and 0 under `/usr/src/app`.
5. A manifest an OS package installed is left to the OS inventory in the newly read locations,
   for npm as for Python, and counted (`osOwned`). The distribution fixes in a revision its
   `package.json` does not show: Ubuntu's `node-ip 2.0.0+~1.1.0-1ubuntu1` carries the fix for
   CVE-2023-42282 and still says `2.0.0`. Under the three npm roots D162 is unchanged: both are
   reported and the owner is named.
6. One install is one package. A tree a root reaches through a link is the package at the
   root's name and is not read again at the name its files physically have, although that name
   is now inside what the pass reads.
7. What is not read is counted where it can be: the Java archives in the image by name
   (`archives`, a line in the table, the note), and a Yarn Plug'n'Play loader (`.pnp.cjs`) as
   packages that cannot be read (`unreadable`). Neither changes a counter or an exit code.
8. Bitnami images: the files are read like any other image's and the Bitnami component markers
   stay. One piece of software can then appear under two names (Bitnami `airflow` and PyPI
   `apache-airflow`); that is disclosed here and not reconciled.

**How.** The probe pass already reads every layer to the end (D123). It now looks at every
entry instead of the entries under its roots (`source.FilesProbedAnywhere`), so no pass is
added on an ordinary image; an image with hardlinked manifests pays one more pass for all of
them (`source.HardlinkedFiles`: the target as the link's own layer and the layers beneath it
left it, so a store pruned in a later layer is still read). Whether a name is deleted or under
an opaque directory is now asked of every entry, so both are looked up by the name's ancestors
instead of compared against every marker. The
layer rules the roots had hold everywhere for the same reason they are needed there: a name an
upper layer replaced with a file or a link hides what lower layers hold beneath it with no
whiteout. One consequence reaches the old roots: a bin directory an upper layer replaced with a
link no longer keeps the lower layer's binaries. The link rules of the three npm roots were not
touched; they are handed exactly the files and links they were handed before.

**Measured after building it (2026-12-09, database of 2026-12-06).**

| Image | Before | After | Trivy 0.74.0 | Grype 0.116.1 |
|---|---|---|---|---|
| QA fixture (`image-app-scope-20261209`): components / findings | 16 / 11 | 18 / 19 | — | — |
| `ghost:5`: npm packages | 884 | 2,444 | 2,468 | 2,468 |
| `ghost:5`: npm finding rows | 118 | 527 | 527 | 527 |
| `apache/airflow:3.4.0`: Python packages | 0 | 467 | 485 | 482 |
| `apache/airflow:3.4.0`: PyPI finding rows | 0 | 53 | 60 | 52 |
| `ghost:5` scan time, local layout | 16 s | 16 s | 7 s | 25 s |
| `apache/airflow:3.4.0` scan time, local layout | 45 s | 46 s | 9 s | 50 s |

The 24 packages the peers read on ghost and assay does not are `package.json` files inside
installed packages that are not package roots; none carries a finding. The 8 rows Trivy alone
reports on airflow are pip's vendored libraries, which have no metadata file and which Trivy
knows from the SBOM pip ships. The one row assay alone reports is a PyPA record that names a
different package for the CVE than GitHub's does. Nothing here says which database is more
accurate.

**What changes for a user, with no flag changed.** An image whose application packages sat
outside the old roots reports them. Its finding count rises, `--fail-on` can turn from 0 to 1,
and `--fail-on-incomplete` can turn to 2 where an advisory's version list cannot be compared
(16 such checks on airflow). assay rates a finding at the highest band among its sources (D25),
so on the tuples all three tools share assay has more at high or critical than the peers do.

**Stage 2, first half: Go binaries anywhere (2026-12-10).** Go was the last probe still tied
to fixed directories: an executable directly in one of seven bin directories was read whole and
handed to `debug/buildinfo`, and a Go binary anywhere else was a Go scope of `none`. Measured on
five application images, that was the application itself on four: `/kube-state-metrics`,
`/usr/share/grafana/bin/grafana` and its fifteen plugin backends, `/cockroach/cockroach`. On the
fifth, `hashicorp/vault`, the binary IS in a bin directory, and was still not read: `/bin/vault`
is 527 MiB, over the per-file limit, and was declined at its header with nothing said.

The reason the probe stayed in the bin directories was D160's: reading every executable whole
would spend the scan's budget on C programs, and an overrun is exit 2 for the OS verdict too.
That cost is not needed. `debug/buildinfo` wants random access for two things a forward read
can do without. The section headers, usually at the end of the file, only name the section the
build info is in; the program headers at the start say which segments are writable data, and
the blob is found in one of them by its magic at the linker's alignment, as the standard
library itself falls back to. And since Go 1.18 the blob carries the toolchain version and the
module list inline rather than as pointers. `gobinary.ReadStream` reads the ELF header, the
program headers and each writable segment in file order, and keeps the blob: at most 4 MiB,
48,794 bytes for the largest binary measured. Every writable segment is scanned, because in a
position-independent build the blob is not in the first. The probe pass hands it each candidate
as it streams by (`source.Digest`), so no file is held, nothing is charged but the blob, and
the per-file limit has nothing to apply to.

The rules, in the terms of stage 1:

- A candidate is a regular file of at least a kilobyte with an execute bit, anywhere. Trivy
  uses the same test; all 24 Go binaries in the five images carry the bit. Directly in a bin
  directory a binary under the per-file limit is still read whole, as before, which also reads
  one built before Go 1.18.
- A Go binary the stream cannot finish is listed in `unread[]` with its reason and makes the Go
  record `partial`. It is never the same as "not a Go binary". Built before Go 1.18, outside the
  bin directories, is the case there is.
- Rule 5 holds for Go: outside the bin directories a binary an OS package installed is left to
  the OS inventory and counted; directly in one, D162 stands and it is reported with its owner.
- A module without a version, a workspace module or `(devel)`, is a counted skip, as it already
  was for a binary in a bin directory. The unstamped main module is still not counted.

Measured after building it, Go finding rows (database of 2026-12-06):

| Image | Before | After | Trivy 0.74.0 | Grype 0.116.1 | Scan time before / after |
|---|---|---|---|---|---|
| kube-state-metrics v2.20.0 | 0 | 39 | 37 | 25 | 1.4 s / 1.8 s |
| grafana/grafana 13.4.0 | 0 | 22 | 19 | 17 | 31.6 s / 30.7 s |
| hashicorp/vault 2.2.2 | 0 | 8 | 7 | 12 | 8.4 s / 8.8 s |
| cockroachdb/cockroach v26.4.2 | 0 | 1 | 1 | 0 | 9.6 s / 10.0 s |
| argoproj/argocd v3.6.4 | 38 | 38 | 33 | 21 | 12.9 s / 13.9 s |

Every tuple Trivy reports on these images assay reports too. `--fail-on-incomplete` changes on
two of them: grafana's binaries carry 38 modules without a version and vault's 7.

Not read, each disclosed or stated here: a Go binary without an execute bit; one that exists
only as a hardlink entry; one built before Go 1.18 outside the bin directories (listed unread);
a build info blob over 4 MiB (listed unread). Mach-O and PE files are not looked at: an image is
Linux.

**Found by the review of the Go stage, and fixed in it (2026-12-10).** A binary whose program
header table had been moved behind its data was answered "not a Go binary" and dropped without a
word: the forward read has passed the writable segments by the time it learns where they are. It
is now a file the stream cannot answer for, listed unread. An OS package's binary outside the bin
directories whose build info could not be read was listed unread and made the Go record
`partial`; rule 5 comes first, and it is left to the OS inventory. An ownership list (`dpkg`'s
`.list`, pacman's `files`) with an execute bit and over the per-file limit was taken for an
executable, read whole and failed the scan; it is declined at its header as before. An offset
2^63 or more away was "skipped" by skipping nothing, so a file `debug/buildinfo` refuses came
back as a Go binary. A crafted header naming 65,534 writable segments cost a fresh 64 KiB buffer
for each, 4.6 GiB for a 3.7 MB file; the buffer is allocated once. Five things no test held
(the bound on what is held, an over-long module list, segment order and overlap, an executable
manifest, the state when the only Go binary is OS-owned) each have one now.

One difference from `debug/buildinfo` is kept and stated: the stream takes the first aligned
magic in a writable segment, where the standard library goes to the section by name. They agree
on all 98 binaries measured (24 from images, 74 built). They could differ on an externally
linked binary whose C or pointer-carrying data, which precedes the build info there, holds the
14 magic bytes at a 16-aligned address; none was found.

**Found by the review of the branch, and fixed in it.** A hardlinked manifest under one of the
pass's other roots (`usr/lib`, `usr/local/lib`, `usr/libexec`) was read by nobody and reported by
nobody; hardlinks resolved one by one cost 49 seconds for 5,000 of them in a 100,000-entry layer,
and 5,000 whiteouts cost 12.9 seconds; an OS-owned manifest without a version was a counted skip
the strict gate saw; a root linked to an application's directory took the application's own
manifest with it; an unresolved Python hardlink marked the npm record. One defect older than
this decision was fixed with it, because the name a read ends at made it exact: two names under
the npm roots that reach one file by different spellings were two packages, and are one.

**Gives up, each disclosed.** Java archives (the second half of stage 2). A hardlinked
manifest whose target is itself a link, or sits behind a symlinked directory, is listed unread.
A Java archive directly in a bin directory is not counted. Packages
reached only through a symbolic link outside the npm roots: an npm workspace package
(`node_modules/<pkg> -> ../packages/<pkg>`). A Yarn Plug'n'Play install. pip's vendored
libraries. A distribution a third-party OS package ships inside its own virtual environment is
left to the OS inventory by rule 5, although no distribution advisory covers it. A
`package.json` over the per-file limit still fails the scan, as it did under the roots.

**Revised (2026-12-23), a Go binary whose build info does not read is listed.** Stage 2
listed a binary unread only when its build info lay past the stream reader's bounds. One
whose build info is there and does not parse, a length that runs past its data or pointers
that lead nowhere, was taken for a file that is no Go binary and dropped: nothing cataloged,
nothing unread, exit 0 under `--fail-on-incomplete`. `gobinary.ParseBytes` now returns
`ErrNotGo` only when the file holds no build info, which it decides by the stream reader's
own search (the magic, 16-aligned, in a writable segment) over the bytes it holds. Any other
failure is an `unread[]` entry, `executable whose Go build info could not be read: <reason>`,
and the Go scope is `partial`. The same search is the fallback where `debug/buildinfo` cannot
locate build info that is intact, as in an ELF without its section header table: the
inventory is built from the text the search finds, in a bin directory as anywhere else. A
held file's reasons speak of the file, not of a stream (`the length given for the toolchain
version runs past the end of its data`). One existing test had asserted the defect: its
"pre-1.18" fixture was a Go 1.26 binary with one flag cleared, whose pointers were garbage,
and "it is read whole there" passed because the file was dropped. The fixture is now laid out
as Go 1.17 wrote it; the assertion is unchanged.

### D181 — a Go record limited to a platform is held to that platform, and what is set aside is shown

**Decision (2026-12-10).** The Go vulnerability database limits some records to the platforms
the flaw exists on, per import (`ecosystem_specific.imports[].goos` / `goarch`). assay now
stores that condition and reads it against the platform a Go binary's build info states. A match
on a binary of another platform is not a finding. It is not dropped either: it is returned in a
new report class, `notApplicable[]`, with the reason naming both platforms.

**Why.** Found by the record-level comparison with Trivy and Grype on five Go images
(2026-12-10): `CVE-2026-56857` (GO-2026-6604), a flaw in `os.Root` on Windows, was reported
critical 9.8 on every Linux binary built by an affected toolchain, and failed `--fail-on
critical`. The Go database marks both of the record's imports `goos: ["windows"]`. The OSV
provider read `ecosystem_specific` for the import paths alone (QA C8), so the published database
held the paths and no platform, and the matcher had no platform on either side.

**Measured** (Go vulnerability database of 2026-12-04, 4,889 records): 35 carry a condition,
and in all 35 every import is conditioned. By value: windows 22, darwin 5, linux 2, js with wasm
1, an architecture list alone 5. By package: the standard library 17, the toolchain 5,
third-party modules 13. The 17 standard-library records reach every Go binary, because the
cataloger records the toolchain as `stdlib`.

**The rule.**

- The provider keeps one `GoPlatform{GOOS, GOARCH}` per import on `Affected.GoPlatforms`, and
  only when EVERY import of the entry states a condition. An entry with one unconditioned import
  applies everywhere through that import, and the scan does not know which imports a build uses.
  A block that does not parse keeps nothing, which is "applies everywhere".
- The cataloger keeps the `GOOS` and `GOARCH` build settings on every package read from a
  binary (`Package.GoOS`, `Package.GoArch`), on both readers: whole (`debug/buildinfo`) and
  streamed (D180). A universal Mach-O package read from slices of different architectures
  carries none.
- The matcher applies govulncheck's rule: an import matches when each of its lists is empty or
  holds the binary's value, and the entry stands when any import matches. A side the scan does
  not know satisfies any condition on that axis. So an SBOM, a `go.mod` and a binary without
  build settings are judged exactly as before: an entry dropped for a platform the scan only
  guessed at is a silent miss.
- An entry that does not apply is still judged. Only a match is set aside, so `notApplicable[]`
  lists what would have been reported, not every platform-limited record that names the module;
  and a bound that cannot be read is no skip for an entry that would not have applied.
- A vulnerability another record still reports for the same package stays a finding and is not
  also listed. 11 of the 35 have a GHSA twin that states no platform (quic-go's
  GHSA-px8v-pp82-rcvr says "on Linux" in prose only); the finding stands through it. Reading a
  GHSA record through its Go twin's condition is not done here.
- A record's entries for the module that do not apply to the binary are taken out before
  anything reads them. The ones that do apply are one union, judged and advised on as before
  (QA C8), in whatever order the record lists them; the ones taken out that hold the version are
  one `notApplicable` entry whose reason names every platform they are limited to, sorted.
- One departure from govulncheck, in the direction of reporting: a build for `android` holds
  every `linux`-tagged file, `ios` darwin's and `illumos` solaris's (`go help buildconstraint`),
  so a record limited to the one reaches a binary built for the other. govulncheck compares the
  names alone.

**How it is shown.** Three ways were weighed. Dropping the match silently is what govulncheck
does and what the Oracle architecture gate (QA L4) does, but `--explain CVE-2026-56857` would
then say nothing about a CVE Trivy reports, against goal #1. Keeping the finding and adding
words (D163's shape) leaves a critical on a binary the flaw is not in, and the gate still red.
Taken: `Result.NotApplicable`, populated by the matcher, where `Suppressed` is the user's
waivers and stays so. Each record is the finding it would have been plus `reason` and `cause`
(`platform`, the only value). The table prints a block after the suppressed one, `--explain`
answers for it under any of its identifiers, and SARIF carries a notification and no result,
because a result is an alert in code scanning and this is the record saying there is nothing to
act on. It never gates and is not counted in `findings`; `summary.notApplicable` counts it.
JSON schema 30, additive.

**Database.** The field is additive on `Affected`, like `Imports` and `Arches`: no store schema
bump. A database built before it reads as "applies everywhere", so a new binary on an old
database behaves as it did, and the next nightly build populates it.

**Found by the review of the branch, and fixed in it.** The first build kept entries of
different platforms apart by putting the condition in `coalesceAffected`'s key. That undid C8
for them: with a windows-limited entry `[0, 1.5.0)` listed before an unconditioned `[0, 2.0.0)`,
an SBOM's module was advised 1.5.0 or 2.0.0 by the order of the entries, where a database
without the field advised 2.0.0. An entry that did not apply still steered the release-line
advice: a linux binary at 1.2.6 lost its advised fix to a windows-only entry fixed at 1.2.5. Two
entries limited to windows and to darwin named whichever came first. All three are the one
change above (take the entries out first). Five things no test held, the band and score of what
is set aside, the name it matched under, its order by location, `--explain`'s escaping of it and
the dimmed table header, each have a test now. The implied operating systems above came from
the same review.

**Gives up, stated.** A platform-limited record whose GHSA twin matches is still a finding (11
records). Symbol-level reachability, which is how Grype came to drop this CVE, is not built: a
record that applies to the binary's platform is reported whether or not the binary links the
flawed function. An image's own platform (D119) is not used: the binary's build info is the
closer evidence, and an image scan reads only ELF files in any case.

**Revised (2026-12-23), a universal binary with a slice that does not fit.** A universal
binary one of whose slices ran past the end of the file was treated as not universal, so the
slices that did fit were not read as its slices either. The arch table alone now decides
that a file is universal. A slice that does not fit is an unread slice (`its N bytes at
offset M run past the end of the S-byte file`), named on stderr and counted, and the slices
that fit are read as before; if none does the scan is exit 2. A Java class file has the same
magic, `0xcafebabe`, and is told apart by the next word: a class version is 45 or more, and a
slice count that high is not a universal binary's. One existing row, which expected "not
universal" for a slice past the end, was removed with this change.

### D183 — an image with no OS package database is scanned for what it does hold, and a program whose own module has no version is counted

**Decision (2026-12-10).** Two things D180 left as they were when it sent the Go probe
everywhere, and that its own premise no longer supported.

1. An image in which no OS package database is found is no longer refused when the other
   halves read something. It is scanned, and the report says the OS half is absent.
2. A Go binary no OS package installed whose main module states no version is a counted skip,
   and is named. A binary an OS package installed is as before.

**Why, 1.** `catalogFromImage` returned "no supported package database found" and exit 2 for
any image with an empty OS inventory (D43): an empty inventory must never read as a clean
image. That was the whole inventory then. Since D160 and D180 the image path also reads npm,
Python and Go wherever they are, and a Go program shipped as one binary on `scratch` or on a
busybox base has no package database by design. Measured on 2026-12-10 with main at 4e53957d:
`quay.io/prometheus/prometheus:v3.5.0` and `quay.io/prometheus/node-exporter:v1.9.1` both exit
2. Trivy 0.74.0 reports 266 Go findings on the first and Grype 0.116.1 161. The refusal was
loud, not silent, but it left a common shape of Go image unscannable.

**Why, 2.** `gobinary.ParseBytes` did not count an unversioned main module, on this reasoning:
a binary found inside an image is identified by the OS package that installed it, which the OS
inventory already judged, and counting `(devel)` would add one `targetIncomplete` to every
image that ships gosu. True of gosu. Not true of `/kube-state-metrics`, which no package
installed: on `kube-state-metrics:v2.20.0` the scan reported 108 of 108 components evaluated,
`notEvaluated: 0`, Go scope `read`, and the main module `k8s.io/kube-state-metrics/v2` was in
neither the findings nor the skips. The program the image exists to run was compared with no
advisory, and nothing said so. Trivy reads its version (below).

**The rules.**

- No OS database, and nothing else read (no Bitnami marker, no application package, no counted
  skip): refused as before, same message, exit 2. An RPM distribution without its database is
  refused as before in every case (D43's own sentence). (Revised 2026-12-11: that message
  named only the package database. It now goes on to say that none of the application
  packages an image scan reads was found either, and what to scan instead; the RPM refusal,
  which can stand beside application packages, does not say so. No exit code changes.)
- No OS database, something read: the scan goes on. `inventoryScope.osPackages` is `none` only
  when the image shows no sign of an OS at all, and `not-read` when it shows one: an
  `os-release` that names any distribution (a keyed release or not: Debian sid states no
  `VERSION_ID`), a `status.d` or pacman database made only of links, or a database path that is
  a link to somewhere outside the image. `not-read` means packages exist that the scan could not
  list, so it is also an entry in `unread[]` (path `(OS package database)`, with which of the
  three it was), counted toward `targetIncomplete`, and `--fail-on-incomplete` turns it into
  exit 2.
- stderr and SARIF's `assay/inventory-scope` result say which, before the sentence about what
  was read.
- A Go binary the probe reads is the application's own when no OS package owns its path. Then
  an unversioned main module is counted as `Parse` counts it for a `file:` target
  (`notEvaluated`, `targetIncomplete`), and the binary is listed on the Go scope record as
  `unversioned: ["path (module)"]`, in a stderr note and in the SARIF scope result. Owned by an
  OS package (directly in a bin directory, D162), it is not counted and not listed.
- A main module with no path at all (a build that records none) is neither.
- The stderr note names ten binaries and counts the rest; the JSON record holds them all.

**Found by the review of the branch, and fixed in it.** Three ways a broken scan read as a clean
one, each an image that was exit 2 before this decision and exit 0 under `--fail-on-incomplete`
after its first build. The rule for `not-read` asked whether the release could be keyed, so
Debian sid and an Alpine with no `VERSION_ID` were `none`. A `status.d` or pacman database made
only of links was counted inside a branch reached only when a regular file was found, so with
none the count was dropped and the image was `none`. A database path that is a link out of the
image (a database kept on a volume) is an absent file to the walk, and was `none`. `none` is now
only "no sign of an OS", and each of the three is `not-read` with its reason. The same review
found the stderr note printing a binary's path unescaped, a binary with no main module path
counted and never named (against the rule above), and eight things no test held, among them
that an RPM distribution without its database is still refused when the image holds a Go
binary, and that the `--fail-on-incomplete` assertion for `not-read` passed on the unversioned
binary beside it and not on the database.

**Measured after.** prometheus v3.5.0: exit 0, 419 components, 268 findings (Trivy 266),
`osPackages: none`. kube-state-metrics v2.20.0: 109 components, 108 evaluated,
`notEvaluated: 1`, `unversioned: ["kube-state-metrics (k8s.io/kube-state-metrics/v2)"]`, the 39
findings unchanged.

**What changes for a user, stated.** An image that was exit 2 can now be exit 0 or 1. An image
whose application binary carries no version gains one `targetIncomplete`, so
`--fail-on-incomplete` and `--fail-on-incomplete=target` now fail it. That is the scan saying
what it could not do; a user who accepts it scans without the flag, or stamps the version at
build.

**Not built: reading the version from linker flags.** Trivy reports prometheus's main module
as 3.5.0 and kube-state-metrics's as v2.20.0, where the build info says `(devel)`: it takes a
version from the `-ldflags -X ...=` settings the build recorded. That is an inference (which of
several `-X` strings is the version, and whether it is the module's or the product's), and the
measurement that withdrew the Go range rule this same week was about product versions read as
module versions. Deferred until its precision is measured on released binaries; this decision
only makes the gap visible. JSON schema 31, additive.

**Measured 2026-12-11, still not built.** Of 82 Go binaries in 40 public images, 43 state
`(devel)`; 23 of those record `-ldflags`, and a rule over the `-X` keys names one version for
16, every one the product's released version. The other 20 are `-trimpath` builds, which
record no linker flags. The value is right and the use is not: prometheus 3.5.0 is module
v0.305.0, k3s carries six components' versions in one flag string, and a fork's `-k3s1`
suffix sorts before the release it is built from. The table, the hazards and the revisit
trigger are in `docs/deferred-decisions.md`.

### D184 — a Chainguard or Wolfi record is held to the architecture its purl states

**Decision (2026-12-11).** The OSV provider reads the `arch` qualifier of a Chainguard or
Wolfi entry's purl into `Affected.Arches`, and the matcher's architecture gate (QA L4, built
for Oracle) holds the record to it. The matcher also reads `amd64` and `arm64` as `x86_64`
and `aarch64`.

**Why.** Found by the comparison of 2026-12-10: a Chainguard python image on amd64 showed 30
rows for 12 (package, CVE) pairs. The feed changed shape after D88 measured it. It now
publishes one record per (package, architecture), and 13,942 Chainguard (package, CVE) groups
state different ranges per architecture. Read without the qualifier, an amd64 package was
judged by the aarch64 record as well: twice the rows, and the other architecture's fix among
them. On the audited image the change takes 30 rows to 15 and keeps all 12 pairs.

**The spelling.** The gate compares exact words. An SBOM written by a container tool says
`amd64`, which is a decisive architecture equal to no advisory's `x86_64`, and every scoped
entry would have been skipped for it without a word. `canonArch` reads the two Docker words as
the package managers', on both sides of the comparison. Where the scan cannot tell the
architecture every record applies, as before.

**Not decided here: the subpackage flag.** Every Chainguard entry also carries
`applies_to_subpackages: false` (1,783,801 of 1,783,814 entries; `true` on none, and
Chainguard's specification does not document it). Honouring it as written would switch off
the origin lookup (D8) for these two keys and remove 100,161 (subpackage, CVE) pairs on Wolfi
x86_64 that have no record of their own, 14,627 of them unfixed, `libcurl4` under `curl`
among them. Not done. The narrower rule (an origin record is not applied to a package that has
its own record for the same CVE) is a matcher change that waits for the owner.

**Gives up, stated.** 36,092 Chainguard groups exist only for aarch64 and 54,467 only for
x86_64; an amd64 scan no longer sees the aarch64-only ones, which is the vendor's statement
read as written. An inventory naming more than one architecture has no single system
architecture, and its noarch packages keep both architectures' records.

---

### D185 — a finding advises the fix that clears every record grouped into it

**Decision (2026-12-11).** A finding gains `AdvisedFix`: the highest fix among the records
grouped into it, set only when that is higher than the displayed record's own fix and past
every grouped record's last affected version. The table's FIXED IN, SARIF's "Fixed in" and
remediation text use it; JSON carries it as `advisedFix` beside `evidence.fixed` (schema 32,
additive); `--explain` says both. Grouping, bands, ratings, evidence and exit codes are
untouched.

**Why.** Found by the comparison of 2026-12-10. `path-to-regexp` 0.1.7 was one row "fixed
0.1.10". The row groups two vulnerabilities: OSV puts both CVEs and both GHSA ids in each
record's alias set, so D25 makes one finding of them, and the headline fix was the displayed
record's alone. CVE-2026-4867 is fixed at 0.1.13. A reader who upgraded to the version the
report named kept the finding. Detection was right; the advice was not. In the 19 audited
images 4 of 6,113 findings had a headline below another grouped record's fix; in the database
1,424 of 13,311 multi-record groups name different fix sets.

**The rule, and why it only raises.** Within one record the advised fix is already "the fix
that clears every range holding the version" (`settleFix`); this is the same rule across the
group. It never gives a fix to a finding that names none: the displayed record then says there
is nothing to upgrade to, and whether another record's fix also clears it is that record's
statement alone (`python-jose`: a grouped record affected through 3.5.0 beside another fixed
at 3.4.0). It does not name a version at or below a grouped record's last affected version. A
version the comparer cannot read leaves the row as it was. On a Go finding the per-record
advice is the release-line advice of D163 revised, not the record's clearing fix, so the two
do not contradict.

**Found by the review of the branch, and fixed in it.** The first build checked only a grouped
record's last affected version. A record that names neither a fix nor a last affected version
holds the installed version with no stated end: an open range, or a list of affected versions.
Beside such a record the row advised 0.1.13 and `--explain` said it "clears every record
grouped into this finding", where one case had 0.1.13 on that record's own list. No version is
raised now when any grouped record is of that kind. None of the four findings the rule raises
on the 19 audited images had one. The review also found five things no test held: that two
groups joined by a third record keep their advice, that the new entry fields survive the store,
that `related` is narrowed as `upstream` is, the SARIF remediation line, and the Docker
spelling on the advisory's side.

**Gives up.** Where the displayed record names no fix and another record's fix does clear the
group (`docker/distribution`), the row still shows none. A group holding a record with no
stated end is advised the displayed record's fix alone.

---

### D186 — a registry layer is downloaded once per scan and held in a temporary file between passes

**Decision (2026-12-10).** The first pass that opens a registry image's layer writes the
compressed blob to a temporary file, and every later pass reads that file. `oci-dir:` and
`docker-archive:` targets are files already and are read as before. No flag, no output and no
exit code changes; the report is byte-identical.

**Why.** Found by the comparison with Trivy and Grype of 2026-12-10, where assay was the
slowest of the three on every registry image. An image scan makes five or six passes over
every layer (os-release and the package databases, `status.d` or the dpkg journal, the exact
paths, the Bitnami markers, the application probes), and each pass opened each layer with a
new blob request: 84 requests for a 14-layer image, 65 of that scan's 68 seconds, with matching
at 15 ms. The cost is per-request latency, not bytes: a 3 MB image took 45.9 s. Measured on
this branch against its parent, one run each: distroless base-debian12 68.7 s to 14.3 s,
verdaccio 5.30.3 58.2 s to 17.1 s, phpmyadmin 5.2.1-fpm-alpine 79.5 s to 19.5 s, the JSON
report identical on all three. The same images saved locally already scanned in 0.6 to 3.7 s.

**What is held, and how.** The blob as the registry sent it, never an entry of it: nothing is
extracted, so the reason `walk.go` gives for not writing to disk (path traversal, symlink
escape and archive bombs are extraction vulnerabilities) stands. The one download is held to
the manifest's digest and size by the library, as each of the several was. Every pass still
decompresses, reads to the end and is held to the layer's diff id (D123), so a file altered
between passes fails the pass that reads it. The file has no name another process can open
and is gone when it is closed or when the process ends, however it ends: unlinked at creation
on Unix, opened unshared with delete-on-close on Windows. A killed scan leaves nothing in the
temporary directory.

**It can fall back and cannot fail a scan that would have run.** A temporary file that cannot
be made or written (no temporary directory, a full disk) switches the spool off for the rest
of the scan and the layers are streamed as before. One scan holds at most 2 GiB
(`source.MaxSpoolBytes`); a layer that does not fit in what is left is streamed on every pass.
An error from the registry is returned to the pass that met it and is not remembered.

**Found by the review of the branch, and fixed in it.** The first build read the held file
through the library's file-backed layer. That type hashes the whole blob and its whole
expansion when it is built, under no context, and the passes then read the file under none
either: a layer of 131 KB that expands to 4 GiB was decompressed in full before the walk's
first check of `--timeout`, where the response body it replaced failed as soon as the context
was done (D112). The blob is now decompressed here by its first bytes (gzip, zstd, or a tar
already, as the library tells them apart), nothing is read before the walk reads, and every
read of the held file checks the scan's context. The second measurement, on the fixed code:
65.9 s to 14.2 s, 53.2 s to 16.4 s, 78.2 s to 18.7 s, reports identical.

**Weighed and not taken.** Downloading layers in parallel (the prototype reached 7.8 s on the
first image with four at once): a second concurrency in a path whose reads are documented as
one goroutine's, for a smaller gain than the one taken. Folding the passes into one: the
passes depend on each other's results (a symlink hop is a new pass), and the local paths show
the passes themselves cost under four seconds. go-containerregistry's own filesystem cache:
it leaves a partly written file behind on an early close and keeps the cache after the run.

**Gives up, stated.** An image over 2 GiB compressed is only partly faster. The temporary
directory needs free space up to the compressed size of the image, or the scan runs at the
old speed without saying so. D112's sentence that a minimal image costs four passes is older
than the passes D160 and D180 added; the count is unbounded as it says, and `--timeout`
bounds the time.

---

### D187 — an image scan reads the gems, Composer packages and NuGet packages installed in the image

**Decision (2026-12-11).** The image scan reads three more ecosystems, each from the record the
ecosystem itself keeps of what it installed, in the whole-image pass that already runs (D180):

| Ecosystem | The record | What is read from it |
|---|---|---|
| RubyGems | `<gem home>/specifications/<name>-<version>.gemspec`, and the same under `specifications/default` | the name and the version, where they are the string literals RubyGems generates |
| Packagist | `composer/installed.json` in any vendor directory | every installed package, in Composer 2's object and Composer 1's array |
| NuGet | any `<app>.deps.json` | the packages the runtime target deploys, and the runtime pack |

Findings, the severity gate and the incomplete-check count can change with no flag changed.
crates.io joins the scope record as `not-read`. Schema 33, additive: the scope record gains
rows, and findings gain three ecosystems an image scan did not produce.

**Why.** Found by the comparison with Trivy 0.74.0 and Grype 0.116.1 of 2026-12-10: on three
of nineteen images, 78 tuples both peers reported sat on packages assay did not read and did
not mention. The scope note said Java was not checked and nothing else, so a reader had no
reason to doubt the rest, and `--fail-on-incomplete` exited 0. The advisories, the comparers
and the lockfile readers for all three were already there (D68, D69); only the image had no
rule for their files. Measured on this branch against the same database:

| Image | Packages added | Findings added | Critical / high |
|---|---|---|---|
| `fluent/fluentd:v1.16.5-1.0` | 31 gems | 26 | 2 / 19 |
| `phpmyadmin:5.2.1-fpm-alpine` | 56 Composer packages | 27 | 6 / 10 |
| `kareadita/kavita:0.8.0` | 85 NuGet packages | 73 | 6 / 48 |

The package lists are Trivy's on all three (31, 56, and its 87 less the two projects).

**The rules, and what each was measured against.**

1. *The record of installation, not the lockfile.* phpmyadmin's image also ships
   `composer.lock`, whose 57 `packages-dev` entries were not installed: read in place of
   `installed.json` it reports 57 packages and 2 findings for software that is not there. A
   `Gemfile.lock` or a `packages.lock.json` inside an image is not read either, for the same
   reason. A directory scan reads all three lockfiles as before.
2. *A gem is read only where RubyGems records it.* A `.gemspec` directly in a directory named
   `specifications`, or in its `default` child. Not a gem's own source gemspec
   (`gems/<name>/<name>.gemspec`, which may compute its version) and not the index cache under
   a home directory: neither says a gem is installed.
3. *Nothing is evaluated.* A gemspec is Ruby source. The two assignments
   `Gem::Specification#to_ruby` writes, `s.name = "x".freeze` and `s.version = "1.0"`, are read
   as text; a version written any other way (a constant, a call, an interpolated string) is a
   counted skip (D36), never a guess. All 101 of fluentd's specifications are in the generated
   form.
4. *A gem specification or an `installed.json` an OS package installed is left to the OS
   inventory* (D180 rule 2, by the file list of D162). Alpine's `ruby-libs` owns 69 of fluentd's 101 specifications and
   `ruby-webrick` one more; the distribution judges those on its own revisions, and read as
   gems they add 9 tuples on versions the distribution may have patched. The test is the
   package's file list and never the path: on an image whose Ruby was built from source nothing
   owns the gems in `specifications/default`, and they are read. `osOwned` counts the records
   left, and one `installed.json` holds any number of packages. **A `deps.json` is read whoever
   owns it** (branch review): the rule exists because a distribution patches what it packages
   under the upstream version, and a distribution that ships .NET ships upstream's versions.
   Debian ships none, so a `deps.json` a package owns there came from Microsoft's repository
   or a vendor's, which no distribution advisory names; left to the OS inventory it was judged
   by nobody. The package names its owner (`locations[].ownedBy`), and on a distribution that
   publishes advisories for its own .NET both findings appear. The NuGet record carries no
   `osOwned`.
5. *A .NET library is a package when the application runs with it.* A `package` library is
   kept when the runtime target gives it a `runtime`, `runtimeTargets` or `native` asset, and
   when the target does not list it at all, so a manifest that cannot be placed is read in
   full and never emptied. One the target lists with none of the three is a compile-time
   reference whose files are not in the image: 202 of kavita's 285, and reading them adds 12
   tuples for assemblies that were never deployed.
6. *The runtime pack is the runtime.* A self-contained application carries .NET itself and
   names it `runtimepack.Microsoft.NETCore.App.Runtime.<rid>`. It is cataloged under the
   package's own id, the prefix removed, which is the id .NET's advisories are published
   against. This is 48 of kavita's 73 findings; Trivy reports them and Grype, which keeps the
   prefix and so matches nothing, does not. The runtime an image runs is the first thing a
   reader of a .NET scan needs judged, and the version in the manifest is the one deployed.
7. *A `project` library is no component.* It is the application or a project it references,
   under a name of the author's choosing and usually the SDK's default version of 1.0.0.
   Trivy reports it as a package; here it is neither a package nor a skip. A Composer package
   installed from a path repository is treated the same way, as it is in a `composer.lock`
   (QA 2026-12-02 E14); the image scan has no list to name it in, where a directory scan does.
8. *One package per record and path* (D180 rule 1). Two applications with one dependency are
   two packages. A gem recorded in a gem home's `specifications` and again in its `default`
   at one version is one package with both locations.
9. *A record that cannot be read is said.* One that is not the JSON it should be is one
   counted skip. One over the per-file limit fails the scan, as an installed `package.json`
   does (D112). A hardlinked record is read at its own name (D180 rule 3), and one that does
   not resolve is listed unread and makes its ecosystem `partial`.

**Found while building it.** The pass's wide match declined every manifest over the per-file
limit that was not a `package.json`: the rule written for Python metadata in D180. Under it
an `installed.json` over the limit was no inventory and no error. The first test of the limit
exited 0. Python metadata is still declined as before; the three new records are not.

**Found by the review of the branch, and fixed in it.** A record that is a hardlink under one
of the three npm roots, or under the directory a root was moved to, was left to the npm link
rules, which read `package.json` files only: read by nobody, listed by nobody. A
specification written by RubyGems 1.3 or older names the gem as `%q{rails}`, as literal as
the quoted form, and every gem of such an image was a counted skip. The OS-owned rule and
`deps.json`, above. `assay --help`, `docs/DESIGN.md` and `docs/integrations.md` still listed
npm, Python and Go alone. The differential's application-package floor (D167) refused the
three new ecosystems as keys.

**What is still not read, and says so.** Rust crates: both peers read them only from
cargo-auditable data, which needs a binary's section table and so the file held whole or a
second pass, and none of the 19 images measured carries any. The row is `not-read` with no
count. Also not read, and not listed anywhere: gems Bundler installed from git or a path
(they have no file in `specifications`), a vendor tree shipped without `installed.json`, a
single-file .NET publish (its manifest is inside the executable), a build with
`GenerateDependencyFile` off, and a record that is a symbolic link: outside the npm roots no
symbolic link is followed (D180 rule 3), and such a record is neither read nor listed.

**In the differential.** Grype's `gem`, `php-composer` and `dotnet` types are inventoried
types from here on, so a tuple only Grype reports on one is a divergence to explain and not
the unread gap D117 bounds. Grype also names .NET packages from the assemblies themselves,
which this does not read; a tuple of that kind now lands with the divergences too. No weekly
target holds any of the three today.

**Not measured.** One image per ecosystem, amd64 only. Not seen: a Composer 1 array in a real
image, a native gem's specification, a Bundler `vendor/bundle` tree, a framework-dependent
.NET application beside the shared runtime's own `deps.json`, an SDK image with many
manifests, or a Debian image with distribution-packaged gems. Assay's 27 gem tuples against
the peers' 26 was not reconciled tuple by tuple.

**Weighed and not taken.** Reading every `libraries` entry of a `deps.json` (12 tuples for
files that are not deployed). Reading the gems an OS package owns as gems, as Grype does (9
tuples on fluentd that the distribution answers for). A disclosure-only step first, with a
count of unread records per ecosystem: it would have added a field to the report that the
readers made obsolete in the same release.

**Revised 2026-12-14: a record without its package list is not an empty install (Codex
review, R3).** Both aggregate readers accepted any document that parsed. A deps.json with
`targets` and no `libraries`, and an `installed.json` of `{"packages": null}`, `{}` or `null`,
cataloged nothing and counted nothing: the record read, the ecosystem's state `read`, exit 0
under `--fail-on-incomplete`. A deps.json must now hold a `libraries` object, and
`installed.json` and `composer.lock` a `packages` list (Composer 1's bare array still is
one). Without it the file is not read: one thing not evaluated in an image, an `unread[]`
entry in a directory. What the tools write for an install of nothing stays clean: an empty
`libraries` or one holding only the project, `"packages": []`, `[]`. And a library the
runtime target gives a file to that `libraries` does not list is counted as not evaluated,
since the document does not say what it is. Left as they were: an entry with no name, or a
library whose `type` is missing or one this does not know, is still passed over without a
count; neither tool writes one, and which future types are packages is not known.

### D188 — a CVE Debian's tracker calls undetermined is reported in that state and does not trip `--fail-on`

**Decision (2026-12-11, the owner's, after seeing how both peers handle it).** `db build`
reads Debian's security tracker beside OSV's Debian archive. A fix-less Debian range whose
package, CVE and release the tracker records as `undetermined` is stored with a fifth fix
state, `undetermined`. A finding in that state is reported like any other, in every renderer,
and does not trip `--fail-on <band>`. Schema 34.

**Why.** Found by the comparison with Trivy and Grype of 2026-12-10. Debian's tracker has
three statuses for a source package, a CVE and a release: resolved, open, and undetermined,
which it uses when a package is plainly involved and nobody has yet established whether it is
affected. OSV's Debian export writes undetermined exactly as it writes open (a range from 0
with no fix) and carries no field that tells the two apart, and assay read Debian from OSV
alone. So a CVE Debian had not judged was reported as affected, took NVD's band, and failed
`--fail-on high`: `pam` CVE-2025-8941, undetermined since August 2025, on every Debian 12
image. Measured against the live tracker and archive on 2026-12-11: 408 ranges (135 on Debian
12, 140 on 13, 133 on 14), 41 of the Debian 12 ones high or critical.

**What the peers do, and why this does not.** Trivy and Grype both drop an undetermined entry
when they build their databases. Dropping is the one choice that can hide a real
vulnerability: the status is the triage window for a fresh CVE (124 of 141 on Debian 12 are
from 2026) and it can last (the `pam` entry, sixteen months). Reporting it as affected is
what was wrong. So the row stays, says what Debian says, and leaves the exit code alone.

**The gate.** Only `--fail-on <band>` passes such a finding over, because the band is the
CVE's and not a judgement of this package. When it does, stderr says how many were passed
over and why. The gates a caller names for a fact about the finding or the CVE read it as
before: `--fail-on-unfixable` (no source offers a fix, which is true),
`--fail-on-unknown`, `--fail-on-kev`, `--fail-on-epss`. There is no flag that puts these back
under `--fail-on`; `--fail-on-unfixable` is the gate that still sees them.

**Precedence.** A finding is undetermined only when every record matched for the package
says so. `wont-fix` and `not-fixed` outrank it, and so does a matched record that states no
reason: a fix-less range that holds the installed version is "affected, no fix known", and
one source's "not yet judged" does not unsay it. A rating that came from no range (NVD's, an
EPSS score) says nothing either way. A record naming several CVEs is undetermined only when
every one the tracker knows for the package and release is.

**At the build.** The tracker is one JSON document of about 100 MB, read as a stream one
source package at a time; the whole sub-fetch took 15 s. It is fetched only when Debian is,
once per build, and never by a scan (D14). It is on by default (`DEBIAN_TRACKER_ENABLE`), as
Canonical's tracker is (D85). A tracker that cannot be fetched, does not parse, holds no
entry for any release this build keys, or names none of the build's fix-less Debian ranges
stops the build and names the switch (D157's rule: built without it, 408 rows would read
affected again, and the night's database would differ from the last for no reason a reader
could see). The last check is on the ranges the tracker *names*, 25,813 of 25,847, not on
those it calls undetermined, which may honestly be none. Both checks are on the document as a
whole: one release's entries gone while another's remain passes them, and that release's
rows read affected again, the direction that reports. A tuple the tracker does not name is
left as OSV wrote it: the two snapshots are fetched minutes apart, and a miss must fail
toward reporting.

**What changes for a reader.** Findings, counts and `unfixable` are unchanged. The fix
column, `fixState` and the SARIF message say undetermined for those rows; the summary gains
`undetermined`. A pipeline on `--fail-on high` stops failing where an undetermined finding
was the only one at the band (11 source packages on Debian 12 today). Debian 11 is unchanged:
its key is frozen (D110) and the tracker no longer lists it.

**Compatibility.** Schema 34 is breaking for a consumer that switches on the four `fixState`
words. The store schema is unchanged (the state is a string on the range), so a released
binary reads a database built with it, and behaves as it did before: it does not know the
word, so the finding's `fixState` is `unknown`, the table's cell is `none`, and `--fail-on`
counts it. Only `ratings[].fixState` shows the word as stored.

**Found by the review of the branch, and fixed in it.** The first build ranked undetermined
above `unknown`, on the reading that unknown is a source saying nothing. For a matched
record it is not: every fix-less OSV range is stored that way, and a finding grouped from an
undetermined record and a record that calls the package affected was passed over by
`--fail-on`. The stderr note said such findings "did not count toward the exit code", which
is false when `--fail-on-unfixable` counts the same one; it now says they are not counted by
`--fail-on`. `--explain` and the SARIF run summary did not show the state; the `--fail-on`
help and the README still said every finding at the band exits 1; and the compatibility
paragraph above claimed an empty cell that an old binary does not print. In SARIF the result
keeps its level (an undetermined critical is still `error`): the level is the CVE's band,
and only the exit code passes it over.

**Not done.** The tracker's `no-dsa`, `ignored` and `postponed` sub-states and its urgency
(`unimportant`, `end-of-life`) are in the same document and are not read: each would be its
own promise. Ubuntu's `needs-triage` stays `not-fixed` (D85), so the two distributions'
untriaged entries are labelled differently; Canonical's word names a package it has decided
to triage, Debian's a package it has not judged. The tracker's Last-Modified is printed and
not folded into the Debian keys' data-as-of, which stays the OSV archive's. `db push` holds no
floor on the count, as it does for Ubuntu's fix states (D157): the count is small and falls
honestly as Debian resolves entries. The tracker document's terms of use were not
established; OSV already redistributes a conversion of the same file, and one status flag per
range is what is added.

### D189 — Red Hat's and SUSE's severity word is stored as that vendor's rating, beside its vector

**Decision (2026-12-11, the owner's, after seeing how both peers handle it).** The Red Hat
provider stores the vendor's word (Critical, Important, Moderate, Low) whether or not the
document carries a CVSS vector, and the SUSE provider, which read no word at all, reads
SUSE's. A vendor's rating in a finding is then the higher of its word and its vector, and the
finding's severity is still the highest across sources (D25). This revises D71 decision 2,
which spoke only of a feed without CVSS, and makes Red Hat and SUSE do what Oracle has done
since D74. No report field changes; bands and exit codes can.

**Why.** Found by the comparison with Trivy and Grype of 2026-12-10, where assay rated 19 rpm
tuples below both. In every one Red Hat's word was above Red Hat's own vector, and the
provider dropped the word wherever a v3 or v4 vector existed, "since it would otherwise
compete with the vector". Competing is what a rating does. Red Hat's classification states
that the four-point scale is its severity rating and that CVSS alone does not set it; the
word is what Red Hat published (D13), and D25 cannot take the highest of a rating that was
thrown away. `ca-certificates` CVE-2026-114406 is Red Hat's Critical, Trivy's and Grype's
Critical, and was "REDHAT medium (6.8)" here. Of 38,880 Red Hat records in the database only
6,574 held the word. SUSE's word was never read, and 14,683 of 52,000 SUSE records carried no
severity at all: a finding on one was unrated, which no `--fail-on` band counts (D17), unless
NVD had scored the CVE. Both peers use the vendor's word for these packages.

**Checked against live documents (2026-12-11).** `ca-certificates` CVE-2026-114406: medium
6.8 to critical. `krb5` CVE-2026-112315: medium 5.3 to high. `java-17-openjdk`
CVE-2024-21011: low 3.7 to medium. SUSE CVE-2025-6020: its vector with `important` beside
it, high. From the groundwork's replay of the stored scans, not a rebuilt database: 19
findings rise on the audited images (12 low to medium, 5 medium to high, 2 medium to
critical) and none falls; of 13,690 Red Hat CVEs published in 2026 with a word, 69 rise; in a
sample of 300 SUSE records 36 rise and 19 go from unrated to rated.

**What is stored.** A `VENDOR_WORD` entry, spelled the way the shared table keys it, from the
vulnerability's `threats` of category `impact`. Red Hat rates per product: each impact
threat names the products it covers, and its word goes to the keys those products resolve
to. Where every key a record stores has the same word, which is nearly every document, the
word is stored once on the record; otherwise each entry carries its own beside the record's
vectors, and an entry Red Hat stated no word for carries none. Two builds of one key rated
differently give the key the higher word. SUSE's threat names no product and its word is the
record's, taken from the document's `aggregate_severity` where the vulnerability states
none. SUSE
writes lower case; stored that way `critical` and `low` would be read by the table kept for
Canonical's priorities, which stands in for a vector and never beside one, and `important`
and `moderate` by nothing. A word outside the vendor's four is not stored: the table that
bands a word is shared by every vendor, and `Urgent` or `High` under Red Hat's name would be
read as Fedora's or Amazon's. Until now Red Hat's provider stored such a word as written
where there was no vector; none is known to exist.

**What does not change.** A vector above the word stays: Red Hat's own vector is above its
word on 209 of the audited RHEL findings, and those and the 180 where only NVD is higher are
D25's highest-across-sources, not this. A vector of 0.0 beside a word no longer makes the
vendor's rating `none` (gnutls CVE-2026-67693 read "REDHAT none (0.0)" in the database of
2026-12-09; Red Hat has since revised that document to Low with no vector). Ubuntu is unchanged: Canonical's priority still stands in for a vector only
(D71 revised 2026-11-23), because Canonical says it schedules fixes and does not rate
severity.

**What a reader sees.** A band that rises, on the `REDHAT` or `SUSE` row of `ratings[]`,
with the word's representative score (Critical 9.0, Important 7.0, Moderate 4.0, Low 0.1),
which the vendor did not publish as a number. That is how a word-derived rating has always
been printed for AlmaLinux, Oracle, Amazon and Azure Linux; it is wrong in the same way for
all of them and is not fixed here. A SUSE finding that was unrated can now reach a band, so a
pipeline on `--fail-on` can newly exit 1. The change arrives with the database, not the
binary: a released binary reading a database built this way shows the same bands.

**Found by the review of the branch, and fixed in it.** The first build gave the first
impact threat's word to the whole record, on a check of 18 documents that each held one
value. Red Hat's threats name products, and in a sample of 2,400 documents 34 state more
than one word, 13 of them with a lower word first: CVE-2018-12359 is Critical for firefox
and Important for thunderbird, and thunderbird was made Critical; CVE-2026-66046 is Low for
the firefox and thunderbird that bundle expat and Important for expat, and expat was given
Low. The word is now per product, as above. The review's sample of 807 SUSE documents found
one impact threat per document, no product ids, and no disagreement with
`aggregate_severity`. Also: D71 and D156 still stated the old rule with no note, and
`docs/DESIGN.md` still said bands come from the CVSS vector and that only an AlmaLinux
verdict is word-shaped.

**Not measured.** No database was rebuilt and rescanned; the counts above are a replay, made
before the word was per product. Entries that carry their own severity repeat the record's
vectors, in the one or two documents in a hundred that rate products differently; the size
that adds to the database was not measured. No SLES image was among the audited ones.

### D190 — `db build` reads Alpine's secdb for the fixes OSV's Alpine feed does not carry

**Decision (2026-12-11, the owner's, after seeing how both peers handle it).** When `db build`
fetches OSV's Alpine archive it also reads Alpine's own security database, secdb, for every
release the archive covers, and adds a record for each (release, package, CVE) fix that secdb
states and the archive has no record for. The added record has its own id,
`ALPINE-SECDB-<CVE>`, and is otherwise the shape of OSV's: the CVE in `upstream`, a range from
0 to the fixed version. No report field changes; an Alpine scan can gain findings.

**Why.** D179 took OSV's Alpine feed to be secdb carried over intact. It is a conversion, and
it drops a fix row when the row's first identifier is not in OSV's copy of NVD (a reserved or
unpublished CVE, or one published in the last day or two), when the CVE is the second
identifier of a row, and when the row's version fails the converter's pattern. Trivy reads
secdb directly and Grype reads it beside NVD, so both report these. The comparison of
2026-12-10 met one: `libpng` CVE-2026-46675 on `phpmyadmin:5.2.1-fpm-alpine`, fixed in
1.6.59-r0 and public since September, with no record in OSV. Measured against the live
archive and secdb on 2026-12-11: 122,538 fix pairs in 47 files; 713 have no record in the
archive; 631 of them are added, in 189 records, and 82 are not, their version being one the
apk comparer does not read. By release the added pairs run from 8 on Alpine 3.19 to 42 on
3.21 and 195 on 3.25: the gap is the newest releases' and grows with them. secdb is 3.5 MB in all; the
Alpine fetch with it took 29 seconds.

**The rules.**

1. *Only what the archive lacks.* A triple the archive has any record for, withdrawn records
   included, is left to the archive. OSV's record may carry an introduced bound secdb does not
   have (1,363 of 9,204 pairs on 3.21), and a withdrawn record is OSV saying the entry should
   not stand. When OSV later publishes the record, the next build no longer adds the
   supplement's.
2. *An id of its own.* Never `ALPINE-CVE-`: the store keeps one record per id, and a thinner
   record under OSV's id could replace a fuller one.
3. *Every CVE of a row.* A row is one or more identifiers separated by spaces; each CVE in it
   is read, and a trailing comma is not part of one.
4. *CVE identifiers only.* An XSA or a GHSA written beside a CVE names the same fix; one
   written alone (197 first tokens on 3.25) has nothing to join a rating or a VEX statement
   on, and is not read.
5. *A version the comparer cannot read is counted, not stored* (D9): `7.6.4.-r0`,
   `2021-03-27-r5`. Stored, every scan of the package would carry an incomplete check for a
   bound nobody can evaluate.
6. *secdb's "0" is not read.* It is "not affected", which is D179's second step.
7. *One CVE fixed at two versions of a package is one range with both fixes,* in version
   order, as OSV writes the same row (462 such triples in its archive), so a build at or past
   the first fix is clear.
8. *A token written as a CVE and not one is counted, not repaired*: `CVE-2017-17434-1`,
   `CVE-2021-35940.patch`, `CVE_2019-2426`. 25 such tokens today, on 11 fix pairs the archive
   lacks.

**At the build.** On by default (`ALPINE_SECDB_ENABLE`), read only when Alpine is fetched,
never by a scan (D14). A release's file that secdb does not publish is counted and passed
over (v3.2 has no community file). Anything else stops the build and names the
switch: a file that cannot be fetched or parsed, no file or no pair at all, and more than a
fifth of secdb's pairs absent from the archive. The last is the join no longer meeting: the
two are matched by release, package name and CVE, and were any of the three spelled
differently every pair would look absent and the whole feed would be stored twice. Today
0.6% are absent.

**Revised 2026-12-14: a file is held to what it says it is (Codex review, R7).** A body that
parsed was taken for the file. `null`, `{}` and `{"packages": null}` read as an empty file,
a document whose `distroversion` was `v3.25` served at `/v3.21/` was stored as v3.21's fixes,
and bytes after the document were ignored: each built without error, the supplement gone or
another release's. A file must now be one JSON document with nothing after it, carry a
`packages` list, and name the release and repository it was asked for; and each release the
archive covers must yield at least one fix pair, where a release's only file answering 404
had been "not published" and nothing more. Measured on the live feed the same day: 48
requests for the 24 covered releases, 47 files, every one naming its own release and
repository, one a legitimate empty list (v3.3 `community`), one not published (v3.2
`community`), and no release without a pair. No upstream was seen serving a wrong file; this
is the build refusing one if it does. Not built: `db push` does not compare a release's
supplement with the published artifact's, so a supplement that shrinks without emptying is
not caught there (its per-key guard allows a fifth).

**What a reader sees.** A finding under an `ALPINE-SECDB-` id, whose summary says where it
came from. Most are unrated at first, because NVD has no record of a reserved id either:
under D17 they are reported, counted, and trip `--fail-on-unknown` and not `--fail-on <band>`.
A pipeline on `--fail-on-unknown` scanning a current Alpine image can newly exit 1. The
assessment-scope statement (D179) is unchanged and more nearly true.

**Found by the review of the branch, and fixed in it.** The first build wrote one range
from 0 for each fixed version, so a CVE fixed at two versions reported a build between them
as affected where OSV's record of the same row clears it; none of the pairs added today has
two, and the first one to would have. Tokens that begin as a CVE id and are not one were
dropped without a count. Nothing held the CVE in the added record's `upstream`, which is
what joins it to a rating. The fifth is measured over all releases together: one release's
join failing alone stays under it, and adds that release's pairs a second time without the
introduced bounds OSV has; the check is for a change of spelling across the feed, and a
per-release one was weighed and not added, the newest release's honest share being the
largest and the least predictable.

**Not done.** The identifiers that are not CVEs. The rows with a version this does not read
(82 pairs today), which are neither repaired nor reported per scan. secdb's Last-Modified is
printed and not folded into the Alpine keys' data-as-of, which stays the OSV archive's. About
25 old identifiers in secdb have no public record anywhere and look like typos; they are
added like the rest, as both peers report them, and stay unrated. Nothing was reported to
OSV.

**Revised again 2026-12-14 (second Codex review, R2, N-DB-1, N-DB-2).** The first revision held
a file to its release, repository and envelope, and not the elements of its `packages` list.
`null`, `{}`, `{"pkg":null}` and `"secfixes":null` each read as a package without fixes; a
second `"packages"` member replaced the first, because encoding/json keeps the last of a
repeated key; and a 404 for a file secdb used to serve was counted "not published", like v3.2's
community file, which has never existed. Replaying the 2026-12-14 archive and its 47 files with
only v3.25's community file replaced by `"packages":[null]`, or answering 404, built green with
142 supplement records instead of 192 (v3.25's supplement rows 198 to 73). `db push` would have
published it: the lost rows are under 2% of Alpine:v3.25's 10,049 advisories, inside the per-key
guard's fifth. EPSS 426,203 to 1 and KEV 1,826 to 1 passed too, because a snapshot source that
was present at all had no floor.

1. *An element of `packages` is a package with fixes*: an object holding a `pkg` object with a
   non-empty name and a non-empty `secfixes` object, each version naming an identifier. All
   10,451 elements of the 47 files measured on 2026-12-14 have that shape. A file is read whole,
   bounded at 64 MiB; the largest measured is 187,113 bytes.
2. *No object repeats a key*, checked by a token walk: case-insensitively for the file, an
   element and its `pkg`, as encoding/json matches a key to a field, and exactly for `secfixes`
   versions, which decode into a map. Either failure stops the build, naming the file and
   `ALPINE_SECDB_ENABLE=0`.
3. *Each file read is recorded.* `Provenance.SecDBFiles` holds each file and the distinct
   packages it names, counted within that file (additive Meta JSON, no schema bump; the JSON key
   `secdb_files` and the annotation name are unchanged, and their values are package counts). A
   file served empty is recorded at zero, a 404 not at all. The build prints how many files it
   recorded.
4. *`db push` holds the candidate to the published record.* The annotation
   `dev.assay.secdb-files` is always written. A candidate that did not read a file the published
   build read, or that names fewer packages in it by more than ceil(5%) (`store.CountFell`; any
   fall to zero), is refused unless `--force` is given. A key the candidate carries frozen (D110)
   is not excused. A key frozen at entry level is still served and its secdb files are still
   asked for, and the first version of this revision, which exempted a frozen key's files, let
   such a lost file through.

   Packages are counted, not fix pairs, which the first version counted. secdb trims the history
   of one large package on its own: between the 2026-12-07 and 2026-12-14 copies,
   dotnet11-runtime went from 11 versions to 1. Trimming qt6-qtwebengine, xen or firefox-esr that
   way takes 6-9% of a real file's pairs, past the tolerance, so the nightly would have been
   refused on healthy data. A trim leaves the packages a file names where they were, and every
   loss this guard is for (`"packages":[null]`, a file emptied or replaced, a 404) takes them to
   none. Measured on 2026-12-14, the 47 files name 10,451 packages, v3.25's main and community
   files 304 and 523. Between the 2026-12-07 and 2026-12-14 copies, v3.25's community file went
   from 521 to 523 packages and the other three files with a copy from then (v3.25/main and
   v3.19's two) did not change; across the 47 files with hours between copies, no package left a
   file.
5. *EPSS and KEV may still shrink at push, by no more than ceil(5%).* Across the 12 published
   artifacts kept from 2026-10-29 to 2026-12-14, EPSS went 396,966 to 426,203 and KEV 1,762 to
   1,826 without falling once.

The build does not compare its files with its seed's. A first version of this revision did: a
seeded build failed when a file the seed's build read answered 404 or lost more than 5% of its
pairs. That left the operator one remedy, `ALPINE_SECDB_ENABLE=0`, which takes every supplement
record out of that night's database. The push guard has the documented override, `--force`, and
is where an upstream change that is real gets accepted. It is D157's division: the build fails
on what it cannot read, and the push refuses a loss.

What stays: v3.2's community file still builds as not published, and so does a 404 for a file an
earlier build read, since the build has no baseline to tell the two apart; v3.3's empty list
builds and is recorded at zero. The per-release zero-pair and one-fifth-absent guards, and every
earlier push guard, are unchanged. The first revision's "not built" is now built for a file that
is gone and for a file that names more than 5% fewer packages; a smaller fall still passes. The
JSON scan report, `db status --output json` and `schemaVersion` are unchanged.

Not built: a `db build` that is not pushed does not see a lost file
(`docs/deferred-decisions.md`). A release the OSV archive stops covering, whether its key is
carried frozen (D110) or retired, is refused once at push, its files reported as not read, until
the operator publishes with `--force`; the published record then no longer holds those files,
and they are not compared again. A file that keeps naming its packages and loses part of their
fixes is not seen. The tolerance is one constant for both uses.

**Revised 2026-12-15 (Codex review of 3d4d7321): a secdb name, version key or identifier that is
null, blank or padded fails the build.** The revision above held an element to a name, a
`secfixes` object and an identifier list for each version, and not the values in them. A null
identifier decodes to an empty string, and it, a blank identifier and a blank version key each
built green with the package still counted. Replaying the 2026-12-14 data with one of them in
v3.25's community file, the per-file record `db push` holds did not move (523 packages) while
the file lost 125 of its 198 supplement rows, 192 supplement records to 142, and the push guard
passed it. A name or a version with white space around it is the same loss by another road: a
padded name joins no record of the archive, so every fix of the package would read as absent
and be added under a name no installed package has, and a padded version is one the apk
comparer does not read. Each is now refused, the file named with `ALPINE_SECDB_ENABLE=0`, as
the other entry shapes are; versions are checked in key order, so the first one reported is the
same on every run. The census of the 47 files of 2026-12-14: 10,451 names, 42,038 version keys
and 124,415 identifier rows, none null, blank or padded. What still builds: the version "0"
(489 keys), several identifiers to a row (5,513 rows), notes in parentheses (74 rows) and rows
that name no CVE (767); the reader takes the CVEs among them as before.

Still not seen: a file that keeps naming its packages and loses fixes outright, versions or
rows removed rather than blanked, which the package count does not move. A per-file count of
the packages that name at least one CVE fix was measured as a further guard. Across a week of
real changes to four files (v3.19 and v3.25, main and community) no count fell, and a simulated
trim of a file's one or three longest histories, as secdb trimmed dotnet11-runtime, took 2.11%
to 18.38% of its fix pairs and at most 0.39% of those packages. It is proposed and not built,
and it would see a package that loses every CVE fix, not one that loses some
(`docs/deferred-decisions.md`). Test: `TestFetch_D190_TheIdentifierShapesSecDBWritesBuild`, with
the null, blank and padded rows in `alpine_secdb_loss_test.go`.

**Revised 2026-12-16: the packages that name a CVE fix are counted too.** The record `db push`
holds counted the packages a file names, and a file that keeps naming them while their CVE rows
are rewritten into other identifiers, or their fixed versions turned into "0", did not move it.
Replaying the 2026-12-14 archive and its 47 files with v3.25's community file damaged either way
in 52 of its 512 packages that name a CVE fix (10%), the build passed with the file at 523
packages and both push guards published it. Each file read now also records the distinct
packages in it that name at least one CVE fix: an identifier the reader takes as a CVE (rules 3,
4 and 8) under a version other than "0". The version "0", identifiers that are not CVEs (XSA-,
GHSA- and the rest) and tokens written as a CVE and not one make no package count, and a package
counts whether or not the archive already has its fix or another file named it first. The record is `Provenance.SecDBFixBearing` (Meta JSON `secdb_fix_bearing`)
and the annotation `dev.assay.secdb-fix-bearing`, always written; `secdb_files` and
`dev.assay.secdb-files` keep their type and values, because released binaries and the artifact
published today read them as file to package count. `db push` refuses a candidate whose count
for a file fell beyond `store.CountFell` against the published record of the same file, naming
each file with both numbers. `--force` is the way through; a build with `ALPINE_SECDB_ENABLE=0`
reads no file and is refused by the package-count guard. A published artifact without the record
(every one until the first publish after this change, today's included) compares nothing for it.
A file the candidate did not read is reported by the package-count guard alone, and a file read
and not counted, as by a binary before the record, is refused.

The measured basis: the 47 files of 2026-12-14 name 10,451 packages, of which 10,293 name a CVE
fix (v3.25's main 298 of 304, community 512 of 523). Over the real week from 2026-12-07 the count
fell on none of the four files with a copy from then (v3.25/community 509 to 512), and a
simulated trim of a file's one or three longest histories moved it 0-0.39%. Replayed through
`Fetch`, a trim of v3.25 community's three longest histories (vim, go, qt6-qtwebengine) left it
at 512, and the two damaged files above read 460 and are refused. What stays: the package-count
guard, its tolerance and its message; the build compares nothing with its seed; the JSON scan
report, `db status --output json` and `schemaVersion` are unchanged. Still not seen: a file that
trims fixes while every package keeps one CVE fix -- some of a package's fixes removed, rewritten
or zeroed while another stays -- moves neither count, and a loss within ceil(5%) of a file's
packages that name a CVE fix passes. As read on 2026-12-16, neither Grype nor Trivy holds a
publish to a per-source record: grype-db gates a publish on a scan comparison over ten pinned
images, one of them Alpine, and trivy-db's cron workflow has no pre-publish check. Tests:
`TestFetch_D190_EachSecDBFileRecordsThePackagesThatNameACVEFix`,
`TestPush_D190_RefusesACandidateWhoseSecDBFilesLostTheirCVEFixes` and
`TestPush_D190_APublishedArtifactWithoutTheFixRecordComparesNothing`.

### D191 — an image scan names the language runtimes no OS package installed

**Decision (2026-12-11, the owner's: disclose only, for now).** An image scan lists the
Node.js, PHP and Python interpreters it finds that no OS package owns, with the version the
executable states where it states one. They are compared with no advisory. The list is in
the stderr note, the table, the SARIF inventory-scope result and
`inventoryScope.unpackagedRuntimes[]` (schema 35). No finding, counter or exit code changes.

**Why.** Found by the comparison with Trivy and Grype of 2026-12-10. The official `node`,
`php` and `python` images build the interpreter from upstream source into `/usr/local`. No
package database lists it, so the OS inventory does not have it, and it is no application
package either: nothing in a report said it exists. `verdaccio:5.30.3` runs Node.js 20.12.1,
an end-of-life line; the scan showed 504 components, 504 evaluated, and a scope note naming
Java alone. That is the silence D141 exists to end. Trivy says nothing of these either.
Grype reports them by matching a CPE against NVD: 174 rows for node 20.12.1, php 8.2.27 and
python 3.10.14 across the audited images, of which the vendors' own records confirm 122 and
refute none.

**Why it does not match them.** There is no advisory source in the database that is about
an upstream interpreter build. NVD's CPE ranges are what D27 declined, for reasons measured
again here on the other half of Grype's rows: of 374 CPE matches on binaries an OS package
does own, 214 are in neither assay's nor Trivy's report (204 on two Ubuntu 20.04 images),
which is the backport false positive D27 named. The database's Bitnami records for `node`,
`python` and `php` would produce 253 findings on four images, but they are statements about
Bitnami's builds (D99). The vendors' own feeds are three formats with gaps of their own.
Each of those is a decision about what assay asserts; saying that the runtime is there and
unjudged asserts only what was seen.

**What is recognised.** An ELF executable with an execute bit whose file name is `node` or
`nodejs`; `php`, `php-fpm` or `php-cgi`, with or without a version suffix; `python3` or
`python3.N`; that is not a Go binary; and that no OS package's file list names (D162). One
an OS package installed is in the OS inventory under the package's own version and is judged
there. The version is read from the executable's own bytes where the interpreter embeds it
in a fixed phrase (`node.js/v20.12.1`, `X-Powered-By: PHP/8.2.27`); CPython has no such
phrase in its executable and is listed by its name. It costs no extra pass: an executable in
a bin directory is already held, and one elsewhere is already read as a stream for its Go
build info.

**Where it says nothing.** Two places where "no OS package owns it" is not something the
scan can state. An image whose OS packages came with no file list at all (distroless: dpkg's
`status.d` names packages and not their files) gives no evidence of who owns anything, so
nothing is listed there. And a runtime under `opt/bitnami` is the component Bitnami's own
marker inventories and its records judge (D99).

**Found by the review of the branch, and fixed in it.** Both of those: the first build
listed a distroless image's packaged `python3.11` as installed by no OS package, and a
Bitnami image's `node` as compared with no advisory while the same report matched it. And
a version read from a stream was cut where a piece of the stream ended inside its last
number, `20.12.1` for `20.12.10`.

**What the list is not.** It is not every runtime. Ruby, Java, Perl, .NET's own host, a
runtime under another name, a statically renamed binary and any other program built from
source (nginx, redis, busybox) are not looked for, and the note says "were found", never
"the image holds". The JSON list is absent when nothing was recognised, which is not a
statement that the image has no such runtime.

**Checked on real images.** `verdaccio:5.30.3`: Node.js 20.12.1 at `usr/local/bin/node`.
`phpmyadmin:5.2.1-fpm-alpine`: PHP 8.2.27 at `usr/local/bin/php` and `usr/local/sbin/php-fpm`.

**Not done, and where it is recorded.** Judging these runtimes at all. The revisit is a
source that speaks about the upstream build: `docs/deferred-decisions.md`, "Ecosystem
coverage against grype".

### D192 — a rating says whose score it shows

**Decision (2026-12-11, the owner's: correct the labels now, and leave the gate as it is).**
Three places where a report attributed a score to someone who did not write it are corrected.
No band, count or exit code changes. Schema 36, additive.

1. *A record's own labels are kept.* Ubuntu's OSV records say who wrote each severity entry:
   `NVD` or `CNA` on a vector it copied, `SELF` on its own priority. The field was dropped at
   ingestion, so every vector in a distribution's record was shown as that distribution's
   score: "UBUNTU critical (9.8)" for CVE-2026-31789, where the 9.8 is NVD's and Ubuntu's own
   word is low. It is stored now (`advisory.Severity.Source`, D13) and shown under the rating
   as the NVD scorers are: `ratings[].assessments[]` in JSON, a "scored by" line in
   `--explain` and SARIF. The label is the record's, as written; an entry the record does
   not label is said to be unlabelled (Ubuntu leaves some so: the 9.8 on its record for
   CVE-2025-9230 is CISA's and carries no label). The record's own word is "stated", with no
   number beside it.
2. *A score that stands for a word says so.* A vendor's severity word bands through a
   representative number (Critical 9.0, Important 7.0, Moderate 4.0, Low 0.1), and the report
   printed that number as the vendor's score: "REDHAT critical (9.0)" for a document whose
   only number is 6.8. `ratings[].vendorWord` carries the word when the word, and no vector,
   set the band, and `--explain` says the score stands for the band. This was already so for
   AlmaLinux, Oracle, Amazon and Azure Linux, and D189 extended it to Red Hat and SUSE.
3. *An NVD rating with no recorded scorer says so.* NVD distributes NIST's own score and
   other scorers' beside it (a CNA's, CISA's ADP). Since 2026-12-04 the scorer is stored
   (D27 revised), but a rating is rewritten only when NVD returns the CVE again: in the
   database of 2026-12-09, 406,453 of 417,767 NVD ratings had none, and a bare "NVD critical
   (9.8)" read as NIST's. For CVE-2025-9230 it is CISA's, NIST having scored nothing.
   `--explain` and SARIF now print "scorer not recorded" under such a rating. JSON is as it
   was: `assessments` absent already meant not attributed.

**Why only this.** Found by the comparison with Trivy and Grype of 2026-12-10: assay's band
is above both peers on 1,130 of 4,207 shared tuples, because a finding's band is the highest
across every source (D25) and both peers take the distribution's own word for its packages.
That is a decision, recorded and kept; what was wrong regardless of it was the attribution.
On the 1,130 the report named the real scorer for 53. Of 1,709 Ubuntu rows on the audited
images, 11 carry a vector that is not also NVD's.

**What it does not do.** It moves no band: the highest still gates, a copied vector still
counts in the record that copied it, and a Secondary score NVD distributes still counts as
NVD's rating. Whether the distribution's own word should bound the band for its packages is
recorded as an open question, with the measurement, in `docs/deferred-decisions.md`
("Severity: the highest across sources, against the vendor's own word").

**Found by the review of the branch, and fixed in it.** The label was part of what made two
severity entries the same, so two packages carrying one vector under two labels stopped being
rated alike and the record lost the rating they share: the one place the change was not
display only. Canonical's priority was printed as "scored by SELF ... low (0.1)", the very
number-for-a-word this decision removes elsewhere. SARIF showed a record's labels only when a
finding had a second rating. A rating in `notApplicable[]` carried neither field. Deriving
the word for each matched record outside the per-scan memo cost what the memo had saved on a
large Ubuntu scan. The compatibility page said `type` is absent where it is empty, and the
deferred entry's counts left seven tuples out and mixed two populations.

**Owed.** A reconciliation build (`NVD_SINCE_DAYS=120`, as D136's) would give most stored NVD
ratings their scorers; until one runs, the third correction is what a reader sees. It is an
operator's step on the publishing workflow and has not been run.

**Run 2026-12-14.** `db-backfill.yml` with `since_days=120`, `until_days=0` (run 49182383213;
the nightly workflow's own window is fixed at three days, so it is not the path). NVD returned
120,027 CVEs modified since 2026-08-16, 105,766 of them rated and 14,261 without a score; no
stored rating was withdrawn (`NVD: 0 stored rating(s) withdrawn`), so `db push` had no drop to
admit. The artifact (`sha256:4f6cea0ac9ab...`, NVD 419,925 ratings) was signed and verified
under `9b71ca8e11cf3bcf`. Scanned against it, `debian:12` names a scorer on 194 of its 247 NVD
ratings and `ubuntu:22.04` on 141 of 155; against a local database a few days older, 41 of 244
and 114 of 219. That older database differs by more than this build, so the pair shows the
direction and not the build's exact effect. What still names no scorer is a CVE NVD has not
modified in the 120 days, and it gains one when NVD next returns it.

**Not measured.** Which other OSV sources label their severity entries: the field is read
wherever it appears, and only Ubuntu's records were looked at. The database's growth from
the kept labels.

### D193 — an image scan reads the Maven packages inside Java archives, from the layer stream

**Decision (2026-12-11, the owner's: read them, and count an archive with no identity as not
evaluated).** An image scan reads every Java archive in the image (`.jar`, `.war`, `.ear` and
the seven other names one goes by) and catalogs the Maven packages its `pom.properties`
entries name, nested archives included, exactly as a scan of the archive itself does (D70).
An archive with no `pom.properties` is one component not evaluated. This closes D180's stage
2. Schema 37.

**Why.** Found by the comparison with Trivy and Grype of 2026-12-10: 211 tuples both peers
reported on `keycloak:24.0.2`, every one on a package inside a jar, where assay reported the
archive count and said Java was not read. A jar had been left unread for D112's reason: the
existing reader needs the file whole, and an image's jars charged to the scan's budget would
fail the scan, its OS verdict included, on an image with two gigabytes of them.

**How it is read without being held.** A zip is written front to back: each entry behind a
local header that says what it is, and the central directory, which is what a JVM reads,
after the last one. `jar.ReadStream` walks the local headers as the layer streams by, keeps
each `pom.properties`, reads each nested archive (held one at a time; a Spring Boot jar's
libraries are a few megabytes each) by the whole-file reader's own rules, and then holds what
it kept to the central directory: an entry the directory does not list is not in the archive
a JVM sees and contributes nothing, and a directory that lists an entry the walk did not meet
means the walk did not read the archive. What is kept of an archive is its coordinates, a
few kilobytes charged to the scan's budget; the archive is not charged. It costs no extra
pass.

**The directory is held to what was read, and the end record to the directory.** A JVM reads
an entry by the directory's name, method and sizes; the walk read it by the local header's.
So each directory record must name an entry at the place one began, once, with the name,
method, sizes and checksum the walk read there, and the end record (the zip64 one when there
is one) must state the start, length and count of the directory in front of it. Anything
else is an unread archive. The independent review built each case as a clean, wrong
inventory before this was held: an entry only the local header called a `pom.properties`
(a package no JVM sees), one only the directory did (a library missing), a local size that
stopped short of the `version=` line a JVM reads, and a record outside the directory the
end record describes. A kept entry whose content does not have the size and checksum it
states is counted, not read, as the whole-file reader counts it.

**What one archive may make the walk remember is bounded**: 1,048,576 entries and 65,536
`pom.properties` and nested archives; past either the archive is unread. A layer of bare
local headers compresses a thousandfold, and was gigabytes of heap before the bound.

**The archive's own packages carry its SHA-256**, as in a scan of the file, so a VEX
statement scoped to one build's bytes reaches them.

**An archive that cannot be read front to back is unread, never "no identity".** One that
does not begin with a zip entry (a launch script in front of an executable jar), a stored
entry whose size is written only after it, a directory naming an entry that is not where it
says, bytes after the end record, or a stream that ends early. Cut at any byte, an archive
yields no inventory. Such an archive is listed in `unread[]` with the reason, the Maven
record is `partial`, and `--fail-on-incomplete` exits 2. So is an archive that is a hardlink
entry, which is not read at that name.

**What counts.** A `pom.properties` with all three keys is a package, located as
`path/to/app.jar!BOOT-INF/lib/x.jar`. An archive with none, outer or nested, is one component
counted not evaluated (D36), as in a `dir:` scan: it is there, and nothing in it was compared
with an advisory. No identity is taken from a file name or a manifest (D70). An archive an OS
package installed is left to the OS inventory and counted in `osOwned` (D180 rule 2). A
file with an archive's name is read as one wherever it stands and whatever its mode; which
reader it is for is decided from its first bytes (revised 2026-12-14, below).

**Measured.** The stream reader and the whole-file reader give the same packages and counts
on all 1,052 jars of a local Maven repository and Gradle cache, and none was unreadable. On
`keycloak:24.0.2`: 381 archives, 228 Maven finding rows for 197 distinct (artifact, CVE)
pairs (6 critical, 93 high), the 197 of the peers' 211 that the groundwork predicted; 38
archives with no identity, counted not evaluated; one archive left to the OS inventory. The
scan took 46 seconds from a registry.

**What changes for a reader.** Java images gain findings, so `--fail-on <band>` can newly
exit 1. They also gain not-evaluated counts, so `--fail-on-incomplete` exits 2 on an image
with one archive that has no Maven identity, which is most Java images (38 of keycloak's
381). `=target` exits 2 as well: the archive is the target's. `inventoryScope` gains
`unidentified` on the Maven record. `archives` is, as before, every Java archive the image
holds: the ones read, the ones left to the OS inventory and the ones listed unread.
`unidentified` counts what the summary counts: archives and nested archives with no
`pom.properties`, a `pom.properties` that names no version or cannot be read, and a nested
archive past the depth or size limit.

**What is still missed, and is said.** The 14 keycloak tuples on archives with no
`pom.properties` (Bouncy Castle 1.77, micrometer-core, the PostgreSQL driver), and the same
class elsewhere: 80 of 408 tuples across three images. Both peers name such an archive from
its manifest and file name, and Trivy from a hash database; scored against Maven Central,
Trivy named 47 of 50 correctly and Grype 24. Naming them stays deferred: a wrong group is a
package nobody ships. An archive whose only `pom.properties` belong to libraries it bundles
(`keycloak.jar`) reads as identified while its own code is not.

**In the differential.** Grype's `java-archive` type is inventoried from here on; its tuples
on archives with no identity are a divergence to explain, not the unread gap D117 bounded.

**Revised 2026-12-14: a file's first bytes choose its reader, and a link is read by what it is
(Codex review, P1-2 and P1-3).** Two rules decided from a header what only the content says,
and each was a silent miss with exit 0 under `--fail-on high --fail-on-incomplete`.

- *An executable in a bin directory was the Go probe's.* The Go probe keeps nothing of a file
  that is no ELF, so a real archive at `/usr/local/bin/tool.jar` with mode 0755 was read by
  nobody and listed by nobody: Commons Text 1.9 was one critical finding at mode 0644 and
  none at 0755. The same held under a kilobyte and over the per-file limit. Now the first
  four bytes decide: an ELF with an execute bit is the Go reader's, in a bin directory (read
  whole, as its neighbours are) and outside one (read as a stream, where it had been listed
  unread as a broken archive); everything else is the Java reader's, which lists what it
  cannot read. An ELF with no execute bit under an archive's name is listed unread, since
  the Go probe looks at no file without one; so is one under a kilobyte, and so is an
  executable the Go reader takes and finds is no Go binary (an ELF launcher with the archive
  appended, say), which the first build of this change kept nothing of.
- *A hardlink under an npm root was the npm rules'.* Those read a hardlinked `package.json`
  and nothing else, so hardlinked Python metadata, a hardlinked archive and a hardlinked
  Plug'n'Play loader under `usr/lib/node_modules` (or a moved root's directory) were dropped:
  aiohttp's 17 findings became none. D187's review had moved its own three kinds out of that
  test; the test is now the other way round, one predicate naming what the root rules read
  (a symlink, or a hardlinked `package.json`), so a kind added later cannot fall in.

Two more from the same review, in the Python probe (R1, R2):

- *A free-threaded interpreter's directory was not a site directory.* Both path rules spelled
  the interpreter directory as `python3` or `python3.N`, and CPython's free-threaded build
  installs into `python3.13t` (PEP 703). aiohttp under `python3.13/site-packages` was 17
  findings and under `python3.13t/site-packages` none, PyPI state `none`, exit 0. The
  directory is one shared rule now, with the `t`; the runtime listing (D191) names
  `python3.13t` and the other ABI-flagged executables too. PyPy's `pypy3.N` tree is still
  not read: that is a scope D180 rule 3 does not have, and it is not added here.
- *One install was two packages when its metadata was linked.* A distribution with a
  dist-info and an egg-info in one site directory is one package. A hardlinked `METADATA`
  in a standard site directory was cataloged with the anywhere set, apart from that
  directory's regular files, so the pair became two packages with two sets of findings
  (requests 2.25.0: four findings, eight with a hardlink). It is sorted by the same name
  rule as a regular file now. The same distribution in another environment is still another
  package, linked or not (D180 rule 1, which means install location where it says path).

A hardlinked archive is still not read at that name: it is listed unread and the strict gate
fails, as D193 says, now under an npm root too. Not changed: a hardlink at a runtime's name
is not listed by D191's runtime record when the regular file has another name.

### D194 — `--list-all-pkgs`: the JSON report can list the packages the scan cataloged

**Decision (2026-12-11).** `assay scan --output json --list-all-pkgs` adds a top-level
`packages[]` to the report: every package the scan handed to the matcher, whether or not it
has a finding. Off by default. Schema 38, additive. The flag's name is Trivy's for the same
thing; it is open to change until the release that first carries it.

**Why.** Found by the comparison with Trivy and Grype of 2026-12-10. A report named a
package only when it had a finding or was skipped; everything else was a count. Explaining a
difference from another scanner (did assay not see the package, or see it and find
nothing?) needed a second tool. Explainability is the first goal (D10), and the inventory is
the half of the evidence the report did not carry.

**What is listed.** The inventory as the matcher received it: each package's name, version,
ecosystem, purl, source and locations, the same record a finding carries. A component that
could not be cataloged (no version, no purl, an archive with no identity) is not a package
and is not listed; `summary` counts it. A package the matcher could not compare is listed
and is also in `skipped[]`. So `summary.components` is the length of `packages` plus what
the catalogers skipped.

**Order.** Ecosystem, name, version, purl, then the rest of the record (source and
locations), so two entries tie only when they are the same record and no cataloger's
emission order shows through: the report stays deterministic (D120). With the flag and nothing cataloged the array is present and empty; without the
flag the key is absent.

**Only the JSON.** The table and SARIF have nowhere to put the list, so the flag with any
other output is refused (exit 2) rather than dropped without a word. With `--explain`, which
is its own renderer, it is refused by that name.

**Why opt-in.** About 0.4 to 0.5 KB a package (205 KB on a 504-package image), and for a
private image the list is the layout of its application files, in a document that may be
uploaded.

**Not built.** A CycloneDX or SPDX writer. That is a second output contract (spec version,
bom-ref, how a skipped component is stated) and would be a rendering of the same array.

### D195 — a system's architecture is read from CPU words, under its own ecosystem key

**Decision (2026-12-14).** The matcher's architecture gate (QA 2026-12-03 L4, D184) takes a
package's system architecture from two things only: the package's own architecture word,
when that word names a CPU, and otherwise the one CPU the other packages under the same
ecosystem key name. A word that names no CPU decides nothing, and a package under another
key decides nothing. Where neither says, every architecture's record applies, as before.
("Under the same ecosystem key" became "on the same system" the same day: see the revision
below.)

**Why.** Found by the Codex review of 2026-12-14 and reproduced. An SBOM holding a Wolfi
`zlib` 1.2.13-r0 reported ten findings (four critical) and exit 1. Adding one unrelated
component, Debian's `tzdata` with `arch=all`, left zlib with none: two of two components
evaluated, nothing skipped, exit 0 under `--fail-on high --fail-on-incomplete`. An npm
component with `arch=any` did the same. Two rules made it:

- *Every word but a short list was a CPU.* `decisiveArch` excluded `noarch`, the source
  words and 32-bit x86, and read anything else as the name of the system's CPU: `all`,
  `any`, or whatever a generator wrote.
- *One architecture for the whole inventory.* The first such word named the system for every
  package, whatever distribution or ecosystem it belonged to. A record scoped to `x86_64` or
  `aarch64` was then skipped for each package that did not state its own.

The skip is silent by design, since a record for another architecture is inapplicable and
not unevaluable. That is sound only while the architecture is known, and here it was
guessed.

**The rule.** `cpuArch` lists the words rpm, dpkg, apk and pacman write for one CPU family;
`amd64`, `arm64`, `ppc64el` and `loong64` are read as their other spelling. The 32-bit x86
words stay out of the list, because an x86_64 system installs them as multilib (the L4
rule, unchanged). `inventoryArches` keeps one architecture per ecosystem key, and none for
a key whose packages name two.

**Revised 2026-12-14, the same day: a system is not an ecosystem key (second Codex review).**
The first form kept one architecture per ecosystem key, and so made every Oracle Linux 9
package in a document one system. An SBOM with three operating-system components (Oracle 9
with a `noarch` kernel-doc; a second Oracle 9 with an aarch64 bash; Debian 12) lost the
first one's 105 findings, exit 0: before this decision the Debian amd64 had cancelled the
aarch64 by accident, so this was a regression of the decision itself. The system is now the
ecosystem key and the operating-system component that declares the package's system
(`pkgmeta.Package.System`, set by the CycloneDX reader: the declaration among a level's
siblings, or the one the level sits beneath, whichever is nearer. The packages beside a
declaration and the packages beneath it are one system; two declarations are two, of one
release included and wherever in the document they stand; a subject that is itself the
operating system is the document's system; a document with no declaration, an image and a
directory are one system). A package the reader folds from two systems (`SystemUnknown`)
names none and takes none: every architecture's record applies to it, which is what a
document that lists one package under two declarations gets. The branch review found the
first build of this revision naming a system by its place in the tree, which split one
declaration's packages in two and joined two declarations standing at the same index of two
lists; a system is named by the declaring component itself. The final verification found
one shape more: two declarations at ONE level, beside a noarch package and an aarch64 one,
were read as the first declaration's system, 0 findings, exit 0 (so on every release since
v0.20.0). Nothing says which sibling belongs to which declaration, so such a level's
packages are of no known system (`SystemUnknown`): 105 findings. Separate systems stated only
through `dependencies[]` are not read as such, which is not built. Where a noarch package's own system
states no CPU, every architecture's record applies, as it always did. Two nodes had been
wrong since v0.20.0 (the pair alone was 0 findings before and after the first form) and
are right now. A real Oracle Linux 9 image is one system and is unchanged: 186 of 186
evaluated, 130 findings, 6 on its 27 noarch packages. SPDX has no operating-system entity,
so an SPDX document is one system: two images merged into one SPDX file still share a CPU
under one key, which is stated here and not solved.

**Reach, measured on the published database (sha256:4f6cea0a..., 2026-12-14).** Three
families store an architecture scope, each on every entry: Chainguard (1,460,199 entries),
Wolfi (352,054) and Oracle Linux (113,527). No other family's findings can be affected. An
image scan was not affected through application packages: no application cataloger writes a
package architecture. The inputs that were affected are SBOMs in which an Oracle,
Chainguard or Wolfi package states no CPU of its own (`noarch`, or a purl with no `arch`)
beside any component, of another key or its own, carrying a word the old rule took for a
CPU and its records do not name: an Oracle Linux 9 `kernel-doc` went from 105 findings to
none beside the same `tzdata`, and a Wolfi `zlib` lost its ten beside a Wolfi `busybox`
written with `arch=all`. A package whose own word is such a word lost its findings alone.

**Released versions.** The gate shipped in v0.20.0, so v0.20.0 to v0.21.2 have this defect
for Oracle Linux with any database, and for Chainguard and Wolfi with a database published
since 2026-12-11, when D184's scopes first reached the artifact. A binary older than
v0.20.0 has no gate and applies every architecture's record. Until the fixed release, such
an SBOM is scanned one distribution at a time, or the image is scanned in place of its SBOM.

**Gives up, stated.** A package whose word is a CPU this list does not hold is treated as
unstated and keeps every architecture's record: at worst a finding the vendor states for
another architecture. An image whose OS packages name no CPU at all (every one `noarch`)
keeps both architectures' records, although the scan knows the platform it pulled (D119);
using the platform as the fallback was not built. A key naming two CPUs, as a merged SBOM
of two images does, keeps both. A package the scan does not judge (a contradictory purl,
conflicting OS evidence) names no system, and a purl stating `arch` twice states none.

**Tests.** `TestMatch_D195_AnotherSystemsArchitectureDecidesNothing` drives `Match` over
twenty inventories, `TestMatch_D195_AnotherReleaseIsAnotherSystem` holds the key against
the distribution's family, and `TestDecisiveArch` holds the word list. Seventeen mutations
at first: fifteen caught, and the two survivors were rules this change had added without a
need, which were removed.

**What the branch review changed.** The first build let a package the scan refuses to judge
still name its key's system: a purl stating `arch` twice put its first value there, and a
neighbour lost half its findings, a different half on the other order. The tests could not
tell the ecosystem key from the package format or from the distribution's family, since
every other-system row differed in all three. The text said an older binary does not avoid
the defect, which is true only from v0.20.0, and described the affected inputs as mixed
ones only.

**Revised 2026-12-15 (Codex review of 3d4d7321): an rpm's source epoch is resolved inside its
own system.** The system this decision names now also scopes the epoch pass D153 runs over an
SBOM's rpms (`rpmdb.ResolveSourceVersions`), which had been keyed by the ecosystem key alone. Two
Rocky 8 systems in one SBOM share `Rocky Linux:8`, and an openssl of epoch 2 on one lent its
epoch to the other's openssl-libs, or took the other's, by which was listed first: on the
published database 36 findings and exit 1 in one order, 1 finding and exit 0 in the other, where
the two systems scanned alone read 24 and 0. Every step of the pass (the source's own listing
from the same SOURCERPM, the epoch most of its siblings carry, a package of the source's name)
now looks only inside the package's scope, the ecosystem key and `pkgmeta.Package.System`; the
packages of no known system (`SystemUnknown`) are one scope, since nothing separates them. Both
orders read 24, exit 1. Where one scope lists the main package of one SOURCERPM, or (the third
step) one name, at two epochs, no listing is preferred by order: the package that would borrow
the epoch is not evaluated, with both epochs in its reason, and a main package uses its own
epoch. Epochs are compared as the numbers they are: no epoch, `0` and `00` are one epoch, `1`
and `01` another. The first build compared the text, and the branch review found a zlib listed
as `0:1.2.11` beside one listed with no epoch read as two epochs, its subpackage not evaluated
and a finding the main package reported lost. What stays: an image's rpmdb is one system, and 8
real rpm images scan identically; an epoch that is no number is compared as written. A scan
whose SBOM states one source's epoch two ways can newly exit 2 under `--fail-on-incomplete`.
Tests: `TestRun_AnotherSystemsEpochDoesNotReachThisSystemsSource`,
`TestRun_ASourceEpochStatedTwoWaysIsNotChosenByOrder`, `TestRun_OneEpochSpelledTwoWaysIsOneEpoch`
and `TestResolveSourceVersions_ScopedToTheSystem`.

**Revised 2026-12-15 (Codex review of 3d4d7321): listings of one name and version under two
systems are two installs.** The CycloneDX reader folds a package a document lists twice into one
(`mergeDeduped`), and it folded a subject listing into a top-level listing of the same name and
version even where the top-level one was declared under another system. The listing that stated
an architecture then gave it to both, and the other system's records for every other CPU were
dropped: a Wolfi zlib read 5 findings with the application as the document's subject and 15 with
it at the top level, where the two systems alone read 10 and 5. A listing whose name and version
the top level lists only under another declared system (`ofAnotherSystemOnly`) is now kept as a
package of its own; a top-level listing under no declaration, or under the same one, may still be
the same install and folds as before. Both shapes read 15. One image listed twice, in the shapes
syft and trivy write, is still one package. Not built, as above: separate systems stated only
through `dependencies[]`. Test: `TestParse_ListingsOfTwoSystemsAreNotFolded`.

### D196 — the report names each Java archive it could not identify, and why

**Decision (2026-12-14, the user's, on the Codex review).** An archive with no Maven identity
stays not evaluated, `--fail-on-incomplete` and `=target` stay exit 2 on it, and no identity
is guessed from a file name (D193, D70, D11 stand). What changes is that the report says
which ones: a top-level `unidentifiedArchives[]`, one record per unit the scan counted and
could not name. JSON schema 39, additive.

**Why.** `keycloak:24.0.2` has 38 such units among 381 archives. The report gave the number
three times and no path: `skipped[]` and `unread[]` were empty, and `--list-all-pkgs` lists
packages, which these are not. A pipeline that fails on the strict gate could not tell its
owner what to fix or waive.

**A record.** `path` is the archive, as the scan names files: in the image, relative to the
scanned directory, or the jar it was given. `entry` is the unit inside it when that is not
the archive itself, nesting levels joined by `!` (`BOOT-INF/lib/x.jar`, or the
`pom.properties` at fault). `reason` is one of six words. `layerDigest` is the image layer,
absent outside an image scan.

| `reason` | What it means | What a user can do |
|---|---|---|
| `no-pom-properties` | The archive has no `META-INF/maven/**/pom.properties`. | Scan an SBOM the build produced (CycloneDX or SPDX), which names it. assay reads no `pom.xml` and no Gradle lockfile. |
| `pom-properties-incomplete` | One lacks `groupId`, `artifactId` or `version`. | Fix the build that wrote it. |
| `pom-properties-invalid` | One is not a properties file a JVM loads. | The same. |
| `pom-properties-unreadable` | One could not be read: its size or checksum is not what the archive states, or it is over a limit. | Rebuild or replace the archive. |
| `nested-archive-unreadable` | A nested archive could not be read or is not a whole zip. | The same. |
| `nested-archive-too-deep` | A nested archive below the three levels that are read. | Scan the inner archive on its own. |

**What it is not.** Not `unread[]`: that is a file the scan could not read, and each entry
there is one more thing not evaluated. These were read, and are already counted, in
`summary.notEvaluated` and in the Maven record's `unidentified`; the list adds no count and
moves no exit code. Not `skipped[]`: that holds cataloged packages the matcher could not
compare. An archive an OS package owns is in none of the three, as before.

**Every kind of target.** An image, a directory and a single jar report theirs the same way.
The jar reader records the unit and the reason at each of the ten places it had counted
(`Unidentified`, `ParseNamed`, `StreamResult.Unidentified`), and both readers name the same
units for every shape the agreement test holds.

**Renderers.** The JSON lists every one, sorted by path, entry and reason, and carries the
key empty when there is none. The table prints a heading and up to ten, with the count of
the rest; the SARIF `assay/not-evaluated` result carries the same lines. `--explain` is
unchanged: it warns that the scan is incomplete, as it did.

**Measured.** `keycloak:24.0.2`: 38 records, all `no-pom-properties`, each a top-level
archive; a Spring Boot image: 32, all nested in one outer archive. A few kilobytes of JSON.

**Not built.** A SARIF result per archive with its own location; naming an archive from its
manifest, file name or hash (D193's open item).

**Tests.** `TestRun_D196_UnidentifiedArchivesAreNamed` (image: four reasons, layer, counts
and exit codes unchanged with and without `--list-all-pkgs` and both strict gates, table and
SARIF), `TestRun_D196_ADirectoryAndAJarNameTheirsToo`, `TestUnidentified_EachCountedSkipIsNamed`
and the reader-agreement helper. 23 mutations, all caught.

**Revised 2026-12-14, the same day: one read per archive (second Codex review).** The three
reads were a regression of D196's own build. A directory scan took an archive's packages and
counts from `jar.Parse`, filled the names of its unidentified units by a second read
(`jar.ParseNamed`) whose error was dropped, and hashed the file for
`target.manifests[].sha256` in a third (D120's). Every lockfile had the second half of the
same shape, parsed by its cataloger's read and hashed by another, and a jar target hashed the
file in a read of its own before parsing it. With a 24 MiB jar replaced during the scan, 6 of
28 timed runs reported a list and a count from different files: three with one
`unidentifiedArchives` record, `notEvaluated` 0 and exit 0 under `--fail-on-incomplete`,
three with `notEvaluated` 1, an empty list and exit 2.

**The rule.** A manifest is opened once, and everything recorded of it comes from that open
file: packages, counts, the unidentified list and the hash.

- A lockfile is read whole through the hash and parsed from those bytes; each cataloger gains
  a `ParseBytes`, and its `Parse` reads the file and calls it. The buffer is sized once from
  the open file's `Stat`, as `os.ReadFile` sizes its own (`readWhole`); the stated size is an
  estimate, and a file that grows past it is still read and hashed whole. The first cut read
  with `io.ReadAll` over a `TeeReader`, which grows by append and peaked about 1.5x higher than
  `os.ReadFile` on a 286 MiB `requirements.txt` (the second review). A pnpm lockfile is decoded
  as it streams through the hash, and whatever the decoder left unread is drained into it.
- A Java archive is parsed at offsets and hashed on the same handle (`jar.ReadOpen`, one
  `Archive`). Its size and modification time are taken before the parse and after the hash,
  and the bytes hashed must equal the size; the hash reads at most one byte past it. Any
  difference is `jar.ChangedError`, "changed while it was being read": the archive is listed
  in `unread[]` as failed and contributes nothing, exit 2. A failure to take the hash is an
  error, where it had left the digest empty.
- An archive whose unidentified list is not its count (`Archive.Consistent`) is unread the
  same way in a directory, and exit 2 for a jar target.
- A jar target's `target.sha256` is the read's own hash. A refused jar's sidecar still
  carries the file's hash, except after `ChangedError`, when it carries none: any hash would
  name one of two files.

With the same script after the change, 0 of 28 runs were inconsistent: each run replaced
mid-scan ended exit 2, either on "changed while it was being read" or on a zip error when the
replacement was already in place, and each run that finished first agreed with itself.

**What stays.** Static scans: 89 targets (application layouts, keycloak, a Spring Boot image,
two built directories and three single jars) gave JSON reports identical apart from the tool
version, `manifests[].sha256` included. The per-file limit, the parse budget, and no limit on
lockfiles, which were unbounded and still are. No JSON field changed, so no schema bump. The
image path is untouched: `jar.ReadStream` already hashed the stream it parsed.

**Not built.** A rewrite that keeps the size and restores the modification time is not seen;
no ordinary write does that. A Go-binary target still hashes the file in a read separate from
its parse.

**Tests.** `TestParse_AJarIsOpenedOnceAndEverythingRecordedIsOfThatRead`,
`TestParse_AJarThatChangesWhileReadIsAFailedUnread`,
`TestParse_AnArchiveWhoseListIsNotItsCountIsAFailedUnread`,
`TestParse_EveryLockfileIsHashedFromTheBytesItsParserRead` (all 14 lockfile fixtures, served
bytes the disk does not hold), `TestParse_ALockfileWhoseReadFailsIsAFailedUnread`,
`TestParse_APnpmLockStoppedEarlyIsStillHashedWhole`, the `TestReadOpen_*` table and
`TestArchiveConsistent`, `TestRun_D196_AJarTargetsHashIsTheParsedReadsOwn` and
`TestRun_D196_AJarTargetThatChangedOrDisagreesIsExit2`. 21 mutations, all caught. The
buffer sizing is held by `TestParse_ALockfilesParserIsHandedABufferSizedFromStat`,
`TestParse_ALockfileLargerThanItsStatIsReadAndHashedWhole` (a `Stat` that understates) and
`TestReadWhole_SizesItsBufferFromStat`; 5 more mutations, the deleted call among them, all caught.

**Revised (2026-12-23), a pom.properties that holds an expression.** A `pom.properties` whose
`version` is `${revision}`, or whose `groupId` or `artifactId` holds a `${`, comes from a
build that never resolved its own coordinates. It was cataloged under that text: log4j-core
with `version=${revision}` gave 3 of the 8 findings version 2.14.0 has, Log4Shell not among
them, and was counted evaluated. Such an entry now names no package. It is counted not
evaluated and listed in `unidentifiedArchives[]` under the existing reason
`pom-properties-incomplete`, in directory, jar and image scans alike. A lone `$`, or braces
without one, is still a value.

### D197 — a version is advised only if the matcher's own range test clears it

**Decision (2026-12-14, on the Codex review, R4; R5 and R6 with it).** The fix a finding
advises (`AdvisedFix`, D185) is held against every entry of every record that shares an
identifier with the finding, by the same range test that judged the installed version. The
lowest version those records state that no entry holds is the advice. When none clears, the
finding says so (`FixUnverified`, JSON `fixUnverified`), and no version is named in place
of the displayed record's fix. JSON schema 40, additive.

**Why.** D185 compared the records' fix strings. A record with a later window, a list of
versions, or one that did not hold the installed version at all was never asked. With the
published database, `github.com/fleetdm/fleet/v4` v4.75.0 and CVE-2026-23517 showed
`4.78.3-0.20260112221730-5c030e32a3a9`, the GHSA record's fix, with no advised fix. Scanned
at that version the CVE was still reported, through the Go record's window `[4.78.0, 4.78.3)`.
At v4.75.2 the Go record did not hold the installed version, so it was in no finding and
said nothing. Synthetic records showed the advised fix itself wrong for a re-introduced
window and for a list of versions.

**The rule.** Every entry the matcher judges for a package without an error is kept for the
package, the ones that did not hold the installed version included, with the comparer and
the per-version transforms it was judged with (`fixCheck`). For a finding, the candidates
are its displayed fix and every `fixed` bound of the entries that share an identifier with
it, above the installed version, lowest first. The first that no entry holds is the answer:
nothing added when that is the displayed fix, `AdvisedFix` when it is another. A finding
whose displayed record names no fix keeps none (D185, unchanged).

**The invariant, and the test of it.** Scanned again at the version a finding says to
upgrade to, the vulnerability is not reported, or the finding said the fix was unverified.
`TestMatch_D197_TheAdvisedVersionIsHeldAgainstEveryRecord` scans each of thirteen shapes
twice, in both store orders, and holds exactly that.

**Unverified.** A record with no stated end, one affected through the candidate
(`last_affected`), or a list of versions naming it, leaves no version that clears. Before,
the row showed the displayed record's fix as if it ended the finding. Now the JSON carries
`fixUnverified: true`, `--explain` says no version is known to clear the finding, SARIF
says the record names the fix and another record, or another range of the same one, still
reports that version, and the table prints one line with the count. The fix column, `ratings[].fixed`, `unfixable` and every
gate are unchanged.

**Measured.** fleet v4.75.0 and v4.75.2 now advise 4.78.3, and at 4.78.3 the CVE is gone.
On six images with the published database (debian 12.5, ubuntu jammy, ubi9-minimal,
traefik 2.11, verdaccio 5.30, bci-base 15.6; 2,411 findings), nine findings are unverified,
all SUSE's "released and still affected" shape (D163), which is what that shape means.

**R6: a notice's rows merge whatever their order.** Two rows of one USN for one package
under one key kept the first row's CVE list and dropped the second's, so the identifiers,
the rating joined on them and the band turned on the order the rows were stored in. The
merge is now the union of the lists, scoped only if every row is. All 6,633 USNs of the
published database were checked (the review checked five LTS keys, 4,896): none has two
such rows, so no published result changes.

**R5: SARIF does not call an undetermined finding affected.** The message read
"`<id>` affects `<pkg>` ... The distribution has not determined whether the package is
affected." It now reads "`<id>` is recorded for `<pkg>` ...", and so does the rule's
description when the record has no summary. Level, `fixState` and fingerprints are
unchanged (D188).

**What the branch review changed.** The first build undid C8: a Go record's entries are held
as one union, which still covers the installed release line's own fix, so cometbft 0.38.16
was advised 1.0.1 again; the line's fix is now taken as clear by the check that holds the
union (`fixCheck.lineFix`). It asked only the entry of a record that matched first: entries
kept apart by architecture after it were never held against the advice, so an Oracle
package with no `arch` was shown the aarch64 fix and still reported at it; every applicable
entry of the record is a check now, and the advice is the version both are cleared at. It
sorted a package's checks under each finding by asking every pair, and a Debian kernel's
10,580 findings took six times as long for the same answer; one pass now. The table, SARIF
and CHANGELOG said "another record" where the nine measured cases are another range of the
same record. And nothing held that the check uses the entry and the version as they were
judged: a source version, a RHEL minor's own fixes, a skipped record.

**Revised 2026-12-14, the same day: the release line's fix is said to be unverified (second
Codex review).** The branch review's repair of C8 took the installed line's own fix as clear,
so cometbft 0.38.16 showed 0.38.17 with nothing beside it, and a scan at 0.38.17 still
reported CVE-2025-24371 through the Go record's other entry. The reviewer's re-check of
114,719 unmarked advices over 5,492 package names in eight ecosystems found two that were
reported again, both this one. C8's advice stands (no other release line's fix is put over
the installed line's), and the finding now carries `fixUnverified`, as any other fix the
records still hold does. fleet's 4.78.3 is unchanged.

**Not built.** Among entries of one record kept apart by architecture, the first that holds
the installed version still sets the displayed row when the package's architecture is
unknown; the advice beside it is now the version every such entry is cleared at.
`--explain` still does not state a no-fix or
won't-fix state or an end-of-life status, and a SARIF result waived by VEX still says
"affects"; both are older than this review and are listed in its report.

**Tests.** The matcher tests above, `TestMatch_D197_AnotherVulnerabilityOfThePackageIsNotAsked`,
`TestMatch_ANoticesRowsAreMergedWhateverTheirOrder`, `TestRenderers_D197_SayAFixIsNotVerified`
and the extended `TestSARIF_FixStateReachesTheDocument`. Fifteen mutations on the matcher:
ten caught at first; three survivors were rows the test lacked and were added; one was a
rule that changed nothing and was removed; one is a guard a later check repeats, said so in
the code.

### D198 — a package is not judged under a distribution that uses another package format

**Decision (2026-12-14, the user's, on the second Codex review, N-INF-1).** D83 let an SBOM's
operating-system declaration, and failing one the purl's own `distro` qualifier, name the
release a distro package is judged under. That stands only where the release is one whose
advisories are written for the purl's package format. Where it is not, the package is keyed
to neither side and reported not evaluated with the reason (D168's path): counted once in
`notEvaluated` and `targetIncomplete`, exit 2 under `--fail-on-incomplete` and `=target`.
No JSON schema change: the package is in `skipped[]` with `cause` `target`.

**Why.** A Debian 11 `libc6` taken from a real Syft SBOM reports 20 findings (two critical,
six high), exit 1. Under an Alpine operating-system component it was keyed `Alpine:v3.19`,
compared with the apk comparer against Alpine's records, found in none of them and counted
evaluated: no finding, nothing not evaluated, exit 0 under both strict gates. The same with
no operating-system component and `distro=alpine-3.19` on the purl, and the same in SPDX.
The other way round, an Alpine busybox under a Debian declaration went from 6 findings to
78, Debian's records for another package of that name. v0.21.2 does the same.

**It is not only a hand-made input.** Syft 1.50.0, given a Debian 11 image with an apk
database added in an upper layer, wrote `pkg:apk/debian/busybox@1.36.1-r20?arch=x86_64&distro=debian-11.11`
for each of the fifteen apk packages, beside a Debian operating-system component. assay
keyed all fifteen `Debian:11`: 391 findings on that document, 216 once the fifteen are not
evaluated.

**The rule.** `pkgmeta.ResolveDistroPURL` resolves the key as before (the document's
operating system, else the purl's qualifier, else an rpm's `repository_id`) and then holds
it to the purl's type (`heldToItsFormat`). The format a key's advisories are written for is
read from the comparer the key is given (`version.For`: apk, deb, rpm, pacman), so the test
cannot disagree with how the key's ranges are evaluated. A mismatch empties the key and
returns the reason, which names the package, its format, where the release came from, the
release, and the format that release uses. CycloneDX sets `OSConflict` from it before its
other unkeyed cases; SPDX sets it on the package it builds.

**What follows from using `OSConflict`.** The matcher skips the package before any lookup
with cause `target`. It names no system's CPU (D195). The CycloneDX reader's duplicate key
includes the conflict, so it is not folded into a correctly keyed listing of the same name
and version; the SPDX reader folds a refused purl with a purl of the same package that names
no release, and the package stays refused whichever came first. A VEX statement cannot waive it, since it is no finding. Every other package of
the document is judged as before: a mixed document keeps its npm findings and exits 2,
which outranks 1 (D11); without a strict gate it exits on its findings.

**Not a conflict.** A release of the same format from another vendor still decides the key
(D83): an Oracle purl under a RHEL declaration is `Red Hat:9`. Red Hat's `repository_id`
names a RHEL major for an rpm and nothing else. A distro purl with no release named is
unkeyed and reported as before. Application packages (npm, PyPI, Maven and the rest) never
pass through this. D202 (2026-12-16) changed this for Oracle: an Oracle purl under a RHEL
declaration is now not evaluated, and a Rocky or AlmaLinux purl is the standing example.

**What it cannot see.** The purl is the only statement of the package's format. Trivy
0.74.0, given the same mixed image, wrote all 111 packages as deb (and all as apk for the
opposite mix): the original format is gone from that document, and nothing here restores
it. A system that installs a second package manager is described truthfully by a mixed
SBOM; this decision says assay does not judge the second manager's packages by the first's
advisories, not that they are safe.

**Left for a decision: the same format, another vendor.** A Wolfi `zlib` reports 5 findings
alone and none under an Alpine operating-system component, keyed `Alpine:v3.19`, exit 0.
D83 chose the document's declaration over one package's qualifier, and its test holds an
`ol-9.8` purl under RHEL. Rebuild families (RHEL, Rocky, AlmaLinux, Oracle) and derivative
ones (Debian, Ubuntu; SLE, Leap) make "another vendor's name on the purl" an ordinary thing,
so a namespace mismatch alone is not a contradiction. Options, none taken here: (a) leave
D83 as it is; (b) report not evaluated when the purl's own `distro` qualifier resolves to a
key of another family and the two families are not in one stated lineage group; (c) key
such a package by its own qualifier. (b) needs the lineage groups written down and measured
against real SBOMs first. Decided 2026-12-16 as (b), with the relation measured: see D202.

**Tests.** `TestRun_D198_APackageIsNotJudgedUnderAnotherFormatsDistribution` drives the scan
over four formats by four kinds of distribution, stated by an operating-system component
and by the qualifier, in CycloneDX and SPDX, under both strict gates and none;
`TestRun_D198_WhatIsNotAConflict` holds the three cases above. Nine mutations, all caught.
One existing fixture placed a deb under Azure Linux to test operating-system ids; it now
uses the format its distribution uses.

**Revised 2026-12-15 (Codex review of 3d4d7321): the purl shown with a refusal is the purl that
was refused.** When the SPDX reader folds a purl refused for its format with another purl of the
same package (above), the refusal was kept in either order and the purl was whichever came
first: with the bare purl written first, the report named that one beside a reason about the
other. `mergePURLEvidence` now carries the refused purl and its type with the refusal, so the
listing reads the same in either order, and the same when the other purl is of another type (an
rpm purl beside the refused deb, a row the branch review added). The package stays refused as
before; no count or exit code moves. Test: `TestParse_D198_ARefusedPurlStaysRefusedWhenFolded`,
now in four orders.

### D199 — a provider's document is held to the release its URL was configured for

**Decision (2026-12-14, on the second Codex review, N-DB-3, N-DB-4 and N-DB-5).** Photon,
Amazon Linux and Azure Linux key a document by the release configured for the URL it came
from. A document one of whose records names another release now fails `db build`, with the
file named, as the per-file zero guards do. A record that names no release is counted on the
provider's summary line, not refused. No JSON field changes.

**Why.** Nothing compared the configured release with what the document says it is. Photon
5's rows served at `cve_data_photon4.0.json` stored `PHOTON-CVE-2024-0002` under
`Photon OS:4` with the fix `8.5.0-1.ph5`. AL2023's updateinfo behind the AL2 mirror list
stored `ALAS2023-2026-0001` under `Amazon Linux:2`. The Azure Linux 3 OVAL at the
CBL-Mariner 2.0 URL stored `AZURELINUX-2-97575` under `Azure Linux:2` with the fix
`0:1.8.11-1.azl3`. Each built at exit 0. These were reproduced with fake servers through the
providers' `Fetch`, because `db build` takes no URL override; no real occurrence was seen.

**Each document states its release on every record** (measured on the live feeds on
2026-12-14, one download per file):

- Photon: every tagged Fixed `res_ver` ends in its file's `.phN`. That is 301,876 rows
  (5,605 / 70,976 / 225,295 for 3.0 / 4.0 / 5.0), none naming another major. Four rows carry
  no tag: `gstreamer-plugins-base` and `-devel` 1.22.7-2 for CVE-2024-4453, in both the 4.0
  and 5.0 files. All 32,101 Not Affected rows have `res_ver` "NA".
- Amazon Linux: every ALAS id names its repository's release in its namespace, 7,618 of
  7,618 updates across 63 repositories (AL2 core, 59 extras topics with an updateinfo, 13 of
  them empty, and AL2023 core, NVIDIA and kernel-livepatch). The digits after "ALAS" are read
  whole, because ALAS2 is a prefix of ALAS2023; a bare "ALAS-" is Amazon Linux 1.
- Azure Linux: every `<evr>` ends in its file's dist tag, 11,302 of 11,302 `.azl3` and 5,535
  of 5,535 `.cm2`. The number is compared, not the prefix: the rename moved the prefix, not
  the release.

**The rule.** Photon's `checkDistTags` holds every Fixed row with a usable `res_ver` to its
trailing `.ph([0-9]+)` against the major of the file's version, before the rows are
processed. Amazon's `checkReleaseNamespaces` holds every update id of one updateinfo to the
configured release before any update is converted; an extras error also names the topic's
mirror list. Azure Linux's `parseOVAL` holds every `rpminfo_state` `<evr>` to its trailing
`.(cm|azl)([0-9]+)`, after the zero-definitions guard, and the error now names the file's
URL. The document is refused rather than the stray records dropped: a file that is partly
another release's is not one whose remaining records can be trusted to be complete. The
counters are new: `UntaggedFixed` (Photon, 4 live), `UnnamespacedIDs` (Amazon, 0 live) and
`UntaggedEVR` (Azure Linux, 0 live), each printed even at zero.

**What stays.** Only the trailing tag is read. A tag inside a version is part of the
version: Azure's kata-containers builds carry `0:3.2.0.azl4-1.azl3` and
`0:3.2.0.azl2-1.cm2`, and one Azure Linux 3 build carries `0:2023.05.07-1.cm2.azl3`.
Amazon's `.amzn` tag is not used, because 353 of AL2023 NVIDIA's 575 package releases carry
none. Photon's Not Affected rows are not read, because they are never stored. An empty
Amazon id is still left to the no-id skip. The per-file zero guards are unchanged.

**Measured.** Through the new code, a fetch of the live upstream refused nothing, and the
counts equal the published database's `db status`: Photon 20,417 records (`Photon OS:3`
3,494, `:4` 9,026, `:5` 15,074), Amazon Linux 7,618 (`Amazon Linux:2` 4,242, `:2023`
3,376), Azure Linux 16,502 (`Azure Linux:2` 5,268, `:3` 11,234). The scan path is untouched:
83 targets scanned with the db37d0c3 binary and with this one against the published database
gave byte-identical stdout and stderr and the same exit codes.

**Not built.** A check on Azure Linux's platform or generator names, which carry no release
number. Not covered: a document of the right release served stale or partial, which is the
push guards' concern, not this rule's.

**Tests.** `TestFetch_AMajorsFileThatNamesAnotherMajorIsRefused` (Photon),
`TestFetch_AnUpdateinfoThatNamesAnotherReleaseIsRefused` (Amazon Linux, four subtests: AL2023
at AL2 core, AL2 at AL2023, AL1 at AL2, AL2023 at an AL2 extras topic) and
`TestFetch_AnOVALFileThatNamesAnotherReleaseIsRefused` (Azure Linux, three subtests) were red
on the code before the fix. `TestFetch_RealDistTagShapesAreAccepted` (Photon and Azure
Linux), `TestFetch_RealALASNamespacesAreAccepted` and
`TestFetch_AnIDWithNoALASNamespaceIsCounted` hold the real shapes, with `TestDistTagMajor`,
`TestALASRelease` and `TestDistTagRelease` for the readers. Existing fixtures that were the
defect's shape now state their own release: a Photon 5.0 file's BDSA row read `.ph4`, and
four Azure Linux documents served at both URLs read `.azl3`. Twenty-three mutations, all
caught; two survived the first round (Photon's Not Affected rows read, Amazon's empty id not
skipped) and were closed by rows added to the tests.

**Revised 2026-12-15 (Codex review of 3d4d7321): white space around a field does not hide the
release it names.** The checks above read each field as written. A Photon `res_ver` of
`8.0.2-1.ph3 ` ends in no `.phN`, and an ALAS id ` ALAS2023-2026-2126` starts with no namespace,
so a row or an update of another release was counted untagged or unnamespaced and stored under
the URL's release: the Photon version as one the rpm comparer refuses ("embedded whitespace"),
the Amazon id with its padding as its own. Each field the release check and the conversion read
is now trimmed once, before both: Photon's `cve_id`, `pkg`, `res_ver` and `status`
(`trimRows`), and Amazon's update id (`trimIDs`), as Azure Linux's `<evr>` already was. A padded
tag of another release is refused; a padded value of the file's own release is stored as the
unpadded one is. No real row carries any: in the live copies of 2026-12-14 none of Photon's
333,981 rows has surrounding white space in those four fields, none of Amazon's 7,618 update
ids, and none of Azure Linux's 16,641 advisory ids or 16,837
`<evr>` values. What is stored from today's feeds is unchanged. Not built: Amazon's package
attributes (name, epoch, version, release) are still read as written; none of the 142,669
carries white space today. Tests:
`TestFetch_WhiteSpaceAroundAFieldDoesNotHideAnotherMajorsTag` (Photon),
`TestFetch_WhiteSpaceAroundAnIDDoesNotHideAnotherReleasesNamespace` (Amazon Linux) and
`TestFetch_WhiteSpaceAroundAnEVRDoesNotHideAnotherReleasesTag` (Azure Linux, which holds the
trim it already had).

### D200 — a manifest no tool writes is not read as an empty one, and an entry that names nothing is counted

**Decision (2026-12-14, on the second Codex review, N-META-1, -2, -4, -5 and -6).** A record
entry or a lockfile that parses and is not what its tool writes is no longer read as fewer
packages than it names, or as none. An entry that names no package is one package not
evaluated. A directory lockfile that holds none of its format's package containers is unread
(`Failed`) with the reason. An installed OS package record with no version is counted once as
not evaluated, kept out of the matcher and named on stderr. No JSON field changed; the schema
stays at 40.

**Why.** Every one of these shapes scanned with nothing not evaluated. A deps.json library
whose type was not package or runtimepack hit a `continue` with no count (`nugetdeps.go`), and
a Composer element with no `name` did the same (`composerlock.go`): both scanned exit 0. As a
`package-lock.json`, `{}`, `null` or `{"lockfileVersion":3}`; as a `packages.lock.json` or a
`Pipfile.lock`, `{}`; and an empty `Cargo.lock`, `uv.lock` or `Gemfile.lock` were each an
empty manifest, exit 0. An apk record with no version stood in the inventory as evaluated with
27 incomplete checks, one per advisory naming it (dpkg: 16), and a pacman record with no
version that no advisory names was exit 0 and silent. The other way round, `poetry.lock` with
`package = []`, which Poetry writes, was refused. Of 147 crafted cases scanned with the
db37d0c3 binary and with this one, 38 changed.

**The rule, for entries.** A deps.json library is first held to the compile-only rule: one the
target lists with no runtime, runtimeTargets or native asset is uncounted, whatever its type.
Of the rest, project, reference, referenceassembly and msbuildproject are passed over as
before, and package and runtimepack are read. Any other type (missing, empty, null or unknown)
and a null entry is one counted skip (`Components` and `SkippedNoVersion`), when the target
deploys the library, and for every entry when there is no usable runtime target. The type set
is the SDK's: `DependencyContextBuilder.cs` writes project, reference, referenceassembly and
runtimepack itself and copies package and project from the assets file; msbuildproject is
the project.json-era name, absent from the current SDK. NuGet's other library types
(externalProject, assembly, winmd, unresolved) are not written to deps.json and are counted
if they appear. A Composer `packages` element that is not an object naming a package is one
counted skip, in `installed.json` and in `composer.lock`.

**The rule, for directory lockfiles.** Each format is held to what its tool writes for a
project with no dependency, and that shape still reads as empty:

| File | Unread when | Still read as empty |
|---|---|---|
| `package-lock.json`, `npm-shrinkwrap.json` | not an object, or no non-null `packages` and no non-null `dependencies` | `packages: {}`; `lockfileVersion: 1` with no dependencies; a shrinkwrap with no `lockfileVersion` |
| `packages.lock.json` | no `dependencies` object; a version 3 document, with its own reason | `{"version":1,"dependencies":{"net8.0":{}}}` |
| `Pipfile.lock` | neither `default` nor `develop` is an object | pipenv's lock of an empty Pipfile |
| `Cargo.lock` | no `[[package]]`, no top-level `version` and no `[root]` table | `version` alone; a pre-2017 `[root]` table alone, or with `[metadata]` |
| `uv.lock` | no `[[package]]` and no top-level `version` | `version` alone |
| `Gemfile.lock` | no GEM, GIT, PATH or PLUGIN SOURCE section | `GEM` with an empty `specs:` |

The evidence for the right-hand column: npm 11.16.0 writes `packages` with a `""` root;
NuGet.Client's `PackagesLockFileFormat.cs` always writes `dependencies` for versions 1 and 2
and its reader refuses a file without it; pipenv's `project.py` writes every category,
default and develop included; Cargo lists the root crate as a `[[package]]`, and before 2017
wrote it as a `[root]` table with no top-level `version`, so a crate of that era with no
dependency locks to `[root]` alone (refused as not a Cargo.lock until the review of this
branch; main had read it as empty); uv 0.9.26 writes
`version`, `revision` and `requires-python` and no package for a workspace root with no
member; bundler's `LockfileGenerator#add_sources` always includes the default rubygems
source. `tomlblock.TopLevel` reads the assignments above the first table header. Poetry's
`locker.py` writes `package` unconditionally, so `package = []` with `[metadata]` reads as
empty (exit 2 to 0) and metadata alone, or `package = [1]`, is refused.

**The rule, for OS records.** In `catalogFromImage`, after the database is chosen and the
no-database test, a record with no version (apk, dpkg, pacman, any rpm backend) is dropped
from the target and counted once in `skippedRecords`, which feeds `SkippedNoVersion`. The
probes are still handed every record, so a bare record keeps owning its files. The filter
builds a new slice, because rpm ownership indexes the package slice it would otherwise
overwrite. dpkg's config-files and not-installed stanzas are still dropped by `Status` and not
counted. `catalogImage` names the dropped records on stderr in one line, in database order:
`N installed package record(s) state no version and were not evaluated: <names>`, at most ten
names and then `, and K more`, each name through `report.Text` because it is the image's own
text. The JSON report does not name them (no field for it; the schema stays at 40), so stdout
is unchanged. Before the line, the count said that something was passed over and nothing said
what.

**One read per manifest.** Every check above runs in the cataloger's `ParseBytes`, on the
bytes `dirscan` read once (D196 revised); `Parse` is `os.ReadFile` followed by `ParseBytes`.

**Measured.** deps.json with no type, an odd type, a null entry or an empty type: exit 0 to 2,
one not evaluated, components 1 to 2. Each Composer entry naming nothing: exit 0 to 2, one not
evaluated; a valid entry beside a null one, exit 1 to 2. Each refused lockfile shape: exit 2,
one `unread[]` entry. apk with no version: one not evaluated, `targetIncomplete` 27 to 1; dpkg
16 to 1; pacman with a name no advisory names, exit 0 to 2. The twins (a valid deps.json, an
empty real one, a reference, a runtimepack, a valid or empty Composer file, each tool's empty
lockfile) are unchanged. 82 OCI layouts from earlier review sets scanned with both binaries
show no difference.

**What stays.** A `Cargo.lock` of the version marker alone (whether Cargo writes one for a
workspace with no member is not established, and Cargo was not at hand), a `uv.lock` header
with no package (uv writes it), a pnpm lockfile with `lockfileVersion` and nothing else or a
null `packages` (older pnpm may write them; no `lockfileVersion` and an empty file were already
refused), an empty `go.mod`, and npm's `lockfileVersion: 1` with no dependencies, which is kept
readable from memory of npm 5 and 6: npm's documentation did not confirm it and no npm 6 was
run. A Composer element that is not an object, such as a string, is still a parse error and the
file is unread.

**Not built.** NuGet's version 3 `packages.lock.json`, which NuGet.Client's development line
writes with each target at the top level: on db37d0c3 such a file with a real package scanned
clean, exit 0, and it is now refused with its own reason rather than read. That held only for a
version 3 file with no `dependencies` object: one that also carried `dependencies` was still read
by the version 1 and 2 rules until the revision of 2026-12-15 below.

**Tests.** `TestRun_ADeployedLibraryOfNoKnownTypeIsCounted`,
`TestRun_AComposerEntryNamingNoPackageIsCounted` (image and directory),
`TestRun_ALockfileNoToolWritesIsNotRead` (with the `[root]` rows and a `[metadata]`-alone
row that is still refused), `TestRun_AnOSRecordWithNoVersionIsOneSkip`,
`TestRun_AnOSRecordWithNoVersionIsNamedOnStderr` and
`TestRun_AnOSRecordWithNoVersionStillOwnsItsFiles` in `internal/scancmd`, each red on the
db37d0c3 implementation except the rows that hold a twin, and unit tests in gemlock, nugetlock,
pipfilelock and tomlblock. `gemlock`'s `TestParse_EmptyFileIsNotAnError` asserted the defect and
is now `TestParse_EmptyFileIsNotAGemfileLock`. Thirty-seven mutations over eleven areas are all
caught; four survived the first round (nugetlock's version 3 reason, a `Pipfile.lock` with `develop` alone,
`TopLevel` reading past the first table, the probes handed only versioned records) and got the
test that holds them. Six more, after the review of this branch, are caught too: the `[root]`
check disabled, and the stderr line's call, its names, its escaping, its cap of ten and its
remainder each removed.

**Revised 2026-12-15 (Codex review of 3d4d7321): a line TOML cannot hold is unread, and an empty
`poetry.lock` needs the `[metadata]` Poetry writes.** The rule above read `package = []` followed
by `invalid input` as an empty `poetry.lock`, exit 0: every TOML reader here passed over a
table-level line it did not read. `tomlblock.Lines` now refuses a line that is neither a table
header nor `key = value`: no `=` outside a quoted key, an empty or malformed bare key part, or no
value. That closes the same hole in `Cargo.lock` and `uv.lock`. A `poetry.lock` with no
`[[package]]` must also carry a `[metadata]` table holding `lock-version`. Poetry writes the
package array first and `[metadata]` (lock-version, python-versions, content-hash) after it
(`Locker._compute_lock_data`), and refuses a lock with no metadata or no lock-version in it
(`Locker._get_lock_data`, `poetry/packages/locker.py`, read 2026-12-15), so `package = []` alone
is a lock cut off after its first line. The empty array is compared with tabs removed as well as
spaces: one written with a tab inside the brackets had been refused and now reads as empty, exit
2 to 0. Measured: `package = []` alone, with no lock-version, or followed by a stray line, exit 0
to 2 with one `unread[]` entry; a `Cargo.lock` or `uv.lock` with a stray line, 0 to 2; a
`poetry.lock` whose stray line follows a real package, 0 with four findings to 2. Six real
lockfiles (the `poetry.lock` of httpie and of Poetry, the `uv.lock` of pydantic and of uv, the
`Cargo.lock` of ripgrep and of ruff) read the same packages, findings and exit codes. What stays:
a malformed value after a well-formed key (`x = not toml`) is not refused, since telling it
apart is a TOML value parser `tomlblock` does not try to be; no reader takes a field from such a
line, each reading only quoted scalars. Tests: `TestLines_ALineThatIsNoAssignmentIsRefused` and
`TestRun_ATOMLLockfileWithALineTOMLCannotHoldIsNotRead`.

**Revised 2026-12-15 (Codex review of 3d4d7321): a blank or padded name or version is judged by
its format.** A Composer, npm or NuGet name of spaces, or padded with them, was cataloged and
matched nothing: 0 findings, exit 0, where the clean twin is exit 1. None of the three tools
trims a name and none of the three ecosystems allows white space in one (Composer's vendor/name
of `[a-z0-9_.-]`, validate-npm-package-name, NuGet's `PackageIdValidator`), so such a name is
counted not evaluated, as a missing name already was; `packages.lock.json` counts one such id
once however many frameworks list it. Composer (`VersionParser::normalize`) and node-semver trim
a version, so a padded version in those two is read as the trimmed one, purl included: an npm
`lodash` at ` 4.17.20 ` went from ten incomplete checks, exit 2, to four findings, exit 1. A
version of blanks alone is no version in every reader: the OS-record skip above (apk `V:`
followed by spaces, exit 0 to 2), and `SkippedNoVersion` in Composer, npm installed and lock,
NuGet lock and deps.json, Cargo and uv, poetry, Pipfile.lock names, gem lock and gemspec, yarn
v1 and berry, pnpm, go.mod, Bitnami legacy components, CycloneDX and SPDX. A blank Composer or npm
version that had been fifteen or ten incomplete checks is one package not evaluated. What stays:
in the other formats a padded name or version is kept as written, and how each one's lookup and
comparer take it was not measured (`docs/deferred-decisions.md`). Tests:
`TestRun_ABlankOrPaddedNameOrVersionIsJudgedByItsFormat`,
`TestRun_AnOSRecordWithABlankVersionIsOneSkip`, `TestRun_ABlankNameOrVersionIsNoneInEveryReader`,
`TestRun_ABlankNameOrVersionIsNoneInImagesAndSBOMs`, `TestRun_ABlankBitnamiOrSPDXVersionIsNone`
and `TestRun_AStandalonePackageJSONIsJudgedByNpmsRules`.

**Revised 2026-12-15 (Codex review of 3d4d7321): an unplaced deps.json target, a null category or
framework and a version 3 lock are not read as empty.** deps.json: with `runtimeTarget` missing,
or naming a target the document does not hold, a library some target deploys and `libraries`
does not list was passed over, exit 0. No target is guessed now: every target's deployed keys are
held against `libraries`, each key counted once not evaluated; a placed runtime target is held
alone, as before. Pipfile.lock: a category that is explicitly `null` is not an empty one, and the
file is unread; beside an object in the other category it had been read as empty, and
`pipfilelock`'s `TestParse_EitherCategoryMakesALock`, whose `{"default":null,"develop":{}}` row
asserted the defect, now expects the refusal. packages.lock.json: the version is held whether or
not the document also carries `dependencies`, so a version 3 lock is unread with its own reason,
as the table above states; one with `dependencies` and a real package had been read by the
version 1 and 2 rules, one finding and exit 1, now exit 2. A framework that is `null`
(`{"net8.0":null}`) is unread, not empty. Measured: each of these shapes went from exit 0 (1 for
the version 3 lock with a package) to 2; a missing `default` beside an object `develop`, an empty
or compile-only target, a null target and a target the document places or whose library
`libraries` lists are unchanged. Of 104 earlier targets (OCI layouts and the crafted directories
of the previous review) scanned with both binaries, the 12 that changed are crafted shapes named
in these three paragraphs. Each of the three revisions can turn a scan that was exit 0 into
exit 2 under `--fail-on-incomplete`; the two shapes that move the other way are a padded Composer
or npm version, now read, and the empty `poetry.lock` with a tab in its array. Tests:
`TestRun_ADeployedLibraryNoTargetPlacesIsCounted` and
`TestRun_ANullCategoryOrAVersion3LockIsNotRead`.

**Revised (2026-12-23), a Gemfile.lock with a merge conflict.** A conflict marker is an
unindented line, which this reader, like Bundler's, takes for the start of a section. The
specs after it were neither cataloged nor counted: a conflicted lockfile of 62 findings
scanned as 0, exit 0 under every gate. Bundler refuses such a file. Its `lockfile_parser.rb`
raises when the file holds `<<<<<<<`, `=======`, `>>>>>>>` or `|||||||` anywhere (read at
bundler-v1.17.3, bundler-v2.2.33, v4.0.0, v4.1.0 and the default branch), and the scan now
does the same: the file is unread, with the first marker's line named. Nothing else that
Bundler reads is refused. A first form of this rule refused every unindented line outside a
list of the sections Bundler writes. The list was short by the three Bundler 4.1 added
(`OVERRIDES`, `CONTENT ADDRESSES`, `RUBY ABIS`), and the next section Bundler adds would have
made every lockfile it writes unread, so the rule was cut back to Bundler's own before it
merged. Seventeen real lockfiles of 2.5 KB to 155 KB (rails, gitlabhq, discourse, mastodon
and thirteen more) hold no marker, and a file without one is read by the code that read it
before.

### D201 — the renderers state what the JSON states

**Decision (2026-12-14, on the Codex review of db37d0c3, R4 to R6, and the review of 78af9b56,
N-OUT-1, -2, -3 and -5).** `--explain`, the table and SARIF now say what the JSON report already
carries: a finding's fix state, the target's end-of-life line, each file a package was read
from, and that a suppressed result is suppressed. `unidentifiedArchives[]` gains `entryPath`, one
element per nesting level, because `entry` joins the levels with a character an entry's name may
hold. JSON schema 41, additive. Two documents are corrected. Four of the seven defects are older
than the review; R4 and R5 are not.

**Why.** Each renderer had dropped a state the JSON told apart.

- `--explain` printed no fix state. A finding Red Hat marks will-not-fix, one with no fix
  published yet, one no source records a fix for and an undetermined one all read "fixed -" and
  "with no fixed version recorded", while JSON `fixState`, the table's FIXED IN cell and SARIF
  told them apart. On the rhel9 SBOM, REDHAT-CVE-2021-45078 (wont-fix) and REDHAT-CVE-2025-11082
  (not-fixed) both exited 1 and neither said which.
- `--explain` with `--fail-on-eol` exited 1 on an end-of-life target and named no reason on
  either stream. On a Debian 11 SBOM it exited 1 with the gate and 0 without, and stderr held
  only the `scanned` line.
- Two installs of one package with one advisory printed as two identical `--explain` blocks and
  two identical table rows (commons-text 1.9 in `a!b/app.jar` and in `plain/app.jar`), with
  nothing to say which file to fix.
- A SARIF result suppressed by a VEX `not_affected` statement or an ignore rule read "<id>
  affects <pkg> ... Fixed in X." beside a justification saying the package is not affected.
- `unidentifiedArchives[].entry` joins nesting levels with `!`, which a zip entry's name may
  itself contain. An entry named `a.jar!b.jar` and a `b.jar` inside a nested `a.jar` both read
  `a.jar!b.jar`: in the entry-bang layout two of the four records were identical.
- The README's `--list-all-pkgs` example was a bare command. Copied over the CI command above
  it, it turned exit 1 and exit 2 into 0 (two archived images, in both languages).
- The comparison and operating-envelope pages and two workflow comments said 26 targets, 18 of
  them with trivy (or 25). `.github/scanner-diff-targets.json` holds 30, 22 with trivy.

**The rule.**

1. A finding with no fix carries `fix: <fixState>: <sentence>` on `--explain`: the JSON's word
   and SARIF's sentence. A fixed finding gains no line.
2. The end-of-life line the table prints (D87) goes to stderr as `note: EOL: ...` whenever the
   table would print it, gate or not (`report.ExplainEOLNote`). stdout stays the explanation
   alone.
3. `--explain` prints one `location:` line per file, with the install path, the owner and the
   layer where JSON's `locations[]` holds them. An SBOM component whose document names no file
   carries the placeholder path `sbom` (`pkgmeta.SBOMLocation`, the path the JSON writes) and
   gets no line, because no one can open it. The table keeps its columns and prints no locations
   (D162), and says beneath it how many rows repeat another exactly: findings that differ only
   in what the table does not print, such as location or architecture, which `--explain` and
   `--output json` tell apart. A count suffix in a cell was not taken: it widens the PACKAGE or ADVISORY column, and
   collapsing the rows would make the table's row count differ from `summary.findings`.
   `--explain` prints an `arch:` line after the package line when the package states an
   architecture (`pkgmeta.Package.Arch`: the package database's, or an SBOM purl's `arch`
   qualifier). The first wording of the note, "the same package and advisory at more than one
   location", was false for one deb an SBOM lists at `arch=amd64` and `arch=i386`: no location
   tells those two apart, and their `--explain` blocks were identical (review of this entry,
   2026-12-14).
4. A suppressed SARIF result's message names the advisory, the package (with the D8/D95 join)
   and the target, keeps D171's waived clause, and says it "is suppressed by <vex|ignore-file>
   and not counted toward the verdict: <reason>". It names no fix. ruleId, level, locations,
   partialFingerprints and `suppressions[]` are byte-identical, diffed on the reviewer's npm
   SBOM: the two suppressed results' `message.text` are the only difference.
5. The jar reader carries the nesting levels down its recursion as a list instead of recovering
   them from the location string, and the report writes them as `entryPath`, present exactly
   when `entry` is. The list orders by the levels after the entry string, so two such units no
   longer sort by the order the archive stored them.
6. The README's `--list-all-pkgs` example is the page's CI command with the flag added, so its
   gates stay. The comparison and operating-envelope pages and the workflow comments give 30
   targets, 22 with trivy; dated counts elsewhere are left as history.

**Measured.** On the reviewer's inputs each defect reproduced with the db37d0c3 binary and is
gone with this one, with unchanged exit codes. 82 OCI layouts from earlier review sets scanned
to JSON, the table and SARIF with both binaries: exit codes unchanged (36 at 0, 24 at 1, 22 at
2), and the only difference is `schemaVersion` 40 to 41. None of those layouts holds a nested
unidentified entry or a repeated row.

**What stays.** `entry` as it was. Package locations (`locations[].path`,
`archive.jar!nested.jar`) are unchanged. The table's columns, and the table and SARIF
unidentified lines, which still print the joined `entry`. SARIF's summary notification.

**Not built.** A structured nesting form for package locations (built in the revision of
2026-12-15 below). The same ambiguity remains
there: a Maven package in an entry named `a.jar!b.jar` and one in `b.jar` inside `a.jar` carry
one location string, which the matcher's location key and SARIF's location read (no waiver
names a location path; "VEX path scoping", written here at first, reads none), so the two
installs may be treated as one. A fix needs the levels on
`pkgmeta.Location`, through the stream reader's JSON hand-off, the matcher's key, the JSON
report and SARIF: a second schema change. Also not built: a suppressed count in SARIF's summary
notification, which the table's summary line carries; and the D108 cross-mapped and D110 frozen
clauses in a suppressed result's message.

**Tests.** `TestRun_UnidentifiedEntryPathTellsNestingFromAName` (image, directory and jar
targets), `TestRun_ExplainStatesTheFixState`, `TestRun_ExplainSaysTheTargetIsEndOfLife`,
`TestRun_TwoInstallsOfOnePackageAreToldApart`, `TestRun_SARIFSuppressedResultSaysItIsWaived`,
`TestRun_ExplainPrintsNoLocationForTheSBOMPlaceholder` and
`TestRun_ExplainTellsTwoArchitecturesApart` (zlib1g at `arch=amd64` and `arch=i386` in one
CycloneDX SBOM) in `internal/scancmd`, each red on the code before it, and unit tests in `jar`
and `report`. Twenty-three mutations: twenty-two caught,
and one true equivalent (`below` appending in place: the walk is depth-first and `skip` copies
the levels it records), said so in the code. Only the `schemaVersion` pins changed among
existing expectations, 40 to 41, and the golden file, and the expected wording of the repeated-row
note.

**Revised 2026-12-15 (Codex review of 3d4d7321): a package location names its nesting levels
(`locations[].entryPath`, JSON schema 42, additive).** The package-location case under "Not
built" above is built. A Maven package in an entry named `a.jar!b.jar` and one in `b.jar` inside
a nested `a.jar` had one location string: two byte-identical findings, one SARIF fingerprint and
identical `--explain` lines. The jar reader now puts the levels it already carries on
`pkgmeta.Location.EntryPath`, one element per level, each the entry's name as the archive at
that level spells it; it is nil for the archive's own package and for every location that is not
a nested archive, and `path` keeps its joined spelling. The JSON report writes the levels as
`locations[].entryPath` on `findings[]`, `suppressed[]` and `packages[]`. The matcher's location
key appends them, each level quoted (`Location.EntrySpelling`: `"a.jar"!"b.jar"` against
`"a.jar!b.jar"`), only for a location that has them, so every other key is the string it was.
SARIF gives a nested package's result a `logicalLocations` entry, the innermost level as `name`
and every level quoted as `fullyQualifiedName`, and rehashes a fingerprint only where two results
shared a rule and a fingerprint and differ in their levels: every other fingerprint, nested or
not, is unchanged. `--explain` adds `(nested entries ...)` to a nested package's `location:`
line. Two installs at one path are ordered by their levels, so the order no longer depends on
the order the archive stored them. Measured on jar, directory and OCI inputs: the colliding pair
went from one distinct finding and one fingerprint to two of each, exit codes unchanged, and a
control of two different nestings kept its two fingerprints. 82 OCI layouts from earlier review
sets scanned to JSON, the table and SARIF with both binaries hold no nested package location:
no fingerprint, exit code, stderr or table line changed, and `schemaVersion` 41 to 42 is the only
difference. No waiver reads a location: VEX reaches a nested package by its purl, as before.
What stays: the table prints no locations (D162), and its repeated-row note still counts such a
pair. Tests: `TestRun_NestedPackageLocationsTellNestingFromAName`,
`TestRun_SARIFTellsNestedInstallsApart`, `TestRun_ExplainTellsNestedInstallsApart` and
`TestRun_VEXReachesNestedPackagesByPurlAsBefore` in `internal/scancmd`, with
`TestLocationKey_DistinguishesNestingLevels`, `TestLocation_EntrySpelling`,
`TestPackages_LocationCarriesItsLevels` and
`TestSARIF_ALevellessResultKeepsItsFingerprintBesideANestedOne`.

### D202 — a package whose own qualifier names another distribution is not judged under the declared one

**Decision (2026-12-16, the owner's, after measurement and a comparison with Grype and Trivy).**
D198 left one case open: a CycloneDX distro package of the declared release's own format whose
`distro` qualifier names another distribution. Option (b) of that entry is taken. Where a
package sits under an operating-system declaration and its own `distro` qualifier resolves to a
covered key of another distribution, and that pair is not in the compatibility relation below,
the package is keyed to neither side and reported not evaluated with a reason naming both
(`OSConflict`, D168's path, as D198): counted once in `notEvaluated` and `targetIncomplete`,
cause `target`, exit 2 under `--fail-on-incomplete` and `=target`. No JSON schema change: the
package is in `skipped[]`. D83's rule that the declaration outranks one package's qualifier
now holds only inside one family or a listed pair.

**Why.** A Wolfi `zlib` reports 5 findings alone. Under an Alpine 3.19 operating-system
component it was keyed `Alpine:v3.19`, found in no record of Alpine's and counted evaluated: 0
findings, exit 0 under `--fail-on high --fail-on-incomplete` (second Codex review,
2026-12-14). An Ubuntu 22.04 `openssl` under a Debian 12 declaration was judged by Debian's
records: 79 Debian findings where Ubuntu's own key gives 84, exit 1, every one of them about
another distribution's build.

**The relation, and what each entry rests on.** Measured 2026-12-15 against the published
database built 2026-12-14 (`ghcr.io/kun9497/assay-db:v9`, `sha256:4f6cea0a...`): 150 of one
key's real builds (79 for BellSoft Hardened Containers, all it has), each package at the lowest
fixed version its own key records so that later advisories still apply, scanned once keyed by
their own qualifier and once under the other declaration. "Lost" is a (package, CVE) finding
the own key reports and the declaration's does not; a "silent" package had findings under its
own key and none under the declaration, so it was counted evaluated and clean. An entry is in
the relation when at most 7 of the 150 went silent and at most 10% of the findings were lost,
about what another release of one family already loses under D83 (Alpine 3.20 builds under
3.19: 8 silent, 8.6% lost), and when the real installed set of a public base image also stays
inside the same bar (measured 2026-12-16, below).

| Declaration ← package's qualifier | Silent | Lost | Gained | In the relation |
|---|---|---|---|---|
| Red Hat 9 ← Oracle Linux 9 (D83) | 6 | 230 of 3,218 (7.1%) | 11,563 | no: passed here, lost 10.5% on a real set (2026-12-16) |
| Red Hat 9 ← Rocky Linux 9 (D71) | 0 | 14 of 2,247 (0.6%) | 42,944 | yes |
| Red Hat 9 ← AlmaLinux 9 (D72) | 1 | 78 of 4,442 (1.8%) | 35,047 | yes |
| Chainguard ← Wolfi (D88) | 0 | 0 of 3,354 | 26 | yes |
| Alpaquita ← BellSoft Hardened Containers (D95) | 0 of 79 | 0 of 2,021 | 5 | yes |
| SLES 15 SP6 ← openSUSE Leap 15.6 (D108) | 7 | 49 of 848 (5.8%) | 0 | yes |
| openSUSE Leap 15.6 ← SLES 15 SP6 (D108) | 0 | 3 of 11,695 | 46 | yes |
| CleanStart ← Alpine 3.19 | 2 | 74 of 707 (10.5%) | 672 | no, the nearest left out |
| Oracle Linux 9 ← Red Hat 9 | 67 | 16,723 of 18,204 (91.9%) | 91 | no |
| Wolfi ← Chainguard | 87 | 3,494 of 4,805 (72.7%) | 0 | no |
| Alpine 3.19 ← Wolfi | 98 | 3,354 of 3,354 (100%) | 14 | no |
| Debian 12 ← Ubuntu 22.04 | 22 | 2,772 of 3,525 (78.6%) | 858 | no |
| Red Hat 9 ← Amazon Linux 2023 | 53 | 5,369 of 6,115 (87.8%) | 494 | no |

Most of what Red Hat's key gains over a rebuild's are Red Hat's no-fix statements (42,489 of
42,944 for Rocky, 33,233 of 35,047 for AlmaLinux, and 9,214 of 11,563 for Oracle, which is not
in the relation): Rocky's and AlmaLinux's own archives record fixes only. The relation is
directional because the reverse of every entry but SLES and Leap measured far outside the bar.
D50's recorded hazard, AlmaLinux's `.alma` suffix and `module_el` spelling against Red Hat's
versions, did not show at this size; it is the entry to measure again first. CleanStart ←
Alpine misses the bar by half a point and gains 672 fixed-state findings on 707; it stays out
until someone measures it on real CleanStart images. Every pair and its counts are in the code
beside `vendorCompatible`.

**Measured again on real installed sets (2026-12-16).** 17 public base images were scanned
anonymously, and each image's real OS package list was declared again under the other
distribution, with the binary of main before D202. Same definitions as above:

| Declaration ← real installed set | Packages | Lost | Share | Silent |
|---|---|---|---|---|
| Red Hat 9 ← Oracle Linux 9 | 186 | 43 of 409 | 10.5% | 0 |
| Red Hat 9 ← Rocky Linux 9 | 146 | 0 of 116 | 0% | 0 |
| Red Hat 9 ← AlmaLinux 9 | 158 | 0 of 135 | 0% | 0 |
| Chainguard ← Wolfi (three images) | 20, 31, 2 | 0 of 7, 0 of 16, 0 of 0 | 0% | 0 |
| Alpaquita ← BellSoft Hardened Containers (two images) | 9, 39 | 0 of 0, 0 of 10 | 0% | 0 |
| SLES 15 SP6 ← openSUSE Leap 15.6 | 135 | 1 of 450 | 0.2% | 1 |
| openSUSE Leap 15.6 ← SLES 15 SP6 | 138 | 6 of 578 | 1.0% | 2 |

Oracle Linux, D83's own case, passed the first measure and fails this one, and the owner took
it out of the relation (2026-12-16); six entries remain. The loss is structural, not a
sample's accident: all 43 are fixed-state findings on builds Oracle modified, the `.0.1`
releases (`krb5-libs` 1.21.1-10.0.1.el9_8 with 19, `vim-minimal` with 9, `python3` with 4).
Red Hat's fix for `krb5` is spelled 1.21.1-10.el9_9.2, and rpm sorts `10.0.1` above `10.el9`,
so the vulnerable Oracle build reads as past Red Hat's fix. The crafted table above
reproduces exactly on the current main, so the two measures differ in their sets, not in the
code. Caveats: the freshly built Rocky, AlmaLinux and Chainguard images have only 1 to 22
packages with findings, so their zeros are weak support; no public image declares itself
Chainguard, so that row is Wolfi's set under a Chainguard declaration; the Oracle set is an
August 2026 layout. Rocky ↔ AlmaLinux and Rocky or AlmaLinux under an Oracle declaration
would pass on the real sets (0 of 116 and 0 of 135 lost between Rocky and AlmaLinux; 6 of 116
and 6 of 135 lost under Oracle) but failed or were not measured on the crafted ones, and stay
out. The rule itself behaved as intended on the real sets: pairs in the
relation gave reports identical to the pre-D202 binary's, every package of a pair outside it
was not evaluated with a reason naming both and exit 2, and the image scans were unchanged
apart from `provenance.tool`.

**The rule.** `pkgmeta.ResolveDistroPURL` resolves the key as before (D83), holds it to the
purl's format (`heldToItsFormat`, D198), and only when that passes holds it to the qualifier's
distribution (`heldToItsVendor`). The qualifier is read through `CanonicalDistroQualifier` and
`EcosystemForDistroQualifier`, the same functions that key a package with no declaration, so a
codename names its release here as everywhere (`distro=jammy` is Ubuntu 22.04). Two keys are
one family when they share the part before the first colon (`Red Hat:9` and `Red Hat:8`;
CBL-Mariner and Azure Linux are already one key family). The CycloneDX reader sets
`OSConflict` from `VendorConflict` when there is no format conflict; the reason names the
package, the qualifier's key and spelling, the declared key, and that the declared family's
advisories are not known to describe the qualifier's family's builds.

**When it does not fire.** Each of these keeps D83's key, the declaration's:

- no `distro` qualifier;
- a qualifier with no release (`distro=wolfi`), which keys nothing;
- a distribution this build does not key (`distro=centos-9`) or a release it builds no key from
  (`distro=alpine-edge`);
- another release of the same family (`distro=alpine-3.20.3` under Alpine 3.19);
- Trivy's bare-version qualifier (`distro=3.19.9`), which names no distribution;
- the namespace alone (`pkg:deb/ubuntu/...?distro=debian-12` under Debian 12): the namespace
  is not stable across producers (syft 0.84.1 writes `rhel`, 1.51.0 `redhat`) and is never read;
- a declaration whose release builds no key (`alpine` `edge`): there is no key to contradict,
  and the package is D168's uncovered release (cause `coverage`) as before;
- SPDX, and a CycloneDX document with no operating-system component: there is no declaration,
  and the qualifier is the only statement and keys the package (D83, D84).

**How Grype and Trivy treat the same documents.** The same three shapes, each beside its own
declaration as a control, through Grype (the build on this machine) and Trivy 0.74.0 with
`--fail-on high` and the equivalent Trivy flags (`peers/matrix/summary.json` of the 2026-12-15
review):

| Document | assay before | assay now | Grype | Trivy |
|---|---|---|---|---|
| Wolfi `zlib` under Alpine 3.19 | `Alpine:v3.19`, 0 findings, exit 0 | not evaluated, exit 2 | 10 matches under `wolfi:distro:wolfi:rolling`, as alone | 0 packages in the alpine result, exit 0 |
| Ubuntu 22.04 `openssl` under Debian 12 | `Debian:12`, 79 findings, exit 1 | not evaluated, exit 2 | 84 matches under `ubuntu:distro:ubuntu:22.04`, as alone | 0 packages in the debian result, exit 0 |
| Rocky 9 `openssl-libs` under RHEL 9.3 | `Red Hat:9`, 90 findings, exit 1 | unchanged | 90 matches under `redhat:distro:redhat:9` | no result, exit 0 |

Grype judges such a package by its own qualifier, which is option (c). Trivy reads none of
these packages and exits 0, the silent outcome D198 and this entry exist to prevent. assay
refuses the pair and says why. (c) was not taken because a package's qualifier and the
document's declaration contradicting each other is itself the finding: which one is wrong is
not something the scanner can know, and keying by the qualifier would let one mislabelled
package choose another distribution's records for itself.

**Measured impact.** Main's binary and this one over 377 documents: the 127 distinct real-tool
(Syft and Trivy) SBOMs of earlier review sets, the reviewer sets, the OS audit, the inference
sweep and the 13 comparison documents above, `--output json --list-all-pkgs --fail-on high
--fail-on-incomplete`. The full JSON except `provenance.tool`, or the exit code, changed on five
documents, all hand-made: three copies of the Wolfi-under-Alpine shape exit 2 where they exited
0, and two of the Ubuntu-under-Debian shape lose their 79 Debian findings and exit 2 where they
exited 1. Beside `skipped[]` and the summary, those five reports lose the declared key's
`coverage[]` row, the refused package's `packages[].ecosystem` is empty, and the Wolfi copies
lose Alpine's `assessmentScope` note (D179), since nothing is judged under Alpine any more. No
real-tool SBOM changed, and `schemaVersion` is the same.

**What it costs.** The relation has to be maintained: a new distribution assay keys is a
conflict with every other until an entry says otherwise, and an entry that holds today can stop
holding when a vendor changes its feed. A pair a user considers compatible and that is not
listed now fails a strict gate where it was judged; the remedy is to measure the pair and add
it, or to declare the package's own distribution.

**Not built, not measured.** The relation was first measured on synthetic installed sets
(each package at its own lowest recorded fix); the real installed sets above, one to three
images per pair, are the second measure, not a survey. The real-tool corpus
held no Syft or Trivy SBOM of a Wolfi, Rocky or SUSE image, so how often a real document
carries a qualifier that disagrees with its declaration on those families is not known. No
option or flag lifts the refusal.

**Tests.** `TestRun_D202_AQualifierNamingAnotherDistribution` drives `Run` over 23 shapes (the
conflicts, every relation entry, a codename, and the first six cases above where the rule does
not fire), each with the declaration before the package and after it, under both strict gates
and none; `TestRun_D202_NoDeclarationKeysByTheQualifier` (CycloneDX and SPDX) and
`TestRun_D202_AnUnkeyedDeclarationIsNotContradicted` hold the last two. One existing
expectation changed: `TestRun_VEXDebianCodenamePURLs` placed an `ubuntu-22.04` purl under
Debian 12.15 and asserted that a Debian point statement did not apply; that row now asserts the
package is not evaluated, exit 2, with no finding kept or suppressed. Two more changed on
2026-12-16, for the measured reason above: D83's
`TestParse_OSComponentWinsOverDisagreeingQualifier` now holds a Rocky purl under RHEL keyed
`Red Hat:9` and an Oracle purl under RHEL as a conflict, and the "another vendor of the same
format" row of `TestRun_D198_WhatIsNotAConflict` uses a Rocky purl; the Oracle row of the
first test now expects the conflict. Thirteen mutations, all caught: deleting the CycloneDX
reader's use of `VendorConflict` or the resolver's call to `heldToItsVendor` turns
`TestRun_D202_AQualifierNamingAnotherDistribution` and the VEX row red; deleting any one of the
six relation entries (run again on 2026-12-16 after Oracle left, with a seventh mutation
that puts Oracle back, also caught) turns the first
red; so does making the relation symmetric, dropping the same-family exemption, dropping the
unkeyed-declaration guard, or treating an unread qualifier as a conflict. The `!hasDocDistro`
half of the first guard is an equivalent, and the code says so.

## 6. Benchmarking notes

Design elements taken from existing tools, and what was left behind.

**From trivy**

- Database as an OCI artifact (`ghcr.io`) — registry distribution gets mirroring, auth, and
  air-gapped operation for free. *Deferred; see deferred-decisions.*
- bbolt for the local store — same access pattern, same conclusion. *Adopted (D4).*
- Splitting optional data into its own artifact (`trivy-java-db`) — maps onto KISA data.
  *Deferred.*
- Committing collected upstream data to git (`vuln-list`) for an audit trail. *Deferred.*
- **Not taken:** breadth into config, secret, IaC, and Kubernetes scanning.

**From grype**

- Indirect matching through source packages. *Adopted (D8) — this one prevents false
  negatives, so it is in from the start.*
- Schema version as a directory, rebuild instead of migrate. *Adopted (D5).*
- A clean "SBOM in, findings out" internal boundary, even though assay also builds the
  inventory. *Adopted — it is the shape of §3.*
- **Not taken:** depending on a database schema we do not own, which would foreclose KISA.

---

## 7. Related documents

- [`README.md`](../../../README.md) — user-facing description
- [`CLAUDE.md`](../../../CLAUDE.md) — working constraints for Claude Code sessions
- [`docs/deferred-decisions.md`](../../deferred-decisions.md) — postponed work, known
  hazards, unverified assumptions
