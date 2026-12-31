# Deferred decisions

*English · [한국어](deferred-decisions.ko.md)*

Everything here was considered and postponed on purpose — none of it was overlooked.
Each entry records why it was deferred, what should trigger revisiting it, and any
groundwork already in place so that picking it up later stays cheap.

Read alongside the Architecture section of [the design doc](DESIGN.md).

---

## Deferred work

### Go CVEs with no Go-ecosystem record — a stated limit, and a narrow source measured and not built

**The limit.** assay reports a Go module's vulnerability only when a GO-* record or a
Go-ecosystem GHSA record exists for it (OSV's `Go` ecosystem). A CVE whose CNA names the module
and that neither database has filed is not reported. Recorded 2026-12-10.

**The case.** `hashicorp/vault:2.2.2` links `github.com/apache/thrift` v0.24.0. Five CVEs
Apache published on 2026-10-02 (CVE-2026-63772, CVE-2026-66055, CVE-2026-82458, CVE-2026-83663,
CVE-2026-94637) affect it below 0.25.0; three are flaws in the Go library alone, and the fix is
visible between the two tags in `lib/go/thrift`. Grype reports all five. assay and Trivy report
none. No GO record exists, and the five GHSA records are `unreviewed` with no package, so OSV
serves nothing for the Go ecosystem. NVD has no CPE configuration for them either: Grype reaches
them through Anchore's own curation (`anchore/cve-data-enrichment`), which copies the CNA's
`pkg:golang` entry. The earlier reading of this case, "Grype's NVD/CPE matcher", was wrong.

**Size, measured.** Of 2,391 CVEs Anchore types as `go-module`, 557 have no live Go-ecosystem
record in OSV, 519 of them from 2026. That is not the distance to Grype: Grype's database
carries 12 of the 557 as Go module rows (thrift 5, consul-template 3, go-getter 2, consul-k8s 1,
anchorectl 1) and matches the other 545 only by CPE, which it does not apply to Go modules by
default. So assay is level with Trivy on this class and 12 CVEs behind Grype; 545 are missed by
all three at their defaults.

**Asking upstream was tried by someone else, and did not work.** Pull requests adding the Go
package to each of the five GHSA records (github/advisory-database #10156, #10159, #10164,
#10165, #10167) were opened on 2026-10-04 and closed unmerged by their author on 2026-11-17
with no curator comment in 44 days. golang/vulndb's worker matches a CVE by its reference URLs
and does not read `packageURL`, and reads only GHSA records that already carry the Go
ecosystem, so it never saw them. A direct request to golang/vulndb is the route left; similar
requests took 5 to 130 days (median 26), and thrift carries a "possibly not Go" history there.
Not filed by this project, by the owner's decision of 2026-12-10.

**A narrow source was measured, and failed its gate.** The proposal: read CNA-written
`pkg:golang` entries from CVE records, and accept a CVE only when the path is exactly a module
on the Go proxy, every range has an exclusive upper bound that exists as a tag, and no Go
record exists. 149 of the 557 pass (thrift 5, VulnCheck 144, 29 modules); `pkg:golang` is in
practice one CNA's field (384 of 384 outside thrift are VulnCheck's). Two gates were set before
building anything:

| Gate | Result |
|---|---|
| 24 accepted VulnCheck ranges adjudicated against the projects' own source, each "wrong" re-checked independently; fail at 3 wrong | 15 correct, **9 wrong**, all in the lower bound |
| The real matcher over 101 targets with a database of only the 149 | 15 false positives on fix releases, all a main module stamped with a pseudo-version; 0 with "a pseudo-version main module is not judged", which also drops 8 true findings |

The nine: five ranges start at 0 where the flawed code arrived later (filebrowser's TUS
endpoint exists from v2.24.0 and the range holds 59 earlier versions; kyverno, coder), which
are false positives; four leave affected versions out (WeKnora v0.3.2 to v0.5.1, traefik and
openbao pre-releases), which are misses a reader would take for "judged and clear". Every
upper bound was right. Also seen: 12 of 26 affected releases produced nothing because the main
module was `(devel)` or absent, and an application's CVEs land on every program that links it
as a library (coder links hugo and takes twelve hugo CVEs on its own fix release). On 29 images
not chosen for being affected the source added 11 findings, ten of them the thrift five on two
vault tags.

**Why not the thrift five alone.** A source that accepts only the CNA's own project entries
(Apache writing about Apache Thrift) passed every check made of it, and is five CVEs. Not built:
a provider, a nightly download of the CVE list and a proxy lookup, for five records an upstream
filing would also close.

**Revisit when** GitHub reviews Go advisories for multi-language projects at the pace it does
Maven ones (median 1.1 to 1.4 days against 38.5), or the Go database's worker starts reading
`packageURL`, or a curated Go-module mapping exists that is not one scanner vendor's. Until
then the limit is this entry.

### Reading a GHSA Go range through the Go database's module versions — **measured and withdrawn**

Tried on 2026-12-10 as D182 (PR #463, closed unmerged), and taken back the same day on a
measurement. Recorded so it is not tried again without new information.

**The case.** `grafana/grafana:13.4.0` carries `github.com/grafana/tempo` at
`v1.5.1-0.20260910130453-bcfe9f230c1d`, and assay reports CVE-2026-21728 and CVE-2026-28377 on
it, both high. Tempo ships as 2.10 from a module at v1.5. The GHSA records state `[1.3.0, 2.8.4)`
and `[0, 2.10.3)`, the product's versions, which hold every v1 module build. The Go database's
records of the same CVEs list those windows under `ecosystem_specific.custom_ranges` and restate
each fix as a module pseudo-version, which the installed build is past. Neither Trivy nor Grype
reports the two. They are false positives, and they are still reported.

**What was built.** A window of another record that ends where one of the Go record's
`custom_ranges` windows ends was judged on the Go record's module ranges, when those were all
bounded. It cleared the tempo pair. 19 mutations were caught; the unit tests were sound.

**Why it was withdrawn.** The rule read `custom_ranges` as "product versions". The field is
"versions the module proxy does not know", and that is also a window on the module's OWN
version line whose end the proxy does not serve: an unpublished patch tag, a pseudo-version
written without `+incompatible`, a release line cut before the `/vN` path. The Go record's
module ranges then say nothing about that window, the rule replaced it with them, and an
affected version was held by neither record. Run over the real corpus (OSV `Go/all.zip` of
2026-12-10: 166 modules with `custom_ranges`, 17,872 probe versions, 87 translating pairs):

| | |
|---|---|
| (module, vulnerability) groups that lose a finding | 56, over 21 modules |
| ...losing only versions past the module fix, or versions the proxy cannot serve (intended) | 37 |
| ...losing versions that are no version of the module | 2 |
| ...losing affected versions the proxy serves (silent false negatives) | **17** |
| No finding turned into a finding | 0 |

The 17: `go.etcd.io/etcd/v3` 3.4.x (CVE-2026-33343, CVE-2026-33413, reviewed Go records),
`github.com/fleetdm/fleet/v4` 4.73.3 and 4.43.4 (reviewed), `github.com/mattermost/mattermost-server`
4.0.0 and eight more 2017 CVEs, `github.com/mattermost/mattermost` 10.11.5,
`go.temporal.io/server` 1.29.0-135.0, `github.com/grafana/grafana` 6.1.6 (CVE-2025-1088),
`github.com/zitadel/zitadel` 1.83.4 (CVE-2024-28855). Nothing was skipped or set aside for
them. A second miss of the same kind: an SBOM that names the main module at the product's
version (`github.com/grafana/tempo` v2.8.3, as a generator reading the release tag writes it)
lost the finding the GHSA range rightly gave it.

**Narrower forms were tried on the same cases.** "Only when the installed version is a
pseudo-version" still loses etcd's 2020 pseudo-version. "Only when the installed version is
past the Go record's last module fix" still loses grafana 6.1.6 and zitadel 1.83.4. The records
do not say which `custom_ranges` window is the product's and which is the module's own, so no
rule over the records alone tells them apart.

**What stays.** The matcher judges each record on its own and reports when any one's range
holds. For the tempo pair that is two false positives a user can waive (`.assay.yaml`, with the
Go record's fix as the reason); for the 17 groups it is the finding. Also measured and left
alone: of 5,145 (GO, GHSA) pairs naming the same module, 1,557 state different ranges, and in
1,333 the Go range is the wider one, so the union reports them either way. "A reviewed Go
record decides the module's range" would change 78 reviewed pairs and drop windows a GHSA
record has and an older Go record lacks (cometbft `[0.34.28, 0.34.29)`, docker/docker
`[0, 23.0.11)`).

**Revisit when** the Go database marks a `custom_ranges` window as product-versioned in a field
of its own, or a source appears that maps a module's product versions to its module versions.
Until then a finding is cheaper than a miss.

### A Go main module's version from linker flags — **measured, not built**

D183 names an unowned Go binary whose main module says `(devel)` as `unversioned` and left
open whether to read the version from the `-ldflags -X ...=` settings the build recorded, as
Trivy does. Measured on 2026-12-11; the answer is no for now.

**The measurement.** The Go ELF executables in 40 public images, `linux/amd64` (44 references
were tried; three for minio and one for the OpenTelemetry collector could not be pulled):
regular files with an executable bit, 4 KiB to 600 MiB, whose build info `debug/buildinfo`
parses. Trivy v0.74.0's own parser was linked in beside a simple rule: an `-X` key whose last
element is `version` or `ver`, with a value shaped like a version.

| | Binaries |
|---|---|
| Go binaries read | 82 |
| main module version is `(devel)` | 43 |
| of those, `-ldflags` recorded | 23 |
| of those, the simple rule names exactly one version | 16 |
| of those, the version is the product's released version | 16 |
| `(devel)` with no `-ldflags` recorded (all 20 are `-trimpath` builds) | 20 |

Trivy's parser names a version for the same 16 from the flags, and for 18 of the 43 in all.
So the rule reaches 37% of the sample's `(devel)` binaries, and a `-trimpath` build, which
records no linker flags at all, is out of its reach by construction. Which of the 43 an OS
package owns, and so which `unversioned` would list, was not checked.

**Why 16 of 16 is not the precision.** The 16 values are the right product versions. The
question the matcher asks is a different one, whether that string is the version of the Go
module the advisory names. Whether each of the 16 modules is tagged at that version was not
checked, and the sample shows three ways the two part:

- **The product's version is not the module's.** prometheus 3.5.0 is released from a module
  tagged v0.305.0 (the tag's commit is the binary's `vcs.revision`). Its main version here is
  a pseudo-version, so it is outside the 43 and a rule that fills only `(devel)` would not
  touch it; Trivy, which reads the flag there too, reports 3.5.0. A range written in module
  versions is fixed at some v0.3xx, every one of which is below 3.5.0, so a build read as
  3.5.0 is past every fix and a finding becomes a silent miss. This is the product-version
  problem that withdrew D182 (the entry above), from the other side.
- **One flag string carries several components' versions.** k3s records six `Version` keys in
  one `-ldflags` (k3s, cri-tools, containerd, the flannel plugin, kube-router, cri-dockerd), and
  its three binaries all carry the same string. Picking by key name gives a binary another
  component's version; picking by the main module's path works for two of the three and has
  nothing to go on for the third, which states no main module.
- **A fork's suffix sorts as a pre-release.** `v2.0.5-k3s1` is before 2.0.5 in semver, so a
  record fixed at 2.0.5 would report on a build that carries the fix.

The sample is also well-run projects that stamp a version on purpose. It says nothing about
binaries built by hand, and how the Go vulnerability database keys each of these modules was
not checked.

**What stays.** The binary is named under `unversioned` and counted as one `targetIncomplete`;
its dependencies are matched as before. That is a statement a user can act on (stamp the
version at build, or scan the project's `go.mod`), where a version taken from a flag is a
verdict resting on an equality nobody checked, and one that prometheus shows failing quietly.

**Revisit when** a source maps a product's version to its module's version (the same trigger
as the entry above), or a user asks for it with a binary whose main module is tagged at its
product version, in which case a rule scoped to keys under the main module's own path, refusing
more than one candidate and any suffixed value, is the narrow form: it would have named 9 of
the 43 here. Groundwork: the Go binary cataloger already parses the build settings, and reads
`GOOS` and `GOARCH` from them (D181).

### Per-component SARIF results for cataloger skips

D158 puts one aggregate `assay/not-evaluated` result per cataloger counter into SARIF:
"3 package(s) with no version to compare". It does not name the components. A result per
skipped component, with its name, path and reason, needs every cataloger to keep what it
skipped rather than count it. That means about twenty catalogers, a `cyclonedx.Stats` field,
and a JSON schema bump if the report carries the list too.

**Revisit when** a user asks which component was skipped, or when a cataloger already keeps
the identities for another reason.

### ~~NVD ratings withdrawn before D136 are still in the published artifact — one reconciliation build~~ — resolved 2026-10-27

**Resolved 2026-10-27.** The reconciliation build ran as `db-backfill.yml` (`since_days=120`,
`until_days=0`), run 40448217168. NVD returned 11,050 CVEs without a score in the window, and
**90** stored ratings were withdrawn (`NVD: 90 stored rating(s) withdrawn on the source's word
(D136)`). `db push` admitted exactly that drop, and the artifact
(`sha256:b0920583c562…`) was signed and self-verified under `9b71ca8e11cf3bcf`; ratings now NVD
391,806, EPSS 395,492, KEV 1,758. The entry below is kept as the record of why it was owed.

**When: the next build someone can watch.** D136 (2026-10-22) made a CVE that NVD returns
without a score withdraw its seeded rating. It cannot reach a rating NVD withdrew *before*
that: a nightly window re-requests only CVEs modified since the seed's checkpoint, and a CVE
rejected in September is not modified again, so its CVSS 9.8 rides forward under every
artifact until something asks NVD about it. How many there are is not known — nothing offline
can tell a withdrawn score from a never-withdrawn one — and the first measurement is the run
that fixes it.

**The remedy.** One build with `NVD_SINCE_DAYS=120` — the API's maximum window, which reaches
behind the 2026-08-14 start of the seed chain — re-returns every CVE modified since and
withdraws the stale ones. The runnable path exists: `.github/workflows/db-backfill.yml`
(`since_days=120`, `until_days=0`) runs `db build --seed <published> --ratings-only` with
exactly those variables and pushes through the same guard. Its progress line prints
`N returned without a score (rating withdrawn)` and the build prints `NVD: N stored rating(s)
withdrawn` — its zero too, so a run that found nothing stale is a measurement rather than a
silence; `db push` admits the drop by exactly that number (`RatingWithdrawals`) and refuses
anything larger, so the run cannot be confused with a lost seed. A ratings-only build
(`--ratings-only`, D66) is enough: the advisories are the seed's either way. Cost: a 120-day NVD
window at the keyless pace, tens of minutes, with D58's retries; the 2026-10-22 rerun survived
five `INTERNAL_ERROR` pages that way.

**Revisit trigger.** The run itself; it is not expected to be needed twice. A nightly that
runs with NVD disabled carries the seed's checkpoint forward untouched, and when NVD is next
enabled the resume path asks for everything since that checkpoint in chained ≤120-day windows
(`ResumeFrom`; `resume_test.go` asserts three windows for a 250-day gap), so any gap is
re-requested whole and the withdrawals land then. What the code cannot reach is a seed whose
recorded checkpoint is later than the ratings it actually holds — the hand-bootstrapped shape
D60 guards the count of — and that would need this run again, once.

### ~~The published database lost 352,000 NVD ratings and will not recover them on its own~~ — recovered in full, 2026-08-14 (D65, D66)

**Closed.** The artifact holds **357,678** ratings against `:v7`'s 355,030 — the recoverable
maximum, not a partial recovery: walking the remaining `lastModified` bands back to the
feed's edge fetched 17,476 more records and **not one carried a score** (NVD's unenriched
backlog and rejected records). The recovery took one accidental 51-minute whole-window run
(the D65/D48 cap composition — luck), then seven deliberate ratings-only slices (~2.5 min
each) proving the tail empty. Coverage claim: `modified 2023-08-30..now`, which the band
probes show IS the entire feed. The original entry follows, kept for the mechanism.

**When: soon.** This is not deferred because it is unclear — it is an open defect with a
known remedy, and the remedy is an operation rather than a code change, so it would leave no
trace anywhere else.

The published artifact at `:v8` carries **3,081** NVD ratings. `:v7` carried **355,030**.
Measured 2026-08-13 by pulling both and counting the ratings bucket.

**How it happened.** D52 bumped the schema, so the daily job had no `:v8` to seed from and I
bootstrapped one by hand from a local build with `NVD_ENABLE` unset. `refuseCoverageRegression`
compares against the artifact at the *same tag*, `:v8` did not exist yet, and every check was
skipped — at exactly the moment a hand-built artifact is most likely to be missing something.
D60 closes that hole for the next bump: the first push to a new schema tag now compares
against the previous schema's tag.

**Why it does not heal on its own.** The daily job fetches an *incremental* NVD window. The
API caps any range at 120 days and the 2026-08-12 run covered about 30, so a rating for a CVE
last modified in 2023 is never re-requested. The count climbs by one day's modifications a
day; the 352,000 stay gone.

**Why it matters more than a missing field.** A finding whose rating is gone reports `unknown`
severity, and D17 deliberately keeps `unknown` outside the `low < medium < high < critical`
ordering — so it does not trip `--fail-on critical`. A finding that would have failed a build
now passes it, and the report is honest the whole time: it says the finding is unrated, which
is true. Nothing anywhere says it used to be rated critical. This is the silent-miss direction
the whole project is built to avoid, arriving through the database rather than the matcher.

**The remedy.** ~~One unbounded NVD sync~~ — measured, and rejected the way the README's
bootstrap section already had: seven hours, no resume point, four failed attempts on record.
D65 replaces it with bounded slices walked backwards (`NVD_UNTIL_DAYS` closes the window's
late end; the published artifact is the checkpoint between slices; coverage only extends when
a slice touches the range already covered). The "Backfilling older ratings" section of
`docs/DESIGN.md` is the runbook (it was the README's until the README became a landing page
on 2026-08-27). Then confirm the ratings count against `:v7`'s 355,030.

**It blocks the entry below.** *Does an unrated source count as disagreeing?* asks for a
measurement against a full NVD-enabled database. Today's run — ubi9, 9 of 783 findings marked,
none marked solely because an unrated source counted as disagreeing — was taken against these
3,081 ratings. That number says NVD is nearly absent, not that the marker is quiet.

### ~~Reading pnpm lockfiles — a YAML parser as a third dependency~~ — resolved in D103

**Resolved 2026-08-28.** Both revisit triggers fired: yaml.v3 became a direct dependency
for the D102 ignore file (the marginal cost dropped to zero, exactly as this entry
predicted), and the trivy comparison (docs/comparison.md) made the two by-name refusals
the only lockfiles a peer tool read and assay did not. D103 reads pnpm 5.4/6.0/9.0 and
yarn berry in one slice, from rules machine-verified against ~11,000 real entries — see
the roadmap entry for the five rules that prevent false negatives and the three syft
behaviours deliberately not copied. The paragraphs below are the deferral as it stood.

`pnpm-lock.yaml` was recognized, named, and exited 2 (D61). Reading it was deferred on one
question: whether this project takes a third direct dependency.

**This entry said "and uv" when it was written, and that was wrong.** See the entry below —
`uv.lock` needs no library, and lumping the two together made a measurement sound like a
constraint.

**Why deferred.** Neither YAML nor TOML is in the standard library, and the two direct
dependencies this repo has are deliberate (`bbolt` for the store, `go-containerregistry` for
registry, tarball and OCI-layout reading). pnpm's format is real YAML — anchors, nested
importers, the `snapshots` section — so hand-parsing it is the kind of "restricted subset"
that works on fixtures and quietly mis-reads a real file. A parser that silently gets a
version wrong is worse than one that refuses.

**Left refusing rather than guessing** because the refusal is loud and correct: exit 2 says
this scan looked at none of the tree, which is exactly what happened. The cost is that a pnpm
or uv repository cannot be scanned at all, not that it is scanned wrongly.

**Revisit when** either a pnpm/uv repository is something this tool is actually pointed at, or
a third dependency is being taken for another reason and the marginal cost drops to zero.
`gopkg.in/yaml.v3` and `github.com/BurntSushi/toml` are both pure Go, so the `CGO_ENABLED=0`
constraint does not decide this — only the dependency count does.

**Groundwork.** The Kinds, the walk entries, and the dispatch arm all exist; reading them is a
parser and one `case` each. `markupOf` in `dirscan.go` already names which reader each format
needs.

**Yarn berry rides on the same decision.** Berry is YAML under the `yarn.lock` filename, and
`yarnlock.isBerry` detects and refuses it today. The same YAML parser would cover it.

### ~~`uv.lock` — measured readable, cataloger not written~~ — resolved the same day (D63)

Read as of D63. Kept here because the entry above it was written wrong, and the record of how
is worth more than the entry was.

**Measured 2026-08-13**, against `astral-sh/uv`'s own 1,650-line `uv.lock`: the line scanner
written for `Cargo.lock` parses **77 of 77 `[[package]]` blocks with none skipped**. The file
is the same flat shape as `poetry.lock` and `Cargo.lock` — name and version are bare quoted
scalars at the top of each block — and the first-assignment-wins rule steps over the inline
tables inside `dependencies` without special handling.

**What it took.** A `uvlock` package shaped like `cargolock`, a Kind, and a dispatch arm — the
scanner moved to `internal/cataloger/tomlblock` so the two cannot drift. Scanning uv's own
repository finds 23 findings across all 77 packages, none not-evaluated. PyPI was already
ingested, so no database rebuild was needed.

**The lesson, which is why this entry stays.** D61 asserted this file needed a TOML reader,
reasoning from the format's *name* rather than from the file. A deferred entry that names a
wrong constraint is worse than one that names none: "needs a third dependency" reads as settled
and stops anyone looking, where "nobody has written it" invites the twenty minutes it actually
took. Before deferring on a constraint, measure the constraint.

### The 2026-08-24 grype differential — thirteen targets, one real bug

**Institutionalized in D93 (2026-08-26)**: the same 13 targets, digest-pinned, run weekly
in CI against the published artifact and are judged by committed floors
(`.github/grype-diff-targets.json` then; D105 renamed it `scanner-diff-targets.json` and
grew it to 23 targets) — see the roadmap entry for why floors, not snapshots.
Seeding D93 also found that ALSA/ELSA findings spell their CVE **only** through the
NVD/EPSS annotations' `advisoryId` in the JSON document (the OSV `related` field D71 reads
is not exposed by `AdvisoryRecord`); `grypediff` (now `cmd/scandiff`, D105) reads the
ratings column for that reason.
Exposing `related` in the JSON document itself is deferred until a consumer that cannot use
the ratings column appears — the annotations ride on every published-artifact scan, so
today the CVE is always in the document somewhere.

Run after D89 as a parity re-check; it found D90's CSAF ID collision (see the roadmap).
Parity, per family: alpine 10/10 distro-data identical (grype's 4 extras are its
CPE-fallback, a matcher assay deliberately lacks); debian 167 agreed with 6 assay-only
tuples being grype DB gaps and one arguable assay FP (zlib1g/CVE-2023-45853 — grype's DB
row exists but anchore curates an exclusion since MiniZip is not built into Debian's
zlib1g; worth a match-exclusion think if more accumulate); ubuntu 96/96 with wont-fix
15/15 (D85 exact parity); rocky 99.4% on fixables with 2 assay-only tuples tracing to a
DEFECTIVE upstream record (RLSA-2023:6699 carries an over-broad fixed event — upstream
data, not matcher; investigated 2026-08-27, see "Rocky's regenerated erratum" below); alma exact fixable set-equality; oracle's grype-only tuples are
grype matching FIPS-lineage ELSAs against mainline — D79's refusal is the correct side;
fedora 30/30 at advisory level with BIDIRECTIONAL CVE-extraction gaps (our Bodhi prose
misses runs grype has, and vice versa — D75's limit, 81.7% as measured then, now with a comparison point);
amazonlinux and wolfi genuine 0=0 (verified non-vacuous by downgrade probes); leap an
outright win — grype v6 carries no openSUSE Leap data at all; bci-base diverges in BOTH
directions by data model: assay carries 108 affected-no-fix entries grype cannot express,
grype carries SP6 fixes shipped through the post-EOL LTSS channel our archive slice does
not include — the LTSS question was researched and resolved in D91 (the entries live in
the same archive under `-LTSS` product names; folded with a mainline-wins tie-break) —
bci-base's misleading no-fix rows became real fixed versions.

**Re-audited 2026-08-28** against the full 23-target capture set, after the SUSE-SU
misreading (D105's correction) raised the question of whether more vocabulary mismatches
were hiding. Findings, each verified by reconstructing the join in an independent
implementation that reproduced the run's table exactly:

- **One more vocabulary case, now fixed**: Fedora and Debian carried one-sided tuples
  whose advisory ID the other side names in a column the join did not read (grype's
  `vulnerability.advisories[]`, assay's advisory id/aliases/upstream). scandiff's
  `bridgeBareIDs` closes it — fedora agree 49→60, bitnami-legacy-pg 488→489, every other
  target byte-identical. Unconditional enrichment was measured and rejected (it inflates
  ubi8n18's onlyAssay from 4,531 to 10,152 for the same dozen recovered tuples).
- **The bridge also counts the comparison tool's own growth into `ASSAY`** (seen 2026-10-13
  on wolfi: `ASSAY` 46→74 while assay's native tuples fell 45→41, because grype's database
  gained 56 glibc-family tuples and 33 of them bridged in). A `maxFindings` breach on a target
  whose assay records are bare CGA/advisory ids with GHSA upstreams (wolfi, alma9) can
  therefore be grype's data growth, not assay's. Since 2026-11-02 scandiff prints the split
  as `A_BRIDGED` / `G_BRIDGED`, so the Monday review reads native = `ASSAY` − `A_BRIDGED` off
  the table instead of measuring it by hand. **Deferred:** whether the ceiling should judge the
  native count alone. Not decided, because `maxFindings` is one number per target today and a
  native-only reading would need its own floors semantics plus a re-band of every bridged
  target's history. **Revisit trigger:** a `maxFindings` breach whose `A_BRIDGED` growth
  exceeds the native growth on two consecutive weekly runs, or a re-band whose only cause is
  bridged growth. **Moot since D177** (2026-11-30): `maxFindings` is no longer judged, so a
  bridged breach no longer fails a run; it prints as an `info:` line with the split beside it.
- **The paragraphs above have drifted numerically** and are left as the 08-24 record:
  Ubuntu is now 98 agreed with 5 assay-only (no longer set-equal — assay ahead;
  wont-fix 17/17 over 10 CVEs), Debian 171 agreed (the 6-gaps+1-arguable-FP split
  unchanged), Fedora 16/16 at advisory level with the one-sided tuples 100% inside
  shared advisories. docs/comparison.md carries the current numbers.
- **Rocky's "99.4% on fixables" is one-directional**: 68 grype-only FIXABLE tuples exist,
  all from grype substituting `redhat:distro:redhat:9` data for Rocky, and trivy confirms
  zero of them — assay+trivy agree against grype. Alma's 512 grype-only are entirely
  not-fixed/wont-fix (the "fixable set-equality" claim re-verified exactly).
- **ubi8n18's onlyAssay 4,531 is 98% `kernel-headers`** — Red Hat's CSAF product tree
  lists kernel-headers for kernel CVEs, grype never emits the package, and trivy
  confirms 4,078 of assay's tuples: grype is the outlier, not assay. 273 of those
  findings are fixed-state and actionable.
- **cleanstart's floors were vacuous** (minAgree/minFindings 0 enforce nothing on a
  clean image): a `minComponents` floor now asserts the inventory itself — findings can
  honestly be zero, an inventory of a real image cannot. az2023 and wolfi got the same
  guard.
- The alpaquita/liberica/cleanstart grype outputs are 100% its CPE fallback (no provider
  behind them), leap156's grype zero re-verified, and trivy's dropped non-CVE entries
  were each checked: genuinely CVE-less (BDSA-*, TEMP-*, one DLA refresh). No further
  vocabulary case remains in the capture set.

The one genuinely open item the audit surfaced is Azure Linux 3.0, next entry.

---

### ~~Azure Linux 3.0 — 140 advisories two other scanners see and assay does not~~ — resolved in D106

**Resolved the same day (2026-08-28).** The investigation this entry asked for ran
immediately and found a three-party chain, none of it assay's matcher: Microsoft's own
OSV export bot wrote the `osv/` directory exactly once (2026-03-10) and stopped, while
its OVAL export stayed daily; OSV.dev onboarded that dead directory as a production
source three weeks later (google/osv.dev#5175) and has served the frozen snapshot since;
assay consumed OSV.dev and inherited the freeze. D106 moves the family to a dedicated
provider parsing Microsoft's OVAL directly — verified live: all 140 tuples recovered (83
exact-name, 57 via the D8 source-package bridge, 0 absent). Both upstreams were notified
with the evidence chain: microsoft/AzureLinuxVulnerabilityData#4 (the export bot
stalled), google/osv.dev#5935 (their source is dead and the failure is silent on their
side). Both resolved within a day (2026-08-29 check): Microsoft's Azure Linux contact
confirmed the root cause — the osv/ directory had been **accidentally gitignored** since
2026-03-10 — and resumed publishing (b6b529c); OSV.dev re-imported immediately (curl's
Azure Linux:3 records went 14→32 with fresh timestamps, verified). D106's OVAL-direct
choice stands regardless: assay no longer depends on that two-hop pipeline at all. The
paragraphs below are the entry as opened.

The 2026-08-28 audit's only probable real false-negative class: on the azl3 target,
grype and trivy BOTH report 140 (package, CVE) tuples assay lacks — 140/140
trivy-confirmed, all fix-state fixed with real `.azl3` fixed versions (e.g. curl
8.8.0→8.11.1-10.azl3), and 135 of the 140 are 2026 CVEs while assay's own azl3 set
holds only 12 CVEs from 2026. The ecosystem key and matcher are fine — 106 tuples agree,
and mariner2 (same provider, older image) runs 66 tuples AHEAD of grype — so this points
at the provider's fetch window or record filtering for recent Azure Linux 3.0
advisories, not routing. Two independent scanners agreeing against assay is the
strongest false-negative signal the differential can produce.

**Investigate**: what the Azure Linux OSV/vulnerability feed carried for those 140 CVEs
on 2026-08-28, whether the provider's fetch saw them, and whether ingestion filtered
them. Until then the azl3 floors stay as seeded — they measure what assay does report,
so a fix will show up as agree rising, not as a breach.

---

### Severity: the highest across sources, against the vendor's own word

**Open, recorded 2026-12-11 at the owner's direction.** A finding's band is the highest any
source gives it (D25). Trivy and Grype take the distribution's own word for a distribution's
package. The comparison of 2026-12-10 measured what that difference is.

- On 4,207 tuples all three report, assay's band is above both peers on 1,130 (27%) and
  below both on 43.
- `ubi9-minimal`: 43 critical findings in assay, 1 in each peer. Red Hat's word for the 43
  is moderate on 21, important on 12, low on 10.
- What sets assay's band on the 1,130: NIST's own score on 416, CISA-ADP's alone on 275, the
  CNA's alone on 162, Red Hat's own vector on 117, GHSA on 6, a PYSEC copy on 1, and on 153
  another CVE of the same Ubuntu notice (closed by D172's revision).
- Of the 275 that CISA-ADP decides, 248 have no NIST score at all.

**Why it is not changed.** D25 was decided on the opposite failure: one source's silence or
low rating hiding another's high one, resolved by arrival order. Taking the vendor's word
would lower 1,061 of the 1,130, 739 of them out of `--fail-on high` and 183 out of
`--fail-on critical`. A vendor's word is about its build and its defaults (Debian's
`unimportant`, Canonical's priority, which Canonical says schedules fixes and is not a
severity), and CVE-2026-31789 would go from NIST's 9.8 to low. Excluding the scores NVD only
distributes instead would send 464 findings on the audited images to unrated, which no band
gate counts (D17).

**What has been done instead.** The vendor's word now enters the maximum where it had been
dropped (D189), so assay is no longer below the vendor. Every rating says whose score it
shows (D192), so a reader can see that a critical is CISA's and the distribution says low.

**Revisit when** a user asks for a gate on the distribution's own rating; or when the
difference is shown to cost more than it protects, for example a measured rate of findings
gated at critical that the distribution, NIST and the CNA all rate lower. The options
measured, for whoever takes it up: cap the band at the vendor's word for that vendor's
packages (1,061 of the 1,130 down); let NIST's score take precedence over a CNA's or ADP's
inside the NVD rating (24 of the 1,130 down); leave CISA-ADP out of the NVD rating (177 of
the 1,130 down, fewer than the 275 it decides because a distribution's copy of the same
vector still counts; over all 4,207 shared tuples, 187 down and 181 to unrated); or keep the
gate and add an opt-in flag for the first.

### Ecosystem coverage against grype — the gap, remeasured

**Narrowed by D191 (2026-12-11).** A language runtime built from source (the `node`, `php` and
`python` images' interpreters) is now named in every image scan, and still judged by nothing.
The 2026-12-10 comparison measured both halves of Grype's CPE matching: on runtimes no OS
package owns, the vendors' records confirm 122 of 174 rows and refute none; on binaries an OS
package does own, 214 of 374 rows are backports reported as vulnerable. So the false-positive
class named below is the second half, not the first. Revisit trigger for matching the first:
a source that speaks about the upstream build, or a decision to use the database's Bitnami
records or NVD's ranges for files no OS package owns.

grype ships **26 providers**; assay had **4** when this entry was written (2026-08-13) and
has **10** since D97 (OSV, Red Hat CSAF, Amazon ALAS, Oracle ELSA
OVAL, Fedora Bodhi, SUSE CSAF, Photon, Arch AVG, NVD ratings, KISA enrichment). grype's list for reference:
alma, alpine, amazon, arch, bitnami, chainguard, chainguard-libraries, debian, echo, eol,
epss, fedora, github, govulndb, hummingbird, kev, mariner, minimos, nvd, oracle, photon,
rhel, secureos, sles, ubuntu, wolfi.

**Why this entry stays.** The differential runs in this repo were all taken on ecosystems
assay covers — a selected sample. The 2026-08-13 version of this entry said assay found
nothing on Amazon Linux, Oracle, SLES, or a Java/Ruby/Rust/.NET/PHP application; D68–D79
closed every one of those (language ecosystems D68–D70, the RPM family D71–D79). Wolfi and
Chainguard left this list in D88 (which also corrected this entry's own claim: their images
were never "catalogued and reported as not evaluated" — the apk database hides behind a
usr/lib symlink and the scan hard-errored at exit 2 until D88's path probe). MinimOS and Echo
left the list in D92 (the D88 template held; Echo image-unverified — no public registry).
Azure Linux/CBL-Mariner left the list in D94 (the D71/D72 shape held; two aged images
joined the weekly differential the same day), and Alpaquita/BellSoft Hardened Containers
left it in D95 (which also brought the apk provides bridge), Photon left it in D96 (a
new provider, first differential at exact parity), and Arch closed the round in D97 (a new
comparer, a new cataloger, a release-less key). **The distro list this entry existed to
track is now empty**: every distro family grype ships a provider for either scans end to
end in assay or is deferred with a recorded trigger (CleanStart, next entry — its OSV feed
is measured and template-ready, only routing detection blocks it). **As of D99 (2026-08-27) the feed gap is CLOSED**: every advisory feed grype ships a
provider for is either ingested by assay or deferred with a recorded trigger (CleanStart).
Bitnami left this list in D99, hummingbird in D98 (Red Hat's hardened line hiding inside
the CSAF feed assay already fetched — measured and shipped the same day). What grype still
has that assay deliberately does not: its CPE/NVD fallback matcher (the differential
classifies its output as the main false-positive class) and the binary classifier
(syft-side, out of scope). This entry, opened 2026-08-13 at "grype 26 providers, assay 4",
is done. grype also ships enrichment feeds
assay had no equivalent for; D86 ingested EPSS and KEV (typed rating fields, both gates)
and D87 the EOL data — the enrichment-feed gap against grype is closed.

**What each would take.** The remaining distros are each their own advisory feed in their
own format (Wolfi/Chainguard publish OSV-shaped advisories — likely the cheap ones; Photon
and Mariner publish their own JSON/OVAL). EPSS/KEV landed exactly as the previous
sentence predicted (D86 — the D27 shape, with typed fields and two gates). EOL data landed in D87
(Meta-carried, phase-labelled, --fail-on-eol) — it was indeed cheap.

**Revisit when** a specific ecosystem has a reason to exist rather than as a coverage count.
A comparer with no provider behind it is the shape D46 refused for RPM, and a provider with
no measured demand is corpus size paid for nothing — the Ubuntu archive alone added 6 GB and
36 minutes of build (D53, D56).

---

### ~~CleanStart routing~~ — resolved in D101

The detection-mechanism half of the trigger fired: the 2026-08-27 trigger-audit validated
the `clnstrt-baselayout` marker package across 11/11 diverse images (postgres, kafka,
nginx, node, redis, ...), all sharing one base layer. os-release is still absent from every
image — so rather than wait for the "starts shipping os-release" half, D101 built the marker
route: an apk-installed-db package probe, reached only when no os-release exists, that sets
Distro.ID and lets the ordinary ecosystem resolution produce the bare "CleanStart" key. The
"1,200+ images" figure the original deferral cited was a tag count; the catalog is ~100 app
families sharing one base. The feed the GCS bucket serves is 1,988 records (the live tree is
larger; db build gets the bucket).

---

### Rocky's regenerated erratum — a fixed version three years newer than the fix

**Investigated 2026-08-27** (live re-fetch, not the cached differential capture).
RLSA-2023:6699's OSV record demands krb5 `0:1.21.1-10.el9_8` while AlmaLinux's
contemporaneous ALSA-2023:6699 and Red Hat's own CSAF VEX for both CVEs
(CVE-2023-36054/39975) agree the true fix is `1.21.1-1.el9`. The tell is in Rocky's own
Apollo API: the record carries `created_at` 2026-05-28 — it was REGENERATED two and a half
years after the 2023 erratum, and its 77-NEVRA package list is uniformly the krb5 build
current in the repo that day. Apollo binds an advisory's package list to the current repo
state at (re)generation time rather than the build that shipped with the fix. The two
assay-only tuples in the weekly differential's rocky9 target are this record judging an
already-fixed `1.21.1-1.el9` as vulnerable — assay's comparer and D8 linkage are both
correct against a wrong input.

**No assay change.** One bad record does not justify an override mechanism (D16's shape
would fit if a class emerges — that is the revisit trigger: a second Rocky record with the
regenerated-fixed-version pattern). Report channel: github.com/rocky-linux/peridot issues
(Apollo lives there; precedent issues #79/#82; no existing report found under any related
search) — reported 2026-08-27 as rocky-linux/peridot#204, from the prepared draft.

---

### SUSE's glued purls — a class of 82 package families, not a libglib one-off

**Investigated 2026-08-27** (first 12.65% of the live csaf-vex archive, 8,073 documents).
D91's roadmap entry recorded `pkg:rpm/suse/libglib@2_0-0` as an authoring quirk; the sweep
shows it is a CLASS: 102 distinct glued (name, version) pairs across **82 package
families** — the GNOME/WebKit/GStreamer shared-library stack (libjavascriptcoregtk 138
occurrences, libwebkit2gtk 90, ~40 libgst* modules) plus tooling (ca-certificates,
permissions, chkstat). Root cause: SUSE's generator (`generate-csaf-vex.pl`, named in every
document's own metadata) splits a bare, release-less product_version family name at the
last hyphen-before-digits, mistaking the soname suffix (`-2_0-0`) for a version. Every
family also carries correctly-spelled sibling nodes once a real release is attached.

**Why no assay change today.** In the full sample, zero glued ids are referenced by any
`product_status` or remediation — they are inert catalog scaffolding to the resolver, and
the one live case the differential saw (libglib) was superseded by a correctly-authored
LTSS leaf in D91's fold. The hazard is that the mechanism is untouched: a future document
that references a glued id directly would compute a wrong (name, version) with no
disclosure. **Revisit when** a scan-side symptom traces to a glued id again (the D91 trace
is the template), or SUSE fixes the generator. No existing upstream report found anywhere
(vunnel/trustify/vuln-list-update consumers included); a draft for SUSE's security contact
was prepared, and the user decided 2026-08-27 to record only, not send.

---

### ~~The SLE → openSUSE Leap union (D108's deferred half)~~ — resolved in D128 (2026-10-21), narrowly

**Deferred 2026-09-15, with D108.** D108 mirrors a folded SLE codestream advisory onto the
openSUSE Leap key it shares a codestream with, gap-fill: only where a document carries no
native Leap entry for the package. When a document carries BOTH — a transitional document —
native wins and the SLE entry is not merged in. The census sized the transitional set at
18,769 documents (of 24,091 carrying any native Leap 15.x entry, in an archive of 67,110),
so this is the common case, not a rare one.

**Why native-wins is right, not just cheap.** In a transitional document a native Leap entry
saying "affected, no fix" while the SLE SP entry is fixed is SUSE stating that Leap's own
repos have not shipped the fix yet even though SLE's have. Unioning the SLE fixed range onto
the Leap key would then tell a free Leap user a fix is available that their `zypper up`
cannot reach — a worse error than the no-fix the native entry honestly reports. So the union
is not merely deferred for cost; for the no-fix-native case it would be wrong.

**Native-wins includes a native "not affected" (D125, 2026-10-21).** The gap-fill above
read "native" as a native *affected* entry only; `known_not_affected` was unread, so SUSE
saying "Leap 15.6's libtiff6 is not affected" looked like SUSE saying nothing, and the mirror
filled it with SLE SP6's "affected, no fix" (cve-2025-61144, found by the 2026-10-20 external
review). The mirror now declines the no-fix range for that package on that release; nothing
is stored from the not-affected bucket (the store has no shape for it, D1, and must not grow
one for a claim only this tie-break consumes), and the count is on the progress line. A
*fixed* SLE source still mirrors: SUSE writes the bare id into `known_not_affected` for
"Already fixed" and "Released" as well (the shipped build goes to `recommended`), so a Leap
not-affected beside an SLE `fixed@V` agrees with the mirror — 4,363 of the 4,463 overlaps
measured 2026-10-21 are that shape, and declining them would have dropped the only range that
flags an older Leap build. This does not reopen the union question: it removes a derived
claim, it never merges one.

**What is actually deferred** is the one sub-case where union would add real information: a
native Leap entry that is no-fix AND an SLE entry that is fixed AND the fix genuinely did
reach Leap's repos (SUSE simply did not regenerate the Leap entry). That subset was not
sized separately at the time — the transitional count above does not split it out.
**Sized for Leap 16.1 on 2026-10-21, and the revisit trigger below is met for it:** of 2,323
`SLES:16.1`→Leap 16.1 native-wins, 25 are SLE fixed / Leap bare `known_affected`
(`glibc-2.40-160100.3.1`, `gdb-16.3-160100.3.1`, `NetworkManager-1.54.3-160100.3.1`,
`wget-1.25.0-160100.4.1`, `util-linux`, `coreutils`, `buildah` ×4, `sdbootutil` ×7, …), and the
live `distribution/leap/16.1/repo/oss` listing ships those exact builds. A Leap 16.1 image at
the shipped build is reported affected-no-fix on `glibc` while `glibc-devel` from the same
document is mirrored clean. **Resolved by D128 the same day, by the narrower rule:** a native
Leap entry that is a bare `known_affected` takes its same-codestream SLE twin's fixed range,
disclosed as `CrossMappedFrom`, in place of its no-fix range — no per-range provenance, no
general union. The 15.x subset is now sized (15.3: 6, 15.5: 4, 15.6: 659, 16.0: 10; 15.0–15.2
and 15.4: 0), and every SLE fix in it carries a shared-codestream release marker, older SPs'
included. **What stays open — a hazard, not a deferral:** a Leap-own build (`lp15x`/`bp`
release) at a *higher* upstream version than SLE's fix would compare as clean without the
patch being present. Among the 171 packages checked against the live 15.5, 15.6 and 16.0
repositories exactly one Leap-own build appeared, `perl-Text-CSV_XS-1.34-1.19` on 15.6, at the
*same* upstream version — rpm orders it below the fix, the safe direction. If the bad
direction is ever found, the fix is a lineage check at match time (an installed
release with no codestream marker is "not evaluated" against a `CrossMappedFrom` range), not a
build-time rule. Building union means
per-range provenance (a fixed range from SLE and a no-fix range from Leap on one `Affected`,
each carrying its own `CrossMappedFrom`) and a matcher that reconciles them; D108's gap-fill
already satisfies what it was built for — no installed-package finding disappears. **Revisit
when** a real Leap image is found reporting no-fix for a package the same-codestream SLE
fixed AND whose fix is confirmed present in Leap's repos; measure that subset first, the D91
census being the template.

**A related non-deferral: the LTSS-channel remediation nuance.** A mirrored fix version is
the SLE build, often from the LTSS (paid) channel, which a free Leap user may not obtain
directly. This is NOT hidden and NOT deferred: `Affected.CrossMappedFrom` carries the origin
and every renderer discloses it. The finding itself is true — the installed binary is
vulnerable — and the disclosure is what lets the reader judge the remediation.

**The allowlist revisit trigger.** D108's `leapReleases` is a hardcoded set {15.0–15.6,
16.0}, confirmed by the 2026-09-15 census (the archive also publishes `openSUSE Leap X.Y
NonFree` and `openSUSE Leap Micro 5.x` names, both already refused by the fold and never a
mirror target). Revisit when the census shows a new mainline Leap release (16.1 and up); a
Leap image keyed to a release absent from the set, silently under-reporting, is the trace.
**Trigger fired 2026-10-21** (D125's review) **and acted on the same day.** The feed names
`openSUSE Leap 16.1` as a product in 3,165 documents of the 2026-10-19 archive (`cve-2026-7168`
among them), with native entries under `known_affected` (3,059) and `known_not_affected`
(1,487) only — no `recommended`, a release still being built (not on endoflife.date yet; the
`distribution/leap/16.1/` tree exists). `SUSE Linux Enterprise Server 16.1` appears in 25,387
documents. Adding 16.1 to `leapReleases` mirrors 279,603 fixed and 19,459 no-fix `SLES:16.1`
entries across 22,078 documents onto `openSUSE Leap:16.1` (2,323 native-wins), on the shared
`160100` codestream. The next revisit is 16.2; the test table now carries it as the refused
row.

---

### Normal retirement and the publish guard

**Resolved 2026-09-29 as D110.** The census that followed the analysis below (three ghcr daily
snapshots) found the loss already happening — `Debian:11` dropped from 46,365 to 2,562
advisories when bullseye's LTS ended, the key staying — and showed that erosion is entry
removal from records the upstream still publishes, which D16 does not forbid carrying. D110
freezes a whole key its provider stopped emitting and, past EOL, restores dropped entries from
the seed; live keys are never restored (Canonical's fix-state narrowing is legitimate), a
provider that did not run freezes nothing, and the guard keeps its strictness because a key
never disappears. The `force` input and the retirement list below are superseded, kept as the
record of why they were not the answer.

**Deferred 2026-09-23, after the #135 guard landed.** `refuseCoverageRegression`
(`internal/dbcmd/push.go:330`) takes its baseline ONLY from what is already published — the
target tag's `dev.assay.advisory-coverage` and `dev.assay.rating-counts` manifest
annotations, or, for an artifact predating those annotations, its layer unpacked once into a
scratch file and counted from real bytes (`push.go:372`–`push.go:396`). The baseline is
therefore always yesterday's coverage, and a corpus that legitimately SHRINKS has no way to
say so. `advisoryRegression` (`push.go:554`) refuses when the incoming total is 0 or below
80% of the baseline's, when any provider or ecosystem present in the baseline is absent from
the incoming artifact (`published ecosystem %q is missing`), and when any per-ecosystem count
is 0 or below 80% of its baseline. `ratingCountRegression` (`push.go:528`) skips a source the
baseline held 0 of, lets the perishable snapshots EPSS and KEV (`perishableRatingSources`,
`internal/dbcmd/dbcmd.go:1125`) shrink only while still PRESENT, refuses a perishable source
that is absent altogether, and refuses any decrease for a non-perishable source such as NVD.

**So a real retirement is refused every night until an operator intervenes.** An upstream
that stops publishing a release — a distro going EOL and its key disappearing from the feed —
makes every later nightly's artifact miss an ecosystem the published one has, which is
`advisoryRegression`'s missing-ecosystem refusal: exit 2, and again tomorrow. Confirmed
against the live registry during the 2026-09-21 review, in four steps: publish → exit 0;
publish again with one ecosystem removed → exit 2, `published ecosystem "retired" is
missing`; the same push with `--force` → exit 0; the same push again WITHOUT `--force` →
exit 0, because the forced artifact is now the baseline.

**The operating procedure, because no workflow can perform it.** (As written on 2026-09-23.
No longer true of the workflow: since 2026-11-05 `db-publish.yml`'s `workflow_dispatch` has a
`force` input that passes `--force` to `db push` for that one run; a scheduled run never does.
`docs/DESIGN.md` describes it.) Nothing under
`.github/workflows` passes `--force`: `db-publish.yml` and `db-backfill.yml` both run
`assay db push <ref>` bare, and `db-publish.yml`'s `workflow_dispatch` declares only the D110
`seed` input, never a force switch. The one-time transition is a MANUAL operator action. (1) Confirm the retirement is real — the key
is absent from the upstream feed, not merely past an EOL date on a calendar. (2) Build a full
local database on a machine with ghcr write access; the nightly-equivalent build takes on the
order of an hour and more. (3) Run `assay db push <ref> --force` once. (4) The forced artifact
becomes the new baseline, and the next ordinary nightly passes with no flag. Until step 3
happens the scheduled publish is refused daily, each time with the message naming the missing
key.

**What `--force` does not do.** It checks nothing. `dbartifact.Pack` writes the coverage
annotations from the staged database before the guard runs (`push.go:104` against
`push.go:125`) and takes no force parameter, so a forced artifact publishes exactly the
numbers it computed; force only turns `coverageCheckFailed` and the end-of-function refusal
into a `warning:` line (`push.go:486`, `push.go:460`). One forced publish therefore adopts
whatever that local build happened to produce as the floor every later build is measured
against — so it must only ever be run on an artifact whose OTHER numbers were examined first.
A build that also lost an unrelated provider, or ran with `NVD_ENABLE` unset, becomes the new
normal exactly as quietly as the retirement does.

**Retirement is data-driven, not date-driven, which is what makes a false alarm likely.** The
Fedora and Photon providers enumerate the releases they fetch explicitly in code
(`fedora.DefaultReleases`, `photon.DefaultMajors`), so an upstream EOL date alone removes
nothing — what is already stored stays stored. Red Hat and SUSE recompute their covered set
from the feed on every run (`Ecosystems: sortedKeys(covered)`,
`internal/provider/redhat/redhat.go:212`, `internal/provider/suse/suse.go:240`, D20), so a key
that flaps between two archive snapshots produces precisely the refusal a retirement does. So
does a provider switched off for a single run (`REDHAT_ENABLE`, `SUSE_ENABLE`,
`FEDORA_ENABLE` and the rest default ON in `cmd/assay/main.go`), and so does one whose fetch
happened to cover less than usual. The guard cannot tell these apart from a genuine
retirement; only the operator can, which is why step 1 above is the step that matters.

**The D108 nuance.** A mirrored openSUSE Leap key (`leapReleases` and the gap-fill in
`internal/provider/suse/csaf.go`) survives only while the same SLE codestream still carries an
entry for that package in that document, so a Leap release whose SLE codestream goes quiet
loses mirrored keys with nothing upstream having been retired. A Leap release carrying native
entries keeps its key on its own account. No other distro has that shielding.

**A `force` input on `db-publish.yml` is a stopgap, not the fix — recorded 2026-09-28 so the
question is not reopened.** Adding `inputs.force` to the `workflow_dispatch` and passing
`--force` through to the Publish step would remove steps 2–3 above: the transition would run on
the nightly's own runner, environment and token instead of an operator's machine, and a
scheduled run, where the input is always empty, would never carry the flag. That is all it
removes. It does nothing for the judgement in step 1 — the guard cannot tell a retirement from
a provider that fetched less than usual or a key that flaps between snapshots, and a one-click
override makes the wrong call cheaper, where today the hour-long local build is an accidental
brake. `--force` still checks nothing, so a night on which an unrelated provider also fell
short becomes the baseline exactly as quietly. A refused nightly is still noticed only when
someone reads the failed run. And a key that flaps needs a force each time it disappears, each
one resetting the baseline and hiding whatever else was lost in between.

**And forcing the guard open is the wrong resolution anyway, because the guard is only the
symptom.** A scan does not know in advance which image it will be pointed at, and an image of
a release whose upstream has stopped publishing still runs — the reason D108 exists. Today a
seeded nightly carries forward RATINGS only; advisories are rebuilt from what each provider
emits that day (`dbcmd.go:42`, so that an advisory upstream has withdrawn does not linger,
D16). So the day an upstream stops serving a release key, the next build holds no advisories
for it at all, and every later scan of that release reports fewer findings than the day
before — quieter, which is the wrong direction. A retirement list that merely lets the key be
absent would make the guard pass while keeping exactly that loss. The shape that honours the
principle is whole-key carry-forward: when a provider's run emits nothing at all for a key the
seed holds, that key's advisories are copied forward from the seed and frozen. D16's concern
is about keys still alive — an upstream that publishes nothing for a release withdraws nothing
for it either — so freezing a whole absent key is sound where carrying single records forward
is not. A frozen key records "frozen as of" in its provenance (D12: freshness is the
upstream's, and here the upstream stopped) and every renderer says so on the findings it
yields, the way D108 discloses a mirrored origin and D87 an EOL release. Then the guard needs
no exception — the key never disappears — and `--force` stays what it is, an emergency
override. D108 becomes the special case of this where a better substitute source exists;
freezing is the general one. It is a D-number, not designed yet: no retirement has happened,
and the first real one (Amazon Linux 2, whose EOL date has passed and whose ALAS2 feed is the
kind that can simply stop, is the likeliest) should decide the granularity — key, provider or
release — and how a frozen key is later retired for good.

**Revisit when** the first real retirement happens, and design the carry-forward from it.
A `force` `workflow_dispatch` input added before then is the emergency switch above, not this
entry's resolution. The guard is not suspected
of misfiring in normal operation: on #135's code, run 35597572338 (2026-09-21) published after
printing `ghcr.io/kun9497/assay-db:v9 carries no advisory-coverage annotation; comparing
against a baseline unpacked from its layer (1508914 advisories, 3 rating source(s))`, and run
35719130610 (2026-09-22) published with no such line, its baseline read from the annotations
the previous run had written.

---

### The 2026-09-01 performance audit — what was taken, what was refuted, what waits

A profile-driven audit of the scan and build paths (real 3.75 GB artifact, a
4,656-component stress SBOM producing 12,742 findings; pprof CPU + alloc). Baseline:
Match 660 ms / 449 MB / 4.94 M allocs per stress scan; the build's 24m47s is 98.8% five
providers. Four zero-risk items were adopted the same day: a per-Match memo for
severity.Highest (89.9% of 33,305 CVSS scorings were re-parses of already-scored vector
sets — ~7% of Match, ~200 MB less allocation, with a separator-aliasing bypass so garbage
vectors can never share a cache key), the SARIF rule help computed once instead of twice
(measured −7.7% render / −20% allocation, byte-identical), pep440's SubexpIndex linear
scans hoisted to an init-time map, and the OSV archive spooled to a temp file instead of
RAM (Ubuntu's 601 MB compressed archive was the largest single RSS item in a build; the
D64 spool shape already existed three times in-repo).

**Refuted with numbers, recorded so they are not re-litigated:** sharing one bbolt View
across a Match is worth 1.4% (28,063 txns × ~330 ns) against a freelist-pinning risk —
no; swapping json.Unmarshal for a Decoder is measured SLOWER (+10% time, +71% alloc);
`GOEXPERIMENT=jsonv2` is the biggest lever on the board (Match −25%) and is REFUSED
because it breaks Fedora's mid-body-truncation retry classification — the exact failure
that killed the 2026-08-24/25 nightlies — revisit when jsonv2 is default and the retry
classification is re-derived; dropping renderer indentation would halve renderer
allocation but changes bytes that are contract (jq, code scanning); guarding the empty
enrichment bucket saves 3.9 ms — no.

**Deferred with triggers, invariants pre-documented:** parallel Bodhi page fetches
(6m02s for 2,158 records, ~20% of build wall — the shared unsynchronised `*stats` and
per-page retry classification are the invariants); provider archive prefetch with serial
emit (emit order decides duplicate-ID winners, a measured clobbering bug in
osv/record.go's own history); batching KISA enrichment writes (~30 s, local builds only,
and batching changes which records survive a mid-run failure). **Revisit when** build
wall time actually hurts — the nightly has minutes of headroom today. The honest scan
ceiling: 59% of Match is encoding/json decoding advisory blobs, and no bug-free lever
reaches it; a schema-side fix (per-package affected slices) is D6/D13 territory and a
full rebuild.

---

### A KEV mirror fallback — deferred until the nightly actually fails on it

The KEV provider fetches CISA's catalog from cisa.gov alone. Production ops elsewhere
(the user's own CWPP pipeline, hitting this exact endpoint with curl) sees intermittent
403s from its CDN — bot-filtering on bare library User-Agents — and works around it by
preferring CISA's official GitHub mirror
(`cisagov/kev-data`, `jsonFiles/knownExploitedVulnerabilitiesCatalog.json`) with cisa.gov
as fallback. assay took the cheap preventive half of that experience (a named User-Agent
on the request, 2026-08-31) and deliberately NOT the mirror-fallback half: this
project's nightly has zero observed KEV fetch failures (the one provider that HAS bitten
the nightly is Fedora Bodhi, connection reset, 2026-08-24), kev.go already carries the
D58 retry/backoff, and a fallback path costs a second URL seam, ordering tests, and a
mask-prevention warning for a failure never seen here. If it ships, order it cisa.gov
first, mirror second — the mirror commits only when the catalog changes and can lag —
and warn loudly on every fallback use so a long-dead primary cannot hide behind it.

**Revisit when** the nightly db-publish fails on the KEV fetch for the first time.

---

### The freshness one-liner and six dead Amazon extras topics

**Resolved 2026-10-02 as D113.** The Amazon provider's `DataAsOf` is now the oldest among
its *active* repositories: an extras topic whose updateinfo has published nothing for more
than two years is closed and does not set the floor, while the core repository is never
closed, so a core that goes quiet still drags the date down — the one failure this
stalest-wins rule exists to catch. `db status` lists which topics are closed. The
2023-09-25 date below was `selinux-ng`'s own closed topic; the next nightly build moves the
artifact's `data-as-of` to core's own date now that the six dead extras topics no longer
set it.

**Investigated 2026-08-27.** `assay db update` printing "upstream data as of 2023-09-25"
is GENUINE data, not a defect: six AL2 extras topics (selinux-ng, ruby2.6, postgresql11,
mono, httpd_modules, golang1.19) have published no ALAS advisory since exactly that date —
selinux-ng's single lifetime update, 2023-09-25T22:00:00Z, is the corpus minimum — while
every other feed is current within days (live-checked across all 75 Amazon sub-feeds, 18
OSV zips, Red Hat, Oracle, SUSE). D12's stalest-wins rule, applied once inside
amazon.Fetch's fold and again across ~20 providers, lets one near-dead add-on channel set
the single number for a ~427,000-record artifact that is days-fresh everywhere else.
`db status` already discloses the per-provider truth.

**Done 2026-08-27** (the trigger-audit round — "next time pull.go is open" fired the same
day it was written): `db push` now records which source set the floor in a
`dev.assay.data-as-of-source` annotation, and `db update`'s line reads "upstream data as
of 2023-09-25 (stalest source: amazon; per-source dates: assay db status)". The date
itself is unchanged — D12's floor stays the floor — and artifacts published before the
annotation keep the bare line rather than an empty attribution.
### ~~Ubuntu findings carry no fix state~~ — resolved in D85

D52 distinguishes "the vendor will never fix this" from "no fix yet" and D53 brought Ubuntu
in, but every Ubuntu finding reports `unknown`. On a real ubuntu:22.04 scan that is all 104 of
them, while grype marks **15 as wont-fix** on the same image.

**Why.** Not a bug in the matcher. OSV's Ubuntu export carries no fix-state field at all;
grype gets it from Canonical's Launchpad CVE tracker through vunnel, where the state is a
per-package pocket annotation rather than anything OSV represents. D17's discipline is why
the finding says `unknown` rather than guessing, and that is the right answer for the data —
but the information exists and assay is not reading it.

**Resolved 2026-08-21 (D85), and the D1 question answered itself smaller than posed.**
Neither of the two options this entry weighed was taken: not a second provider (Ubuntu's
OSV records carry no aliases, so D25 grouping had nothing to join on) and not a
replacement. The OSV provider itself consults the tracker at conversion and stamps
`Range.FixState` on fix-less mainline ranges — the D52 seam Red Hat and SUSE already
write, zero new render/gate code. The tracker is fetched by shelling out to `git`
(Launchpad's cgit refuses snapshots; the Security API bulk-syncs in ~33h and cannot
bootstrap) — the project's first build-time tool dependency, db build only, D14 untouched.
Result: grype parity exact on ubuntu:22.04 (the same 15 wont-fix pairs, 8 CVEs).

---

### ~~A whole-project QA pass before anything is called finished~~ — first pass run 2026-08-19

**Run when the architecture table filled in** (D70 made every cell bold), as five parallel
auditors over the four defect classes this entry names, each finding carrying the exact
one-line mutation that would prove it, verified in isolated worktrees against the FULL suite
— the cross-slice requirement, mechanized.

**Results: 25 findings, 9 verified by mutation, every verified one real (0 false alarms).**
The confirmed gaps, all closed the same day by tests that turn those exact mutations red:
`Unread.Failed` unheld on the jar arm (a corrupt .jar exited 0 under `--fail-on-incomplete`);
the OSV zero-record guard held for Alpine only; NVD's emit error swallowed (a store-write
failure during `db update` reported success); the four D68 comparers' REGISTRY wiring
untested (the seventh instance of helper-covered-nothing-calls-it — `"RubyGems": SemVer{}`
survived); `--db-max-age` parsed and dropped; knvd's URL tie-break; D3's `upstream`
identifiers and D41's source-version comparison unheld on the consumer side; one substring
assertion in the test written for the substring-assertion class.

**Round 2 (2026-08-20) closed all 14 of round 1's leftovers test-only (#65).** Round 3
(2026-08-22) swept the D77–D87 surface: 24 findings, the 12 high/medium adversarially
verified by mutation in isolated worktrees — and **12 of 12 survived**, every one a real
unheld guard (the EOL slug table, D52's fixless-only stamping invariant, Oracle's stream
unescape, D12's stalest-wins, two D20 coverage writes, lookupEOL's DistroID half among
them); all 12 closed test-only (#76). Round 4 (2026-08-26) closed all 12 leftovers test-only (#83) — and found that round 3's
journal misrecorded its own verification: two matcher findings (D80's streamMatched
empty-vs-empty among them, a high) were logged as verified but never actually closed by
#76; the round-4 agent derived its working set from #76's real diff instead of the
journal, which is now the recorded rule for future rounds. Round 5 (2026-08-27) swept
D93-D101 (the differential-institutionalization, the five boutiques, Hummingbird, Bitnami,
the two extras/marker slices and the DataAsOf-attribution fix) and closed **17** unheld
guards test-only (#98) — the largest round yet, run with read-only analysis agents
proposing candidate mutations in parallel while the main loop applied, verified and wrote
every test single-writer (the one-writer-at-a-time rule). All 17 confirmed red under their
own mutation before the round closed; two first-draft fixtures passed without catching
(an arch counter swap that was symmetric at 1+1, a BellSoft comparer test whose version
pair happened to agree under both APK and RPM) and were repaired until they genuinely
caught — the round-3 "named the right thing, could not fail on it" trap, avoided by
verifying delete-goes-red on every one. Highlights: a whole distro family (BellSoft
Hardened Containers) was never driven through Match so its comparer type was unchecked;
PullSeed carried its own untested copy of the freshness-attribution line; the DataAsOf
tie-break determinism the code comment promised had no fixture with an actual tie. QA
backlog: empty. The original entry follows.

**Why this is written down rather than assumed.** Every slice in this project has shipped
with its own tests and its own mutation round, and mutation testing still found real defects
in four of them — including two where the helper was covered and the wiring that calls it was
not, which no per-slice review caught because each slice's tests looked complete on their own.

**What it should cover, based on what has actually broken here:**

- **Wiring, not helpers.** The recurring defect: a function tested in isolation and nothing
  asserting anyone calls it. Four instances so far (the failure-path timing report, the
  store-split value reaching the table, the SARIF not-evaluated rule declaration, the
  `Ecosystems` entry).
- **Substring assertions.** Documented twice in CLAUDE.md and hit twice more since, once in
  the test written to catch that very class.
- **Cross-slice interaction.** Every mutation round so far has been scoped to one package.
  Nothing has tried mutating one slice's code and running another's tests.
- **The exit-code contract end to end.** D11 fixes 2 > 1 > 0, and each gate was tested
  against its own flag rather than against the others.

**Revisit when** the feature set stops moving. Doing it mid-slice would measure a shape that
is about to change, and the value is in the sweep being whole.

---

### The Docker daemon as an image source

`assay` reads images from a registry, a `docker save` tarball, and an OCI layout directory.
It does not talk to the Docker daemon.

**Why deferred.** Measured: importing `go-containerregistry/pkg/v1/daemon` takes the linked
dependency count from **9 modules and 46 packages to 27 and 114** — it pulls in the moby
client and its transitive tree. That is a large increase for a vulnerability scanner, whose
own dependency graph is part of what it asks users to trust, in exchange for the one source
that has a workaround: an image already present locally reaches `assay` through
`docker save`, which the tarball source reads.

**Revisit when** someone has an image they cannot `docker save` — a large one where the
round trip through disk is the bottleneck is the realistic case — or when the daemon
package's dependency tree shrinks.

**Groundwork.** `source.Open` dispatches on a scheme prefix, so a `docker:` prefix and one
more case is the whole change. Nothing downstream of `source.Image` knows where layers came
from.

### ~~Failing a scan when coverage is partial~~ — resolved in slice 4

`--fail-on-incomplete` exits **2** when any package went unevaluated or any check could not
be completed. Exit 2 rather than 1 because D11 already reserves it for a result that cannot
be trusted, and that is exactly what partial coverage produces; it therefore also beats
`--fail-on` when both apply.

It fires on `NotEvaluated > 0 || IncompleteChecks > 0` rather than on the first count alone.
The narrow reading was tried and rejected on a built case: a scan where every package is
checked but one advisory cannot be judged prints "this is NOT a clean result" and would have
exited 0 with the flag set — the report contradicting the verdict, which `Summary`'s own doc
comment forbids.

The gate is opt-in, so the default behaviour is unchanged: uncovered packages are still
counted and named under "Not evaluated" and a scan that does not ask for the gate still
exits on findings alone. The objection that deferred this — one unparseable version breaking
a build — is answered by making it a flag rather than the default.

---

### KISA/KNVD as an independent matching source

Currently scoped as **enrichment only**: a finding already matched through OSV picks up
its Korean description, KISA severity, and KNVD link by joining on CVE ID. KVE entries do
not produce findings of their own.

**Why deferred.** Many KNVD advisories describe domestic commercial software in prose
("한글 2020 버전 x 이하") with no ecosystem, no purl, and no package name. Matching those
is CPE-style *product* identification, not package matching — a second matcher plus a
cataloger that can report installed products rather than packages. It is also a poor fit
for the current targets: container images and source trees do not contain 한컴오피스.

**Revisit when.** Targets expand to hosts or workstations, or when KNVD coverage of
server-side and open-source software proves substantial enough to matter on its own.

**Groundwork.** `Advisory.Source` records which provider supplied a record, and
`Advisory.Aliases` plus `Advisory.Upstream` are read together — both, because OSV 1.7 puts the
CVE link in `upstream` and reading only one field makes a join fail silently (D3).

That pair was originally justified as carrying "the CVE↔KVE mapping". It does not: measured
2026-08-02, KNVD's public search returns nothing for `KVE-2024-0771` or even the bare string
`KVE`, while the same search finds a CVE (control). KVE numbers are real and third parties
cite them, but no public record resolves one, so there is no KVE side to map to. D3 is
unaffected — reading both fields was independently confirmed necessary inside OSV itself, Go
records carrying the CVE in `aliases` and Alpine records in `upstream`.

---

### Malicious-package reports (`MAL-*`)

OSV carries `MAL-*` records — reports that a package **is** malware, not that it contains a
vulnerability. They are dropped at ingestion (D15).

**Why deferred.** Not because they are unimportant — an actively malicious dependency is
more urgent than most CVEs — but because they are a **different finding class** and slice 1
is not the place to design a second one. Measured against 4,000 sampled records:

- **No severity, ever.** Zero of 4,000 carried a `severity` field, so `--fail-on high` has
  nothing to compare against.
- **No fix, ever.** One of 4,000 had a `fixed` event; the rest are `{"introduced": "0"}`
  with no upper bound, meaning *every* version is malicious. There is no "upgrade to 1.2.4"
  to report.
- **Volume.** 216,865 of npm's 223,869 records. Ingesting them takes the slice 1 database
  from ~86 MB to ~430 MB.

**What supporting them properly would mean.** The verdict is categorically different — not
"a vulnerable version is installed, upgrade it" but "this package is malware, remove it and
assume compromise." That implies:

- A separate finding class with its own presentation, not a severity row in the CVE table
- Its own gating, since severity-based `--fail-on` cannot express it. A malicious package
  arguably fails the build unconditionally
- Surfacing `database_specific.iocs` where present — indicators such as attacker-controlled
  domains. This is incident-response data with no analogue in a CVE finding: it tells you
  what to search your egress logs for. Note it is sparse; a `MAL-2024-*` sample carried none
- Handling `withdrawn` records, which appear here at a higher rate than in vulnerability
  data (52 of 4,000 sampled)

**Revisit when.** Slice 4 has established how findings are reported, so a second class has
something to slot into. Worth pairing with the design work rather than bolting on.

**Groundwork.** `Advisory.Kind` is stored from slice 1 onward, so enabling this is a
provider filter change rather than a schema change. `withdrawn` filtering (D16) already
applies to both classes.

*Note: the upstream source is `ossf/malicious-packages`, aggregating findings from vendors
such as Checkmarx. Provenance is in `credits`.*

---

### ~~Debian package support~~ — resolved in slice ⑪ (D40–D42)

First container slice covers Alpine only.

**Why deferred.** Each distro costs a `Comparer` plus an ecosystem mapping. Alpine's
version scheme (`-rN` suffixes) is the simplest of the three, so it proves the whole OS
package path — purl → distro release → `Alpine:vX.Y` lookup → apk comparison → finding —
at the lowest cost. Debian's `epoch:upstream-revision` scheme and Ubuntu's ESM/backport
representation are additional work on a path already known to function.

**Resolved 2026-08-07 as D40–D42.** The trigger fired, and the decisive question — whether
Debian has Red Hat's backport problem — was answered by measurement: it does not. Debian
encodes the backport in the version (`7.74.0-1.3+deb11u10`), and 169,282 (CVE, source,
release) triples joined against Debian's own tracker disagree zero times.

The groundwork held. `Package.Source` already carried a `Version` field, which turned out to
be exactly what D41 needed — a binNMU rebuilds a binary without touching the source, so 13–15%
of Debian packages carry a source version that differs from the binary one, and OSV's
advisories are written against the source.

**Ubuntu did NOT come with it**, and now has its own entry below.

---

### ~~Ubuntu package support~~ — resolved in slice ⓲ (D53)

**Why deferred.** Not the version scheme — the dpkg comparer D40 added handles Ubuntu
revisions (`2.4.4-2ubuntu17.10`) unchanged. Two other things.

OSV keys Ubuntu as `Ubuntu:24.04:LTS`, and its Pro and FIPS lineages —
`Ubuntu:Pro:FIPS-updates:18.04:LTS`, `Ubuntu:Pro:20.04:LTS` — describe the **same release**. A
release-only ecosystem key cannot separate them, so a scan of an ESM-patched system would
match the non-ESM lineage's fixed versions and report it vulnerable. That is a systematic
false positive, and D6's "the release is in the key" is not enough on its own; the key has to
carry the lineage too, which is a decision about what an ecosystem key means rather than a
line in the distro mapping.

The corpus is also 6.03 GB unpacked against Debian's 254 MB, so the provider would have to
stream rather than parse records whole.

Both of those numbers were wrong when this was written, and the correction changes what the
work is. Debian's was quoted as 383 MB — an on-disk figure inflated by 4 KB allocation
blocks against a 4 KB mean record, not the 254 MB the content actually weighs. And the cost
is not `versions[]`: those are 23.2% of Ubuntu's bytes against 49.5% of Debian's, so Ubuntu's
are proportionally SMALLER. What multiplies is affected entries per record, 38.9 against 3.4,
because each record lists one per (lineage × release × binary package). Dropping the lineage
entries is therefore both the correctness decision and the size one — see D53.

**Resolved 2026-08-10**, by taking the measurement this entry asked for — which reversed the
direction it predicted.

The entry expected a false positive. Of the (CVE, package) pairs at one release carrying both
a mainline and a lineage fixed version, **67 of 67 differ and 67 of 67 have the lineage version
sorting strictly higher**: Canonical appends `+FipsN` to the identical base version and dpkg
orders a `+`-suffixed string above the string it extends. So mainline is always the lower bar
and the error is a **silent false negative** on a FIPS host, not a false alarm — 72 of 136
triples on a real 22.04 image and 14 of 23 on 24.04, every one in that direction and none in
the other. The false-positive case the entry describes could not be tested at all: 22.04 has
not left standard support, so no ESM-infra record exists yet to check against.

D53 keys mainline only and reports a lineage-built package as not evaluated, detected from its
own version suffix — the one signal that survives, because Canonical's documented way to build
a FIPS or ESM image deletes every config file an attachment writes while leaving the patched
binaries in place. See D53 for why that makes Ubuntu's detectability worse than RHEL's rather
than better, and for how the 6.03 GB corpus is cut down at ingestion.

**Two gaps remain open and are recorded rather than closed:**

- **Realtime and Nvidia-BlueField.** Those lineages differ by package NAME
  (`linux-realtime`, `linux-bluefield`), not by a version suffix, so D53's detector cannot see
  them. A container image ships no kernel, so this is a host-scan gap. Revisit if assay ever
  scans a live host's `/proc`, or if a name-based rule earns a measurement.
- **No lineage image was ever tested.** Every number above compares a confirmed-mainline
  image's versions against lineage thresholds, because no Pro/FIPS image is anonymously
  pullable — they ship only behind a paid marketplace subscription. The detector rests on
  Canonical's advisory data and syft's regex, never on an observed installed package. Revisit
  if such an image becomes reachable.

---

### ~~RHEL-family package support~~ — resolved across slices ⓫–⓭ (D43–D50)

**Why deferred.** Two independent obstacles were recorded. Reading the package list means
parsing `/var/lib/rpm/*`, a binary database — BerkeleyDB on older releases, SQLite on RHEL 9+
— which needs a pure-Go rpmdb parser. Separately, Red Hat backports fixes, so upstream
version comparison produces false positives without Red Hat's own fixed-version data.

**The second obstacle was wrong as written, measured 2026-08-07.** Red Hat's OSV export
carries native NEVRAs, not upstream versions. All 588,150 fixed events across the 21,851
records carry both an epoch and a release; 95.8% carry `.elN` and the residual are RHEL 3–5
records in the older uppercase form, which also carry both. There is no upstream-shaped fixed
version anywhere in the archive.

```
RHSA-2024:4312  CVE-2024-6387 (regreSSHion; upstream fixed in 9.8p1)
  ecosystem "Red Hat:enterprise_linux:9::baseos"  package "openssh"
  fixed: "0:8.7p1-38.el9_4.1"
```

The upstream version is untouched by the fix and the whole backport lives in the release
field — the same mechanism that let Debian pass its own gate. Checked against a real
`ubi9` image, every patched package reads as fixed: `openssl-libs 1:3.5.5-6.el9_8` against a
maximum advisory fixed of `1:3.5.5-4.el9_8`, and the same for `glibc`, `systemd-libs` and
`libxml2`. The systematic false positive the obstacle predicted does not reproduce.

**The first obstacle is real but cheaper than assumed**, which is why the inventory half
shipped. See D44 — a scanner only ever enumerates the database, so the hash index that makes
rpm's own read-only BerkeleyDB backend 850 lines of C is dead weight.

**Three different obstacles replace the one that was wrong, and they still gate matching:**

- **The OSV Red Hat feed is errata-only.** Zero of the 588,150 affected entries lack a fixed
  version, so "affected, will not fix", "fix deferred" and "out of support scope" cannot be
  expressed at all. Red Hat's CSAF VEX feed carries 62,983 CVEs against OSV's 23,668 —
  **39,372 CVEs exist only in VEX, 19,341 of them from 2023 onwards**, and in two independent
  samples 37–43% of those name a base-OS RPM as `known_affected` with no fix available. A
  scanner built on this feed alone reports every one of them clean. That is the silent
  false-negative class this project exists to avoid, and it is why D43 emits no RHEL findings.
- **The ecosystem key cannot be derived from an image.** 903 distinct keys across mainline,
  `rhel_eus`, `rhel_aus`, `rhel_tus`, `rhel_e4s` and per-minor variants, with repository
  granularity below that (`::baseos`, `::appstream`, `::crb`, `::realtime`, `::nfv`). 53.1% of
  (CVE, package, major) groups span more than one key and 29.7% resolve to a *different* fixed
  version depending on which is chosen. `/etc/os-release` gives the minor version but the
  support channel is a subscription attribute with no filesystem representation. The keys also
  come in five shapes, and RHEL 10 uses the bare three-part form
  (`Red Hat:enterprise_linux:10.2`) that a parser written for the common one drops silently.
  Unrelated products share the namespace (`Red Hat:openstack:10::el7`,
  `Red Hat:jboss_enterprise_application_platform:6`, 9,118 entries), so a prefix match on
  `Red Hat:` pulls them in.
- **The modularity label is absent from the archive.** All 588,150 purls are bare — no
  qualifiers of any kind — and the stream name is not recoverable from the version string,
  which encodes only the platform build and a context hash
  (`1:20.20.2-2.module+el9.6.0+24220+c44c288d`). 19.1% of mainline groups are module-tagged and
  modules cause 69% of the residual fixed-version ambiguity that survives restricting to
  mainline keys. `('CVE-2021-20291', 'buildah', '8')` resolves to two fixed versions from two
  streams of `container-tools`; taking the higher is a systematic false positive and taking the
  lower is a false negative.

**~~AlmaLinux and Rocky Linux are not the easier path~~ — the whole RPM family is resolved:
Rocky in D71, AlmaLinux in D72, Amazon Linux 2/2023 in D73, Oracle Linux 5–10 in D74, Fedora
in D75, and SLES plus openSUSE Leap in D77 (over D76's ndb backend). Tumbleweed is refused by
name — rolling, no release axis to key on.** Both keyed on the major version only — three
keys each, derivable from `/etc/os-release` — which is genuinely simpler. Neither Alma nor
Rocky survived the rest, at the time:

- ~~**AlmaLinux carries zero `aliases` and zero `upstream` fields** across all 5,494 records.
  Every CVE reference is in `related`, which OSV defines as explicitly *not* an alias. Under D3
  as written, AlmaLinux yields **0 CVEs** and the D25 rating join produces 0 matches. It also
  has no severity data at all (0% CVSS coverage, against Red Hat's ~84%), so under D17 every
  Alma finding would land in `unknown` and never trip `--fail-on`. Reading `related` is a
  semantic change to the join, and therefore its own decision.~~ **Resolved in D72**, on top of
  the two decisions D71's research banked for exactly this: `related` joins the CVE read,
  scoped to distro-authored records (5,606 records measured 2026-08-19, CVE reachable through
  `related` on every one), and a summary's leading severity word ("Important: openssh security
  update") is stored losslessly as a `VENDOR_WORD` severity entry and banded by
  `internal/severity` — Critical/Important/Moderate/Low, the RHSA convention Alma's own ALSA
  summaries inherit byte-for-byte. Both were implemented WITH Alma, not before it; Alma is the
  record that could not ship without either.
- ~~**Rocky Linux's export is too incomplete to ship.**~~ Median 0.29 coverage of Red Hat's
  runtime package set, 83% of shared (CVE, major) groups missing at least one runtime package,
  only `curl` named for CVE-2023-38545 where Red Hat and Alma both name `curl`, `curl-minimal`,
  `libcurl` and `libcurl-minimal` — and **no record whatsoever for CVE-2024-6387**. **Shipped
  anyway in D71**: the same gap is still there, disclosed rather than closed — a `rockylinux:`
  target now exits 0 on a verdict documented as clean-of-what-Rocky-published, not clean.
- Alma also writes module builds as `module_el8.5.0+119+9a9ec082` where Red Hat and Rocky write
  `module+el8.5.0+12582+56d94c81`. That no longer matters for matching AlmaLinux itself — D72
  routes `almalinux` to Alma's OWN archive (`AlmaLinux:N`), not Red Hat's or Rocky's, so nothing
  compares Alma versions against another distro's advisory versions — but it is still why
  routing stays on `/etc/os-release` `ID` (`rhel` / `almalinux` / `rocky`) rather than on the
  shared `elN` release string, and why D71's module-build match-time guard (RPM-comparer-gated,
  not ecosystem-gated) had to recognize both spellings from the start: AlmaLinux's own feed
  carries `module_el` builds exactly as Rocky's carries `module+el` ones.

**Resolved. The inventory landed in ⓫ (D43–D46), the advisory data in ⓬ (D47–D49), and
matching in ⓭ (D48, D50) — `assay scan ubi9` now produces findings, and
`--fail-on-unfixable` gates on the ones nothing can fix.**

**The advisory half was resolved in slice ⓬ (D47–D49).** Red Hat's CSAF VEX feed is
ingested: 67,261 documents yield 28,907 advisories and 1,918,779 affected entries, 1,278,384 of
them with no fix available. It cost no new dependency. See the roadmap's D47–D49 and
the README's slice ⓬.

Note that the "VEX" in *VEX and ignore rules* below is a different thing: that entry is about a
consumer supplying VEX to suppress findings, this one is about a vendor publishing
affectedness.

**Still deferred.** Only OVAL v2 as a second opinion (it covers RHEL 5–9 and has no RHEL 10,
so it could never be the primary source), and closing the EUS/AUS/E4S divergence rather than
disclosing it, which needs a channel signal no image carries. Every distro this entry
originally named is off this list — see D71 through D77 — and openSUSE Tumbleweed was never
on it: rolling releases have no release axis to key on, so it is refused by name rather than
deferred.

**~~Oracle Linux itself still owes one decision~~ — the lineage half is resolved in D79.**
Ksplice- and FIPS-lineage fixed EVRs are dropped at ingestion (12,174 measured, counted in
the stats line) and an installed lineage package is reported not evaluated by the matcher,
Ubuntu-D53's shape with Oracle's own two markers (`.ksplice<N>.` in the release, `_fips`
ending it — both measured across the full corpus, and the marker copies in the provider
and the matcher carry cross-referencing comments because they must not drift).

What remains is the train question, now a third smaller and better characterized. D74's
first ingestion dropped 43,123 affected entries (169,585 ambiguous (CVE, major, package)
groups); D79's lineage filter recovered 10,502 of them — 24.4%, openssl's entire ambiguity
among it, because a lineage EVR colliding with the mainline fix made D74's guard throw both
out. Post-D79 the guard drops 32,621 entries across 158,119 groups, and the composition was
measured (2026-08-20): kernel* packages are 83.4% of the GROUPS but only 40.7% of the
ENTRIES; perf/bpftool/python-perf (~790 entries) are kernel-train artifacts by another
name; and the biggest non-kernel names — nodejs (106), postgresql (87), qemu (90) — are not
a UEK problem at all but MODULE STREAMS re-fixing the same CVE per stream, i.e. the
MODULARITYLABEL deferral D71 decision 3 already records. The genuinely open question is
narrower than it looked: train-aware matching (or keeping the earliest fix) for the
kernel-and-kin remainder, which only pays off on host/rootfs scans — container images ship
no kernel. Conservative direction meanwhile (no wrong-train match), unchanged.

**D144 (2026-10-26) took everything outside the kernel family.** A non-kernel group with
several fixes is no longer dropped: its fixes are cut into trains (`epoch:version` and the
release's leading number) and each record carries a window per train it is the lowest fix of
(9,090 groups on the 2026-10-26 archive, openssh, glibc and 389-ds-base among them). What
stays dropped is the kernel family: `kernel*`, the seven names built from a kernel's own source
(bpftool, perf, python-perf, python3-perf, libperf, rtla, rv), and any group with a UEK build
among its fixes (179,104 groups). The same windows would serve UEK's trains, but they
change a verdict on every Oracle kernel a host scan reads, so they wait for the trigger below.

**Revisit trigger:** a host/rootfs scan user appears — the kernel-train remainder is the
only part left. The module-stream slice of the remainder went to MODULARITYLABEL matching
when it started (D80; Oracle's stream attachment lands in D81), which is the second trigger
firing.

**The five decisions this research forced now live in D71**, not here, because the next
distro slices reuse them: reading `related` for CVE joins, scoped to distro-authored records;
storing a losslessly-kept vendor severity word alongside an NVD join; dropping and counting
module builds instead of stream-matching them; treating OSV as the primary feed where it
exists; and SLES staying behind `ndb`. D72 (AlmaLinux) is the first slice to actually spend
the first two of those five — see D72 in the roadmap.

**The `ndb` half of that list was resolved first — D76 reads the format.** Modern SLES/BCI
images could not be catalogued at all, measured independently of any advisory question; that
justification for deferring `ndb` no longer held once measured, so the backend was built and
verified against a real `registry.suse.com/bci/bci-base` image (138 packages, 0 skipped — see
the roadmap's D76 entry for the full verification). D76 was cataloging only, on purpose; the
advisory half — SUSE's own CSAF VEX feed, and the `sles`/`opensuse-*` ecosystem keys and
comparer routing it needs — is resolved in D77, closing the RPM family entirely.

---

### ~~Whether the published artifact carries the Red Hat data~~ — resolved in slice ⓰ (D51)

**It does.** `db push` publishes whatever the database holds, and there was nothing to add:
the feed is TLP:WHITE on all 67,261 documents, so unlike KISA (D29) there is no strip step.

Measured 2026-08-07 on the same machine, with the concurrent delta in place:

| | without Red Hat | with |
|---|---|---|
| artifact download | 20.9 MB | **28.7 MB** |
| database on disk | 512 MiB | 1.07 GB |
| `db build` wall clock | ~10 min | ~28 min |

The download is what a user feels, and 8 MB more for the only source that can say a package is
affected and will not be fixed decided it. `REDHAT_ENABLE` now defaults ON to match, because a
default disagreeing with the artifact would make `db build` and `db update` produce different
databases and `db push` refuse the narrower one. See D51.

---

### ~~The VEX archive lags its own change feed~~ — resolved in slice ⓯

**Why deferred.** The provider reads the one full archive `archive_latest.txt` names, and
nothing else. Red Hat rebuilds that archive on its own schedule, and individual documents
change in between — so a database built from the archive alone is behind by up to a day, and
sometimes more.

Measured on the ubi9 differential (2026-08-07): grype found 3 findings assay did not, all from
two CVEs whose documents were created on **2026-08-06**, the day after
`csaf_vex_2026-08-05.tar.zst` was built. `changes.csv` timestamps them
`2026-08-06T03:46:10` and `2026-08-06T12:51:52`, `index.txt` lists them, the per-document
endpoint serves them — and neither is in the archive. That is 3 of grype's 418 findings, 0.7%,
and the whole of the divergence between the two tools on that image.

**The mechanism to close it already exists upstream.** `changes.csv` is 3.4 MB and lists every
document with its last-modified timestamp; `index.txt` lists every path. Fetching only the
documents modified after the archive's own date would close the gap for a bounded number of
extra requests. The provider already parses the archive date out of its filename for D12, so
the comparison point is in hand.

**Resolved 2026-08-07.** `changes.csv` was read after the archive (until D129 reversed the
order) and every document newer than the archive's own date is fetched individually. Only a
404 is survivable — a document withdrawn
between `changes.csv` and `deletions.csv` being written is a race, and everything else fails
the build rather than closing part of the gap and looking complete. **Since D129 (2026-10-21)
the delta runs first** and the archive walk skips every document the delta fetched: a document
corrected to nothing affected leaves no record, where last-write-wins on top of the archive
had left the stale one standing (2026-10-20 external review, #5). A listed-but-gone document
still keeps its archive copy.

**What is NOT handled, and the measurement that says why.** A document present in the archive
and DELETED afterwards still gets ingested: deleted paths are removed from `changes.csv`, so
only `deletions.csv` names them, and that file is 15 MB and 280,953 rows. Measured against the
2026-08-05 archive there was **exactly one** such deletion, and about 30 a month. The exposure
also closes on its own — the next archive rebuild drops the document — so the window is one
archive cycle for roughly one record. Revisit if that ratio changes, or if the store ever gains
a reason to download `deletions.csv` anyway.

Note the interaction with *Checkpointing a long sync*: the delta pass is the part that would
want resuming, not the archive read.

---

### ~~Red Hat's fix state is collapsed to "there is no fix"~~ — resolved in slice ⓱ (D52)

**Why deferred.** CSAF distinguishes remediation categories that this provider does not keep.
Archive-wide there are 22,289 `no_fix_planned` and 16,935 `none_available` remediations, and
grype surfaces the same distinction as `wont-fix` versus `not-fixed`. On the ubi9 differential
grype's 415 shared findings split **404 `not-fixed` / 11 `wont-fix`**; assay reports all 415 as
"no fix available".

The two mean different things to a reader. "Red Hat has decided not to fix this" is final and
the only remaining moves are mitigation or removal; "no fix yet" is a reason to watch the CVE.
Collapsing them loses an action, not just a label.

**Why it was deferred.** D48 chose the OSV range shape — an `introduced` event and no `fixed`
one — precisely because it needed no schema change, and that shape had nowhere to put a
reason. Carrying it meant a store change that D5 turns into a schema bump and a rebuild, and the
revisit trigger was "when the store next changes shape for another reason".

**Resolved 2026-08-10**, and not by that trigger — nothing else wanted a schema change. It was
done on its own merits once the cost of leaving it was measured against the cost of moving: a
rebuild for everyone, against a distinction that turns out to apply to **every** unfixable Red
Hat finding rather than to a fraction of them.

The number that decided it was coverage, not the split. Of the 1,282,093 mainline
(CVE, ecosystem, package) tuples with no fixed version in the 2026-08-09 archive, every single
one is named by a `no_fix_planned` or `none_available` remediation — zero carry neither. Had a
large fraction been uncategorised, most findings would have stayed "no fix available" whatever
the schema did, and the rebuild would have bought a label for a minority.
`stats.UnfixableUnstated` counts that bucket on every sync, so the day it stops being zero is
visible rather than inferred.

The field went on `advisory.Range` rather than on the advisory, because a package can be fixed
on one release and permanently affected on another and both ranges are emitted side by side.
The gate is a scope on the existing flag — `--fail-on-unfixable=wont-fix`, following D36's
`--fail-on-incomplete=target` — so no existing CI changed behaviour. See D52 for the tie-break
on the 179 packages Red Hat tags both ways, and for why `fixed` is derived rather than stored.

---

### ~~The BerkeleyDB rpm backend~~ — resolved in slice ⓮ (D44)

**Why it was deferred.** RHEL 8, Amazon Linux 2 and their rebuilds keep the database as a
BerkeleyDB hash file (`Packages`, magic `0x00061561`) rather than SQLite. Those images exited 2
with the backend named, which was honest but not support.

**Resolved 2026-08-07.** Roughly 300 lines, no dependency, on D44's reasoning a second time: a
scanner only enumerates, so the hash function is never computed, the bucket array is never
consulted, and the nineteen btree indices beside the file are never opened.

The cost of leaving it was measured before it was closed — grype found **504 findings on a real
ubi8 image where assay found none**, because the format refusal came before any matching. The
reader was then validated against that same image: 183 packages, all 183 shared with syft,
syft's only extras being the two `gpg-pubkey` keyring entries this build filters, and zero
source-name disagreements.

Both inline (`H_KEYDATA`) and off-page (`H_OFFPAGE`) values are read. anchore/go-rpmdb handles
only the second, and on every image measured the sole inline data item is the reserved key-0
counter — safe today, not guaranteed by the format, and a package small enough to fit on a page
would otherwise vanish silently.

**Big-endian databases are read too.** BerkeleyDB writes its integers in host order and s390x
is a supported RHEL platform, so the magic doubles as the byte-order probe rather than
little-endian being assumed.

**ndb, the third format (openSUSE and SLES only), is read too — as of D76.** It was left
unread here for the same reason ndb stayed off D44's list: no SUSE advisory source existed for
it to serve. That justification stopped covering the cataloging half once measured — modern
SLES/BCI images could not even be catalogued, independent of any advisory question — so D76
built the backend; those images now scan to completion and are reported not evaluated, the
same way every other unrouted RPM family already is, rather than exiting 2 before the package
database can even be opened. There is still no SUSE advisory source; that half is unchanged.

---

### Detecting a RHEL EUS/AUS/E4S host from its package versions — **measured and rejected**

**The idea.** D53 closed Ubuntu's lineage problem by detecting the package BUILD rather than the
entitlement: an installed `+esmN` or `+FipsN` version is baked into the package database and
nothing can purge it. RHEL looks like it offers the same handle — EUS builds carry a
minor-qualified release string (`.el8_6`) where a mainline build carries a bare one (`.el8`) —
which would close D47's known hole: an EUS host is currently quoted mainline fixed versions.

**It does not work, and the reason is that the suffix means something else.** Measured over the
2026-08-09 CSAF archive with the provider's own parsing rules, `.elN_M` marks a z-stream rebuild
against a released minor — something mainline does constantly:

| channel | bare `.elN` | minor `.elN_M` |
|---|---:|---:|
| mainline (4,519,290 entries) | 31.3% | **61.7%** |
| EUS family (1,468,830) | **10.0%** | 89.9% |

The mainline share rises with the major: **92.6% on RHEL 9 and 97.8% on RHEL 10.** A detector
keyed on the suffix would refuse to evaluate nearly every current RHEL 9 and 10 package — and a
stock UBI image, which is indisputably mainline, already carries it on 24–30% of its RPMs
(55 of 185 on ubi8:8.9, 44 of 183 on ubi9:9.3).

And it would still miss what it exists to catch: **10.0% of genuinely entitled EUS-family builds
carry a bare suffix**, in every channel measured and not only in old data — CVE-2025-53057 ships
`java-1.8.0-openjdk-1:1.8.0.472.b08-1.el8` on `rhel_eus_long_life:8.4`.

So it fails in both directions at once. That is the mirror image of D53's Ubuntu result, where
the marker collided with mainline zero times in 67 of 67 measured groups. The techniques are not
transferable, and the reason is worth keeping: Ubuntu's marker names a PRODUCT LINE, RHEL's
names a REBUILD OCCASION that every product line shares.

**What the hole actually costs, now that it is measured.** Of 155,549 (CVE, package, major)
groups where mainline and a channel give different fixed versions, mainline sorts HIGHER in
**149,726 (96.3%)**. So today's mainline-only matching mostly over-alarms an EUS host — it
demands a version that channel never needed to reach — which is the loud direction this project
prefers, and D47's stderr note is the right handling for it.

**The 1.3% is the part that is not settled.** In 2,001 groups the channel's fixed version sorts
higher, so mainline's lower threshold reads such a host clean while its own channel has not
shipped the fix — a silent miss, the failure class this project ranks worst. It is concentrated
on RHEL 7 (392 of 7,658 directional groups, 5.1%) and thins out on 9 (0.8%). Nothing here closes
it: a suffix cannot, and no other filesystem signal is known.

**Revisit when** a channel signal exists that is not the release string — a subscription-manager
artifact in the image, an `/etc/yum.repos.d` entry naming an EUS repo, or a Red Hat feed that
states the channel per installed package. Ingesting the EUS CPEs as their own ecosystem keys is
NOT a route on its own: without a way to tell which channel a host is on, it would add keys
nothing can ever look up. Do not re-derive the suffix idea; it is measured and dead.

---

### Red Hat's ELS fixed builds — the statements are read, the fixes are not

**What happened.** Red Hat's 2026-11-05 corpus regeneration labels the whole-product ids
`red_hat_enterprise_linux_4..7` `cpe:/o:redhat:rhel_els:N` (Extended Life-cycle Support), where
they had carried `enterprise_linux:N`. D47's revision of 2026-11-06 resolves an ELS CPE to the
major for a **statement** — the bare `known_affected` ids every no-fix and will-not-fix record about
RHEL 4–7 hangs on, which the 2026-11-06 publish had lost 4,085 of — and keeps dropping a versioned
`fixed` id under an ELS platform (`6Server-ELS`, `6Server-optional-ELS`, `6Server-ELS.EXTENSION`,
`6Server-optional-ELS.EXTENSION`, `7Server-ELS`, `7Server-optional-ELS`), now counted on its own
line ("fixed builds on an ELS channel"; one count per product_status id, so architectures multiply
it).

**What stays unread, measured on the live documents of 2026-11-06.** `cve-2021-3156` fixes `sudo`
on RHEL 6 only under `6Server-ELS` and `6Server-optional-ELS` (3 packages, 15 ids);
`cve-2021-4034` `polkit` on 6 (5 packages); `cve-2026-9999` `webkitgtk4` on 7 (6);
`cve-2026-99999` `kernel` on 6 (19) and `kernel`/`bpftool` on 7 (26) — 45 ELS-only packages, 71
(package, version) tuples, 242 ids in that one document. In all ten documents, **no (major,
package) pair carries both a mainline and an ELS fix**, so D47's channel-ambiguity argument has zero
instances in the sample — but 26 of the 45 ELS-fixed packages in `cve-2026-99999` (52 of the 71
tuples) carry two fixed versions **inside one channel** (`7Server-ELS` kernel
`0:3.10.0-1160.167.2.el7` and `1160.169.1.el7`), and `rangeeval` unions ranges, so reading them
would judge a host at 167.2 affected until 169.1: the point-release collapse D47 measured at 25.1%
→ 6.1% would come back inside ELS.

**What it costs today, and it is the quiet direction.** An ELS-only fix yields no record for the
major at all, so a RHEL 6 or 7 host below that build is reported **clean** for the CVE — measured:
none of the 85 ELS-only (major, package) tuples in the sample has a bare `known_affected`
statement for the same package, so every one of them is silent (a RHEL 7 host at
`kernel-3.10.0-1160.160.el7` gets no finding for `cve-2026-99999`). It would read "affected, no
fix" only where a bare statement also exists, which is 0 in the sample. This is what the reader did
before the revision too — ELS fixed builds were never read — so it is not a regression, but it is a
silent miss on an EOL release and the reason this entry exists rather than a line in D47. Both
releases are past mainline EOL and were D110-frozen in the published artifact; under the revision
Red Hat's statements keep arriving for them, so they read as live keys again, which is the honest
state.

**Revisit when** RHEL 8 enters ELS (2029-05-31). Its fixed builds will then arrive under
`rhel_els:8` channel ids and be dropped here while the whole-product statements keep the key
gaining records, so D110 never freezes `Red Hat:8` and it would silently stop gaining fixes. Before
that date either the channel question above is answered (a filesystem signal for ELS entitlement,
which the EUS measurement says does not exist in the release string) or ELS fixed builds are
admitted for a major past its mainline EOL with the one-channel ambiguity above measured and
accepted. Do not admit them for a live major without that measurement.

---

### Debian 11 after LTS — a second Debian source, measured and deferred

`Debian:11` is a whole-key carry (D110), frozen at 2026-08-19 — its provider's stalest archive
date when the key froze; the seed was built 2026-08-30. OSV's Debian source, Debian's security
tracker, dropped bullseye when LTS ended on 2026-08-31, so no rebuild brings a bullseye fix
back; only a second source could. The 2026-11-04 QA (§8, P-6) asked that the gap be either
disclosed or closed with a DLA-list top-up or Debian fix-state reasons. Disclosed, as of
2026-11-09: the frozen sentence every renderer prints says fixes published since may be
missing, README and DESIGN say so for Debian 11 by name, and `docs/integrations.md`'s operator
section says what `--db-max-age` does to it. Closing it was measured and deferred.

**Measured 2026-11-09** against the QA image (`mirror.gcr.io/library/debian@sha256:6f519a81…`,
216 findings, 113 distinct source/CVE pairs, every one `fixState: unknown` with no fixed
version; evidence in the QA folder's `p6-spike-2026-11-09/`):

- **Debian's security tracker JSON** (88 MB) carries sid, bookworm, trixie and forky only.
  212 of the 216 pairs exist in it, none with a bullseye row. On its own it changes nothing for
  Debian 11; for the live keys it would supply fix-state reasons (the D85 shape, without git).
- **Freexian's ELTS tracker JSON** (138 MB, served anonymously) has a bullseye row for all 216.
  0 findings would disappear (no fix at or below the installed version); 13 would gain a fix
  above it — all perl-base 5.32.1-4+deb11u6 from ELA-1856-1, an ELTS-only build a non-subscriber
  cannot install; 81 would gain a fix-state reason (postponed 43, ignored 20, no-dsa 7,
  not-affected 7, undetermined 4); 122 are unchanged. The seven not-affected rows (openssl ×3
  on libssl1.1, systemd ×2, perl, zlib) are today's false positives, and **six of the seven
  are annotations Freexian added** — Debian's own per-CVE pages carry no bullseye note for
  them. The JSON's field names are the reverse of their contents (`nodsa` is free text,
  `nodsa_reason` the tag), not-affected is `resolved` with `fixed_version "0"`, and
  `repositories.bullseye` describes Freexian's archive, not Debian's suites.
- **grype** (DB 2026-11-08, the weekly capture) is frozen at the same point: 211 matches,
  145 not-fixed / 66 wont-fix / 0 fixed, none of the 13 ELA fixes, none of the 6 not-affected.
- **Terms**: no licence or terms for the tracker JSON were found on the tracker, the ELTS
  product page or the FAQ; the CSAF/VEX feed beside it is a subscription benefit (401
  anonymously). The tracker's own index says its data "comes solely from" Debian's
  security-tracker repository, which the six Freexian-only annotations contradict.

**Why deferred.** Three reasons, any one sufficient. (1) The carry-forward interaction: a
record new to `Debian:11` flips D110's `newUnder` to live and ends the carry, so a second
source has to own the whole key from its first run — and 42 further bullseye rows for installed
sources (36 CVEs, 6 TEMP ids) exist in Freexian's data that the carried key does not hold, so
the first run would also change the key's shape; a provider that emitted bookworm or trixie
beside bullseye would be refused by `sharedKeys`. (2) The data's terms are unknown, and D29
stripped KISA for exactly that kind of question. (3) For a customer who is not an ELTS
subscriber the gain is reasons, not fixes: 81 findings would read differently and 7 would
rightly disappear, none would become actionable. The pilot's Debian 11 customers, if any, are
told the first clause above instead.

**Revisit when** a Debian 11 pilot customer is an ELTS subscriber (the 13 become installable
fixes), or Freexian publishes terms for the JSON, or Debian 12 reaches the same cliff
(bookworm LTS ends 2028-06-30 and the same tracker drop follows). **Groundwork:** the spike's
join script and a dpkg comparer self-tested on 28 pairs sit in the evidence folder; D85's
fix-state stamping seam is the place reasons would enter; `Provenance.KeyAsOf` (D113 revised)
means a second source's date would be the key's own.

---

### Replaying an rpmdb write-ahead log

**Why deferred.** A `rpmdb.sqlite-wal` larger than its 32-byte header currently fails the
scan (D45). Replaying it instead would be correct rather than merely safe: the log's frames
hold the newest version of each page, and reading them would give the same answer real SQLite
gives.

The refusal was chosen because the failure modes are asymmetric. A refusal is loud and exits
2; a replay with a subtle bug in its checksum or commit-frame handling is a package list that
is quietly wrong, which is the class D45 exists to close. All ten images measured carry a
zero-byte log, so the refusal has never fired on real input.

**Revisit when** it fires on a real image, or when scanning a live host rather than an image
becomes a target — a running system checkpoints on its own schedule and would meet this
routinely.

**Groundwork.** `ReadSQLite` already takes the log's size as a required argument, so the call
sites already reach the sibling file. What is missing is the 32-byte log header, the 24-byte
frame headers, the salt and checksum validation that says which frames are committed, and the
page overlay.

---

### ~~Does an unrated source count as disagreeing?~~ — measured 2026-08-14: yes, and it barely matters

**Closed, no change.** Measured against the complete NVD database (357,678 ratings), three
targets:

| target | multi-source | marked now | marked if unrated excluded | delta |
|---|---:|---:|---:|---:|
| ubi9 | 415 | 140 (33.7%) | 139 | **1** |
| ubuntu:22.04 | 85 | 1 | 0 | **1** |
| python:3.9-slim | 271 | 11 | 11 | **0** |

The predicted flood never arrived: excluding unrated sources would change at most ONE finding
per scan, because NVD now rates nearly everything a second source also describes — the
disagreements are between two RATED sources. Changing the report's contract for a delta of one
is not worth the divergence.

ubi9 does cross the entry's own ~30% "marker stopped working" threshold — at 33.7% — but for
the opposite reason the entry predicted: NVD and Red Hat genuinely land on different bands for
a third of shared findings (111 adjacent, 28 two-plus bands apart). Red Hat rates within its
product context, NVD in the abstract. That is signal, not noise: the gate takes the highest
band (D25), so a reader deserves to know when the sources it aggregates disagree. The marker
is doing its job; the original question follows, kept for the reasoning.

The table marks a finding with `*` and footnotes "sources disagree on severity" whenever its
sources landed on different bands. An UNRATED source currently counts as one of those bands.

**Why deferred.** D17 says `unknown` sits outside the ordering: it means nobody assessed
this, so arguably a source with no opinion has not disagreed with one that has. The current
behaviour was harmless while it was rare. D27 makes it the norm — NVD rates ~93% of CVEs
while about half of OSV's records carry no severity at all, so most annotated findings now
get the marker, and a marker that fires on almost everything stops carrying information.

Left alone anyway, because it fails in the safe direction: it over-marks rather than
under-marks, and the cost is noise rather than a missed vulnerability. Narrowing what the
marker means is a change to the report's contract — what a reader is being told when they see
a `*` — and that is a decision, not a defect to quietly fix during a review pass.

**Revisit when.** The first scan against a full NVD-enabled database, where the real ratio of
marked to unmarked findings is visible rather than estimated. If nearly every row carries a
`*`, the marker has already stopped working and the decision makes itself.

**Attempted 2026-08-13, and it did not answer.** ubi9 marked 9 of 783 findings, and not one
of them was marked *solely* because an unrated source counted — which reads like the marker is
healthy and is not evidence of anything. The database used carried 3,081 NVD ratings instead
of 355,030 (see the first entry above), so it was not the full NVD-enabled database this
condition asks for; it was very nearly the pre-D27 database. Redo the measurement after the
ratings corpus is restored, and do not treat the 9-of-783 as a baseline.

**Groundwork.** `sourcesDisagree` is one function in `internal/report/table.go`, and its
tests name the intended semantics explicitly, so the change is small either way.

---

### ~~Publishing the database as an OCI artifact~~ — resolved in slice 8

`assay db update` pulls the published database from `ghcr.io/kun9497/assay-db`, tagged with
the schema version — `assay db ref` prints exactly the tag a given binary reads. `assay db
build` is the builder's command now: it still builds from the upstream providers, and a new
`--seed <ref>` lets a scheduled run layer onto the previously published artifact instead of
repeating the full pass. That is the only way the build fits inside GitHub Actions' six-hour
job cap against the seven-hour NVD sync this entry's own revisit trigger measured. `assay db
push <ref>` publishes. A scan still fetches nothing (D14). Full reasoning in D28.

The shape delivered is exactly what was scoped here: grype's and trivy's — a builder builds,
everyone else downloads — over `ghcr.io`, at no new dependency cost, since
`go-containerregistry` was already in the module graph for the registry `Source`.

The first artifact is not produced by the schedule; it is a one-time, manual bootstrap
(`NVD_ENABLE=1 assay db build` locally, then `assay db push`), because the daily workflow
seeds from an artifact that must already exist. See the README's "Bootstrapping the first
artifact".

---

### Checkpointing a long sync

`db build` assembles a temporary database and installs it only at the end, so a failure
anywhere discards everything the run had done.

**Why deferred.** It was invisible while OSV was the only source: an archive download is a few
minutes, and losing it costs a few minutes. NVD changed the arithmetic — the first real
bootstrap lost 42, 116 and 352 minutes to three separate failures before a bounded run
succeeded. Retries make a single page survivable and do not make a run resumable; those are
different problems, and only the first is solved.

Deferred rather than built because the bounded window makes it avoidable today. A 30-day pass
is 27 minutes, which is cheap enough to simply repeat, and the publishing artifact means most
people never build at all. Checkpointing also needs decisions this project has not had to make
yet — where a partial database lives, how a resumed run proves the checkpoint matches the
window it is resuming, and what happens when the schema changes underneath one.

**Revisit when.** A full unbounded pass becomes necessary — because the 30-day seed's coverage
is not enough, or because someone wants to rebuild from scratch without a published artifact to
start from. At seven hours with no resume point, that is not a job anyone can rely on
completing.

**Groundwork.** `Provenance.Window` already records what a run covered, which is the fact a
resumed run would have to match against. The temporary-then-rename install is the right shape
to build on: a checkpoint is a temporary database that outlives one process rather than a new
mechanism.

---

### ~~Signing and provenance for the published database artifact~~ — resolved in D137 (2026-10-22; signing shipped first, verification followed in PR #181, the second half of D137)

**What runs beside the key (audit A18, 2026-10-30).** Signing left the jobs that hold the
key running third-party code pinned by nothing firmer than a tag. The nightly publish job
holds the cosign key and `packages: write`, and it installed grype with
`curl https://get.anchore.io/grype | sh` and trivy through `aquasecurity/setup-trivy@v0.3.1`.
The release job signed checksums with `goreleaser/goreleaser-action@v6`, a moving major tag.
Now:
- grype is the release tarball checked against a sha256 committed beside its version
  (`setup-scanners`' `grype-sha256` input);
- both third-party actions are pinned by commit;
- cosign's installer already was.

Since QA 2026-11-20 the release job also names an exact GoReleaser version; `~> v2` had let the
newest v2 binary run beside the key with no change here.

What is left, each with its own trigger:
- **GoReleaser's and trivy's binaries are pinned by version, not by a committed checksum** as
  grype's is. Revisit if either project's release assets are ever replaced in place.
- **GitHub's own `actions/*`** stay tag-pinned. Revisit when the repository gains a tool that
  keeps SHA pins current, or if GitHub's tags are ever shown to move.
- **The gate job and the signing job stay one job.** Splitting them would keep the comparison
  scanners away from the key entirely, but the 1-2 GB candidate would have to cross a job
  boundary. Revisit if a scanner the gate runs is ever found compromised, or when the
  database fits an artifact upload cheaply.

**Closed in two halves.** Signing (workflows, release, installer, the verifier package and
its record fields) is the first PR; the `db update` / `db build --seed` call sites that
*refuse* an unsigned artifact are the second, merged once the published digest carried its
signature (PR #181). From then on an unsigned digest on the tag is an outage, and
`docs/DESIGN.md` ("An unsigned digest on the tag is an outage") says how to recover. The revisit trigger below fired on 2026-08-28, when the package went public and
`dbcmd.DefaultRef` began trusting it by default; the 2026-10-22 readiness assessment named it
the first gap. D137 signs the pushed artifact's digest with a project-held ECDSA P-256 key
(cosign v2.4, key-based, no transparency log) after every `db push`, and `db update` /
`db build --seed` verify the `sha256-<digest>.sig` tag with the Go standard library against
keys embedded in the binary — exit 2 on *unsigned*, *does not verify* or a transport failure,
each a distinct message; `--allow-unsigned` is explicit and recorded. Keyless/Sigstore was
prototyped and rejected on measurement (two new modules, a 2.8× binary, a TUF trusted root
that does not work offline in `sigstore-go` v1.3.0, and an identity tied to the workflow's
file path). Release binaries get the same key over their checksums and GitHub's build
provenance; the installer embeds the keys and is pinned by commit SHA. Design:
`docs/superpowers/specs/2026-10-22-artifact-signing-design.md`. Scan attestations (the last
paragraph) remain undecided and keep this entry's reasoning. The original entry follows.

The artifact `assay db push` publishes, and `assay db update` / `assay db build --seed` pull,
is not signed and carries no build provenance (SLSA or otherwise).

**Why deferred.** A pull is already digest-verified by `go-containerregistry` — a corrupted or
tampered blob is rejected before it reaches disk — but that only proves the bytes match what
the manifest claims, not *who* built them. Left out of the publishing slice (D28) because it
is its own decision: which signing scheme (cosign/Sigstore keyless is the obvious fit for
`ghcr.io`), what verifies it (`Pull` would need to gain a verification step, not just a
fetch), and what a failed verification should do — the same "exit 2, never silently proceed"
question D14 and D16 already answer for other trust boundaries, not yet asked here.

**Revisit when** the artifact is consumed by anyone beyond its own builder's CI. Today the
same GitHub Actions identity builds and pushes, so there is no supply chain to attack yet;
that changes the moment a third party's `db update` trusts this registry by default.

**Groundwork.** `dbcmd.Push` and `dbcmd.Pull` already route every registry interaction
through `go-containerregistry`'s `remote` package, so a `cosign.Verify`-shaped step is
additive to `Pull` later, not a rewrite.

**Scan attestations belong to the same decision.** Since D120 (2026-10-13) a scan writes an
unsigned provenance record — tool, database artifact digest, target content identity, gates,
waivers, and in the `--provenance` sidecar the run time and exit code. An in-toto / cosign
vulnerability-scan attestation is that record in a fixed predicate plus a signature, so it
needs the same answers this entry is waiting on (scheme, identity, what verifies) and is
decided with them rather than separately.

---

### Applying a VEX statement written against an unmarked source package name

Docker Hardened Images' OpenVEX versions its statements under **source** names
(`pkg:deb/debian/glibc@2.41-12+deb13u4+dhi1`, `pkg:apk/alpine/openssl@3.5.9-r1`) and lists
binary names (`libc6`, `libssl3`) only without a version. D121 applies a source statement
only when it marks itself (`arch=src`, `arch=source`), so these versioned statements reach
no binary, and the finding stays reported.

**Why deferred.** An unmarked name is ambiguous wherever the source also ships a binary of the
same name — `openssl` on Rocky, `busybox` on Alpine, `openssl`, `perl` and `bash` across
Debian — and the wrong reading hides a real finding (a statement about the `openssl` command
suppressing `libssl3`). The direction of the current error is reporting too much, which a
user can waive; the other direction is silent.

**Revisit when** a user relies on DHI's (or another producer's) unmarked source statements.
The guarded rule measured on 2026-10-13: apply it only when the document purl carries a
version equal to the package's source version, its name equals `Package.Source.Name` and
differs from the package's own name, and **no installed package in the target is named after
that source** — otherwise apply it to that binary alone and warn naming the siblings left
unsuppressed. Image scope (D121) already keeps DHI's statements to DHI images.

---

### Splitting KISA data into a separate artifact

**Why deferred.** No longer blocked on artifacts existing — they do now (D28) — and no
longer blocked on KISA enrichment itself, which now ships (D29, slice ⑤). What blocks it
today is that the data cannot be published in *any* artifact: KISA's terms restrict
redistribution, so `db push` strips the `enrichment` bucket before publishing rather than
choosing which artifact carries it. Splitting it out would solve a distribution-size problem
this decision does not have yet — the bucket is a `CVE → title/summary/URL` mapping fetched
in ~41 requests, nowhere near the size that would make bundling it a real cost.

**Revisit when.** Both halves of a concrete trigger fire together: the licence question D29
defers resolves — a 공공누리 mark appears, or KISA answers directly that redistribution is
permitted — **and**, separately, the enrichment data has by then grown large enough that
bundling it with the main artifact costs users who do not want it a download they cannot
skip. Until the licence resolves, this entry has nothing to fire on at all; the trigger is
that combination, not either half alone.

**Groundwork.** `Advisory.Source` makes partitioning by provider straightforward, and the
`enrichment` bucket is already its own bbolt bucket, keyed `(CVE, Source)` exactly like
ratings — splitting it into a second artifact later is a choice about what
`dbartifact.Pack` reads from, not a schema change.

*Borrowed from trivy's separate `trivy-java-db`.*

---

### Committing collected upstream data to git

**Why deferred.** The value is an audit trail for data that changes silently, which
matters most for public-sector sources. While KISA is enrichment-only, a silent change
alters displayed text but not verdicts. It also needs a separate repository and
commit automation.

**Revisit when.** KISA becomes an independent matching source, at which point silent
upstream changes start moving verdicts.

*Borrowed from `aquasecurity/vuln-list`.*

---

### ~~Database age enforcement~~ — resolved in D59, revised by D113

**Resolved as D59, then revised by D113 (2026-10-02).** `--db-max-age <duration>` exits 2
when the oldest `DataAsOf` among the providers that declare a key the scanned inventory
holds is older than the duration; a frozen key (D110) counts as old as its freeze; and
`--db-max-rating-age` gates NVD/EPSS/KEV age separately, because D59's reason for keeping
ratings out of the first flag still holds. Neither flag has a default — the threshold
question below was answered by leaving it to the caller, which is what the service review
asked for. The groundwork listed below is what made it one flag rather than a rebuild. The
original entry follows as written.

`assay db status` reports each provider's `DataAsOf` as a plain fact. Nothing warns, and
nothing fails.

**Why deferred.** The threshold — how old is too old — is arbitrary without usage data.
Picking 30 days today would be a guess dressed as policy.

**Revisit when.** The tool has been used enough to know what staleness looks like in
practice. Planned as `--db-max-age` returning exit code 2.

**Groundwork.** This is the deferral with the most preparation, because the parts that are
expensive to add later are already in:

- `Provenance.DataAsOf` is recorded per provider at build time. Age is judged from
  *upstream* data time, never from local build time — a mirror serving a three-month-old
  snapshot must not look fresh just because it was fetched today.
- Exit code precedence is fixed as contract: **2 > 1 > 0**. An untrustworthy result
  outranks the content of the result.

Both would require a database rebuild or a breaking CLI change to retrofit.

---

### Value encoding beyond JSON

Advisories are stored as JSON blobs in bbolt.

**Why deferred.** For a few hundred lookups per scan, bbolt reads are microseconds and
JSON unmarshalling dominates — still tens of milliseconds total. Optimizing before
measuring is premature.

**Revisit when.** Record counts land an order of magnitude above the current estimate, or
profiling shows decoding dominating scan time. `Store` is a single-method interface, so
the encoding is fully hidden behind it.

---

### ~~SPDX ingestion~~ — resolved in D84

CycloneDX first, SPDX second — which is what happened: D84 parses SPDX 2.2/2.3 JSON
against the shared purl→Package core D83 built, adding no new architecture and no new
dependency. Still deferred: SPDX tag-value and SPDX 3.0, both unobserved in the measured
wild (two syft generations and Red Hat's 319 published SBOMs are all 2.3 JSON); the
trigger is the first real document in either shape.

---

### ~~CycloneDX maps no `rpm` purl type~~ — resolved in D83, deb included

Found by D78's E2E, not by a reader: `purlTypeToEcosystem` has no `rpm` entry, so an SBOM
naming an RPM-family package (`pkg:rpm/amzn/containerd@...`) never reaches the matcher —
the whole distro side of the database is unreachable from the SBOM path. It is not a
one-line fix, which is why it is here: an `rpm` purl carries its distro in a qualifier
(`distro=amzn-2`, `distro=rhel-9.4`), not the type, and mapping that to release-qualified
ecosystem keys (D6) needs the same os-release normalization the image path gets from
`internal/pkgmeta` — plus a decision about purls with no distro qualifier at all (report
as not evaluated, presumably, D17's register). Until then RPM-family scanning is image-
and directory-only; D78 verified its extras findings at the matcher seam instead.

**Resolved 2026-08-21 (D83).** The trigger fired as the user's own request. rpm AND deb
map through the apk pattern (OS component first, distro qualifier fallback, unkeyed-else),
epoch restored from its qualifier, Source from `upstream` via the shared SOURCERPM core.
The SPDX note stands: when SPDX ingestion lands, it reuses this mapping.

---

### ~~AL2023's NVIDIA and livepatch repos~~ — resolved in D100

D78 closed AL2's extras gap and left AL2023's open on a premise that turned out to be
wrong. The 2026-08-27 trigger-audit ("the AL2023 repo layout gets measured") fired and
overturned the reasoning: the NVIDIA and kernel-livepatch repos are NOT DNF modules with a
different layout — they use the identical mirror.list → repomd.xml → updateinfo.xml.gz
chain the provider already parses for core. It IS true that AL2023 publishes no enumerable
extras catalog (the 403 was real), but it does not need one: AWS ships exactly two named
extra repos, so D100 added them as two fixed `DefaultRepos` entries reusing the existing
chain 100%. Live: +592 advisories, +58 net-new disjoint CVEs (NVIDIA's cuda/driver stack),
0 core advisories changed. The "DNF module, not researched" framing was the deferral's own
guess, never a measurement — recorded here as the correction, since a wrong stated premise
that sits for two weeks is worse than an honest "unmeasured".

---

### ~~Flags on the `db` subcommands~~ — resolved in D147

`db status --output json` writes one versioned document, and every `db` subcommand refuses an
argument it does not take. What follows is the entry as it stood.

`assay db status --output json` exits 0 and prints the human table; `assay db status
--bogus` does the same. The `db` arm has never parsed flags, so anything after the
subcommand is ignored.

**Why deferred.** It is pre-existing rather than new, but `--output json` now exists as a
real concept on `scan`, so "typed a flag, flag ignored" became reachable by someone
reasonably assuming it is global — the exact shape `parseScanArgs` rejects on the scan side.
The fix is not just rejecting unknown arguments: it is deciding whether `--output json`
should mean something for `db status` (a machine-readable coverage and freshness report is
plausibly useful in CI) before making it an error to ask for it.

**Revisit when** anything needs `db status` output in a pipeline, or sooner if a second
subcommand grows a flag — two arms silently ignoring arguments is a pattern rather than an
oversight.

**Groundwork.** `parseScanArgs` already shows the shape: reject the unrecognised rather than
skip it, and reject a repeat rather than take the last.

---

### Application packages inside container images

**Java archives read by D193 (2026-12-11).** An image's jars are read by their
`pom.properties`, from the layer stream, without being held, which answers the D112 objection
recorded below. What stays deferred is naming an archive that has none: 80 of 408 tuples on
three images, counted not evaluated. The measurement the old text waits on is in D193:
against Maven Central, Trivy named 47 of 50 such archives correctly and Grype 24.

**Extended by D187 (2026-12-11).** Ruby gems, Composer packages and NuGet packages are read
from each ecosystem's record of installation. None of the three had been named here or in
the scope note, and the comparison of 2026-12-10 found 78 tuples on them. Rust crates are
now named as not read. Java archives remain deferred as described below. (Read since D193,
2026-12-11; see the paragraph above.)

**Partly resolved by D180 (2026-12-09).** An image scan now reads npm packages and Python
distributions anywhere in the image, and the application's own `package.json`. The revisit
trigger fired as written: application CVEs outside the probes, measured on `ghost:5` (112 of the
470 npm tuples Trivy and Grype reported) and `apache/airflow:3.4.0` (no Python package read).
Go binaries anywhere in the image followed on 2026-12-10, as the first half of D180's stage 2:
their build info is read from the layer stream, so no whole file is held. Still deferred: Java
archives. (Read since D193, 2026-12-11, from the layer stream; naming an archive without
`pom.properties` is what stays deferred.) A jar has to be held whole (D112), and one without `pom.properties` has no identity
this project will guess: `pom.properties` names 55 to 62 percent of the archives in four of five
application images measured (85 percent in `jenkins/jenkins`), and on `guacamole/guacamole` 49
of the 78 Java tuples Trivy reports are on archives without it. Whether to name those from the
file name and the manifest, as the peers do, waits on a measurement of how often that is right. Also not read, and disclosed by every scan: packages reached only through a symbolic
link outside the three npm roots, a Yarn Plug'n'Play install, and pip's vendored libraries. The
text below is the record as it stood before D180.

An image scan inventories the operating system, not what was installed on top of it.
`catalogFromImage` (`internal/scancmd/scancmd.go:980`) reads `etc/os-release`; the apk database
under `lib/`, `usr/lib/` (D88) or `var/lib/` (D95), probed for CleanStart's marker package when
there is no os-release (D101); dpkg's `status` file or its `status.d/` directory (D54); an
rpmdb in any of its three backends (D44, D76); pacman's `local/*/desc` (D97); and Bitnami's
`opt/bitnami/**/.spdx-*.spdx` markers with `.bitnami_components.json` (D99) — the probes at
`scancmd.go:982`, `:1000`, `:1017`, `:1051` and `:1228`. Nothing reads a
`node_modules/*/package.json`, a Python `*.dist-info`, a jar or a Go binary inside an image.
Bitnami's markers are the one application inventory, and they keep only `pkg:bitnami`
packages, dropping the Maven purls the same documents carry
(`internal/cataloger/bitnamidb/bitnamidb.go:42`–`:46`). The same files are read when they ARE
the target: `dir:`, `jar:` and `file:` reach `internal/cataloger/dirscan`, `jar` and
`gobinary`.

**Why it is not built.** D70 recorded the gap and stopped: "jars inside container images need
a whole-tree walk the Source interface does not expose yet — the image path still catalogs OS
packages only" (roadmap, D70). D99 has since added Bitnami's markers, but the reason still
holds. The three discovery primitives an image offers refuse its root — `FilesUnder`,
`FilesNamed` and `FilesMatching` return an error for `""` or `"."`
(`internal/source/under.go:42`, `:148`, `:257`) — so a `node_modules` or a jar at a path nobody
named in advance cannot be found, and a Go binary has no name to match on at all. Every
lockfile, jar and binary cataloger takes an OS path rather than bytes (`npmlock.go:56`
`os.ReadFile`, `jar.go:85` `os.Open`, `gobinary.go:29` `buildinfo.ReadFile`). And no
cataloger for *installed* packages exists for any target kind: `npmlock` reads a lockfile's
`node_modules/...` keys, never an installed `package.json`, and nothing reads `*.dist-info`.
The deferral lived in the roadmap alone; until this entry it had no record here and no
revisit trigger.

**Why it matters: it is silent.** A probe in the 2026-09-30 review built an image holding
`app/package-lock.json` and `app/node_modules/demo/package.json` beside a one-package OS
database, against a database with an npm advisory matching `demo`. The scan exits 0 with 0
findings, `targetIncomplete` 0 and `unreadManifests` 0 — in table, JSON and SARIF, with
`--fail-on-incomplete` and with `=target` — and the table says "No known vulnerabilities found
in 1 package(s)." Nothing in the output says an npm tree was there. CI must never confuse
"found nothing" with "was broken" (CLAUDE.md), and this is D26's shape one target kind over —
the "npm and PyPI directory scanning" entry below: "A trigger that waits for a report is the
wrong shape for a silent failure." D109's channel for manifests a scan could not read does not
reach images: `manifests` "stays zero for every target that is not a directory"
(`scancmd.go:412`–`:414`) and is assigned only on the directory path (`scancmd.go:493`). An
image with no package database at all is not silent — `catalogFromImage` refuses an empty
inventory with "no supported package database found" and exit 2 (`scancmd.go:1191`) — so the
silence falls on images that carry a distro as well, as both real images below do. (Since D183,
2026-12-10, that refusal is for an image in which nothing at all was read; one with application
packages and no OS database is scanned and says the OS half is absent.)

**Measured on real images.** The weekly differential of 2026-09-27 (run 36359686086, artifact
`scanner-diff-capture` 10945426619) shows the residue on two targets. On `ubi8n18`
(`ubi8/nodejs-18`) all 22 grype-only tuples are npm: 11 packages under
`/usr/lib/node_modules/{npm,nodemon}/node_modules`, every one an `exact-direct-match`,
including a Critical in `tar` 6.2.1. On `bci156` (SLE BCI 15.6) all 33 grype-only tuples are
the Go standard library, go1.24.11, compiled into `/usr/bin/container-suseconnect`, including
a Critical (GO-2026-4337). assay's own summaries report nothing missing: 289 components, 289
evaluated, `targetIncomplete` 0 on the first; 138, 138 and 0 on the second. Fed the same
packages as a CycloneDX SBOM, assay matched every one of grype's advisory IDs — the data is
there, the inventory is not. `scandiff` could not see it: `judge` floored components, agreement,
the findings range and not-evaluated, and had no ceiling on grype-only tuples
(`cmd/scandiff/judge.go:26`–`:44`), so both targets were judged `ok` in that run. Nor does
trivy corroborate anything: invoked the way `scandiff` runs it (`image --format json
--quiet`), it returned only `os-pkgs` results on both. Since D117 (2026-10-12) the
differential does see it: `maxGrypeOnlyApp` bounds grype-only tuples per application artifact
type, seeded at twice the 2026-10-12 measurement (`ubi8n18` `npm` 82, `bci156` `go-module`
92, `cleanstart-postgres` `go-module` 2) and zero for every type and target not named, so the
second revisit trigger below is armed.

**What the SBOM route keeps and loses.** Scanning an SBOM of the image instead is today's
workaround, and it is not free. Measured in the same review with syft 0.84.1 on a synthetic
image: CycloneDX keeps the distro (`syft:distro:*`,
`internal/cataloger/cyclonedx/cyclonedx.go:272`) and with it EOL, `Package.Source` through the
purl's `upstream` qualifier, and the module stream (`syft:metadata:modularityLabel`,
`cyclonedx.go:237`). SPDX never sets `Target.Distro` (`internal/cataloger/spdx/spdx.go:72`,
D84), so EOL is lost. Both formats lose three things the image path has: the apk provides
bridge, because `Package.Provides` is populated only by the apk cataloger
(`internal/pkgmeta/package.go:43`, D95); the empty-inventory refusal, because an SBOM of zero
components is `Trustworthy` (`internal/report/table.go:96`) and exits 0 where an image with no
package database exits 2 (D43's rule for the RPM case); and D36's count of unreadable package
records, which the image path adds to `SkippedNoVersion` (`scancmd.go:1243`) and an SBOM
cannot carry — a record its generator could not read is simply absent. Architecture is not
among the losses that matter: it is not a matching input (`pkgmeta.Package` has no
architecture field).

**Options, by size.** The first two are built (D141, D111); the gap stays open until one of the
last two is chosen, which is a D-decision.

- **A scan-time disclosure line (S, no schema change).** One stderr line on every image scan
  stating the scope — OS packages and Bitnami markers read, application packages inside the
  image not — beside the `scanned … as an image` line `Run` already prints
  (`scancmd.go:436`). Honest for a human reader; invisible to `--output json` and SARIF.
  **Built 2026-10-23 as D141**, with SARIF covered too: a note-level `assay/inventory-scope`
  result and notification, because GitHub code scanning shows results only. The gap is
  disclosed, not closed; the options below are what would close it.
- **A machine-readable `inventoryScope` in JSON and SARIF (M, schema bump).** Done 2026-10-01
  as D111: JSON (not SARIF) gained `inventoryScope` (`osPackages`, `bitnami`,
  `applicationPackages`) on image targets, alongside the target-level `coverage[]` object this
  option proposed designing it with, in one `schemaVersion` 12 bump — one bump, not two
  that each describe half of what a scan covered.
- **A service-side hybrid with a pinned SBOM generator (CycloneDX only).** Application
  packages come from an SBOM a pinned generator makes of the same image; CycloneDX only,
  because SPDX loses the distro. What it contributes carries no D36 count of records the
  generator could not read.
- **Native in-image catalogers (L/XL).** A whole-tree primitive that does not refuse the root,
  byte-based entry points for the lockfile, jar and Go-binary catalogers, and installed-package
  catalogers (`node_modules/*/package.json`, `*.dist-info`) that exist for no target kind
  today.

**Revisit when** the first scan-time disclosure of the image's scope lands — it did, as D141 on
2026-10-23, and the revisit chose disclosure first and left the fixed-location probe below as the
next decision — or the per-type
grype-only ceiling in `scandiff` (`maxGrypeOnlyApp`, D117 — added 2026-10-12) trips, or a user reports an
application CVE an image scan missed. The third alone would repeat D26's mistake — a trigger
that waits for a report — which is why it is not the only one.

**Groundwork.** `FilesMatching` already matches at any depth under a named directory and hands
back bytes with their layer (`under.go:222`–`:223`, D99), so a probe of a fixed location —
`usr/lib/node_modules`, where both npm trees above sit — needs no new primitive. What it cannot
do is find a tree at a path nobody named, which is the whole-tree walk D70 asked for.

**Revisited 2026-11-09 — the fixed-location probe shipped as D160.** New information: the
2026-11-04 QA named this gap a blocker for the service (§8, S-1), and a probe of every layer of
all 26 scanner-diff targets showed where it sits — every installed `package.json` under
`usr/lib/node_modules` (ubi8n18's 236, npm's own bundled tree), every Go binary directly in a
standard bin directory, nothing anywhere else, lockfiles 0, jars 4 with 0 grype-only tuples,
dist-info 21 and all OS-owned. D160 reads the two shapes in one layer pass and discloses the
rest per ecosystem. What this entry still holds open: Python and Java inside images (the
dist-info files are RPM-owned, so reading them without file ownership would double-report OS
packages), jars inside images, trees and binaries at unnamed paths — the whole-tree walk, with
the D112 collision above. (Since read: Python by D178 and D180, npm trees and Go binaries at any
path by D180, jars by D193, 2026-12-11.) `locations[].ownedBy`, deferred when the rpmdb and dpkg catalogers
turned out to read no file lists, landed as D162 the same day (all four OS databases' file
lists; exact-file ownership). The service-side hybrid stays the way to cover
what the probes do not. **Revisit when** a `python` or `java-archive` `maxGrypeOnlyApp`
ceiling trips, or a user reports an in-image application CVE outside the probed locations.

**Revisited 2026-11-10 — links inside the probed locations (D160 revised, PRs #271 and #267).**
The QA's follow-up found three link shapes the probe missed at its own roots: a `package.json`
that is a symlink or hardlink, a package directory that is a symlink, and a global
`node_modules` root that is itself a symlink. The first two are now read through the image's
resolver at their logical path, one manifest per candidate. Three boundaries were set
deliberately and stay open here:

- **A linked package directory's own nested dependencies** (`x -> /opt/x`, then
  `/opt/x/node_modules/*`) are not read: the target is outside every root, and walking it is the
  whole-tree walk above with D112's collision. Disclosed as "node_modules elsewhere" in the scope
  sentence, never as `partial`.
- **A linked global root** (`usr/lib/node_modules -> /opt/npm-global`) and a **linked scope
  directory** (`@s -> ...`) are not enumerated. Both are listed in `unread[]` with the reason, the
  npm scope is `partial`, and `--fail-on-incomplete=target` exits 2 — the scan says what it did
  not read rather than reading beyond its roots.
- **A link through an unrecorded link** (a target whose path crosses a symlink that is neither an
  npm-root link nor a top-level layout link) is not resolved; same disclosure as above.

- **A link at an intermediate component of a resolved path** -- RESOLVED by the release check of
  2026-11-11 (D160 revised): `source.Files` follows a symlink at a strict ancestor of a queried
  path, re-rooting the query at its target; a hit by name in the same layer wins. The `..` that
  had stayed lexical -- one following a symlink component inside a link target the probe did not
  record (`/opt/route/../x`) -- is applied lazily since the release check of main 5197df4
  (`source.lazyDotDot`): the resolver looks at the component first, follows a link there, and
  folds the `..` only when no layer has an entry at it. Nothing of this entry remains open.

**Revisit when** a user reports a CVE in a package reached only through one of these shapes, or
a scanner-diff target's npm `applicationScope` reads `partial` on a digest-pinned image — the
nightly gate's `minApplicationPackages` floor (D167) is what would move first. Groundwork: the
probe pass already records every link under the roots (`source.FilesProbedLinks`), so following
one more shape is a candidate rule in `resolveNpmLinks`, not a new pass.

**Revisited 2026-12-07 — Python in the standard site directories (D178).** New information: the
2026-12-07 cross-check's requests wheel in `usr/lib/python3.11/site-packages` (4 CVEs Grype and
Trivy reported, 0 here, exit 0 under `--fail-on-incomplete=any`), and D162's file ownership, which
removes the double-report reason this entry gave for leaving Python out. The probe now reads
dist-info and egg-info metadata directly in the fixed site directories and drops OS-owned ones.
Still open here: virtual environments and anything else outside those directories, and Java.
(Virtual environments and any python3 site-packages or dist-packages directory read since D180,
Java archives since D193, 2026-12-11.)
**Revisit when** a `python` `maxGrypeOnlyApp` ceiling trips on a target whose Python sits outside
the site directories, or a user reports a CVE in a venv the scan did not read.

---

### Safe handling of externally supplied targets

D112 bounds what a scan reads once it already has a target in hand: a file read out of an
image layer or SBOM past 512 MiB, more than 2 GiB read in total across a scan, and — when
`--timeout <duration>` is set — a layer walk still running past the deadline, are all exit 2.
All three are repository-side on purpose: only the code doing the read knows which file it
was reading when it should stop, which a process-level limit imposed from outside cannot know
(roadmap, D112, "Why now").

**What stays with the deployment.** D112 has nothing to say about anything upstream of the
first byte read. Which hosts a target may name — there is no host allow-list; `assay` resolves
and scans whatever registry reference it is given. DNS resolution to a private range — a name
that resolves to `169.254.169.254` or a `10.0.0.0/8` address is fetched the same as any other.
And the first request of a redirect chain: `go-containerregistry` v0.21.7 ships
`checkRedirectSSRF` (`remote/fetcher.go`), which refuses a *redirect* from a public host to a
private or link-local IP literal, but only compares each hop against `via[0]` — the host the
caller already named — so a target whose own host directly resolves to, or is served from,
internal infrastructure is never stopped by it, and same-host redirects and plain DNS names
(as opposed to IP literals) are explicitly let through. Process or container isolation,
CPU/memory/disk quotas, a cap on concurrent scans, and per-customer registry credentials are
out of scope for the same reason: each needs a notion of "this deployment's network" or "this
customer's budget" that only the deployment has — the same boundary D112's own "What stays
out" draws around `--timeout`, which bounds one scan's wall clock and nothing about the
process running it. Since D118 (2026-10-13) a scan does read registry credentials, from
`ASSAY_REGISTRY_AUTH_*`, `DOCKER_AUTH_CONFIG`, the docker login and the podman login in that
order. That makes the credential boundary concrete rather than moving it: a job that does not
get its own `DOCKER_AUTH_CONFIG`, `DOCKER_CONFIG`, `REGISTRY_AUTH_FILE`/`XDG_RUNTIME_DIR` and
`ASSAY_REGISTRY_AUTH_*` scans with whatever login the host user holds. A per-job empty
`DOCKER_CONFIG` was measured not to fall back to `~/.docker` (`DOCKER_AUTH_CONFIG` is read
before it and has to be unset or empty too), and the scan's stderr names the source a
credential came from.

**The working directory is an input too (QA 2026-11-02).** With no `--config`, a scan
discovers `.assay.yaml` in the directory it runs from and applies its waivers -- so a service
that scans checkouts it did not author runs under whichever ignore file the checkout carries,
and a planted one can waive every finding. `--config none` is the opt-out: no ignore file is
applied or looked for, and the provenance records `ignoreFile.path: "none"`. Until then the
only opt-out was a file saying `ignore: []`, documented nowhere, and an empty `--config` value
was read as "discover"; it is refused at parse now. The hazard stays with the deployment
otherwise: which directory a job runs from is the runner's decision, not the scanner's.

**A possible small repo-side helper.** `Classify` (`internal/source/classify.go`) already
decides a target's kind — image, directory, Go binary, jar, or SBOM — before anything is
opened, falling back to `os.Stat` on a bare string to tell a local path from a registry
reference (`classify.go:72`). A service wrapper that wants to refuse a class of target
entirely — no bare local paths, no `docker-archive:`/`oci-dir:` reads, registry references
only, or the reverse — has a `TargetKind` to act on already rather than re-deriving one from
the raw argument. Nothing like this exists yet; it is sized here only because the primitive it
would sit on top of is already built for a different reason.

**Revisit when** a service wrapper exists to carry this policy, or the first externally
supplied target — one the operator running `assay` did not type themselves — is accepted.

**Revisited 2026-11-09** (QA 2026-11-04, P-5 "operational boundary"). The wrapper is being
built, so the policy it carries is now written in one place: docs/integrations.md, "Operating
assay on targets you did not author" — `--config none` or an operator-owned path, the
`summary.components == 0` decision, `eol` absent as "EOL unknown", frozen keys shown with
`frozenSince` and what frozen costs, and the `--db-max-age` policy with what it refuses today.
Nothing above moved: host allow-lists, private-range DNS, isolation, quotas and per-customer
credentials stay with the deployment, and the `TargetKind` helper is still unbuilt. The one
tool change the review forced was elsewhere — the age gate judging a key by its provider's
oldest archive refused every Amazon Linux 2023 scan for one quiet Amazon Linux 2 extras topic
(D113 revised).

---

### Source for rpms an SPDX SBOM reaches only through CONTAINS

A Red Hat SPDX SBOM that embeds container images lists some of their rpms reachable only by
`IMAGE CONTAINS BIN`: no `upstream` qualifier, and no `GENERATES` or `GENERATED_FROM` edge.
D143 gives them no source, so a Red Hat advisory keyed on the source name does not reach
them. Measured on `rhel-9.6.z.json.bz2`: 645 such rpm entries (glibc-common, libnghttp2,
sssd-krb5, nspr, keyutils-libs among them), 185 of which have a same-NEVR twin elsewhere in the
document whose source D143 did resolve.

**Why deferred.** Borrowing a twin's source is an inference across two package entries the
SBOM does not link, and a wrong twin is a wrong source. A rule good enough to ship needs
Red Hat's per-image SBOMs, which this measurement did not cover, rather than the product SBOM's
embedded images alone.

**Revisit when** a Red Hat per-image SBOM is measured, or a user reports a finding the image
scan gives and the image's SBOM does not.

---

### The source package of a deb or apk in an SBOM that states it in no spelling assay reads

Debian and Alpine advisories are keyed on source names (D8). On SBOM input the source is read
from syft's spellings (the purl's `upstream` qualifier, `syft:metadata:originPackage`) and,
since QA 2026-11-20, from Trivy's CycloneDX properties (`aquasecurity:trivy:SrcName` and its
version parts), and since 2026-12-23 from the `sourceInfo` sentence of Trivy's SPDX
(`built package from: <name> <version>`, D84 revised: measured on Trivy 0.74.0, a Debian 12
image gave 40 findings from the SPDX document and 370 from the CycloneDX one). One shape is
still not read:

- **Any generator that writes no source at all.** A deb or apk component with no source
  statement cannot be told apart from one whose source has its own name, which is the common
  case and is judged correctly.

And one is read and still not judged: an apk package in a Trivy SPDX document. Its purl says
`distro=3.18.2`, a release with no distribution name, and SPDX has no operating-system
component to name one, so the package has no key and is reported not evaluated.

**Why deferred.** The source-less shape has no honest signal in the document: reporting every
source-less deb as not evaluated would mark most of a correct syft SBOM unevaluated, because
syft omits `upstream` when the names agree. Keying a bare release to Alpine would be a guess
the document does not support.

**Revisit when** a user reports a finding the image scan gives and the image's SBOM does
not, or a document states which distribution a bare release belongs to.

---

### Scanning every platform of a multi-platform image in one run

`--platform all`, as some scanners offer: resolve every platform an index carries and
report each. D119 scans exactly one platform per run and records which, and a pipeline
that ships several architectures runs the scan once per `--platform`.

**Why deferred.** Every renderer, the verdict and the exit code are built around one target
per run. "All" turns one report into N, and every question D11 and D21 answer once — which
platform's findings set the exit code, whether one unreachable platform makes the whole run
incomplete — needs a second answer. The per-platform loop a caller writes today costs one
line of shell and gives the same information without any of those decisions.

**Revisit when** a user asks for one combined verdict across platforms, or the differential
needs to compare a non-host platform weekly (it would then want the loop inside `scandiff`,
not in `assay scan`).

---

### What a directory scan does not read

`vendor/`, `go.sum`, and the module cache. A directory scan reads `go.mod` and stops (D23).

**Why deferred.** Each answers a different question and none is free. `vendor/` is the most
tempting — `vendor/modules.txt` lists the exact modules a vendored build uses, which is
closer to the truth than `go.mod` — but it exists only in vendored repositories, so it would
make the accuracy of a directory scan depend on a project layout the user did not choose for
our benefit. `go.sum` holds every version ever *considered*, not the ones selected, so it
over-reports by a wide margin. Reading the module cache to compute a real build list means
reimplementing minimal version selection, which is a different project.

**Revisit when** someone scans a vendored repository and finds the answer thinner than they
expected. `vendor/modules.txt` is the cheap one of the three: exact when present, and the
honest shape is "use it when it is there, say so when it is not".

**Groundwork.** `gomod.Parse` takes a directory, not a file, so a second source inside that
directory is an addition rather than a signature change.

**Added 2026-11-23 (QA 2026-11-20).** Three more manifests are recognized and not read, and
since this date a scan names them on stderr instead of passing over them: `pom.xml` (it
declares dependencies, not the versions a build resolved), `gradle.lockfile` (no reader), and
a `package.json` with no lockfile beside or above it (ranges, not versions). Reading
`gradle.lockfile` is the cheap one — a flat `group:artifact:version=configurations` list — and
is not built because no user has asked and the built jar already answers. Resolving a
`pom.xml` means reimplementing Maven's inheritance, property and BOM resolution, which is a
different project. **Revisit when** someone scans a Gradle project that ships no jar.

**Added 2026-12-14 (D200, second Codex review).** NuGet's version 3 `packages.lock.json`, which
NuGet.Client's development line writes with each target framework at the top level instead of
under `dependencies`, is not read. Before D200 such a file was read as empty: with a real
package in it, the scan was clean, exit 0. It is now listed in `unread[]` with a reason that
names the version, so `--fail-on-incomplete` exits 2. Reading it is a new layout, not a fix;
which NuGet release first writes it was not checked. **Revisit when** a user scans a project
that has one.

---

### Disclosing the deliberate directory-scan prunes

**Partly resolved 2026-12-07.** The depth limit is no longer silent: a lockfile found below
the six levels is named `not read` with the reason and counts as incompleteness (stderr,
`unread[]`, SARIF `assay/not-read`, `--fail-on-incomplete` in both scopes); since 2026-12-23
that includes `requirements.txt` and `uv.lock`, which the first version left out on a comment
that said they were never read. The three pruned directory names below are still not
disclosed, and what follows describes them and the depth limit as it was.

A directory scan does not walk everything under the root, and says nothing about what it left
out. `internal/cataloger/dirscan/walk.go` prunes three directory names by exact match —
`node_modules`, `vendor` and `.git` (`excludedDirs`, `walk.go:82`) — and stops descending six
levels below the root (`maxDepth`, `walk.go:117`), both by returning `fs.SkipDir` from the
walk callback (`walk.go:173`, `walk.go:182`). Nothing downstream mentions either one:
`internal/scancmd` prints `not pinned:` and `not read:` lines for manifests it found and could
not use (`scancmd.go:559`–`scancmd.go:564`), `internal/report` renders the not-evaluated
counts, and no renderer prints a pruned directory or the depth cap at all. `docs/DESIGN.md`
states the two limits in prose; that is the whole of the disclosure today, and it is a
document, not scan output.

**The prunes are deliberately NOT incompleteness.** #136 made a subtree whose `ReadDir` fails
into an `Unread{Failed: true}` that reaches the `not read:` line and `--fail-on-incomplete`,
and kept the prunes out of that channel by construction: `excludedDirs` and `maxDepth` return
`fs.SkipDir` on the FIRST callback for a directory, so `ReadDir` is never attempted and the
error branch cannot fire. Each prune test now asserts the empty unread list so that stays
true. "We decided not to look" and "we looked and could not see" must not reach the exit code
as the same thing — every repository with its dependencies installed has a `node_modules`, and
routing it into `Unread` would fail `--fail-on-incomplete` on essentially every scan.

**A third omission is not even a decision yet.** `filepath.WalkDir` does not follow symlinked
directories, so a manifest reachable only through a symlink is invisible with no prune, no
error and no entry anywhere.

**What is open is whether and how to disclose.** A stderr line naming the directories not
descended into costs nothing structural but has no place in `--output json` or SARIF; a
`Summary` field is the honest shape for a machine reader and is a schema bump, `--output json`
being versioned and golden-tested. That was the same question #136 left explicitly untaken for
unread manifests ("a Summary/JSON/SARIF field for unread manifests … a separate decision"); D109
has since answered it — `unread[]`, `summary.unreadManifests`, the `assay/not-read` SARIF rule
and the table's `not read:` list are that channel — but, per the paragraph above, it
deliberately carries only `Unread{Failed: true}`, not the prunes. Whatever is chosen for the
prunes must not make a routine `node_modules` skip read as coverage the scan does not have.
**Revisit when** a user reports a manifest missing from a directory scan that turns out to sit
under `node_modules`/`vendor` or below six levels.

---

### npm and PyPI directory scanning

`package-lock.json` and `poetry.lock` / `requirements.txt`, the same way `go.mod` is read now.

**No longer deferred — promoted to slice ⑥ on 2026-08-03, and it was not a feature gap.**
Measured: a directory holding `go.mod` and `package-lock.json` reports 3 findings and
`0 not evaluated` where the same packages as an SBOM report 27. The deferral above reasoned
that a second `Cataloger` "proves less than the first did", which was true of the cataloger
and false of the scan — nothing disclosed that the other manifests existed, so the omission
was invisible to the skip counter D20 built to make omissions visible. Recorded as D26.

The revisit trigger ("someone scans a JavaScript or Python project") was the wrong trigger:
it required a user to appear before the defect could be noticed, when the defect was
reachable by reading the dispatch in `scancmd.go`. A trigger that waits for a report is the
wrong shape for a silent failure.

`requirements.txt` stayed out at the time, and **D38 brought it in on 2026-08-06** without
reversing the reasoning: the lines that name exactly one version become packages, and every
other line is counted and named. Refusing the file to avoid guessing at some lines threw away
the ones that need no guessing.

---

### ~~SARIF output~~ — resolved in slice ⓴ (D55)

`--output json` is assay's own schema, versioned and golden-tested. SARIF is the format
GitHub code scanning and most CI dashboards ingest, so it is what makes findings show up
next to the code rather than in a log.

**Why deferred.** SARIF is a large specification and only a narrow slice of it is relevant
here — `runs[].results[]` with a rule per advisory and a physical location per package. The
work is not the mapping, it is deciding what a "location" means for a package that came out
of a container layer: a purl is not a file range, and the natural answer (the package
database path plus the layer digest) is already carried in the JSON output but is not what a
code-scanning UI expects to highlight. Getting that wrong produces findings pinned to the
wrong line of the wrong file, which is worse than no SARIF at all.

**The revisit trigger has fired, and it did not help as much as expected.** Slice ③ landed,
so a directory scan is now possible — but it reads `go.mod` and reports modules, not source
locations. The finding's location is still `<dir>/go.mod`, a single file, and a binary scan's
is the binary. Neither is the "line of code that introduced this dependency" a code-scanning
UI wants to highlight. What actually removes the obstacle is a cataloger that knows where in
the tree a dependency is declared, which nothing here needs yet.

**Revisit when** someone wants assay's results in GitHub code scanning. That is now the only
trigger; the filesystem one has been discharged.

**Groundwork.** `internal/report/json.go` already assembles every field SARIF needs
(advisory ID, aliases, severity band and score, package name and version, purl, the source
package, and the layer digest and path of every location) from a single `Summarize` call, so
a SARIF renderer is a third `Reporter` over the same data rather than a new traversal.


**Resolved 2026-08-11.** The mapping was never the hard part; the question the entry named —
what a location means, and what happens to a package with no finding — turned out to have a
sharper form. GitHub code scanning does not support `invocations[]`, so the spec's own channel
for "what this run could not do" is invisible in the consumer that matters. D55 emits skips
there AND as results, so a partial scan cannot read as a complete one — note-level for the
matcher's own skips, and since D109 and D158 warning-level for a manifest not read and for a
component with no version or purl, because the target can fix those. See D55 for why an
unrated finding gets no `security-severity` and why fingerprints ignore the version.

---

### ~~Ingesting NVD as a rating source~~ — resolved in slice ⑦ (D27)

D25 made a finding carry every source's rating rather than one winner. NVD is the obvious
next source: it rates nearly everything, and the gap D25 exposes is that 14 of a real Django
scan's 19 findings are rated by GHSA alone while PYSEC supplies no severity at all.

**Groundwork.** A new provider writes `Advisory.Database = "NVD"` and the
matcher, the gate and all three renderers pick it up with no change — that was the point of
building D25 as a mechanism rather than special-casing two source names. Adding NVD is a
provider, not a redesign.

**Why deferred.** The cost is in the data, not the code. NVD is a different shape from OSV
(CPE match ranges, not purl-keyed `affected[]`), so it needs its own normalization into the
OSV shape D1 requires, and CPE-to-purl matching is its own well-known problem — the place
grype spends much of its complexity. The feed also has a request-rate policy and an API-key
regime that the current "fetch archives over HTTPS" provider shape does not model.

There is also a correctness question worth settling first. On the Django differential, grype
matched assay's GHSA rating on 19 of 19 findings and assay's PYSEC rating on 1 of 15, which
is consistent both with grype taking the highest and with grype following GHSA — the sample
cannot separate them because PYSEC rates none of them. NVD would supply the third opinion
that tells those apart, but it would also change what `--fail-on` fires on for a large number
of currently-unrated findings, which is a verdict change, not an enrichment.

**Revisit when** a scan's unrated findings are the thing blocking a decision — concretely,
when `--fail-on-unknown` is being turned on and immediately becomes noise, which is the
signal that "nobody rated this" has stopped being informative. At that point measure first:
how many of the unrated findings NVD actually rates, and how many verdicts flip.

---

**Measured 2026-08-03.** The entry above said to measure first; this is that measurement,
against a schema-5 database of 32,046 advisories and NVD's 2.0 API.

*What NVD would add, as a severity source:*

| | |
|---|---|
| advisories assay rates `unknown` | **8,029 (25%)** |
| of those, carrying a CVE NVD could be asked about | 7,021 |
| of those, carrying **no CVE at all** | **1,008 (13%)** |
| random sample of unrated CVEs queried | 60 |
| known to NVD | 57 (95%) |
| carrying a CVSS score | **56 (93%)**, 95% CI 84–97% |
| scoring **high or critical** | **29 (48%)**, 95% CI 36–61% |

Nearly half of what assay reports as `unknown` NVD rates high or critical. Scanning assay's
own binary makes this concrete: all three findings are unrated, so `--fail-on low` — the
lowest threshold there is — exits 0. NVD rates two of them 7.8 (high) and 5.3 (medium); the
third carries no CVE and would stay unknown. That is the 13% arriving in a three-finding scan.

*What NVD would add as an independent matching source — the part that does not work:*

NVD keys on `vendor:product`, and for a language package that pair is a curated string no
purl can derive: `pkg:golang/gopkg.in/yaml.v3` is `cpe:2.3:a:yaml_project:yaml:...` and
`django` splits across two vendors (`djangoproject` and `django_project`). So a full provider
needs a purl→CPE dictionary, which is where grype spends much of its complexity.

That dictionary can in principle be *learned* rather than written, by joining OSV and NVD on
the CVE they share — 10,596 (ecosystem, package) pairs are reachable that way. Sampling 50 of
them and resolving each against NVD:

| ecosystem | rows teaching a trustworthy mapping |
|---|---|
| Alpine | 17 of 20 (85%) |
| PyPI | 5 of 7 (71%) |
| npm | 7 of 14 (50%) |
| **Go** | **1 of 9 (11%)** |

24% of the sampled CVEs carry no CPE at all, and **those rows are not awaiting analysis, they
are `Deferred`** — NVD's status for records it has decided not to enrich (9 of the 12, against
2 `Awaiting Analysis`). Five of Go's six CPE-less rows are `Deferred`. The gap is a decision,
not a backlog, so it will not close by waiting.

**The conclusion the numbers force.** NVD is a strong *severity* source and a weak *matching*
source, and it is weakest exactly where assay's unrated population is largest: Go supplies
4,125 of the 8,029 unrated advisories and is the one ecosystem whose CPEs cannot be learned.
Alpine maps best, and is the one place NVD's version ranges would be wrong anyway, because
distros backport fixes — the hazard already recorded under RHEL-family support.

**Resolved 2026-08-04 as D27.** The shape the measurement pointed at is the one that
shipped: NVD joined on the CVE as a *rating* source, never as a matching source, reusing D25's
mechanism unchanged. The full-corpus run on 2026-08-05 rated **354,067** CVEs. The independent
CPE matcher this entry weighed against it stays unbuilt and stays contradicted by the same
evidence — see *Debian and Ubuntu package support* and *RHEL-family package support* for the
backport hazard that is the reason.

---

### ~~VEX and ignore rules~~ — resolved across D102 and D104

Suppressing known-irrelevant findings. The ignore-rules half shipped in D102: a `.assay.yaml`
of waivers, applied as the recorded filter between `Matcher` and `Reporter` (a scancmd step
after Match, so the matcher stays pure), with the project's own discipline layered on —
every waiver states a reason, may expire, and is counted and shown rather than silently
dropped. The OpenVEX document-input half shipped in D104 (2026-08-28): a repeatable
`--vex <path>` applies a producer's `not_affected`/`fixed` statements through the same
suppressed-finding plumbing, exactly as this entry predicted ("deferred on scope, not
architecture"). CSAF VEX and CycloneDX VEX as *input documents* remain unbuilt — assay
already consumes Red Hat's and SUSE's CSAF VEX as *database providers*, which covers the
main real-world source of them; revisit if a user has a standalone CSAF/CycloneDX VEX
document to apply to a scan, at which point D104's statement model is the target to
normalize into.

---

### Binary support beyond Go

Go first, via the standard library's `debug/buildinfo`, which returns the module list
directly. Java is the natural second (`MANIFEST.MF`, `pom.properties`).

**Why deferred.** Binary support is not one feature — it is one feature per language, and
they differ enormously. Rust works only when built with `cargo-auditable`. Stripped C/C++
leaves nothing reliable; recovering dependencies means string heuristics and symbol
matching, with false-positive rates that make it a research problem rather than a task.

Support is decided per language rather than promised as a category.

---

### Alpine tracker candidates (D179's second step)

**Narrowed by D190 (2026-12-11).** The fix rows OSV's conversion of secdb drops are now read
from secdb itself. Still not read, and not what this entry is about: secdb identifiers that
are not CVEs, and rows whose version the apk comparer does not read.

D179 decided that every Alpine result states that its scope is the fixes Alpine has recorded, and that
the Alpine security tracker's `fixed=false` states may later be shown as a separate list of
candidates the distribution has not confirmed. The statement is the first step, built 2026-12-07
(report schema 28); the candidates are deferred.

**Why deferred.** No redistribution terms were found for the tracker's aggregated data (secdb is
CC BY-SA 4.0, the tracker program ISC). The only source in hand is the public
security.alpinelinux.org, which must not become an operational dependency of `db build`. The
tracker's public branch list is built around current, not superseded, vulnerable versions, so it
alone cannot vouch for the coverage of older installed builds, though a CVE's detail can still
hold their state. Its
internal schema is declared unstable before 1.0. The public branch list cannot show that a build
was looked up and found nothing, so a `searched` with 0 needs per-build coverage evidence the
public pages do not give. And closing a candidate on Alpine's not-affected record needs secdb's
`secfixes["0"]` as a new input: OSV Alpine as ingested carries none — 3.19's 34 such entries sit in
withdrawn records, dropped under D16, and 3.25 has none — and a withdrawal is not a not-affected
statement.

**Revisit when** the data's redistribution terms are confirmed and a tracker instance run by the
project, or a snapshot whose use is permitted, can be rebuilt reproducibly at `db build`; or a
customer reports a miss of the CVE-2026-38753 shape on a supported Alpine release.

**Groundwork.** The 2026-12-07 measurement on main b335890 (D179) fixes the regression inputs:
three digest-pinned layouts, the static verdicts per origin–CVE, the backport (38754), the
subpackage duplication (`busybox-binsh`, `ssl_client`, `libssl3`) and the branch case (3.19 zlib
against 3.25's `1.3.2-r0`), and the same-key case (3.25-main zlib `CVE-2026-22184` under both
`secfixes["0"]` and `1.3.2-r0`). The public tracker holds no open state on that key or on busybox
`CVE-2021-42373`, so closing a candidate on a negative record has no real input yet and needs a
constructed fixture (D179, criterion 12). Direct NVD CPE matching on apk (Grype's way) was
measured at the same time and is deferred with it: in that sample it found nothing the tracker
did not, and adopting it would revise D27.

---

### A secdb file lost in a `db build` that is not pushed

`db build` records each Alpine secdb file it read (D190, revised 2026-12-14) and compares nothing
with that record; `db push` refuses a candidate that lost a file. A database that is built and
used without `db push`, such as a mirror operator's own build, can lack a release's supplement
after a secdb file stops being served, and the build says only that the file was not published.

**Why deferred.** A build-time comparison with the seed was built and removed the same day. A
build that failed on it had one remedy, `ALPINE_SECDB_ENABLE=0`, which drops every supplement
record; the push guard has `--force` (D157's division: the build fails on what it cannot read,
the push refuses a loss).

**Revisit when** someone builds and serves databases without `db push`, or an override is wanted
at build time that keeps the rest of the supplement.

---

### A secdb file that keeps its packages and loses part of their fixes — resolved 2026-12-28, but for a small loss

**Resolved 2026-12-28 (D190 revised, Codex cross-check, item 6), except where stated.** The
unit is neither packages nor fix pairs: it is the rows the seed's supplement held, each asked
for in the new database, with a row OSV took over counted as held. `db push` refuses a
candidate that lost more than 5% of one release's rows over two packages or more, and `db
build` a file whose fixed versions stopped reading. What is left: a loss under one package
alone, whatever its share, or within the 5%, is a line in the build log; a build with no seed
compares nothing; and a fix secdb took back is told from a lost one by secdb's own files (moved
to "0", or a CVE fix of the package still named at that version or later), so a small release
in which Alpine withdraws the newest fix of two packages at once, and says nothing, needs one
forced publish. The entry below is kept as it was written.

`db push` holds each Alpine secdb file to the packages it names (D190, revised 2026-12-14) and,
since 2026-12-16, to the packages in it that name a CVE fix; `db build` refuses a null, blank or
padded name, version key or identifier (revised 2026-12-15). What is now seen: a file whose
packages lose every CVE fix -- rows rewritten into other identifiers, versions turned into "0"
or removed -- in more than ceil(5%) of the file's packages that name one. What is not: a file
that trims fixes while every package keeps one CVE fix, which moves neither count, and a loss
within the tolerance; a database published from either lacks those supplement records.

**Why deferred.** A count of fix pairs would refuse secdb's own history trims: trimming a file's
one or three longest histories takes 2.11% to 18.38% of its pairs on healthy data, where the
count of packages that name a CVE fix moved at most 0.39%. Nothing measured yet tells a trim
from a package losing part of its fixes.

**Revisit when** a published database is found to have lost supplement records this way, or
secdb's history trims are understood well enough to hold fix pairs.

---

### A padded name or version in the formats that do not trim one

**Partly resolved 2026-12-28 (D200 revised, Codex cross-check, items 4 and 12).** A name its
ecosystem cannot hold, a padded one included, is counted not evaluated in the npm, pnpm, yarn,
Pipfile, Poetry, uv and Cargo readers. Padded versions, and names in the other formats, are as
described below.

A Composer, npm or NuGet name that is blank or padded is counted not evaluated, and a padded
Composer or npm version is read trimmed, as those tools read it (D200, revised 2026-12-15). In
the other formats a version of blanks alone is no version, and a padded name or version is kept
as written. How each format's lookup and comparer take such a value was not measured, so a
padded name there may match nothing, as Composer's did.

**Why deferred.** Each format's own tool would have to be read for whether it trims, as Composer,
node-semver and NuGet were; this round read those three only.

**Revisit when** a real manifest or SBOM with a padded name or version turns up.

---

### A CycloneDX subject that is an operating system does not key the top-level packages

`metadata.component` of type `operating-system` names the report's target and keys its own
children (D166); packages at the top level of `components[]` are keyed by an operating-system
component beside them, or by their own `distro` qualifier, and not by the subject. Trivy reads
the same document with the subject as the packages' OS. Measured 2026-12-17 on main 2c89e2e3
(2,660 CycloneDX documents): none of the 154 written by a tool has such a subject. Syft, Trivy
and Grype write a `container`, `file` or `application` subject and put the OS in
`components[]`; the 54 documents that have an OS subject are hand-written QA inputs.

An experimental build that gave the subject to the top level changed 17 of the 24 hand-written
documents with the shape. Three gained a key, and one of those went from exit 2 to exit 0 with
no finding, because its purl names no source package (D8). Ten lost a key their own qualifier
had given them, to D198. Three subtests of
`TestRun_CDXBareListingJoinsItsQualifierOnlyUncoveredTwin` failed: a listing of another
release beside the subject was judged as the subject's release.

**Why deferred.** No tool measured writes the shape, the package is reported not evaluated
today rather than passed, and the change turns one loud result into a silent one.

**The other producers, 2026-12-17 on main 2050eecc.** Microsoft's sbom-tool writes SPDX only.
`trivy vm` (0.74.0) writes a `container` subject: on a Debian 12 cloud image (2026-12-18) the
operating system is a top-level component and each of the 324 deb packages carries
`distro=debian-12.15`, so all 324 are keyed today; rpm and apk images were not read by it here.
Red Hat publishes SPDX only; the CycloneDX examples in its guidelines repository have an operating-system subject
and also an operating-system component at the top level. Docker Scout was not run (it needs
Docker and a login). cdxgen was not run either: its `-t os` mode inventories the host it runs
on, and this was read from its source and its own `docs/OBOM_LESSONS.md`, not observed. Read
that way, it writes an operating-system subject with the packages at the top level; up to
13.4.0 (12.9.3 is still the `latest` of `@cyclonedx/cdxgen`) a deb or rpm purl carries no
namespace and no `distro` qualifier, which is the shape, and from 13.5 each carries
`distro=<ID>-<VERSION_ID>` and is keyed by it. Documents built from cdxgen's own osquery test
rows in the older spelling left every package unkeyed (14 of 14 deb, 13 of 13 rpm): exit 2
alone; beside one evaluated package, exit 0 with no gate and under
`--fail-on-incomplete=target` (the cause is `coverage`), exit 2 under the bare flag. Grype
reports nothing on the same documents and exits 0. Those purls name no source package either,
so the subject's key alone would judge binaries on binary names (D8).

**cdxgen observed, 2026-12-18, and what was built, 2026-12-21.** cdxgen 12.9.3 and 13.10.1
were run with `-t os` inside Debian 12 and RHEL 9 UBI containers. Both write the
operating-system subject as a display name (`Debian GNU/Linux`, version `12 (bookworm)`), the
packages at the top level, and beside them one operating-system component that is no
distribution: the running kernel image, `os-image`, version `5.15.0-203-generic`. `trivy vm` on
a Rocky 9 cloud image writes a `container` subject and `distro=rocky-9.9` on each of 421 rpm
packages, all keyed; it detects no operating system in an Alpine cloud image, so apk was not
observed.

- 13.10.1 is not the shape: every purl carries `distro=`. Its packages were unkeyed for
  another reason, the kernel image read as the document's operating system, and are evaluated
  since 2026-12-21 (the CHANGELOG entry gives the four readings and the comparison with an
  image scan).
- 12.9.3 is the shape, as read from the source: `pkg:deb/adduser@3.134`,
  `pkg:rpm/acl@2.4.0`, with no namespace, no `distro` qualifier, no source and, for rpm, no
  release in the version. 413 deb and 301 rpm packages are reported not evaluated, cause
  `coverage`: beside other evaluated packages that is exit 0 with no gate, and
  `--fail-on-incomplete=target` does not gate on them (the real documents exit 2 under it for
  their components that have no purl); the bare flag exits 2. Keying them from the subject alone would judge an rpm on a
  version without its release. By the owner's decision of 2026-12-21 this spelling is not
  read.

**Revisit when** a tool other than cdxgen up to 13.4.0 is seen writing this shape, or a user
needs the older cdxgen spelling read (its properties carry the release, epoch and source the
purl lacks).

---

### Which of two rpm databases is the image's

Of two rpm databases that hold packages, the first in the preferred order is read and the
other is listed in `unread[]` (D170 revised 2026-12-16), which `--fail-on-incomplete` turns
into exit 2. rpm itself reads the one `%_dbpath` names; assay does not read the image's rpm
macros. None of the 25 official images measured holds two databases with packages -- Docker
Hub's `oraclelinux:9` holds an empty one beside the real one -- so the case was reached with
constructed images only.

**Why deferred.** `%_dbpath` is set across `/usr/lib/rpm/macros`, `/usr/lib/rpm/macros.d`,
`/etc/rpm` and a vendor directory, with macro expansion; reading it is a second parser whose
mistakes would choose the wrong inventory silently, where today's rule reports the one it left.

**Revisit when** a real image with two rpm databases that both hold packages turns up.

---

### A Python egg that is a zip file

An image scan reads an egg installed as a directory (`<name>.egg/EGG-INFO/PKG-INFO`, D178
revised 2026-12-23). `easy_install` can also leave the egg as one zip file of that name, with
the same metadata inside it. That file is not opened: the distribution is not cataloged and
not counted.

**Why deferred.** It needs a zip reader on the layer stream for a format setuptools stopped
producing by default years ago, and no image measured holds one.

**Revisit when** an image with a zipped egg turns up, or the Java archive reader's forward
zip pass (D193) is generalised for another reason.

---

### `db push` checks the candidate after staging it

`db push` copies, strips and compacts the database before it compares the candidate with the
published artifact, so a push that is refused still spends the minutes the compaction takes
(4 to 7 on a 7.5 GB database, 2026-12-17). The comparison needs only metadata the live file
already holds: measured, it is the same value before and after staging.

**Why deferred.** `db push` does not take the writer lock (D116), so a check made on the live
file could be of other bytes than the ones packed; the annotations are written from the packed
snapshot and would have to be held to the early values. A refused push is rare and its cost is
time alone since Pack stopped holding the file in memory.

**Revisit when** refused pushes become routine, or `db push` takes the writer lock.

---

### ~~Red Hat's `under_investigation` product status is not read~~ — resolved in D188, revised 2026-12-28

**Resolved 2026-12-28 (Codex cross-check, decision C2).** It is stored as `undetermined` where
the document gives the package no settled status. What it leaves is under Known hazards. The
assay-only ceilings of the RHEL and UBI targets have not been measured with it.

Red Hat's CSAF VEX lists a product under `under_investigation` while it has not established
whether the product is affected. The provider reads `known_affected` and `fixed`. It leaves
`known_not_affected` out on purpose, because the store records what is affected, and passes
over `under_investigation` as well, so such a package is not reported for that CVE until Red
Hat moves it to one of the two it reads.

Measured 2026-12-23 on the archive of 2026-12-20 (82,994 documents). 928 documents use the
status, for 11,092 product ids. 6,980 of the ids resolve to a key assay stores, as 6,156
(document, key, package, module stream) pairs, and 6,150 of the pairs have no other statement
in their document; they are in 393 documents, 73 of which are CVEs assay stores no record for
at all. By key: RHEL 6 2,141, RHEL 9 1,215, RHEL 8 1,081, RHEL 10 979, RHEL 7 612, RHEL 5 95,
Hummingbird 23, RHEL 4 4. RHEL 8, 9 and 10 together are 3,275 pairs in 133 CVEs. It is not an
old backlog: 3,697 of the pairs are in CVEs of 2026 and 525 in CVEs of 2025. SUSE's archive of
2026-12-23 (81,880 documents) does not use the status at all.

**Why deferred.** Reading it is a new reporting state on Red Hat keys, not a repair. The
candidate is D188's `undetermined`, which Debian's tracker word already maps to: reported,
counted, passed over by `--fail-on <band>` alone. It would add findings to every RHEL scan
that the differential has never counted, so its assay-only ceilings would have to be re-seeded
from a measured run, and some of the pairs name things no rpm database holds
(`rhel10/firefox-flatpak`). That is a decision about what a RHEL report shows, to be taken on
these numbers and a measured differential, and was not taken inside a review's fix round.

**Revisit when** it is decided to report them, or a CVE that sat under investigation for a
RHEL 8, 9 or 10 package turns out to affect it and a scan in between said nothing.

---

## Known hazards

Not deferred decisions — traps to handle when the relevant code is written.

**What the runs against real tools left (2026-12-31).** npm 10.9, Poetry 1.0.0, 1.0.5 and
1.0.10, seven real Debian and Ubuntu images, and a real registry (CNCF distribution, htpasswd,
a compiled credential helper) were run against the fixes that had only seen written inputs.
One defect came out and is fixed (the empty lock of an old Poetry, D200). Two things were seen
and left:
- npm: the scan reads the lockfile alone. A `package.json` that requires a package the lock's
  own root entry does not list is not noticed: one package, exit 0, where `npm ci` refuses the
  pair. The check for a lost dependency compares the lock with itself, by decision; comparing
  it with `package.json` is a second promise.
- Registry credentials: when the environment credential is refused, the error still advises
  `docker login <registry>` first. The environment is read before that login, so the advice
  alone changes nothing. `DOCKER_AUTH_CONFIG` was given its own advice for this reason; the
  environment was not, because two existing tests hold the sentence and the area had been
  repaired twice.

Not run even so: a hosted private registry and a real account, a token server, a helper
product such as wincred or ecr-login, Poetry 1.0.1 to 1.0.4 and 1.0.6 to 1.0.9, and
`dpkg-query` itself (the status file was the reference).

**What the third review of the cross-check fixes left (2026-12-28).** Each was found by an
independent read of a repair, and each is recorded here instead of being given one more rule,
because its area had been repaired twice.
- npm: a dependency the root project requires is reported lost only when the lockfile resolves
  that name under no directory at all. A name resolved only for a workspace member, or only
  nested under another package, is taken as resolved. `npm ci` installs from a lock keyed by
  another path (a project reached through a link), and asking for the root's own key called
  such a lock incomplete.
- rpm sources in an SBOM: a main package listed with no epoch states none, so the epoch its
  `arch=src` package states is used; a listing that writes epoch 0 reads the same and is taken
  the same way, so a stated 0 against a stated N is not reported as a contradiction. The
  dispute between a main package and an edge is asked only where the subpackage names its
  source rpm. A source rpm file name with a slash inside its version part is still read.
- a typed target: a query that itself holds an `@` (`app:1?user=me@corp.example&sig=...`) is
  cut at the `@` first, and what follows is printed in the error and recorded in the sidecar.
  A reference holds no query at all; the withheld forms are a login before the registry and a
  query with no `@` in it.
- Fedora epochs: when Koji answers for some builds of a package and not for others on one
  night, a "no epoch" confirmation learned earlier can be dropped, and an outage the next night
  then reads the fix at the epoch another update states.
- Alpine secdb guard: fixes secdb moves to "0" (not affected), or withdraws from a package
  that still names a later fix, are not counted as lost. A damaged file whose lost rows all
  look like that passes this guard and is left to the package-count and file guards; a
  package's newest fix withdrawn with nothing after it is refused, and the operator's override
  is the remedy.

**While Photon's feed is not found, its keys are held at the last published night
(D110 revised 2026-12-28).** `photon_cve_metadata/` left Broadcom's host on 2026-12-23. The
nightly sets `PHOTON_HOLD_MISSING=1`, so while all three files answer `404 Not Found` to every
request the seed's `Photon OS:3`, `:4` and `:5` keys are carried forward, frozen, and the
publish goes on. If only some of the files come back, the build fails again until a person
decides.
What Photon fixes or withdraws meanwhile is not in the database, and a Photon scan shows only
the frozen date. Nothing reopens the failure issue while the hold lasts: the run page carries a
warning annotation and `db status` lists the frozen keys. The hold is for "not found" alone and
ends by itself the night all the files answer. Revisit: if the files are not back, read Photon's
advisories from another source (`photon_oval_definitions/` on the same host had not been
written since 2026-10-30 when this was recorded), or retire the three keys so a Photon scan
reads not evaluated instead of an ageing answer.

**Revised 2026-12-28 (Codex cross-check): the hold now has an issue of its own.** Two
sentences above no longer hold, "a Photon scan shows only the frozen date" and "Nothing
reopens the failure issue while the hold lasts". The published artifact names each held key
and the date its data was last current (`dev.assay.held`, `status.json` `published.held`), and
the nightly keeps the pinned issue `ops: published data is held from an earlier build` open
until the artifact holds nothing. Its stages are 7, 14 and 30 days, counted from the date of
the seed's data and not from the first held night: the owner is told, a substitute source is
verified beside the held data, support is judged again. The procedure is in `docs/DESIGN.md`.
`photon_oval_definitions/` stays unread until that comparison is recorded and reviewed, and no
key is retired automatically. What is left: a fix or a withdrawal Photon publishes meanwhile
is not in the database; the issue announces the stages of the oldest key alone, which matters
once a second provider can be held; an artifact published before this change says nothing of
what it holds; and the GitHub side has not run yet.

**A layer packed on Windows has another digest than the same database packed on Linux.**
bbolt on Windows extends the file to the size of its memory map, so the compacted database
ends in zeros the Linux file does not have (938 MB of them on the 2026-12-17 database). The
content is equal: every bucket hashes the same, the first 6,577,635,328 bytes are the
published file byte for byte, and gzipping only those bytes gives the published layer digest
`8f003686…`. Measured 2026-12-18 by pulling the published artifact and pushing it to a local
registry from Windows. The nightly publishes from Linux, so the published digest is one; a
publish from a Windows machine would be a second digest for the same content and would need
its own signature. Revisit: pack only up to bbolt's high-water page if a publish ever runs on
Windows.

**A withdrawal in one OSV archive does not take back an older live copy from another.**
`revisions` (QA 2026-12-03) keeps the newest revision of a record by `modified` across the
ecosystem archives, but a withdrawn record is counted and dropped before it reaches that table
(D16). When two archives were exported at different moments and the newer revision is the
withdrawal, the older live copy from the other archive is stored, whichever archive is read
first, and it serves every ecosystem the record names until a later build reads both archives
after the withdrawal. Reproduced 2026-12-23 through `Fetch` over two test archives: npm held a
record modified 2026-12-01, PyPI the same id modified and withdrawn 2026-12-02; the id was
stored live in both orders, and the build line read `0 older revision(s) not stored over a
newer one`. How often the real archives are skewed this way was not measured. Closing it needs
a way to take back a record the provider has already emitted, which `Fetch`'s emit callback
does not have, or a first pass over every archive that reads ids and dates alone. Revisit: when
a retracted advisory is seen in a published database, or when the store gains a per-record
delete for another reason.

**The Fedora release list is kept by hand.** `fedora.DefaultReleases` changes about twice a year
and nothing compares it with Bodhi; it missed Fedora 45 until QA 2026-11-20. Check it against
`https://bodhi.fedoraproject.org/releases/` when a Fedora release ships or reaches end of life
(F43 does on 2026-12-02). Revisit: read the current releases from Bodhi at build time if the list
is missed again.

**A directory collected by name is not followed through a link.** dpkg's `status.d` and
journal, pacman's local database and Bitnami's marker directories are collected where a layer
spells them. Where an upper layer replaced such a directory, or one above it, by a link, the
layers below are no longer read from (D54 revised 2026-12-23: the scan had read the stale
copy), and what is behind the link is not collected, although a single file such as `status`
is resolved through links. What the scan then says differs. A pacman image ends with `no
supported package database found`, exit 2. A `status.d` behind a link is neither read nor
reported; Bitnami's packages are not found and the scope says `none`; a journal behind a link
is not applied. Those three say nothing. dpkg's file lists (`var/lib/dpkg/info`) are
collected by name too: with `/var/lib/dpkg` a link, no dpkg package owns any file, and a
Python distribution a Debian package installed is reported as a PyPI package as well
(measured 2026-12-23: `python3-requests` and PyPI `requests`, four findings more). A link
inside the collected directory, as when one
package's directory of pacman's database is replaced by a link, still leaves the lower
layer's files of that name read. No image measured has these shapes (distroless images carry
a real directory), and a link at or above a directory has no end of forms. Revisit: if a
published image keeps one of these directories behind a link.

**A layer that writes the apk database through a directory link's name leaves two copies by
name.** A layer's entry is read under the name it was written by. Where a base layer has `lib`
as a link to `usr/lib` and its database at `usr/lib/apk/db/installed`, and a later layer
spells the file `lib/apk/db/installed`, the scan sees two files. The newer one is read. The
older is not listed while every record of it is in the newer (D170 revised 2026-12-23); once
the later layer changes a version it is listed as a second database, and
`--fail-on-incomplete` exits 2 on a complete inventory. Docker, BuildKit and kaniko write the
resolved path, so this needs a layer assembled from a tar by hand or by a tool that does not
resolve links. Revisit: if a published image has the shape.

**A chain of links can build a path that takes minutes to resolve.** A link target is held
to 4,095 bytes and a chain to 40 links (D112), but each hop splices its target into the path
being resolved, and the cost of a pass grows with the square of that path's length: measured
without `--timeout`, 8 such hops took 6 s and 20 took 65 s. With `--timeout` a layer pass
ends on time; the links under the npm roots are resolved between passes and are not ended by
it (the entry on the deadline below). Linux resolves such a chain without trouble, so
refusing it by length would refuse a legal path. Revisit: make the resolver's per-entry work linear in the path, if a scan
without `--timeout` is ever to be bounded in time.

**Two lockfile names of one format in one directory are both read.** `Gemfile.lock` beside
`gems.locked`, or `packages.lock.json` beside `packages.<project>.lock.json`, are each
cataloged (D69 revised 2026-12-23). Bundler reads only the one its Gemfile's name selects, so
a stale twin adds its packages to the inventory: findings that may not apply, never a
package missed.

**A Windows x64 build was quarantined by AhnLab V3 Lite (2026-11-18).** The release candidate
built from `3222370` was detected as `Trojan/Win.Generic.C5860390` on a developer machine. An
independent rebuild on a second hosted runner produced the same SHA-256, so the candidate's
bytes are reproducible from that commit and toolchain. The quarantined file's own hash was not
computed, and whether the detection is a false positive is not established.
v0.18.5 shipped without Windows binaries for that reason; v0.18.6 ships them again, by
decision, with the vendor's analysis still not requested. Windows binaries are not
Authenticode-signed: what is signed is the checksums file, which `install.ps1` verifies. If a
user reports the binary quarantined, the things to check are that the file matches the signed
checksum, and whether the vendor has been asked to re-analyse that release's hash.

**~~A waiver naming one GHSA id takes the GHSA records OSV aliases to it.~~ — resolved
2026-12-28 by D171 revised (Codex cross-check, decision C1).** OSV exports aliases as a
closure. Where one upstream report covers two advisories (a Go vulnerability report that names
two GHSA ids), each GHSA record carries both CVEs and the other record's id, the two join into
one finding (D25), and each reads as a record that bundles both CVEs (D171). The id of either
is then a name of the whole finding. In `github.com/swaggo/http-swagger` v1.2.5 an ignore rule
or a VEX statement for GHSA-49w7-5r33-jm9m, the moderate one, suppresses the finding whose
displayed record is the high GHSA-xg75-q3q5-cqmv, and exit 1 becomes exit 0. argo-cd's
GHSA-2vgg-9h6w-m454 takes the critical GHSA-x32m-mvfj-52xv the same way. Measured 2026-12-23:
175 pairs of live GHSA records in the Go, PyPI, crates.io, RubyGems, Packagist and Maven
archives share a package and several CVEs. Naming the CVE waives that CVE alone and keeps the
finding (D171 revised), so the CVE is what to name. Closing it means keeping two records of
one database as two findings, or making the record the unit of a waiver; both change how
findings group. Revisit: with a decision on D25's grouping, or sooner if a waiver of this
shape is found to have hidden a finding in use.

**Resolved 2026-12-28.** Where one database gave a finding two or more records that each name
more than one CVE, a waiver naming one of them waives that record alone
(`findings[].waived[]`, schema 45), and the finding is suppressed once each has been waived.
How findings group did not change. What is left: the finding keeps the displayed record's
severity when the waived record is the one that set it, so it still gates at that band until
the other is waived too.

**~~Azure Linux and Photon feeds carry no usable epoch~~ — resolved by D153, measured
2026-10-27 (found the same day).** Azure Linux's OVAL writes every fixed version with epoch
`0:`, including packages whose spec has an Epoch (perl's is 4), and Photon's feed writes no
epoch at all (nginx's spec has Epoch: 1). An installed binary that carries its epoch sorts
above every such fix. D153 drops the epoch from the source version on these keys, so every
package looked up through its source is judged on version-release alone.

The case left open was a binary looked up under a name of its own that carries an epoch. It
was measured on the published database, the real base images and every Photon spec, and none
was found:
- Azure Linux 2 and 3 name source packages only (439 and 465 names), so a subpackage reaches
  them only through its source. On the base images the only epoch'd binaries are
  ca-certificates-base, -shared and -tools, built from ca-certificates.
- Photon names subpackages too (674 names on 5). Of 1,864 Photon 5.0 spec files, 1,034 on
  4.0 and 920 on 3.0, two carry a nonzero Epoch and have a name in the feed. 3.0's ImageMagick
  (Epoch 1) is named only under its own name, which is its source's, so the source lookup
  judges it without the epoch. 5.0's nginx (Epoch 1, in two version trains) is the other. Its
  six subpackages listed under their own names (nginx-mod-njs among them) appear in exactly
  nginx's 23 advisories at nginx's fixed versions. Their own-name lookup misses on the epoch;
  the source lookup reaches the same advisory, and the matcher marks an advisory seen only on
  a hit. The Photon base images carry no epoch'd package.

`TestRun_D153_PhotonEpochSubpackageFoundThroughItsSource` and
`TestRun_D153_AzureLinuxEpochSubpackageFoundThroughItsSource` hold both shapes through `Run`.
Six mutations were all caught: the call site, each prefix, the rule, the source version, and an
advisory judged under the first name only. The unit test lists every Azure Linux and Photon
release, so a prefix narrowed to one release is caught as well (review wf_d60bfbd2-23b).

**Revisit when** a Photon or Azure Linux record names an epoch'd subpackage for a CVE its
source's record does not carry, or a package on these keys arrives without a parsable
SOURCERPM. Comparing version-release only for these ecosystems would then be the candidate.

**~~SUSE's bare product purl mis-splits a name that ends in a version-like segment.~~ —
resolved in D126 (2026-10-21, the same day it was found).** SUSE's generator emits the bare
product `libwmf-0_2-7` as `pkg:rpm/suse/libwmf@0_2-7`, so `packageOf` keyed its
`known_affected`/`known_not_affected` entries under `libwmf`: 11,753 document-and-package
pairs, 39,215 entries, 31,494 of them the package's only entry — a silent false negative on
`libwebkit2gtk-4_0-37`, `libglib-2_0-0` and 402 more. D126 names a bare id (status and no-fix
remediation buckets) by its product_id and keeps the purl split for `recommended` builds; the
bucket was measured exception-free in both directions, where every syntactic rule failed.

**~~SUSE `recommended` ids whose purl carries the whole NEVR as the name.~~ — resolved in
D131 (2026-10-21).** Found by D126's survey. 108,440 of 4,396,450 recommended ids carry
`pkg:rpm/suse/<name-ver-rel>@` — the build's NEVR in the purl *name* and an empty version
(`kernel-default-2.6.32.54-0.155.TDC.1@`, `httpd-2.4.37-51.module+el8…@`): Liberty Linux 7/8/9
(45,996), Confidential Computing TP 15 SP6 (16,736), SLES 11/12 Teradata (29,084), HPC 12 SP3
(16,597), SUSE Linux Micro 6.1 (27). (This entry first said "89,598", a mis-sum of those same
parts; the per-key measurement that D131 records gives the total.) The fold refuses all but
Confidential Computing, whose 16,736 ids (2,077 documents) fold to `SLES:15.SP6` and were
stored unfixed under a NEVR-shaped name, reaching nothing — a miss with no finding, not a
wrong finding. D131 splits such a product_id by rpm's rule when the purl's name is the
product_id verbatim and the result reads as a build, keeps anything else as before and
counted, and never lets a split build's range cross to Leap. The sibling bare leaf and the
`upstream` qualifier this entry proposed as name sources were measured and found absent: 0 of
the 16,736 purls carry `upstream`, 147 (the qemu builds) have a bare leaf in the document.

**A CSAF document changed after the archive was assembled but before the file's
`Last-Modified`.** D135 downloads the archive first and cuts the delta at the GET's own
`Last-Modified`, which closes the race the 2026-10-22 review reproduced (an archive rebuilt
between a pre-flight HEAD and the GET). The window that remains is upstream's own: a document
written after the tarball was assembled and before the file's mtime is in neither the archive
nor the delta until the next rebuild — a day for SUSE, two for Red Hat — exactly D129's
pre-existing lag. And when the archive copy is the newer one *and* converts to nothing (a
correction to not-affected served stale from a cache), the delta's record stands until the next
build: the inverse of the D129 hole, reachable only through a stale cache in front of the feed.
`ArchiveNewerThanDelta` on a nightly's progress line is the signal that the second path fired.

**Atomic database replacement on Windows.** `db update` builds into a temporary file and
renames over the live database, so a concurrent scan never sees a partial write. On
Windows, rename fails if the target is open. Needs explicit handling; do not assume POSIX
rename semantics.

**Distro release missing from third-party SBOMs.** Matching an OS package needs the distro
release (`Alpine:v3.19`), which a purl does not carry. syft records it in CycloneDX
properties (`syft:distro:id`, `syft:distro:versionID`), but that is a syft extension, not
part of the CycloneDX specification. SBOMs from other tools may omit it entirely, leaving
OS packages unmatchable. Scanning images directly avoids this — `/etc/os-release` is read
first-hand — but the SBOM ingestion path must degrade honestly: report the packages as
skipped, never silently treat them as clean.

**Severity normalization.** OSV carries severity as CVSS vectors — the Go dump contains both
`CVSS_V3` and `CVSS_V4` — and **half of all records carry none at all** (4,335 of 8,617).
`--fail-on` needs a single band from that, and absent severity must never become "low". See
D17; this is common enough that it is a main path, not error handling.

**Redundant `versions[]` arrays.** OSV records often enumerate every affected version
alongside the `ranges` that already describe them, repeated per distro release. A sampled
Alpine record spent most of its 4 KB on four copies of a ~90-entry version list. Storing
them losslessly (D13) is the default, but they may dominate database size once distro data
lands. Where `ranges` is present the enumeration is derivable; where it is absent it is the
only matching data, so any pruning must be conditional. Measure during slice 2 before
deciding.

**Resolved 2026-10-07 as D116.** An OS file lock on `<dbPath>.lock` now serialises the two
writers: `db build` and `db update` take it before touching `<dbPath>.tmp` and hold it
through the rename, and a second writer exits 2 at once rather than waiting. `PullSeed`
stays unlocked, since it writes into a private temporary directory. The entry below is
kept as the record of what was traced before the fix; its closing "fix shape" — a
per-process unique temp name plus a writer lock — is superseded, since D116 took the lock
alone and says why the unique name adds nothing under it.

**Concurrent `db build` and `db update` writers share `<dbPath>.tmp`.** Two database
writers pointed at one `ASSAY_DB_DIR` use the SAME temporary filename. `dbcmd.Update` (`internal/dbcmd/dbcmd.go:139`, behind `assay db build`) and `dbcmd.Pull`
(`internal/dbcmd/pull.go:83`, behind `assay db update`) each compute `tmp := dbPath + ".tmp"`
and each open with `_ = os.Remove(tmp)`, discarding the error. There is no lock file, no
flock, no mutex and no unique temp name anywhere on that path; bbolt's own lock is taken only
after a file is opened and only on that file, so it never sees the other process; and
`replace` is a short `os.Rename` retry (`replaceWaits`, ~850 ms in total) aimed at a
concurrent READER holding the live database open on Windows, not at a concurrent writer.

The traced outcomes are all quiet. Whichever writer renames last wins, so one process's entire
build can be discarded while that process prints its own exit-0 success line; alternatively
the second writer's `os.Remove` deletes a temp file the first is still filling, and the first
fails on a file that vanished under it. Scans stay fail-closed either way — `store.Open`
returns `ErrIncomplete` for a database with no metadata record (`internal/store/bolt.go:72`),
so a partially written file is refused rather than read as clean. The
`concurrency: db-artifact-writer` group both database workflows share protects workflow RUNS
from each other and has no bearing on two CLI processes on one machine.

`PullSeed` (`internal/dbcmd/pull.go:227`) builds the same `".tmp"` name but cannot collide:
its only caller passes a path inside a fresh `os.MkdirTemp("", "assay-seed-")` directory
(`cmd/assay/main.go:396`).

All three sites predate the #135 publish guard — `git blame` dates them 2026-07-30,
2026-08-04 and 2026-08-18 — so this is old rather than a regression, and it has never been
reproduced live: today one operator builds on one machine and CI serializes itself. The fix
shape is a per-process unique temp name plus an explicit writer lock beside the database, not
a longer rename retry. **Revisit when** a second operator or a second machine ever writes one
`ASSAY_DB_DIR`, or on the first reproduced collision.

**CSAF VEX scope lives on the product tree, not on the purl.** Red Hat's and SUSE's CSAF
documents name what a status applies to through a relationship id
(`red_hat_ceph_storage_5:openssh.src`); the purl is on the component leaf
(`pkg:rpm/redhat/openssh?arch=src`, version-less). In Red Hat's CVE-2024-6387 document, all
36 `known_not_affected` entries that resolve to an rpm purl resolve to a version-less one. A
converter that flattens a CSAF statement to its leaf purl therefore turns "not affected in
Ceph Storage 5" into "not affected anywhere", which with D121's purls would suppress the
finding on every RHEL image. Any path that reads CSAF as a waiver source (directly, or through
a CSAF→OpenVEX conversion) must carry the relationship's platform as a scope. assay's own
Red Hat and SUSE providers read CSAF as advisory data, where this does not arise.

**A Go-binary target is hashed in a read separate from its parse.** Since D196's revision a
directory scan and a jar target take a Java archive's packages, counts and hash from one open
file, and a file that changes while it is read is unread, exit 2. A single Go binary target
still records `target.sha256` from a read before `gobinary.Parse` opens it again, so a binary
replaced in between is reported with one file's packages and the other's hash. Neither read
detects a rewrite that keeps the size and restores the modification time. **Revisit when** a
Go binary target's hash is used to tie a report to bytes, or the shape is reported.

**A nested Maven package's location cannot tell nesting from a name.** Since D201
`unidentifiedArchives[]` carries `entryPath`, but a package's `locations[].path` still joins
the levels with `!` (`archive.jar!nested.jar`), and `!` is a legal character in a zip entry's
name. A Maven package in an entry named `a.jar!b.jar` and one in `b.jar` inside a nested
`a.jar` carry one location string; the matcher's location key, VEX path scoping and SARIF's
location all read that string, so the two installs may be treated as one. A fix needs the
levels on `pkgmeta.Location`, carried through the stream reader's JSON hand-off, the matcher's
key, the JSON report and SARIF, and a schema change. **Revisit when** an archive with `!` in an
entry name is reported, or a VEX path statement is written against a nested jar.
**Resolved 2026-12-15 by D201 revised:** `locations[].entryPath` (schema 42); no waiver names
a location path, so the "VEX path scoping" above was inaccurate.

**Two builds of one module release with the same rebuild are not ordered.** Since D80's
revision of 2026-12-24 a module build is compared on its release and then on the rebuild
after its hash; platform, build number and hash are not compared, because they differ
between the architectures of one advisory. Three measured cases fall in what is left. Oracle
rebuilds a module without changing either part, so only the build number tells its
successive fixes apart: httpd `2.4.37-65.0.1.module+el8.10.0+90909+2fc0e3ca.8` and the same
release and rebuild at build numbers 90969, 91023 and 91092 are four errata (ELSA-2026-25090
to ELSA-2026-92616), and a package at an earlier one is judged to be at the later fix. For the package a module is named after, 27 Oracle errata (21 on Oracle Linux 8, 6 on 9)
state CVEs an earlier erratum of the same release and rebuild does not; modules whose
vulnerable package has another name are not in that count. The build number rises with the
date in 13,204 of 13,256 such Oracle pairs and Oracle's entries carry their architecture, so
ordering by it looks sound there; AlmaLinux's and Rocky's records list many build numbers
with no architecture, and it does not there. Second, a Rocky record can list every build of a
release as fixed (RLSA-2026:42828 names httpd -65 with no rebuild and with `.1` to `.8`), and a
build a record names is at that record's fix, so each of those builds is clean against it.
Third, AlmaLinux's squid 4.15-3 has a fix with `.1` dated 2021 and a later one with no rebuild
dated 2022, so the 2022 build is reported against the 2021 record. **Revisit when** an Oracle
module package at an earlier build number is reported clean against a later erratum; the
change is a tie-break on the build number under Oracle keys alone.

**A signed boot package other than the kernel is looked up under its template's name.** D8's
revision of 2026-12-24 reads a kernel signing template as the source it signs. The other
packages built the same way are not read: Debian's `grub-efi-amd64-signed` (source of the
same name; grub2 has 76 records in Debian 12 and the template none), `shim-signed` and
`shim-helpers-amd64-signed` (shim: 8), `fwupd-amd64-signed` and, in Debian 13,
`systemd-boot-efi-amd64-signed` (systemd: 58). Each is counted as evaluated and reported
clean. Their versions are written in a scheme of their own, `1+2.06+13+deb12u1` for grub2
2.06-13+deb12u1, so the kernel's rule of comparing the package's own version does not carry
over, except for systemd-boot, whose version is the unsigned source's. Ubuntu's
`grub2-signed` and `shim-signed` have records under their own names and are judged by
them; its `fwupd-signed` has none. Also untouched: Ubuntu's signed out-of-tree module
packages (`linux-main-signed-hwe-7.0`, `linux-nvidia-tegra-modules-signed`), which are not the
kernel. **Revisit when** a host SBOM's bootloader is reported clean against a published grub2
or shim advisory, or a second family of templates needs a rule.

**A kernel name's lookup still reads a gigabyte of JSON.** Since D67's revision of 2026-12-16
a lookup decodes only its own key's entries, which took one Ubuntu kernel package from
4.5 GiB to 0.37 GiB. It still scans every record that names the key, whole: 1,085 MiB for
`linux` under `Ubuntu:24.04:LTS`, 7.1 s a lookup, 33 s for five kernel packages. Storing a
record's header once and each key's entries in its index value answered the same lookup in
0.17 s from 18 MiB, with no growth of the database (measured on a side file built from the
database of 2026-12-14). It changes the database schema: a new artifact tag, a rebuild, and
released binaries that cannot read it. **Revisit when** a kernel-bearing image's scan time
is reported, or the schema changes for another reason.

**A product-scoped VEX statement compares a Go component by its purl's path.** Since D83's
revision of 2026-12-23 a Go package in an SBOM is named by the module the document names, and
a VEX product is held to that module for the finding's own package. The product and
subcomponent nodes of a product-scoped statement (`internal/vex/product_scope.go`) still
compare an SBOM's components by purl path. In a document written the way syft 1.3 to 1.20
writes a Go purl, with the rest of the module's path in the subpath, a statement whose product
is `github.com/containerd/containerd` may therefore take a `.../containerd/v2` component for
that product. Read from the code and not run; no document of that form has been collected.
**Revisit when** product scoping is next changed, or such a document turns up.

**Four kinds of work do not ask the deadline, and a crafted input can hold each for minutes.**
`--timeout` is asked while layers are read (D112). It is not asked in the four places
here, nor while a docker credential helper runs, which has an entry of its own below. The first
three were measured on main on 2026-12-23. Resolving the links under the npm roots, between two
passes: 16 links, each target near 4,095 bytes and beginning with the next link, ended at 21 s
under a 3 s deadline, and 39 ended at 4 min 41 s under 5 s (exit 2, at the next read). Reading
an rpm `Packages.db` in the ndb format: a blob can sit inside the data of another valid blob
with every checksum right, each level is checksummed and copied whole, and a 100 MB file with
600 levels ended at 26 s under a 5 s deadline (the BerkeleyDB and SQLite readers refuse the
shape; the ndb reader does not). Building a catalog after the last pass: a `.deps.json` that
lists one package id at n versions costs n² comparisons, 13 s at 10,000 versions (a 349 KB
file) and 51 s at 20,000, and the scan then exits 0, because a deadline that passes after the
walk does not fail a scan (D112, "What stays out"). Matching the packages and writing the
report (review of 2026-12-24): the image's own package list decides how long they take. An
archive with an Ubuntu 22.04 `os-release` and dpkg entries whose source is `linux`, at old
versions, took 13.1 s with one entry and 37.0 s with three under a 2 s deadline, about 12 s
and 40 MB of JSON an entry, both with exit 0 and no message; the reviewer measured 126 s with
ten under 5 s. The flag keeps its contract there, since D112 and the usage text limit it to
fetching and reading layers; extending it to matching would revise D112. The first three need
a crafted input; no published image or manifest of their shapes is known. The fixes are a
bound on the path a chain builds and a context check in the link resolver, a refusal of
overlapping blobs in the ndb reader, a keyed set in the NuGet reader, and a context check for
each package in the matcher. **Revisit when** a scan of untrusted images runs under a time
budget the caller relies on, or one of the four shapes is reported.

**A JSON manifest's keys are matched without regard to case.** Go's `encoding/json`, which
every JSON manifest reader here uses, matches an object's keys to a struct's fields without
regard to case, and the last match wins. A `package.json` holding `"version": "4.17.4"` and
`"Version": "9.9.9"` is cataloged at 9.9.9 (measured 2026-12-23: lodash, no finding, where
4.17.4 has nine), though npm and Node read `version` alone. Only a manifest written to do so
holds two spellings of one key. The fix is to decode into a map and take the exact key, in
every reader and not in one. **Revisit when** such a manifest is reported, or the JSON readers
are next changed.

**Red Hat's CVSS vectors are stored for the whole document.** Each entry of a CSAF document's
`scores` names the products it rates. The provider does not read that list and stores every
vector on the record, so a product Red Hat scores 5.3, in a document that scores another
7.5, carries 7.5 as its `REDHAT` rating (D189 separated the severity word per product, not
the vectors). Over the archive of 2026-12-20 (82,994 documents), by the reviewer's count:
1,072 documents carry more than one vector, 111 give some entry a score that belongs to
another product (1,455 entries), and in 33 the band is wrong (486 entries), always too high
(medium to high 473, low to high 10, low to medium 3). A finding's own band is the highest
across sources (D25), so it moves only where NVD's rating is lower or absent. **Revisit when**
the vendor's rating is shown or gated on by itself, or the Red Hat record's shape is next
changed.

**Chainguard and Wolfi say why a package has no fix, and it is not read.** Their OSV entries
carry `ecosystem_specific.components[].latest_event_status`. Among the entries with no fixed
version in a sample of 120,000 records (the reviewer's count, 2026-12-23): `fix_not_planned`
9,409, `pending_upstream_fix` 8,701, `detection` 1,858, `true_positive_determination` 169.
The converter does not read the field, so each such range has fix state `unknown`, and
`--fail-on-unfixable=wont-fix` passes over a package the vendor says it will not fix. The
finding itself is reported. Red Hat, SUSE, Ubuntu and Debian have this mapping (D52, D85,
D188). Not built here because one of the words needs a decision: `detection` reads as a match
nobody has judged yet, which is nearer to Debian's undetermined (D188) than to either fix
state. **Revisit when** that word is decided, or a Chainguard user gates on `wont-fix`.

**Ubuntu tracker lines in another spacing are not read.** The tracker reader takes a status
line with one space after the colon and nothing after the closing parenthesis. 102 lines for
releases assay keys are written otherwise (two spaces, or a trailing space), among them
`resolute_mapcache:  ignored (will not be fixed upstream)`. Such a line is taken for prose,
is in no counter, and its range keeps fix state `unknown` where the tracker says `ignored`.
The finding is reported either way. **Revisit when** the tracker reader is next changed.

**An ALAS update that fixes two architectures at different builds keeps the first listed.**
`buildAffected` keeps the first build of each name and drops the architecture. One of 7,699
live updates differs by architecture (ALAS2NITRO-ENCLAVES-2022-018: `aws-nitro-enclaves-acm`
1.1.2-2.amzn2 for aarch64, listed first, and 1.1.2-1.amzn2 for x86_64), so the x86_64 package
at its own fix is reported against the other's. **Revisit when** a second such update is
published; the shape to write is one entry per architecture (`Affected.Arches`), as the
Oracle provider does.

**A ratings-only backfill of an old NVD window dates the ratings as current.** The NVD
provider records the response's time as `DataAsOf` even for a window closed months ago, and
the merge of rating coverage keeps this run's value. After a backfill made while the nightly
is behind, `db status` shows NVD's data as of today beside a covered range that ends days
earlier, and `--db-max-rating-age` passes on ratings that are that many days old (measured
2026-12-23: a seed ten days old exits 2 under `--db-max-rating-age=72h`, and after a backfill
of an old window the same scan exits 0). The next nightly repairs it, because a resumed
build reads the covered range and not the date. For the length of that gap the date
contradicts D12. Not changed here: `db push` publishes its data-as-of date from the same
field, and a change belongs with every reader of it. **Revisit when** a backfill is run while
the nightly has not published, or the rating-age gate is relied on.

**`db status` and the report give a ratings-only build's time as the build time.**
`Meta.AdvisoriesBuiltAt` records when a ratings-only build's carried advisories were built,
and the scan's age warning (D139) reads it. `db status`, in both forms, and the report's
`provenance.database.builtAt` print `BuiltAt` alone, so the status says the database was
built today while the scan warns it was built ten days ago. The provider rows' data-as-of
column does show the older date. **Revisit when** the status document next changes: an
`advisoriesBuiltAt` field is additive.

**Bitnami's `1.24.0-0` as a lower bound is read as 1.24.0.** BIT-golang-2024-45340 and
BIT-golang-2025-22865 state `introduced: 1.24.0-0`, `fixed: 1.24.0-rc.2`: from the lowest
pre-release of 1.24.0 to its second release candidate. The Bitnami comparer strips `-0` as a
packaging revision, so the window opens at 1.24.0, above its own close, and never ends:
every Bitnami golang from 1.24 on is reported for both, as high and with no fix (osv.dev
returns neither for 1.25.7 or 1.27.3). Two records in the published database have the shape.
The comparer was changed on 2026-12-24 for the Java components' trailing numbers (D99
revised); this was looked at then and left, because that change reads only tails that are all
digits on both sides of one release. **Revisit when** a third appears: a window whose open
sorts above its own close, and that plain SemVer orders correctly, can be judged by SemVer.

**`db push` takes an unknown flag for the reference.** `resolvePushRef` knows `--force` and
takes every other token as the reference, so `db push --help` and `db push --dry-run --force`
each try to reach a repository of that name on Docker Hub (measured 2026-12-23 with the
process's network sent to a closed local port: each made a request for `index.docker.io`,
and exited 2 when it could not connect). D147's "every `db`
subcommand refuses an argument it does not take" does not hold for `push`. A real push to
such a name would most likely fail on authorisation. The fix is to refuse a token that
begins with `-`. **Revisit when** `db push` is next changed, and before it is run by hand
with a flag from memory.

**Trivy's SPDX operating-system package is counted as a package that was not evaluated.**
Trivy writes the distribution as an SPDX package with `primaryPackagePurpose`
`OPERATING-SYSTEM` and no purl. The document's `DESCRIBES` names the image and not this
package, so it is counted as one skip of the target: every Trivy SPDX document of an image
has `targetIncomplete` 1 and exits 2 under `--fail-on-incomplete=target`, where the CycloneDX
document of the same image exits by its findings (measured on debian:12.4-slim,
oraclelinux:8, ubi8/php-74 and CBL-Mariner). The failure is loud. **Revisit when** a Trivy
SPDX document is gated with that flag; the rule to write is the one CycloneDX has, that an
operating-system entry is no package.

**An Azure Linux definition whose two bounds exclude every version is stored as a window that
never closes.** The provider writes an OVAL pair, `less than A` and `greater than B`, as a range
introduced at B and fixed at A. Where A sorts below B no build satisfies the vendor's own test,
but the range reads as affected at every version above B, with no fix. Two live definitions for
`rust` on Azure Linux 3 have the shape: CVE-2023-45853 (less than `0:1.85.0-1.azl3`, greater
than `0:1.85.0.azl3`) and CVE-2023-26964 (less than `0:h2-0.3.26.azl3`, the same lower bound).
In the review of 2026-12-24 `rust` 1.90.0-6.azl3 was reported for both, one critical and one
high, as `above 0:1.85.0.azl3, with no fixed version recorded`, and no upgrade clears them. That
package has other findings too, so the scan's exit code did not change. The fix is to compare
the two bounds in `buildAdvisory` and drop such a definition under a counter. **Revisit when** a
third definition has the shape, or the Azure Linux provider is next changed.

**A RustSec maintenance notice is reported as a vulnerability.** RustSec marks an advisory that
is not a vulnerability in `database_specific.informational` (`unmaintained`, `unsound`,
`notice`), and the OSV converter does not read the field. A record that says a crate is no
longer maintained has no fixed version, so every version of the crate becomes a finding with
severity `unknown`, and nothing in the report says it is a notice. In the review of 2026-12-24
an SBOM with `paste` 1.0.15 and `instant` 0.1.13 gave RUSTSEC-2024-0436 and RUSTSEC-2024-0384
and exited 1 under `--fail-on-unknown`; exit 1 itself is D17's rule. By the reviewer's count the
live crates.io archive holds 1,643 RUSTSEC records, 272 of them `unmaintained`, 250 `unsound`
and 7 `notice`. Dropping them with a counter, as D72 did for advisories that name no
vulnerability, or storing them under a kind of their own (D15) needs a decision, and `unsound`
needs one of its own. **Revisit when** that decision is made, or a Rust project gates on
`--fail-on-unknown`.

**A PyPI bound spelled `2.6.0-NA` is unreadable, so torch misses CVEs, with a skip.** Some PYSEC
records carry a CPE's update field in the version: `last_affected: 2.6.0-NA` means 2.6.0. It is
no PEP 440 version, so the range is refused and listed as a skipped check with cause `advisory`.
In the review of 2026-12-24 `torch` 2.5.0 had no finding for CVE-2025-3121, CVE-2025-3136 or
CVE-2025-63396, and torch 2.5.0, torch 2.9.1 and `apache-airflow` 3.0.2 together had 27
incomplete checks. By the reviewer's count 14 live ranges have such a bound. D35 repairs a
documented typo at ingestion, for Alpine only; the same rule could strip a trailing `-NA`. It
would not make a torch scan complete: of 12 incomplete checks on each torch version, 7 come from
`-NA` bounds, 2 from `2.6.0-cu124` and 3 from unreadable entries in version lists. **Revisit
when** a gate on `--fail-on-incomplete` is used on a project with torch or airflow, or D35's
repair is next extended.

**Opera on openSUSE Leap is counted as evaluated and never reported.** SUSE publishes the fixes
of the release's non-oss repository under the product name `openSUSE Leap 15.6 NonFree`.
`leapName` accepts only `openSUSE Leap N.N`, so those statements are dropped and counted in the
build log alone. In the review of 2026-12-24 an SBOM with `opera` 110.0.5130.23-lp156.2.6.1 on
Leap 15.6 gave one package evaluated, none skipped, no finding and exit 0, while SUSE's document
for CVE-2024-11395 states the fix in opera-116.0.5366.21-lp156.2.26.1. By the reviewer's census
of the archive 663 documents name a NonFree product, and every one of their 1,380 pairs of
document and package is opera. The allowlist entry above and D108 name NonFree only as no target
for the SLE mirror. The fix is to fold the native NonFree name onto the release's Leap key.
**Revisit when** a second package appears under a NonFree name, or the SUSE fold is next
changed.

**An OSV record dropped because nothing in it can be matched is in no counter.** An affected
entry with neither a range nor a version, one with only a `GIT` range, or one with no package
name is skipped by a bare `continue`, and a record left with no entry is dropped. The build
prints counters for withdrawals, streams and sentinels and none for these, so an archive that
lost part of its ranges would read as it does today. The review of 2026-12-24 counted 13 such
PyPI records and one npm record in the live archives; four of them (PYSEC-2012-42,
PYSEC-2019-257, OSV-2021-449, PYSEC-2026-4) were run through the converter a second time, with
every counter at zero. Nothing that could be matched is lost today. The fix is a counter for
each reason in the OSV summary line. **Revisit when** the OSV converter's counters are next
changed, or such an archive is seen to shrink.

**A Fedora update that names only a GHSA id carries no CVE.** `extractCVEs` looks for CVE ids in
an update's title, notes and security-bug titles, and not for GHSA ids. An update without a CVE
is still reported, but takes no NVD, KEV or EPSS data. In the review of 2026-12-24, 207 of 600
updates sampled from F43 and F44 named no CVE (a coverage of about 65%, where the figure
measured 2026-08-19 was 81.7%), and 27 of the 207 named a GHSA id. The sample is not a whole
release. The comments in `internal/provider/fedora/fedora.go` and `bodhi.go` still state 81.7%.
Keeping the GHSA id in `Related` would let the record join its twin's CVE. **Revisit when** the
Fedora provider is next changed, or an update known only by a GHSA id is asked about.

**An Amazon Linux 2 core build newer than the last core advisory is reported for every extras
line above it.** D174 cuts the span from a repository's first fix to its last out of the higher
repositories' ranges and reopens the range right after the last fix. A rebuild published without
an advisory, or before the database holds its advisory, falls above the span. In the review of
2026-12-24 `ruby` 2.0.0.648-36.amzn2.0.23, `memcached` 1.4.15-10.amzn2.1.2 and
`postgresql-server` 9.2.24-8.amzn2.0.12 gave 55 findings (15, 1 and 39), all naming extras
lines; the builds one release lower gave none. The live feed had no advisory yet for that ruby
or memcached build; postgresql's had arrived, so its part ends with the next database. The
findings are false positives. Reopening after the whole upstream version would clear them; a
line whose upstream version continues in a topic (D174's livepatch case) has to be checked
first. **Revisit when** a patched AL2 host is reported this way, or D174's windows are next
changed.

**Echo's own feed lists unfixed CVEs that the OSV archive assay reads does not hold.** assay
reads Echo from OSV alone (D92). In the review of 2026-12-24 Echo's
`advisory.echohq.com/data.json` held 744 unfixed pairs of package and CVE for the packages OSV
has under the bare Echo key, and 252 of them had no live OSV record, among them golang-1.24 61,
nodejs 39, node-undici 33, imagemagick 27 and busybox 24. Some are recent and may be publication
delay. The scan says nothing: an SBOM with nodejs and busybox gave 6 and 20 findings, no package
not evaluated and no assessment scope, and CVE-2026-111497, which Echo lists as affecting
nodejs, was absent. Reading the feed in `db build` and adding what OSV lacks is the shape D190
gave Alpine. **Revisit when** an Echo user asks for a complete list, or a public Echo image
exists to check against.

**One Azure Linux bound with a stray space leaves every golang scan incomplete.** Microsoft's
OVAL writes `0: 1.20.10-1.azl3` for golang's CVE-2023-39323. The provider trims only the ends,
and the RPM comparer refuses the white space at scan time. In the review of 2026-12-24 golang
1.27.5-1.azl3 gave one incomplete check, and `--fail-on-incomplete` exited 2 on it. No version
of golang clears the check. Without that gate it is one more `Not evaluated` line. By the
reviewer's reading, CBL-Mariner 2 has the same spelling in one golang bound and one nghttp2
bound. The fix is to remove white space after the epoch's colon at conversion, and count it.
**Revisit when** the Azure Linux provider is next changed, or an Azure Linux image with golang
is gated on incompleteness.

**A Debian fix written without its epoch hides the CVE.** Debian's tracker, and so OSV, gives
the trixie fix of CVE-2025-13699 in mariadb as `11.8.6-0+deb13u1`, while the real builds and the
fixes for Debian 12 and 14 have epoch 1. Every installed trixie mariadb sorts above that fix. In
the review of 2026-12-24 `mariadb-server` 1:11.8.3-0+deb13u1 gave 48 findings without that CVE
and no incomplete check; the same package without its epoch gave 59, the CVE among them. The
error is in Debian's data, and any reader that orders by dpkg's rule gets the same answer. assay
does not notice that the sibling releases state an epoch. The reviewer names one other current
case, nss on Debian 11 (DEBIAN-CVE-2026-16389), which was not checked a second time. **Revisit
when** another such fix is found, or `db build` gains a check on epochs across the releases of
one package.

**The apk comparer's comment says every released Alpine ships apk-tools 2.14.x, and Alpine 3.23
ships 3.0.** D31 said the same and is corrected; the comment in `internal/version/apk.go` is
not. In the review of 2026-12-24 Alpine's published indexes had apk-tools 2.14.15-r0 in v3.21
and v3.22 and 3.0.15-r0 in v3.23. The record also leaves out that the comparer orders a
component with a leading zero as 3.x does and not as 2.x does: it puts `9.1.0` below `9.1.0011`,
where 2.14.6 puts it above. By the reviewer's replay of 97,729 pairs, assay and 2.14 differ on
156, all of that kind, and assay and 3.x agree on every pair both accept. No answer of the
comparer needs to change. **Revisit when** the apk comparer is next changed.

**Fedora's and CentOS's bootc images cannot be scanned.** An ostree image writes its files,
symbolic links included, as hardlinks to objects under `sysroot/ostree/repo/objects`. In
`quay.io/fedora/fedora-bootc:42` the directory `usr/lib/sysimage/rpm` is a hardlink to an object
that is a symbolic link to `../../share/rpm`, where the rpm database is. The resolver in
`internal/source/walk.go` takes a hardlink at a directory above a wanted path for a regular file
and marks the path gone; its comment gives a premise that does not hold here. The reviewer's
scans of 2026-12-24 exited 2 (`none of [...] holds an rpm database`). The second check read the
Fedora image's layout without scanning it, and got the failure from one of two small archives
that differ only in such an entry. The failure is loud unless the image holds something else
that can be read. The fix is to resolve the hardlink to its object and follow the link found
there. **Revisit when** a bootc or ostree image is to be scanned.

**A distroless Java image exits 2 under `--fail-on-incomplete=target` for OpenJDK's own jar.**
An image without a readable file list gives no evidence of who owns a file (D191), so
`usr/lib/jvm/java-17-openjdk-amd64/lib/jrt-fs.jar`, which has no `pom.properties`, counts as an
archive of the target with no identity. The evidence is there: `status.d` holds a
`<package>.md5sums` beside each stanza, and the one of openjdk-17-jre-headless names that jar.
The scan does not read it, and the comment on `knowsFiles` in `internal/scancmd/owners.go` says
nothing there says which package a file belongs to. Measured in the review of 2026-12-24 on
`gcr.io/distroless/java17-debian12:latest`, the one image that was run. The caller can fix
nothing in it. The fix is to read those files as dpkg file lists. **Revisit when** a distroless
Java image is gated with that flag.

**A Go dependency with no version is counted not evaluated and never named.** A module replaced
by a local directory has no version in a binary's build info. The scan counts it as a component
of the target that was not evaluated, but `unversioned` and the note on stderr name only
binaries whose main module has no version. In the review of 2026-12-24 a small image with such a
program had `notEvaluated` 2 and one name; the dependency's name was nowhere in the JSON or on
stderr. The reviewer found the same on `gitea/gitea:1.22.3` (`environment-to-ini`). The count is
right and gates as it should. The fix is to list each such module with its binary. **Revisit
when** the Go record in `inventoryScope` is next changed, or a user asks what the extra count
is.

**A VEX statement whose own timestamp is not RFC 3339 is dated by its document, without a
word.** A date with no time (`2026-06-01`), or a time with no zone, is treated as absent, and
the statement takes the document's date. In the review of 2026-12-24 a document dated 2026-01-01
held a `not_affected` of 2026-02-01 and a newer `affected` written `2026-06-01`: the older
statement won, the finding was suppressed, exit 0, no warning. With `2026-06-01T00:00:00Z` the
finding was reported and the scan exited 1. When the document's own date has that form, the
warning says the document `carries none either`, which is untrue. The input breaks the OpenVEX
specification. The fix is to keep an unreadable date apart from an absent one and to warn with
its value. **Revisit when** a producer's document with such dates turns up, or the VEX reader is
next changed.

**An older waiver of an errata and a newer `affected` on one of its CVEs do not meet, in either
direction.** D171 reads a waiver against the finding's own names first and then for each bundled
CVE, and dates are compared only inside one of the two layers. In the review of 2026-12-24, on
ALAS2023-2025-1225 with CVE-2025-9230 and CVE-2025-9231, an errata `not_affected` of 2025-10
beside a CVE `affected` of 2026-11 suppressed the finding, and so did both CVEs `not_affected`
in 2025-10 beside the errata `affected` in 2026-11. With both statements naming the errata the
newer one won. The own-names-first order is what D171 states, so this is built as decided;
neither D171 nor D104 says what happens when the layers disagree by date, and D104's "latest
statement wins" points the other way. In the first case stderr also counts the newer `affected`
as a statement that matched no finding, which is wrong and can be fixed alone. **Revisit when**
D171's precedence is decided again.

**A VEX statement narrowed to a subcomponent also waives the product package's own finding.**
For a product that is not an image, the product's own package is matched before its
subcomponents. Where one CVE covers both packages, a statement about spring-beans inside
spring-webmvc suppresses the finding on spring-webmvc as well, and that finding's reason does
not mention the subcomponent (CVE-2022-22965, review of 2026-12-24; repeated in a test with two
packages of that shape). D124's revision groups subcomponents as a claim about the package
inside the product, which this does not follow. OpenVEX leaves room for the wide reading,
because the status is the product's, so it needs a decision; at the least the reason should name
the subcomponent. **Revisit when** that decision is made, or a producer's document narrows a
package product this way.

**A Composer vendor spelled in another case is another package to VEX.** A Composer package's
vendor is the purl's namespace. `namespaceEqual` folds case for apk, deb and rpm only, while
`nameEqual` folds the package's own name for composer too. In the review of 2026-12-24, on
`laravel/framework` 8.0.0, a `not_affected` on `pkg:composer/laravel/framework` and a newer
`affected` on `pkg:composer/Laravel/framework` left GHSA-3p32-j457-pg5x suppressed; with both
spelled `laravel` it was reported. A waiver spelled `Laravel` alone applies to nothing. It takes
two statements that spell one vendor in two ways to hide a finding. The fix is to compare the
namespace as the name is compared. **Revisit when** the VEX purl comparison is next changed.

**An ignore rule that matches nothing is not mentioned on stderr or in the table.** A typo in
the CVE, or `log4j-core` where the package's name is `org.apache.logging.log4j:log4j-core`,
makes a rule waive nothing. In the review of 2026-12-24 a rule for CVE-2021-44229 and package
`log4j-core` left all 8 findings of log4j-core 2.14.1 in place, and stderr held only the
`scanned` line and the database-age warning. The count of matches goes to the JSON's
`provenance.waivers` alone. A VEX document prints a line for this case (D121). One kind of such
a rule is told since 2026-12-24: a rule naming a distributor's notice that a finding still
reported only lists as related (D172 revised). The failure is on the safe side: the finding is
still reported. The fix is one note naming the live rules that matched nothing. **Revisit
when** the ignore file's messages are changed again, or a user reports a rule that seems to be
ignored.

**A finding waived half by the ignore file and half by VEX is labelled `vex` as a whole.** An
errata's CVEs can be waived from both places, and the suppression's source is the pass that
finished the bundle. In the review of 2026-12-24, with two CVEs of an Amazon Linux 2023 errata
in an ignore file and two in a VEX document, the table and SARIF both put the user's own reasons
under `vex`, and `suppressed[].source` in the JSON said `vex`. The JSON's `waived[]` carries the
right source for each CVE. The fix is to print the source beside each CVE's reason when they
differ. **Revisit when** the suppression text is next changed, or an audit reads the source from
SARIF.

**A docker archive is told that a statement about its own image names another image.** A docker
archive has no registry reference, and the digest assay prints for it is not the one the
registry serves. In the review of 2026-12-24 one image was served from a local registry and
written as an archive: statements by tag and by registry digest applied to the registry target
and not to the archive, where only the archive's own printed digest did. The message is `1 name
an image that is not this target`, although it is that image. A statement that names packages
applies as usual. The guide's example is corrected; the message, and the comment on
`Target.Repository` in `internal/vex/scope.go`, which does not say the digest differs from the
registry's, are not. **Revisit when** that message is next changed.

**`--explain` prints KEV and EPSS lines without the CVE they are about.** `epssKevLines` prints
the values and not the CVE, so on an errata that bundles many CVEs nobody can tell which one is
exploited. In the review of 2026-12-24 `--explain ALAS2023-2024-683 --fail-on-kev` on an Amazon
Linux 2023 kernel exited 1 with 47 EPSS and KEV lines and no CVE on any of them; the one KEV
line gave a date and `ransomware use: Unknown`. The CVE is in the JSON, in
`ratings[].advisoryId` (CVE-2024-36971). A waiver of an errata is per CVE (D171), so it is the
fact the reader needs next. The fix is to print the id in both lines. **Revisit when**
`--explain` is next changed.

**With the table, `--fail-on-epss` exits 1 and nothing says why.** The table shows no EPSS
value, and no line names the gate or the finding that fired. In the review of 2026-12-24
log4j-core 2.14.1 under `--fail-on-epss 0.7` exited 1 with only the `scanned` line and the age
warning on stderr. Under `--fail-on-kev` the one trace was `2 known-exploited` in the summary,
with no row marked. The figures are in `--explain` and in the JSON (D86), so this is a gap in
the text and not a wrong verdict. The fix is a note on stderr, when either gate fires, with the
count and the first advisories. **Revisit when** the gates' messages are next changed.

**The help text of a SARIF rule lists EPSS and KEV as severity sources.** `helpText` prints
every rating under `Sources:` with its severity and fix, the EPSS and KEV rows included, though
they state neither. In the review of 2026-12-24 a rule of log4j-core 2.14.1 carried `EPSS
CVE-2026-34480: unknown, no fixed version` beside the GHSA and NVD rows; the reviewer saw the
KEV row on CVE-2021-44228. D86 keeps such rows out of `--explain`'s ratings, `never as rows
pretending to be severity sources`, and says nothing about SARIF. The fix is to skip them in
that loop and to print the probability and the KEV date as `--explain` does. **Revisit when**
the SARIF renderer is next changed.

**The table's Suppressed block does not say which installed version was waived.** A suppressed
line prints the package, ecosystem, advisory and reason. In the review of 2026-12-24, with
requests 2.19.0 and 2.20.0 in one SBOM and a VEX statement for 2.19.0 alone, the table held an
active row for `requests 2.20.0` and a suppressed line for the same package and advisory with no
version. The reader can infer it only while the other install is still reported. The JSON, SARIF
and `--explain` state it, and so does the table's Not applicable block. The fix is to print the
version there too. **Revisit when** the table is next changed.

**SARIF's run summary leaves out the suppressed and known-exploited counts.** The code calls
that notification the same summary the table prints. In the review of 2026-12-24 the table's
line ended `1 suppressed` on a zlib scan with one waived finding and `2 known-exploited` on
log4j-core 2.14.1, and the SARIF sentence had neither. By reading, it also leaves out the paths
that were not read. The suppressed findings themselves are in the file, as results with a
`suppressions` entry; only the count is missing. The fix is to build the sentence once for both
renderers. **Revisit when** the SARIF renderer is next changed.

**The names of a layer's entries are held in memory with no bound.** The pass that looks for
application files anywhere in an image keeps an entry for each name and for every directory
above it, and none of that is charged to the scan's size limits. In the review of 2026-12-24 a
layer of 1,000 empty files, each under 2,040 one-letter directories, took 571 MiB and 30.4 s
from an archive of 30,720 bytes, where the image without them took 65 MiB and 0.1 s. It exited
0, and the cost is linear, about 0.5 MiB and 30 ms an entry. The reviewer measured 1,091 MiB at
2,000 entries. `--timeout` bounds the time and not the memory. It needs a crafted image. The fix
is a budget on the names a pass remembers, and to stop at a directory the layer already marked.
**Revisit when** untrusted images are scanned under a memory limit the caller relies on.

**A docker credential helper holds the scan past `--timeout`.** assay resolves credentials
through the library's keychain, which runs the helper program with no context, so the deadline
is noticed only when the helper returns. In the review of 2026-12-24 a helper that waited 12 s
under `--timeout 3s` ended the scan at 12.2 s, with exit 2 and the usual message, and the
registry had received no request. A helper that never returns would hold the scan without end.
The fix is to run the resolution beside the context and return when the context ends. **Revisit
when** a service scans with a credential helper configured, or the credential code is next
changed.

**Image metadata is decoded before its counts are checked.** The limit of 4,096 descriptors is
applied after the JSON decoder has built every one, and an empty object is 3 bytes of JSON and
some hundreds of bytes of memory. A manifest's layer list and a config's history have no count
limit. In the review of 2026-12-24 a registry index of 10 MiB, sent gzip-encoded in 10,263
bytes, took 1,652 MiB before it was refused; a manifest with as many bytes of empty layers took
2,215 MiB, and an `oci-dir:` index of 10 MiB took 1,732 MiB. Each exited 2. A normal small scan
peaks near 65 MiB. The body limit is 100 MiB, so a larger document costs more; the reviewer
measured 4,533 MiB for a manifest of 20 MiB. It needs a hostile registry or layout.
`docs/operating-envelope.md` says decoded objects add memory and gives no multiplier. The fix is
to count the elements while decoding, or a lower limit on the body. **Revisit when** untrusted
registries are scanned under a memory limit the caller relies on.

**A registry redirect that points at itself is followed without end.** The registry library's
own redirect check replaces Go's limit of ten and counts nothing. In the review of 2026-12-24 a
local registry that answered a layer with 307 to the same path had received 73,274 requests
after 15 s and the scan was still running, with no message. With `--timeout 3s` it ended at 3.0
s with exit 2. `docs/operating-envelope.md` says a scan without the flag has no deadline and
does not say that the number of redirects is unlimited. The fix is a transport that counts the
hops. **Revisit when** the registry client is next changed, or the library gains a limit.

**A 403 from the host a layer was redirected to is reported as the registry refusing
credentials.** `asAuthError` turns any 401 or 403 into `registry X answered` and never looks at
which host did. In the review of 2026-12-24 a local registry answered a layer with 307 to a
second server that answered 403; the message named the registry, said no credentials were
offered and advised `docker login`. A storage host that refuses a signed URL would read the same
way. The end of the message does show the real request. The fix is to compare the hosts and keep
the plain error when they differ. **Revisit when** the credential messages are next changed, or
a user is sent to `docker login` by it.

**Links to a layer inside a docker archive have no hop limit.** The archive's manifest and
config are resolved through at most 40 links. The layer files are opened by the library, which
looks for cycles only, opens the archive once a hop and keeps each one open. In the review of
2026-12-24 a layer named through 400 links took 3.3 s and 559 process handles, and 1,200 links
took 27.7 s and 1,361 handles, both with exit 0. With `--timeout 2s` the second ended at 2.1 s
with exit 2. Only a crafted archive has the shape. The fix is to resolve each layer's name
through the same bounded walk when the archive is opened. **Revisit when** untrusted docker
archives are scanned without `--timeout`, or the archive reader is next changed.

**A docker archive whose first layer is a plain tar and a later one gzip is refused as
altered.** The library looks at the first layer alone to decide whether the archive's layers are
compressed, and hands a later gzip layer over still compressed. In the review of 2026-12-24 an
archive with correct diff ids in that order exited 2, saying the layer's `content does not
match`, `so the image read is not the image its digest names`. The other three orders of plain
and gzip scanned. The failure is loud and the input is rare, since `docker save` does not mix
the two, but the message is wrong for a correct archive. The fix is to decompress each layer by
its own first bytes. **Revisit when** a tool that writes such an archive is named.

**A docker archive given without a scheme is refused with a list that leaves out
`docker-archive:`.** In the review of 2026-12-24 a valid one-image archive given as a bare path
exited 2 with `prefix it with file:, sbom:, dir: or jar: to say which it is`, and none of the
four reads it. The same file with `docker-archive:` scanned. The fix is to name that prefix in
`Classify`'s closing error. **Revisit when** the classifier's messages are next changed.

**On Windows `db build` writes into a leftover `.tmp` it could not delete.** `Update` discards
the error of removing `<dbPath>.tmp` and then opens the file, contents kept. The removal fails
on Windows while another program has the file open. In the review of 2026-12-24 a leftover
database was held open as the build started and closed while the provider ran; the provider
emitted one record, the build said `2 advisories` and exited 0, and the installed database held
an advisory no provider had emitted, which is how a withdrawn one stays (D16). By the reviewer's
run `db verify` passes on the result and `db push` accepts it. It takes Windows, a leftover file
and another program holding it; the nightly publish runs on Linux, where the removal succeeds.
`db update` and a ratings-only build truncate the file and are not affected. The fix is to stop
with exit 2 when the file cannot be removed. **Revisit when** a database built on Windows is
published or relied on, or `Update` is next changed.

**`db status` and the build log print an unknown freeze date as 0001-01-01.** The OSV provider's
data-as-of is left empty when any of its ecosystems had none, and a key frozen from such a
database has no known date. The JSON status leaves the date out (D147); `frozenSummary` and the
carry-forward lines format it without a test. In the review of 2026-12-24 the text read
`Retired-Eco since 0001-01-01 (osv)`. The fix is to print that the date is unknown. **Revisit
when** a published database shows the date, or those lines are next changed.

**One damaged header page drops the record of an `--allow-unsigned` install, and `db verify`
passes.** The pulled artifact's record is written in a transaction after the build's last one.
If the newer of bbolt's two header pages fails its checksum, bbolt opens the older state, which
is complete but for that record, and nothing reports it. In the review of 2026-12-24 one bit was
flipped in that page: the store opened, had no artifact record, and verified without error. By
the reviewer's run `db status` then prints neither the `pulled:` line nor `signed: NO`. No
advisory is lost. D173 says the metadata record is outside the digests and does not state this.
The fix is for `db verify` to check both header pages. **Revisit when** the pulled record is
used as evidence, or `db verify` is next changed.

**Nothing holds the wiring of the nightly publish gate.** The gate (D114) is a step that records
scandiff's exit code, a step that exits with it, and a publish step with no condition.
`internal/ciguard` reads a step's id, run and environment there, and not `if:` or
`continue-on-error:`. In the review of 2026-12-24 nine one-line edits were tried a second time
and none was caught, among them `continue-on-error: true` on the refusing step, `if: always()`
on the publish step, `|| true` after scandiff, `if: false` on the signing step, and either edit
on the weekly verdict step. The control, removing the `|| 2` fallback, was caught. The workflows
are right today, so this is a missing guard and no wrong result. The fix is a check in the style
of the one that holds `release.yml`. **Revisit when** `db-publish.yml` or `scanner-diff.yml` is
next changed.

**A candidate that matches no npm or no Composer package passes the publish gate and the weekly
differential.** D167 holds how many application packages are inventoried and not whether any is
matched, and the finding floors of those targets are mostly OS packages. In the review of
2026-12-24 all npm findings were deleted from a saved capture of ubi8n18 (8,164 findings to
8,094) and all Packagist findings from phpmyadmin's (326 to 299): scandiff exited 0 on both,
with and without `-regressions-only`. That run had no Trivy captures; the reviewer's, over all
30 targets, also exited 0. The truthset has npm and Go labels, so it would show a loss of npm
after the publish, and none for Packagist, Maven, NuGet, PyPI or RubyGems. By the reviewer's run
over all targets a loss of PyPI, RubyGems, NuGet or Go matches does breach, and no target has a
Maven finding. The fix is a floor on findings for each ecosystem, and labels for the ones
without. **Revisit when** a published database is found to have lost an ecosystem's matches, or
the floors are next changed.

**A candidate whose findings all lost their fixed version passes the publish gate.** The
differential compares pairs of package and CVE. Fix data is read only for the
`maxAssayOnlyFixed` ceiling, so losing it can only lower a number. In the review of 2026-12-24
twenty agreed findings with state `unknown` and no fixed version exited 0 in both modes and
nothing was printed; the reviewer's replay of 17,727 findings of 30 targets did the same. D157
holds fix states for Ubuntu alone, in `db push`. This is a missing guard, and no decision
promises it. The fix is a floor on the agreed findings that carry a fix. **Revisit when** the
gate's floors are next changed, or a provider is seen to lose its fixed versions.

**The check that every live-feed test package runs in CI accepts a step that never runs.**
`taggedRuns` reads `ci.yml` as lines of text, so a line with the command counts whatever the
step's condition says. In the review of 2026-12-24 `if: false` on the SUSE feed step, `-skip .`
on its command, and `|| true` after the non-root `scripts/install_test.sh` were each left
uncaught; adding `-run` was caught, as the guard says. The fix is to read the parsed steps and
to refuse `-skip` beside `-run`. **Revisit when** those CI steps are next changed.

**Seven of the workflow guards do not read `.yaml` files.** GitHub runs a workflow of either
extension. The rule on `packages: write` holds for both (D138 revised); the guards on inputs in
run blocks, exits on a step output, step outputs in the environment, the alert's result and
condition, the schedule and `--force` read `*.yml` alone. In the review of 2026-12-24 a new
`extra.yaml` that broke three of the rules passed, and the same file named `extra.yml` failed
three tests. The check for live-feed packages reads `*.yml` alone too, where a miss is loud. No
workflow here is named `.yaml` today. The fix is one helper that lists both. **Revisit when** a
workflow is added with that extension, or a guard is next changed.

**A backfill dispatched with swapped or mistyped days runs another window and publishes it.**
`db-backfill.yml` passes `since_days` and `until_days` to the build unchecked, and
`nvdOptionsFromEnv` answers an unusable value with a warning and another window. In the review
of 2026-12-24 the pairs 120 and 240, 240 and `12O` (a letter O), and 240 and -120 each gave the
window of the last 120 days; `24O` and 120 gave the whole feed, which would run past the job's
120 minutes and so fail loudly. The coverage that is recorded is the true one, so the database
is not wrong and only the operator's intent is lost. The workflow was read and not dispatched.
The fix is a step that refuses the values before the build. **Revisit when** the next backfill
is planned.

**The `NVD_SINCE_DAYS` help says `(max 120)`, but the documented backfills need larger values.**
The limit is on the width of the window and not on the value: `NVD_SINCE_DAYS=240` with
`NVD_UNTIL_DAYS=120`, as `docs/DESIGN.md` documents it, gives the window from 240 to 120 days
ago. Only without `NVD_UNTIL_DAYS` is the value itself capped at 120. The line is in the help
text of `cmd/assay/main.go` (review of 2026-12-24, by reading the code and running
`nvdOptionsFromEnv`). The fix is to say that the window may span at most 120 days. **Revisit
when** that help text is next changed.

**~~Four code comments still describe the differential and the publish workflow as they
were.~~ — resolved 2026-12-28.** Since D177 no mode judges `maxFindings`; with 5,000 invented
findings that have no fix the review of 2026-12-24 saw exit 0 in both modes and an info line.
The comment on `demoteCeilings` in `cmd/scandiff/judge.go` says the weekly run still catches
such growth, and `cmd/scandiff/targets.go` says `MaxFindings` catches it.
`cmd/scandiff/main.go` calls the tool stdlib-only, while it imports `golang.org/x/net/idna`.
`internal/dbcmd/coverage_safety_test.go` says no workflow can pass `--force`, which
`db-publish.yml`'s `force` input does. D146's sentence is corrected. **Revisit when** one of
those files is next changed.

**Resolved 2026-12-28 (Codex cross-check).** All four say what the code does (D177 revised).
An explosion of findings that state no fix still fails no run, which is D177's decision: the
growth line is a warning on the run's page and in its summary.

**A released binary counts the new `undetermined` rows under `--fail-on`.** v0.21.2 and older
do not know the state (D188). For Debian that changed nothing, because the rows were already
reported as affected. Red Hat's `under_investigation` and Oracle's unnamed epochs add rows
(D188 and D144, revised 2026-12-28), so once a database built with them is published, a RHEL
scan with a released binary can newly fail `--fail-on <band>`, with no note: 31 findings
became 38 on one RHEL 9 package with the published v0.21.2. **Handle when** the first such
database is published: publish it together with v0.22.0, or say it in the release notes of
both. The RHEL and UBI targets of the weekly differential need one measured run beside it.

**What Red Hat's `under_investigation` rows leave out (D188 revised 2026-12-28).** A
subpackage listed without its source's name is not stored where the document settles another
package of the same release, because the matcher takes one entry of a record and the
subpackage's own would hide its source's. In the archive of 2026-12-27 two CVEs lose a package
to this: OVMF for CVE-2017-3736 and java-1.8.0-ibm for CVE-2014-3086, both on RHEL 7. The
build log gives the count and not the names. A build of a later minor above an earlier minor's
channel fix is not reported (gvisor-tap-vsock `6:0.8.5-1.el9_6`, CVE-2025-68121). The other
way round, a binary that is fixed or not affected whose source alone is under investigation
can be reported undetermined through the source's name. And the one build a
`known_not_affected` statement names is still reported undetermined. **Revisit when** the
matcher reads a record's other lookup names after an undetermined hit; the provider's rule can
go then. Whether Debian, Oracle or Photon records have this shape was not checked.

**An OS package's source can still be read wrong in seven shapes (D83, D153 and D166, revised
2026-12-28).** A document that contradicts itself is reported not evaluated; these say too
little to contradict. A subpackage with an Epoch of its own whose main package the document
does not list is judged at its own epoch. An rpm source given as a bare name is compared at
the binary's version, which is wrong where the two are versioned apart. A bare name in one
field beside a version in another takes that version (`upstream=openssl` beside `openssl
(300.0.1)`: 59 findings became 7, evaluated and unremarked). Where only `component.version`
states an epoch, the purl's version is judged without it. A Trivy SPDX `sourceInfo` that
is not exactly Trivy's sentence states nothing. An SPDX `arch=src` package that states no epoch
leaves it to D153's steps where the binary's purl has an `upstream` qualifier too, and those
can end at the binary's own: mod_ssl has 11 findings with the edge alone and 1 with both. And
an image's rpm database is not checked for a SOURCERPM whose name part can be no package's; an
SBOM's is. **Revisit when** a real tool's SBOM, or a real image, is found in one of these
shapes.

**A lockfile entry can still be read under a name the lockfile does not support (D200 revised
2026-12-28).** npm's stated name is held to the root project's own requirements and not to
those of any other package, because an `overrides` may change them and the lockfile does not
record it; one contradicted only by a transitive requester, or by its resolved URL, is judged
under the stated name. Only the root project's own dependencies are looked for: one that a
workspace member or a `file:` directory requires and the file has lost is not reported,
because npm 7 to 9 write such a file themselves after a directory is removed, and the
`extraneous` mark they leave on it was not taken as the only sound reason for one. And a
version 1 `uv.lock` whose package array has a name uv does not read counts as an empty lock.
npm was run at 7.24.2, 8.19.4, 9.9.3 and 11.16.0, and not at 10. **Revisit when** npm records
overrides in the lockfile, or such a file turns up.

**Two build-time sources can be down, and only the log says so.** `db build` holds Fedora's
and Arch's epochs against Koji and the Arch Linux Archive (D75 and D97, revised 2026-12-28). A
failure costs a line in the log and no more, by decision, so an unseeded build made while one
is down stores the old gaps and says so only there. A builder behind an egress allow-list
needs `https://koji.fedoraproject.org` and `https://archive.archlinux.org`. **Revisit when** a
published database is found to have lost epochs this way.

**`--provenance` can still replace a file it is not told about (D120 revised 2026-12-28).** In
a scanned directory it replaces no existing file but an earlier record, and elsewhere not the
target, the ignore file, a VEX document, the database or a registry login file. Outside both, a
hardlink to a project file the scan does not read, or a file a credential helper keeps its logins
in, is not compared. An input created at that path while the scan runs is not seen,
because the check is made at the start. **Revisit when** a sidecar is found to have replaced
something.

**A Bitnami Java record that states its fix with one trailing number is not compared with a
component that carries two.** Bitnami's Java components carry a build and a revision
(`jre 21.0.13-1115-0`), and some records state a fix as a fourth version component with one
number (`21.0.13-1`, which is 21.0.13.1). The two spellings do not say whether the component is
at the fix, so the record is counted as not compared (D99 revised 2026-12-24). Against the feed
of 2026-12-24 that is 9 records on `jre 21.0.13-1115-0`, which Bitnami's Tomcat, Jenkins and
Keycloak images install, 5 on `jre 11.0.33-1115-0` (Cassandra, ZooKeeper), 6 on
`java 17.0.21-1115-0` and 10 on `java 27.0.1-1115-1`: `--fail-on-incomplete` exits 2 on such an
image and `--fail-on-incomplete=target` does not. Bitnami's own comparer puts every two-number
version above every one-number bound, which would clear them, and would also clear the GA
build `21.0.13-11-0`, which is below that fix. Three smaller things come with the same reading.
Two-number tails order as text, as the feed is written, so a tenth build of a release that has
a ninth would sort before it (`1.8.513-10-0` before `1.8.513-9-0`); the feed names no such
pair. A version with no trailing number is found in a window that ends at a last affected
build of its own release (33 pairs of record and bare version), and Bitnami's components carry
their numbers. And a version written `1.8.0-432` is read as update 0 and reported for nearly
every Java 8 record; no component is versioned so. **Revisit when** the feed states a fix both
ways for one CVE on these components, a component ships a build number that crosses a digit
count inside one release, or Bitnami documents how the two trailing numbers are made.

**GitHub's range is read where there is no patched version, and not where there is one.** For
"affected below X, patched: none" the bound is read at ingestion (D13 revised 2026-12-24).
Where the advisory also names a patched version, OSV exports the range up to that fix and keeps
GitHub's narrower bound beside it, and assay reads the fix: with "affected `< 4.0.0`, patched
4.2.1", version 4.1.0 is reported with the fix 4.2.1, which GitHub does not call affected. On
2026-12-23 the language archives held 252 entries of that shape written with `<` and 11,598
written with `<=`. Reading them would remove findings a version between the bound and the fix
has today, and it was not measured how many of those bounds are narrower than the fix. Two
more limits of the same reading: of the 256 entries that state a bound and no patched
version, one is not read because Composer's order has no such version (zencart/zencart
`< 1.5.5e`, counted on the `github bounds` line), and for 51
pairs of a Go advisory and a module the Go vulnerability database's own record states no end,
so a module past GitHub's bound is still reported by that record, without GitHub's rating (14
of the pairs then have no rating at all). **Revisit when** a finding between such a bound and
its fix is reported as a false positive, or the Go vulnerability database closes those ranges.

**A Chainguard or Wolfi record with no fix that exists for one architecture alone is not read
for the other.** A record written for one architecture with no counterpart for the other is a
gap in the feed, and is read for both when it states where its vulnerability ends (D184 revised
2026-12-24). One that states no end is not: where the vendor withdrew one architecture's record
and left the other's standing with no fix, nothing stored says so (withdrawn records are
dropped, D16), and reading such a record added 20 findings on aarch64 to `kubectl-1.27-default`
and `kubectl-1.28-default` at their newest builds, which the withdrawn records had called
fixed. So a record with no fix that exists for one architecture alone is not read for the
other, and an unfixed vulnerability it truly records is still unreported there: 34 such
records in Wolfi's archive of 2026-12-24, of which 20 are those two packages' and rightly
unread, and 948 in Chainguard's among packages that have records for both architectures, 849
of them on five kernel packages. The fix is for `db build` to keep, for these two keys, which
architecture each withdrawn record was written for, so that the matcher can tell a withdrawn
counterpart from none. Two things the rule does when it applies: the fix shown is the lone
record's, which can be lower than the one Chainguard's `security.json` states (`ffmpeg-7.1` on
x86_64: 7.1.3-r1 against 7.1.5-r2), and a package of an architecture the feed writes no record
for is read by both architectures' records, two rows where a vulnerability has one for each.
**Revisit when** an unfixed Chainguard or Wolfi vulnerability is reported on one architecture
of a package and not the other, or the feed starts to state its records without an
architecture.

**Decided 2026-12-28 (D184 revised, Codex cross-check, decision B3).** `db build` keeps which
architecture a record was withdrawn for when another architecture's record still stands
(`withdrawn_arches`), so a record that states an end is no longer read for the architecture it
was withdrawn from. That was the fix this entry named, and it does not open the range with no
end: that no counterpart exists says nothing of the other build, so such a range stays with
its architecture, by decision now and not for want of evidence. An unfixed vulnerability
recorded for one architecture alone is still not reported on the other. A withdrawal is taken
as the vendor's word. A database built before this carries no such evidence.

**What a VEX statement's image scope does not read.** A statement is held to the image it names
(D121, D124, revised 2026-12-24), and these spellings fall outside what is read. Beside a
package purl, an `@id` that is a name with a tag (`registry/app:1.0`) names no image, since a
product label has that shape, so such a statement applies to the package in every image; and an
`@id` written `name@sha256:<hex>` is read as an image whatever its author meant, a package or
file pinned by its hash included, so it applies to no image but that one. A reference whose
digest is written in capitals does not parse and puts its product in no target, with a warning,
while an image purl's digest is compared without regard to case. A hash is the hex alone, so
`sha256:<hex>` as a value, and the image's config digest (the id `docker images` shows), name no
target. Two statements of one variant in one product must be spelled alike (`variant=7` beside
`platform=linux/arm/v7` contradict). A qualifier of an image purl other than `arch`, `os`,
`variant`, `platform`, `tag` and `repository_url` is ignored. And a package `identifiers.purl`
that does not parse drops its product, the image its `@id` names with it, so a bare product
beside it applies to every image. Three spellings of a pinned image beside a package purl are
not read either, and beside them the package is waived in every image: an `@id` written as a URL
(`https://ghcr.io/org/app@sha256:<hex>`, BuildKit's `docker-image://`), because an OpenVEX `@id`
is an IRI and a product's own page can end in anything; a digest whose algorithm is in capitals
(`@SHA256:`); and an `@id` on a subcomponent, since the rule reads a statement's own products.
The review of the merged branches (2026-12-25) asked whether a URL that ends in `@sha256:` and
64 hex digits should put its statement in no target instead; that would stop statements applied
today, and is not decided. Each of these either keeps a finding with a count or a warning, or
applies a statement as widely as it was applied before 2026-12-24; none of them hides a finding
that a scan before that date reported. **Revisit when** a producer's documents are found to use
one of these spellings for an image.

**Revised 2026-12-28 (D121 and D104 revised, Codex cross-check).** Resolved: a pinned image
written as a URL, as `docker-image://` or with its algorithm in capitals; an `@id` on a
subcomponent, or beside a package purl that does not parse; and two spellings of one variant,
which are normalised before they are compared. Each scopes its statement now. Still outside
what is read, each because it may be something else: an `@id` that is a name with a tag,
beside a package purl; a hash written `sha256:<hex>` as a value; the image's config digest; a
`urn:`; `name@sha512:` with no path, `@sha1:` and a bare `sha256:<hex>`; a registry's
`/manifests/sha256:` address; a pin only in a URL's query or fragment; a digest inside
`repository_url`; and `containers-storage:`. Beside a package purl, such an identifier leaves
the statement applying to the package in every image.

**What a VEX statement that cannot be read does (D104 revised 2026-12-28).** In a waiver it
applies nowhere, with a warning. In an `affected` or `under_investigation` statement a lost
image identity withdraws the older waiver of that package on every image, which over-reports
on purpose. Two shapes to know: a retraction whose package purl does not parse names no
package and withdraws nothing, with a warning; and a product that states a hash in an
algorithm a scan does not compute (BLAKE2, BLAKE3) is refused even beside a SHA-256 that
matches, so a correct document can stop waiving. **Revisit when** a producer's documents are
found to state one of those algorithms.

**~~Nineteen Fedora fixes are stored without their epoch, and their updates are not
reported.~~ — resolved 2026-12-28 by D75 revised (Codex cross-check, decision B2).** Bodhi
answers an explicit epoch 0 for some builds that have one, and a fix stored without its epoch
sorts below every installed build. Eight are restored from the epoch another update of the
package states (D75 revised 2026-12-24). Nineteen are not, because no update in the feed
states an epoch that settles them: the five Rails gems (rubygem-actionmailer, -actionpack, -activerecord, -activesupport, -rails)
in F43, F44 and F45, rubygem-rack and rubygem-sinatra in F43, s390utils in F43 and one vlc
build in F45. Seventeen of them cannot be told from a package that has no epoch, so no counter
holds them. A Fedora image with one of those packages below its fix reports nothing for that
update, and the package counts as evaluated. Two ways out were measured and neither taken.
Koji's `getBuild` answers every stored fix (7,990 builds in about 40 requests) and agrees with
every restored one, but it is a new build-time network source with a failure mode of its own.
Reading a fix without an epoch at the installed package's epoch in the matcher, as D176 does
for Hummingbird, found the three pairs of a fix and an older installed build that the security
feed's own builds offer and wrongly reported none, a small sample; its cost is a false finding
for a package that gained an epoch when its version was lowered. **Revisit when** a Fedora
scan is found clean of one of these updates, or a second Bodhi defect of the kind appears; the
owner decides between the two.

**Resolved 2026-12-28.** `db build` asks Koji for the epoch of every build Bodhi ships, and
all nineteen are corrected: 27 of 7,990 fixes on the saved feed, the eight above included.
What is left: a build neither Koji nor the seed knows stays as Bodhi states it; a build made
with no seed while Koji is down has the old gap until the next one, and the log says so; and a
subpackage with an epoch of its own is not handled.

**~~Two Arch fixes are stored without their epoch.~~ — resolved 2026-12-28 by D97 revised
(Codex cross-check, decision B2), one of them as undetermined.** The tracker leaves the epoch
out of some groups' `fixed`. Five are restored from an earlier group of the package (D97
revised 2026-12-24). samba's AVG-2892 (`4.22.2-1`, really `2:`) and gnome-keyring's AVG-932
are not: none of samba's sixteen groups states an epoch anywhere. samba `2:4.22.1-1` is clean
of AVG-2892 and counts as evaluated. Twelve more fixes without an epoch cannot be decided from
the package archive at all. Reading such a fix at the installed epoch in the matcher was
measured on the archive: it finds the 12 archived samba builds below the fix and wrongly
reports 12 patched builds (avahi 7, libmp4v2 5), one of them the current libmp4v2 `1:2.1.4-1`,
a finding no update could clear. The other way is the Arch package database or archive as a
build-time source. **Revisit when** an Arch scan is found clean of an advisory whose fix lacks
its epoch.

**Resolved 2026-12-28.** samba's AVG-2892 takes its epoch from the Arch Linux Archive, read by
`db build`. gnome-keyring's AVG-932 is `undetermined` (D188): the archive holds no file of 3.27.2-1
and knows the package only at epoch 1, which contradicts the tracker and does not settle it.
Arch's historical uploads on archive.org would settle it, a third host the owner has not
approved as a build source. What is left: where the archive prunes one of two builds of a
version, the build that is left decides alone; and a fix the archive cannot confirm stays as
published.

**A Rocky Linux epoch repaired from AlmaLinux reaches only what AlmaLinux names.** OSV.dev's
copy of Rocky's errata has lost the first digit of every two-digit epoch, and `db build` gives
such a fix the epoch AlmaLinux states (D71 revised 2026-12-24). All 533 repaired bounds agree
with Rocky's own Apollo service, and of the bounds left alone none that Apollo lists is wrong;
about 240 have no build in Apollo to compare with, and 15,540 are of packages AlmaLinux does
not name in any of the three ways the rule looks. A lost digit among those would stay, and
none is known. Twenty-three of the repaired bounds are el8 modular qemu-kvm entries whose
record names no module stream, so they are skipped with a count as before (D82) and el8
qemu-kvm gains no finding. A build without the AlmaLinux archive repairs nothing and says so.
**Revisit when** OSV.dev repairs its copy (the rule then does nothing and can go), or another
field of that copy proves damaged, which would be the case for reading Apollo directly.

**On Oracle Linux a build of a line the archive never names is read clean of the lines above
it.** A fix of the KVM stack opens at its own epoch line (D144 revised 2026-12-24), so a build
at a lower epoch is no longer held to it. That is right for the AppStream line and wrong for a
third one: `qemu-system-x86` and `qemu-common` `2:2.0.0-1.el7.6`, from Oracle 7's
`developer_EPEL` repository, go from 50 findings to none, and count as evaluated. No definition
names epoch 2, so the data does not say which line it is. Two neighbours are older than the
change. A KVM-stack build is read clean of a CVE only the main line fixed (47 of 73 CVEs for
Oracle 7's qemu, 11 of 24 for Oracle 9's), with no notice. And until the main line is fixed once
after a new line's first ELSA, that line's fixes still open at 0, so the first ELSA for Oracle
10's KVM stack will be reported on AppStream builds until AppStream's next fix of that name. All
three need the record to state a line, or a bound from above that names no fix, and the matcher
to tell a build of no stated line "not compared" where it now says nothing; a repository list
for each architecture, which Oracle's yum metadata has and the OVAL does not, would settle the
last of the three. One corner more keeps what D144 gave up before lines were read: a package
with no history of its own takes its floor from a package built beside it, and where that
floor lies at or under the package's own lower epoch the upper fix opens at its train start,
so an unfixed upper-line build below that train is not reported (no such group in the
archive of 2026-12-24). **Revisit when** an Oracle Linux scan is found clean on a KVM-stack or
`developer_EPEL` build that is plainly old, or Oracle 10's KVM stack gets its first ELSA.

**Revised 2026-12-28 (D144 revised, Codex cross-check, decision B7).** The first of the three
is resolved: a build at an epoch no definition names is `undetermined` (D188), so the two
`developer_EPEL` packages go from none to 50 findings, reported and not failing `--fail-on
<band>` alone. The KVM stack's blind spot, the first ELSA for Oracle 10's KVM stack and the
shared-floor corner stay as described. New: an SBOM that drops the epoch reads as epoch 0, and
its qemu now shows as undetermined where it was clean.

**On Photon 5 the feed cannot say which build line a fix is for, and four shapes stay wrong.**
A key with more than one fix opens each fix where its own line starts, read from the version
string (D96 revised 2026-12-24). That clears 39 false findings on `photon:5.0-20260214` and
about 600 on a 6.1 kernel, and leaves these. The newest builds of a sub-release line are
reported for CVEs that line has fixed (`nodejs 22.24.0-0.0.1` for 11, `postgresql16
16.16-0.0.1` for 26, `postgresql15 15.20-0.0.1` for 22), while the builds they replace are now
read clean of most of them, so an upgrade adds findings: in version order the main line's
builds lie among the branch's, and no one range clears the one and keeps the other. A branch
build cut from a main build that already had the fix is reported (73 groups of spec and CVE
outside the kernel). Two fixes of one line leave the higher deciding, because the feed has
listed a first build that did not hold the fix (36,187 keys; 15 of the review's 17 rows on
`photon:5.0-20260610` are of this kind). And about 16 of 1,394 kernel keys clear a 6.1 build on
the feed's word where kernel.org fixed 6.1 later and no patch was found in Photon's tree. The
first three need the line as a field of the record that the matcher holds against the
installed release (a release that starts `0.` is the sub-release 90 shape), or Photon's spec
changelogs as a build-time source; the fourth is the vendor's statement against upstream's.
One shape more has no instance today: an unfixed pre-release of a series is in no range when
the series below it has a fix too (under fixes `3.5.7-2` and `3.6.1-1`, `3.6~rc0-1` sorts
below `3.6`, where the second range opens), and Photon 5's repository lists no version
written with a tilde (2,143 packages, 2026-12-24); opening a series at `3.6~` would close it.
**Revisit when** a Photon scan's findings change on an upgrade that fixed nothing, Broadcom
adds the release to the feed, or Photon publishes a version written with a tilde.

**Revised 2026-12-28 (D96 revised, Codex cross-check, decision B7).** The first of the four is
`undetermined` now (D188) and no longer fails `--fail-on <band>` alone: the newest builds of a
sub-release line, 26 of `postgresql16 16.16-0.0.1`'s 83 findings. Except one shape: a
sub-release build of a version the feed states nowhere, under the same first number as another
line's fix (`8.21.1-0.0.1` between `8.21.0-0.0.1` and `8.22.0-1`), is still reported as
affected. Closing it takes a rule in the matcher, for an installed release that starts `0.`
where the record holds a fix of that shape at or below it. And where only the sub-release line
has a fix under a first number, a main-line build above it is undetermined too. The other
three stay as described.

**~~`db update`, `db push` and `cmd/dbstatus` print what the docker library prints about a
credential.~~ — resolved 2026-12-28 by D118 revised (Codex cross-check, decisions B5 and
B6).** A scan resolves registry credentials through its own chain, which asks the docker
library for the docker login alone, and quotes none it resolved (D118 revised 2026-12-24). The
three commands that reach a registry for the database artifact still resolve through the
docker library alone. There docker's complaint about a `DOCKER_AUTH_CONFIG` it refuses goes to
stderr with a piece of the value in it, and a credential helper that fails has its output
printed, which can be the credential whole (seen on `db update` with a helper that exits 1
after printing its answer; `db push` and `cmd/dbstatus` make the same call and were not run).
A scan, for its part, prints back the target as it was typed, so a credential written into it
is shown, and passes on a registry's refusal body and whatever a credential helper writes to
its own stderr. It also prints the address a registry or a token server redirected a manifest
or token request to, when that request then fails: the registry library withholds a layer's
and not these, and a signed address carries its signature in the query (shown on loopback
registries, 2026-12-25; main does the same). Cutting the query from such an error before it is
printed or stored in the sidecar would close it. The fix for the three commands is to resolve
through the scan's chain in `internal/source`. **Revisit when** a service runs `db update`
with a credential helper configured, or the database commands are next changed.

**Resolved 2026-12-28.** The three, and `db build --seed`, resolve through the scan's chain
and word their errors through its functions. The user, query and fragment of an address, a
refusal body that is not in the registry's format, a helper's output, and a login typed into a
target or a reference are no longer printed, by them or by a scan.

**What a registry error can still show (D118 revised 2026-12-28).** An address's path, so a
secret in a redirect's path would be printed. A value under four characters, echoed in a
registry's message. A credential helper's stderr when stderr is a terminal.
`token@registry.example` with no repository after it, and `user:password` before a one-word
host with no port, which cannot be told from a tag. A login or a query in text that starts as a
file's path does, and what follows a `#` where no scheme is written, because file names hold these
characters. An address written without `://` in a `WWW-Authenticate` challenge. And `db build` prints a feed's fetch error
as net/http words it, so a feed that redirects to a signed address and then fails could print
that address; no feed read today is known to do so. **Revisit when** a store is found that
puts a secret in the path, or a feed behind a signed redirect is added.

**~~For 82,113 pairs of a CVE's release and package, a fix that exists only in Ubuntu Pro is
still not reported on the mainline package.~~ — resolved 2026-12-28 by D53 revised (Codex
cross-check, decision B1), except what is stated below.** A CVE Canonical records under the
Pro lineage alone gives the mainline key an entry with no fix (D53 revised 2026-12-24), unless
the pair is refused, and of the 94,401 refused 82,113 are refused because the Pro range ends
at a build with no ESM marker. Counted as each CVE record counts its releases and source
packages, that is 81,266 pairs on kernels and 847 on other packages, mostly openjdk-8, -17, -21
and openjdk-lts on 16.04 to 20.04, then nvidia drivers, grub2, intel-microcode and unzip. An
ESM kernel or openjdk build is versioned like a mainline one, so an open range would report a
Pro system that already has the fix, and the pair is refused and counted on the build log. A
mainline `openjdk-17-jre` on 20.04 is therefore still clean of all 74 of its Pro-only CVEs,
and counted as evaluated. A range that ends at the highest mainline build the record lists as
affected would report exactly the builds Canonical lists and leave a build at the fix alone;
it needs a census that no Pro fix sorts at or below that build, and a decision on what the
report says of a fix that exists only as an ESM build with an ordinary version. Three smaller
limits come with the rule. The report does not say that the fix is in Ubuntu Pro, because a
range carries a fix state and no reason (D85). An image with a package built from the kernel
source gains thousands of rows (kavita 0.8.0 on 20.04: 6,525 of source `linux`, through
`linux-libc-dev`), each backed by Canonical's list: they are the kernel CVEs for which Pro
states no fix either, which are not among the refused. And for 57 made pairs with no tracker
line, a build that looks mainline and is listed above the ESM fix is reported on the record's
word alone. **Revisit when** the volume on kernel-header packages is reported as noise, a
mainline openjdk or kernel on a release past standard support is found clean of a Pro-only
CVE, or the owner decides on the bounded range.

**A fix that exists only in Ubuntu Pro is not named, and where it carries no ESM marker only
the builds Canonical lists are reported (D53 revised 2026-12-28).** 82,112 of the pairs above
now have an entry that holds exactly the mainline builds the record lists; one lists none and
stays refused. A mainline `openjdk-17-jre` on 20.04 is therefore reported where the record
names its build. The range ending at the highest listed build was not chosen: it would report
builds nobody named. What is left. A build the record does not list, a local rebuild or one
between two listed builds, is clean and counted as evaluated. JSON and SARIF do not say that a
Pro fix exists, which needs a stored reason (D85): such a finding reads `fixState` `unknown`,
`unfixable` true, and counts for `--fail-on-unfixable` and not for `=wont-fix`. The table and
`--explain` say it in one line for every Ubuntu finding with no fix. The volume on
kernel-header packages is folded in the table and unchanged in JSON and SARIF, and a finding
with a fix is never folded (kavita still prints 1,063 such rows for `linux-libc-dev`). For 57
made pairs with no tracker line the record's word stands alone, as before. The size and memory
of a database built from the live archive with the listed builds were not measured. **Revisit
when** a mainline build Canonical does not list is found affected, or a report has to name the
Pro fix.

**An unpacked Java application that keeps no `pom.properties` is not named, and what else that
reading leaves.** An image scan reads the plain
`META-INF/maven/<groupId>/<artifactId>/pom.properties` of an application unpacked in the image
(D193 revised 2026-12-24). An unpacked application that keeps none, a Gradle build for one, is
still not named, and nothing counts it; a `pom.xml` alone is not read; and a directory scan
reads no plain `pom.properties`, because the rule is in the image probes alone. An archive hides
an identity it keeps below its root: `ehcache-2.10.9.2.jar`, seen in JSPWiki and GeoNetwork,
holds 52 `pom.properties` under `rest-management-private-classpath/META-INF/maven/`
(jackson-databind 2.11.1 among them), and `openam.war` one under `api/META-INF/maven/`. The
archive reader takes `META-INF/maven/` at the archive's root alone, while those trees unpacked
are now read; whether such bundled copies are packages the application loads was not measured.
`jedis-8.0.2.jar` keeps one at `redis/clients/jedis/pom.properties`, under no `META-INF/maven`
at all, which neither form reads. One install is listed twice where a WAR packs its own classes
as a library jar as well (GeoNetwork). And a `pom.properties` below the per-file limit is parsed
whole: 200 MiB of one costs about 4 GB of memory, inside an archive as on disk, and the fix is a
size limit for that kind of file, chosen from a census of real ones. **Revisit when** a Java
application built without Maven is scanned as an image, the archive reader's rule for
`META-INF/maven` is next changed, or untrusted images are scanned under a memory limit.

**Partly resolved 2026-12-28 (D193 revised, Codex cross-check, decision B9).** The size limit
named above exists: 1 MiB for one `pom.properties` and 64 MiB for all those one scan parses.
What is left of it: the two numbers are policy with no survey of real images behind them; once
the total is spent, later ordinary files are not evaluated either, in read order, each counted
and named; and an archive that turns out unreadable has already charged the files parsed
before that was known. The rest of this entry stands. **Revisit when** a real image is found
with a `pom.properties` over 1 MiB, or one that spends the total.

---

## Assumptions

Recorded because design decisions rest on them.

### Resolved — measured 2026-07-29

| Assumption | Outcome |
|---|---|
| OSV record volumes are in the hundreds of thousands, not millions | **Confirmed.** 257,075 records across slice 1 ecosystems, 28,613 after excluding `MAL-*`. bbolt and JSON hold, with headroom either way. Full numbers in the roadmap's *Measured data volumes*. |
| OSV's RHEL-family coverage is thinner than Alpine/Debian | **Wrong as stated.** A `Red Hat` ecosystem exists (25 MB compressed). Whether it is backport-aware enough for accurate matching was still open here; resolved 2026-08-07 below — it is, and a different kind of thinness is the problem instead. |
| Distro advisories are source-keyed for Debian and RHEL | **True but understated.** Alpine is source-keyed too (`purl` carries `?arch=source`), so indirect matching is needed from slice 2 rather than later (D8). |
| The CVE link for the KISA join lives in `aliases` | **Wrong.** OSV 1.7 records use `upstream`; a sampled Alpine record had `upstream` and no `aliases`. Both fields must be read (D3). |

### Resolved — measured 2026-08-02

| Assumption | Outcome |
|---|---|
| KNVD offers a machine-readable API, and its terms permit redistribution | **Both no, and a third answer matters more.** Two documented RSS feeds exist and each returns only the latest 10 items; the SPA's own POST API is undocumented and the portal's previous deep links now 500, so nothing there is a stable contract. The footer reads `Copyright(C) 2026 KISA. All rights reserved.` with no 공공누리 mark. But the finding that decides the slice is coverage: **173 records total**, all Korean domestic commercial software. See the roadmap's Slice 5. |

### Resolved — measured 2026-08-03

| Assumption | Outcome |
|---|---|
| Sources disagree about the fixed version in ~90% of multi-record groups (D25's own "152 of 169") | **Wrong as stated, and not reproducible.** Re-measured over the whole database: 2,210 of 8,893 (25%), 510 of 4,488 (11%) for `GHSA`+`PYSEC`, and 0 of 15 on the Django scan D25 cites as its example. The original scope was "the packages a real scan touches", which is not recoverable without that package list, so the two may not be measuring the same thing. Nothing in D25 rests on it — a rating carries its own fixed version because that source's remediation belongs to that source, agreement or not. Recorded beside the original in the roadmap. |
| Sources disagree about severity often enough to matter | **Confirmed, with the mechanism clarified.** 5,693 of 8,893 multi-record groups land on different bands — but 5,423 of those are one source rating what another leaves unrated, and only 306 are two rated sources scoring differently. The aggregate's hard case is `unknown`, not conflicting scores, which is why D17 keeping `unknown` outside the ordering is what makes it work. |

### Resolved — measured 2026-08-07

| Assumption | Outcome |
|---|---|
| OSV's Red Hat data is backport-aware enough for accurate RHEL matching | **Confirmed, and it is not what blocks RHEL.** All 588,150 fixed events carry an epoch and a release, 95.8% carry `.elN`, and no upstream-shaped version appears anywhere. Checked against a real `ubi9` image, every patched package reads as fixed. What blocks matching instead is that the feed is *errata-only* — it cannot express "affected, will not fix", a class covering 39,372 CVEs that exist only in Red Hat's VEX feed. See *RHEL-family package support*. |
| Reading the rpmdb needs a third dependency | **Wrong.** A scanner only enumerates, never looks up by name, so the hash index is dead weight: a sequential page walk recovers every record, self-checked against BerkeleyDB's own key-0 counter (185 packages on `ubi8`, 107 on `amazonlinux:2`). The SQLite side is a b-tree scan with overflow chains, validated byte-identical against real SQLite on 7 images. `modernc.org/sqlite` costs 4 modules, 136 packages and 3.8 MB to buy the one backend that is cheapest to write (D44). |
| RHEL 8 uses ndb, so only EOL RHEL 7 needs BerkeleyDB | **Wrong.** Verified by magic bytes on `redhat/ubi8`, `almalinux:8` and `rockylinux:8`: all three ship the multi-file layout with `Packages` as a BerkeleyDB hash (`0x00061561`). ndb is openSUSE/SLES only and no Red Hat lineage uses it. Both engines are needed. |

### Still open

| Assumption | What depends on it |
|---|---|
| grype's default database-age behaviour is a warning, with enforcement opt-in | Only referenced as prior art, not depended on |
