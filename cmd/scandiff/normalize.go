package main

import (
	"regexp"
	"sort"
	"strings"
)

// cveRe matches a bare CVE identifier -- nothing else. GHSA-, ALAS2023-,
// RLSA-, RHSA- and similar advisory IDs are deliberately NOT CVE-shaped, so
// they never get treated as the join key between assay and grype: the two
// tools almost never mint the same non-CVE ID for the same vulnerability,
// but they draw the same CVE from their own aliases, and the CVE is the
// only vocabulary both sides reliably speak.
var cveRe = regexp.MustCompile(`^CVE-\d{4}-\d+$`)

func isCVE(s string) bool { return cveRe.MatchString(s) }

// tuple is the join key between one assay finding and one grype match: a
// subject (the package/artifact name each tool already reports on its own
// terms) paired with one identifier. A finding or match that names several
// CVEs becomes several tuples, which is what lets set intersection do the
// comparison -- see assayTuples and grypeTuples below.
type tuple struct {
	Subject string
	ID      string
}

// --- assay's `scan --output json` shape (schema 8) ---
//
// Deliberately NOT internal/report.Document reused here: this tool reads
// assay's stdout the way any other CI consumer would, through the schema
// contract alone, not through the producing package's own types. Field
// names were read from internal/report/json.go (FindingRecord, AdvisoryRecord,
// Summary), not guessed.

type assayDocument struct {
	SchemaVersion int            `json:"schemaVersion"`
	Findings      []assayFinding `json:"findings"`
	Summary       assaySummary   `json:"summary"`
	// Coverage is read for minApplicationPackages (D167) alone: one row per
	// ecosystem key the inventory holds (D111), with how many packages sit
	// under it.
	Coverage []assayCoverage `json:"coverage"`
	// Provenance is read for the scanned target alone (D120): what an
	// offline capture was a scan of, held to the target's pinned ref.
	Provenance assayProvenance `json:"provenance"`
	// Image is the report's own record of the image read (D119), the same
	// digests provenance.target.image carries: a capture stripped of its
	// provenance still names the image here (release check of main
	// 5197df4: a BCI capture so stripped had passed under a CleanStart pin).
	Image *assayImageRecord `json:"image"`
}

// digests is every digest the capture records for the image it scanned,
// from its provenance and its top-level image record alike.
func (d assayDocument) digests() []string {
	out := d.Provenance.digests()
	if d.Image != nil {
		out = append(out, d.Image.IndexDigest, d.Image.ManifestDigest)
	}
	return out
}

type assayProvenance struct {
	Target struct {
		Argument string `json:"argument"`
		// Image is the platform-resolved image the scan read (D119, D120):
		// its digests identify the capture when the argument alone cannot.
		Image *assayImageRecord `json:"image"`
	} `json:"target"`
}

type assayImageRecord struct {
	ManifestDigest string `json:"manifestDigest"`
	IndexDigest    string `json:"indexDigest"`
	// Platform is the platform of the image read, "os/arch[/variant]"
	// (D119): read by childMismatch to tell which child of an index the scan
	// read when grype's manifest digest is not comparable.
	Platform string `json:"platform"`
}

// image is the capture's record of the image read: provenance first (D120),
// the top-level record (D119) when provenance carries none.
func (d assayDocument) image() *assayImageRecord {
	if d.Provenance.Target.Image != nil {
		return d.Provenance.Target.Image
	}
	return d.Image
}

// digests is every digest the capture records for the image it scanned.
func (p assayProvenance) digests() []string {
	if p.Target.Image == nil {
		return nil
	}
	return []string{p.Target.Image.IndexDigest, p.Target.Image.ManifestDigest}
}

type assayCoverage struct {
	Ecosystem string `json:"ecosystem"`
	Packages  int    `json:"packages"`
}

type assayFinding struct {
	Package  assayPackage  `json:"package"`
	Advisory assayAdvisory `json:"advisory"`
	Ratings  []assayRating `json:"ratings"`
	// FixState is read by assayOnlyFixed (D146) alone.
	FixState string `json:"fixState"`
}

// assayRating is read for its advisoryId alone. Annotation sources (NVD,
// EPSS, KEV) attach to a finding BY CVE, so their advisoryId IS the CVE.
// Before schema 20 it was the only place the document spelled one for a
// record whose CVE link lives in `related` (ALSA/RLSA/ALBA/ALEA/CGA through
// OSV, D71; ALAS, ELSA and Bodhi through their own providers): the first
// seeding run measured agree=0 on Alma and Oracle for exactly that reason.
// Schema 20 (D164) renders `related` itself, read below; the ratings stay
// read for a document from before it, and for a database built without the
// annotation that would otherwise be the only spelling.
type assayRating struct {
	AdvisoryID string `json:"advisoryId"`
}

type assayPackage struct {
	Name string `json:"name"`
}

type assayAdvisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	// Related (schema 20, D164) is read for CVE tuples only. bridgeBareIDs
	// does not read it: a CGA record's related ids would bridge grype's
	// GHSA tuples into the ASSAY column, which maxFindings judges, and
	// whether to widen the bridge is a floors decision, not this one.
	Related []string `json:"related"`
}

type assaySummary struct {
	NotEvaluated     int `json:"notEvaluated"`
	IncompleteChecks int `json:"incompleteChecks"`
	TargetIncomplete int `json:"targetIncomplete"`
	Findings         int `json:"findings"`
	// Components backs the minComponents floor: on a target whose expected
	// finding count is genuinely zero (cleanstart), zero findings and "the
	// cataloger silently saw nothing" are indistinguishable through every
	// other number this tool reads -- the component count is the one that
	// still separates them.
	Components int `json:"components"`
}

// assayTuples extracts the (package, CVE) set from one assay document (D93's
// normalization step). A finding contributes one tuple per CVE-shaped
// identifier found across its advisory ID, aliases, upstream (D3: both
// fields carry CVE links depending on the OSV record's own vintage) and its
// ratings' advisoryIds (see assayRating: for ALSA/ELSA findings the
// annotations are the only CVE spelling in the whole document); a
// finding with no CVE-shaped identifier at all contributes exactly one
// tuple keyed on its bare advisory ID, so it is never silently dropped from
// the comparison.
func assayTuples(doc assayDocument) map[tuple]struct{} {
	set := make(map[tuple]struct{})
	for _, f := range doc.Findings {
		ratingIDs := make([]string, 0, len(f.Ratings))
		for _, r := range f.Ratings {
			ratingIDs = append(ratingIDs, r.AdvisoryID)
		}
		ids := collectCVEs(f.Advisory.ID, f.Advisory.Aliases, f.Advisory.Upstream, f.Advisory.Related, ratingIDs)
		if len(ids) == 0 {
			ids = []string{f.Advisory.ID}
		}
		for _, id := range ids {
			set[tuple{Subject: f.Package.Name, ID: id}] = struct{}{}
		}
	}
	return set
}

func collectCVEs(id string, lists ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(s string) {
		if isCVE(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(id)
	for _, l := range lists {
		for _, s := range l {
			add(s)
		}
	}
	return out
}

// --- grype's `-o json` shape ---

type grypeDocument struct {
	Matches []grypeMatch `json:"matches"`
	// Source is read for the scanned target alone: what an offline capture
	// was a scan of, held to the target's pinned ref like assay's.
	Source struct {
		Target struct {
			UserInput      string   `json:"userInput"`
			ImageID        string   `json:"imageID"`
			ManifestDigest string   `json:"manifestDigest"`
			RepoDigests    []string `json:"repoDigests"`
			// Config is the image config grype read, base64: its os,
			// architecture and variant are the platform childMismatch holds
			// to assay's.
			Config string `json:"config"`
		} `json:"target"`
	} `json:"source"`
}

// digests is every digest grype's capture records for the image it scanned:
// the manifest it resolved, the repository digests it was pulled by, and
// the config (image id).
func (d grypeDocument) digests() []string {
	out := []string{d.Source.Target.ManifestDigest, d.Source.Target.ImageID}
	for _, r := range d.Source.Target.RepoDigests {
		if _, dg, ok := strings.Cut(r, "@"); ok {
			out = append(out, dg)
		}
	}
	return out
}

type grypeMatch struct {
	Vulnerability          grypeVuln     `json:"vulnerability"`
	RelatedVulnerabilities []grypeVuln   `json:"relatedVulnerabilities"`
	Artifact               grypeArtifact `json:"artifact"`
}

type grypeVuln struct {
	ID string `json:"id"`
	// Advisories carries the upstream advisory IDs grype attaches to a
	// CVE-keyed vulnerability (a Bodhi FEDORA-*, a Debian DSA-*). Read for
	// the bare-ID bridge below: when assay could extract no CVE and fell
	// back to that same advisory ID, this column is the only place the two
	// documents' vocabularies still meet.
	Advisories []grypeAdvisory `json:"advisories"`
}

type grypeAdvisory struct {
	ID string `json:"id"`
}

type grypeArtifact struct {
	Name string `json:"name"`
	// Type is grype's package type (apk, deb, rpm, npm, go-module, ...).
	// Read only by grypeOnlyAppCounts (D117): it is what tells a grype-only
	// tuple that is a data-source divergence on an OS package from one that
	// sits in an application package assay never inventoried (D70).
	Type string `json:"type"`
	// Version is read only to match an adjudication (GrypeOnlyAdjudication),
	// which names the exact version grype read.
	Version string `json:"version"`
}

// inventoriedTypes are grype's artifact types for packages an image scan
// inventories, so a grype-only tuple under one is a data-source divergence
// rather than the gap D70 waits for: the OS package types assay's image
// catalogers read (apk, deb, rpm, alpm), bitnami, the SPDX markers Bitnami
// images carry, which assay reads into its dual inventory (D99), and since
// D160 npm and go-module -- the installed npm trees under the fixed
// node_modules roots and the Go binaries in the standard bin directories
// the image probes read. Every other type is an application type for D117,
// by exclusion rather than by a list of application types: grype adding a
// type nobody listed must land on the side that is judged (a ceiling of
// zero), not on the side that is ignored. Since D180 python is inventoried
// too: an image scan reads Python distributions anywhere in the image, as
// it reads npm packages. java-archive stays on the judged side: nothing
// reads a jar inside an image, and the day its ceiling trips is the day
// stage 2 is due. Since D187 gem, php-composer and dotnet are inventoried:
// installed gems, Composer's installed.json and .NET dependency manifests
// are read wherever they are in the image.
var inventoriedTypes = map[string]bool{"apk": true, "deb": true, "rpm": true, "alpm": true, "bitnami": true, "npm": true, "go-module": true, "python": true,
	"gem": true, "php-composer": true, "dotnet": true,
	// D193: a Java archive is read by its pom.properties. Grype also names
	// an archive that has none, from its manifest and file name; those
	// tuples are a divergence to explain now, not the unread gap.
	"java-archive": true}

func isInventoriedType(typ string) bool { return inventoriedTypes[typ] }

// grypeOnlyAppCounts counts, per application artifact type, the grype-only
// tuples of one target (D117). It takes the FINAL sets -- after
// bridgeBareIDs -- so a tuple the bridge joined is not grype-only here
// either, and the numbers are a slice of the ONLY_GRYPE column.
//
// A tuple has no type of its own; it inherits the type of every match that
// could have produced it, so a tuple grype matched under several types
// counts once under each application type it carries (an npm and a
// go-module package of one name, both matched to one CVE, are two
// inventories assay missed, not one). The ids a match can produce are
// recomputed with grypeTuples itself, so this cannot drift from how gSet was
// built. grypeTuples alone types every tuple this can count: bridgeBareIDs
// only adds to gSet a tuple already in aSet, so every grype-only tuple came
// out of grypeTuples.
//
// An EMPTY type counts as an application type, under the key "": a match
// grype could not type is not known to be an OS package, and the loader
// refuses an empty key, so its ceiling is always zero and it trips loudly
// rather than hiding among the inventoried types.
func grypeOnlyAppCounts(gdoc grypeDocument, aSet, gSet map[tuple]struct{}) map[string]int {
	counts, _ := grypeOnlyAppCountsAdjudicated(gdoc, aSet, gSet, nil)
	return counts
}

// grypeOnlyAppCountsAdjudicated is grypeOnlyAppCounts less the (tuple, type)
// pairs an adjudication covers, which it returns, each once.
func grypeOnlyAppCountsAdjudicated(gdoc grypeDocument, aSet, gSet map[tuple]struct{}, covered map[tuple]map[string]GrypeOnlyAdjudication) (map[string]int, []GrypeOnlyAdjudication) {
	counts, applied, _ := grypeOnlyAppTuples(gdoc, aSet, gSet, covered)
	return counts, applied
}

// grypeOnlyAppTuples is grypeOnlyAppCountsAdjudicated that also returns, per
// type, the tuples it counted ("name CVE", sorted), so a breach can name them.
func grypeOnlyAppTuples(gdoc grypeDocument, aSet, gSet map[tuple]struct{}, covered map[tuple]map[string]GrypeOnlyAdjudication) (map[string]int, []GrypeOnlyAdjudication, map[string][]string) {
	types := make(map[tuple]map[string]bool)
	note := func(t tuple, typ string) {
		if types[t] == nil {
			types[t] = make(map[string]bool)
		}
		types[t][typ] = true
	}
	for _, m := range gdoc.Matches {
		typ := m.Artifact.Type
		for t := range grypeTuples(grypeDocument{Matches: []grypeMatch{m}}) {
			note(t, typ)
		}
	}

	counts := make(map[string]int)
	var applied []GrypeOnlyAdjudication
	named := map[string][]string{}
	for t := range gSet {
		if _, ok := aSet[t]; ok {
			continue
		}
		for typ := range types[t] {
			if isInventoriedType(typ) {
				continue
			}
			if a, ok := covered[t][typ]; ok {
				applied = append(applied, a)
				continue
			}
			counts[typ]++
			named[typ] = append(named[typ], t.Subject+" "+t.ID)
		}
	}
	for typ := range named {
		sort.Strings(named[typ])
	}
	return counts, applied, named
}

// grypeTuples extracts the (artifact, CVE) set from one grype document,
// mirroring assayTuples: vulnerability.id counts when it is itself
// CVE-shaped, every CVE-shaped relatedVulnerabilities[].id counts too (a
// distro advisory such as ALAS2023-2023-377 routinely wraps several CVEs
// there), and a match with no CVE-shaped identifier anywhere falls back to
// vulnerability.id verbatim -- same reasoning as assayTuples' fallback, kept
// symmetric so neither side privileges its own non-CVE IDs over the other's.
func grypeTuples(doc grypeDocument) map[tuple]struct{} {
	set := make(map[tuple]struct{})
	for _, m := range doc.Matches {
		var ids []string
		seen := make(map[string]bool)
		add := func(s string) {
			if isCVE(s) && !seen[s] {
				seen[s] = true
				ids = append(ids, s)
			}
		}
		add(m.Vulnerability.ID)
		for _, r := range m.RelatedVulnerabilities {
			add(r.ID)
		}
		if len(ids) == 0 {
			ids = []string{m.Vulnerability.ID}
		}
		for _, id := range ids {
			set[tuple{Subject: m.Artifact.Name, ID: id}] = struct{}{}
		}
	}
	return set
}

// --- trivy's `--format json` shape (D105) ---
//
// trivy's document is Results[]{Class, Vulnerabilities[]{PkgName,
// VulnerabilityID}}, read from https://trivy.dev's JSON output spec, not
// guessed. Class distinguishes "os-pkgs" from "lang-pkgs" (and other
// non-vulnerability result kinds such as "secret" or "config"); this tool
// does not need to switch on it because only Vulnerabilities is read, and a
// Class with no vulnerabilities in it (or none at all) simply contributes
// nothing.

type trivyDocument struct {
	// SchemaVersion is what every trivy report carries (trivyShape).
	SchemaVersion int           `json:"SchemaVersion"`
	Results       []trivyResult `json:"Results"`
	// ArtifactName is the image trivy scanned, as given: an offline
	// capture's is held to the target's pinned ref like assay's.
	ArtifactName string `json:"ArtifactName"`
	Metadata     struct {
		ImageID     string   `json:"ImageID"`
		RepoDigests []string `json:"RepoDigests"`
	} `json:"Metadata"`
}

// digests is every digest trivy's capture records for the image it scanned.
func (d trivyDocument) digests() []string {
	out := []string{d.Metadata.ImageID}
	for _, r := range d.Metadata.RepoDigests {
		if _, dg, ok := strings.Cut(r, "@"); ok {
			out = append(out, dg)
		}
	}
	return out
}

type trivyResult struct {
	Class           string      `json:"Class"`
	Vulnerabilities []trivyVuln `json:"Vulnerabilities"`
}

type trivyVuln struct {
	PkgName         string   `json:"PkgName"`
	VulnerabilityID string   `json:"VulnerabilityID"`
	References      []string `json:"References"`
}

// refCVERe finds a CVE identifier EMBEDDED in a reference URL, where cveRe's
// whole-string anchors cannot reach it. \d+ is greedy, so an ID is never
// truncated mid-number; a digit directly after a real CVE in a URL would be
// part of the ID anyway.
var refCVERe = regexp.MustCompile(`CVE-\d{4}-\d+`)

// trivyTuples extracts the (package, CVE) set from one trivy document.
//
// trivy normalizes its VulnerabilityID to a CVE for most ecosystems, but NOT
// for SUSE: SLE findings are keyed by patch advisory (SUSE-SU-YYYY:NNNN-N),
// with the CVE appearing only inside References URLs -- measured on the D105
// seeding run, where bci156's 58 real trivy findings joined as zero tuples
// and the differential wrongly read as "trivy found nothing". So a
// non-CVE-shaped VulnerabilityID falls back to every CVE named in its
// References, the same lesson D93's seeding taught for ALSA/ELSA (the CVE
// lives in a column the primary ID field does not carry). An entry with no
// CVE anywhere is still dropped rather than joined on its bare ID: unlike
// assayTuples/grypeTuples there is no bare-ID fallback, because a
// trivy-only advisory ID can never agree with anything and would only
// inflate onlyAssay-style noise.
//
// A document with no Results at all (a clean image) and a Result whose
// Vulnerabilities is null or absent both contribute zero tuples, not an
// error -- ranging over a nil slice is simply zero iterations, so no
// explicit nil check is needed for either.
func trivyTuples(doc trivyDocument) map[tuple]struct{} {
	set := make(map[tuple]struct{})
	for _, res := range doc.Results {
		for _, v := range res.Vulnerabilities {
			if isCVE(v.VulnerabilityID) {
				set[tuple{Subject: v.PkgName, ID: v.VulnerabilityID}] = struct{}{}
				continue
			}
			for _, ref := range v.References {
				for _, cve := range refCVERe.FindAllString(ref, -1) {
					set[tuple{Subject: v.PkgName, ID: cve}] = struct{}{}
				}
			}
		}
	}
	return set
}

// compareSets computes the differential's three headline numbers: how many
// tuples both tools reported, and how many each reported alone. Neither
// input is mutated, and the result does not depend on map iteration order
// (only counts come out), which is what keeps this deterministic across
// runs of the same two documents.
func compareSets(a, g map[tuple]struct{}) (agree, onlyAssay, onlyGrype int) {
	for t := range a {
		if _, ok := g[t]; ok {
			agree++
		} else {
			onlyAssay++
		}
	}
	for t := range g {
		if _, ok := a[t]; !ok {
			onlyGrype++
		}
	}
	return agree, onlyAssay, onlyGrype
}

// assayOnlyFixed counts D146's tuples: in assay's set, not in gSet, and
// produced by at least one finding whose fixState is "fixed". That is the
// report's finding-level state (matcher's Finding.FixState): fixed when any of
// the finding's ratings names a fix, which is why evidence.fixed is not read
// here -- it shows only the rating that won on severity, and a finding whose
// winner had no fix while another rating did would be missed (review
// wf_ae5d4af9-5a3). The other states are left out: not-fixed and wont-fix are
// the ones grype never reports, so a tuple there is a difference of policy
// (Red Hat's statements are 4,884 of ubi8n18's 5,387 assay-only tuples), not a
// candidate false positive, and unknown carries no fix to be wrong about. A
// tuple's ids are recomputed through assayTuples on the one finding, so this
// cannot drift from how aSet was built. Called after bridgeBareIDs: a bridged
// tuple is in gSet too and never counts.
func assayOnlyFixed(adoc assayDocument, gSet map[tuple]struct{}) int {
	counted := map[tuple]bool{}
	for _, f := range adoc.Findings {
		if f.FixState != "fixed" {
			continue
		}
		for tp := range assayTuples(assayDocument{Findings: []assayFinding{f}}) {
			if _, shared := gSet[tp]; !shared {
				counted[tp] = true
			}
		}
	}
	return len(counted)
}

// bridgeBareIDs is the third instance of one lesson: when a tool cannot
// spell a CVE, the identifier that CAN join the two documents lives in a
// column the primary extraction does not read. D93's seeding found it in
// assay's ratings (ALSA/ELSA), D105's correction in trivy's References
// (SUSE-SU), and the 2026-08-28 audit found it between assay and grype on
// Fedora and Debian: one side falls back to a bare advisory ID
// (FEDORA-..., DSA-...) because its own record extracts no CVE, while the
// OTHER side carries that exact advisory ID in a secondary column
// (grype's vulnerability.advisories[], assay's advisory id/aliases/
// upstream) next to the CVE it did extract.
//
// The bridge is deliberately one-way per tuple and keyed on the ids a side
// ACTUALLY fell back to: only a bare (non-CVE) tuple already present in one
// set earns the other side a matching tuple, and only when the other
// document names that id for the same subject. Unconditional enrichment --
// emitting every advisory id on both sides -- was measured on the audit's
// captures and rejected: it inflates ubi8n18's onlyAssay from 4531 to
// 10152 while recovering the same dozen tuples this recovers.
//
// The two returned counts are how many tuples the bridge ADDED into aSet
// (intoAssay) and into gSet (intoGrype); a tuple both sets already held is
// not counted, since the bridge did not add it. run prints them as the
// table's A_BRIDGED and G_BRIDGED columns so a maxFindings breach on a
// bridged target can be read as native growth or bridged growth without a
// hand count: measured 2026-10-13 on wolfi, ASSAY rose 46 -> 74 while
// assay's own tuples fell 45 -> 41, because 33 grype tuples were bridged
// into assay's set as grype's database grew. The counts are printed only --
// no floor or ceiling reads them, and whether a ceiling should judge the
// native count alone is a question still open.
func bridgeBareIDs(adoc assayDocument, gdoc grypeDocument, aSet, gSet map[tuple]struct{}) (intoAssay, intoGrype int) {
	assayNames := make(map[tuple]struct{})
	for _, f := range adoc.Findings {
		add := func(id string) {
			if id != "" && !isCVE(id) {
				assayNames[tuple{Subject: f.Package.Name, ID: id}] = struct{}{}
			}
		}
		add(f.Advisory.ID)
		for _, a := range f.Advisory.Aliases {
			add(a)
		}
		for _, u := range f.Advisory.Upstream {
			add(u)
		}
	}

	grypeNames := make(map[tuple]struct{})
	for _, m := range gdoc.Matches {
		add := func(id string) {
			if id != "" && !isCVE(id) {
				grypeNames[tuple{Subject: m.Artifact.Name, ID: id}] = struct{}{}
			}
		}
		add(m.Vulnerability.ID)
		for _, a := range m.Vulnerability.Advisories {
			add(a.ID)
		}
		for _, r := range m.RelatedVulnerabilities {
			add(r.ID)
			for _, a := range r.Advisories {
				add(a.ID)
			}
		}
	}

	for t := range aSet {
		if isCVE(t.ID) {
			continue
		}
		if _, ok := grypeNames[t]; ok {
			if _, had := gSet[t]; !had {
				intoGrype++
			}
			gSet[t] = struct{}{}
		}
	}
	// The second pass ranges over gSet AFTER the first added to it; every
	// tuple the first pass added is already in aSet, so the "already held"
	// check is what keeps it out of intoAssay.
	for t := range gSet {
		if isCVE(t.ID) {
			continue
		}
		if _, ok := assayNames[t]; ok {
			if _, had := aSet[t]; !had {
				intoAssay++
			}
			aSet[t] = struct{}{}
		}
	}
	return intoAssay, intoGrype
}
