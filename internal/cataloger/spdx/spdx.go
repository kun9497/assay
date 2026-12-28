// Package spdx turns an SPDX 2.2/2.3 JSON SBOM into the normalized
// inventory — the second SBOM parser (D84), reusing the same purl->Package
// core (internal/pkgmeta) that CycloneDX ingestion (D83) built. The two
// formats disagree about almost everything else — SPDX has no
// operating-system entity, carries several purls per package, and its own
// version field lies — but neither format gets to judge one installed
// package differently from the other, which is the entire reason that core
// moved out of cyclonedx.go instead of being copied.
package spdx

import (
	"cmp"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// document is the subset of SPDX 2.2/2.3 JSON this cataloger reads. files[]
// is ignored entirely — this is a package inventory, not a file manifest.
type document struct {
	SPDXVersion string `json:"spdxVersion"`
	// SPDXID is the document's OWN identifier, almost always
	// "SPDXRef-DOCUMENT" but read rather than assumed: it is what the
	// DESCRIBES relationship below is anchored to.
	SPDXID string `json:"SPDXID"`
	// DocumentNamespace is the document's own URI identity, carried for the
	// scan's provenance record (D120).
	DocumentNamespace string `json:"documentNamespace"`
	// DocumentDescribes is SPDX 2.x JSON's shorthand for DESCRIBES.
	DocumentDescribes []string       `json:"documentDescribes"`
	Packages          []pkg          `json:"packages"`
	Relationships     []relationship `json:"relationships"`
}

type pkg struct {
	Name         string        `json:"name"`
	SPDXID       string        `json:"SPDXID"`
	VersionInfo  string        `json:"versionInfo"`
	ExternalRefs []externalRef `json:"externalRefs"`
	// SourceInfo is free text. Read for the one sentence Trivy writes there
	// (trivySourceInfo), and nothing else.
	SourceInfo string `json:"sourceInfo"`
	// PrimaryPackagePurpose ("CONTAINER" on syft's own document-root
	// package) is decoded for the shape's own documentation but never
	// consulted: root detection goes through the DESCRIBES relationship
	// below, which is uniform across generators, rather than a purpose
	// string only syft writes.
	PrimaryPackagePurpose string `json:"primaryPackagePurpose"`
}

type externalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type relationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
	RelationshipType   string `json:"relationshipType"`
}

// Parse reads an SPDX 2.2 or 2.3 JSON document. cyclonedx.Stats is reused
// rather than a package-local type — every cataloger in this codebase
// reports through that one shape (gobinary, jar, dirscan and every lockfile
// parser already do), and scancmd's TargetSBOM branch assigns straight into
// a variable of that type.
func Parse(r io.Reader) (pkgmeta.Target, cyclonedx.Stats, error) {
	var doc document
	if err := cyclonedx.DecodeOne(r, &doc); err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf("decode SPDX: %w", err)
	}
	if doc.SPDXVersion != "SPDX-2.2" && doc.SPDXVersion != "SPDX-2.3" {
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf(
			"not a supported SPDX version (spdxVersion=%q, want SPDX-2.2 or SPDX-2.3)", doc.SPDXVersion)
	}

	// Target.Distro stays nil for every SPDX document (D84): the format has
	// no operating-system entity the way a CycloneDX syft extension does, so
	// every apk/rpm/deb package below keys via its OWN purl qualifiers
	// (pkgmeta.ResolveDistroPURL's hasDocDistro is always false here) rather
	// than a document-wide release.
	var target pkgmeta.Target
	var stats cyclonedx.Stats

	described := describedPackageIDs(doc)
	srcOf := sourceRPMOf(doc)

	for _, p := range doc.Packages {
		if described[p.SPDXID] {
			// A DESCRIBES target is usually the document-root
			// pseudo-package — syft 1.51's SPDXRef-DocumentRoot-* (no
			// purl), Red Hat's own container package (a pkg:oci purl) or
			// product package (a cpe, no purl). Those are excluded exactly
			// like CycloneDX's operating-system component: not a package to
			// scan, and not counted anywhere, rather than landing as a skip
			// and inflating the denominator. But the exclusion is by what
			// the entry IS, not by its being described (QA 2026-11-02,
			// finding #6): a document that describes the one real package
			// it inventories — a versioned, purl-bearing lodash or openssl
			// — was dropped uncounted, in no skip bucket, and scanned as
			// "no components" with exit 0. So the target is cataloged into
			// a scratch, and dropped uncounted only when it has one of the
			// pseudo-package shapes: no purl, every purl pkg:oci, or a purl
			// with no version. Anything else a document describes is a real
			// entry and gets whatever the undescribed twin would have got: a
			// candidate, or a counted skip (an unsupported type, a malformed
			// purl, arch=src) that --fail-on-incomplete can see (review of
			// #230: a dropped-when-empty rule hid those as well).
			var scratchTarget pkgmeta.Target
			var scratchStats cyclonedx.Stats
			catalogPackage(p, srcOf[p.SPDXID], &scratchTarget, &scratchStats)
			if len(scratchTarget.Packages) == 0 && pseudoPackageShape(p, scratchStats) {
				continue
			}
			target.Packages = append(target.Packages, scratchTarget.Packages...)
			stats.Components += scratchStats.Components
			stats.Cataloged += scratchStats.Cataloged
			stats.SkippedNoPURL += scratchStats.SkippedNoPURL
			stats.SkippedNoVersion += scratchStats.SkippedNoVersion
			stats.SkippedUnsupportedEcosystem += scratchStats.SkippedUnsupportedEcosystem
			continue
		}
		catalogPackage(p, srcOf[p.SPDXID], &target, &stats)
	}
	stats.DocumentNamespace = doc.DocumentNamespace
	graph, err := componentGraph(doc)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf("read SPDX: %w", err)
	}
	target.Components = graph
	return target, stats, nil
}

// componentGraph is the document's own statement of which package is part
// of which (QA 2026-12-03 K2), for a VEX statement scoped to one product.
// Every edge runs parent -> child: `A CONTAINS B`, `A DEPENDS_ON B` and
// `A DESCRIBES B` as written, and their inverses read from the other end --
// `B CONTAINED_BY A`, `B DEPENDENCY_OF A` and its typed variants
// (DEV_, BUILD_, RUNTIME_ ... _DEPENDENCY_OF), `B DESCRIBED_BY A`. Any
// other relationship (GENERATES, OTHER, a file's) says nothing about which
// product a package belongs to and is not read. An element the document
// does not list (an external DocumentRef-...) is kept as a reference-only
// node, so a path through it still counts; NOASSERTION and NONE name
// nothing. nil when no relationship of these kinds is stated, and an error
// when repeated SPDXIDs would expand it past pkgmeta.MaxRepeatedRefEdges.
func componentGraph(doc document) (*pkgmeta.ComponentGraph, error) {
	g := pkgmeta.NewComponentGraph()
	if doc.SPDXID != "" {
		g.Add(pkgmeta.ComponentNode{Ref: doc.SPDXID})
	}
	for _, p := range doc.Packages {
		n := pkgmeta.ComponentNode{Ref: p.SPDXID, Name: p.Name, Version: p.VersionInfo}
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType == "purl" && ref.ReferenceLocator != "" {
				n.PURLs = append(n.PURLs, ref.ReferenceLocator)
			}
		}
		g.Add(n)
	}
	link := func(parent, child string) error {
		for _, id := range []string{parent, child} {
			if id == "" || id == "NOASSERTION" || id == "NONE" {
				return nil
			}
		}
		// The child first: an element the document does not list becomes a
		// node here, and the order decides its number.
		children := g.Ref(child)
		return g.LinkAll(g.Ref(parent), children)
	}
	for _, d := range doc.DocumentDescribes {
		if err := link(doc.SPDXID, d); err != nil {
			return nil, err
		}
	}
	for _, r := range doc.Relationships {
		var err error
		switch typ := r.RelationshipType; {
		case typ == "CONTAINS" || typ == "DEPENDS_ON" || typ == "DESCRIBES":
			err = link(r.SPDXElementID, r.RelatedSPDXElement)
		case typ == "CONTAINED_BY" || typ == "DESCRIBED_BY" || strings.HasSuffix(typ, "DEPENDENCY_OF"):
			err = link(r.RelatedSPDXElement, r.SPDXElementID)
		}
		if err != nil {
			return nil, err
		}
	}
	if g.Edges() == 0 {
		return nil, nil
	}
	return g, nil
}

// describedPackageIDs returns every SPDXID the document's own DESCRIBES
// relationships point at — every one, because SPDX lets a document describe
// any number of packages, and reading only the first left the second
// described package unexamined (QA 2026-11-02, finding #6). syft 0.84 points
// DESCRIBES at the document itself (SPDXElementID == RelatedSPDXElement ==
// doc.SPDXID), which never matches any entry in doc.Packages — so on that
// shape there is naturally nothing to examine, with no special case needed
// here.
// pseudoPackageShape reports whether a described entry that yielded no
// candidate is one of the document-root shapes generators write for the
// thing the SBOM is about rather than a package in it: no purl at all
// (syft's SPDXRef-DocumentRoot-*, Red Hat's cpe-only product package),
// every purl pkg:oci (Red Hat's container package), or every parsed purl
// without a version (a product named without a build). Those are excluded
// uncounted, like CycloneDX's operating-system component. A described entry
// of any other shape is a real package the document is about, and its
// skip is counted the way the undescribed twin's would be.
func pseudoPackageShape(p pkg, scratch cyclonedx.Stats) bool {
	var purls []string
	for _, ref := range p.ExternalRefs {
		if ref.ReferenceType == "purl" {
			purls = append(purls, ref.ReferenceLocator)
		}
	}
	if len(purls) == 0 {
		return true
	}
	allOCI := true
	for _, raw := range purls {
		parsed, err := pkgmeta.ParsePURL(raw)
		if err != nil || parsed.Type != "oci" {
			allOCI = false
			break
		}
	}
	if allOCI {
		return true
	}
	// catalogPackage counts a package under SkippedNoVersion only when a
	// purl parsed, no candidate came of any, and at least one lacked a
	// version: the product-without-a-build shape.
	return scratch.SkippedNoVersion == 1
}

func describedPackageIDs(doc document) map[string]bool {
	ids := make(map[string]bool)
	for _, id := range doc.DocumentDescribes {
		ids[id] = true
	}
	for _, r := range doc.Relationships {
		// SPDX 2.3 defines `B DESCRIBED_BY A` as `A DESCRIBES B` (the
		// relationship table, chapter 11): the same statement written from
		// the package's end. Read only one way, a document root stated as
		// DESCRIBED_BY was cataloged as a package, its no-purl skip counted,
		// and a complete scan went 1/2 and exit 2 under
		// --fail-on-incomplete=target (QA 2026-12-02, C11).
		switch {
		case r.RelationshipType == "DESCRIBES" && r.SPDXElementID == doc.SPDXID:
			ids[r.RelatedSPDXElement] = true
		case r.RelationshipType == "DESCRIBED_BY" && r.RelatedSPDXElement == doc.SPDXID:
			ids[r.SPDXElementID] = true
		}
	}
	return ids
}

// sourceRPMOf maps a package's SPDXID to the name of the source rpm it was
// built from, read from the document's relationships (2026-10-22 audit, A3;
// D143). Red Hat's own SBOMs write the D8 binary->source link this way and
// not as a purl qualifier: the source rpm is its own package, its purl
// carrying `arch=src`, and `SRC GENERATES BIN` joins them. SPDX defines
// `BIN GENERATED_FROM SRC` as the same relation, and both are read. Measured
// on Red Hat's rhel-9.6.z product SBOM (2026-10-23): 44,206 of 44,854 binary
// rpms reachable this way, 970 carrying an `upstream` qualifier.
//
// Only an edge whose source end is an rpm with `arch=src` counts. A source
// rpm also GENERATES the cargo, npm and Go packages it bundles, and a binary
// rpm GENERATES Go and NuGet modules; catalogPackage applies the result to
// rpm candidates alone, so none of those inherits an rpm name.
//
// And only an edge whose binary shares the source's release, or at least its
// RHEL dist tag, counts. A source rpm also GENERATES the test-data rpms
// vendored in its tree -- dnf, libdnf and rpm-ostree carry fixtures named
// glibc, kernel and httpd -- and giving those the bundler's name turned every
// dnf advisory into a finding on "glibc" (D143 review). A real subpackage is
// built in its source's build: the same release, or for one with its own
// versioning the same dist tag (nodejs builds npm 8.19.3-1.16.19.1.1.el9_2
// from 16.19.1-1.el9_2). Measured on rhel-9.6.z: 43,105 edges share the
// release, 28 more the dist tag, and the 1,073 sharing neither are fixtures.
//
// The source keeps its EVR, from its own purl (EVROf: the epoch only when
// the purl names one). The matcher compares a lookup under the source's name
// against the source's version (D41), and a subpackage's version is often
// not its source's: npm 1:8.19.3-1.16.19.1.1.el9_2 from nodejs
// 1:16.19.1-1.el9_2, mod_ssl 1:2.4.62-1.fc40 from httpd 2.4.62-1.fc40. With
// the name alone, npm 8 was compared with a nodejs 16 fix and a fixed npm
// was reported vulnerable, and mod_ssl's epoch hid an httpd fix (2026-10-27
// review). A source purl with no version gives none, so the binary's own
// version is compared, as before: it can pair (its release and that of a
// binary whose version carries none are both ""), and EVROf's empty-version
// guard is what keeps its epoch qualifier from becoming a bare "1:"
// (TestParse_ASourceWithNoVersionGivesNoEVR).
func sourceRPMOf(doc document) map[string]relSource {
	// evr has the epoch where the purl states one, 0 included.
	type rpmID struct{ name, evr, release, conflict string }
	srcs := make(map[string]rpmID)
	bins := make(map[string]string) // SPDXID -> release of its first binary rpm purl
	for _, p := range doc.Packages {
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType != "purl" {
				continue
			}
			parsed, err := pkgmeta.ParsePURL(ref.ReferenceLocator)
			if err != nil || parsed.Type != "rpm" || parsed.Name == "" {
				continue
			}
			if pkgmeta.IsSourceRPMArch(parsed.Qualifiers["arch"]) {
				evr, conflict := pkgmeta.SourceRPMEVR(parsed)
				srcs[p.SPDXID] = rpmID{parsed.Name, evr, rpmRelease(parsed.Version), conflict}
				break
			}
			if _, ok := bins[p.SPDXID]; !ok {
				bins[p.SPDXID] = rpmRelease(parsed.Version)
			}
		}
	}
	builtBy := func(src rpmID, binRelease string) bool {
		if binRelease == src.release {
			return true
		}
		tag := rhelDistTag(src.release)
		return tag != "" && tag == rhelDistTag(binRelease)
	}
	out := make(map[string]relSource)
	for _, r := range doc.Relationships {
		var src, bin string
		switch r.RelationshipType {
		case "GENERATES":
			src, bin = r.SPDXElementID, r.RelatedSPDXElement
		case "GENERATED_FROM":
			src, bin = r.RelatedSPDXElement, r.SPDXElementID
		default:
			continue
		}
		s, ok := srcs[src]
		if !ok {
			continue
		}
		rel, isBin := bins[bin]
		if !isBin || !builtBy(s, rel) {
			continue
		}
		// Every edge is read, not the first (QA 2026-12-02, C3): a binary two
		// different source rpms claim to generate was judged on whichever
		// edge the document listed first -- 12 openssl findings one way
		// round, none the other, both counted evaluated. Edges that agree
		// are one statement; edges that name two sources contradict each
		// other, and the binary is judged on neither.
		// An epoch one of them leaves out, or writes as 01, is no difference
		// (policy A).
		got := pkgmeta.SourcePackage{Name: s.name, Version: s.evr}
		prev, seen := out[bin]
		if s.conflict != "" {
			out[bin] = relSource{conflict: "the source package the SBOM's relationships name for this package contradicts itself: " + s.conflict}
			continue
		}
		agreed, same := got.Version, !seen
		if seen && prev.source.Name == got.Name {
			agreed, same = pkgmeta.AgreeEVR(prev.source.Version, got.Version)
		}
		switch {
		case prev.conflict != "":
		case same:
			got.Version = agreed
			out[bin] = relSource{source: got}
		default:
			a, b := describeSource(prev.source), describeSource(got)
			if b < a {
				a, b = b, a
			}
			prev.conflict = fmt.Sprintf("the SBOM's relationships name two source rpms, %s and %s, for this package; it is not judged on either", a, b)
			out[bin] = prev
		}
	}
	for bin, r := range out {
		// Compared, an epoch of 0 is written as the matcher's other versions
		// are, without it.
		if e, vr, ok := strings.Cut(r.source.Version, ":"); ok {
			r.epoch = e
			if strings.Trim(e, "0") == "" {
				r.source.Version = vr
			}
			out[bin] = r
		}
	}
	return out
}

// relSource is what a document's GENERATES/GENERATED_FROM edges state about
// one binary's source rpm: the source, or, when two edges disagree, why it
// has none.
type relSource struct {
	source pkgmeta.SourcePackage
	// epoch is the epoch stated, "0" too, which source.Version leaves out.
	epoch    string
	conflict string
}

func describeSource(s pkgmeta.SourcePackage) string {
	if s.Version == "" {
		return s.Name
	}
	return s.Name + " " + s.Version
}

// rpmRelease is the release of an rpm version string ("[epoch:]version-
// release"), or "" when there is none.
func rpmRelease(v string) string {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[i+1:]
	}
	return ""
}

// rhelDistTagPattern finds a release's RHEL dist tag: `el9`, `el9_2`,
// `el8_10`, as `.el9_2` appears inside `1.16.19.1.1.el9_2` or `18.el9_2.1`.
var rhelDistTagPattern = regexp.MustCompile(`\.(el[0-9]+(?:_[0-9]+)*)`)

func rhelDistTag(release string) string {
	if m := rhelDistTagPattern.FindStringSubmatch(release); m != nil {
		return m[1]
	}
	return ""
}

// catalogPackage turns one SPDX package entry into zero or more
// pkgmeta.Package values. "Zero or more" rather than "zero or one" because a
// single SPDX package can carry several purls — Red Hat's own SBOMs emit one
// per repository the package is published from — which resolve, dedupe, and
// land as one entry the overwhelming majority of the time, but the shape
// itself does not guarantee exactly one.
//
// rel is the source rpm sourceRPMOf found for this package, or the zero
// value; stateSource weighs it, and Trivy's sourceInfo sentence, beside what
// the purls say.
func catalogPackage(p pkg, rel relSource, target *pkgmeta.Target, stats *cyclonedx.Stats) {
	stats.Components++

	var purls []string
	for _, ref := range p.ExternalRefs {
		// referenceCategory is NEVER filtered on: real vendor documents from
		// the SAME tool have been observed writing both "PACKAGE-MANAGER"
		// and "PACKAGE_MANAGER" for referenceType "purl" (measured against
		// Red Hat's own SPDX examples). referenceType is the only field the
		// spec actually promises a fixed spelling for.
		if ref.ReferenceType == "purl" {
			purls = append(purls, ref.ReferenceLocator)
		}
	}
	if len(purls) == 0 {
		stats.SkippedNoPURL++
		return
	}

	type tuple struct{ ecosystem, name, version string }
	seen := make(map[tuple]int, len(purls))
	var candidates []pkgmeta.Package
	anyParsed := false
	anyNoVersion := false

	for _, raw := range purls {
		parsed, err := pkgmeta.ParsePURL(raw)
		if err != nil {
			continue
		}
		anyParsed = true

		candidate, status := resolvePURL(parsed, raw, p.Name)
		switch status {
		case statusOK:
			key := tuple{candidate.Ecosystem, candidate.Name, candidate.Version}
			if i, ok := seen[key]; ok {
				// The same installed package spelled twice: what either purl
				// states is evidence, whichever came first (A2).
				mergePURLEvidence(&candidates[i], candidate)
				continue
			}
			seen[key] = len(candidates)
			candidates = append(candidates, candidate)
		case statusNoVersion:
			anyNoVersion = true
		case statusSkip, statusUnsupported:
			// gpg-pubkey, arch=src (D84), or a purl type with no ecosystem
			// mapping. Counted below only if NOTHING about this package ever
			// produced a candidate.
		}
	}

	if !anyParsed {
		// Every purl this package carried was unparseable — the same bucket
		// CycloneDX's own badpurl case uses, since "purl present but
		// garbage" and "no purl at all" both mean nothing here could be
		// looked up.
		stats.SkippedNoPURL++
		return
	}
	// The other fields that state the source are weighed after the purls are
	// merged, so one purl's qualifier is the package's.
	for i := range candidates {
		stateSource(&candidates[i], rel, p.SourceInfo)
	}
	if len(candidates) > 0 {
		target.Packages = append(target.Packages, candidates...)
		stats.Cataloged += len(candidates)
		// One SPDX package whose purls name several packages is several
		// components: each is judged on its own. Counted as one, every extra
		// candidate cancelled a component that was NOT evaluated (the report
		// derives that number by subtraction), so --fail-on-incomplete passed
		// over unevaluated packages and the count could go negative (QA
		// 2026-11-20).
		stats.Components += len(candidates) - 1
		return
	}
	if anyNoVersion {
		stats.SkippedNoVersion++
		return
	}
	// Every purl was gpg-pubkey, arch=src, or an unsupported ecosystem type.
	// Routed into the same bucket CycloneDX routes gpg-pubkey into — the
	// least new machinery, and it is, like an unsupported purl type, a
	// package this cataloger deliberately never turns into an entry.
	stats.SkippedUnsupportedEcosystem++
}

// stateSource gives c the one source its purl's upstream qualifier, the
// document's GENERATES edge and Trivy's sourceInfo sentence state between
// them, or leaves it not evaluated where two of them differ (policy A,
// 2026-12-28; pkgmeta.MergeSources, which CycloneDX uses too). The qualifier
// had won and the others went unread. None of the measured producers states
// two that differ: of Red Hat's RHEL 9.6.z and 8.10.z documents' 1,246 rpms
// with a qualifier, none has an edge as well (2026-12-28).
//
// The edge is an rpm's (sourceRPMOf). A purl's own source keeps its SRPM
// file name, whose epoch rpmdb.ResolveSourceVersions places (D153, run on
// SBOM input by scancmd's decodeSBOM): from the edge where that states one,
// which SourceEpoch carries there, else from the document's other packages.
func stateSource(c *pkgmeta.Package, rel relSource, sourceInfo string) {
	if c.Unevaluable != "" {
		return
	}
	var stated []pkgmeta.SourceStatement
	if c.Source != nil {
		stated = append(stated, pkgmeta.SourceStatement{From: purlQualifier, Source: *c.Source, SRPM: c.Upstream})
	}
	if c.Type == "rpm" {
		if rel.conflict != "" {
			c.Unevaluable, c.Source, c.Upstream = rel.conflict, nil, ""
			return
		}
		stated = append(stated, pkgmeta.SourceStatement{From: "the SBOM's relationships", Source: rel.source})
		c.SourceEpoch = rel.epoch
	}
	stated = append(stated, trivySourceInfo(sourceInfo, c.Type))
	c.Source, c.Upstream, c.Unevaluable = pkgmeta.MergeSources(c.Type, c.Name, c.Version, stated)
}

// purlQualifier names the field in a reason.
const purlQualifier = "its purl's upstream qualifier"

// trivySourceSentence is what Trivy writes in an OS package's sourceInfo:
// the source's name and its [epoch:]version[-release], "built package from:
// glibc 2.36-9+deb12u4". Measured 2026-12-23 on Trivy 0.74.0 documents of
// eleven images: every deb, apk and rpm but gpg-pubkey has it, and no purl
// has an upstream qualifier. A language package's says "package found in: "
// and a path. Any other wording is not read: the field is free text, and
// syft writes where it found the package there.
var trivySourceSentence = regexp.MustCompile(`^built package from: (\S+) (\S+)$`)

// trivySourceInfo is the source package a Trivy SPDX document states for an
// OS package, with no name when it states none, on the terms of the CycloneDX
// reader's trivySource: a deb's version is its source's own, epoch included;
// an apk's is left out, the binary's being the source's; and an rpm's comes
// without the epoch, which is the binary's, and as the source rpm's file name
// too, for rpmdb.ResolveSourceVersions to place the source's (D153).
//
// Unread, a subpackage was looked up under its own name alone and counted
// evaluated: 40 findings for debian:12.4-slim's SPDX against 370 for its
// CycloneDX, 91 against 151 for CBL-Mariner core 2.0.
func trivySourceInfo(info, purlType string) pkgmeta.SourceStatement {
	s := pkgmeta.SourceStatement{From: "its sourceInfo"}
	m := trivySourceSentence.FindStringSubmatch(info)
	if m == nil {
		return s
	}
	name, version := m[1], m[2]
	switch purlType {
	case "deb":
		s.Source = pkgmeta.SourcePackage{Name: name, Version: version}
	case "apk":
		s.Source.Name = name
	case "rpm":
		if _, vr, ok := strings.Cut(version, ":"); ok {
			version = vr
		}
		s.Source = pkgmeta.SourcePackage{Name: name, Version: version}
		s.SRPM = pkgmeta.SourceRPMFile(name, version)
	}
	return s
}

// mergePURLEvidence folds a second purl of one SPDX package onto the
// candidate an earlier purl of it produced, when both resolve to the same
// installed package (ecosystem, name, version). Red Hat's documents carry
// one purl per repository and syft-style producers may add an enriched
// twin; only one of them need say `upstream=openssl`. Kept first-wins, a
// libssl3 whose bare purl came first lost its source and every openssl
// advisory with it -- 0 findings and exit 0 against 1 and exit 1 for the
// same package listed the other way round, both counted evaluated (QA
// 2026-12-01, A2). So a source, an SRPM name or a module stream either purl
// states is kept; a source named without a version takes the version the
// other states; and two purls stating different values of one of them
// contradict each other, and the package is judged on neither, with a
// reason that reads the same in either order.
//
// other is always a fresh resolvePURL result, whose only Unevaluable is its
// own purl's repeated qualifier; the relationship's source is applied after
// this.
func mergePURLEvidence(kept *pkgmeta.Package, other pkgmeta.Package) {
	// D198: a purl refused for its format is keyed to nothing, and so is a
	// purl of the same package that names no release, which makes them one
	// listing here. The refusal is what the package states: it is kept
	// whichever purl came first, or the cause and the =target exit turned
	// on the order the two were written in (branch review).
	// The purl shown with the refusal is the purl that was refused: with
	// the bare purl written first, the report named that one beside a
	// reason about the other (Codex review of 3d4d7321, 2026-12-15).
	if kept.OSConflict == "" && other.OSConflict != "" {
		kept.OSConflict = other.OSConflict
		kept.PURL = other.PURL
		kept.Type = other.Type
	}
	switch {
	case other.Source == nil:
	case kept.Source == nil:
		src := *other.Source
		kept.Source = &src
	case kept.Source.Name != other.Source.Name:
		markContradiction(kept, "source", kept.Source.Name, other.Source.Name)
	case kept.Source.Version == "":
		src := *kept.Source
		src.Version = other.Source.Version
		kept.Source = &src
	case other.Source.Version != "" && !pkgmeta.SameVersion(kept.Type, kept.Source.Version, other.Source.Version):
		markContradiction(kept, "source "+kept.Source.Name+" at", kept.Source.Version, other.Source.Version)
	}
	// Two different SRPM file names already differ in the source they name
	// (above), except a .src.rpm and a .nosrc.rpm of one build, which are
	// one source; so the file name is only filled in, never compared.
	if kept.Upstream == "" {
		kept.Upstream = other.Upstream
	}
	switch {
	case other.ModuleStream == "":
	case kept.ModuleStream == "":
		kept.ModuleStream = other.ModuleStream
	case kept.ModuleStream != other.ModuleStream:
		markContradiction(kept, "module stream", kept.ModuleStream, other.ModuleStream)
	}
	switch {
	case other.Arch == "":
	case kept.Arch == "":
		kept.Arch = other.Arch
	case !strings.EqualFold(kept.Arch, other.Arch):
		markContradiction(kept, "architecture", kept.Arch, other.Arch)
	}
	// A purl that contradicted itself (resolvePURL) is a contradiction of the
	// package whichever purl the document listed first.
	if kept.Unevaluable == "" {
		kept.Unevaluable = other.Unevaluable
	}
	kept.OtherEpochs = pkgmeta.UnionOf(kept.OtherEpochs, other.OtherEpochs)
}

// markContradiction records, once, that two purls of one package state two
// different values of one thing, sorted so the reason does not depend on
// which purl the document listed first. "Once" decides only which
// contradiction the reason names when there are several (the source's, read
// first); the verdict is the same either way, so dropping the guard is a
// reason-text change no verdict test can see.
func markContradiction(kept *pkgmeta.Package, what, a, b string) {
	if kept.Unevaluable != "" {
		return
	}
	if b < a {
		a, b = b, a
	}
	kept.Unevaluable = fmt.Sprintf("the SBOM's purls for %s %s state two %s values, %s and %s; it is not judged on either",
		kept.Name, kept.Version, what, a, b)
}

type purlStatus int

const (
	statusSkip purlStatus = iota
	statusUnsupported
	statusNoVersion
	statusOK
)

// resolvePURL maps one already-parsed purl to a candidate Package.
//
// Version comes from the purl alone, NEVER from the package's versionInfo
// field (D84): versionInfo lies three ways on real vendor data — RH
// container SBOMs omit the release entirely, RH product SBOMs write ""/
// "UNKNOWN", and syft's own versionInfo includes the epoch its OWN purl
// leaves out. componentVersion is passed "" to the shared core below for
// exactly that reason — SPDX has no trustworthy per-component fallback the
// way CycloneDX's component.Version field is.
//
// documentName is the SPDX package's own name, read only for the Go module a
// purl does not spell (pkgmeta.GoModuleName, the same call cyclonedx.go
// makes).
func resolvePURL(p pkgmeta.PURL, raw, documentName string) (pkgmeta.Package, purlStatus) {
	loc := []pkgmeta.Location{{Path: pkgmeta.SBOMLocation}}

	switch p.Type {
	case "apk", "rpm", "deb", "alpm":
		res := pkgmeta.ResolveDistroPURL(p, "", "", false)
		if res.Skip {
			return pkgmeta.Package{}, statusSkip
		}
		if strings.TrimSpace(res.Version) == "" {
			return pkgmeta.Package{}, statusNoVersion
		}
		unreadable := ""
		if res.UnreadableSource != "" {
			unreadable = pkgmeta.UnreadableSourceReason(res.UnreadableSource, purlQualifier, p.Name, res.Version)
		}
		return pkgmeta.Package{
			Name:         p.Name,
			Version:      res.Version,
			Type:         p.Type,
			Ecosystem:    res.Ecosystem,
			PURL:         raw,
			Source:       res.Source,
			Upstream:     res.Upstream,
			ModuleStream: res.ModuleStream,
			// The architecture the purl states, as CycloneDX keeps it: the
			// matcher's architecture gate reads it, and two purls of one
			// package that disagree on it are a contradiction
			// (mergePURLEvidence), not a first-listed-wins choice.
			Arch:        p.Qualifiers["arch"],
			Unevaluable: cmp.Or(p.ConflictReason(p.Name, res.Version), unreadable, res.EpochConflict, res.ModuleConflict),
			// D198: a distro qualifier or repository_id naming a release
			// its package format is not judged under.
			OSConflict:  res.FormatConflict,
			OtherEpochs: res.OtherEpochs,
			Locations:   loc,
		}, statusOK
	default:
		eco, ok := pkgmeta.EcosystemForPURLType(p.Type)
		if !ok {
			return pkgmeta.Package{}, statusUnsupported
		}
		if strings.TrimSpace(p.Version) == "" {
			return pkgmeta.Package{}, statusNoVersion
		}
		name := p.Name
		if p.Namespace != "" {
			// Mirrors cyclonedx.go's own join exactly (D1: OSV's Maven
			// advisories are keyed "group:artifact", never "group/artifact",
			// measured 12,457/12,457 live records) — kept as a small,
			// deliberate duplication rather than moved into the shared core,
			// which D84's fixed design scopes to the apk/rpm/deb branches
			// only.
			sep := "/"
			if p.Type == "maven" {
				sep = ":"
			}
			name = p.Namespace + sep + p.Name
		}
		if p.Type == "golang" {
			name = pkgmeta.GoModuleName(p, raw, documentName)
		}
		version := p.Version
		if p.Type == "gem" {
			// The same call cyclonedx.go makes (A6, D155).
			version = pkgmeta.InstalledGemVersion(version, p.Qualifiers["platform"])
		}
		// The same call cyclonedx.go makes (J5).
		version = pkgmeta.GoStdlibVersion(p, version)
		return pkgmeta.Package{
			Name: name, Version: version, Type: p.Type, Ecosystem: eco,
			PURL: raw, Locations: loc,
			Unevaluable: p.ConflictReason(name, version),
		}, statusOK
	}
}
