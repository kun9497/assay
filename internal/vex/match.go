package vex

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// justificationEnum is OpenVEX's five stated `not_affected` reasons (the
// spec's closed list). A justification outside it still suppresses — it IS
// a stated reason, D104's rules are explicit that assay does not second-guess
// an author's wording — but it is unusual enough to warn about, the same way
// an unknown status warns without necessarily meaning the document is wrong.
var justificationEnum = map[string]bool{
	"component_not_present":                             true,
	"vulnerable_code_not_present":                       true,
	"vulnerable_code_not_in_execute_path":               true,
	"vulnerable_code_cannot_be_controlled_by_adversary": true,
	"inline_mitigations_already_exist":                  true,
}

// Apply matches every live statement in d against findings, exactly the
// shape ignore.Config.Apply already established for .assay.yaml: findings
// that no statement exonerates pass through unchanged in kept, the rest move
// to suppressed with the reason the winning statement gives. warn (never nil
// at the call site) receives one message per statement this document could
// not honour — an unknown status, a reasonless not_affected, a product-less
// statement, an unparseable product purl — so the statement is skipped
// rather than silently treated as either "suppress everything" or "suppress
// nothing".
//
// Unlike ignore.Config.Apply there is no `now`: a VEX statement carries no
// expiry, only a timestamp used for precedence between statements about the
// SAME finding (see resolve below), which is a comparison between two
// statements, not against the clock.
//
// target is what was scanned (D121): a statement whose products include an
// image applies only when one of those images is the target, and target's
// Ubuntu codename is the second distro spelling an Ubuntu package answers
// to. stats counts what became of this document's statements, so a caller
// can say how many applied to nothing rather than let them vanish.
func (d *Document) Apply(findings []matcher.Finding, target Target, warn func(string)) (kept []matcher.Finding, suppressed []matcher.Suppressed, stats Stats) {
	kept, suppressed, all := ApplyAll([]*Document{d}, findings, target, warn)
	return kept, suppressed, all[0]
}

// ApplyAll is Apply over several documents as one set of statements, so
// "latest statement wins" holds across them. Applied one after another, a
// finding the first document suppressed was gone before the second was read,
// and a newer "affected" there never retracted an older "not_affected" (QA
// 2026-11-20). Statements of equal timestamp are decided by the last document
// given, as the last in one document is.
//
// stats holds one entry per document, in order. A suppression is counted for
// the document whose statement won it -- for a bundle waived CVE by CVE, the
// one that waived the last.
func ApplyAll(docs []*Document, findings []matcher.Finding, target Target, warn func(string)) (kept []matcher.Finding, suppressed []matcher.Suppressed, stats []Stats) {
	stats = make([]Stats, len(docs))
	var live []liveStatement
	var owner []int // owner[i] is the document statement i came from
	roles := revisionRoles(docs, warn)
	ix := newComponentIndex(target.Components)
	for n, d := range docs {
		if roles[n] == roleSuperseded {
			// QA 2026-12-03 L2: an older revision of a document given
			// beside its newer one is not read; its statements count as
			// matching nothing.
			stats[n] = Stats{Statements: len(d.Statements), Superseded: true}
			for range d.Statements {
				owner = append(owner, n)
			}
			continue
		}
		ls, st := d.liveStatements(target, ix, warn)
		stats[n] = st
		for _, s := range ls {
			s.index += len(owner)
			s.doc = n
			if roles[n] == roleConflicting {
				s.suppresses = false
			}
			live = append(live, s)
		}
		for range d.Statements {
			owner = append(owner, n)
		}
	}
	matched := make([]bool, len(owner))
	// K2: one warning per statement and package a product-scoped
	// subcomponent named but could not be held to its product, however many
	// findings or bundled CVEs that package carries.
	warnedMiss := map[string]bool{}
	missed := func(ls liveStatement, pkgPURL string, m scopeMiss) {
		key := fmt.Sprintf("%d %s %s %s", ls.index, pkgPURL, m.product, m.why)
		if warnedMiss[key] {
			return
		}
		warnedMiss[key] = true
		warn(m.message(statementLabel(ls.stmt), pkgPURL))
	}

	for _, f := range findings {
		// The finding's own names first: a statement about the errata id, or
		// about a record that IS one vulnerability, exonerates the finding.
		own := ownIdentifiers(f)
		parts := f.WaivableParts()
		// A finding with sibling records is said things about as a whole and
		// record by record, and a later statement that waives nothing, about
		// either, withdraws an older waiver of the other (retractedSince):
		// decided apart, a vendor's newer "affected" for one advisory left
		// the older waiver of the report covering it standing.
		siblings := siblingNames(f, parts)
		if st, ok := resolve(live, f, own, target, ix, matched, missed); ok &&
			!retractedSince(live, f, siblings, st.at, target, ix, matched, missed) {
			suppressed = append(suppressed, matcher.Suppressed{
				Finding: f,
				Reason:  st.reason,
				// D104: distinguishes a VEX exoneration from a D102 ignore-file
				// waiver in the report, so a reader (and a future second VEX-like
				// source) can tell suppressions apart by origin, not just by
				// reason text.
				Source: "vex",
			})
			stats[st.doc].Applied++
			continue
		}
		last, waived := 0, make(map[int]int)
		// D171. Then each CVE the finding bundles, by itself: a statement
		// about one CVE of an errata says nothing about the others, and
		// "latest statement wins" is a contest between statements about ONE
		// vulnerability -- resolved across the lot, not_affected for one CVE
		// and affected for its sibling beat each other by document order.
		for _, cve := range parts {
			if f.IsWaived(cve) {
				continue
			}
			if st, ok := resolve(live, f, f.BundledNames(cve), target, ix, matched, missed); ok {
				if slices.Contains(siblings, cve) && retractedSince(live, f, own, st.at, target, ix, matched, missed) {
					continue
				}
				f = f.WithWaived(matcher.Waived{CVE: cve, Reason: st.reason, Source: "vex"})
				stats[st.doc].Waived++
				waived[st.doc]++
				last = st.doc
			}
		}
		if f.FullyWaived() {
			stats[last].Applied++
			suppressed = append(suppressed, matcher.Suppressed{Finding: f, Reason: f.WaivedReason(), Source: "vex"})
			continue
		}
		for n, c := range waived {
			stats[n].WaivedKept += c
		}
		kept = append(kept, f)
	}
	for i, m := range matched {
		if !m {
			stats[owner[i]].Unmatched++
		}
	}
	// A statement that waived nothing because the notice it names is one a
	// finding only relates to: until 2026-12-24 it waived that finding, and
	// its author is owed the reason it stopped. Only a statement that would
	// have waived it: about the finding's package (wouldMatch is resolve's own
	// test, asked with the related notices as the finding's names) and with a
	// status that waives. One about another package, or one that says
	// "affected", never waived anything. And only for a finding still
	// reported: one another statement waived needs no explaining. There are
	// no such notices outside an Ubuntu scan.
	wouldMatch := make([]bool, len(owner))
	notices := map[string]bool{}
	for _, f := range kept {
		var related []string
		for _, id := range f.Identifiers {
			if f.RelatedNotice(id) {
				related = append(related, id)
				notices[strings.ToUpper(id)] = true
			}
		}
		if len(related) > 0 {
			resolve(live, f, related, target, ix, wouldMatch, func(liveStatement, string, scopeMiss) {})
		}
	}
	for _, ls := range live {
		if !wouldMatch[ls.index] || matched[ls.index] || !ls.suppresses {
			continue
		}
		v := ls.stmt.Vulnerability
		for _, id := range append([]string{v.Name, v.ID}, v.Aliases...) {
			if notices[strings.ToUpper(id)] {
				// The label already shows the statement's name or @id.
				which := ""
				if label := statementLabel(ls.stmt); !strings.Contains(label, id) {
					which = " (" + id + ")"
				}
				warn(fmt.Sprintf("vex statement %s names a distributor's notice%s, which a finding still reported only lists as related: "+
					"a notice is no name of such a finding, and the statement waives none; name the CVE", statementLabel(ls.stmt), which))
				break
			}
		}
	}
	return kept, suppressed, stats
}

// Stats is what became of one document's statements in one scan (D121).
// Unmatched counts every statement that matched no finding, for whatever
// reason — including the ones also counted in Skipped (refused with a
// warning) and OutOfScope (naming an image that is not the target) — so
// Statements - Unmatched is the number that matched something.
type Stats struct {
	Statements int
	Unmatched  int
	Skipped    int
	OutOfScope int
	// Superseded is true for a document a newer revision of it replaced
	// (QA 2026-12-03 L2).
	Superseded bool
	// Applied is how many findings this document suppressed.
	Applied int
	// Waived is how many bundled CVEs this document exonerated one at a
	// time (D171), on findings suppressed or still reported.
	Waived int
	// WaivedKept is the part of Waived on findings still reported.
	WaivedKept int
}

// ownIdentifiers is the finding's identifiers less the CVEs it only bundles
// and less the notices it only relates to (D172, matcher.RelatedNotice): a
// statement about a USN is about the packages that notice covers, and
// Canonical's record for one CVE relates to every USN that mentioned it.
func ownIdentifiers(f matcher.Finding) []string {
	// Copied only when something is left out, which is one finding in
	// thousands.
	var out []string
	cut := false
	for i, id := range f.Identifiers {
		if _, bundled := f.BundledCVE(id); bundled || f.RelatedNotice(id) {
			if !cut {
				out, cut = append(make([]string, 0, len(f.Identifiers)), f.Identifiers[:i]...), true
			}
			continue
		}
		if cut {
			out = append(out, id)
		}
	}
	if !cut {
		return f.Identifiers
	}
	return out
}

// liveProduct is a Product with its purl-or-exact matching precomputed once
// per document load rather than once per finding: an unparseable product
// purl is a fact about the DOCUMENT, independent of which finding is being
// checked against it, so warning about it here — once — is both correct and
// avoids one warning per finding for a scan with many findings and one bad
// statement.
type liveProduct struct {
	// retracts is set for a product of a statement that waives nothing
	// (reading.retracts), and for the products under it.
	retracts bool
	isPURL   bool
	purl     pkgmeta.PURL
	// goModule is the module path a pkg:golang product names, its subpath
	// joined on (pkgmeta.GoPURLPath). Read by goModuleMatches alone.
	goModule string
	exactID  string
	// isSource marks a package product that declares itself a SOURCE
	// package — arch=src on an rpm purl (Red Hat), arch=source on a deb purl
	// (Canonical) — which applies to every installed binary built from it
	// (D121). No binary carries either arch, so the marker cannot be
	// mistaken. An unmarked name is never read as a source, even where it
	// is one: "openssl" on Rocky is both the source and a binary, and
	// reading the statement the wide way would hide openssl-libs' finding
	// behind a statement about the command.
	isSource bool
	// image is set for a product naming an image rather than a package
	// (D121): it never matches a finding itself, it scopes its statement.
	image *imageRef
	// inImage is set for a PACKAGE product that names, in its @id, the image
	// it is in (imageBesidePackage). The product matches as the package it
	// is, and scopes its statement as an image product does, a subcomponent
	// as much as a statement's own product.
	inImage       *imageRef
	subcomponents []liveProduct
	// hashes are a package product's (QA 2026-12-03 L3): when set, the
	// product and its subcomponents match only a package whose own digests
	// agree. An image product's hashes name the image and are folded into
	// image (imageWithHashes); they are not kept here.
	hashes map[string]string
	// unread is set for a package product whose hashes cannot be held to any
	// build (hashProblems): in a waiver it matches nothing. hashesAgree refuses each of
	// those too, so a mutation clearing this waives nothing more (verified
	// 2026-12-28); it is here so that what was already said of the document
	// is not said again of each package.
	unread bool
	// nodes are the scanned SBOM's components this product names, resolved
	// once per Apply (QA 2026-12-03 K2): a non-image product's
	// subcomponents apply only to a package the SBOM places inside them.
	nodes []int
}

// reading is how one statement's products are read. What cannot be read of a
// restriction is never read in a waiver's favour, and which way that is
// depends on the statement (the review of 2026-12-28). In one that waives, the
// product then matches nothing. In one that waives nothing -- "affected",
// "under_investigation" -- the part that can be read decides: such a statement
// does one thing here, withdraw an older waiver, and dropping it for its
// damage brought that waiver back and a finding's exit 1 to 0.
type reading struct {
	retracts bool
	warn     func(string)
}

// outcome is what a warning says became of the product: waiver, in a
// statement that waives.
func (r reading) outcome(waiver string) string {
	if r.retracts {
		return "its statement waives nothing, so it still withdraws an older waiver wherever the rest of it applies"
	}
	return waiver
}

// buildLiveProduct resolves one Product into its matchable form. A product
// whose "@id" starts with "pkg:" is matched by purl semantics even with no
// identifiers.purl (the v0.0.1 shape, and any v0.2.0 document that names a
// purl directly as @id) — PURLAttr wins when both are present, since it is
// the field the spec defines specifically to carry a purl.
func buildLiveProduct(retracts bool, p Product, warn func(string)) (liveProduct, bool) {
	rd := reading{retracts: retracts, warn: warn}
	docPurlStr := p.PURLAttr
	if docPurlStr == "" && strings.HasPrefix(p.ID, "pkg:") {
		docPurlStr = p.ID
	}
	lp := liveProduct{retracts: retracts}
	if docPurlStr != "" {
		// Strict: a repeated qualifier key is not a purl (ECMA-427 §5.6.6),
		// and read first-value-wins it waived or kept the package by the
		// order the values were written in (QA 2026-12-02 E9).
		parsed, err := rd.productPURL(docPurlStr)
		if err != nil && !isImagePURLType(docPurlStr) {
			// Row 33: an unparseable DOC purl must not become a wildcard —
			// this product contributes no match, ever, rather than falling
			// back to exact-string comparison against a purl-shaped literal
			// nothing will ever equal.
			warn(fmt.Sprintf("vex product purl %q could not be parsed and will never match: %v", docPurlStr, err))
			if p.PURLAttr != "" {
				// The image its @id names was dropped with it, and a bare
				// product beside it was then about every image.
				if img, ok := imageBesidePackage(p.ID, rd); ok {
					return liveProduct{retracts: retracts, inImage: &img}, true
				}
			}
			return liveProduct{}, false
		}
		img, isImg := imageFromPURL(parsed)
		if err != nil {
			// D121: an image product that cannot be read still names an
			// image. Dropping it would unscope its statement, and the
			// bare top-level duplicates beside it (the Docker Hardened
			// Images shape) would then apply to every image. It scopes
			// the statement to an image no target matches instead — when
			// in doubt, skipped, never applied.
			warn(fmt.Sprintf("vex product purl %q names an image but could not be parsed; %s: %v",
				docPurlStr, rd.outcome("its statement applies to no target"), err))
			img, isImg = unreadImage, true
		}
		lp.isPURL = true
		lp.purl = parsed
		if parsed.Type == "golang" {
			lp.goModule = pkgmeta.GoPURLPath(parsed, docPurlStr)
		}
		if isImg {
			if p.PURLAttr != "" && p.ID != "" && p.ID != p.PURLAttr {
				img = imageAlsoNamedByID(img, p.ID, rd)
			}
			img = readableImage(imageWithHashes(img, p.Hashes, docPurlStr, rd), docPurlStr, rd)
			lp.image = &img
		} else if p.PURLAttr != "" && p.ID != "" && p.ID != p.PURLAttr {
			if img, ok := imageBesidePackage(p.ID, rd); ok {
				lp.inImage = &img
			}
		}
		lp.isSource = isSourcePURL(parsed)
	} else {
		lp.exactID = p.ID
		img, ok, err := imageFromID(p.ID, rd)
		if ok {
			if err != nil {
				warn(fmt.Sprintf("vex product %q looks like an image reference but could not be parsed; %s: %v",
					p.ID, rd.outcome("its statement applies to no target"), err))
				// Its hashes do not bring it back: they might name the build
				// the reference would have named, or another.
				img = unreadImage
			}
			if img == (imageRef{}) {
				// An image the reference names nothing of: one in a file or a
				// layout. It was in no target because it was the zero value,
				// and the hashes read next gave it a digest: the hash beside
				// "docker-archive:app.tar" may be the file's (the final
				// review, 2026-12-25). In no target, said so.
				img.never = true
			}
			img = readableImage(imageWithHashes(img, p.Hashes, p.ID, rd), p.ID, rd)
			lp.image = &img
		}
	}
	for _, sc := range p.Subcomponents {
		if built, ok := buildLiveProduct(retracts, sc, warn); ok {
			lp.subcomponents = append(lp.subcomponents, built)
		}
	}
	if lp.image == nil {
		lp.hashes = p.Hashes
		for _, why := range hashProblems(p.Hashes) {
			lp.unread = true
			warn(fmt.Sprintf("vex product %q %s; %s", productText(p), why, rd.outcome("the product matches nothing")))
		}
	}
	return lp, true
}

// productPURL parses a product's purl. "name@" is refused: a purl that
// states no version is about every version, deliberately (D104), and one that
// ends its name with "@" is missing the version it meant (the crosscheck of
// 2026-12-28).
//
// A statement that waives nothing keeps what such a purl does say (reading):
// the name without the version, and of a qualifier stated twice neither value.
func (r reading) productPURL(s string) (pkgmeta.PURL, error) {
	p, err := pkgmeta.ParsePURLStrict(s)
	if err == nil && p.EmptyVersion {
		err = errors.New(`its name ends with "@" and it states no version`)
	}
	if err == nil || !r.retracts {
		return p, err
	}
	p, unreadable := pkgmeta.ParsePURL(s)
	if unreadable != nil {
		return p, err
	}
	for _, k := range p.Conflicting {
		delete(p.Qualifiers, k)
	}
	r.warn(fmt.Sprintf("vex product purl %q could not be read whole; %s: %v", s, r.outcome(""), err))
	return p, nil
}

// productText names a product in a warning: its purl, or its @id.
func productText(p Product) string {
	if p.PURLAttr != "" {
		return p.PURLAttr
	}
	return p.ID
}

// imageWithHashes holds an image product to the build its hashes name
// (review of 2026-12-24). A product's hashes are of the product, and an
// image's sha-256 is its digest, so it is one more digest the target must
// hold (imageRef.hashDigest): the digests decide, and two that differ name
// no one image. Unread, "repo:one" with the sha-256 of another build waived
// whatever :one held, and an image named by its digest and its matching
// hash lent its subcomponents to nothing, because the hash was compared with
// the digests of packages, which have none.
//
// Every other hash it states must be of the same bytes (imageRef.
// contradicted). Hashes no build can be held to (hashProblems) name one the
// scan cannot tell a target by: the product then matches no target (D124's
// rule), with a warning for each, and nothing else it says brings it back.
func imageWithHashes(img imageRef, hashes map[string]string, label string, rd reading) imageRef {
	for _, why := range hashProblems(hashes) {
		rd.warn(fmt.Sprintf("vex product %q names an image and %s; %s", label, why,
			rd.outcome("its hashes cannot be held to one and the product matches no target")))
		img.never, img.unread = true, true
	}
	if d := "sha256:" + hashes["sha256"]; isSHA256(d) {
		img.hashDigest = d
	}
	for i, algo := range otherHashes {
		img.hashOther[i] = hashes[algo]
	}
	return img
}

// readableImage puts an image product in no target, and says so, where what
// it states can be no image's: a digest that is not a whole SHA-256, or a
// platform that is none -- v8 beside v9 is neither, and a statement that
// names one of the two is not known to be about either.
func readableImage(img imageRef, label string, rd reading) imageRef {
	why := img.platform.problem()
	for _, d := range []string{img.digest, img.alsoDigest} {
		if d != "" && !isSHA256(d) {
			why = fmt.Sprintf("states the digest %q, which is not sha256 and 64 hex digits", d)
			img.unread = true
		}
	}
	if why != "" && !img.never {
		rd.warn(fmt.Sprintf("vex product %q names an image and %s; %s", label, why, rd.outcome("its statement applies to no target")))
		img.never = true
	}
	return img
}

// imageBesidePackage reads the @id of a product whose identifiers.purl is a
// package, when that @id names the image the package is in (review of
// 2026-12-24). The purl alone was read, the statement named no image, and
// "@id": "<repo>@sha256:<build B>" beside "purl": "pkg:apk/alpine/libssl3"
// waived libssl3 on every image. D121 and D124 closed that for every other
// way of naming an image.
//
// Only an @id that cannot be anything but an image is read so: an image
// purl, a reference written with a transport, or a reference pinned by
// "@sha256:". An @id is free text, and a product label has the shape of a
// name with a tag (myproduct:release): read as an image, it would scope a
// statement about a package to an image nobody meant, and the statement
// would apply to nothing. A name with a tag is therefore left unread here,
// as it was.
func imageBesidePackage(id string, rd reading) (imageRef, bool) {
	if !unmistakablyAnImage(id) {
		return imageRef{}, false
	}
	img, isImg, err := imageFromID(id, rd)
	if !isImg {
		return imageRef{}, false
	}
	if err != nil {
		rd.warn(fmt.Sprintf("vex product %q names the image its package is in but could not be parsed; %s: %v",
			id, rd.outcome("its statement applies to no target"), err))
		return unreadImage, true
	}
	return readableImage(img, id, rd), true
}

// unmistakablyAnImage reports whether id is spelled in a way only an image
// is: a pkg:oci or pkg:docker purl, a containers transport, or a pin
// (imagePin; a deb version's epoch, "libssl3@1:3.1.4", is not one).
//
// Narrower than what an @id standing alone is read as (imageFromReference),
// because here the other reading is a statement about a package that
// applies: "sha1:" and any other word before the colon may be a
// commit or a file's hash, and the transport "oci:" is short enough to be a
// label ("OCI:product-line"). Each of those was read as an image by the
// first form of this rule and stopped a statement main applied (the
// branch's verification, 2026-12-25). "name@sha256:<hex>" is read as an
// image whatever its author meant: it is how an image is pinned, and a
// statement held to an image nobody has is reported and counted, where one
// applied to every image hides a finding.
//
// The pin is read however it is spelled, in a URL too: beside such an
// @id the package was once waived on every image, the one place where a pin
// that was written down restricted nothing (the crosscheck of 2026-12-28).
// Any other URL stays what an @id usually is, the address of a page.
func unmistakablyAnImage(id string) bool {
	id = strings.TrimSpace(id)
	lower := strings.ToLower(id)
	for _, tr := range referenceTransports {
		if strings.HasPrefix(lower, tr) {
			return true
		}
	}
	for _, tr := range fileTransports {
		if tr != "oci:" && strings.HasPrefix(lower, tr) {
			return true
		}
	}
	if isImagePURLType(id) {
		return true
	}
	_, ok := imagePin(id)
	return ok
}

// imageFromID reads an @id as an image, by purl or by reference. isImg is
// false for an @id that is no image at all; err says an image-shaped one
// could not be read.
func imageFromID(id string, rd reading) (img imageRef, isImg bool, err error) {
	id = strings.TrimSpace(id)
	// A purl's scheme and type are case-insensitive. ParsePURL lowers the type
	// itself and wants the scheme in lower case; read as anything else,
	// "PKG:oci/app?tag=1.0" was an image that named nothing, and the
	// repository-only purl beside it waived every tag (review 2026-12-23,
	// second round).
	if len(id) >= len("pkg:") && strings.EqualFold(id[:len("pkg:")], "pkg:") {
		parsed, perr := rd.productPURL("pkg:" + id[len("pkg:"):])
		if perr != nil {
			return imageRef{}, isImagePURLType(id), perr
		}
		img, isImg = imageFromPURL(parsed)
		return img, isImg, nil
	}
	return imageFromReference(id)
}

// resolveNodes finds, for this product and each nested product, the
// scanned SBOM's components it names (K2). Only a non-image product that
// groups subcomponents needs them; an image scopes its statement instead.
func (lp *liveProduct) resolveNodes(ix *componentIndex) {
	if lp.image == nil && len(lp.subcomponents) > 0 {
		lp.nodes = ix.productNodes(*lp)
	}
	for i := range lp.subcomponents {
		lp.subcomponents[i].resolveNodes(ix)
	}
}

// imageAlsoNamedByID folds a product's @id into the image its
// identifiers.purl names (combineImageRefs says why). An @id that is not an
// image at all -- a document IRI, a plain name -- adds nothing. One that is
// image-shaped and cannot be read scopes the product to no target, the D124
// rule: it might have been the digest that narrows the purl's tag, and when
// in doubt the statement is skipped, never applied.
func imageAlsoNamedByID(img imageRef, id string, rd reading) imageRef {
	other, isImg, err := imageFromID(id, rd)
	if !isImg {
		return img
	}
	if err != nil {
		rd.warn(fmt.Sprintf("vex product %q names its image beside identifiers.purl but could not be parsed; %s: %v",
			id, rd.outcome("its statement applies to no target"), err))
		img.never, img.unread = true, true
		return img
	}
	return combineImageRefs(img, other)
}

// matches reports whether this product (or, failing that, one of its
// subcomponents) identifies the finding's own package — s, the purl as
// written and its parsed form (parsed once per finding by resolve, not once
// per product). versionless reports whether the WINNING purl match was
// against a version-less document purl, for the reason string's own footnote
// (D104's rule: such a match must say so).
//
// s.raw == "" — no purl on the finding at all — is the "nothing to offer"
// case the rules doc calls out by name (row 23): go-vex short-circuits an
// empty subcomponent identifier to a match (suppressing the WHOLE product).
// The explicit `s.raw != ""` guard below is redundant on the current shape
// of this function — a purl-typed subcomponent already refuses via s.ok
// (ParsePURL("") errors, so s.ok is false), and an exact-string one already
// refuses via `exactID != ""` — but it is kept as the guard that makes the
// "never default to a match" rule true BY CONSTRUCTION rather than as an
// emergent property of two unrelated checks; a mutation deleting it
// (verified 2026-08-28) does not turn row 23 red, which is recorded here
// rather than left as an unexplained survivor.
//
// viaSource names the source package when the match was a marked source
// statement's (D121), so the reason can say the binary was exonerated
// through its source rather than by its own name.
//
// within names the product when the match was one of its subcomponents and
// the product is not an image: K2's rule (D124 revised) holds such a match
// to the scanned SBOM's own relationships -- the package must be reached
// through the product and through nothing else -- and the reason says which
// product it was held to.
func (lp liveProduct) matches(s subject) (matched, versionless bool, viaSource, within string) {
	if lp.unread && !lp.retracts {
		return false, false, "", ""
	}
	// Never an image product's: those name the image (imageWithHashes).
	if len(lp.hashes) > 0 {
		if ok, why := hashesAgree(lp.hashes, s.pkg.Digests); !ok && !(lp.retracts && hashesMayAgree(lp.hashes, s.pkg.Digests)) {
			if why != "" && s.misses != nil {
				// Said only where the product is about this package.
				bare, quiet := lp, s
				bare.hashes, quiet.misses = nil, nil
				if m, _, _, _ := bare.matches(quiet); m {
					*s.misses = append(*s.misses, scopeMiss{why: why})
				}
			}
			return false, false, "", ""
		}
	}
	switch {
	case lp.image != nil:
		// An image is not a package; it scoped the statement instead.
	case lp.isPURL && lp.isSource:
		if s.ok && !s.pkg.MixedDebVendors {
			if m, vl := sourcePatternMatches(lp.purl, s); m {
				return true, vl, lp.purl.Name, ""
			}
		}
	case lp.isPURL:
		if s.ok && !s.pkg.MixedDebVendors {
			if m, vl := purlPatternMatches(lp, &s); m {
				return true, vl, "", ""
			}
		}
	case lp.exactID != "" && lp.exactID == s.raw:
		return true, false, "", ""
	}
	if len(lp.subcomponents) > 0 && s.raw != "" {
		for _, sc := range lp.subcomponents {
			m, vl, via, in := sc.matches(s)
			if !m {
				continue
			}
			if lp.image == nil {
				// QA 2026-12-03 K2 (D124 revised). An image product scoped
				// the whole statement to the target already (D121); any
				// other product is a claim about the package INSIDE that
				// product, and holds only where the scanned SBOM shows it
				// there and nowhere else. Before, "lodash in vendor-console
				// is not affected" waived lodash in other-console too.
				ok, why := lp.within(s)
				if !ok {
					if s.misses != nil {
						*s.misses = append(*s.misses, scopeMiss{product: productLabel(lp), why: why})
					}
					continue
				}
				in = productLabel(lp)
			}
			return true, vl, via, in
		}
	}
	return false, false, "", ""
}

// subject is one finding's package as a product is matched against it: the
// purl as written, parsed once per finding (ok false when there is none or
// it does not parse), the package itself for a source statement's
// Source.Name, and the target's Ubuntu codename.
//
// components is the scanned SBOM's component graph (nil when there is
// none), and misses collects each product-scoped subcomponent that named the package
// but could not be held to its product (K2), for resolve's warning.
type subject struct {
	raw        string
	parsed     pkgmeta.PURL
	ok         bool
	pkg        pkgmeta.Package
	codename   string
	components *componentIndex
	misses     *[]scopeMiss
}

// pkgNodes is the package's listings in the component graph. Computed only
// when a product-scoped subcomponent has already named the package, which
// is rare enough not to cache.
func (s subject) pkgNodes() []int {
	return s.components.packageNodes(s)
}

// isSourcePURL reports whether a document purl marks itself a source
// package: arch=src on rpm, arch=source on deb (D121). apk has no such
// convention among the producers measured, so an apk product is always a
// binary one.
func isSourcePURL(p pkgmeta.PURL) bool {
	switch p.Type {
	case "rpm":
		return pkgmeta.IsSourceRPMArch(p.Qualifiers["arch"])
	case "deb":
		return p.Qualifiers["arch"] == "source"
	}
	return false
}

// sourcePatternMatches applies a marked source statement (D121) to an
// installed binary built from that source: the type and namespace as any
// purl match, the document's name against the package's Source.Name, its
// version against the source version, and its other qualifiers as the usual
// one-directional subset — arch excluded, since the marker is the one value
// no binary carries.
//
// The source version is Source.Version, falling back to the binary's own
// (D8's "empty means same as the binary"), except on rpm, where the SRPM's own
// version is read off its file name instead (rpmSourceVersions), the same way
// for an image's package and an SBOM's (see there for why not Source.Version). An rpm document writes the epoch as a
// qualifier, so it is joined to the version before comparing and left out of
// the subset check.
func sourcePatternMatches(doc pkgmeta.PURL, s subject) (matched, versionless bool) {
	pkg := s.parsed
	if doc.Type != pkg.Type || !namespaceEqual(doc.Type, doc.Namespace, pkg.Namespace) {
		return false, false
	}
	src := s.pkg.VEXSource()
	if src == nil || src.Name == "" || src.Name != doc.Name {
		return false, false
	}
	versionless = doc.Version == ""
	if !versionless {
		want, got := doc.Version, src.Version
		if got == "" {
			got = s.pkg.Version
		}
		if doc.Type == "rpm" {
			want, got = rpmSourceVersions(doc, s)
		}
		if got == "" || want != got {
			return false, false
		}
	}
	for k, v := range doc.Qualifiers {
		if k == "arch" || (doc.Type == "rpm" && k == "epoch") {
			continue
		}
		if !qualifierMatches(pkg, k, v, s.codename, &s.pkg) {
			return false, false
		}
	}
	return true, versionless
}

// rpmSourceVersions is the pair a marked rpm source statement compares: the
// document's version and the version of the SRPM the binary was built from,
// each with its epoch.
//
// The SRPM's version-release comes from its file name — Package.Upstream as
// the rpmdb cataloger records SOURCERPM (and, since QA 2026-11-02 #1, as the
// SBOM catalogers copy the purl's upstream qualifier), else the qualifier
// itself — and not from Source.Version, so an image's package and an SBOM's
// are compared the same way. The binary and
// source versions differ whenever a binary is versioned apart from its
// source: device-mapper-libs 1.02.181 is built from lvm2 2.03.14, and Red
// Hat's statement names lvm2@2.03.14-15.el8_10?arch=src.
//
// The file name carries no epoch, so the document's epoch is compared with
// the source's as the inventory established it (rpmSourceEpoch), a missing
// one on either side reading as 0 (syft writes epoch=0 where the rpmdb holds
// an explicit zero). Until QA 2026-12-02 B3 it was compared with the
// binary's, which errs toward suppression, not reporting, for a subpackage
// with an Epoch of its own. With no SOURCERPM the binary is its own source
// and its full EVR is compared, as before.
func rpmSourceVersions(doc pkgmeta.PURL, s subject) (want, got string) {
	docEpoch := rpmEpoch(doc.Qualifiers["epoch"])
	srpm := s.pkg.Upstream
	if srpm == "" {
		srpm = s.parsed.Qualifiers["upstream"]
	}
	if vr := pkgmeta.SourceRPMVersion(srpm); vr != "" {
		return docEpoch + ":" + doc.Version, rpmSourceEpoch(s, vr) + ":" + vr
	}
	want = doc.Version
	if docEpoch != "0" {
		want = docEpoch + ":" + want
	}
	got = s.pkg.Source.Version
	if got == "" {
		got = s.pkg.Version
	}
	return want, got
}

// rpmSourceEpoch is the epoch of the SRPM whose version-release is vr, as
// the inventory established it: rpmdb.ResolveSourceVersions (D153) writes
// the source's EVR into Source.Version for an image's rpmdb and an SBOM
// alike, taking the epoch from the installed main package built from the
// same SRPM before any weaker evidence. mod_ssl carries an Epoch of its own
// (1) that httpd, its source, does not (0): compared with the binary's
// epoch, a statement about httpd 1:2.4.62 -- a build that is not installed
// -- waived mod_ssl's finding and the statement about the installed 0:
// build did not (QA 2026-12-02 B3).
//
// Where no main package is installed the resolver's weaker rungs decide
// (the epoch shared by the SRPM's other subpackages, then the binary's own),
// which on 19 measured images agreed with the main package's 710 times of
// 710; a subpackage that alone carries an Epoch of its own is the case they
// cannot see. When Source.Version is not the SRPM's version-release -- the
// resolver did not run on this package -- the binary's epoch is all there
// is, as before.
func rpmSourceEpoch(s subject, vr string) string {
	if src := s.pkg.Source; src != nil {
		e, rest, ok := strings.Cut(src.Version, ":")
		if !ok {
			e, rest = "", src.Version
		}
		if rest == vr && !pkgmeta.EpochlessRPMFeed(s.pkg.Ecosystem) {
			return rpmEpoch(e)
		}
	}
	binEpoch := s.parsed.Qualifiers["epoch"]
	if e, _, ok := strings.Cut(s.pkg.Version, ":"); ok {
		binEpoch = e
	}
	return rpmEpoch(binEpoch)
}

// rpmEpoch spells an absent epoch as the zero it means.
func rpmEpoch(e string) string {
	if e == "" {
		return "0"
	}
	return e
}

// purlPatternMatches implements the doc-purl-as-pattern rule (D104): type,
// namespace and name compare exactly; a version-less doc purl matches every
// version (and reports so, via versionless, for the reason string); a
// versioned doc purl against a version-less package purl never matches
// (there is nothing to compare); every doc qualifier must be present with an
// equal value on the package purl, but the package purl may carry extra
// qualifiers the doc says nothing about (one-directional subset, not set
// equality). Subpath is not part of pkgmeta.PURL at all — ParsePURL discards
// it during parsing — so two purls differing only in #subpath compare equal
// here, which row 19 of the rules table asserts is the intended behavior,
// not an oversight. The one exception is a Go module the package purl does
// not spell (goModuleMatches).
//
// D121 relaxes two comparisons, each to a spelling the same package already
// has: the namespace compares case-insensitively for apk, deb and rpm
// (syft's own ELF-note cataloger writes pkg:deb/Debian/…), and qualifiers go
// through qualifierMatches, where an rpm epoch of 0 equals no epoch and an
// Ubuntu package's distro also answers to the release codename.
func purlPatternMatches(lp liveProduct, s *subject) (matched, versionless bool) {
	doc, pkg := lp.purl, s.parsed
	if doc.Type != pkg.Type {
		return false, false
	}
	named := namespaceEqual(doc.Type, doc.Namespace, pkg.Namespace) && nameEqual(doc.Type, doc.Name, pkg.Name)
	if doc.Type == "golang" {
		named = goModuleMatches(lp.goModule, named, s)
	}
	if !named {
		return false, false
	}
	versionless = doc.Version == ""
	if !versionless {
		if pkg.Version == "" || doc.Version != pkg.Version {
			return false, false
		}
	}
	for k, v := range doc.Qualifiers {
		if !qualifierMatches(pkg, k, v, s.codename, &s.pkg) {
			return false, false
		}
	}
	return true, versionless
}

// goModuleMatches decides whether a golang product names the module a finding
// is judged under. samePath is the comparison every other type gets, purl
// path with purl path, and it stands wherever the package's purl spells its
// module. An SBOM's may not (pkgmeta.GoModuleName, review 2026-12-23), and
// then the module is Package.Name:
//
//   - syft 1.3 to 1.20 writes containerd/v2 as containerd with the subpath
//     v2. The purl's path is another module's, so a statement about
//     containerd waived the finding on containerd/v2 and one about
//     containerd/v2 did not match. The product's own path decides, module,
//     with its subpath joined on: "containerd#v2" is that same spelling.
//   - Trivy lower-cases the path. The module's own spelling matches, and so
//     does the path as the document writes it, which names no other module.
//
// A package with no name (a Finding built without one; every scan names its
// packages) has nothing but its purl to go by.
func goModuleMatches(module string, samePath bool, s *subject) bool {
	path := pkgmeta.GoPURLPath(s.parsed, "")
	if s.pkg.Name == "" || s.pkg.Name == path {
		return samePath
	}
	return module == s.pkg.Name || (samePath && strings.EqualFold(path, s.pkg.Name))
}

// namespaceEqual compares purl namespaces: case-insensitively for the three
// distro types (D121), where the namespace is a vendor name some producers
// capitalise, and exactly for everything else, where it can be a
// case-sensitive Go module path or Maven group.
func namespaceEqual(typ, a, b string) bool {
	switch typ {
	case "apk", "deb", "rpm":
		return strings.EqualFold(a, b)
	}
	return a == b
}

// nameEqual compares purl names by the name rule of the purl type's own
// registry -- pkgmeta.NormalizeName, the one the store and the matcher key
// on: PEP 503 for pypi (the purl spec's pypi definition lower-cases the
// name and reads '_' as '-'), a case fold for nuget, composer and cargo, and
// exact everywhere else, npm, golang, maven and gem included, whose names
// are case-sensitive. syft 0.84.1 writes pkg:pypi/Jinja2 where a canonical
// producer writes jinja2, so an exact comparison let a newer "affected"
// statement in one spelling leave the older waiver in the other standing
// (QA 2026-12-02 C4).
func nameEqual(typ, a, b string) bool {
	if eco, ok := pkgmeta.EcosystemForPURLType(typ); ok {
		return pkgmeta.NormalizeName(eco, a) == pkgmeta.NormalizeName(eco, b)
	}
	return a == b
}

// qualifierMatches reports whether the package purl satisfies one document
// qualifier. Two equivalences, both D121's:
//   - rpm epoch: absent and "0" are the same epoch. syft writes epoch=0 when
//     the rpmdb holds an explicit zero; the rpmdb cataloger does not.
//   - Ubuntu distro: a deb purl in the ubuntu namespace also answers to
//     distro=<VERSION_CODENAME>, Canonical's own spelling (distro=jammy).
//
// For OS packages, the distro must agree with the evaluated database key
// and any finer product scope. A language ecosystem carries no OS release.
func qualifierMatches(pkg pkgmeta.PURL, k, v, codename string, installed *pkgmeta.Package) bool {
	got, present := pkg.Qualifiers[k]
	if k != "distro" {
		return (present && got == v) || (pkg.Type == "rpm" && k == "epoch" && v == "0" && got == "")
	}

	if _, language := pkgmeta.EcosystemForPURLType(pkg.Type); language {
		if !present || got != v {
			return false
		}
		scope := installed.DistroContext
		if scope.Mixed {
			return false
		}
		if scope.Qualifier == "" || scope.Qualifier == v {
			return true
		}
		key, known := pkgmeta.EcosystemForDistroQualifier(scope.Qualifier)
		return known && scope.Matches(v, got, key)
	}

	if pkg.Type == "deb" && strings.EqualFold(pkg.Namespace, "ubuntu") {
		// The statement's spelling is read as a codename whatever its case
		// or prefix (jammy, JAMMY, ubuntu-jammy), so one evidence rule
		// decides every spelling: main QA of ef0bc1a (2026-11-13) had the
		// bare lower-case one refused here and the other two slip past to
		// the release normalisation below, where they suppressed on a
		// document that carried no codename at all.
		if cn := pkgmeta.UbuntuCodename(v); cn != "" {
			// A codename must actually be supplied by this scan: in
			// os-release, in an SBOM's operating-system component, or in
			// the package's purl. A same-spelled purl alone cannot exempt a
			// package evaluated on another release.
			// os-release spells VERSION_CODENAME in lower case on every
			// Ubuntu release; the fold is a defence, not a case met.
			if cn != strings.ToLower(codename) && cn != pkgmeta.UbuntuCodename(got) {
				return false
			}
			if installed.Ecosystem == "" {
				return true
			}
			v = "ubuntu-" + ubuntuReleases[cn]
		} else if v == codename && codename != "" {
			// A newly named Ubuntu release read from the image itself -- or
			// a retired one the tracker table leaves out, which still names
			// its own release and must match the package's key (PR #328
			// review: kinetic, 22.10, had exempted a 22.04 install here). Defence in depth: since
			// UbuntuCodenameOf gives no evidence for a retired codename without
			// a version, no catalog reaches this with one that disagrees with the
			// key, so through Run it is equivalent; TestQualifierMatchesHoldsARetiredCodenameToItsRelease
			// holds it directly.
			if r := pkgmeta.UbuntuCodenameRelease(v); r != "" && installed.Ecosystem != "" {
				return installed.Ecosystem == "Ubuntu:"+r || strings.HasPrefix(installed.Ecosystem, "Ubuntu:"+r+":")
			}
			return installed.Ecosystem == "" || strings.HasPrefix(installed.Ecosystem, "Ubuntu:")
		}
	}
	if installed.Ecosystem == "" {
		return present && got == v
	}
	return installed.DistroContext.Matches(v, got, installed.Ecosystem)
}

var ubuntuReleases = pkgmeta.UbuntuReleases()

// vulnerabilityMatches tests a statement's vulnerability identity — its
// name, @id and every alias — against EVERY member of the finding's own
// Identifiers, case-insensitively. EqualFold rather than go-vex's
// case-sensitive comparison is a deliberate divergence (D104's rules doc):
// this project already treats identifiers case-insensitively everywhere else
// (internal/ignore's identifierMatches), and advisory IDs are not
// consistently cased across sources. Name-only would miss the common
// Chainguard shape where the name is a CGA id and the CVE lives only in
// aliases — this checks all three fields against all of Identifiers, not
// just name against the advisory's own ID.
func vulnerabilityMatches(v Vulnerability, identifiers []string) bool {
	names := make([]string, 0, 2+len(v.Aliases))
	if v.Name != "" {
		names = append(names, v.Name)
	}
	if v.ID != "" {
		names = append(names, v.ID)
	}
	names = append(names, v.Aliases...)
	for _, want := range names {
		if want == "" {
			continue
		}
		for _, id := range identifiers {
			if strings.EqualFold(want, id) {
				return true
			}
		}
	}
	return false
}

// liveStatement is one Statement that survived per-statement validation,
// with its products pre-resolved (buildLiveProduct) and its effective
// ordering timestamp resolved (statement timestamp, else document
// timestamp, else zero — resolveTimestamp's own doc comment).
type liveStatement struct {
	// index is the statement's position in Document.Statements, for Apply's
	// count of statements that matched nothing.
	index int
	// doc is which of ApplyAll's documents the statement came from.
	doc       int
	stmt      Statement
	products  []liveProduct
	timestamp time.Time
	// author and docID are copied off the owning Document (not carried by
	// Statement itself — OpenVEX has no per-statement author) so reasonFor
	// can build a self-contained reason string from a liveStatement alone.
	author string
	docID  string
	// suppresses is false for a valid, recognized "affected" or
	// "under_investigation" statement — it still enters the
	// latest-statement-wins precedence contest in resolve (rows 25-27), it
	// simply never wins by suppressing anything when it wins. Without this,
	// an "affected" statement dated AFTER a "fixed" one would be dropped
	// entirely here rather than beating it, and the finding would stay
	// wrongly suppressed by the stale "fixed" statement — the exact
	// staleness bug D104's rules call out grype for.
	suppresses bool
}

// liveStatements validates every statement in d once, warning about and
// dropping exactly the ones D104's rules refuse to honour, and resolves the
// rest into liveStatement. This runs once per Apply call, not once per
// finding — a document with 500 statements and 500 findings must produce a
// bounded number of warnings, not 250,000.
//
// ix is the scanned SBOM's component graph: each non-image product that
// groups subcomponents is resolved against it here, once (K2).
func (d *Document) liveStatements(target Target, ix *componentIndex, warn func(string)) ([]liveStatement, Stats) {
	live := make([]liveStatement, 0, len(d.Statements))
	stats := Stats{Statements: len(d.Statements)}
	for i, s := range d.Statements {
		label := statementLabel(s)

		if len(s.Products) == 0 {
			// Row 24. Unlike an encapsulating attestation's product
			// inheritance (which assay has no equivalent of — package-as-
			// product is the only path), a product-less statement here names
			// nothing to suppress and is refused rather than treated as
			// "applies to everything".
			warn(fmt.Sprintf("vex statement %s names no product and is skipped", label))
			stats.Skipped++
			continue
		}

		// A reason of only white space states nothing (QA 2026-12-02 E10:
		// an impact_statement of three spaces waived four findings an empty
		// one could not). Trimmed on the copy kept below, so the reason a
		// suppression prints is the one that was judged.
		s.Justification = strings.TrimSpace(s.Justification)
		s.ImpactStatement = strings.TrimSpace(s.ImpactStatement)

		var suppresses bool
		switch s.Status {
		case "not_affected":
			if s.Justification == "" && s.ImpactStatement == "" {
				// Row 2: assay's reasonless-waiver-refused discipline (D102)
				// applied per-statement — the rest of the document still
				// stands, only this statement is skipped.
				warn(fmt.Sprintf("vex statement %s is not_affected with neither justification nor impact_statement and is skipped", label))
				stats.Skipped++
				continue
			}
			if s.Justification != "" && !justificationEnum[s.Justification] {
				// Row 4: still suppresses — it IS a stated reason — but the
				// value is outside OpenVEX's own five-entry enum, worth
				// flagging as non-standard rather than silently accepted.
				warn(fmt.Sprintf("vex statement %s: justification %q is not one of OpenVEX's standard values", label, s.Justification))
			}
			suppresses = true
		case "fixed":
			// Row 5: no justification required — Chainguard's own feed is
			// fixed-only, and D104's rules are explicit this must not be
			// held to not_affected's reason requirement.
			suppresses = true
		case "affected", "under_investigation":
			// Rows 6/7: a real, recognized status, never a suppression on
			// its own — there is no annotate/augment path (D104's rules are
			// explicit: the finding is reported normally when THIS
			// statement wins). It still becomes live (suppresses stays
			// false) rather than being dropped here, precisely so it can
			// win the precedence contest below against an earlier
			// suppressing statement (rows 25-27's liveStatement.suppresses
			// doc comment).
		default:
			// Row 8: an unrecognized status string ("resolved", "NotAffected",
			// "not affected") must never silently equal not_affected — that
			// would suppress something the document never actually said was
			// safe.
			warn(fmt.Sprintf("vex statement %s has unrecognized status %q and is skipped", label, s.Status))
			stats.Skipped++
			continue
		}

		var (
			products []liveProduct
			scoped   bool // the statement names at least one image
			inScope  bool // and one of them is the target
		)
		for _, p := range s.Products {
			lp, ok := buildLiveProduct(!suppresses, p, warn)
			if !ok {
				continue
			}
			lp.resolveNodes(ix)
			if lp.image != nil {
				scoped = true
				if !lp.image.covers(target, lp.retracts) {
					if why := lp.image.contradicted(target); why != "" && !lp.image.never {
						warn(fmt.Sprintf("vex product %q names an image and %s; the product matches no target", productText(p), why))
					}
					// Another image's subcomponents are that image's: a
					// statement naming image A with busybox and image B with
					// libssl3 says nothing about libssl3 in A (QA 2026-12-02
					// B2). Only a matching image lends its subcomponents;
					// the bare top-level products below still apply once
					// any image of the statement is the target.
					continue
				}
				inScope = true
			}
			if lp.inImage != nil {
				// A package said to be in an image names that image as an
				// image product does: the statement is about it, and this
				// product applies there alone.
				scoped = true
				if !lp.inImage.covers(target, lp.retracts) {
					continue
				}
				inScope = true
			}
			// The same of a package named under a product: "@id" pinning
			// build B beside its purl is that package in B, wherever the
			// statement puts it.
			subs := lp.subcomponents[:0]
			for _, sc := range lp.subcomponents {
				if sc.inImage != nil {
					scoped = true
					if !sc.inImage.covers(target, lp.retracts) {
						continue
					}
					inScope = true
				}
				subs = append(subs, sc)
			}
			lp.subcomponents = subs
			products = append(products, lp)
		}
		// D121. A statement that names an image speaks for that image as a
		// whole — every product it lists, top-level or subcomponent, is
		// read as "in this image". Docker Hardened Images' documents list
		// each package under the image AND again as a bare, version-less
		// top-level product; applied without this, a DHI statement that its
		// own build mitigates libgssapi-krb5-2 suppresses that package on a
		// stock Debian image. Scoping only the subcomponents would not stop
		// it, because the bare duplicates name no image. Not warned per
		// statement — a DHI document holds thousands — but counted, and the
		// caller's summary line says how many.
		if scoped && !inScope {
			stats.OutOfScope++
			continue
		}
		// A statement whose every product purl was unparseable ends up with
		// zero live products here — it simply matches nothing, which is
		// already exactly right (row 33's "never a wildcard") without a
		// second check.

		ts, hasTS := s.Timestamp, s.HasTimestamp
		if !hasTS {
			if d.HasTimestamp {
				// Row 28: inherits the document's own timestamp for ordering.
				ts, hasTS = d.Timestamp, true
			} else {
				// Row 29: neither carries one. Zero time, which — by
				// resolve's ordering rule below — loses every timestamp
				// contest it enters rather than crashing or winning by
				// default.
				warn(fmt.Sprintf("vex statement %s has no timestamp of its own and the document carries none either; it loses any precedence contest with a dated statement", label))
			}
		}

		live = append(live, liveStatement{
			index: i, stmt: s, products: products, timestamp: ts,
			author: d.Author, docID: d.ID, suppresses: suppresses,
		})
	}
	return live, stats
}

// resolve finds the statement (if any) that exonerates f, applying
// latest-statement-wins precedence across every live statement that matches
// both f's vulnerability identity and its package purl (rows 25-27). Equal
// timestamps break toward the LAST statement in document order — see the
// loop's own comment for how scanning forward makes that fall out for free.
//
// grype instead keeps the FIRST/earliest matching statement it sees, which
// D104's rules call out by name as a bug, not a precedent: a real feed's
// later statement is the vendor's most current judgment, and losing to an
// earlier, superseded one would let it silently un-suppress nothing while
// reporting a finding a vendor has since said is not_affected — or the
// inverse, keep something suppressed a vendor has since retracted.
//
// matched[i] is set for every statement i whose vulnerability and product
// both match f, whether or not it wins — Apply's count of statements that
// matched nothing reads it.
//
// identifiers is the names the statements are matched against: the finding's
// own, or one CVE it bundles (D171).
//
// ix is the component graph product-scoped subcomponents are held to (K2),
// and missed receives each statement that named the package only through a
// product the graph could not place it in, when no product of that
// statement matched otherwise.
func resolve(live []liveStatement, f matcher.Finding, identifiers []string, target Target, ix *componentIndex, matched []bool,
	missed func(liveStatement, string, scopeMiss)) (result, bool) {
	best, bestVL, bestVia, bestIn, haveBest := latestStatement(live, f, identifiers, target, ix, matched, missed, false)
	// The winning statement may be a valid "affected"/"under_investigation"
	// one that out-dated an earlier suppressing statement (rows 25-27) — it
	// won the contest, but liveStatement.suppresses says it never exonerates
	// anything, so the finding is reported normally rather than through a
	// stale suppression.
	if !haveBest || !best.suppresses {
		return result{}, false
	}
	reason := reasonFor(best, bestVL, bestVia)
	if bestIn != "" {
		// K2: the evidence that held the statement to its product.
		reason += " (inside " + bestIn + " per this SBOM's component relationships)"
	}
	return result{reason: reason, doc: best.doc, at: best.timestamp}, true
}

// siblingNames is the parts of f that are sibling records, not bundled
// CVEs: a statement about one CVE of a bundle says nothing of the others
// (D171), while a sibling record and the report covering it speak of one
// thing.
func siblingNames(f matcher.Finding, parts []string) []string {
	var out []string
	for _, p := range parts {
		if !slices.Contains(f.Bundled, p) {
			out = append(out, p)
		}
	}
	return out
}

// retractedSince reports whether a statement that waives nothing, about one
// of identifiers and applying to f's package, is dated at or after at. At
// the same instant the retraction holds: an equal date between two contests
// has no document order to settle it, and keeping the finding widens
// nothing.
func retractedSince(live []liveStatement, f matcher.Finding, identifiers []string, at time.Time, target Target, ix *componentIndex, matched []bool,
	missed func(liveStatement, string, scopeMiss)) bool {
	if len(identifiers) == 0 {
		return false
	}
	st, _, _, _, ok := latestStatement(live, f, identifiers, target, ix, matched, missed, true)
	return ok && !st.timestamp.Before(at)
}

// latestStatement is the statement that wins "latest statement wins" among
// those naming one of identifiers and applying to f's package; with
// retractionsOnly, among those of them that waive nothing.
func latestStatement(live []liveStatement, f matcher.Finding, identifiers []string, target Target, ix *componentIndex, matched []bool,
	missed func(liveStatement, string, scopeMiss), retractionsOnly bool) (liveStatement, bool, string, string, bool) {
	pkgPURL := f.Package.PURL
	// Strict on this side too: a package purl repeating a qualifier key
	// answers to neither of its values rather than to whichever came first.
	pkgParsed, pkgErr := pkgmeta.ParsePURLStrict(pkgPURL)
	s := subject{
		raw: pkgPURL, parsed: pkgParsed, ok: pkgPURL != "" && pkgErr == nil,
		pkg: f.Package, codename: target.UbuntuCodename, components: ix,
	}
	if target.UbuntuCodenameKey != "" && f.Package.Ecosystem != "" && f.Package.Ecosystem != target.UbuntuCodenameKey {
		s.codename = ""
	}
	if s.ok && s.parsed.Version == "" {
		s.parsed.Version = inventoryPURLVersion(f.Package, pkgParsed)
	}

	var (
		best     liveStatement
		bestVL   bool
		bestVia  string
		bestIn   string
		haveBest bool
	)
	for _, ls := range live {
		if !vulnerabilityMatches(ls.stmt.Vulnerability, identifiers) || (retractionsOnly && ls.suppresses) {
			continue
		}
		var (
			hit         bool
			versionless bool
			via, in     string
			misses      []scopeMiss
		)
		s.misses = &misses
		for _, p := range ls.products {
			if m, vl, v, w := p.matches(s); m {
				hit, versionless, via, in = true, vl, v, w
				break
			}
		}
		if !hit {
			for _, m := range misses {
				missed(ls, s.raw, m)
			}
			continue
		}
		matched[ls.index] = true
		// live is built and walked in document order (liveStatements never
		// reorders), so "not before" rather than strictly "after" is what
		// makes an equal-timestamp statement overwrite the earlier one —
		// last in document order wins the tie (row 27) as a direct
		// consequence of scanning forward, with no separate Order
		// comparison needed.
		if !haveBest || !ls.timestamp.Before(best.timestamp) {
			best, bestVL, bestVia, bestIn, haveBest = ls, versionless, via, in, true
		}
	}
	return best, bestVL, bestVia, bestIn, haveBest
}

// inventoryPURLVersion is the version a version-less package purl stands
// for: the one the inventory evaluated the package at. A CycloneDX component
// may carry its version in component.version alone (pkg:pypi/requests beside
// "version": "2.20.0"), and the cataloger judges it at that version, so a
// statement about that version is about this package -- QA 2026-12-02 C5 had
// a newer versioned "affected" retract nothing there, while the same
// component with the version repeated in its purl was reinstated.
//
// It is spelled as the purl would spell it: rpm keeps its epoch in a
// qualifier, so the epoch the cataloger folded into the version is taken
// back out, and only when it is the qualifier's own -- an epoch in the
// version that the purl's qualifier contradicts is conflicting evidence,
// and the purl then stays version-less (no versioned statement applies). ""
// when the inventory has no version either.
func inventoryPURLVersion(pkg pkgmeta.Package, purl pkgmeta.PURL) string {
	v := pkg.Version
	if purl.Type != "rpm" {
		return v
	}
	epoch, rest, ok := strings.Cut(v, ":")
	if !ok {
		epoch, rest = "", v
	}
	if rpmEpoch(epoch) != rpmEpoch(purl.Qualifiers["epoch"]) {
		return ""
	}
	return rest
}

// result carries what resolve found, kept separate from liveStatement itself
// so reasonFor's formatting concern stays out of the matching loop above.
type result struct {
	reason string
	doc    int
	// at is the winning statement's date, for retractedSince.
	at time.Time
}

// statementLabel names a statement for a warning message: its vulnerability
// identity if it has one, else its position, so a reader can find the
// offending statement in the document without assay re-emitting the whole
// JSON block.
func statementLabel(s Statement) string {
	switch {
	case s.Vulnerability.Name != "":
		return fmt.Sprintf("%d (%s)", s.Order, s.Vulnerability.Name)
	case s.Vulnerability.ID != "":
		return fmt.Sprintf("%d (%s)", s.Order, s.Vulnerability.ID)
	default:
		return fmt.Sprintf("%d", s.Order)
	}
}
