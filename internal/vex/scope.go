package vex

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"

	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/source"
)

// Target is what the scan scanned, as far as a statement's scope can see it
// (D121). The zero value is "not an image": every image-scoped statement is
// then skipped, which is the rule for an SBOM, a directory or a binary scan.
type Target struct {
	// Image is true for an image scan, whatever the loader.
	Image bool
	// Repository is the typed registry reference's repository as
	// go-containerregistry normalises it ("index.docker.io/library/alpine"),
	// or "" when the image was not named by a registry reference — a
	// docker-archive: tarball or an oci-dir: layout, whose name is whatever
	// the file is called. Such an image can be matched by digest only.
	Repository string
	// Tag is the typed reference's tag, the implied "latest" included, since
	// that is the tag that was pulled. "" when the reference named a digest.
	Tag string
	// Digests are the manifest digest scanned and, when one was resolved,
	// the index it was listed in (D119's ImageRecord). Either identifies the
	// image; a digest the reference was typed with is always one of them.
	Digests []string
	// ContentHashes is, for each of Digests whose bytes the scan read, their
	// hashes under every algorithm it computes, keyed by the digest: what a
	// product's other hashes are held to.
	ContentHashes map[string]map[string]string
	// Platform is the platform of the manifest that was scanned, as D119's
	// ImageRecord spells it ("linux/arm64", "linux/arm/v6"), "" when the
	// image declared none. An index digest names every platform it lists,
	// so a product's arch, os or platform qualifier is held to this rather
	// than read as implied by the digest (QA 2026-12-02 B1).
	Platform string
	// UbuntuCodename is os-release VERSION_CODENAME on an Ubuntu target --
	// read from the image, or from an SBOM's operating-system component
	// (syft:distro:versionCodename) -- "" otherwise. Canonical's OpenVEX
	// writes distro=<codename> (distro=jammy) where syft writes
	// distro=ubuntu-22.04, so an Ubuntu package answers to both spellings.
	UbuntuCodename string
	// UbuntuCodenameKey is the ecosystem key of the release UbuntuCodename
	// was read from, "" when it names none. The codename is evidence for
	// the packages keyed to that release (or unkeyed) only: an SBOM keys
	// each branch by its own OS, so a package under a 22.04 branch of a
	// document whose own OS is another release must not answer to that
	// release's codename (PR #323 review: a statement spelling a codename
	// the table does not know exempted a package keyed Ubuntu:22.04:LTS,
	// while the numeric spelling of the same release was refused).
	UbuntuCodenameKey string
	// Components is the scanned SBOM's containment and dependency graph,
	// nil for every other target and for an SBOM that states none. A
	// statement that groups subcomponents under a product that is not an
	// image applies to a package only where this graph places the package
	// inside that product and nowhere else (QA 2026-12-03 K2, D124 revised).
	Components *pkgmeta.ComponentGraph
}

// imageRef is one image product of a statement, reduced to what can be
// compared against a Target. Exactly one of the three shapes applies:
//
//   - digest set: matches a target holding that manifest or index digest,
//     whatever either name says — a digest is the image's content, and a
//     repository name is only where it was found.
//   - tag set (with repository): matches a registry target of that
//     repository typed with that tag.
//   - repository only: matches a registry target of that repository at any
//     tag or digest — the version-less reading every package product
//     already gets (D104).
//
// A product that names an image but none of those — a pkg:oci purl with no
// digest and no repository_url — is still an image product, so it still
// scopes its statement, and it matches no target. When in doubt the
// statement is skipped, never applied.
type imageRef struct {
	repository string
	tag        string
	digest     string
	// alsoDigest is a second digest the same product named through its other
	// identifier (combineImageRefs): the target must hold both.
	alsoDigest string
	// hashDigest is the sha-256 the product's hashes state (imageWithHashes).
	// It has a field of its own because a product can name three digests, one
	// in each identifier and one in its hashes, and the target must hold every
	// one of them: kept in alsoDigest, the hash was replaced by the @id's
	// digest, and a statement whose hash named another build waived this one
	// (the branch's verification, 2026-12-25).
	hashDigest string
	// hashOther is the product's other hashes, by the order of otherHashes,
	// "" for one it does not state. They are of the bytes hashDigest names.
	hashOther [len(otherHashes)]string
	// alsoTag is the same for two different tags where neither identifier
	// carries a digest. A target is typed with one tag, so none holds both.
	alsoTag string
	// platform is what the product's arch, os and platform qualifiers say
	// about the image's platform; the zero value says nothing.
	platform platformScope
	// never is set for a product that names its image in a way the scan
	// cannot hold a target to: an identifier that is image-shaped and does
	// not parse, or hashes with no sha-256. It matches no target, whatever
	// else the product says (D124: when in doubt, skipped, never applied).
	// A field, because "names nothing" was once the zero value, and the next
	// identifier folded in gave the product a digest again.
	never bool
	// unread is set beside never where what is lost is which image was meant:
	// an identifier or a hash that cannot be read. couldBe alone asks.
	unread bool
}

// unreadImage is an image whose identifier could not be read.
var unreadImage = imageRef{never: true, unread: true}

// otherHashes are the algorithms a scan computes beside SHA-256.
var otherHashes = [...]string{"md5", "sha1", "sha3256", "sha3384", "sha3512", "sha384", "sha512"}

// covers is matches for a statement that waives, and for one that withdraws a
// waiver also the images it may have meant (reading).
func (r imageRef) covers(t Target, retracts bool) bool {
	return r.matches(t) || retracts && r.couldBe(t)
}

// couldBe reports whether what can be read of r leaves the target open: a
// digest that is whole, else the name, unless what was lost is what would
// have decided. Two that contradict each other each leave open what they name.
func (r imageRef) couldBe(t Target) bool {
	if !t.Image || !r.platform.couldBe(t.Platform) {
		return false
	}
	named := false
	for _, d := range []string{r.digest, r.alsoDigest, r.hashDigest} {
		if isSHA256(d) {
			if holdsDigest(t, d) {
				return true
			}
			named = true
		}
	}
	if named || r.unread {
		return !named
	}
	return r.repository != "" && r.repository == t.Repository &&
		(r.tag == "" || r.tag == t.Tag || r.alsoTag != "" && r.alsoTag == t.Tag)
}

func (r imageRef) matches(t Target) bool {
	if !t.Image || r.never {
		return false
	}
	if !r.platform.matches(t.Platform) {
		return false
	}
	if r.digest != "" || r.hashDigest != "" {
		// A digest is the image's content: every one the product named must
		// be the target's, and a name beside them adds nothing.
		for _, d := range []string{r.digest, r.alsoDigest, r.hashDigest} {
			if d != "" && !holdsDigest(t, d) {
				return false
			}
		}
		return r.contradicted(t) == ""
	}
	if r.repository == "" || t.Repository == "" || r.repository != t.Repository {
		return false
	}
	if r.tag != "" {
		return r.tag == t.Tag && (r.alsoTag == "" || r.alsoTag == t.Tag)
	}
	return true
}

// contradicted says why the target, whose digest is the SHA-256 the product's
// hashes state, is not the image those hashes name: another of them is not
// of the same bytes, or the scan did not have the bytes to tell. "" when they
// agree, or the SHA-256 is another image's. The manifest and the index it was
// listed in are both the image's, and each has hashes of its own: one file's
// SHA-256 beside the other's SHA-512 names neither.
func (r imageRef) contradicted(t Target) string {
	if !t.Image || r.hashDigest == "" || !holdsDigest(t, r.hashDigest) {
		return ""
	}
	want := map[string]string{"sha256": strings.TrimPrefix(r.hashDigest, "sha256:")}
	for i, algo := range otherHashes {
		if r.hashOther[i] != "" {
			want[algo] = r.hashOther[i]
		}
	}
	if len(want) == 1 {
		return ""
	}
	have := t.ContentHashes[r.hashDigest]
	if have == nil {
		return "the scan did not keep the bytes its sha256 names, so its other hashes cannot be checked"
	}
	_, why := hashesAgree(want, have)
	return why
}

func holdsDigest(t Target, want string) bool {
	for _, d := range t.Digests {
		if d != "" && strings.EqualFold(d, want) {
			return true
		}
	}
	return false
}

// platformScope is a product's statement about the platform of its image:
// the os, architecture and variant its qualifiers named, each "" when not
// named. contradictory is set when two of them name different systems or
// architectures (arch=arm64 beside platform=linux/amd64, or two identifiers
// of one product), malformed when a platform is not os/arch[/variant]; then
// no target matches.
//
// variants holds every variant that was stated, one to a line, as it was
// written. What one means depends on the architecture, which another
// qualifier or the product's other identifier may name, and whether one was
// stated matters whatever it means: v8 is the variant an arm64 image has when
// it writes none, and read as none it no longer kept the statement from the
// v9 image of the same index (the crosscheck of 2026-12-28).
type platformScope struct {
	os, arch, variants       string
	contradictory, malformed bool
}

func (p platformScope) named() bool {
	return p != platformScope{}
}

// problem says why no image can be on the platform stated, "" when one can.
func (p platformScope) problem() string {
	switch {
	case p.malformed:
		return "states a platform that is not os/arch[/variant]"
	case p.contradictory:
		return "states platforms that contradict each other"
	case p.variants != "" && p.arch != "":
		seen := map[string]bool{}
		for _, v := range strings.Split(p.variants, "\n") {
			seen[canonVariant(p.arch, v)] = true
		}
		if len(seen) > 1 {
			return "states variants of " + p.arch + " that contradict each other"
		}
	}
	return ""
}

// matches holds the target's scanned platform to what the product named.
// A product that names a platform against a target whose platform is unknown
// does not match: the scan cannot confirm the statement is about it, and an
// unconfirmed scope is never widened (QA 2026-12-02 B1).
func (p platformScope) matches(scanned string) bool {
	if !p.named() {
		return true
	}
	if p.problem() != "" || scanned == "" {
		return false
	}
	got := parsePlatformScope(scanned)
	if p.os != "" && p.os != got.os || p.arch != "" && p.arch != got.arch {
		return false
	}
	if p.variants == "" {
		return true
	}
	// Every variant stated must be the scanned image's, so two that differ
	// match nothing with no rule of their own, whether or not the
	// architecture they are of was named.
	for _, v := range strings.Split(p.variants, "\n") {
		if canonVariant(got.arch, v) != canonVariant(got.arch, got.variants) {
			return false
		}
	}
	return true
}

// couldBe is matches without what cannot be read: of two systems or
// architectures neither, and of several variants any.
func (p platformScope) couldBe(scanned string) bool {
	if !p.named() {
		return true
	}
	if scanned == "" {
		return false
	}
	got := parsePlatformScope(scanned)
	if !p.contradictory && (p.os != "" && p.os != got.os || p.arch != "" && p.arch != got.arch) {
		return false
	}
	if p.variants == "" {
		return true
	}
	for _, v := range strings.Split(p.variants, "\n") {
		if canonVariant(got.arch, v) == canonVariant(got.arch, got.variants) {
			return true
		}
	}
	return false
}

// canonVariant spells a variant of arch the way the scan records one, by the
// scan's own reading of --platform (source.ParsePlatform, D119), so that the
// two cannot drift: arm's "7" is "v7", and the variant an architecture has
// when none is written (arm64's v8, amd64's v1) is none. Compared as written,
// "arch=arm&variant=7" was no arm/v7 image, and "variant=v8" beside an @id
// that named arm64 was no arm64 image (the branch's verification,
// 2026-12-25). A variant that reading refuses is returned as written, and
// then equals nothing recorded.
func canonVariant(arch, variant string) string {
	p, err := source.ParsePlatform("linux/" + arch + "/" + variant)
	if err != nil {
		return variant
	}
	return p.Variant
}

// with folds a second statement about the same image into p: a system and an
// architecture both name must agree, and the variants of both are kept.
func (p platformScope) with(q platformScope) platformScope {
	merge := func(a, b string) string {
		if a == "" {
			return b
		}
		if b != "" && a != b {
			p.contradictory = true
		}
		return a
	}
	p.os = merge(p.os, q.os)
	p.arch = merge(p.arch, q.arch)
	if p.variants != "" && q.variants != "" {
		p.variants += "\n"
	}
	p.variants += q.variants
	p.contradictory = p.contradictory || q.contradictory
	p.malformed = p.malformed || q.malformed
	return p
}

// platformFromQualifiers reads an image purl's arch, os, variant and platform
// qualifiers. platform is "os/arch[/variant]", the way docker and the OCI
// index spell it; arch is the purl-spec qualifier, which producers write in
// either the OCI spelling (amd64, arm64) or the kernel's (x86_64, aarch64).
//
// variant is no purl-spec qualifier and is written all the same, beside arch,
// by producers that follow the OCI platform's three fields. Unread, it left
// "pkg:oci/app@<index digest>?arch=arm&variant=v7" naming every arm image of
// the index, and the statement waived the arm/v6 one (review of 2026-12-24).
func platformFromQualifiers(q map[string]string) platformScope {
	var p platformScope
	if v := q["platform"]; v != "" {
		p = p.with(parsePlatformScope(v))
	}
	if v := q["os"]; v != "" {
		p = p.with(platformScope{os: strings.ToLower(v)})
	}
	if v := q["arch"]; v != "" {
		arch, variant := normalizeArch(v)
		p = p.with(platformScope{arch: arch, variants: variant})
	}
	if v := q["variant"]; v != "" {
		p = p.with(platformScope{variants: strings.ToLower(v)})
	}
	return p
}

// parsePlatformScope reads os/arch[/variant], or a system alone ("linux").
// Anything past a variant, and a part left empty, is no platform: read
// without it, "linux/arm64/" and "linux/arm64/v9/x" were every arm64 image
// and every v9 one.
func parsePlatformScope(s string) platformScope {
	parts := strings.Split(strings.ToLower(s), "/")
	var p platformScope
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
		p.malformed = p.malformed || parts[i] == ""
	}
	p.malformed = p.malformed || len(parts) > 3
	p.os = parts[0]
	if len(parts) > 1 {
		p.arch, p.variants = normalizeArch(parts[1])
	}
	if len(parts) > 2 {
		p = p.with(platformScope{variants: parts[2]})
	}
	return p
}

// normalizeArch maps an architecture's other spellings onto the OCI one the
// scan records, the subset of containerd's normalisation a qualifier meets.
// A spelling that implies a variant (armhf is arm/v7) returns it.
func normalizeArch(a string) (arch, variant string) {
	switch a = strings.ToLower(a); a {
	case "x86_64", "x86-64", "x64":
		return "amd64", ""
	case "aarch64":
		return "arm64", ""
	case "i386", "i686", "x86":
		return "386", ""
	case "armhf", "armv7l", "armv7":
		return "arm", "v7"
	case "armel", "armv6l", "armv6":
		return "arm", "v6"
	}
	return a, ""
}

// combineImageRefs reads one product that names its image twice, by its
// @id and by identifiers.purl (QA 2026-12-03 I1). OpenVEX allows both, and
// before this only identifiers.purl was read: "@id" holding image A's digest
// beside a purl holding the tag A had been pushed under scoped the statement
// to the tag, and the next image pushed to that tag inherited A's waiver.
// A digest is the image's content and a tag is only where it was found
// (D121), so when either identifier carries a digest, the digests decide --
// both of them, so two identifiers naming different digests narrow rather
// than widen -- and a tag or repository beside them adds nothing.
//
// Without a digest the purl's repository stands, and a tag either identifier
// states narrows it: @id ghcr.io/org/app:1.0 beside a purl naming only the
// repository is about 1.0, and read by the purl alone it waived app:2.0 too
// (review 2026-12-23). Two different tags are held as two digests are: the
// target must carry both, which none does. Platform qualifiers from both are
// held together.
//
// The @id's tag counts only when the @id names the purl's own repository. A
// tag means nothing apart from its repository, and an @id is free text: a
// product label such as "myproduct:release" has the shape of an image
// reference (docker.io/library/myproduct), and its "release" narrowed a purl
// saying tag=1.0 to no image at all (second round of the same review). An
// @id naming another repository, or a pkg:oci purl with no repository_url,
// adds no tag, and the purl is read as if it stood alone.
func combineImageRefs(fromPURL, fromID imageRef) imageRef {
	out := fromPURL
	switch {
	case out.digest == "" && fromID.digest == "" && fromID.repository != out.repository:
		// Another image's tag, or one with no repository to go with it.
	case out.digest == "" && fromID.digest == "":
		if out.tag == "" {
			out.tag = fromID.tag
		} else {
			// The same tag twice asks for one tag.
			out.alsoTag = fromID.tag
		}
	case fromID.digest == "":
		// The purl's digest decides; the @id's tag is not kept. Keeping it
		// would change no verdict -- matches reads a digest before any tag,
		// so a mutation letting the case above take this one survives
		// (verified 2026-12-23) -- but the value would say something it does
		// not mean.
	case out.digest == "":
		// Field by field: what else the purl's side holds (never,
		// hashDigest) is not the @id's to take away.
		out.repository, out.tag, out.digest = fromID.repository, fromID.tag, fromID.digest
	case !strings.EqualFold(out.digest, fromID.digest):
		// Each side read one identifier, so neither carries an alsoDigest
		// of its own yet.
		out.alsoDigest = fromID.digest
	}
	out.platform = fromPURL.platform.with(fromID.platform)
	return out
}

// imageFromPURL reads a pkg:docker or pkg:oci product. ok is false for any
// other purl type, which is a package product.
//
// pkg:docker/<namespace>/<name>@<tag or digest>?repository_url=<host>: the
// registry defaults to Docker Hub (the purl spec's default), and a namespace-
// less name is an official image (pkg:docker/alpine is docker.io/library/
// alpine), both through go-containerregistry's own normalisation so they
// compare equal to a typed "alpine:3.19".
//
// pkg:oci/<name>@<digest>?repository_url=<full repository>&tag=<tag>: the
// purl spec makes the version a digest and repository_url the whole
// repository path. Without repository_url the name alone does not say which
// registry, so only the digest can identify the image.
//
// The arch, os and platform qualifiers are kept and held to the platform the
// scan selected (platformScope). They were once ignored, on the reading that
// a digest fixes the platform -- but an index digest does not: it names every
// platform it lists, and "pkg:oci/app@<index digest>?arch=arm64" waived the
// amd64 image of that index too (QA 2026-12-02 B1).
func imageFromPURL(p pkgmeta.PURL) (imageRef, bool) {
	r, ok := imageFromPURLName(p)
	if ok {
		r.platform = platformFromQualifiers(p.Qualifiers)
	}
	return r, ok
}

func imageFromPURLName(p pkgmeta.PURL) (imageRef, bool) {
	switch p.Type {
	case "docker":
		var r imageRef
		host := registryHost(p.Qualifiers["repository_url"])
		if host == "" {
			host = name.DefaultRegistry
		}
		path := p.Name
		if p.Namespace != "" {
			path = p.Namespace + "/" + p.Name
		}
		r.repository = normalizeRepository(host + "/" + path)
		if d, ok := asDigest(purlVersion(p)); ok {
			r.digest = d
		} else {
			r.tag = p.Version
		}
		return r, true
	case "oci":
		var r imageRef
		if repo := p.Qualifiers["repository_url"]; repo != "" {
			r.repository = normalizeRepository(stripScheme(repo))
		}
		if d, ok := asDigest(purlVersion(p)); ok {
			r.digest = d
		} else if p.Version != "" {
			// Not the spec's shape, but a tag here is the only reading it
			// has; it can match only with a repository_url beside it.
			r.tag = p.Version
		}
		if r.digest == "" && r.tag == "" {
			r.tag = p.Qualifiers["tag"]
		}
		return r, true
	}
	return imageRef{}, false
}

// purlVersion is all that p's writer put after the image's name. A purl's
// version is what follows the last "@", so with two the first pin was read as
// part of the name, and restricted nothing.
func purlVersion(p pkgmeta.PURL) string {
	if _, first, ok := strings.Cut(p.Name, "@"); ok {
		return first + "@" + p.Version
	}
	return p.Version
}

// imageFromReference reads a product @id that is not a purl as an image
// reference, when it is shaped like one: "ghcr.io/org/app:1.2",
// "alpine:3.19", "registry.example.com/team/app@sha256:…". It must carry a
// "/", ":" or "@", so a bare word ("nginx", the D104 table's non-purl @id) is
// still an exact-string product rather than docker.io/library/nginx, and it
// must not be some other identifier scheme (a CPE, a URN, a URL).
//
// A reference with no tag is repository-only: go-containerregistry would
// imply "latest", but a document that wrote no tag said nothing about one.
//
// An image named through a transport — "docker://ghcr.io/org/app:1.2", the
// spelling skopeo and the containers tools use — is read as the reference
// after it. One that names a file or a layout ("docker-archive:/srv/app.tar",
// "oci-dir:./layout") is still an image product and identifies nothing:
// dropping it would unscope its statement, so it scopes it to no target
// instead. The same holds for a pkg:docker or pkg:oci purl spelled in a case
// ParsePURL does not read.
//
// D124: so does a reference that is shaped like an image and does not parse —
// a digest that is not one ("app@sha256:truncated", "app@sha512:bad"), a tag
// or a repository go-containerregistry refuses ("Org/App"), or a transport
// reference whose remainder is any of those. Before D124 these came back as
// not-an-image, the caller made them a plain identifier, and the statement
// lost its image scope: a bare package product beside such a reference then
// suppressed that package on every image (2026-10-20 external review, exit 1
// -> 0 on an unrelated image). The error says why, so the caller can warn
// rather than drop the statement silently.
//
// A URL that pins an image is read as that image (imagePin): every digest a
// statement names is asked of the target, however it was written down (the
// crosscheck of 2026-12-28).
//
// "name@version" with no "algo:" after the "@" is not image-shaped at all —
// it is npm's, Go's and Python's spelling of a package — so it stays a plain
// identifier. The first D124 cut read it as a misspelled image and unscoped
// the subcomponents it grouped.
func imageFromReference(s string) (imageRef, bool, error) {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	for _, tr := range referenceTransports {
		if strings.HasPrefix(lower, tr) {
			rest := s[len(tr):]
			r, ok, err := imageFromReference(rest)
			if ok {
				return r, true, err
			}
			// A bare name is a plain identifier on its own (the D104
			// table's "nginx"), but after a transport it can only be an
			// image: docker://alpine is the repository docker.io/library/
			// alpine, the same image as docker://library/alpine. Refused,
			// it scoped a retraction to no target, and the waiver it
			// retracted stood (QA 2026-12-03 H3). Repository-only, as any
			// reference written without a tag is.
			if isBareName(rest) {
				if repo, err := name.NewRepository(rest); err == nil {
					return imageRef{repository: repo.Name()}, true, nil
				}
			}
			return imageRef{}, true, fmt.Errorf("%q after %s is not an image reference", rest, tr)
		}
	}
	for _, tr := range fileTransports {
		if strings.HasPrefix(lower, tr) {
			return imageRef{}, true, nil
		}
	}
	if isImagePURLType(s) {
		return imageRef{}, true, nil
	}
	if pin, ok := imagePin(s); ok {
		if !isSHA256(pin.digest) {
			return imageRef{}, true, fmt.Errorf("%q is not a sha256 digest", pin.digest)
		}
		if pin.isURL {
			// The digest alone: the address may be a page about the image, and
			// is not held to what a registry accepts as a repository.
			return imageRef{digest: pin.digest}, true, nil
		}
		ref, err := name.NewDigest(pin.repo + "@" + pin.digest)
		if err != nil {
			return imageRef{}, true, err
		}
		return imageRef{repository: ref.Context().Name(), digest: ref.DigestStr()}, true, nil
	}
	if s == "" || strings.ContainsAny(s, " \t\n") || strings.Contains(s, "://") ||
		!strings.ContainsAny(s, "/:@") {
		return imageRef{}, false, nil
	}
	for _, scheme := range []string{"cpe:", "urn:", "pkg:"} {
		if strings.HasPrefix(lower, scheme) {
			return imageRef{}, false, nil
		}
	}
	if strings.HasSuffix(s, ":") || strings.HasSuffix(s, "@") {
		// The tag or the digest was left out, not left unsaid.
		return imageRef{}, true, fmt.Errorf("nothing follows its last %q", s[len(s)-1:])
	}
	if repo, digest, ok := strings.Cut(s, "@"); ok {
		if !strings.Contains(digest, ":") {
			// "name@version" — lodash@4.17.21, github.com/org/mod@v1.2.0 —
			// is how npm, Go and Python spell a package, and never how an
			// image is spelled: an image's "@" is always followed by
			// "algo:hex". Not an image, and not a misspelled one either.
			return imageRef{}, false, nil
		}
		digest, ok := asDigest(digest)
		if !ok {
			return imageRef{}, true, fmt.Errorf("%q is not a digest", digest)
		}
		ref, err := name.NewDigest(repo + "@" + digest)
		if err != nil {
			return imageRef{}, true, err
		}
		return imageRef{repository: ref.Context().Name(), digest: ref.DigestStr()}, true, nil
	}
	last := s[strings.LastIndexByte(s, '/')+1:]
	if strings.Contains(last, ":") {
		tag, err := name.NewTag(s)
		if err != nil {
			return imageRef{}, true, err
		}
		return imageRef{repository: tag.Context().Name(), tag: tag.TagStr()}, true, nil
	}
	repo, err := name.NewRepository(s)
	if err != nil {
		return imageRef{}, true, err
	}
	return imageRef{repository: repo.Name()}, true, nil
}

// referenceTransports prefix an image reference; fileTransports name an image
// by a file or directory, which no scan target's digest or name can be
// compared against. Both are lower case, compared case-insensitively.
var (
	// docker-image:// is BuildKit's, docker-pullable:// Kubernetes' imageID.
	referenceTransports = []string{"docker://", "oci://", "docker-daemon:", "docker-image://", "docker-pullable://"}
	fileTransports      = []string{"docker-archive:", "oci-archive:", "oci-dir:", "oci:"}
)

// isBareName reports whether s is a single path component with nothing a
// reference parser would read as a registry, tag or digest.
func isBareName(s string) bool {
	return s != "" && !strings.ContainsAny(s, "/:@ \t\n")
}

// isImagePURLType reports whether s is spelled as a pkg:docker or pkg:oci
// purl, in any case — true even when it does not parse, which is the point:
// an unreadable image product must still scope its statement. Slashes after
// the scheme are skipped as ParsePURL skips them (ECMA-427 §5.6.1), so
// "pkg://oci/app" is an image product here too (QA 2026-12-02 E5).
func isImagePURLType(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	rest, ok := strings.CutPrefix(lower, "pkg:")
	if !ok {
		return false
	}
	rest = strings.TrimLeft(rest, "/")
	return strings.HasPrefix(rest, "docker/") || strings.HasPrefix(rest, "oci/")
}

// TargetFromReference builds the registry half of a Target from a reference
// as the user typed it: its normalised repository and its tag ("latest" when
// none was typed, since that is what was pulled). An unparseable reference
// leaves both empty, so only a digest can identify the image.
func TargetFromReference(ref string) (repository, tag string) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return "", ""
	}
	if t, ok := r.(name.Tag); ok {
		return r.Context().Name(), t.TagStr()
	}
	return r.Context().Name(), ""
}

func normalizeRepository(s string) string {
	repo, err := name.NewRepository(s)
	if err != nil {
		return ""
	}
	return repo.Name()
}

// registryHost turns a docker purl's repository_url into a registry host:
// the scheme and any path dropped, and Docker Hub's web address read as its
// registry, which is how the purl spec's own default is written.
func registryHost(s string) string {
	s = stripScheme(s)
	s, _, _ = strings.Cut(s, "/")
	if s == "hub.docker.com" {
		return name.DefaultRegistry
	}
	return s
}

func stripScheme(s string) string {
	if _, rest, ok := strings.Cut(s, "://"); ok {
		return rest
	}
	return s
}

// asDigest reads s as a digest, "sha256:<hex>", in lower case. Registries
// write no other, and a digest copied in capitals names the same image: it
// was compared so in a purl and refused, or not seen at all, elsewhere. So
// does one whose algorithm has the dash the hashes field writes.
func asDigest(s string) (string, bool) {
	s = strings.ToLower(s)
	algo, hex, ok := strings.Cut(s, ":")
	if !ok || hex == "" || !strings.HasPrefix(algo, "sha") {
		return s, false
	}
	return hashAlgorithm(algo) + ":" + hex, true
}

func isSHA256(digest string) bool {
	hex, ok := strings.CutPrefix(digest, "sha256:")
	return ok && len(hex) == 64 && strings.Trim(hex, "0123456789abcdef") == ""
}

var pinSpelling = regexp.MustCompile(`(?i)@sha[-_]?(256|512):`)

// pinnedAs is an identifier that pins an image: what precedes the pin's "@",
// and the digest after it, in the spelling registries write.
type pinnedAs struct {
	repo, digest string
	isURL        bool
}

// imagePin reads s as an image pinned by its digest: an "@sha256:" in a
// reference or in a URL's path, in any case, with the dash the hashes field
// writes ("sha-256"), or escaped as a purl escapes it. "@sha512:" is one after
// a registry's path; after a bare name it may be a file's hash. An @id is an
// IRI, and most URLs are a page's address: one that pins nothing is no image,
// nor is a purl, a CPE or a URN, whatever a part of it holds.
//
// The digest is all that follows the first pin, so it need not be one: an
// address that goes on past it, stops short, or states a second pin names an
// image that cannot be read. Read from the last pin, the first restricted
// nothing (the review of 2026-12-28).
func imagePin(s string) (pinnedAs, bool) {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	for _, scheme := range []string{"cpe:", "urn:", "pkg:"} {
		if strings.HasPrefix(lower, scheme) {
			return pinnedAs{}, false
		}
	}
	scheme, rest, isURL := strings.Cut(s, "://")
	if !isURL {
		rest = s
	} else {
		if strings.Trim(strings.ToLower(scheme), "abcdefghijklmnopqrstuvwxyz0123456789+-.") != "" {
			return pinnedAs{}, false
		}
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
	}
	if u, err := url.PathUnescape(rest); err == nil {
		rest = u
	}
	for _, at := range pinSpelling.FindAllStringSubmatchIndex(rest, -1) {
		repo, size := rest[:at[0]], rest[at[2]:at[3]]
		if size == "256" || strings.Contains(repo, "/") {
			return pinnedAs{repo: repo, digest: "sha" + size + ":" + strings.ToLower(rest[at[1]:]), isURL: isURL}, true
		}
	}
	return pinnedAs{}, false
}
