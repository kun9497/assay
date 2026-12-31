package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// TargetKind says what a scan argument names. It exists because `assay scan X`
// has to mean all of these, and the wrong guess produces an error about the
// wrong subject — a Go binary read as an SBOM reports a malformed document.
//
// Classify (classify.go) is what decides, and it prints the answer, so a wrong
// guess is visible in the scan's output rather than inferred from a confusing
// downstream error.
type TargetKind int

const (
	TargetSBOM TargetKind = iota
	TargetImage
	TargetDirectory
	TargetGoBinary
	// TargetJar is a Java archive (.jar or .war), D70. Distro stays nil for it
	// the same way it does for TargetGoBinary and TargetDirectory (D7): a jar
	// is not an operating system.
	TargetJar
)

func (k TargetKind) String() string {
	switch k {
	case TargetSBOM:
		return "sbom"
	case TargetImage:
		return "image"
	case TargetDirectory:
		return "directory"
	case TargetGoBinary:
		return "go-binary"
	case TargetJar:
		return "jar"
	}
	// Not reachable through Classify, but a kind rendered as "" turns
	// "scanned X as a " into what reads as a rendering bug rather than an
	// unknown classification.
	return fmt.Sprintf("TargetKind(%d)", int(k))
}

type kind int

const (
	kindRegistry kind = iota
	kindTarball
	kindLayout
)

// Schemes are matched against a fixed set rather than by splitting on the first
// colon. Registry references contain colons of their own — a tag
// (alpine:3.19), a digest (repo@sha256:…), and a host port
// (registry.example.com:5000/team/app) — so "everything before the first colon
// is a scheme" routes real images to the tarball loader.
const (
	schemeTarball = "docker-archive:"
	schemeLayout  = "oci-dir:"
)

func classify(ref string) kind {
	switch {
	case strings.HasPrefix(ref, schemeTarball):
		return kindTarball
	case strings.HasPrefix(ref, schemeLayout):
		return kindLayout
	}
	return kindRegistry
}

// IsRegistryReference reports whether an image target is a registry
// reference rather than a docker-archive: tarball or an oci-dir: layout. Only
// a registry reference has a repository and tag that a VEX statement's image
// product can name (D121); the other two are identified by digest alone.
func IsRegistryReference(ref string) bool { return classify(ref) == kindRegistry }

// Open resolves a target to its layers. A registry reference reaches the
// network; the other two never do (D14).
//
// platform is a --platform value (D119), or "" for the host's
// (DefaultPlatform). Every image path resolves it through one selector — an
// index, nested or not, picks by containerd's normalisation, exact match
// first and then the runtime's compatibility ladder; a single image is
// compared by its config — and the returned Image's Platform says what was
// chosen and how. A miss, and a single image that is not an explicitly
// requested platform, are errors; a single image that is not the host's
// default is scanned and reported as MatchMismatch for the caller to warn on.
//
// The context is honoured on registry requests and local metadata reads, so
// a caller that sets a deadline gets one; `assay scan --timeout` sets it (D112), and the
// layer walks check the same context before every tar entry and inside one,
// at least once per MiB read (readLayer), so it bounds a
// local archive's decompression as well as a registry's fetch. Without the
// flag there is still no deadline — go-containerregistry's default transport
// has no overall one either, so a black-holed registry can hang a scan that
// did not ask for a limit.
//
// A registry pull offers credentials from D118's chain — ASSAY_REGISTRY_AUTH_*,
// then DOCKER_AUTH_CONFIG, then the docker login, then the podman login — and
// the returned Image says which answered. A 401 or 403 comes back as
// *AuthError, wherever in the pull it arrives: the top manifest, an index
// child, a config or a layer blob.
func Open(ctx context.Context, ref, platform string) (*Image, error) {
	want, explicit := DefaultPlatform(), false
	if platform != "" {
		p, err := ParsePlatform(platform)
		if err != nil {
			return nil, err
		}
		want, explicit = p, true
	}
	img, creds, err := load(ctx, ref, want, explicit)
	if err != nil {
		return nil, withCredentials(err, creds.kc)
	}
	// The digest the report states (D120) and image-scoped VEX keys on
	// (D121) is held to the manifest actually read, before anything below
	// it is trusted (D123).
	if md := creds.choice.ManifestDigest; md != "" {
		h, err := v1.NewHash(md)
		if err != nil {
			return nil, fmt.Errorf("%s: manifest digest %q: %w", ref, md, err)
		}
		raw, err := img.RawManifest()
		if err != nil {
			return nil, fmt.Errorf("%s: read manifest: %w", ref, err)
		}
		if err := checkManifestDigest(raw, h); err != nil {
			return nil, fmt.Errorf("%s: %w", ref, err)
		}
		creds.choice.keepHashes(md, raw)
	}
	// Only a registry's layers cost a request per pass (D186); a tarball and
	// a layout are already files.
	var sp *layerSpool
	if classify(ref) == kindRegistry {
		sp = &layerSpool{ctx: ctx}
	}
	out, err := fromV1(img, sp)
	if err != nil {
		if creds.kc != nil {
			err = withCredentials(asAuthError(err, ref, creds.kc), creds.kc)
		}
		return nil, err
	}
	out.Platform = creds.choice
	if creds.kc != nil {
		out.Credentials = creds.kc.credentials()
		// A layer blob is fetched when the cataloger opens the layer, after
		// this function has returned, and a registry can refuse that request
		// as well (D118).
		for i := range out.Layers {
			open := out.Layers[i].Open
			out.Layers[i].Open = func() (io.ReadCloser, error) {
				rc, err := open()
				if err != nil {
					return nil, asAuthError(err, ref, creds.kc)
				}
				return rc, nil
			}
		}
	}
	return out, nil
}

// loaded carries what load learned besides the image: the registry path's
// keychain, so Open can report which source answered — nil for a tarball or a
// layout, which never build one and so cannot consult one (D14, D118) — and
// the platform choice (D119), which every path makes. The keychain is there
// for a pull that failed too.
type loaded struct {
	kc     *keychain
	choice PlatformChoice
}

func load(ctx context.Context, ref string, want v1.Platform, explicit bool) (v1.Image, loaded, error) {
	// Errors below name `ref`, not the path trimmed out of it: a user who typed
	// docker-archive:x.tar should see that back, not a bare x.tar they never
	// wrote.
	switch classify(ref) {
	case kindTarball:
		p := strings.TrimPrefix(ref, schemeTarball)
		img, err := openDockerArchive(ctx, p)
		if err != nil {
			return nil, loaded{}, fmt.Errorf("read docker archive %s: %w", ref, err)
		}
		// A docker archive holds one image and no index, so the only
		// question is whether that image is the platform asked for.
		d, err := img.Digest()
		if err != nil {
			return nil, loaded{}, fmt.Errorf("read docker archive %s: %w", ref, err)
		}
		choice, err := checkSingle(img, nil, ref, d, want, explicit)
		if err != nil {
			return nil, loaded{}, err
		}
		return img, loaded{choice: choice}, nil

	case kindLayout:
		p, selector := layoutSelector(strings.TrimPrefix(ref, schemeLayout))
		bounded, err := openLayoutIndex(ctx, p)
		if err != nil {
			return nil, loaded{}, fmt.Errorf("read oci layout %s: %w", ref, err)
		}
		var layoutIndex indexReader = bounded
		if selector != "" {
			if layoutIndex, err = selectFromLayout(bounded, p, selector); err != nil {
				return nil, loaded{}, err
			}
		}
		m, err := layoutIndex.IndexManifest()
		if err != nil {
			return nil, loaded{}, fmt.Errorf("read oci layout %s: %w", ref, err)
		}
		// A one-image layout is a single image (D119): index.json is the
		// layout's table of contents, not a choice of platforms, so it is
		// judged the way a docker archive is.
		if len(m.Manifests) == 1 && !m.Manifests[0].MediaType.IsIndex() {
			d := m.Manifests[0]
			img, err := layoutIndex.Image(d.Digest)
			if err != nil {
				return nil, loaded{}, fmt.Errorf("read oci layout %s: %w", ref, err)
			}
			choice, err := checkSingle(img, d.Platform, ref, d.Digest, want, explicit)
			if err != nil {
				return nil, loaded{}, err
			}
			return img, loaded{choice: choice}, nil
		}
		// The layout's own index.json has no digest anyone pushed, so it is
		// not recorded as the index: the zero parent.
		img, choice, err := imageFromIndex(ctx, layoutIndex, ref, v1.Hash{}, want, explicit)
		if err != nil {
			// A nested index or the chosen image that the layout reader
			// refused comes back from the walk bare; the walk's own errors
			// name ref already.
			return nil, loaded{}, nameLayoutError(ref, err)
		}
		return img, loaded{choice: choice}, nil

	default:
		r, err := ParseReference(ref)
		if err != nil {
			return nil, loaded{}, fmt.Errorf("parse reference: %w", err)
		}
		// Built before any request, so a half-set ASSAY_REGISTRY_AUTH_*
		// stops the scan without the registry ever being contacted (D118).
		kc, err := newKeychain(r)
		if err != nil {
			return nil, loaded{}, fmt.Errorf("pull %s: %w", ref, err)
		}
		// Every error past this point may be a registry refusal. The requests
		// below — the top manifest, an index child, a nested index, a config
		// read to judge a platform-less descriptor — all carry the keychain,
		// because the descriptor remote.Get returns keeps its options for
		// every child it fetches.
		fail := func(err error) (v1.Image, loaded, error) {
			var pe *platformError
			if errors.As(err, &pe) {
				// Its note of an entry that could not be read quotes the
				// library's error.
				return nil, loaded{kc: kc}, kc.safe(err)
			}
			err = kc.safe(err)
			// Decided by refusal, never by comparing asAuthError's result
			// with err: an error interface can hold a type == panics on,
			// and the library's transport.multierrs (a slice, returned when
			// both the https and http pings to an http-scheme registry
			// fail) is one -- an unreachable internal registry crashed the
			// scan instead of failing it.
			if refusal(err) != nil {
				return nil, loaded{kc: kc}, asAuthError(err, ref, kc)
			}
			return nil, loaded{kc: kc}, fmt.Errorf("pull %s: %w", ref, err)
		}
		// remote.Get, not remote.Image with WithPlatform: the library's own
		// selection takes the first arm entry, misses arm64/v8 against a
		// variant-less arm64, never descends into a nested index and returns
		// a single image for any platform asked (D119). The descriptor is
		// resolved here, by the same selector the layout path uses.
		desc, err := remote.Get(r, kc.options(ctx, remote.DefaultTransport)...)
		if err != nil {
			return fail(err)
		}
		if desc.MediaType.IsIndex() {
			idx, err := desc.ImageIndex()
			if err != nil {
				return fail(err)
			}
			img, choice, err := imageFromIndex(ctx, v1Index{idx: idx}, ref, desc.Digest, want, explicit)
			if err != nil {
				return fail(err)
			}
			return img, loaded{kc: kc, choice: choice}, nil
		}
		img, err := desc.Image()
		if err != nil {
			return fail(err)
		}
		choice, err := checkSingle(img, desc.Platform, ref, desc.Digest, want, explicit)
		if err != nil {
			return fail(err)
		}
		return img, loaded{kc: kc, choice: choice}, nil
	}
}

// platformError is a selection refusal: a miss, or an explicit platform a
// single image is not. Its own type so the registry path passes it through as
// written instead of prefixing "pull" — the pull worked; the image is not
// the one asked for.
type platformError struct{ msg string }

func (e *platformError) Error() string { return e.msg }

// checkSingle judges one image against want by its config (D119). descPlat
// is the descriptor's platform, if any, consulted only when the config names
// no OS or architecture.
//
// Exact or compatible is scanned as such. A config naming nothing is scanned
// as MatchUnchecked. Anything else is refused when the platform was asked for
// — the caller asked a question this image does not answer — and scanned as
// MatchMismatch when it was the host default: the image offers nothing else,
// so it is the image that would be deployed, and refusing would turn every
// amd64 runner scanning an arm64-only image into exit 2.
func checkSingle(img v1.Image, descPlat *v1.Platform, ref string, digest v1.Hash, want v1.Platform, explicit bool) (PlatformChoice, error) {
	choice := PlatformChoice{
		Requested:      PlatformString(want),
		Explicit:       explicit,
		ManifestDigest: digest.String(),
	}
	if err := checkConfigSize(img); err != nil {
		return PlatformChoice{}, fmt.Errorf("%s: %w", ref, err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		return PlatformChoice{}, fmt.Errorf("read image config of %s: %w", ref, err)
	}
	got := v1.Platform{OS: cf.OS, Architecture: cf.Architecture, Variant: cf.Variant}
	if (got.OS == "" || got.Architecture == "") && descPlat != nil &&
		descPlat.OS != "" && descPlat.Architecture != "" {
		got = *descPlat
	}
	got = variantFromDescriptor(got, descPlat)
	if got.OS == "" || got.Architecture == "" {
		choice.Match = MatchUnchecked
		return choice, nil
	}
	got = normalizePlatform(got)
	choice.Platform = PlatformString(got)
	if _, match, ok := choosePlatform(want, []v1.Platform{got}); ok {
		choice.Match = match
		return choice, nil
	}
	if explicit {
		return PlatformChoice{}, &platformError{fmt.Sprintf(
			"%s is a single %s image; --platform asked for %s", ref, choice.Platform, choice.Requested)}
	}
	choice.Match = MatchMismatch
	return choice, nil
}

// variantFromDescriptor fills a config's missing variant from the descriptor
// that listed the image (QA 2026-12-03 L5). OCI makes a config's variant
// optional, and a variant-less arm config normalizes to v7: a manifest the
// index lists as linux/arm/v6 was scanned as v6 through the index and refused
// as "a single linux/arm/v7 image" when the same manifest was named by tag,
// or was the layout's only entry. An amd64/v3 descriptor over a variant-less
// config likewise read as plain amd64, so a linux/amd64 request the index
// refused was scanned. When the config and the descriptor agree on OS and
// CPU and only the config is silent on the variant, the descriptor's is the
// image's -- the one value the index path already judged it by.
//
// A config that names its own variant keeps it, and one whose OS or CPU
// differs from the descriptor's is not filled: those are contradictions, and
// the config, which the manifest's digest covers, stays the authority there
// as it was.
func variantFromDescriptor(got v1.Platform, desc *v1.Platform) v1.Platform {
	if desc == nil || got.Variant != "" || desc.Variant == "" {
		return got
	}
	g := normalizePlatform(v1.Platform{OS: got.OS, Architecture: got.Architecture})
	d := normalizePlatform(v1.Platform{OS: desc.OS, Architecture: desc.Architecture})
	if g.OS != d.OS || g.Architecture != d.Architecture {
		return got
	}
	got.Variant = desc.Variant
	return got
}

// indexReader is the slice of v1.ImageIndex that platform selection needs.
// Narrowing it here keeps the test double to two methods, and v1.ImageIndex
// cannot be embedded in one anyway — it carries a method named ImageIndex,
// which an embedded field of that name shadows.
type indexReader interface {
	IndexManifest() (*v1.IndexManifest, error)
	Image(v1.Hash) (v1.Image, error)
	// ImageIndex returns indexReader rather than v1.ImageIndex so a test double
	// can satisfy it. Go has no covariant returns, so the real type is adapted
	// by v1Index below rather than used directly.
	ImageIndex(v1.Hash) (indexReader, error)
}

// v1Index adapts the registry's index to indexReader, narrowing the
// recursive method's return type as it goes.
type v1Index struct {
	idx v1.ImageIndex
}

func (w v1Index) IndexManifest() (*v1.IndexManifest, error) { return w.idx.IndexManifest() }
func (w v1Index) RawManifest() ([]byte, error)              { return w.idx.RawManifest() }
func (w v1Index) Image(h v1.Hash) (v1.Image, error) {
	return w.idx.Image(h)
}
func (w v1Index) ImageIndex(h v1.Hash) (indexReader, error) {
	c, err := w.idx.ImageIndex(h)
	if err != nil {
		return nil, err
	}
	// A nested index chooses among manifests, so it is held to the digest it
	// was listed under before its choices count (D123).
	raw, err := c.RawManifest()
	if err != nil {
		return nil, err
	}
	if err := checkManifestDigest(raw, h); err != nil {
		return nil, err
	}
	return v1Index{idx: c}, nil
}

// imageFromIndex picks want out of a multi-platform index, nested ones
// included, through choosePlatform (D119). parent is the index's own digest,
// or zero for an oci-dir: layout's index.json.
//
// Scanning the wrong architecture's image is a wrong answer that looks like a
// right one — it produces a full package list, just not the one that is
// running — so a miss is an error naming what was on offer, never a fallback
// to the first entry.
func imageFromIndex(ctx context.Context, idx indexReader, what string, parent v1.Hash, want v1.Platform, explicit bool) (v1.Image, PlatformChoice, error) {
	walk := indexWalk{expanded: make(map[v1.Hash]bool)}
	if err := walk.collectCandidates(ctx, idx, what, parent, nil, 0); err != nil {
		return nil, PlatformChoice{}, err
	}
	cands, skipped := walk.candidates, walk.skipped
	plats := make([]v1.Platform, len(cands))
	for i, c := range cands {
		plats[i] = c.plat
	}
	i, match, ok := choosePlatform(want, plats)
	if !ok {
		if len(cands) == 0 {
			if len(skipped) > 0 {
				// Nothing was offered because nothing could be read: that read
				// failure is the cause, not a platform miss, so it is what the
				// error names.
				return nil, PlatformChoice{}, fmt.Errorf("%s offers no readable image: entry %s: %w",
					what, skipped[0].digest, skipped[0].err)
			}
			return nil, PlatformChoice{}, &platformError{fmt.Sprintf(
				"%s contains no image for any platform; wanted %s", what, PlatformString(want))}
		}
		hint := ""
		if !explicit {
			hint = "; pass --platform to scan one of them"
		}
		return nil, PlatformChoice{}, &platformError{fmt.Sprintf(
			"%s has no %s image; it offers %s%s%s", what, PlatformString(want), offeredList(plats),
			skippedNote(skipped), hint)}
	}
	c := cands[i]
	if parent.Hex == "" {
		if err := refuseLayoutTie(cands, i, what); err != nil {
			return nil, PlatformChoice{}, err
		}
	}
	img := c.img
	if img == nil {
		var err error
		if img, err = c.idx.Image(c.digest); err != nil {
			return nil, PlatformChoice{}, err
		}
	}
	choice := PlatformChoice{
		Platform:       PlatformString(c.plat),
		Requested:      PlatformString(want),
		Explicit:       explicit,
		Match:          match,
		ManifestDigest: c.digest.String(),
	}
	if c.parent.Hex != "" {
		choice.IndexDigest = c.parent.String()
	}
	for _, h := range c.outer {
		choice.OuterIndexDigests = append(choice.OuterIndexDigests, h.String())
	}
	// An index already read, so this is no request; one whose bytes are not
	// to hand (a test's double) has no hashes, and a statement that states
	// more than its SHA-256 is not applied.
	for _, above := range c.above {
		if r, ok := above.idx.(interface{ RawManifest() ([]byte, error) }); ok {
			if raw, err := r.RawManifest(); err == nil && checkManifestDigest(raw, above.digest) == nil {
				choice.keepHashes(above.digest.String(), raw)
			}
		}
	}
	return img, choice, nil
}

// walkedIndex is an index the walk read under digest.
type walkedIndex struct {
	digest v1.Hash
	idx    indexReader
}

// candidate is one image an index offers, its platform normalised.
type candidate struct {
	plat   v1.Platform
	digest v1.Hash
	// parent is the digest of the index that listed it; zero for a layout's
	// index.json.
	parent v1.Hash
	// outer is every index above parent the walk came through, outermost
	// first: the path from the index that was asked for to this image, and
	// nothing beside it.
	outer []v1.Hash
	// above is those indexes and parent's, each with its reader.
	above []walkedIndex
	idx   indexReader
	// img is set when the image was already read to learn its platform.
	img v1.Image
	// root is the top-level entry the walk reached this through, and refName
	// that entry's org.opencontainers.image.ref.name.
	root    v1.Hash
	refName string
}

// unreadable is a platform-less index entry whose image or config could not
// be read, and so was skipped rather than offered.
type unreadable struct {
	digest v1.Hash
	err    error
}

// skippedNote tells a miss that entries were skipped, so "it offers X" is not
// read as the index's whole contents when part of it could not be read.
//
// The note becomes a platformError's text, which the registry path passes on
// as written, so a token server's answer is withheld here: past this point it
// could only be cut together with the rest of the miss.
func skippedNote(skipped []unreadable) string {
	if len(skipped) == 0 {
		return ""
	}
	first := withoutTokenAnswer(skipped[0].err)
	if len(skipped) == 1 {
		return fmt.Sprintf(" (entry %s could not be read: %v)", skipped[0].digest, first)
	}
	return fmt.Sprintf(" (%d entries could not be read; the first, %s: %v)",
		len(skipped), skipped[0].digest, first)
}

// A depth bound alone permits a wide index to cause unbounded image and
// config reads. Count every descriptor listed by each distinct index once.
const maxIndexDepth = 4
const maxIndexDescriptors = 4096

type indexWalk struct {
	expanded map[v1.Hash]bool
	// path is the indexes from the top to the one being walked.
	path        []walkedIndex
	descriptors int
	candidates  []candidate
	skipped     []unreadable
	root        v1.Hash
	refName     string
}

// collectCandidates walks an index, descending into nested ones, and appends
// every image it offers in walk order. The WHOLE tree is collected before
// anything is chosen, so an exact match in a later nested index beats a
// compatible one met first (D119: exact first, anywhere).
//
// Two shapes appear in real indexes with no usable Platform on the
// descriptor: a nested index (a manifest-list export), and a single image
// whose descriptor carries only a ref-name annotation. The first is walked;
// the second is judged by its image's config. Both used to fail with "it
// offers " and an empty list — an error naming nothing.
func (w *indexWalk) collectCandidates(ctx context.Context, idx indexReader, what string, parent v1.Hash, outer []v1.Hash, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth >= maxIndexDepth {
		return fmt.Errorf("%s nests indexes more than %d deep", what, maxIndexDepth)
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return err
	}
	if len(m.Manifests) > maxIndexDescriptors-w.descriptors {
		return fmt.Errorf("%s exceeds the %d-descriptor image index limit", what, maxIndexDescriptors)
	}
	w.descriptors += len(m.Manifests)
	if parent.Hex != "" {
		// The capacity is cut so a sibling's append copies, and what a
		// candidate kept of the path stays its own.
		// Left on the path, a sibling index would add hashes under a digest
		// this image does not have, which nothing asks for: no verdict moves.
		at := len(w.path)
		w.path = append(w.path[:at:at], walkedIndex{parent, idx})
		defer func() { w.path = w.path[:at] }()
	}
	for _, d := range m.Manifests {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth == 0 {
			w.root, w.refName = d.Digest, d.Annotations[refNameAnnotation]
		}
		if d.MediaType.IsIndex() {
			// A digest identifies the entire subtree. Its first occurrence
			// wins any platform tie and supplies the VEX ancestry.
			if w.expanded[d.Digest] {
				continue
			}
			child, err := idx.ImageIndex(d.Digest)
			if err != nil {
				return err
			}
			w.expanded[d.Digest] = true
			// The child's chain is this one plus this index, copied so two
			// siblings never share a backing array.
			chain := append([]v1.Hash(nil), outer...)
			if parent.Hex != "" {
				chain = append(chain, parent)
			}
			if err := w.collectCandidates(ctx, child, what, d.Digest, chain, depth+1); err != nil {
				return err
			}
			continue
		}

		p := d.Platform
		if p == nil || p.OS == "" || p.Architecture == "" {
			// No platform on the descriptor. The image's own config still
			// carries one, so ask it rather than discarding the entry — a
			// layout written by layout.Write lands here.
			//
			// A registry's 401 or 403 reading it is returned: skipping it
			// would turn a refusal into a "has no image" miss naming the wrong
			// problem (D118). Any other read failure — a blob missing from a
			// partial layout copy, a config that is not JSON, an artifact with
			// no image config — skips the entry, as it did before D119: the
			// whole tree is now walked before choosing, so returning it would
			// let one broken entry sink an index that holds the exact match.
			// The skip is recorded so a miss still says it happened.
			img, err := idx.Image(d.Digest)
			if err != nil {
				if refusal(err) != nil {
					return err
				}
				w.skipped = append(w.skipped, unreadable{d.Digest, err})
				continue
			}
			// A config declared past the limit is skipped like any other
			// unreadable entry -- recorded, so a miss still says so -- and
			// never fetched (QA 2026-11-02).
			if err := checkConfigSize(img); err != nil {
				w.skipped = append(w.skipped, unreadable{d.Digest, err})
				continue
			}
			cf, err := img.ConfigFile()
			if err != nil {
				if refusal(err) != nil {
					return err
				}
				w.skipped = append(w.skipped, unreadable{d.Digest, err})
				continue
			}
			if cf.OS == "" || cf.Architecture == "" || cf.OS == "unknown" || cf.Architecture == "unknown" {
				continue
			}
			w.candidates = append(w.candidates, candidate{
				plat:   normalizePlatform(v1.Platform{OS: cf.OS, Architecture: cf.Architecture, Variant: cf.Variant}),
				digest: d.Digest, parent: parent, outer: outer, above: w.path, idx: idx, img: img,
				root: w.root, refName: w.refName,
			})
			continue
		}
		// Attestation and SBOM manifests are carried in the same index with
		// platform unknown/unknown — alpine:3.19 has several among its 14.
		// They contain no filesystem, so selecting one yields an empty scan,
		// and listing them as options tells an operator nothing.
		if p.OS == "unknown" || p.Architecture == "unknown" {
			continue
		}
		w.candidates = append(w.candidates, candidate{
			plat:   normalizePlatform(*p),
			digest: d.Digest, parent: parent, outer: outer, above: w.path, idx: idx,
			root: w.root, refName: w.refName,
		})
	}
	return ctx.Err()
}

// checkConfigSize refuses an image whose manifest declares its config larger
// than MaxConfigBytes, before any ConfigFile or RawConfigFile call fetches it
// (QA 2026-11-02). The library reads the config blob whole and bounds the
// read only by that declared size, which on the registry path is whatever
// the registry said; the manifest is already in memory when the config is
// first wanted, so the declaration costs nothing to consult. Every site that
// reads the config consults it: checkSingle and collectCandidates, which
// read it to judge a platform, and configDiffIDs, which reads it for every
// image path's diff ids. For an OCI layout the declaration is also checked
// against the blob itself by layoutImage.RawConfigFile.
func checkConfigSize(img v1.Image) error {
	m, err := img.Manifest()
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	return checkConfigDescriptor(m)
}

// checkConfigDescriptor is checkConfigSize's comparison on a manifest already
// in hand, for the site that has read it for another reason.
func checkConfigDescriptor(m *v1.Manifest) error {
	// A negative size is refused too: go-containerregistry reads -1 as
	// "unknown" and then bounds the read by the registry's Content-Length,
	// or by nothing on a chunked response -- the one declared value that
	// turns the cap off (review of #234).
	if m.Config.Size < 0 || m.Config.Size > MaxConfigBytes {
		return ConfigLimitError(m.Config.Size)
	}
	return nil
}

func fromV1(img v1.Image, sp *layerSpool) (*Image, error) {
	ls, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("read layers: %w", err)
	}
	ids, err := configDiffIDs(img, len(ls))
	if err != nil {
		return nil, err
	}
	out := &Image{Layers: make([]Layer, 0, len(ls)), spool: sp}
	for i, l := range ls {
		uncompressed := l.Uncompressed
		if sp != nil {
			uncompressed = (&spooledLayer{sp: sp, remote: l}).uncompressed
		}
		// DiffID, not Digest: Digest is the compressed blob's digest and is a
		// different value for the same layer. Taken from the config rather
		// than l.DiffID(), which for a local layer may be computed from the
		// very bytes it is meant to vouch for (D123).
		d := ids[i]
		// No rule of the walk is keyed on the layer's media type (release
		// review of v0.18.0, 2026-11-12): go-containerregistry's tarball
		// reader reports every docker-archive layer as a Docker layer
		// whatever the image's manifest said, so a rule keyed on the type
		// judged one image two ways by the path that delivered it -- the
		// same-layer whiteout order gave `oci-dir:` the OCI spec's reading
		// and `docker-archive:` of the identical image the untars'.
		out.Layers = append(out.Layers, Layer{
			DiffID: d.String(),
			// Every image path opens its layers here, so every path is held
			// to its diff id (D123) -- including oci-dir and docker-archive,
			// whose blobs the library never verifies.
			Open: func() (io.ReadCloser, error) {
				rc, err := uncompressed()
				if err != nil {
					return nil, err
				}
				return verifyDiffID(rc, d)
			},
		})
	}
	return out, nil
}
