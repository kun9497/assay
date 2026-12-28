// Package dirscan turns a directory tree into the normalized package
// inventory by dispatching every manifest Walk finds to the cataloger for its
// Kind, then merging the results.
//
// This is the integration point that fixes the defect the walk alone cannot:
// without it, a repository holding both go.mod and package-lock.json is
// scanned as Go-only, because a directory Source hands its root to exactly
// one cataloger. Dispatching to all of them, and merging what comes back, is
// what makes `assay scan dir:.` see every ecosystem a repository actually
// carries.
package dirscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cargolock"
	"github.com/kun9497/assay/internal/cataloger/composerlock"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/gemlock"
	"github.com/kun9497/assay/internal/cataloger/gomod"
	"github.com/kun9497/assay/internal/cataloger/jar"
	"github.com/kun9497/assay/internal/cataloger/npmlock"
	"github.com/kun9497/assay/internal/cataloger/nugetlock"
	"github.com/kun9497/assay/internal/cataloger/pipfilelock"
	"github.com/kun9497/assay/internal/cataloger/pnpmlock"
	"github.com/kun9497/assay/internal/cataloger/poetrylock"
	"github.com/kun9497/assay/internal/cataloger/requirements"
	"github.com/kun9497/assay/internal/cataloger/uvlock"
	"github.com/kun9497/assay/internal/cataloger/yarnlock"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Unread is a manifest that Walk recognized but Parse deliberately did not
// turn into packages — either because the file is not a lockfile at all
// (requirements.txt, D26), because reading it failed, or because it is a
// Kind this dispatch has no parser for at all. Reason distinguishes these:
// "we did not look", "we looked and could not read it", and "we do not know
// how to read this yet" are different facts, and a reader needs to know
// which one happened before they can act on it.
type Unread struct {
	Path   string
	Reason string
	// Failed separates "we looked and could not read it" from "we did not
	// look". Only the first is a statement about coverage the scan cannot
	// stand behind: requirements.txt being unread is a documented, deliberate
	// limit, while a lockfile that would not parse means there could be
	// findings in this tree that this run did not see.
	//
	// The exit code needs the distinction. Without it an unreadable manifest
	// reached no gate at all - a directory whose only lockfile was truncated
	// printed "not read: ..." and then exited 0, which is a regression from
	// the behaviour before this cataloger existed, where gomod.Parse's error
	// returned 2.
	Failed bool
}

// requirementsReason explains why requirements.txt is never parsed, so the
// reason a reader sees is specific rather than a bare "skipped". It is not a
// lockfile: pip's requirements format allows a version range (or no version
// at all) rather than a single resolved version, so there is no fixed
// version here for a comparer to place inside an advisory range - parsing it
// anyway would fabricate a precision the file does not carry.
const requirementsReason = "not a lockfile: versions may be ranges, not resolved versions"

// Read is a manifest Parse did turn into packages, and how many components it
// yielded on its own.
//
// The per-manifest count exists because the merged Stats cannot answer a
// question the report has to answer: D23's caveat is about go.mod
// specifically - it names what the module REQUIRES, not what a build links -
// and stating it with the merged total would attribute every lockfile's
// packages to go.mod. A caveat carrying the wrong number is worse than none,
// because it reads as precise.
type Read struct {
	Path       string
	Kind       Kind
	Components int
	// SHA256 is the manifest file's content hash, for the scan's provenance
	// record (D120): a lockfile changed in place produces different findings,
	// and this is what tells the two runs' inputs apart. It is the hash of
	// the bytes the manifest's packages came from, taken in the same read
	// (parseManifest), so it is never empty: a manifest whose hash could not
	// be taken is unread, not read without one.
	SHA256 string
}

// Manifests is what a scan read and what it did not. The two travel together
// because a reader needs both to know how much of the tree was covered:
// either half alone is a partial answer that looks complete.
type Manifests struct {
	Read   []Read
	Unread []Unread
	// Unusable is every requirement line a manifest WAS read but could not
	// use (D38). It is a third state and not a variant of Unread: the file
	// parsed, some of it became packages, and these lines did not. Folding it
	// into Unread would say the file went unread, which is the opposite of
	// what happened and would hide the packages it did yield.
	Unusable []Unusable
	// UnidentifiedArchives names what the Java archives hold that could not
	// be named as a Maven package (D196), one per counted skip, each under
	// its archive's path relative to the root.
	UnidentifiedArchives []jar.Unidentified
	// Local is every npm workspace link a lockfile was confirmed to point
	// at a directory of this project (QA 2026-12-04, the B5 follow-up). It
	// is a fourth state, and informational: the link is project code, so it
	// is neither a package nor something left unevaluated, and folding it
	// into Unusable would ask the reader to pin what has nothing to pin.
	Local []LocalLink
}

// LocalLink is one confirmed workspace link: the lockfile it was read from,
// the name it is installed under, and the project directory it points at.
type LocalLink struct {
	Path   string
	Name   string
	Target string
	Reason string
}

// LocalOnly returns the manifests that were read, yielded no component at
// all, and held at least one confirmed local link -- a lockfile whose
// project has no public dependency to evaluate, which a reader must be told
// in so many words rather than left to infer from "0 components".
func (m Manifests) LocalOnly() []Read {
	var out []Read
	for _, r := range m.Read {
		if r.Components != 0 {
			continue
		}
		for _, l := range m.Local {
			if l.Path == r.Path {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// Unusable names one requirement line a parser refused, and where it was. The
// path travels with the line because a directory scan reads several manifests
// and "Django>=3.2" on its own does not say which file to go and pin.
type Unusable struct {
	Path   string
	Line   string
	Reason string
	// linkTarget marks a confirmed local link on its way from
	// parseManifest to Manifests.Local; Parse moves every such entry there,
	// so none reaches a caller.
	linkTarget string
}

// AnyFailed reports whether any manifest was found and could not be read.
// requirements.txt does not count: not reading it is a decision, not a
// failure, and the two must not reach the exit code as the same thing.
func (m Manifests) AnyFailed() bool {
	for _, u := range m.Unread {
		if u.Failed {
			return true
		}
	}
	return false
}

// GoMod returns the go.mod entry and whether one was read at all. The caller
// is the D23 disclosure, which must not claim anything about a go.mod in a
// directory that has none.
func (m Manifests) GoMod() (Read, bool) {
	for _, r := range m.Read {
		if r.Kind == KindGoMod {
			return r, true
		}
	}
	return Read{}, false
}

// Parse walks root for recognized manifests and returns one merged
// inventory. Distro stays nil - a directory is not an operating system (D7).
//
// A manifest that fails to parse becomes an Unread entry rather than
// aborting the scan: one bad lockfile in a large repository should not cost
// the rest of the tree. A root with no recognized manifest at all is
// different - there is nothing here this scan understands, and that must
// read as an error, not as a clean scan of zero packages, matching what
// gomod.Parse already does for a directory with no go.mod.
//
// hashes are the algorithms a Java archive's packages are hashed under beside
// SHA-256 (jar.ReadOpen).
func Parse(root string, hashes ...string) (pkgmeta.Target, cyclonedx.Stats, Manifests, error) {
	manifests, skipped, err := Walk(root)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, Manifests{}, err
	}
	if len(manifests) == 0 {
		// Still an error even when skipped is non-empty: nothing here was read,
		// so there is no result to qualify. The caller's exit code is 2 either
		// way, which is the right answer for both spellings of "this scan
		// produced nothing".
		return pkgmeta.Target{}, cyclonedx.Stats{}, Manifests{},
			fmt.Errorf("%s: no recognized manifest found", root)
	}

	var (
		target pkgmeta.Target
		stats  cyclonedx.Stats
		found  Manifests
	)

	// The walk's own skips come first, before any manifest is dispatched. They
	// are the same fact as a manifest that would not parse - we looked and could
	// not read it - and they carry Failed: true from Walk, so AnyFailed() and
	// the "not read:" disclosure both see them without either learning a second
	// notion of what went unread. Prepended rather than merged by path: Walk
	// sorted them, parseManifest appends in manifest order, and concatenating
	// two deterministic lists keeps the output deterministic.
	found.Unread = append(found.Unread, skipped...)

	// One for the directory: its archives share the limit on what is read of
	// their pom.properties.
	jars := jar.NewScan()
	for _, m := range manifests {
		r, u := parseManifest(jars, root, m, hashes...)
		if u != nil {
			found.Unread = append(found.Unread, *u)
			continue
		}
		for _, x := range r.unidentified {
			x.Path = m.Path
			found.UnidentifiedArchives = append(found.UnidentifiedArchives, x)
		}
		for _, x := range r.unusable {
			if x.linkTarget != "" {
				found.Local = append(found.Local, LocalLink{Path: x.Path, Name: x.Line, Target: x.linkTarget, Reason: x.Reason})
				continue
			}
			found.Unusable = append(found.Unusable, x)
		}
		found.Read = append(found.Read, Read{Path: m.Path, Kind: m.Kind, Components: r.stats.Components, SHA256: r.sha256})
		target.Packages = append(target.Packages, r.pkgs...)
		addStats(&stats, r.stats)
	}

	sortPackages(target.Packages)
	return target, stats, found, nil
}

// parsed is what one manifest's single read produced: its packages and
// counts, the lines it could not use, the units of a Java archive it could not
// name, and the SHA-256 of the bytes all of those came from.
type parsed struct {
	pkgs         []pkgmeta.Package
	stats        cyclonedx.Stats
	unusable     []Unusable
	unidentified []jar.Unidentified
	sha256       string
}

// manifestFile is an open manifest. *os.File is one.
type manifestFile interface {
	jar.File
	io.Closer
}

// openManifest opens a manifest, and readJar reads a Java archive from the
// open file. Both are variables so a test can stand in a file whose bytes
// change between two reads, the shape the D196 follow-up removed: a manifest
// is opened once, and its packages, its counts, its unidentified list and its
// recorded hash all come from that one open file.
var (
	openManifest = func(path string) (manifestFile, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	readJar = (*jar.Scan).ReadOpen
)

// bytesParser parses one manifest kind from the bytes parseManifest read and
// hashed. full is the manifest's path, which the cataloger stamps on its
// packages and names in its errors; relPath is what relocate rewrites that to.
type bytesParser func(full, relPath string, data []byte) (parsed, error)

// skippedTo turns a cataloger's named skips into Unusable entries, so each arm
// below does not spell the loop.
func skippedTo[S any](relPath string, skipped []S, line func(S) (string, string, string)) []Unusable {
	var out []Unusable
	for _, sk := range skipped {
		name, reason, link := line(sk)
		out = append(out, Unusable{Path: relPath, Line: name, Reason: reason, linkTarget: link})
	}
	return out
}

// byteParsers is every manifest kind read as whole bytes. A kind in neither
// this table nor parseManifest's two streamed arms (a Java archive, a pnpm
// lockfile) is reported unread with no parser, before anything opens it.
var byteParsers = map[Kind]bytesParser{
	KindGoMod: func(full, rel string, data []byte) (parsed, error) {
		// gomod.Parse takes the directory holding go.mod; ParseBytes takes the
		// manifest's own path, which is the file just read.
		t, s, err := gomod.ParseBytes(full, data)
		relocate(t.Packages, rel)
		return parsed{pkgs: t.Packages, stats: s}, err
	},
	// One arm for both: npm-shrinkwrap.json is package-lock.json's schema
	// under another filename, so a second entry calling another parser would
	// be two places to keep in step for no gain.
	KindNPMLock:       npmBytes,
	KindNPMShrinkwrap: npmBytes,
	KindPoetryLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, skipped, err := poetrylock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s, unusable: skippedTo(rel, skipped, func(sk poetrylock.Skipped) (string, string, string) {
			return sk.Name, sk.Reason, ""
		})}, err
	},
	// D38: read, but only the lines that name exactly one version. The rest
	// are counted and named rather than guessed at — see the requirements
	// package for why a fabricated version is worse than a refusal in both
	// directions.
	KindRequirements: func(full, rel string, data []byte) (parsed, error) {
		t, s, un, err := requirements.ParseBytes(full, data)
		relocate(t.Packages, rel)
		return parsed{pkgs: t.Packages, stats: s, unusable: skippedTo(rel, un, func(u requirements.Unusable) (string, string, string) {
			return u.Line, u.Reason, ""
		})}, err
	},
	// yarnlock reads both dialects (D103): yarn v1's own grammar and yarn
	// berry's YAML. What reaches Unread is a file it could not classify or
	// could not decode at all, not "it was berry".
	KindYarnLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, skipped, err := yarnlock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s, unusable: skippedTo(rel, skipped, func(sk yarnlock.Skipped) (string, string, string) {
			return sk.Name, sk.Reason, ""
		})}, err
	},
	KindCargoLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, skipped, err := cargolock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s, unusable: skippedTo(rel, skipped, func(sk cargolock.Skipped) (string, string, string) {
			return sk.Name, sk.Reason, ""
		})}, err
	},
	KindPipfileLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, skipped, err := pipfilelock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s, unusable: skippedTo(rel, skipped, func(sk pipfilelock.Skipped) (string, string, string) {
			return sk.Name, sk.Reason, ""
		})}, err
	},
	KindUVLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, skipped, err := uvlock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s, unusable: skippedTo(rel, skipped, func(sk uvlock.Skipped) (string, string, string) {
			return sk.Name, sk.Reason, ""
		})}, err
	},
	KindGemfileLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, err := gemlock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s}, err
	},
	KindComposerLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, skipped, err := composerlock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s, unusable: skippedTo(rel, skipped, func(sk composerlock.Skipped) (string, string, string) {
			return sk.Name, sk.Reason, ""
		})}, err
	},
	KindNuGetLock: func(full, rel string, data []byte) (parsed, error) {
		pkgs, s, err := nugetlock.ParseBytes(full, data)
		relocate(pkgs, rel)
		return parsed{pkgs: pkgs, stats: s}, err
	},
}

func npmBytes(full, rel string, data []byte) (parsed, error) {
	pkgs, s, skipped, err := npmlock.ParseBytes(full, data)
	relocate(pkgs, rel)
	return parsed{pkgs: pkgs, stats: s, unusable: skippedTo(rel, skipped, func(sk npmlock.Skipped) (string, string, string) {
		return sk.Name, sk.Reason, sk.LinkTarget
	})}, err
}

// openError words a failure to open or read a manifest as the cataloger's own
// Parse worded it before parseManifest did the reading, so a reason a reader
// or a test already knows stays the same: go.mod and requirements.txt say
// which file they were reading, a Java archive says it was opening one, and
// every other cataloger returned the os error as it was, which names the path.
func openError(k Kind, full string, err error) error {
	switch k {
	case KindGoMod:
		return fmt.Errorf("read go.mod: %w", err)
	case KindRequirements:
		return fmt.Errorf("read %s: %w", filepath.Base(full), err)
	case KindJarArchive:
		return fmt.Errorf("open %s: %w", full, err)
	}
	return err
}

// parseManifest dispatches one manifest to the cataloger for its Kind. It
// returns either what that manifest produced, or a non-nil unread explaining
// why it was not cataloged - never both. u == nil is what signals
// "cataloged", not len(pkgs) == 0: a manifest can legitimately produce zero
// packages (an empty lockfile) without being unread.
//
// The manifest is opened once, and everything recorded of it comes from that
// one open file: the packages, the counts, the unidentified units and the
// hash. Until the D196 follow-up each cataloger opened the file itself, the
// hash was a second read, and a Java archive was read a third time for the
// names of its unidentified units -- a file replaced during the scan was
// reported with a list from one version, a count from another and the hash
// of a third, and a jar's unidentified unit was named with nothing counted
// not evaluated, exit 0 under --fail-on-incomplete. A lockfile is read whole
// through the hash, as its cataloger read it whole, into a buffer sized once
// from its Stat (readWhole); a pnpm lockfile is
// decoded as it streams through the hash, as before; a Java archive is parsed
// at offsets and hashed on the same handle, held to its size and
// modification time (jar.ReadOpen).
//
// A kind with no parser is reported unread before it is opened. That arm
// exists because Kind and this dispatch are two separate declarations that
// nothing forces to stay in lockstep: walk.go's Kind enum can grow a value
// this dispatch has no entry for. Without it, that manifest would vanish
// silently - no packages, no Unread, no error - which is exactly the class of
// silent false negative this whole slice exists to remove, reproduced inside
// the slice's own dispatch code.
func parseManifest(jars *jar.Scan, root string, m Manifest, hashes ...string) (parsed, *Unread) {
	full := filepath.Join(root, filepath.FromSlash(m.Path))
	fail := func(err error) (parsed, *Unread) {
		return parsed{}, &Unread{Path: m.Path, Reason: err.Error(), Failed: true}
	}

	parse, isBytes := byteParsers[m.Kind]
	if !isBytes && m.Kind != KindJarArchive && m.Kind != KindPnpmLock {
		return parsed{}, &Unread{
			Path: m.Path,
			// Failed, because this arm means Kind grew a value the dispatch
			// was never taught: the manifest was found, nothing read it, and
			// the run cannot tell whether it held findings. A silent 0 here
			// would be the same defect one level up from the one this whole
			// cataloger exists to remove.
			Reason: fmt.Sprintf("recognized manifest kind %q has no parser", m.Kind),
			Failed: true,
		}
	}

	f, err := openManifest(full)
	if err != nil {
		return fail(openError(m.Kind, full, err))
	}
	defer f.Close()

	if m.Kind == KindJarArchive {
		a, err := readJar(jars, f, full, hashes...)
		if err != nil {
			// jar's own errors name the path; a ChangedError among them is an
			// archive replaced while it was read, unread like any other.
			return fail(err)
		}
		// The list and the count are one parser's two records of the same
		// skips; an archive whose two disagree is unread, never reported
		// with a list that says one thing and a count that says another.
		if err := a.Consistent(); err != nil {
			return fail(fmt.Errorf("%s: %w", full, err))
		}
		// Not relocate(): jar can stamp a Location with more than the
		// manifest path alone — a nested entry's composite
		// "<jar path>!<inner path>" (jar.go's own doc comment on
		// jarLocationSeparator) — and relocate() would flatten that suffix
		// away entirely, exactly the loss its own doc comment warns a future
		// caller about. relocateJar rewrites only the absolute prefix
		// jar stamped, to this manifest's repo-relative path, and keeps
		// whatever "!nested/entry" suffix follows it.
		relocateJar(a.Packages, full, m.Path)
		return parsed{pkgs: a.Packages, stats: a.Stats, unidentified: a.Unidentified, sha256: a.SHA256}, nil
	}

	h := sha256.New()

	if m.Kind == KindPnpmLock {
		in := io.TeeReader(f, h)
		// D103: gopkg.in/yaml.v3 is already a direct dependency (the ignore
		// file, D102), so reading pnpm's YAML lockfile is no longer the new
		// dependency walk.go's Kind comment used to weigh against reading it
		// at all. Decoded as it streams through the hash; whatever the decoder
		// left unread is drained into the hash too, so the digest is of the
		// whole file this decode read from.
		pkgs, s, skipped, err := pnpmlock.ParseReader(full, in)
		if err != nil {
			return fail(err)
		}
		if _, err := io.Copy(io.Discard, in); err != nil {
			return fail(openError(m.Kind, full, err))
		}
		relocate(pkgs, m.Path)
		return parsed{pkgs: pkgs, stats: s, sha256: hex.EncodeToString(h.Sum(nil)),
			unusable: skippedTo(m.Path, skipped, func(sk pnpmlock.Skipped) (string, string, string) {
				return sk.Name, sk.Reason, ""
			})}, nil
	}

	data, err := readWhole(f, h)
	if err != nil {
		return fail(openError(m.Kind, full, err))
	}
	r, err := parse(full, m.Path, data)
	if err != nil {
		return fail(err)
	}
	r.sha256 = hex.EncodeToString(h.Sum(nil))
	return r, nil
}

// readWhole reads an open manifest to EOF, writing every byte it reads into
// h, and returns those bytes. The buffer is sized once from the file's Stat,
// as os.ReadFile sizes its own: io.ReadAll grows by append from 512 bytes and
// peaked about 1.5x os.ReadFile's footprint on a 286 MiB requirements.txt.
// The stated size is an estimate, not a limit. A file that grew after Stat is
// still read to EOF and hashed whole, growing the buffer only then, so the
// parse and the hash both stay of everything the one open served.
func readWhole(f manifestFile, h io.Writer) ([]byte, error) {
	var size int
	if info, err := f.Stat(); err == nil {
		if s := info.Size(); s > 0 && int64(int(s)) == s {
			size = int(s)
		}
	}
	// One byte past the stated size, so a file that holds exactly that many
	// reaches EOF without the buffer growing.
	size++
	if size < 512 {
		size = 512
	}
	data := make([]byte, 0, size)
	for {
		n, err := f.Read(data[len(data):cap(data)])
		h.Write(data[len(data) : len(data)+n])
		data = data[:len(data)+n]
		if err != nil {
			if err == io.EOF {
				return data, nil
			}
			return nil, err
		}
		if len(data) >= cap(data) {
			d := append(data[:cap(data)], 0)
			data = d[:len(data)]
		}
	}
}

// relocate overwrites every package's location with relPath, the manifest's
// path relative to the scanned root (forward-slashed, as Walk produces it).
// Each per-manifest cataloger stamps its own Location.Path with the absolute
// filesystem path it was invoked with (npmlock.Parse and poetrylock.Parse
// take that path directly; gomod.Parse joins its directory argument with
// "go.mod"). An absolute path is specific to the machine the scan ran on and
// would make two scans of the identical tree, rooted at two different
// directories, produce different output - the opposite of what
// TestParse_PackageOrderIsDeterministic requires. It would also leak the
// scanning machine's checkout directory into --output json, making two CI
// runs' evidence incomparable, where relPath (frontend/package-lock.json) is
// exactly what a reader of D10 evidence needs. relPath is what Walk already
// computed for exactly this reason, so reuse it as the location for every
// package the manifest produced rather than deriving a second, looser
// notion of "where this came from".
//
// This is lossless today because every one of the three catalogers this
// package calls stamps exactly one Location per package, all naming the
// manifest itself. It stops being lossless the moment that is no longer
// true: a future cataloger recording more than one Location per package, or
// a location more specific than the manifest that produced it (a workspace
// member's own sub-path, say), would have every one of those locations
// silently flattened to the single manifest path here. Revisit this
// function, not just its caller, before relying on Locations having more
// than one meaningful entry.
func relocate(pkgs []pkgmeta.Package, relPath string) {
	for i := range pkgs {
		for j := range pkgs[i].Locations {
			pkgs[i].Locations[j].Path = relPath
		}
	}
}

// relocateJar is relocate's counterpart for KindJarArchive: it performs the
// same absolute-to-repo-relative rewrite, but as a PREFIX replacement rather
// than a full overwrite, so a nested entry's "!inner/path" suffix (jar.Parse
// stamped it onto Location.Path, composed with full, the absolute path
// jar.Parse was called with) survives the rewrite instead of being discarded.
// A package with no such suffix — every top-level component in the jar
// itself — ends up identical to what relocate would have produced.
func relocateJar(pkgs []pkgmeta.Package, full, relPath string) {
	for i := range pkgs {
		for j := range pkgs[i].Locations {
			if rest, ok := strings.CutPrefix(pkgs[i].Locations[j].Path, full); ok {
				pkgs[i].Locations[j].Path = relPath + rest
				continue
			}
			// Defensive fallback: jar.Parse's own Location construction
			// always starts with the path it was called with (full), so this
			// arm is not expected to be reached — but falling back to the
			// same behaviour relocate() has, rather than leaving an absolute
			// path in the output, is the safer failure mode if that ever
			// stops being true.
			pkgs[i].Locations[j].Path = relPath
		}
	}
}

// addStats folds one manifest's Stats into the running total. Every field is
// summed, never overwritten, which is what lets the Components == Cataloged
// + skips invariant survive the merge: if it holds for each manifest's own
// Stats, it holds for the sum (cyclonedx.go:16-25).
func addStats(total *cyclonedx.Stats, s cyclonedx.Stats) {
	total.Components += s.Components
	total.Cataloged += s.Cataloged
	total.SkippedNoPURL += s.SkippedNoPURL
	total.SkippedNoVersion += s.SkippedNoVersion
	total.SkippedUnsupportedEcosystem += s.SkippedUnsupportedEcosystem
}

// sortPackages orders the merged inventory by lessPackage - ecosystem, then
// name, then version, then location path - so two scans of the same tree
// cannot differ, regardless of which order Walk's manifests were dispatched
// in or which per-manifest cataloger happened to run first. sort.Slice does
// not guarantee any particular order for two elements lessPackage considers
// equal (sort.SliceStable is the one that does), so a comparator that
// silently stopped consulting one of the four keys would not necessarily
// fail loud here - see lessPackage's own tests, which check each key
// directly rather than relying on sort.Slice's tie-breaking behaviour.
func sortPackages(pkgs []pkgmeta.Package) {
	sort.Slice(pkgs, func(i, j int) bool { return lessPackage(pkgs[i], pkgs[j]) })
}

// lessPackage is the total order sortPackages sorts by: ecosystem, then
// name, then version, then the first location path. Each key is compared
// only once the keys before it have tied, so the order is total rather than
// partial - two packages differing only in Locations still sort
// deterministically instead of falling back to whatever order sort.Slice's
// algorithm happens to leave them in.
func lessPackage(a, b pkgmeta.Package) bool {
	if a.Ecosystem != b.Ecosystem {
		return a.Ecosystem < b.Ecosystem
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	if pa, pb := locationPath(a), locationPath(b); pa != pb {
		return pa < pb
	}
	// Two jar installs at one joined path are told apart by their nesting
	// levels (pkgmeta.Location.EntryPath), as the jar reader orders them.
	var ea, eb []string
	if len(a.Locations) > 0 {
		ea = a.Locations[0].EntryPath
	}
	if len(b.Locations) > 0 {
		eb = b.Locations[0].EntryPath
	}
	return slices.Compare(ea, eb) < 0
}

// locationPath returns a package's first location path, or "" if it carries
// none, so lessPackage has a stable key even for a package with an empty
// Locations slice.
func locationPath(p pkgmeta.Package) string {
	if len(p.Locations) == 0 {
		return ""
	}
	return p.Locations[0].Path
}
