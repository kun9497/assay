// Package jar turns a Java archive (.jar or .war) into the normalized
// package inventory the matcher consumes (D70). Unlike a lockfile, nothing in
// a jar names the whole archive's own dependency set up front — identity has
// to be read back out of whichever META-INF/maven/*/*/pom.properties entries
// the build tooling embedded, one per Maven artifact that went into the
// archive.
//
// A shaded (fat) jar carries every one of its dependencies' pom.properties
// alongside its own — that is how a shaded log4j is caught even though the
// outer jar's own name says nothing about it — and Spring Boot's
// BOOT-INF/lib/*.jar is an ordinary nested archive, not a special case: any
// entry ending .jar or .war is recursed into the same way.
package jar

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/filedigest"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/source"
)

// maxNestedDepth caps how many levels of jar-in-jar nesting Parse follows.
// The outer archive Parse opens is depth 0; a nested jar found inside it is
// depth 1, and so on. An entry that would be depth 4 or deeper (a jar
// found inside a jar inside a jar inside the outer one) is a counted skip
// rather than followed forever — Spring Boot's BOOT-INF/lib/*.jar is depth
// 1, so 3 levels covers every real packaging shape seen and still bounds a
// crafted or accidentally self-referential archive to a fixed amount of
// work.
const maxNestedDepth = 3

// jarLocationSeparator joins an outer archive's path with the path of a
// nested archive entry inside it, one level at a time, so a component found
// three jars deep carries every step: "app.jar!BOOT-INF/lib/inner.jar!a/b.jar".
// This is the one place that separator is spelled, so Location construction
// cannot drift between the top-level call and the recursive one.
const jarLocationSeparator = "!"

// pomPropertiesPrefix and pomPropertiesSuffix bound the entry names Parse
// reads identity from: META-INF/maven/<groupId>/<artifactId>/pom.properties.
// Matched by prefix and suffix rather than by splitting on "/" and counting
// segments, because groupId itself is a single path segment ("org.apache.commons",
// dots and all, never turned into directories) and MANIFEST.MF or a jar's own
// class files must never be mistaken for one of these no matter how a build
// tool laid out the rest of META-INF/.
const (
	pomPropertiesPrefix = "META-INF/maven/"
	pomPropertiesSuffix = "/pom.properties"
)

// Parse reads path as a Java archive and returns the Maven components its
// pom.properties entries name, recursing into nested jars and wars up to
// maxNestedDepth. Distro stays nil — a jar is not an operating system (D7).
//
// Identity comes from pom.properties ONLY (D70): a jar or war entry with none
// is a real component the scan saw and could not identify, not a package
// whose name and version can be guessed from a filename or MANIFEST.MF — a
// fabricated GAV is either a false positive against a package nobody ships or
// a false negative clearing one they do, either way silent. It is counted
// instead, the same "loud skip, not a guess" rule pom.properties missing one
// of its three required keys gets below.
//
// The archive itself is bounded before its central directory is read (D112's
// 2026-10-07 revision). The cataloger's own caps — maxNestedDepth, readEntry's
// per-entry cap and the parser's budget — bound what is read OUT of an archive, and nothing
// bounded the archive: zip.NewReader (what zip.OpenReader wraps) reads the
// whole central directory into memory, one header per entry, and a crafted
// archive carries millions of entries in a few hundred megabytes, so the
// memory committed here was proportional to a size nothing had looked at. An
// archive past source.MaxFileBytes is the same FileLimitError any over-limit
// file is, returned bare: it already names the path, and an "open <path>:" in
// front would say the path twice and dress a size refusal as an I/O failure.
//
// The size comes from the open handle rather than a Stat of the name, so the
// file measured is the file read.
func Parse(path string) ([]pkgmeta.Package, cyclonedx.Stats, error) {
	pkgs, stats, _, err := ParseNamed(path)
	return pkgs, stats, err
}

// Unidentified is one thing an archive holds that the reader counted and
// could not name as a Maven package (D196): the archive itself, a nested
// archive, or a pom.properties entry. One per unit of Stats.SkippedNoVersion,
// which until D196 was all the report had of them: 38 on keycloak, and no
// way to learn which 38.
type Unidentified struct {
	// Path is the archive the scan was given, as the caller named it.
	Path string
	// Entry is the unit inside it, each nesting level joined by the
	// location separator; empty when the unit is the archive itself.
	Entry string
	// EntryPath is Entry one element per nesting level, each the entry's
	// name as the archive at that level spells it; nil exactly when Entry
	// is empty. Entry alone is ambiguous: a zip entry may itself be named
	// "a.jar!b.jar", which joins to the string a b.jar nested inside a.jar
	// does (Codex review of db37d0c3, R5).
	EntryPath []string
	// Reason is one of the Reason constants.
	Reason string
	// Detail is the limit a ReasonPomUnreadable was over; "" when it was
	// damaged, and with every other reason.
	Detail string
}

// Why a unit has no Maven identity. A closed list: a renderer words each.
const (
	// ReasonNoPomProperties: the archive has no META-INF/maven/**/pom.properties.
	ReasonNoPomProperties = "no-pom-properties"
	// ReasonPomUnreadable: a pom.properties entry could not be read (its
	// size or checksum is not what the archive states), or was not, because it
	// is over the limit on one or the scan's on all of them (MaxPomBytes).
	ReasonPomUnreadable = "pom-properties-unreadable"
	// ReasonPomInvalid: a pom.properties the JVM itself refuses to load.
	ReasonPomInvalid = "pom-properties-invalid"
	// ReasonPomIncomplete: a pom.properties without groupId, artifactId or
	// version, or with a Maven expression where one belongs (noIdentity).
	ReasonPomIncomplete = "pom-properties-incomplete"
	// ReasonNestedUnreadable: a nested archive could not be read or is no whole zip.
	ReasonNestedUnreadable = "nested-archive-unreadable"
	// ReasonNestedTooDeep: a nested archive below the depth the reader descends to.
	ReasonNestedTooDeep = "nested-archive-too-deep"
)

// ParseNamed is Parse with each counted skip named: one Unidentified per
// unit of the returned Stats.SkippedNoVersion, in the order they were met.
func ParseNamed(path string) ([]pkgmeta.Package, cyclonedx.Stats, []Unidentified, error) {
	a, err := ReadArchive(path)
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, err
	}
	return a.Packages, a.Stats, a.Unidentified, nil
}

// Archive is everything one read of a Java archive states: its packages, its
// counts, the units it could not name, and the SHA-256 of the bytes those
// came from. One value, because until the D196 follow-up a directory scan
// took the three from three reads of the file (the packages and counts, then
// the names, then the hash), and a jar replaced during the scan was reported
// with one unidentified unit, none not evaluated and exit 0 under
// --fail-on-incomplete -- the list from one file, the count from another.
type Archive struct {
	Packages     []pkgmeta.Package
	Stats        cyclonedx.Stats
	Unidentified []Unidentified
	// SHA256 is the hex digest of the file's bytes, taken on the handle the
	// archive was parsed from, between two looks at that handle's size and
	// modification time that agreed.
	SHA256 string
}

// Consistent reports an archive whose list of unidentified units is not its
// count of them. parser.skip makes the two in one step, so this holds for
// anything ReadOpen returns; it is checked where an archive reaches a report,
// because a list that disagrees with its own count is the one shape a reader
// cannot tell from a correct one.
func (a Archive) Consistent() error {
	if len(a.Unidentified) != a.Stats.SkippedNoVersion {
		return fmt.Errorf("%d unit(s) counted as unidentified but %d named", a.Stats.SkippedNoVersion, len(a.Unidentified))
	}
	return nil
}

// File is what ReadOpen reads an archive from: an open file, read at offsets
// for its central directory and entries and once from the start for its hash.
// *os.File is one; a test substitutes a file whose contents move.
type File interface {
	io.ReaderAt
	io.ReadSeeker
	Stat() (os.FileInfo, error)
}

// ChangedError is an archive that changed while it was being read: its size
// or modification time when the read ended was not what it was when the read
// began, or the hash read a different number of bytes than the file held.
// Nothing of such a read is returned -- the packages and the hash could be of
// two different files -- and the caller reports the archive unread.
type ChangedError struct{ Path string }

func (e *ChangedError) Error() string {
	return fmt.Sprintf("%s changed while it was being read", e.Path)
}

// ReadArchive opens path and reads it once with ReadOpen, as a scan of its
// own.
func ReadArchive(path string, hashes ...string) (Archive, error) {
	f, err := os.Open(path)
	if err != nil {
		return Archive{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	return ReadOpen(f, path, hashes...)
}

// ReadOpen reads the archive f holds as a scan of its own (Scan.ReadOpen).
func ReadOpen(f File, path string, hashes ...string) (Archive, error) {
	return NewScan().ReadOpen(f, path, hashes...)
}

// ReadOpen reads the archive f holds; path is what it is called in every
// location and error. The parse reads the central directory and the entries
// at their offsets, so it does not pass over every byte, and the hash is a
// sequential read of the same handle from the start: two passes over one open
// file, never a second open. The file's size and modification time are taken
// before the first and after the second, and a change between them is a
// ChangedError -- the one change this cannot see is a rewrite that keeps both,
// which no filesystem write does short of resetting the time on purpose.
//
// hashes are the algorithms its packages' Digests hold beside SHA-256
// (filedigest.NewContent).
func (s *Scan) ReadOpen(f File, path string, hashes ...string) (Archive, error) {
	before, err := f.Stat()
	if err != nil {
		return Archive{}, fmt.Errorf("open %s: %w", path, err)
	}
	size := before.Size()
	if size > source.MaxFileBytes {
		return Archive{}, source.FileLimitError(path)
	}
	// source.OpenZip, not zip.NewReader: archive/zip believes the first end
	// record it meets in the last 64 KiB, and a truncated jar whose last entry
	// is a stored nested jar opened as that nested jar -- the application
	// itself missing, exit 0 (QA 2026-12-04 L6).
	zr, err := source.OpenZip(f, size)
	if err != nil {
		return Archive{}, fmt.Errorf("open %s: %w", path, err)
	}

	p := s.newParser(path)
	if err := p.parseArchive(zr, path, nil, 0); err != nil {
		// The budget ran out. Nothing of what was read is returned: a
		// partial inventory of an archive is the silent-partial shape every
		// other refusal here exists to avoid (D112's own reasoning for exit 2
		// over a skip), and the caller already treats a Parse error as the
		// whole archive unread.
		return Archive{}, err
	}

	// The hash is always taken now, not only when the archive named a
	// package: it is the manifest's provenance record (D120) as well as the
	// packages' digest, and a failure to take it is an error rather than an
	// empty digest -- it is the same handle the parse just read.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Archive{}, fmt.Errorf("read %s: %w", path, err)
	}
	h := filedigest.NewContent(hashes...)
	// One byte past the size the parse was held to, no more: a file that grows
	// under the hash is a ChangedError either way, and reading it to its new
	// end would read past D112's per-file limit.
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	if err != nil {
		return Archive{}, fmt.Errorf("read %s: %w", path, err)
	}
	after, err := f.Stat()
	if err != nil {
		return Archive{}, fmt.Errorf("read %s: %w", path, err)
	}
	if n != size || after.Size() != size || !after.ModTime().Equal(before.ModTime()) {
		return Archive{}, &ChangedError{Path: path}
	}
	sums := h.Sums()

	sortPackages(p.pkgs)
	// QA 2026-12-03 L3: the jar's own packages carry the jar's hash, so a
	// VEX statement scoped to one build's bytes reaches that build only. A
	// nested archive's packages carry none: their bytes are not the file's.
	stampDigests(p.pkgs, path, sums)
	return Archive{Packages: p.pkgs, Stats: p.stats, Unidentified: p.unid, SHA256: sums["sha256"]}, nil
}

// skip counts one unit the reader could not name and records which: levels
// is the unit's entry name at each nesting level below the archive, empty
// for the archive itself. The levels are carried down the recursion rather
// than recovered from the location string, which cannot be split: the
// separator is a legal character in an entry's name.
func (p *parser) skip(levels []string, reason string) {
	p.stats.SkippedNoVersion++
	u := Unidentified{Path: p.path, Reason: reason}
	if len(levels) > 0 {
		u.Entry = strings.Join(levels, jarLocationSeparator)
		u.EntryPath = append([]string(nil), levels...)
	}
	p.unid = append(p.unid, u)
}

// skipPom is skip for a pom.properties that was not read: detail is the
// limit it was over, "" when it was damaged.
func (p *parser) skipPom(levels []string, detail string) {
	p.skip(levels, ReasonPomUnreadable)
	p.unid[len(p.unid)-1].Detail = detail
}

// below is levels with name added as the next level down, in a slice of
// its own: a sibling's levels never share the backing array. Appending to
// levels in place is an equivalent mutation today (verified): the walk is
// depth-first, so a sibling overwrites a shared slot only after the entry
// before it is finished, and skip copies the levels it records. The copy
// is kept so that equivalence does not rest on the order of the walk.
func below(levels []string, name string) []string {
	return append(append(make([]string, 0, len(levels)+1), levels...), name)
}

// parser is the state of one Parse call: what it has found, and how much it
// may still inflate. One per Parse, never shared, so the budget is per
// archive -- the sum across every entry and every nested archive the call
// reads -- and two archives in one dir: scan do not spend each other's.
type parser struct {
	// path is the archive Parse opened, which every error names.
	path  string
	pkgs  []pkgmeta.Package
	stats cyclonedx.Stats
	// unid names each unit of stats.SkippedNoVersion (D196).
	unid []Unidentified
	// budget is the decompressed bytes this parse may still read, across
	// every entry at every depth (QA 2026-11-02). readEntry bounds each entry
	// at source.MaxFileBytes, and that bound alone let an archive of many
	// entries each under it inflate without limit: twelve deflated 64 MiB
	// entries in a 784 KB jar inflated 768 MiB, and at the archive cap the
	// same shape reaches hundreds of GiB. The budget starts at
	// source.MaxScanBytes -- D112's per-scan figure, which is what one target
	// may cost -- and running out of it is an error that ends the parse, not
	// a skip: the entries after it were not looked at, so the inventory is
	// not the archive's.
	budget int64
	// scan holds the budget of pom.properties, which is the scan's and not
	// this archive's.
	scan *Scan
}

func newParser(path string) *parser { return NewScan().newParser(path) }

func (s *Scan) newParser(path string) *parser {
	return &parser{path: path, budget: source.MaxScanBytes, scan: s}
}

// budgetError marks the one readEntry failure that ends the parse rather than
// counting as a skip of the entry: the callers tell it from an entry's own
// refusal by type, because an unreadable entry is that entry's problem and
// an exhausted budget is the archive's.
type budgetError struct{ err error }

func (e *budgetError) Error() string { return e.err.Error() }
func (e *budgetError) Unwrap() error { return e.err }

// parseArchive extracts every component named directly by zr's own entries
// (not by entries inside a nested jar it recurses into — those are that
// nested call's own responsibility) and recurses into every entry that looks
// like a nested archive. location is what a component or skip found directly
// in zr is attributed to: the path this call was reached at, built one
// "!nested/entry" segment per level of recursion.
//
// zr.File is read in the archive's own entry order — Parse only sorts the
// FINAL merged package list (item 6), not the order components are
// discovered in, so recursion and skip accounting stay deterministic on their
// own before that sort ever runs.
//
// levels is the same path as location, one entry name per level below the
// archive Parse opened (nil at the top): what an unidentified unit is named by.
//
// The only error returned is the budget's; it stops the walk at the entry
// that spent the last of it, at whatever depth, and is returned unwrapped
// up to Parse.
func (p *parser) parseArchive(zr *zip.Reader, location string, levels []string, depth int) error {
	sawPomProperties := false

	for _, f := range zr.File {
		switch {
		case isPomProperties(f.Name):
			sawPomProperties = true
			if err := p.addComponent(f, location, levels); err != nil {
				return err
			}

		case isNestedArchive(f.Name):
			// A nested jar that has no pom.properties of its own yet contains
			// DEEPER jars still recurses (D70's explicit carve-out) — that
			// falls out naturally here, since this switch processes every
			// entry regardless of whether this call ever sets
			// sawPomProperties.
			if err := p.recurseIntoNested(f, location, levels, depth); err != nil {
				return err
			}
		}
	}

	if !sawPomProperties {
		// This archive — outer or nested — named no Maven identity at all.
		// It was still a real thing the scan opened and looked inside, so it
		// is counted once here rather than vanishing: an archive that turns
		// out to hold nothing recognizable must look different in Stats from
		// one that was never opened.
		p.stats.Components++
		p.skip(levels, ReasonNoPomProperties)
	}
	return nil
}

// recurseIntoNested handles one zip entry that looks like a nested archive:
// enforcing the depth and size caps, reading it into memory, and recursing.
// Every refusal path here is a counted skip (Components++, SkippedNoVersion++)
// rather than a silent drop or a truncated read — "exceeding either [cap] is
// a counted skip naming the entry, never silent truncation" is D70's own
// requirement, and f.Name is what the surrounding doc comments on
// maxNestedDepth and readEntry name when explaining why a given entry
// hit one. The budget is the exception, and is returned.
//
// A successful recursion does NOT increment stats.Components for the nested
// entry itself: parseArchive's own recursive call already accounts for
// everything reachable inside it (either real components, or its own
// "sawPomProperties == false" skip if it turns out to hold none) — counting
// the entry a second time here would double it against what its contents
// already contribute.
func (p *parser) recurseIntoNested(f *zip.File, location string, levels []string, depth int) error {
	if depth+1 > maxNestedDepth {
		// f.Name is one level past maxNestedDepth from location — named in
		// this comment rather than in Stats because cyclonedx.Stats (D70's
		// fixed Parse signature) carries only counts, no per-entry detail;
		// the count itself is what reaches the report. (Since D196 the
		// entry is named beside the count: parser.skip.)
		p.stats.Components++
		p.skip(below(levels, f.Name), ReasonNestedTooDeep)
		return nil
	}

	data, err := p.readEntry(f, location)
	if err != nil {
		var be *budgetError
		if errors.As(err, &be) {
			return err
		}
		// Either the size cap refused it or the entry could not be read at
		// all (a corrupt zip stream). Either way this archive was seen and
		// could not be examined further — the same "counted, not guessed"
		// treatment as a nested archive with no pom.properties, because from
		// here nothing more can be said about what it contains.
		p.stats.Components++
		p.skip(below(levels, f.Name), ReasonNestedUnreadable)
		return nil
	}

	return p.nestedFrom(data, f.Name, location, levels, depth)
}

// nestedFrom reads a nested archive from its bytes, already bounded and
// charged by whoever read them. Shared with the stream reader (D193), so a
// nested jar is judged by one rule whichever way the outer one was read.
func (p *parser) nestedFrom(data []byte, name, location string, levels []string, depth int) error {
	// The same wholeness check as the outer archive: a damaged nested jar
	// whose own last entry is a stored jar would otherwise be read as that
	// one, and its own identity lost without a count.
	nested, err := source.OpenZip(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		// name ends .jar or .war but is not actually a readable, whole zip.
		p.stats.Components++
		p.skip(below(levels, name), ReasonNestedUnreadable)
		return nil
	}

	return p.parseArchive(nested, location+jarLocationSeparator+name, below(levels, name), depth+1)
}

// addComponent reads one META-INF/maven/*/*/pom.properties entry and, if it
// carries all three required keys, appends the Maven component it names.
// Only the budget's error is returned; every other failure is a counted skip.
func (p *parser) addComponent(f *zip.File, location string, levels []string) error {
	p.stats.Components++

	data, err := p.readEntry(f, location)
	if err != nil {
		var be *budgetError
		if errors.As(err, &be) {
			return err
		}
		// Unreadable or larger than the cap: the identity cannot be trusted,
		// so this is a skip rather than a guess — the same rule a missing key
		// gets below.
		p.skipPom(below(levels, f.Name), limitDetail(err))
		return nil
	}

	p.componentFrom(data, location, levels, below(levels, f.Name))
	return nil
}

// componentFrom is addComponent after the read: the identity one
// pom.properties' bytes state, or a counted skip. The caller has counted
// the component. unit is what a skip is named by: the entry, below levels, or
// nil for a pom.properties that is a file of its own (ReadUnpacked). Shared
// with the stream reader (D193).
func (p *parser) componentFrom(data []byte, location string, levels, unit []string) {
	p.scan.charge(int64(len(data)))
	props, err := parseProperties(data)
	if err != nil {
		// The JVM refuses this file outright (QA 2026-12-03 E2), so no tool
		// reads an identity from it: a counted skip, never the raw text.
		// (Dropping this check is an equivalent mutation, verified: a
		// refused file returns a nil map, so the missing-key skip below
		// counts it the same. It is kept so the refusal does not rest on
		// that. Since D196 it also says which of the two it was.)
		p.skip(unit, ReasonPomInvalid)
		return
	}
	groupID := props["groupId"]
	artifactID := props["artifactId"]
	version := props["version"]
	if noIdentity(groupID) || noIdentity(artifactID) || noIdentity(version) {
		// D70: never partially guess an identity from two of the three keys.
		// A pom.properties missing one is counted and skipped, not patched
		// with a fabricated value.
		p.skip(unit, ReasonPomIncomplete)
		return
	}

	p.stats.Cataloged++
	// The levels go on the location beside the joined path, from the same
	// list skip names an unidentified unit by: the joined path cannot be
	// split back into them (D201, revised 2026-12-15). Nil for the archive's
	// own package. A copy, as skip makes one: sharing levels is an equivalent
	// mutation today (verified), because below allocates every list and
	// nothing writes into one after it is made; the copy keeps that from
	// resting on it.
	loc := pkgmeta.Location{Path: location}
	if len(levels) > 0 {
		loc.EntryPath = append([]string(nil), levels...)
	}
	p.pkgs = append(p.pkgs, pkgmeta.Package{
		Name:      groupID + ":" + artifactID,
		Version:   version,
		Type:      "maven",
		Ecosystem: "Maven",
		PURL:      "pkg:maven/" + groupID + "/" + artifactID + "@" + version,
		Locations: []pkgmeta.Location{loc},
	})
}

// noIdentity reports whether a pom.properties value names nothing: it is
// absent, or it holds a Maven expression the build did not fill in
// ("${revision}"). Read as a version, an expression sorts below every number,
// and log4j-core showed 3 of its 8 findings with nothing counted.
func noIdentity(value string) bool {
	return value == "" || strings.Contains(value, "${")
}

// readEntry reads f's full decompressed content, refusing anything larger
// than source.MaxFileBytes and charging what it read to the parse's budget.
// A zip entry's declared and actual size are both attacker-controlled — a
// small compressed entry can claim, or actually inflate to, an enormous
// decompressed size (a "zip bomb").
//
// A pom.properties is held to pomLimit instead, on both checks below.
//
// The cap is the same variable the archive is checked against in Parse, not
// a constant of equal value (D112's revision): it was 512 MiB here since D61
// and D112 adopted that number for every file a scan reads, so two spellings
// of it could only ever drift apart.
//
// The cap check runs twice: once against f's declared UncompressedSize64
// before any allocation (cheap, and enough to refuse an entry that is honest
// about being oversized), and again while copying, in case the declared size
// understates what actually comes out — never silently truncated in either
// case, an oversized entry is always an error the caller turns into a
// counted skip.
//
// The budget is charged with the bytes actually read, refused entries
// included: an entry the cap refuses has still been inflated up to the cap,
// and twelve of those are the probe that found this gap. The read itself is
// bounded by the smaller of the cap and what the budget has left, so an
// archive with a kilobyte of budget left never inflates half a gigabyte to
// learn it is over. location is only for the error, which names the entry
// relative to the archive so the path is said once.
func (p *parser) readEntry(f *zip.File, location string) ([]byte, error) {
	pom := isPomProperties(f.Name)
	limit := p.limit(pom)
	if f.UncompressedSize64 > uint64(limit) {
		return nil, p.overLimit(f.Name, int64(min(f.UncompressedSize64, math.MaxInt64)), pom)
	}

	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", f.Name, err)
	}
	defer rc.Close()

	// io.LimitReader lets one byte past the bound through and then stops
	// (with a plain io.EOF, indistinguishable from a genuinely short stream)
	// rather than erroring on its own — so the length is what is checked
	// below, not whether ReadAll returned an error. Reading bound+1 rather
	// than exactly bound is what makes an entry whose actual output exceeds
	// the declared size (a lying header) still detectable instead of being
	// silently truncated to precisely the cap, and an entry that spends
	// exactly the budget's last byte tellable from one that goes past it.
	bound := min(limit, p.budget)
	data, err := io.ReadAll(io.LimitReader(rc, bound+1))
	// Charged before the error is looked at: a read archive/zip fails
	// mid-stream (a header that lies about its size) inflated everything up
	// to the failure, and an entry refused on its declared size above
	// inflated nothing, which is why that check costs nothing here.
	p.budget -= int64(len(data))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Name, err)
	}
	if p.budget < 0 {
		entry := strings.TrimPrefix(location+jarLocationSeparator+f.Name, p.path+jarLocationSeparator)
		return nil, &budgetError{source.ArchiveLimitError(p.path, entry)}
	}
	if int64(len(data)) > limit {
		return nil, p.overLimit(f.Name, int64(len(data)), pom)
	}
	return data, nil
}

// limit is the most one entry may inflate to.
func (p *parser) limit(pom bool) int64 {
	if pom {
		return p.scan.pomLimit()
	}
	return source.MaxFileBytes
}

// isPomProperties reports whether name is a Maven identity file: exactly the
// META-INF/maven/.../pom.properties shape, matched by prefix and suffix (see
// the package-level doc comment on why segment-counting is not needed).
func isPomProperties(name string) bool {
	return strings.HasPrefix(name, pomPropertiesPrefix) && strings.HasSuffix(name, pomPropertiesSuffix)
}

// isNestedArchive reports whether name looks like a jar or war to recurse
// into, case-insensitively — a build tool can write "app.WAR" on a
// case-preserving filesystem, and the archive's own entry name is whatever
// was zipped, not something this project controls.
func isNestedArchive(name string) bool {
	return source.IsJavaArchiveName(name)
}

// sortPackages orders the final component list by lessPackage so two Parse
// calls against the same archive agree, regardless of the archive's own
// entry order (dirscan's sortPackages precedent — see its own doc comment).
func sortPackages(pkgs []pkgmeta.Package) {
	sort.Slice(pkgs, func(i, j int) bool { return lessPackage(pkgs[i], pkgs[j]) })
}

// lessPackage is the total order sortPackages sorts by: name, then version,
// then the first location path. Every jar-sourced package shares Ecosystem
// "Maven", so that key would never break a tie and is left out rather than
// carried along for no effect.
func lessPackage(a, b pkgmeta.Package) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	if pa, pb := locationPath(a), locationPath(b); pa != pb {
		return pa < pb
	}
	// One path, two installs: an entry named "a.jar!b.jar" and b.jar inside
	// a.jar. Their levels order them, so the list does not depend on the
	// order the archive stored the two.
	return slices.Compare(entryPath(a), entryPath(b)) < 0
}

func locationPath(p pkgmeta.Package) string {
	if len(p.Locations) == 0 {
		return ""
	}
	return p.Locations[0].Path
}

func entryPath(p pkgmeta.Package) []string {
	if len(p.Locations) == 0 {
		return nil
	}
	return p.Locations[0].EntryPath
}
