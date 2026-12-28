// Package rpmdb turns an RPM installed-package database into the normalized
// inventory.
//
// Three things make this different from every cataloger before it, and all
// three are why D44 exists:
//
//   - The database is BINARY, not a text stanza file. apk and dpkg are read
//     line by line; this walks pages.
//   - The container format changed mid-lineage, and diverged again outside
//     it. RHEL 8 and older keep a BerkeleyDB hash database, RHEL 9 and newer
//     a SQLite one, and openSUSE and SLES a third (ndb, D76) that no Red Hat
//     distro uses.
//   - The record inside is the same in all of them: an RPM header blob, which
//     this file reads.
//
// What is NOT here is any lookup by name. rpm's own read-only BerkeleyDB
// backend is ~850 lines of C because `rpm -q openssl` is a point lookup and
// needs the hash index; a scanner only ever enumerates, so the index, the
// btree backend and the SQL layer are all dead weight (D44). That single
// observation is what turns a third dependency into a few hundred lines.
package rpmdb

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kun9497/assay/internal/filedigest"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// ErrHeader means one header blob could not be read. It never fails a scan on
// its own: the caller counts it and reports the package as skipped, because a
// database whose 187th record is damaged still knows about the other 186.
var ErrHeader = errors.New("unreadable rpm header")

// RPM header tags. Only the six that make a NEVRA plus its source are read —
// a header carries around ninety, and storing fields nothing looks at would
// mean deciding what "count" means for every one of them.
const (
	tagName      = 1000
	tagVersion   = 1001
	tagRelease   = 1002
	tagEpoch     = 1003
	tagArch      = 1022
	tagSourceRPM = 1044
	// tagModularityLabel (RPMTAG_MODULARITYLABEL) is a plain STRING holding
	// "name:stream:version:context", present only on packages installed from
	// a module stream (D80). Absent on every non-modular package — measured
	// 0 of 1,049 across five real images, with the tag present on exactly
	// the 13 packages whose RELEASE carries a module build marker.
	tagModularityLabel = 5096
	// The three tags that spell a package's file list (D162): file i is
	// DIRNAMES[DIRINDEXES[i]] + BASENAMES[i]. DIRINDEXES is an INT32 array
	// as long as BASENAMES; DIRNAMES carries a trailing slash. Read into
	// Result.Files, never onto the package: the image path consults them
	// for the probed application packages' locations only.
	tagDirIndexes = 1116
	tagBaseNames  = 1117
	tagDirNames   = 1118
	// The digest of each file's content as the package was built, in hex, in
	// BASENAMES' order: "" for a directory, a link, a %ghost. The algorithm
	// is one per header, and rpm leaves the tag out for its default, MD5
	// (rpm's build/files.c).
	tagFileDigests    = 1035
	tagFileDigestAlgo = 5011
)

// digestAlgos are the FILEDIGESTALGO values, OpenPGP's hash ids, this build
// can compare a file against. A header stating another states no digest
// here.
var digestAlgos = map[int32]crypto.Hash{
	1:  crypto.MD5,
	2:  crypto.SHA1,
	8:  crypto.SHA256,
	9:  crypto.SHA384,
	10: crypto.SHA512,
	11: crypto.SHA224,
}

// maxFilesPerHeader bounds a file list the way headerLimits bound the header:
// the largest real package measured carries a few thousand files, and a
// count field that claims more than a million is damage, not a package.
const maxFilesPerHeader = 1 << 20

// MaxFileListBytes bounds the file paths built from one package database,
// summed over every package in it. A path is a directory name joined to a
// file name, and the header stores each name once, so the sum grows as the
// product of two counts the file states: 2,000 names under one 10,000-byte
// directory are a 30 KB header and 20 MB of paths. The figure is D112's
// per-file one, 512 MiB; a real system's whole file list is tens of
// megabytes. A variable so a test can lower it.
var MaxFileListBytes int64 = 512 << 20

// RPM header data types. Four of the ten are enough for a NEVRA; the rest
// (NULL, CHAR, INT8, INT16, INT64, BIN) appear in real headers but never on a
// tag read here, so they are rejected at the read rather than half-decoded.
const (
	typeInt32       = 4
	typeString      = 6
	typeStringArray = 8
	typeI18NString  = 9
)

// headerLimits bound what a header is allowed to claim about itself before any
// allocation happens. A damaged length field is the one input that turns a
// parse error into an out-of-memory kill, and the caps are far above anything
// real: the largest header measured across seven images had 141 index entries
// and a 5 MB data store, and a header is a package's file list, so it grows
// with the package.
const (
	maxIndexEntries = 1 << 16 // 65,536 tags in one header
	maxDataStore    = 1 << 28 // 256 MiB of tag data
)

// header is one parsed RPM header blob, held only long enough to pull the six
// tags out of it.
type header struct {
	index []indexEntry
	data  []byte
}

// indexEntry is the 16-byte record that says where one tag's value lives.
// Offsets are relative to the start of the data store, not to the blob.
type indexEntry struct {
	tag    uint32
	typ    uint32
	offset uint32
	count  uint32
}

// parseHeader reads one header blob as it is stored in the rpmdb.
//
// The blob has NO 8-byte lead magic. That form (0x8eade801 followed by four
// reserved bytes) belongs to .rpm files and to headerExport-with-magic; what
// the database stores starts directly at the index count. Reading the stored
// form as though it had a lead consumes the first two length fields as magic
// and then indexes into nothing, which is a confident wrong answer rather than
// an error, so the shape is asserted here rather than assumed.
func parseHeader(blob []byte) (header, error) {
	if len(blob) < 8 {
		return header{}, fmt.Errorf("%w: blob is %d bytes, too short for the 8-byte prefix", ErrHeader, len(blob))
	}
	nindex := binary.BigEndian.Uint32(blob[0:4])
	hsize := binary.BigEndian.Uint32(blob[4:8])
	if nindex == 0 {
		return header{}, fmt.Errorf("%w: header claims no index entries", ErrHeader)
	}
	if nindex > maxIndexEntries {
		return header{}, fmt.Errorf("%w: header claims %d index entries", ErrHeader, nindex)
	}
	if hsize > maxDataStore {
		return header{}, fmt.Errorf("%w: header claims a %d-byte data store", ErrHeader, hsize)
	}
	// Computed in uint64 because nindex*16 overflows uint32 well below the cap
	// above on a 32-bit build, and an overflowed length compares as small
	// enough — the arithmetic itself has to be the check, not the value.
	want := 8 + uint64(nindex)*16 + uint64(hsize)
	if uint64(len(blob)) < want {
		return header{}, fmt.Errorf("%w: header claims %d bytes (%d index entries + %d data) but the blob is %d",
			ErrHeader, want, nindex, hsize, len(blob))
	}

	h := header{
		index: make([]indexEntry, 0, nindex),
		data:  blob[8+nindex*16 : 8+nindex*16+hsize],
	}
	for i := uint32(0); i < nindex; i++ {
		e := blob[8+i*16 : 8+i*16+16]
		h.index = append(h.index, indexEntry{
			tag:    binary.BigEndian.Uint32(e[0:4]),
			typ:    binary.BigEndian.Uint32(e[4:8]),
			offset: binary.BigEndian.Uint32(e[8:12]),
			count:  binary.BigEndian.Uint32(e[12:16]),
		})
	}
	return h, nil
}

// find returns the index entry for tag. The first match wins: a real header
// carries a region trailer (tag 63) and, rarely, a tag repeated between the
// immutable region and the mutable tail, and the region's copy is the one rpm
// itself trusts.
func (h header) find(tag uint32) (indexEntry, bool) {
	for _, e := range h.index {
		if e.tag == tag {
			return e, true
		}
	}
	return indexEntry{}, false
}

// str reads a STRING, I18NSTRING or STRING_ARRAY tag, returning the first
// element of the last two.
//
// Absent is not an error — SOURCERPM is genuinely missing from some records,
// and EPOCH from most — so the caller distinguishes "no such tag" from "a tag
// this build cannot read" by the bool, and only the second is worth a skip.
func (h header) str(tag uint32) (string, bool) {
	e, ok := h.find(tag)
	if !ok {
		return "", false
	}
	switch e.typ {
	case typeString, typeI18NString, typeStringArray:
	default:
		return "", false
	}
	if uint64(e.offset) >= uint64(len(h.data)) {
		return "", false
	}
	rest := h.data[e.offset:]
	// NUL-terminated inside the data store. A string that runs to the end of
	// the store without a terminator is truncated data, not a value: returning
	// the remainder would hand the matcher a package name with a megabyte of
	// somebody else's tags appended.
	for i := 0; i < len(rest); i++ {
		if rest[i] == 0 {
			return string(rest[:i]), true
		}
	}
	return "", false
}

// i32 reads an INT32 tag. Used only for EPOCH, whose absence means zero (D46)
// — which is why this returns the bool separately rather than folding a
// missing tag into a zero value the caller could not tell apart from a stored
// one.
func (h header) i32(tag uint32) (int32, bool) {
	e, ok := h.find(tag)
	if !ok || e.typ != typeInt32 || e.count == 0 {
		return 0, false
	}
	if uint64(e.offset)+4 > uint64(len(h.data)) {
		return 0, false
	}
	return int32(binary.BigEndian.Uint32(h.data[e.offset : e.offset+4])), true
}

// strArray reads a whole STRING_ARRAY tag: count NUL-terminated strings laid
// end to end. The same truncation rule as str: an element that runs off the
// data store makes the whole array unreadable rather than short.
func (h header) strArray(tag uint32) ([]string, bool) {
	e, ok := h.find(tag)
	if !ok || e.typ != typeStringArray || e.count > maxFilesPerHeader {
		return nil, false
	}
	if e.count == 0 {
		return []string{}, true
	}
	// The same bound as str: a first element at or past the end of the
	// store is not a string. Stated, not load-bearing -- an offset at the
	// end leaves an empty slice whose IndexByte fails below, so `>` reads
	// the same (an equivalent mutation, verified 2026-11-09); the bound is
	// here so the guard is the guard, not the loop's accident.
	if uint64(e.offset) >= uint64(len(h.data)) {
		return nil, false
	}
	rest := h.data[e.offset:]
	out := make([]string, 0, e.count)
	for i := uint32(0); i < e.count; i++ {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			return nil, false
		}
		out = append(out, string(rest[:j]))
		rest = rest[j+1:]
	}
	return out, true
}

// i32Array reads a whole INT32 tag.
func (h header) i32Array(tag uint32) ([]int32, bool) {
	e, ok := h.find(tag)
	if !ok || e.typ != typeInt32 || e.count > maxFilesPerHeader {
		return nil, false
	}
	if uint64(e.offset)+4*uint64(e.count) > uint64(len(h.data)) {
		return nil, false
	}
	out := make([]int32, 0, e.count)
	for i := uint32(0); i < e.count; i++ {
		off := e.offset + 4*i
		out = append(out, int32(binary.BigEndian.Uint32(h.data[off:off+4])))
	}
	return out, true
}

// fileList is a package's file list as its header stores it: file i is
// dirs[at[i]] + bases[i]. Kept in parts so that what paths would build is
// known before it is built.
type fileList struct {
	bases, dirs []string
	at          []int32
	digests     []filedigest.Digest // as long as bases, or nil for none stated
}

// size is the bytes paths would build.
func (l fileList) size() int64 {
	var n int64
	for i, b := range l.bases {
		n += int64(len(l.dirs[l.at[i]]) + len(b))
	}
	return n
}

func (l fileList) paths() []string {
	out := make([]string, 0, len(l.bases))
	for i, b := range l.bases {
		out = append(out, l.dirs[l.at[i]]+b)
	}
	return out
}

// fileListOf is the header's file list (D162), empty when the package ships no
// files or the three tags do not agree with each other: a BASENAMES without
// its DIRINDEXES, or an index past DIRNAMES, is a header this build does not
// trust for ownership, and ownership is additive information -- a location
// without an owner is still located -- so nothing is skipped or counted.
func fileListOf(h header) fileList {
	bases, ok := h.strArray(tagBaseNames)
	if !ok || len(bases) == 0 {
		return fileList{}
	}
	dirs, ok := h.strArray(tagDirNames)
	if !ok {
		return fileList{}
	}
	idx, ok := h.i32Array(tagDirIndexes)
	if !ok || len(idx) != len(bases) {
		return fileList{}
	}
	for _, d := range idx {
		if d < 0 || int(d) >= len(dirs) {
			return fileList{}
		}
	}
	return fileList{bases: bases, dirs: dirs, at: idx, digests: fileDigestsOf(h, len(bases))}
}

// fileDigestsOf is what the header states of its n files' contents, nil when
// it states nothing this build can use: no tag, an algorithm it does not
// know, or a list that is not one entry per file, which cannot be paired
// with them. An entry that is no digest of that algorithm is none stated for
// its file and costs the others nothing.
//
// Every entry kept is its own bytes in the data store, so the list grows
// with the header and needs no bound beside the store's own.
func fileDigestsOf(h header, n int) []filedigest.Digest {
	algo := crypto.MD5
	if _, ok := h.find(tagFileDigestAlgo); ok {
		// Present and unreadable is not absent: MD5 is what a missing tag
		// means, not what a damaged one does.
		id, ok := h.i32(tagFileDigestAlgo)
		if !ok {
			return nil
		}
		if algo, ok = digestAlgos[id]; !ok {
			return nil
		}
	}
	stated, ok := h.strArray(tagFileDigests)
	if !ok || len(stated) != n {
		return nil
	}
	out := make([]filedigest.Digest, n)
	for i, s := range stated {
		if b, err := hex.DecodeString(s); err == nil && len(b) == algo.Size() {
			out[i] = filedigest.Digest{Hash: algo, Sum: string(b)}
		}
	}
	return out
}

// toPackage turns one header into a normalized package.
//
// ecosystem is passed in for apkdb's and dpkgdb's reason: this function never
// sees /etc/os-release, and a cataloger that guessed its own ecosystem key
// would be inventing the release the whole lookup depends on (D6). For a RHEL
// scan it is "" today, because D43 ships no provider — the packages are
// catalogued unkeyed and the matcher reports every one of them as skipped.
func toPackage(h header, ecosystem, path string) (pkgmeta.Package, error) {
	name, ok := h.str(tagName)
	if !ok || name == "" {
		return pkgmeta.Package{}, fmt.Errorf("%w: no readable NAME tag", ErrHeader)
	}
	version, ok := h.str(tagVersion)
	if !ok {
		return pkgmeta.Package{}, fmt.Errorf("%w: package %q has no readable VERSION tag", ErrHeader, name)
	}
	release, ok := h.str(tagRelease)
	if !ok {
		return pkgmeta.Package{}, fmt.Errorf("%w: package %q has no readable RELEASE tag", ErrHeader, name)
	}

	p := pkgmeta.Package{
		Name:      name,
		Version:   evr(h, version, release),
		Type:      "rpm",
		Ecosystem: ecosystem,
		Locations: []pkgmeta.Location{{Path: path}},
	}
	// D121: read only to spell the purl. syft's rpm purl carries the
	// SOURCERPM file name verbatim as "upstream", which SourceRPMName's
	// stripped name below cannot give back.
	p.Arch, _ = h.str(tagArch)
	p.Upstream, _ = h.str(tagSourceRPM)
	// D8. SOURCERPM names the source package an advisory may be keyed on, and
	// unlike dpkg's Source: field it is a filename rather than a name, so the
	// version has to be stripped back off it. Absent means the binary is its
	// own source, which is what dpkg's absent Source: field means too — filling
	// both in rather than leaving them empty is what lets the matcher treat
	// every ecosystem the same way.
	src := sourceName(h)
	if src == "" {
		src = name
	}
	p.Source = &pkgmeta.SourcePackage{Name: src, Version: p.Version}
	// D80. Only NAME:STREAM is kept — the label's VERSION and CONTEXT differ
	// between builds of one installed stream (see Package.ModuleStream's own
	// doc). A label that does not split into at least four fields is mapped
	// to "" rather than guessed at; the matcher still refuses to judge such
	// a package, because its RELEASE carries the module marker and a module
	// build with no readable stream is reported not evaluated there.
	if label, ok := h.str(tagModularityLabel); ok {
		parts := strings.SplitN(label, ":", 4)
		if len(parts) == 4 && parts[0] != "" && parts[1] != "" {
			p.ModuleStream = parts[0] + ":" + parts[1]
		}
	}
	return p, nil
}

// evr assembles epoch:version-release, the string the RPM comparer orders.
//
// The epoch is written ONLY when it is present and non-zero, which matches how
// the advisory side is split: AlmaLinux omits it when zero (52,290 of 67,076
// fixed events) while Red Hat and Rocky always emit it, and on the installed
// side 145 of 158 real packages in almalinux:9 carry no EPOCH tag at all. D46
// puts the reconciliation in the comparer, where an absent epoch is zero on
// both sides, rather than here — normalizing one side to "0:" would make the
// two strings agree by construction and hide whether the comparer can actually
// do it.
func evr(h header, version, release string) string {
	v := version + "-" + release
	if epoch, ok := h.i32(tagEpoch); ok && epoch != 0 {
		return fmt.Sprintf("%d:%s", epoch, v)
	}
	return v
}

// sourceName strips a SOURCERPM filename back to the source package name:
// "audit-3.1.5-8.el9.src.rpm" -> "audit". The stripping itself is
// pkgmeta.SourceRPMName (D83) — shared with the cyclonedx cataloger, which
// reads the identical shape off a purl's "upstream" qualifier — so this is
// left as the thin header-reading half.
func sourceName(h header) string {
	s, ok := h.str(tagSourceRPM)
	if !ok {
		return ""
	}
	return pkgmeta.SourceRPMName(s)
}

// isPubkey reports whether a header is a gpg-pubkey row rather than an
// installed package. Every rpmdb carries 0-3 of them; they are keyring entries
// with no architecture and a SOURCERPM of "(none)", and reporting one as a
// package would put a key fingerprint in the inventory where a version belongs.
func isPubkey(h header) bool {
	name, _ := h.str(tagName)
	if name != "gpg-pubkey" {
		return false
	}
	// Checked rather than assumed: a real package named gpg-pubkey would be
	// indistinguishable by name alone, and dropping a real package is silent.
	_, hasArch := h.str(tagArch)
	return !hasArch
}

// ResolveSourceVersions sets each package's Source.Version to its source
// rpm's EVR, once the whole database has been read (2026-10-22 audit A4).
// toPackage can only give it the BINARY's EVR, which is wrong whenever a
// subpackage's version or epoch is not its SRPM's: mod_ssl 1:2.4.62 from
// httpd 2.4.62 hid every httpd fix, perl-B 1.80 from perl 4:5.32.1 never
// cleared one, npm 1:8.19.3 was compared with nodejs fixes.
//
// The version-release is the SOURCERPM filename's. The filename carries no
// epoch, so the epoch is, in order:
//  1. that of the installed package named like the source and built from the
//     same SOURCERPM: the spec's main package, which carries the spec's
//     top-level Epoch;
//  2. else the most common one (the lower on a tie) among the installed
//     packages from the same SOURCERPM whose version-release is the SRPM's:
//     a subpackage that keeps the spec's version keeps its Epoch too, and a
//     subpackage with an Epoch of its own (mod_ssl's 1) is outvoted. On 19
//     real images (2026-10-27) this matched the main package's epoch for
//     710 of 710 subpackages where the main package was installed; the
//     lowest instead of the most common got perl wrong (perl-doc is 0);
//  3. else that of the package named like the source from another build (a
//     partial update), which step 2 must outrank: an Epoch bump between the
//     two builds would otherwise lend the new build the old one's epoch;
//  4. else the binary's own, as before A4.
//
// An SPDX document can state the epoch itself, on the arch=src package a
// GENERATES edge names (pkgmeta.Package.SourceEpoch). That stands in for
// steps 2 to 4, which are guesses: mod_ssl's own epoch 1 was read as its
// httpd's although the edge said 0, and 10 of 11 findings went (review of
// 2026-12-28). A main package that states another one contradicts it, and
// the borrower is Unevaluable. An edge that states no epoch says nothing
// here, and the steps run.
//
// Azure Linux (CBL-Mariner's keys included) and Photon write no usable
// epoch in their fixed versions -- Azure always 0:, Photon none -- so for
// their keys the source version carries none at all: perl's 4 would sort
// perl-Errno, and perl itself, above every fix (branch review
// wf_8d3f5559-cf7).
//
// A SOURCERPM that does not parse leaves the binary's EVR in place.
//
// Only a package that is judged itself is a candidate (lendsEpoch). A main
// package that is not still states an epoch, and steps 2 to 4 do not read
// past it (heldBy): where they give an epoch it does not state, or it states
// a lower one too, the borrower is Unevaluable.
//
// Every candidate is drawn from the package's own ecosystem key -- one
// distro release (QA 2026-12-03 H1). An image's rpmdb is one release, so
// this changes nothing there; an SBOM may list several, and a Rocky 9
// openssl of epoch 2 built from the same SRPM file name had lent its epoch
// to Rocky 8's source, which then sorted above every Rocky 8 fix: twelve
// findings gone, exit 0, with no VEX involved. Two releases' builds of one
// SRPM name are two builds; nothing about one says what the other's spec
// carried.
//
// And from its own system (pkgmeta.Package.System, Codex review of
// 3d4d7321, 2026-12-15): two Rocky 8 systems in one SBOM are one ecosystem
// key, and an openssl of epoch 2 on one had lent its epoch to the other's
// openssl-libs, or taken the other's, by which was listed first: 36
// findings one way and 1 the other, where the two systems alone read 24
// and 0. A package of no known system (SystemUnknown) is resolved among
// the others of that kind, since nothing separates them.
//
// Where the packages one step draws on state the epoch two ways -- two
// listings of the main package from one SOURCERPM, or of one name -- no
// listing is preferred: the package that would have borrowed it is marked
// Unevaluable with both values. A main package never borrows: it is the
// source's own listing, and its epoch is its own.
func ResolveSourceVersions(pkgs []pkgmeta.Package) {
	// First seen per key. Packages sharing a name come from one spec
	// (multilib pairs, several kernels) and so share its epoch: keeping the
	// first rather than the last is an equivalent mutation on any real
	// rpmdb (verified 2026-10-27), kept only so the result never depends on
	// which copy came last.
	type build struct{ eco, name, srpm string }
	type named struct{ eco, name string }
	// The system is part of every key: see the comment above.
	scope := func(p pkgmeta.Package) string { return p.Ecosystem + "\x00" + p.System }
	epochOfBuild := make(map[build]string, len(pkgs))
	epochOfName := make(map[named]string, len(pkgs))
	// The other epoch a key was stated with, when there is one.
	otherOfBuild := map[build]string{}
	otherOfName := map[named]string{}
	siblings := make(map[named]map[string]int) // (scope, SOURCERPM) -> epoch -> count
	unjudged := map[named][]pkgmeta.Package{}
	for _, p := range pkgs {
		if !lendsEpoch(p) {
			unjudged[named{scope(p), p.Name}] = append(unjudged[named{scope(p), p.Name}], p)
			continue
		}
		e := epochPart(p.Version)
		if first, seen := epochOfName[named{scope(p), p.Name}]; !seen {
			epochOfName[named{scope(p), p.Name}] = e
		} else if !sameEpoch(first, e) {
			otherOfName[named{scope(p), p.Name}] = e
		}
		if first, seen := epochOfBuild[build{scope(p), p.Name, p.Upstream}]; !seen {
			epochOfBuild[build{scope(p), p.Name, p.Upstream}] = e
		} else if !sameEpoch(first, e) {
			otherOfBuild[build{scope(p), p.Name, p.Upstream}] = e
		}
		vr := pkgmeta.SourceRPMVersion(p.Upstream)
		if vr == "" || strings.TrimPrefix(p.Version, e+":") != vr {
			continue
		}
		srpm := named{scope(p), p.Upstream}
		if siblings[srpm] == nil {
			siblings[srpm] = map[string]int{}
		}
		// Counted as the number it is: 1 and 01 counted apart had lost to
		// fewer siblings at another epoch.
		siblings[srpm][plainEpoch(e)]++
	}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Source == nil {
			continue
		}
		vr := pkgmeta.SourceRPMVersion(p.Upstream)
		if vr == "" {
			continue
		}
		if pkgmeta.EpochlessRPMFeed(p.Ecosystem) {
			p.Source.Version = vr
			continue
		}
		own := epochPart(p.Version)
		var e string
		var ok bool
		disputed := func(a, b string) {
			if p.Unevaluable == "" {
				p.Unevaluable = fmt.Sprintf("the document lists %s, the source of %s, with epoch %s and with epoch %s (%s): "+
					"which of them this package was built from is not stated, so its source version is not known and it was compared with no advisory",
					p.Source.Name, p.Name, epochWord(a), epochWord(b), p.Upstream)
			}
		}
		if p.Name == p.Source.Name && strings.TrimPrefix(p.Version, own+":") == vr {
			// The main package of this build: the epoch is its own.
			e, ok = own, true
		}
		if !ok {
			b := build{scope(*p), p.Source.Name, p.Upstream}
			if e, ok = epochOfBuild[b]; ok {
				if other, two := otherOfBuild[b]; two {
					disputed(e, other)
				} else if p.SourceEpoch != "" && !sameEpoch(e, p.SourceEpoch) {
					// A main package listed with no epoch states none
					// (policy A: what is left out is no statement), so the
					// edge's stands. Read as epoch 0 it "contradicted" the
					// edge and the subpackage was not evaluated. A listing
					// that writes epoch 0 reads the same here and is taken
					// the same way: the two cannot be told apart at this
					// point, and a stated 0 against a stated N is the one
					// contradiction this gives up.
					if e == "" {
						e = plainEpoch(p.SourceEpoch)
					} else {
						disputed(e, p.SourceEpoch)
					}
				}
			}
		}
		settled, sameBuild := ok, false
		if !ok && p.SourceEpoch != "" {
			// As evr spells it, and still held to an unjudged main package.
			e, ok, sameBuild = plainEpoch(p.SourceEpoch), true, true
		}
		if !ok {
			e, ok = mostCommonEpoch(siblings[named{scope(*p), p.Upstream}])
			sameBuild = ok
		}
		if !ok {
			n := named{scope(*p), p.Source.Name}
			if e, ok = epochOfName[n]; ok {
				if other, two := otherOfName[n]; two {
					disputed(e, other)
				}
			}
		}
		if !ok {
			e = own
		}
		if !settled && p.Unevaluable == "" {
			p.Unevaluable = heldBy(unjudged[named{scope(*p), p.Source.Name}], *p, e, sameBuild)
		}
		if e != "" {
			vr = e + ":" + vr
		}
		p.Source.Version = vr
	}
}

// lendsEpoch reports whether p's own epoch may say what the source it
// shares with other packages has. A package the scan does not judge, because
// the document contradicts itself about it or no comparer reads its version,
// is no evidence about one it does: an openssl listed with epoch=2&epoch=1
// was not evaluated and still lent openssl-libs its epoch 2, above every
// fix, 12 findings gone where the same two values the other way round kept
// them (QA 2026-12-21, item 1). The contradiction need not be about the
// epoch: which of the two installs described the epoch belongs to is not
// known either.
//
// A subpackage left without its main package's epoch falls to the later
// steps, held to what that listing states (heldBy).
func lendsEpoch(p pkgmeta.Package) bool {
	if p.Unevaluable != "" || p.OSConflict != "" || p.AmbiguousOS {
		return false
	}
	_, err := strconv.ParseUint(epochWord(epochPart(p.Version)), 10, 32)
	return err == nil
}

// heldBy is why p, whose source the other packages place at epoch e, is not
// judged on that: one of listings, the unjudged packages named like its
// source, disputes it. "" when none does.
//
// The step-by-step order above had passed over such a listing as if the
// document held none. For mod_ssl, epoch 1, beside an httpd at epoch 0 whose
// purl repeated arch, that left mod_ssl's own epoch, above every httpd fix:
// 13 findings gone and nothing said (review of 2026-12-28). So e must be an
// epoch the listing states, and it may state none lower, which would bring
// fixes back into range: openssl listed at 1 and at 2 leaves openssl-libs
// judged at 1. One that is no number is no epoch e could be, and epochLess
// reads it as 0.
//
// sameBuild is whether e came from p's own build (step 2). A listing of
// another build then says nothing, as step 3's epoch would not have been
// asked for.
func heldBy(listings []pkgmeta.Package, p pkgmeta.Package, e string, sameBuild bool) string {
	for _, l := range listings {
		if sameBuild && l.Upstream != "" && l.Upstream != p.Upstream {
			continue
		}
		stated := append([]string{epochPart(l.Version)}, l.OtherEpochs...)
		states, lower := false, false
		for _, s := range stated {
			states = states || sameEpoch(s, e)
			lower = lower || epochLess(s, e)
		}
		if states && !lower {
			continue
		}
		slices.Sort(stated)
		for i := range stated {
			stated[i] = epochWord(stated[i])
		}
		return fmt.Sprintf("%s, the source of %s, is listed with epoch %s and is not evaluated, and the rest of the document gives epoch %s (%s): "+
			"its source version is not known and it was compared with no advisory",
			p.Source.Name, p.Name, strings.Join(slices.Compact(stated), " and "), epochWord(e), p.Upstream)
	}
	return ""
}

// plainEpoch spells an epoch as evr does: "" for 0, no leading zeros.
func plainEpoch(e string) string {
	return strings.TrimLeft(e, "0")
}

// sameEpoch compares two epochs as the numbers they are: an rpm that
// writes no epoch has epoch 0, and an SBOM may spell one "0", "00" or "01".
// Compared as text, a zlib listed as 0:1.2.11 beside one listed with no
// epoch was "two epochs", its subpackage was not evaluated with a reason
// reading "with epoch 0 and with epoch 0", and a finding main reported was
// gone (branch review, 2026-12-15). An epoch that is no number is compared
// as written.
func sameEpoch(a, b string) bool {
	ai, aerr := strconv.Atoi(epochWord(a))
	bi, berr := strconv.Atoi(epochWord(b))
	if aerr != nil || berr != nil {
		return a == b
	}
	return ai == bi
}

// epochWord spells an epoch for a reason: "" is the epoch 0 an rpm writes
// nothing for.
func epochWord(e string) string {
	if e == "" {
		return "0"
	}
	return e
}

// mostCommonEpoch is the epoch counted most often, the numerically lower on
// a tie ("" is 0), or false when there is none.
func mostCommonEpoch(counts map[string]int) (string, bool) {
	best, bestN, found := "", 0, false
	for e, n := range counts {
		if !found || n > bestN || (n == bestN && epochLess(e, best)) {
			best, bestN, found = e, n, true
		}
	}
	return best, found
}

func epochLess(a, b string) bool {
	ai, _ := strconv.Atoi(a)
	bi, _ := strconv.Atoi(b)
	return ai < bi
}

// epochPart is the epoch of an evr()-shaped version, "" when it has none
// (evr writes the epoch only when non-zero).
func epochPart(v string) string {
	if i := strings.IndexByte(v, ':'); i > 0 {
		return v[:i]
	}
	return ""
}
