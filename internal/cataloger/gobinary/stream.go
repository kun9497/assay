package gobinary

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime/debug"
	"sort"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// ErrNotGo is ReadStream's answer for a file that is not an ELF executable
// carrying Go build info: a C program, a shared object, a script, a
// truncated file. It is not a failure to read a Go binary.
var ErrNotGo = errors.New("not a Go binary")

// ErrNotStreamable is ReadStream's answer for a file that IS a Go binary
// whose build info a forward read cannot give: built before Go 1.18, when
// the header held pointers into the file rather than the strings, or
// carrying a module list past maxBuildInfo. The caller says the binary was
// not read; it is never the same as "not a Go binary".
var ErrNotStreamable = errors.New("Go build info cannot be read from a stream")

// ErrPacked is the answer, ReadStream's and ParseBytes's, for an ELF
// executable packed with UPX that shows no build info: its segments are
// compressed, so a Go binary and a C program look alike, and which it is
// cannot be told from the bytes. Neither ErrNotGo, which would drop a Go
// tool shipped this way without a word (gomplate's -slim images), nor
// ErrNotStreamable, which says the file is Go: a packed C program gets this
// answer too, because nothing distinguishes it.
var ErrPacked = errors.New("it is packed with UPX, and neither whether it is a Go binary nor which modules it holds can be told")

// maxBuildInfo bounds what ReadStream holds for one binary: the module list
// of the largest binary measured (grafana, 513 dependencies) is 48,794
// bytes.
const maxBuildInfo = 4 << 20

// The build-info blob, as cmd/go writes it and debug/buildinfo reads it: a
// 14-byte magic at a 16-byte-aligned address in a writable data segment,
// the pointer size, a flags byte, and -- since Go 1.18, flag 0x2 -- the
// toolchain version and the module information inline after a 32-byte
// header, each a uvarint length and the bytes.
const (
	buildInfoMagic      = "\xff Go buildinf:"
	buildInfoAlign      = 16
	buildInfoHeaderSize = 32
	flagsVersionInline  = 0x2
)

// ReadStream reads a Go binary's build info from r, the file's bytes from
// its first, reading forward only and holding at most maxBuildInfo of them.
//
// debug/buildinfo wants an io.ReaderAt, and an image layer is a tar stream
// that has none: the image probes read each candidate executable whole to
// give it one, which is why they were kept to the bin directories and why a
// binary over the per-file limit was not read at all (hashicorp/vault's
// /bin/vault is 527 MiB). Random access is needed for two things the
// stream does not need. The section headers, usually at the end of the
// file, only name the section the blob is in; the program headers at the
// start of the file say which segments are writable data, and the blob is
// found in one of them by its magic, as debug/buildinfo itself falls back
// to. And since Go 1.18 the blob carries its strings inline instead of
// pointing at them. So: the ELF header, the program headers, then each
// writable PT_LOAD segment in file order, scanned for the magic at the
// alignment the linker gives it.
//
// Every writable segment is scanned, not the first alone as the stdlib
// fallback does: in a position-independent build the blob is not in the
// first.
//
// The first aligned magic found is taken, where debug/buildinfo goes to the
// section by name. They agree on every binary measured (24 from images, 74
// built); they could differ on an externally linked binary whose C or
// pointer-carrying data, which precedes the build info there, happens to
// hold the 14 magic bytes at a 16-aligned address.
func ReadStream(r io.Reader) (goVersion, modinfo string, err error) {
	s := newStreamReader(r)
	segs, passedUnseen, packed, ok := writableSegments(s)
	if !ok {
		return "", "", ErrNotGo
	}
	blob, _, found := scanSegments(s, segs)
	if !found {
		if packed {
			return "", "", ErrPacked
		}
		if passedUnseen {
			return "", "", fmt.Errorf("%w: its program headers follow its data, so whether it is a Go binary cannot be told from a stream", ErrNotStreamable)
		}
		return "", "", ErrNotGo
	}
	goVersion, modinfo, err = decodeBlob(blob)
	switch err {
	case errPointerHeader:
		err = fmt.Errorf("%w: built before Go 1.18", ErrNotStreamable)
	case errVersionLength:
		err = fmt.Errorf("%w: the toolchain version runs past %d bytes", ErrNotStreamable, maxBuildInfo)
	case errModuleLength:
		err = fmt.Errorf("%w: the module list runs past %d bytes", ErrNotStreamable, maxBuildInfo)
	}
	return goVersion, modinfo, err
}

// heldBuildInfo is ReadStream's search over data, a whole file held in
// memory. The error is ErrNotGo when it is no ELF carrying Go build info,
// ErrPacked when UPX hides whether it is one, and otherwise says why its
// strings cannot be read, in words true of a file that was read to its end.
//
// The segments are scanned from the file's first byte again, so a program
// header table behind the data hides nothing here, and a C program whose
// table was moved there is not taken for a Go binary.
func heldBuildInfo(data []byte) (goVersion, modinfo string, err error) {
	segs, _, packed, ok := writableSegments(newStreamReader(bytes.NewReader(data)))
	if !ok {
		return "", "", ErrNotGo
	}
	s := newStreamReader(bytes.NewReader(data))
	blob, left, found := scanSegments(s, segs)
	if !found {
		if packed {
			return "", "", ErrPacked
		}
		return "", "", ErrNotGo
	}
	// The blob reaches to where the read stands, and its segment on past it
	// by left: all of that is in hand, so maxBuildInfo cuts nothing short.
	end := uint64(len(data))
	if left < end-s.pos {
		end = s.pos + left
	}
	goVersion, modinfo, err = decodeBlob(data[s.pos-uint64(len(blob)) : end])
	switch err {
	case errPointerHeader:
		// debug/buildinfo follows the pointers, and it has failed.
		err = errors.New("it is in the form used before Go 1.18, and the strings it points to could not be read")
	case errVersionLength:
		err = errors.New("the length given for the toolchain version runs past the end of its data")
	case errModuleLength:
		err = errors.New("the length given for the module list runs past the end of its data")
	}
	return goVersion, modinfo, err
}

// segment is one writable PT_LOAD: where its bytes are, where they are
// mapped, and how many the file holds.
type segment struct{ off, vaddr, size uint64 }

// writableSegments reads an ELF file's header and program headers and
// returns its writable segments in file order. passedUnseen says the read
// went past bytes of one of them to reach the table; packed, that UPX's
// header follows the table (upxLayout). ok is false for a file that is no
// ELF this reader knows.
func writableSegments(s *streamReader) (segs []segment, passedUnseen, packed, ok bool) {
	var ident [16]byte
	if !s.full(ident[:]) || string(ident[:4]) != "\x7fELF" {
		return nil, false, false, false
	}
	var order binary.ByteOrder
	switch ident[5] {
	case 1:
		order = binary.LittleEndian
	case 2:
		order = binary.BigEndian
	default:
		return nil, false, false, false
	}
	var phoff, ehsize uint64
	var phentsize, phnum int
	switch ident[4] {
	case 1: // ELFCLASS32: the header is 52 bytes
		var h [52 - 16]byte
		if !s.full(h[:]) {
			return nil, false, false, false
		}
		ehsize = 52
		phoff = uint64(order.Uint32(h[0x1c-16:]))
		phentsize = int(order.Uint16(h[0x2a-16:]))
		phnum = int(order.Uint16(h[0x2c-16:]))
		if phentsize < 32 {
			return nil, false, false, false
		}
	case 2: // ELFCLASS64: 64 bytes
		var h [64 - 16]byte
		if !s.full(h[:]) {
			return nil, false, false, false
		}
		ehsize = 64
		phoff = order.Uint64(h[0x20-16:])
		phentsize = int(order.Uint16(h[0x36-16:]))
		phnum = int(order.Uint16(h[0x38-16:]))
		if phentsize < 56 {
			return nil, false, false, false
		}
	default:
		return nil, false, false, false
	}
	// 0xffff means the real count is elsewhere (PN_XNUM); no Go linker
	// writes that many segments.
	if phnum == 0 || phnum == 0xffff || !s.skipTo(phoff) {
		return nil, false, false, false
	}
	ph := make([]byte, phentsize)
	upx := upxLayout{end: phoff + uint64(phnum)*uint64(phentsize)}
	upx.next = upx.end
	for i := 0; i < phnum; i++ {
		if !s.full(ph) {
			return nil, false, false, false
		}
		const ptLoad, pfW = 1, 2
		var seg segment
		var flags uint32
		var align uint64
		if ident[4] == 1 {
			seg = segment{off: uint64(order.Uint32(ph[4:])), vaddr: uint64(order.Uint32(ph[8:])), size: uint64(order.Uint32(ph[16:]))}
			flags = order.Uint32(ph[24:])
			align = uint64(order.Uint32(ph[28:]))
		} else {
			seg = segment{off: order.Uint64(ph[8:]), vaddr: order.Uint64(ph[16:]), size: order.Uint64(ph[32:])}
			flags = order.Uint32(ph[4:])
			align = order.Uint64(ph[48:])
		}
		if order.Uint32(ph[0:]) != ptLoad {
			upx.body(seg.off, seg.size, align)
		}
		if order.Uint32(ph[0:]) == ptLoad && flags&pfW != 0 && seg.size > 0 {
			segs = append(segs, seg)
		}
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].off < segs[j].off })

	// The program headers normally follow the ELF header at once. A file
	// whose table was moved behind its data (an ELF rewriter can leave it
	// there) has been read past its writable segments before this point,
	// and what they held cannot be scanned any more: that is a file this
	// reader cannot answer for, not one that is not a Go binary (D180
	// review). Bytes between the ELF header and the table that lie in a
	// writable segment are what was passed unseen.
	for _, seg := range segs {
		if end := seg.off + seg.size; phoff > ehsize && seg.off < phoff && end > ehsize && end >= seg.off {
			passedUnseen = true
		}
	}
	return segs, passedUnseen, upx.headerIn(s), true
}

// upxLayout works out where UPX's own header is in an executable UPX packed,
// from the program headers UPX wrote: l_info {l_checksum, l_magic, ...}
// right after the program header table, which is where its loader and its
// unpacker have it. The magic is looked for at that one offset and nowhere
// else; the four bytes elsewhere in a file say nothing about it.
//
// UPX 5 also copies the bodies of the segments it carries over besides the
// loads (PT_NOTE, which every Go binary has, and two of MIPS's) in between:
// in table order, each padded to its alignment or 8, whichever is less, and
// the last to 4 (generateElfHdr in UPX's src/p_lx_elf.cpp). A body anywhere
// else is not one UPX put there, and moves nothing. Looked for right behind
// the table alone, the header of a Go binary UPX 5 packed is missed: there
// are 100 bytes of notes before it in go2rtc's releases.
//
// Not told by this: a file whose l_info was altered to hide it, another
// packer, and a shared library, whose l_info UPX puts at the start of its
// code.
type upxLayout struct {
	end, next uint64 // the table's end, and where the next body may start
}

// body adds a segment that is no load, in table order. (One with no bytes,
// a PT_GNU_STACK, is at offset 0 and so is never at the place looked for.)
func (u *upxLayout) body(off, size, align uint64) {
	at := u.next
	if align = min(align, 8); align&(align-1) == 0 && align > 1 {
		at = (at + align - 1) &^ (align - 1)
	}
	if off == at {
		u.next = at + size
	}
}

// headerIn reports whether the magic is where the layout puts it. s stands
// at the table's end, and is not moved.
func (u *upxLayout) headerIn(s *streamReader) bool {
	at := (u.next+3)&^3 + 4 - u.end // past l_checksum, from the table's end
	// A size that wraps puts next before end, and at past any page, where
	// int(at) is negative. (Between a page and that, Peek itself refuses.)
	if at > upxPeek-4 {
		return false
	}
	b, _ := s.r.Peek(int(at) + 4)
	return len(b) == int(at)+4 && string(b[at:]) == "UPX!"
}

// upxPeek is how far past the program header table UPX's header is looked
// for: a page. What stands before it is a note or two, a few hundred bytes.
const upxPeek = 4 << 10

// scanSegments scans each segment for the build-info blob and returns the
// first one found, as findBlob gives it, and how many bytes of its segment
// lie past it unread.
func scanSegments(s *streamReader, segs []segment) (blob []byte, left uint64, found bool) {
	for _, seg := range segs {
		end := seg.off + seg.size
		if end < seg.off {
			// A size that wraps: read to the end of the file.
			end = ^uint64(0)
		}
		// A segment that starts before where the read already is overlaps
		// one already scanned, or the headers: what is left of it is
		// scanned from here.
		start := seg.off
		if start < s.pos {
			if end <= s.pos {
				continue
			}
			start = s.pos
		}
		if !s.skipTo(start) {
			break
		}
		if blob, ok := s.findBlob(end-start, seg.vaddr+(start-seg.off)); ok {
			return blob, end - s.pos, true
		}
	}
	return nil, 0, false
}

// What can be wrong with a blob's strings. Whoever had the blob says it in
// words of its own: a length past the end means one thing of a stream read
// up to a bound and another of a whole file.
var (
	errPointerHeader = errors.New("the header holds pointers, not the strings")
	errVersionLength = errors.New("the toolchain version's length runs past the blob")
	errModuleLength  = errors.New("the module list's length runs past the blob")
)

// decodeBlob reads the version and module strings out of a blob that
// starts at the magic. A blob without the inline flag is a Go binary this
// reader cannot finish.
func decodeBlob(blob []byte) (string, string, error) {
	if len(blob) < buildInfoHeaderSize {
		return "", "", ErrNotGo
	}
	if blob[15]&flagsVersionInline == 0 {
		return "", "", errPointerHeader
	}
	rest := blob[buildInfoHeaderSize:]
	vers, rest, ok := decodeString(rest)
	if !ok {
		return "", "", errVersionLength
	}
	mod, _, ok := decodeString(rest)
	if !ok {
		return "", "", errModuleLength
	}
	if vers == "" {
		return "", "", ErrNotGo
	}
	// The module information sits between two 16-byte sentinels, as
	// debug/buildinfo strips them; without them the binary carries none.
	if len(mod) >= 33 && mod[len(mod)-17] == '\n' {
		mod = mod[16 : len(mod)-16]
	} else {
		mod = ""
	}
	return vers, mod, nil
}

func decodeString(b []byte) (string, []byte, bool) {
	n, w := binary.Uvarint(b)
	if w <= 0 || n > uint64(len(b)-w) {
		return "", nil, false
	}
	return string(b[w : uint64(w)+n]), b[uint64(w)+n:], true
}

// streamReader is a forward-only reader that knows its offset.
type streamReader struct {
	r   *bufio.Reader
	pos uint64
	// buf is findBlob's chunk, allocated once: a crafted header naming
	// tens of thousands of segments cost a fresh 64 KiB for each.
	buf []byte
}

func newStreamReader(r io.Reader) *streamReader {
	return &streamReader{r: bufio.NewReaderSize(r, upxPeek)}
}

func (s *streamReader) full(b []byte) bool {
	n, err := io.ReadFull(s.r, b)
	s.pos += uint64(n)
	return err == nil
}

func (s *streamReader) skipTo(off uint64) bool {
	// A distance past int64 is no offset in any file; converted, it went
	// negative, CopyN copied nothing and reported success, and the bytes
	// where the read stood were taken for what was asked for.
	if off < s.pos || off-s.pos > math.MaxInt64 {
		return false
	}
	n, err := io.CopyN(io.Discard, s.r, int64(off-s.pos))
	s.pos += uint64(n)
	return err == nil
}

// findBlob scans the next size bytes, which the image maps at vaddr, for
// the magic at a buildInfoAlign-aligned address, and returns what follows
// it: up to maxBuildInfo bytes, or to the end of the segment. A chunk at a
// time, keeping only the tail a magic could straddle.
func (s *streamReader) findBlob(size, vaddr uint64) ([]byte, bool) {
	const chunk = 64 << 10
	magic := []byte(buildInfoMagic)
	if s.buf == nil {
		s.buf = make([]byte, 0, chunk+len(magic))
	}
	buf := s.buf[:0]
	var base uint64 // offset within the segment of buf[0]
	for remaining := size; ; {
		// Search what is held.
		for from := 0; ; {
			i := bytes.Index(buf[from:], magic)
			if i < 0 {
				break
			}
			at := from + i
			if (vaddr+base+uint64(at))%buildInfoAlign != 0 {
				from = at + 1
				continue
			}
			blob := append([]byte(nil), buf[at:]...)
			want := uint64(maxBuildInfo)
			if want > uint64(len(blob))+remaining {
				want = uint64(len(blob)) + remaining
			}
			if want > uint64(len(blob)) {
				rest := make([]byte, want-uint64(len(blob)))
				n, _ := io.ReadFull(s.r, rest)
				s.pos += uint64(n)
				blob = append(blob, rest[:n]...)
			}
			return blob, true
		}
		if remaining == 0 {
			return nil, false
		}
		// Keep the tail, read the next chunk.
		keep := len(magic) - 1
		if keep > len(buf) {
			keep = len(buf)
		}
		base += uint64(len(buf) - keep)
		copy(buf, buf[len(buf)-keep:])
		buf = buf[:keep]
		n := uint64(chunk)
		if n > remaining {
			n = remaining
		}
		got, err := io.ReadFull(s.r, buf[keep:keep+int(n)])
		s.pos += uint64(got)
		buf = buf[:keep+got]
		remaining -= uint64(got)
		if err != nil {
			remaining = 0
		}
	}
}

// ParseInfo is ParseBytes for build info ReadStream read: the toolchain
// version and the module information of a binary located at path inside an
// image. One rule for what a binary's module list becomes, however it was
// read: an unstamped main module is not a counted skip, for ParseBytes's
// reason.
// ownMain is ParseBytes's: the binary is not an OS package's, so its
// unversioned main module is counted (D183).
func ParseInfo(goVersion, modinfo, path string, ownMain bool) (pkgmeta.Target, cyclonedx.Stats, error) {
	bi, err := infoOf(goVersion, modinfo)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf("read Go build info from %s: %w", path, err)
	}
	t, s := inventory(bi, path, ownMain)
	return t, s, nil
}

// infoOf is the build info a decoded blob's two strings state.
func infoOf(goVersion, modinfo string) (*debug.BuildInfo, error) {
	bi := &debug.BuildInfo{}
	if modinfo != "" {
		parsed, err := debug.ParseBuildInfo(modinfo)
		if err != nil {
			return nil, err
		}
		bi = parsed
	}
	// The module information repeats the toolchain version only for
	// binaries built by go1.18 or later with it; the blob's own string is
	// the authority, as in debug/buildinfo.
	bi.GoVersion = goVersion
	return bi, nil
}

// UnversionedMain returns the main module's path when the build info states
// one and gives it no version ("(devel)", or none), and "" otherwise: the
// name a scan gives to the module it could not compare (D183). modinfo is
// what ReadStream returned.
func UnversionedMain(modinfo string) string {
	bi, err := debug.ParseBuildInfo(modinfo)
	if err != nil {
		return ""
	}
	return unversionedMain(bi)
}

// UnversionedMainOf is UnversionedMain for a binary held whole.
func UnversionedMainOf(data []byte) string {
	bi, err := readHeld(data)
	if err != nil {
		return ""
	}
	return unversionedMain(bi)
}

func unversionedMain(bi *debug.BuildInfo) string {
	if bi.Main.Path == "" || !isUnversioned(bi.Main.Version) {
		return ""
	}
	return bi.Main.Path
}
