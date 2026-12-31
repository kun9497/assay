package jar

import (
	"bufio"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/maphash"
	"io"
	"sort"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/filedigest"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/source"
)

// D193: a Java archive read from a stream that cannot be rewound.
//
// An image layer is a tar read once from front to back, and a jar in it may
// be a hundred megabytes; holding each one whole to hand to Parse would
// charge an image's every jar to the scan's budget (D112) and fail the scan,
// its OS verdict included, on an image with two gigabytes of them. A zip can
// be read forward instead: every entry is preceded by a local header that
// says what it is, and the central directory, which is what a JVM reads,
// follows the last entry. ReadStream walks the local headers, keeps what
// Parse would have read (each pom.properties; each nested archive, held one
// at a time and read by Parse's own rules), and then holds what it kept to
// the central directory: an entry the directory does not list is not in the
// archive a JVM sees, and one it lists that the walk never met means the walk
// did not read the archive.
//
// An archive the walk cannot read front to back is reported unreadable with
// the reason, never as an archive with no identity: one that does not begin
// with a local header (a launch script in front of it), a stored entry whose
// size is only written after it, a directory that names an entry the walk
// did not see, or a stream that ends before the end record.

// StreamResult is what ReadStream found. Unreadable is why the archive could
// not be read, and when it is set the rest is empty: a partial inventory of
// an archive is the silent-partial shape Parse refuses too.
type StreamResult struct {
	Packages []pkgmeta.Package
	Stats    cyclonedx.Stats
	// Unidentified names each unit of Stats.SkippedNoVersion (D196).
	Unidentified []Unidentified
	Unreadable   string
	// SHA256 is the archive's own hash, in hex, when it was read.
	SHA256 string
	// Hashes is every hash of the archive that was asked for, SHA256's
	// included.
	Hashes map[string]string
}

const (
	sigLocal      = 0x04034b50
	sigCentral    = 0x02014b50
	sigEnd        = 0x06054b50
	sigEnd64      = 0x06064b50
	sigEnd64Loc   = 0x07064b50
	sigDescriptor = 0x08074b50

	flagEncrypted  = 0x1
	flagDescriptor = 0x8

	methodStored  = 0
	methodDeflate = 8
)

// countReader counts what is read through it, and reads a byte at a time
// for compress/flate, which then takes no more of the stream than the
// deflate data it is given.
type countReader struct {
	r *bufio.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// kept is what one local entry contributed, set aside until the central
// directory says whether the entry is in the archive.
type kept struct {
	pkgs  []pkgmeta.Package
	stats cyclonedx.Stats
	unid  []Unidentified
	pom   bool
}

// MaxStreamEntries and MaxStreamKept bound what one archive may make the
// walk remember before its central directory is reached: a record per local
// entry, and what each pom.properties and nested archive contributed. The
// largest jars built hold a few hundred thousand entries and a few hundred
// libraries; a layer of bare local headers compresses a thousandfold, and
// without a bound a few megabytes of it were gigabytes of heap (D193
// review). Variables so a test can lower them.
var (
	MaxStreamEntries = 1 << 20
	MaxStreamKept    = 1 << 16
)

// localRec is what the walk remembers of one local entry: where it stood,
// a keyed hash of what it said it was, and what it contributed.
type localRec struct {
	off    int64
	sum    uint64
	keep   int32 // index into the walk's kept list, -1 for an entry nothing was kept of
	listed bool
}

// entrySum hashes the facts a local entry and its central directory record
// both state. A JVM reads an entry by the directory's name, method and
// sizes; the walk read it by the local header's. Where the two disagree the
// walk did not read what a JVM would, and says so rather than guess (D193
// review: a pom.properties only one of them called a pom.properties, and one
// whose local size stopped short of the version a JVM reads). The seed is
// made per archive, so no archive can be written to collide.
func entrySum(seed maphash.Seed, name []byte, method uint16, crc uint32, csize, usize int64) uint64 {
	var h maphash.Hash
	h.SetSeed(seed)
	var b [22]byte
	binary.LittleEndian.PutUint16(b[0:], method)
	binary.LittleEndian.PutUint32(b[2:], crc)
	binary.LittleEndian.PutUint64(b[6:], uint64(csize))
	binary.LittleEndian.PutUint64(b[14:], uint64(usize))
	h.Write(b[:])
	h.Write(name)
	return h.Sum64()
}

// errUnreadable carries the reason an archive cannot be read as a stream.
type errUnreadable struct{ why string }

func (e *errUnreadable) Error() string { return e.why }

func unreadable(format string, args ...any) error {
	return &errUnreadable{fmt.Sprintf(format, args...)}
}

// ReadStream reads r as a scan of its own (Scan.ReadStream).
func ReadStream(r io.Reader, path string) StreamResult { return NewScan().ReadStream(r, path) }

// ReadStream reads the Java archive r, located at path, forward. path names
// the archive in every package's location, as Parse's argument does.
//
// hashes are the algorithms Hashes holds beside SHA-256.
func (s *Scan) ReadStream(r io.Reader, path string, hashes ...string) StreamResult {
	p := s.newParser(path)
	sum := filedigest.NewContent(hashes...)
	entries, err := p.walk(&countReader{r: bufio.NewReaderSize(io.TeeReader(r, sum), 64<<10)}, path)
	if err != nil {
		return StreamResult{Unreadable: err.Error()}
	}
	saw := false
	for _, k := range entries {
		p.pkgs = append(p.pkgs, k.pkgs...)
		p.stats.Components += k.stats.Components
		p.stats.Cataloged += k.stats.Cataloged
		p.stats.SkippedNoVersion += k.stats.SkippedNoVersion
		p.unid = append(p.unid, k.unid...)
		saw = saw || k.pom
	}
	if !saw {
		// parseArchive's rule: an archive with no pom.properties of its own
		// is one thing the scan opened and could not name.
		p.stats.Components++
		p.skip(nil, ReasonNoPomProperties)
	}
	sortPackages(p.pkgs)
	// The walk ends at the stream's end, so the hash is the whole file's.
	sums := sum.Sums()
	res := StreamResult{Packages: p.pkgs, Stats: p.stats, Unidentified: p.unid, SHA256: sums["sha256"], Hashes: sums}
	res.Stamp(path)
	return res
}

// Stamp gives the archive's own packages the archive's hashes, as Parse does
// (QA 2026-12-03 L3): a VEX statement scoped to one build's bytes reaches
// that build. A nested archive's packages carry none. It is a method
// because Package.Digests does not survive the JSON a result is carried in
// between the layer pass and the catalog, and the caller stamps again.
func (s *StreamResult) Stamp(path string) {
	stampDigests(s.Packages, path, s.Hashes)
}

func stampDigests(pkgs []pkgmeta.Package, path string, hashes map[string]string) {
	if len(hashes) == 0 {
		return
	}
	for i := range pkgs {
		if len(pkgs[i].Locations) > 0 && pkgs[i].Locations[0].Path == path {
			pkgs[i].Digests = hashes
		}
	}
}

// walk reads the archive and returns what the entries its central directory
// lists contributed, in the order they stand in the file.
func (p *parser) walk(cr *countReader, path string) ([]kept, error) {
	seed := maphash.MakeSeed()
	var locals []localRec
	var keeps []kept
	for {
		at := cr.n
		sig, err := readU32(cr)
		if err != nil {
			if at == 0 && err == io.EOF {
				return nil, unreadable("it is empty")
			}
			if at == 0 {
				return nil, unreadable("it is too short to be a zip archive")
			}
			return nil, unreadable("it ends before its central directory (truncated)")
		}
		switch {
		case sig == sigLocal:
			if len(locals) >= MaxStreamEntries {
				return nil, unreadable("it holds more than %d entries", MaxStreamEntries)
			}
			k, wanted, sum, err := p.localEntry(cr, path, seed)
			if err != nil {
				return nil, err
			}
			rec := localRec{off: at, sum: sum, keep: -1}
			if wanted {
				if len(keeps) >= MaxStreamKept {
					return nil, unreadable("it holds more than %d pom.properties and nested archives", MaxStreamKept)
				}
				rec.keep = int32(len(keeps))
				keeps = append(keeps, k)
			}
			locals = append(locals, rec)
			continue
		case sig == sigCentral || sig == sigEnd || sig == sigEnd64:
			if err := centralDirectory(cr, sig, seed, locals); err != nil {
				return nil, err
			}
			var out []kept
			for _, l := range locals {
				if l.listed && l.keep >= 0 {
					out = append(out, keeps[l.keep])
				}
			}
			return out, nil
		case at == 0:
			return nil, unreadable("it does not begin with a zip entry (a launch script or other data in front of the archive)")
		}
		return nil, unreadable("unexpected data where an entry or the central directory should be, at byte %d", at)
	}
}

// localEntry reads one entry, its header's signature already consumed, and
// leaves the stream at the next record. wanted says whether the entry is
// one the reader keeps something of; sum is entrySum of what the entry
// turned out to be.
func (p *parser) localEntry(cr *countReader, path string, seed maphash.Seed) (k kept, wanted bool, sum uint64, err error) {
	var h [26]byte
	if _, err := io.ReadFull(cr, h[:]); err != nil {
		return kept{}, false, 0, unreadable("it ends inside an entry's header (truncated)")
	}
	flags := binary.LittleEndian.Uint16(h[2:])
	method := binary.LittleEndian.Uint16(h[4:])
	crc := binary.LittleEndian.Uint32(h[10:])
	csize := int64(binary.LittleEndian.Uint32(h[14:]))
	usize := int64(binary.LittleEndian.Uint32(h[18:]))
	nameLen := int(binary.LittleEndian.Uint16(h[22:]))
	extraLen := int(binary.LittleEndian.Uint16(h[24:]))
	rest := make([]byte, nameLen+extraLen)
	if _, err := io.ReadFull(cr, rest); err != nil {
		return kept{}, false, 0, unreadable("it ends inside an entry's header (truncated)")
	}
	name := string(rest[:nameLen])
	if csize == 0xffffffff || usize == 0xffffffff {
		// zip64: the local header's extra field carries both sizes.
		u, c, ok := zip64Sizes(rest[nameLen:])
		if !ok {
			return kept{}, false, 0, unreadable("entry %s declares zip64 sizes and carries none", name)
		}
		usize, csize = u, c
	}

	wanted = isPomProperties(name) || isNestedArchive(name)
	k.pom = isPomProperties(name)
	before, statsBefore, unidBefore := len(p.pkgs), p.stats, len(p.unid)
	// take makes of a wanted entry what parseArchive makes of it, once its
	// sizes and checksum are known.
	take := func(data []byte, readErr error) error {
		if !wanted {
			return nil
		}
		var be *budgetError
		if errors.As(readErr, &be) {
			return unreadable("%s", readErr.Error())
		}
		if readErr == nil && (int64(len(data)) != usize || crc32.ChecksumIEEE(data) != crc) {
			// archive/zip refuses the entry at its last byte for the same
			// two reasons, and Parse counts it as it counts any entry it
			// could not read.
			readErr = fmt.Errorf("%s does not have the size and checksum it states", name)
		}
		switch {
		case k.pom:
			p.stats.Components++
			if readErr != nil {
				p.skipPom(below(nil, name), limitDetail(readErr))
			} else {
				p.componentFrom(data, path, nil, below(nil, name))
			}
		case readErr != nil:
			// A nested archive that could not be read: seen, not examined.
			p.stats.Components++
			p.skip(below(nil, name), ReasonNestedUnreadable)
		default:
			if err := p.nestedFrom(data, name, path, nil, 0); err != nil {
				return unreadable("%s", err.Error())
			}
		}
		return nil
	}
	finish := func() (kept, bool, uint64, error) {
		k.pkgs = append([]pkgmeta.Package(nil), p.pkgs[before:]...)
		p.pkgs = p.pkgs[:before]
		k.stats = cyclonedx.Stats{
			Components:       p.stats.Components - statsBefore.Components,
			Cataloged:        p.stats.Cataloged - statsBefore.Cataloged,
			SkippedNoVersion: p.stats.SkippedNoVersion - statsBefore.SkippedNoVersion,
		}
		p.stats = statsBefore
		k.unid = append([]Unidentified(nil), p.unid[unidBefore:]...)
		p.unid = p.unid[:unidBefore]
		return k, wanted, entrySum(seed, rest[:nameLen], method, crc, csize, usize), nil
	}

	if flags&flagDescriptor == 0 {
		// The sizes are in the header: the entry's data is exactly csize
		// bytes, whatever is done with them.
		lr := &io.LimitedReader{R: cr, N: csize}
		var data []byte
		var readErr error
		if wanted {
			// An encrypted entry needs no rule of its own: its bytes do not
			// have the checksum the header states for its content, and it
			// is counted as archive/zip, which reads it the same way, has
			// Parse count it.
			switch {
			case usize > p.limit(k.pom):
				// readEntry's first check: what the header states is
				// enough to refuse it, and none of it is read.
				readErr = p.overLimit(name, usize, k.pom)
			case method == methodStored:
				data, _, readErr = p.readBounded(lr, name, path, k.pom)
			case method == methodDeflate:
				fr := flate.NewReader(lr)
				data, _, readErr = p.readBounded(fr, name, path, k.pom)
				fr.Close()
			default:
				readErr = fmt.Errorf("%s is compressed by method %d", name, method)
			}
		}
		if err := take(data, readErr); err != nil {
			return kept{}, false, 0, err
		}
		// lr.N is what names the entry in the reason. Without it a stream
		// that ends here is still unreadable, at the next record's
		// signature (mutation: an equivalent in the verdict, not in what the
		// reader is told).
		if _, err := io.Copy(io.Discard, lr); err != nil || lr.N != 0 {
			return kept{}, false, 0, unreadable("it ends inside entry %s (truncated)", name)
		}
		return finish()
	}

	// The sizes follow the data. A deflate stream says where it ends, so the
	// entry is inflated to find the next record, kept or not; a stored one
	// does not, and nothing short of the central directory says where it
	// stops.
	if method != methodDeflate || flags&flagEncrypted != 0 {
		return kept{}, false, 0, unreadable("entry %s is stored with its size written after it, which cannot be read forward", name)
	}
	start := cr.n
	fr := flate.NewReader(cr)
	var data []byte
	var taken int64
	var readErr error
	if wanted {
		data, taken, readErr = p.readBounded(fr, name, path, k.pom)
	}
	// Whatever was not taken is inflated and dropped, under the archive's
	// budget: this is where a small entry that inflates without end stops.
	n, copyErr := io.Copy(io.Discard, io.LimitReader(fr, p.budget+1))
	fr.Close()
	p.budget -= n
	if p.budget < 0 {
		return kept{}, false, 0, unreadable("%s", source.ArchiveLimitError(p.path, name).Error())
	}
	if copyErr != nil {
		return kept{}, false, 0, unreadable("entry %s does not inflate, so where it ends cannot be told", name)
	}
	// taken, not len(data): an entry refused for its size was still read
	// that far, and counting it short made its descriptor look wrong and the
	// whole archive unreadable where Parse counts one skip (D193 review).
	csize, usize = cr.n-start, taken+n
	if crc, err = skipDescriptor(cr, csize, usize); err != nil {
		return kept{}, false, 0, unreadable("entry %s: %s", name, err.Error())
	}
	if err := take(data, readErr); err != nil {
		return kept{}, false, 0, err
	}
	return finish()
}

// readBounded is readEntry for a reader: the whole content, refused past the
// cap an entry of its kind has, charged to the archive's budget. The count is
// what was read of r, returned or not.
func (p *parser) readBounded(r io.Reader, name, location string, pom bool) ([]byte, int64, error) {
	limit := p.limit(pom)
	bound := min(limit, p.budget)
	data, err := io.ReadAll(io.LimitReader(r, bound+1))
	n := int64(len(data))
	p.budget -= n
	if err != nil {
		return nil, n, fmt.Errorf("read %s: %w", name, err)
	}
	if p.budget < 0 {
		return nil, n, &budgetError{source.ArchiveLimitError(p.path, name)}
	}
	if n > limit {
		return nil, n, p.overLimit(name, n, pom)
	}
	return data, n, nil
}

// skipDescriptor reads the data descriptor that follows an entry whose
// data was csize bytes and inflated to usize, and returns the checksum it
// states: an optional signature, the checksum, and the two sizes as 32-bit
// or, for zip64, 64-bit numbers. Which of the two it is, is told by which
// one states the sizes that were read. Both can only where the entry is
// empty and the descriptor wide: read narrow, a wide one's first eight bytes
// are the compressed size and the zero above it, but for a narrow one to
// read wide the eight bytes after it would have to be zero, and a record's
// signature stands there.
func skipDescriptor(cr *countReader, csize, usize int64) (uint32, error) {
	head, err := cr.r.Peek(4)
	if err != nil {
		return 0, errors.New("the archive ends before its data descriptor (truncated)")
	}
	if binary.LittleEndian.Uint32(head) == sigDescriptor {
		io.CopyN(io.Discard, cr, 4)
	}
	crc, err := readU32(cr)
	if err != nil {
		return 0, errors.New("the archive ends inside its data descriptor (truncated)")
	}
	sizes, _ := cr.r.Peek(16)
	narrow := len(sizes) >= 8 && csize <= 0xffffffff && usize <= 0xffffffff &&
		int64(binary.LittleEndian.Uint32(sizes)) == csize && int64(binary.LittleEndian.Uint32(sizes[4:])) == usize
	wide := len(sizes) >= 16 && int64(binary.LittleEndian.Uint64(sizes)) == csize && int64(binary.LittleEndian.Uint64(sizes[8:])) == usize
	if narrow && wide {
		narrow = false
	}
	switch {
	case narrow:
		io.CopyN(io.Discard, cr, 8)
	case wide:
		io.CopyN(io.Discard, cr, 16)
	default:
		return 0, errors.New("its data descriptor does not state the sizes that were read")
	}
	return crc, nil
}

// centralDirectory reads the central directory, whose first signature is
// already consumed, through the end record, and marks in locals the entries
// it lists. It holds the directory to what the walk read, and the end record
// to the directory:
//
//   - a record names an entry by where its local header stands; one that
//     names a place no entry began, or one entry twice, or an entry whose
//     name, method, sizes or checksum are not the ones the walk read, is an
//     archive a JVM would read differently than the walk did;
//   - the end record says where the directory starts, how long it is and how
//     many records it holds, and that is the directory a JVM reads: records
//     outside it are not in the archive (D193 review);
//   - the stream must end where the end record does. Bytes after it are the
//     mark of a damaged or doctored archive, which the whole-file reader
//     refuses for the same reason (source.OpenZip).
func centralDirectory(cr *countReader, sig uint32, seed maphash.Seed, locals []localRec) error {
	start := cr.n - 4
	var count int64
	recordsEnd := int64(-1) // where the records stopped, once something else began
	end64At := int64(-1)
	var n64, size64, off64 int64
	located := false
	for {
		at := cr.n - 4
		switch sig {
		case sigCentral:
			if recordsEnd >= 0 {
				return unreadable("a central directory record follows its zip64 end record")
			}
			var h [42]byte
			if _, err := io.ReadFull(cr, h[:]); err != nil {
				return unreadable("it ends inside its central directory (truncated)")
			}
			method := binary.LittleEndian.Uint16(h[6:])
			crc := binary.LittleEndian.Uint32(h[12:])
			csize := int64(binary.LittleEndian.Uint32(h[16:]))
			usize := int64(binary.LittleEndian.Uint32(h[20:]))
			nameLen := int(binary.LittleEndian.Uint16(h[24:]))
			extraLen := int(binary.LittleEndian.Uint16(h[26:]))
			commentLen := int(binary.LittleEndian.Uint16(h[28:]))
			offset := int64(binary.LittleEndian.Uint32(h[38:]))
			rest := make([]byte, nameLen+extraLen+commentLen)
			if _, err := io.ReadFull(cr, rest); err != nil {
				return unreadable("it ends inside its central directory (truncated)")
			}
			if usize == 0xffffffff || csize == 0xffffffff || offset == 0xffffffff {
				ok := zip64Central(rest[nameLen:nameLen+extraLen], &usize, &csize, &offset)
				if !ok {
					return unreadable("its central directory declares zip64 values and carries none")
				}
			}
			i := sort.Search(len(locals), func(i int) bool { return locals[i].off >= offset })
			switch {
			case i == len(locals) || locals[i].off != offset:
				return unreadable("its central directory lists an entry that is not where it says (byte %d)", offset)
			case locals[i].listed:
				return unreadable("its central directory lists the entry at byte %d twice", offset)
			case locals[i].sum != entrySum(seed, rest[:nameLen], method, crc, csize, usize):
				return unreadable("its central directory and the entry at byte %d disagree on the entry's name, method, size or checksum", offset)
			}
			locals[i].listed = true
			count++
		case sigEnd64:
			if recordsEnd >= 0 {
				return unreadable("it has two zip64 end records")
			}
			recordsEnd, end64At = at, at
			var n [8]byte
			if _, err := io.ReadFull(cr, n[:]); err != nil {
				return unreadable("it ends inside its zip64 end record (truncated)")
			}
			size := binary.LittleEndian.Uint64(n[:])
			if size < 44 || size > 1<<20 {
				return unreadable("its zip64 end record claims %d bytes", size)
			}
			body := make([]byte, size)
			if _, err := io.ReadFull(cr, body); err != nil {
				return unreadable("it ends inside its zip64 end record (truncated)")
			}
			n64 = int64(binary.LittleEndian.Uint64(body[20:]))
			size64 = int64(binary.LittleEndian.Uint64(body[28:]))
			off64 = int64(binary.LittleEndian.Uint64(body[36:]))
		case sigEnd64Loc:
			var l [16]byte
			if _, err := io.ReadFull(cr, l[:]); err != nil {
				return unreadable("it ends inside its zip64 end locator (truncated)")
			}
			if located || end64At < 0 || int64(binary.LittleEndian.Uint64(l[4:])) != end64At {
				return unreadable("its zip64 end locator does not point at its zip64 end record")
			}
			located = true
		case sigEnd:
			if end64At >= 0 && !located {
				return unreadable("its zip64 end record has no locator")
			}
			if recordsEnd < 0 {
				recordsEnd = at
			}
			var h [18]byte
			if _, err := io.ReadFull(cr, h[:]); err != nil {
				return unreadable("it ends inside its end record (truncated)")
			}
			n := int64(binary.LittleEndian.Uint16(h[6:]))
			size := int64(binary.LittleEndian.Uint32(h[8:]))
			off := int64(binary.LittleEndian.Uint32(h[12:]))
			if end64At >= 0 {
				// The zip64 record is the one a reader believes when it is
				// there; the narrow fields are then placeholders.
				n, size, off = n64, size64, off64
			}
			if n != count || size != recordsEnd-start || off != start {
				return unreadable("its end record does not describe the central directory in front of it")
			}
			commentLen := int64(binary.LittleEndian.Uint16(h[16:]))
			if _, err := io.CopyN(io.Discard, cr, commentLen); err != nil {
				return unreadable("it ends inside its end record (truncated)")
			}
			if _, err := cr.ReadByte(); err != io.EOF {
				return unreadable("bytes follow its end record")
			}
			return nil
		default:
			return unreadable("unexpected data in its central directory")
		}
		next, err := readU32(cr)
		if err != nil {
			return unreadable("it ends before its end record (truncated)")
		}
		sig = next
	}
}

func readU32(r io.Reader) (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

// zip64Sizes reads the uncompressed and compressed sizes from a local
// header's zip64 extra field, which carries both.
func zip64Sizes(extra []byte) (usize, csize int64, ok bool) {
	body, ok := extraField(extra, 0x0001)
	if !ok || len(body) < 16 {
		return 0, 0, false
	}
	return int64(binary.LittleEndian.Uint64(body)), int64(binary.LittleEndian.Uint64(body[8:])), true
}

// zip64Central fills, from a central record's zip64 extra field, the values
// its fixed fields left out. The field carries only those, in order:
// uncompressed size, compressed size, offset.
func zip64Central(extra []byte, usize, csize, offset *int64) bool {
	body, ok := extraField(extra, 0x0001)
	if !ok {
		return false
	}
	for _, v := range []*int64{usize, csize, offset} {
		if *v != 0xffffffff {
			continue
		}
		if len(body) < 8 {
			return false
		}
		*v = int64(binary.LittleEndian.Uint64(body))
		body = body[8:]
	}
	return true
}

func extraField(extra []byte, id uint16) ([]byte, bool) {
	for len(extra) >= 4 {
		tag := binary.LittleEndian.Uint16(extra)
		size := int(binary.LittleEndian.Uint16(extra[2:]))
		if len(extra) < 4+size {
			return nil, false
		}
		if tag == id {
			return extra[4 : 4+size], true
		}
		extra = extra[4+size:]
	}
	return nil, false
}
