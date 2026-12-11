package jar

import (
	"bufio"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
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
	Packages   []pkgmeta.Package
	Stats      cyclonedx.Stats
	Unreadable string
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
	pom   bool
}

// errUnreadable carries the reason an archive cannot be read as a stream.
type errUnreadable struct{ why string }

func (e *errUnreadable) Error() string { return e.why }

func unreadable(format string, args ...any) error {
	return &errUnreadable{fmt.Sprintf(format, args...)}
}

// ReadStream reads the Java archive r, located at path, forward. path names
// the archive in every package's location, as Parse's argument does.
func ReadStream(r io.Reader, path string) StreamResult {
	p := newParser(path)
	entries, err := p.walk(&countReader{r: bufio.NewReaderSize(r, 64<<10)}, path)
	if err != nil {
		return StreamResult{Unreadable: err.Error()}
	}
	saw := false
	for _, k := range entries {
		p.pkgs = append(p.pkgs, k.pkgs...)
		p.stats.Components += k.stats.Components
		p.stats.Cataloged += k.stats.Cataloged
		p.stats.SkippedNoVersion += k.stats.SkippedNoVersion
		saw = saw || k.pom
	}
	if !saw {
		// parseArchive's rule: an archive with no pom.properties of its own
		// is one thing the scan opened and could not name.
		p.stats.Components++
		p.stats.SkippedNoVersion++
	}
	sortPackages(p.pkgs)
	return StreamResult{Packages: p.pkgs, Stats: p.stats}
}

// walk reads the archive and returns what the entries its central directory
// lists contributed, in the order they stand in the file.
func (p *parser) walk(cr *countReader, path string) ([]kept, error) {
	byOffset := map[int64]kept{}
	var order []int64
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
			k, err := p.localEntry(cr, path)
			if err != nil {
				return nil, err
			}
			byOffset[at] = k
			order = append(order, at)
			continue
		case sig == sigCentral || sig == sigEnd:
			listed, err := centralDirectory(cr, sig)
			if err != nil {
				return nil, err
			}
			var out []kept
			for _, off := range order {
				if listed[off] {
					out = append(out, byOffset[off])
					delete(listed, off)
				}
			}
			if len(listed) > 0 {
				return nil, unreadable("its central directory lists %d entr(y/ies) that are not where it says", len(listed))
			}
			return out, nil
		case at == 0:
			return nil, unreadable("it does not begin with a zip entry (a launch script or other data in front of the archive)")
		}
		return nil, unreadable("unexpected data where an entry or the central directory should be, at byte %d", at)
	}
}

// localEntry reads one entry, its header's signature already consumed, and
// leaves the stream at the next record.
func (p *parser) localEntry(cr *countReader, path string) (kept, error) {
	var h [26]byte
	if _, err := io.ReadFull(cr, h[:]); err != nil {
		return kept{}, unreadable("it ends inside an entry's header (truncated)")
	}
	flags := binary.LittleEndian.Uint16(h[2:])
	method := binary.LittleEndian.Uint16(h[4:])
	csize := int64(binary.LittleEndian.Uint32(h[14:]))
	usize := int64(binary.LittleEndian.Uint32(h[18:]))
	nameLen := int(binary.LittleEndian.Uint16(h[22:]))
	extraLen := int(binary.LittleEndian.Uint16(h[24:]))
	rest := make([]byte, nameLen+extraLen)
	if _, err := io.ReadFull(cr, rest); err != nil {
		return kept{}, unreadable("it ends inside an entry's header (truncated)")
	}
	name := string(rest[:nameLen])
	if csize == 0xffffffff || usize == 0xffffffff {
		// zip64: the local header's extra field carries both sizes.
		u, c, ok := zip64Sizes(rest[nameLen:])
		if !ok {
			return kept{}, unreadable("entry %s declares zip64 sizes and carries none", name)
		}
		usize, csize = u, c
	}

	wanted := isPomProperties(name) || isNestedArchive(name)
	var k kept
	k.pom = isPomProperties(name)
	before, statsBefore := len(p.pkgs), p.stats
	take := func(data []byte, readErr error) error {
		if !wanted {
			return nil
		}
		var be *budgetError
		if errors.As(readErr, &be) {
			return unreadable("%s", readErr.Error())
		}
		switch {
		case k.pom:
			p.stats.Components++
			if readErr != nil {
				p.stats.SkippedNoVersion++
			} else {
				p.componentFrom(data, path)
			}
		case readErr != nil:
			// A nested archive that could not be read: seen, not examined.
			p.stats.Components++
			p.stats.SkippedNoVersion++
		default:
			if err := p.nestedFrom(data, name, path, 0); err != nil {
				return unreadable("%s", err.Error())
			}
		}
		return nil
	}
	finish := func() kept {
		k.pkgs = append([]pkgmeta.Package(nil), p.pkgs[before:]...)
		p.pkgs = p.pkgs[:before]
		k.stats = cyclonedx.Stats{
			Components:       p.stats.Components - statsBefore.Components,
			Cataloged:        p.stats.Cataloged - statsBefore.Cataloged,
			SkippedNoVersion: p.stats.SkippedNoVersion - statsBefore.SkippedNoVersion,
		}
		p.stats = statsBefore
		return k
	}

	if flags&flagDescriptor == 0 {
		// The sizes are in the header: the entry's data is exactly csize
		// bytes, whatever is done with them.
		lr := &io.LimitedReader{R: cr, N: csize}
		var data []byte
		var readErr error
		if wanted {
			switch {
			case flags&flagEncrypted != 0:
				readErr = fmt.Errorf("%s is encrypted", name)
			case method == methodStored:
				data, readErr = p.readBounded(lr, name, path)
			case method == methodDeflate:
				fr := flate.NewReader(lr)
				data, readErr = p.readBounded(fr, name, path)
				fr.Close()
			default:
				readErr = fmt.Errorf("%s is compressed by method %d", name, method)
			}
		}
		if err := take(data, readErr); err != nil {
			return kept{}, err
		}
		if _, err := io.Copy(io.Discard, lr); err != nil || lr.N != 0 {
			return kept{}, unreadable("it ends inside entry %s (truncated)", name)
		}
		return finish(), nil
	}

	// The sizes follow the data. A deflate stream says where it ends, so the
	// entry is inflated to find the next record, kept or not; a stored one
	// does not, and nothing short of the central directory says where it
	// stops.
	if method != methodDeflate || flags&flagEncrypted != 0 {
		return kept{}, unreadable("entry %s is stored with its size written after it, which cannot be read forward", name)
	}
	start := cr.n
	fr := flate.NewReader(cr)
	var data []byte
	var readErr error
	if wanted {
		data, readErr = p.readBounded(fr, name, path)
	}
	if err := take(data, readErr); err != nil {
		return kept{}, err
	}
	// Whatever was not taken is inflated and dropped, under the archive's
	// budget: this is where a small entry that inflates without end stops.
	n, err := io.Copy(io.Discard, io.LimitReader(fr, p.budget+1))
	fr.Close()
	p.budget -= n
	inflated := n + int64(len(data))
	if p.budget < 0 {
		return kept{}, unreadable("%s", source.ArchiveLimitError(p.path, name).Error())
	}
	if err != nil {
		return kept{}, unreadable("entry %s does not inflate, so where it ends cannot be told", name)
	}
	if err := skipDescriptor(cr, cr.n-start, inflated); err != nil {
		return kept{}, unreadable("entry %s: %s", name, err.Error())
	}
	return finish(), nil
}

// readBounded is readEntry for a reader: the whole content, refused past the
// per-file cap, charged to the archive's budget.
func (p *parser) readBounded(r io.Reader, name, location string) ([]byte, error) {
	limit := source.MaxFileBytes
	bound := min(limit, p.budget)
	data, err := io.ReadAll(io.LimitReader(r, bound+1))
	p.budget -= int64(len(data))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if p.budget < 0 {
		return nil, &budgetError{source.ArchiveLimitError(p.path, name)}
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: decompressed size exceeds the %d byte cap", name, limit)
	}
	return data, nil
}

// skipDescriptor reads the data descriptor that follows an entry whose
// data was csize bytes and inflated to usize: an optional signature, the
// checksum, and the two sizes as 32-bit or, for zip64, 64-bit numbers. Which
// of the two it is, is told by which one states the sizes that were read;
// where both would (an empty entry), by whether a record's signature
// follows the shorter.
func skipDescriptor(cr *countReader, csize, usize int64) error {
	head, err := cr.r.Peek(4)
	if err != nil {
		return errors.New("the archive ends before its data descriptor (truncated)")
	}
	if binary.LittleEndian.Uint32(head) == sigDescriptor {
		io.CopyN(io.Discard, cr, 4)
	}
	if _, err := io.CopyN(io.Discard, cr, 4); err != nil { // the checksum
		return errors.New("the archive ends inside its data descriptor (truncated)")
	}
	sizes, _ := cr.r.Peek(16)
	narrow := len(sizes) >= 8 && csize <= 0xffffffff && usize <= 0xffffffff &&
		int64(binary.LittleEndian.Uint32(sizes)) == csize && int64(binary.LittleEndian.Uint32(sizes[4:])) == usize
	wide := len(sizes) >= 16 && int64(binary.LittleEndian.Uint64(sizes)) == csize && int64(binary.LittleEndian.Uint64(sizes[8:])) == usize
	if narrow && wide {
		wide = !(sizes[8] == 'P' && sizes[9] == 'K')
		narrow = !wide
	}
	switch {
	case narrow:
		io.CopyN(io.Discard, cr, 8)
	case wide:
		io.CopyN(io.Discard, cr, 16)
	default:
		return errors.New("its data descriptor does not state the sizes that were read")
	}
	return nil
}

// centralDirectory reads the central directory, whose first signature is
// already consumed, through the end record, and returns the offsets of the
// local entries it lists. The stream must end where the end record does:
// bytes after it are the mark of a damaged or doctored archive, which the
// whole-file reader refuses for the same reason (source.OpenZip).
func centralDirectory(cr *countReader, sig uint32) (map[int64]bool, error) {
	listed := map[int64]bool{}
	for {
		switch sig {
		case sigCentral:
			var h [42]byte
			if _, err := io.ReadFull(cr, h[:]); err != nil {
				return nil, unreadable("it ends inside its central directory (truncated)")
			}
			csize := int64(binary.LittleEndian.Uint32(h[16:]))
			usize := int64(binary.LittleEndian.Uint32(h[20:]))
			nameLen := int(binary.LittleEndian.Uint16(h[24:]))
			extraLen := int(binary.LittleEndian.Uint16(h[26:]))
			commentLen := int(binary.LittleEndian.Uint16(h[28:]))
			offset := int64(binary.LittleEndian.Uint32(h[38:]))
			rest := make([]byte, nameLen+extraLen+commentLen)
			if _, err := io.ReadFull(cr, rest); err != nil {
				return nil, unreadable("it ends inside its central directory (truncated)")
			}
			if offset == 0xffffffff {
				o, ok := zip64Offset(rest[nameLen:nameLen+extraLen], usize == 0xffffffff, csize == 0xffffffff)
				if !ok {
					return nil, unreadable("its central directory declares a zip64 offset and carries none")
				}
				offset = o
			}
			listed[offset] = true
		case sigEnd64:
			var n [8]byte
			if _, err := io.ReadFull(cr, n[:]); err != nil {
				return nil, unreadable("it ends inside its zip64 end record (truncated)")
			}
			size := binary.LittleEndian.Uint64(n[:])
			if size > 1<<20 {
				return nil, unreadable("its zip64 end record claims %d bytes", size)
			}
			if _, err := io.CopyN(io.Discard, cr, int64(size)); err != nil {
				return nil, unreadable("it ends inside its zip64 end record (truncated)")
			}
		case sigEnd64Loc:
			if _, err := io.CopyN(io.Discard, cr, 16); err != nil {
				return nil, unreadable("it ends inside its zip64 end locator (truncated)")
			}
		case sigEnd:
			var h [18]byte
			if _, err := io.ReadFull(cr, h[:]); err != nil {
				return nil, unreadable("it ends inside its end record (truncated)")
			}
			commentLen := int64(binary.LittleEndian.Uint16(h[16:]))
			if _, err := io.CopyN(io.Discard, cr, commentLen); err != nil {
				return nil, unreadable("it ends inside its end record (truncated)")
			}
			if _, err := cr.ReadByte(); err != io.EOF {
				return nil, unreadable("bytes follow its end record")
			}
			return listed, nil
		default:
			return nil, unreadable("unexpected data in its central directory")
		}
		next, err := readU32(cr)
		if err != nil {
			return nil, unreadable("it ends before its end record (truncated)")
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

// zip64Offset reads the local header offset from a central entry's zip64
// extra field, which carries only the values its fixed fields left out, in
// order: uncompressed size, compressed size, offset.
func zip64Offset(extra []byte, hasUsize, hasCsize bool) (int64, bool) {
	body, ok := extraField(extra, 0x0001)
	if !ok {
		return 0, false
	}
	skip := 0
	if hasUsize {
		skip += 8
	}
	if hasCsize {
		skip += 8
	}
	if len(body) < skip+8 {
		return 0, false
	}
	return int64(binary.LittleEndian.Uint64(body[skip:])), true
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
