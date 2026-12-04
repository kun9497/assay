package source

import (
	"archive/zip"
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrZipDamaged marks an archive whose end-of-central-directory record was
// found somewhere other than where an intact archive keeps it, or whose
// central directory does not lead back to the archive it closes. It is what
// OpenZip wraps when the file is recognisably a zip but its inventory cannot
// be confirmed, as against a file that holds no end record at all.
var ErrZipDamaged = errors.New("the zip archive is damaged")

// The four zip record signatures OpenZip reads, as the little-endian uint32
// each is stored as rather than typed as escaped bytes (CLAUDE.md, "writing
// escape sequences into files"). zipLocalSig is jarMagic read as a number.
const (
	zipLocalSig       = 0x04034b50
	zipCentralSig     = 0x02014b50
	zipEndSig         = 0x06054b50
	zipEnd64LocSig    = 0x07064b50
	zipEndLen         = 22
	zipEnd64LocLen    = 20
	zipCentralHdrLen  = 46
	zipMaxCommentLen  = 0xffff
	zipSearchTailSize = zipEndLen + zipMaxCommentLen
)

// OpenZip is zip.NewReader for an archive whose inventory a scan reports, held
// to the archive being whole (QA 2026-12-04, L6).
//
// archive/zip looks for the end-of-central-directory record anywhere in the
// last 64 KiB and believes the first one it meets, wherever it sits. That is
// right for reading a zip someone hands you and wrong for inventorying one: a
// jar's nested jars are usually STORED, so their own end records lie intact
// inside the outer file, and a jar cut by 200 bytes -- the outer end record
// gone -- opened as its last nested jar. The scan then reported commons-io
// and not the application around it, exit 0, where the archive it was given
// could not be read at all. The same happened to a self-launching jar once
// #409 let one be classified by structure.
//
// So, before archive/zip reads anything:
//
//   - The end record must END THE FILE: its comment length has to account for
//     exactly the bytes after it. A truncated archive, and one with bytes
//     appended after it, both fail -- java's ZipFile tolerates appended bytes
//     when it can re-anchor, but a scan cannot tell appended bytes from a
//     truncation that happens to land on an inner end record.
//   - The central directory must sit immediately before the end record (or
//     the zip64 locator, which is then trusted as archive/zip trusts it) and
//     begin with a central header.
//   - Every byte before the archive's first local header must be a prefix and
//     not part of a zip: no local-header signature in it. That is what an
//     archive cut exactly at the end of a stored nested jar leaves -- the
//     outer archive's entries ahead of an intact inner one -- and what a
//     launch script never contains. For a file that begins with the zip magic
//     it means the archive starts at byte 0.
//
// A file with no end record in its last 64 KiB is reported as archive/zip
// reports it (zip.ErrFormat), not as ErrZipDamaged: nothing says it was ever
// a zip, and Classify keeps its "not a jar" sentence for it.
//
// The size bound is the caller's: Parse and looksLikeJar both check
// MaxFileBytes before calling this (D112), and every read here is inside size.
func OpenZip(r io.ReaderAt, size int64) (*zip.Reader, error) {
	if err := checkZipWhole(r, size); err != nil {
		return nil, err
	}
	return zip.NewReader(r, size)
}

func checkZipWhole(r io.ReaderAt, size int64) error {
	tailLen := min(size, int64(zipSearchTailSize))
	tail := make([]byte, tailLen)
	if _, err := r.ReadAt(tail, size-tailLen); err != nil && err != io.EOF {
		return err
	}
	end, sawEnd := -1, false
	// From the last four bytes, not the last 22: a record whose own tail was
	// cut off is still a sign the file was a zip, and makes it damaged
	// rather than none.
	for i := len(tail) - 4; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) != zipEndSig {
			continue
		}
		sawEnd = true
		if i+zipEndLen <= len(tail) &&
			i+zipEndLen+int(binary.LittleEndian.Uint16(tail[i+20:])) == len(tail) {
			end = i
			break
		}
	}
	if end < 0 {
		if !sawEnd {
			return zip.ErrFormat
		}
		return fmt.Errorf("%w: no end-of-central-directory record ends the file "+
			"(truncated, or bytes appended after the archive)", ErrZipDamaged)
	}
	endPos := size - tailLen + int64(end)
	if endPos >= zipEnd64LocLen {
		var loc [4]byte
		if _, err := r.ReadAt(loc[:], endPos-zipEnd64LocLen); err == nil &&
			binary.LittleEndian.Uint32(loc[:]) == zipEnd64LocSig {
			// zip64: the central directory's place comes from the zip64
			// record, which archive/zip reads and bounds itself. A jar under
			// MaxFileBytes only gets here past 65,535 entries.
			return nil
		}
	}
	cdSize := int64(binary.LittleEndian.Uint32(tail[end+12:]))
	cdOffset := int64(binary.LittleEndian.Uint32(tail[end+16:]))
	entries := int(binary.LittleEndian.Uint16(tail[end+10:]))
	if entries == 0 {
		// An empty archive has no inventory to confirm; archive/zip reads it.
		return nil
	}
	cdStart := endPos - cdSize
	// Mutation table (QA L6): dropping the central-signature test here, or
	// cdOffset > cdStart, leaves the suite green because a later check
	// refuses the same archives -- firstLocalHeader requires a central
	// signature on every entry, and a negative base puts start outside the
	// file, where sigAt fails. Kept so the error names the actual fault.
	if cdStart < 0 || cdOffset > cdStart || !sigAt(r, cdStart, zipCentralSig) {
		return fmt.Errorf("%w: the central directory does not end where the "+
			"end-of-central-directory record says", ErrZipDamaged)
	}
	// Offsets in the directory are relative to the archive's start, which a
	// prefix moves (base > 0) unless the writer rebased them onto the file,
	// as Spring Boot's launch-script jars are (base 0, cdOffset == cdStart).
	base := cdStart - cdOffset
	first, err := firstLocalHeader(r, cdStart, cdSize, entries)
	if err != nil {
		return err
	}
	start := base + first
	// start >= cdStart is held by sigAt too (the directory and end record
	// hold no local signature at a header's place); kept for the message.
	if start >= cdStart || !sigAt(r, start, zipLocalSig) {
		return fmt.Errorf("%w: the central directory names no local header "+
			"where its first entry should be", ErrZipDamaged)
	}
	found, err := hasLocalSig(r, start)
	if err != nil {
		return err
	}
	if found {
		return fmt.Errorf("%w: zip entries precede the archive its end record "+
			"closes (the outer archive is cut short)", ErrZipDamaged)
	}
	return nil
}

func sigAt(r io.ReaderAt, off int64, sig uint32) bool {
	var b [4]byte
	if _, err := r.ReadAt(b[:], off); err != nil {
		return false
	}
	return binary.LittleEndian.Uint32(b[:]) == sig
}

// firstLocalHeader walks the central directory and returns the lowest local
// header offset it names -- the lowest, not the first entry's, because
// nothing obliges a writer to list entries in file order.
func firstLocalHeader(r io.ReaderAt, cdStart, cdSize int64, entries int) (int64, error) {
	br := bufio.NewReader(io.NewSectionReader(r, cdStart, cdSize))
	var hdr [zipCentralHdrLen]byte
	lowest := int64(-1)
	for range entries {
		if _, err := io.ReadFull(br, hdr[:]); err != nil ||
			binary.LittleEndian.Uint32(hdr[:]) != zipCentralSig {
			return 0, fmt.Errorf("%w: the central directory holds fewer entries "+
				"than its end record counts", ErrZipDamaged)
		}
		off := int64(binary.LittleEndian.Uint32(hdr[42:]))
		if lowest < 0 || off < lowest {
			lowest = off
		}
		skip := int64(binary.LittleEndian.Uint16(hdr[28:])) +
			int64(binary.LittleEndian.Uint16(hdr[30:])) +
			int64(binary.LittleEndian.Uint16(hdr[32:]))
		if _, err := br.Discard(int(skip)); err != nil {
			return 0, fmt.Errorf("%w: the central directory holds fewer entries "+
				"than its end record counts", ErrZipDamaged)
		}
	}
	return lowest, nil
}

// hasLocalSig reports whether a local-header signature occurs anywhere in the
// first n bytes of r. A launch script is a few KiB, so this reads little; for a
// file that opens with the zip magic n is 0 and it reads nothing.
func hasLocalSig(r io.ReaderAt, n int64) (bool, error) {
	const chunk = 64 << 10
	buf := make([]byte, chunk+3)
	for off := int64(0); off < n; off += chunk {
		// Each read overlaps the next by three bytes, so a signature split
		// across two chunks is still seen; a match must START before n. (The
		// start bound is equivalent while reads stop at n+3: no four-byte
		// match can begin at n or later. Mutation table, QA L6.)
		want := min(int64(len(buf)), n+3-off)
		got, err := r.ReadAt(buf[:want], off)
		if err != nil && err != io.EOF {
			return false, err
		}
		for i := 0; i+4 <= got && off+int64(i) < n; i++ {
			if binary.LittleEndian.Uint32(buf[i:]) == zipLocalSig {
				return true, nil
			}
		}
	}
	return false, nil
}
