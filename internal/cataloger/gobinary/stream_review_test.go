package gobinary

import (
	"bytes"
	"debug/buildinfo"
	"encoding/binary"
	"errors"
	"runtime"
	"strings"
	"testing"
)

// synSeg is one PT_LOAD of a synthetic ELF64: where its bytes are in the
// file, where they are mapped, and its flags (6 = read+write, 4 = read).
type synSeg struct {
	flags       uint32
	off, vaddr  uint64
	size        uint64
	headerIndex int
}

// elfWith builds a little-endian ELF64 whose program headers describe segs,
// in the order given, over body (the file's bytes after the headers; a
// segment's off is an offset in the whole file).
func elfWith(segs []synSeg, body []byte) []byte {
	b := make([]byte, 64+56*len(segs))
	copy(b, "\x7fELF")
	b[4], b[5] = 2, 1
	binary.LittleEndian.PutUint64(b[0x20:], 64)
	binary.LittleEndian.PutUint16(b[0x36:], 56)
	binary.LittleEndian.PutUint16(b[0x38:], uint16(len(segs)))
	for i, s := range segs {
		ph := b[64+56*i:]
		binary.LittleEndian.PutUint32(ph[0:], 1)
		binary.LittleEndian.PutUint32(ph[4:], s.flags)
		binary.LittleEndian.PutUint64(ph[8:], s.off)
		binary.LittleEndian.PutUint64(ph[16:], s.vaddr)
		binary.LittleEndian.PutUint64(ph[32:], s.size)
	}
	return append(b, body...)
}

// D180 review: a binary whose program header table was moved behind its
// data. The forward read has passed the writable segments by the time it
// knows where they are, so it cannot answer; that must not come out as
// "not a Go binary", which drops the file without a word.
func TestReadStream_ProgramHeadersAfterTheData(t *testing.T) {
	data := buildFor(t, "amd64")
	phoff := binary.LittleEndian.Uint64(data[0x20:])
	phentsize := int(binary.LittleEndian.Uint16(data[0x36:]))
	phnum := int(binary.LittleEndian.Uint16(data[0x38:]))
	moved := append([]byte(nil), data...)
	for len(moved)%8 != 0 {
		moved = append(moved, 0)
	}
	newOff := uint64(len(moved))
	moved = append(moved, data[phoff:phoff+uint64(phentsize*phnum)]...)
	binary.LittleEndian.PutUint64(moved[0x20:], newOff)

	if _, err := buildinfo.Read(bytes.NewReader(moved)); err != nil {
		t.Fatalf("debug/buildinfo does not read the fixture, so it shows nothing: %v", err)
	}
	_, _, err := ReadStream(bytes.NewReader(moved))
	if !errors.Is(err, ErrNotStreamable) || !strings.Contains(err.Error(), "program headers follow its data") {
		t.Errorf("err = %v, want ErrNotStreamable naming the moved headers", err)
	}
	// The same file with its table where it was is read.
	if _, _, err := ReadStream(bytes.NewReader(data)); err != nil {
		t.Errorf("control: %v", err)
	}
}

// A table behind one writable segment and before another: what the read went
// past matters only when the blob is not found in what it did not.
func TestReadStream_ProgramHeadersBetweenTwoSegments(t *testing.T) {
	const phoff, second = 64 + 4096, 64 + 4096 + 2*56
	seg := append(syntheticBlob("go1.99.1", "path\tx\n"), make([]byte, 64)...)
	table := elfWith([]synSeg{
		{flags: 6, off: 64, vaddr: 64, size: 4096},
		{flags: 6, off: second, vaddr: 0, size: uint64(len(seg))},
	}, nil)
	data := append([]byte(nil), table[:64]...)
	binary.LittleEndian.PutUint64(data[0x20:], phoff)
	data = append(data, make([]byte, 4096)...)
	data = append(data, table[64:]...)
	if vers, _, err := ReadStream(bytes.NewReader(append(data, seg...))); err != nil || vers != "go1.99.1" {
		t.Errorf("blob after the table: %q, %v; want it read", vers, err)
	}
	if _, _, err := ReadStream(bytes.NewReader(append(data, make([]byte, len(seg))...))); !errors.Is(err, ErrNotStreamable) {
		t.Errorf("no blob after the table: %v, want ErrNotStreamable", err)
	}
}

// D180 review: an offset 2^63 or more away is no place in a file. Converted
// to int64 it was negative, nothing was skipped, and the bytes at hand were
// read as what had been asked for: a file debug/buildinfo refuses came back
// as a Go binary.
func TestReadStream_AnOffsetPastInt64IsNotFollowed(t *testing.T) {
	data := buildFor(t, "amd64")
	far := append([]byte(nil), data...)
	binary.LittleEndian.PutUint64(far[0x20:], 0x8000000000000040)
	if _, err := buildinfo.Read(bytes.NewReader(far)); err == nil {
		t.Fatal("debug/buildinfo reads the fixture; it should refuse it")
	}
	if _, _, err := ReadStream(bytes.NewReader(far)); !errors.Is(err, ErrNotGo) {
		t.Errorf("program headers 2^63 away: err = %v, want ErrNotGo", err)
	}
	seg := append(syntheticBlob("go1.99.1", "path\tx\n"), make([]byte, 64)...)
	farSeg := elfWith([]synSeg{{flags: 6, off: 1<<63 + 120, size: uint64(len(seg))}}, seg)
	if _, _, err := ReadStream(bytes.NewReader(farSeg)); !errors.Is(err, ErrNotGo) {
		t.Errorf("segment 2^63 away: err = %v, want ErrNotGo", err)
	}
}

// Segments are scanned in file order whatever order their headers come in,
// and a segment that starts inside one already scanned is scanned from
// where the read stands, not skipped.
func TestReadStream_SegmentOrderAndOverlap(t *testing.T) {
	blob := syntheticBlob("go1.99.1", "path\tx\n")
	const first, second = 64 + 56*2, 64 + 56*2 + 4096

	// The header of the later segment comes first; the blob is in the
	// earlier one.
	body := make([]byte, 8192)
	copy(body, blob)
	out := elfWith([]synSeg{
		{flags: 6, off: second, vaddr: second, size: 4096},
		{flags: 6, off: first, vaddr: first, size: 4096},
	}, body)
	if vers, _, err := ReadStream(bytes.NewReader(out)); err != nil || vers != "go1.99.1" {
		t.Errorf("headers out of file order: %q, %v", vers, err)
	}

	// Two segments that overlap; the blob is in the part only the second
	// covers.
	body = make([]byte, 8192)
	copy(body[4096+1024:], blob)
	overlap := elfWith([]synSeg{
		{flags: 6, off: first, vaddr: first, size: 4096 + 512},
		{flags: 6, off: first + 4096, vaddr: first + 4096, size: 4096},
	}, body)
	if vers, _, err := ReadStream(bytes.NewReader(overlap)); err != nil || vers != "go1.99.1" {
		t.Errorf("overlapping segments: %q, %v", vers, err)
	}
}

// What is held for one binary is bounded by maxBuildInfo whatever the file
// claims: a module list said to be longer is a binary this reader cannot
// finish, and the megabytes after the blob are not read to find that out.
func TestReadStream_HoldsNoMoreThanTheBound(t *testing.T) {
	blob := make([]byte, buildInfoHeaderSize)
	copy(blob, buildInfoMagic)
	blob[14], blob[15] = 8, flagsVersionInline
	blob = binary.AppendUvarint(blob, uint64(len("go1.99.1")))
	blob = append(blob, "go1.99.1"...)
	// A module list of 64 MiB, of which the file holds 16.
	blob = binary.AppendUvarint(blob, 64<<20)
	seg := append(blob, make([]byte, 16<<20)...)
	data := syntheticELF(6, 0, seg)

	r := &countingReader{r: bytes.NewReader(data)}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _, err := ReadStream(r)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrNotStreamable) || !strings.Contains(err.Error(), "module list") {
		t.Errorf("err = %v, want ErrNotStreamable naming the module list", err)
	}
	if limit := int64(maxBuildInfo + 1<<20); r.n > limit {
		t.Errorf("read %d bytes, more than the %d the bound allows", r.n, limit)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 3*maxBuildInfo {
		t.Errorf("allocated %d bytes for one binary, more than three times the bound", grew)
	}
}

// D180 review: a header naming tens of thousands of writable segments over
// nothing cost a fresh chunk buffer for each, 4.6 GiB for a 3.7 MB file.
func TestReadStream_ManyEmptySegmentsAllocateOnce(t *testing.T) {
	const n = 60000
	segs := make([]synSeg, n)
	for i := range segs {
		segs[i] = synSeg{flags: 6, off: 0, size: 1 << 40}
	}
	data := elfWith(segs, nil)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, _, err := ReadStream(bytes.NewReader(data))
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrNotGo) {
		t.Errorf("err = %v, want ErrNotGo", err)
	}
	// A buffer per segment is 3.6 GiB here. What the reader does allocate is
	// 8 MiB, and 125 MiB under the race detector, which CI runs with.
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<30 {
		t.Errorf("allocated %d MiB scanning %d empty segments", grew>>20, n)
	}
}
