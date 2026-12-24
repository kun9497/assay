package gobinary

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// carried is a program header that is no load: its type, where its body is,
// how long and how aligned.
type carried struct{ typ, off, size, align uint32 }

// packedELF is an ELF file of the class and byte order given with two loads
// and the carried headers, then gap bytes, then UPX's l_info.
func packedELF(class byte, order binary.ByteOrder, gap int, segs ...carried) []byte {
	segs = append([]carried{{typ: 1, size: 4096, align: 4096}, {typ: 1, size: 4096, align: 4096}}, segs...)
	head, entry := 64, 56
	if class == 1 {
		head, entry = 52, 32
	}
	b := make([]byte, head+entry*len(segs))
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = class, 1, 1
	if order == binary.BigEndian {
		b[5] = 2
	}
	if class == 1 {
		order.PutUint32(b[0x1c:], uint32(head))
		order.PutUint16(b[0x2a:], uint16(entry))
		order.PutUint16(b[0x2c:], uint16(len(segs)))
	} else {
		order.PutUint64(b[0x20:], uint64(head))
		order.PutUint16(b[0x36:], uint16(entry))
		order.PutUint16(b[0x38:], uint16(len(segs)))
	}
	for i, s := range segs {
		ph := b[head+entry*i:]
		order.PutUint32(ph, s.typ)
		if class == 1 {
			order.PutUint32(ph[4:], s.off)
			order.PutUint32(ph[16:], s.size)
			order.PutUint32(ph[24:], 6)
			order.PutUint32(ph[28:], s.align)
		} else {
			order.PutUint32(ph[4:], 6)
			order.PutUint64(ph[8:], uint64(s.off))
			order.PutUint64(ph[32:], uint64(s.size))
			order.PutUint64(ph[48:], uint64(s.align))
		}
	}
	b = append(b, make([]byte, gap)...)
	b = append(b, 1, 2, 3, 4)
	b = append(b, "UPX!"...)
	return append(b, bytes.Repeat([]byte{0xa5}, 8192)...)
}

// Both readers find UPX's header where UPX puts it, and nowhere else. The
// offsets of the first rows are those of UPX's own release binaries, each
// packed with itself: 3.96, 4.2.4 and 5.0.2 for amd64, arm64, i386, arm,
// armeb, mips, mipsel, powerpc and powerpc64le.
func TestPackedWithUPX(t *testing.T) {
	le, be := binary.LittleEndian, binary.BigEndian
	const note, stack = 4, 0x6474e551
	gnuStack := carried{typ: stack, align: 16}
	for _, tc := range []struct {
		name   string
		data   []byte
		packed bool
	}{
		{"64-bit little-endian", packedELF(2, le, 0, gnuStack), true},
		{"64-bit big-endian", packedELF(2, be, 0, gnuStack), true},
		{"32-bit little-endian", packedELF(1, le, 0, gnuStack), true},
		{"32-bit big-endian", packedELF(1, be, 0, gnuStack), true},
		{"no header but the loads (3.96 on mips)", packedELF(1, be, 0), true},
		{"two bodies between, padded to 8 (5.0.2 on mips)",
			packedELF(1, be, 52, carried{0x70000003, 216, 24, 8}, carried{0x70000000, 240, 24, 4}, gnuStack), true},
		// The table ends at 288; the note is 99 bytes and l_info aligned.
		{"a Go binary's note between (5)", packedELF(2, le, 100, carried{note, 288, 99, 4}, gnuStack), true},
		// The layouts of go2rtc's Linux releases, packed with UPX 5.30.
		{"go2rtc on amd64", packedELF(2, le, 100, carried{note, 288, 100, 4}, gnuStack), true},
		{"go2rtc on mipsel", packedELF(1, le, 128, carried{0x70000003, 216, 24, 8}, carried{note, 240, 100, 4}, gnuStack), true},
		{"two bodies, the second padded", packedELF(2, le, 120, carried{note, 288, 99, 4}, carried{note, 388, 20, 4}), true},
		{"a segment whose bytes are elsewhere moves nothing", packedELF(2, le, 0, carried{note, 4096, 100, 4}, gnuStack), true},
		{"a load right behind the table is no carried body", packedELF(2, le, 0, carried{1, 232, 100, 4}), true},
		{"a body aligned past 8 is padded to 8", packedELF(1, le, 36, carried{note, 152, 32, 64}), true},
		{"a body of no alignment", packedELF(2, le, 4, carried{note, 232, 4, 0}), true},

		{"the magic a word late", packedELF(2, le, 4, gnuStack), false},
		{"the magic after a note that is elsewhere", packedELF(2, le, 100, carried{note, 292, 99, 4}, gnuStack), false},
		{"the magic before a note that is there", packedELF(2, le, 0, carried{note, 288, 100, 4}, gnuStack), false},
		{"a body longer than a page", packedELF(2, le, 4096, carried{note, 232, 4096, 4}), false},
		{"a body that ends past the file", packedELF(2, le, 0, carried{note, 232, 0xffffffff, 1}), false},
		{"cut before the magic ends", packedELF(2, le, 0, gnuStack)[:64+3*56+7], false},
		{"cut at the table's end", packedELF(2, le, 0, gnuStack)[:64+3*56], false},
	} {
		want := ErrNotGo
		if tc.packed {
			want = ErrPacked
		}
		if _, _, err := ReadStream(bytes.NewReader(tc.data)); !errors.Is(err, want) {
			t.Errorf("%s: ReadStream: %v, want %v", tc.name, err, want)
		}
		if _, _, err := ParseBytes(tc.data, "p", true); !errors.Is(err, want) {
			t.Errorf("%s: ParseBytes: %v, want %v", tc.name, err, want)
		}
	}
	if errors.Is(ErrPacked, ErrNotGo) || errors.Is(ErrPacked, ErrNotStreamable) || !strings.Contains(ErrPacked.Error(), "UPX") {
		t.Errorf("ErrPacked = %v, want an answer of its own that names UPX", ErrPacked)
	}
}

// A crafted size that wraps the offset round to before the table is no
// place to look, and no panic.
func TestPackedWithUPX_ASizeThatWraps(t *testing.T) {
	data := packedELF(2, binary.LittleEndian, 0, carried{4, 232, 1, 4})
	binary.LittleEndian.PutUint64(data[64+2*56+32:], ^uint64(0)-7)
	if _, _, err := ReadStream(bytes.NewReader(data)); !errors.Is(err, ErrNotGo) {
		t.Errorf("err = %v, want ErrNotGo", err)
	}
}

// Build info that is there is the answer, whatever stands after the program
// headers; and what is read ahead to look there is not lost to the search: a
// blob right behind the table is found.
func TestPackedWithUPX_BuildInfoComesFirst(t *testing.T) {
	seg := append(append([]byte{1, 2, 3, 4}, "UPX!"...), syntheticBlob("go1.25.0", "")...)
	// The segment starts at file offset 120 and its blob 8 bytes in: mapped
	// so the magic is 16-aligned.
	data := syntheticELF(6, 8, seg)
	if v, _, err := ReadStream(bytes.NewReader(data)); err != nil || v != "go1.25.0" {
		t.Errorf("ReadStream = %q, %v; want go1.25.0", v, err)
	}
	if _, _, err := ParseBytes(data, "p", false); err != nil {
		t.Errorf("ParseBytes: %v", err)
	}
}
