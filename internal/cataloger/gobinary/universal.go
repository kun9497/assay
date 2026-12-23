package gobinary

import (
	"debug/buildinfo"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"io"
	"sort"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// UnreadSlice is one CPU slice of a Mach-O universal binary whose Go build
// info could not be read while another slice's could. The caller reports it
// as a part of the target the scan did not see (D36): a universal binary is
// what runs on either CPU, and a slice left out is an inventory left out.
type UnreadSlice struct {
	CPU string
	Err error
}

// Reason is the not-read line's wording.
func (u UnreadSlice) Reason() string {
	return fmt.Sprintf("Mach-O universal binary slice %s holds no readable Go build info: %v", u.CPU, u.Err)
}

// universalCPUPrefix spells a slice's CPU in Location.Install, the field that
// says where in the file at Path the package lives: "cpu=arm64" is the arm64
// slice of the universal binary at Path.
const universalCPUPrefix = "cpu="

// parseUniversal reads every CPU slice of a Mach-O universal ("fat") binary
// and merges their inventories (QA 2026-12-03 I3). debug/buildinfo reads the
// first slice only (go1.26 src/debug/buildinfo/buildinfo.go:143), so a
// universal binary whose amd64 slice came first was judged on amd64's
// modules alone: golang.org/x/crypto, linked only into the arm64 slice, went
// unread and the scan said 0 findings where the arm64 half carries 23, and
// the same bytes in the other order said 23.
//
// Every slice is read through its own section of r, never by trusting the
// first. Slices are merged in CPU-name order, so the inventory does not
// depend on the order the slices sit in the file. A module both slices link
// at one version is one package with a location per slice; at two versions,
// two packages. ok is false when r is not a universal binary, and the caller
// reads it as a thin one.
//
// The fat header is read here rather than by macho.NewFatFile, which refuses
// the whole file when any one slice is not a Mach-O: a universal binary with
// one damaged slice is a partial read to report, not a thin binary to fall
// back to (whose first-slice read is the defect).
func parseUniversal(r io.ReaderAt, size int64, path string, countUnversionedMain bool) (t pkgmeta.Target, s cyclonedx.Stats, unread []UnreadSlice, ok bool, err error) {
	arches, isFat := fatArches(r, size)
	if !isFat {
		return pkgmeta.Target{}, cyclonedx.Stats{}, nil, false, nil
	}

	type slice struct {
		cpu string
		bi  *buildinfo.BuildInfo
	}
	var read []slice
	for _, a := range arches {
		cpu := cpuName(a.cpu)
		if !a.fits(size) {
			unread = append(unread, UnreadSlice{CPU: cpu, Err: fmt.Errorf(
				"its %d bytes at offset %d run past the end of the %d-byte file", a.size, a.offset, size)})
			continue
		}
		bi, rerr := buildinfo.Read(io.NewSectionReader(r, a.offset, a.size))
		if rerr != nil {
			unread = append(unread, UnreadSlice{CPU: cpu, Err: rerr})
			continue
		}
		read = append(read, slice{cpu: cpu, bi: bi})
	}
	sort.SliceStable(read, func(i, j int) bool { return read[i].cpu < read[j].cpu })
	sort.SliceStable(unread, func(i, j int) bool { return unread[i].CPU < unread[j].CPU })
	if len(read) == 0 {
		first := unread[0]
		return pkgmeta.Target{}, cyclonedx.Stats{}, nil, true, fmt.Errorf(
			"read Go build info from %s: no slice of the universal binary holds Go build info: %s: %w",
			path, first.CPU, first.Err)
	}

	index := make(map[string]int)
	skipped := make(map[string]bool)
	for _, sl := range read {
		st, sk := inventoryOf(sl.bi, path, countUnversionedMain)
		for _, name := range sk {
			if !skipped[name] {
				skipped[name] = true
				s.SkippedNoVersion++
			}
		}
		for _, p := range st.Packages {
			for i := range p.Locations {
				p.Locations[i].Install = universalCPUPrefix + sl.cpu
			}
			key := p.Name + "@" + p.Version
			if at, seen := index[key]; seen {
				t.Packages[at].Locations = append(t.Packages[at].Locations, p.Locations...)
				// D181: one package read from slices of different
				// architectures is on no single one, and an advisory
				// limited to an architecture must still reach it.
				if t.Packages[at].GoArch != p.GoArch {
					t.Packages[at].GoArch = ""
				}
				if t.Packages[at].GoOS != p.GoOS {
					t.Packages[at].GoOS = ""
				}
				continue
			}
			index[key] = len(t.Packages)
			t.Packages = append(t.Packages, p)
			s.Cataloged++
		}
	}
	// Components counts what the merged inventory holds, the way a thin
	// binary's does: one per package, one per distinct skip.
	s.Components = s.Cataloged + s.SkippedNoVersion
	return t, s, unread, true, nil
}

// fatArch is one fat_arch entry: a slice's CPU and where its bytes are.
type fatArch struct {
	cpu          macho.Cpu
	offset, size int64
}

// fits reports whether the slice lies inside a file of size bytes. One that
// starts past the end has less than nothing left to fit in, and fatArches
// admits no empty slice, so one comparison answers for both ends.
func (a fatArch) fits(size int64) bool {
	return a.size <= size-a.offset
}

// minClassFileVersion is the major version of the oldest Java class file
// (45, JDK 1.0.2). It is the low half of the word a universal binary keeps
// its slice count in.
const minClassFileVersion = 45

// magicFat64 is FAT_MAGIC_64, the universal header with 64-bit offsets,
// which debug/macho does not name.
const magicFat64 = 0xcafebabf

// fatArches reads a universal binary's header: the big-endian magic
// (0xcafebabe, or 0xcafebabf with 64-bit offsets), the slice count, and one
// entry per slice. isFat is false for anything else: a table that does not
// fit in the file, or an entry that is empty or starts inside the table.
//
// A slice that runs past the end of the file is still a slice of a universal
// binary, and is the caller's to report (fits). Refused here, the whole file
// was read as a thin one -- by its first slice alone, with nothing said: one
// byte too many in the second slice's size turned three packages into one.
//
// A Java class file shares the 0xcafebabe magic. What tells it apart is the
// word after it: minor then major version there, at least 45, and the slice
// count here, which no toolchain takes past a handful.
func fatArches(r io.ReaderAt, size int64) (arches []fatArch, isFat bool) {
	var hdr [8]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, false
	}
	be := binary.BigEndian
	magic, n := be.Uint32(hdr[0:]), be.Uint32(hdr[4:])
	entry := int64(20)
	switch magic {
	case macho.MagicFat:
		if n >= minClassFileVersion {
			return nil, false
		}
	case magicFat64:
		entry = 32
	default:
		return nil, false
	}
	// The entries must fit in the file before they are allocated: n is the
	// file's own word. (Without this the read below fails on the same
	// headers, so the outcome is the same; what the check bounds is the
	// allocation, by the file's size.)
	headerEnd := 8 + entry*int64(n)
	if n == 0 || headerEnd > size {
		return nil, false
	}
	buf := make([]byte, headerEnd-8)
	if _, err := r.ReadAt(buf, 8); err != nil {
		return nil, false
	}
	for i := int64(0); i < int64(n); i++ {
		e := buf[i*entry:]
		a := fatArch{cpu: macho.Cpu(be.Uint32(e[0:]))}
		if entry == 20 {
			a.offset, a.size = int64(be.Uint32(e[8:])), int64(be.Uint32(e[12:]))
		} else {
			a.offset, a.size = int64(be.Uint64(e[8:])), int64(be.Uint64(e[16:]))
		}
		if a.offset < headerEnd || a.size <= 0 {
			return nil, false
		}
		arches = append(arches, a)
	}
	return arches, true
}

// cpuName is a slice's CPU in GOARCH spelling, the name a Go user knows it
// by; a CPU Go does not build for keeps debug/macho's own name.
func cpuName(c macho.Cpu) string {
	switch c {
	case macho.CpuAmd64:
		return "amd64"
	case macho.CpuArm64:
		return "arm64"
	case macho.Cpu386:
		return "386"
	case macho.CpuArm:
		return "arm"
	case macho.CpuPpc64:
		return "ppc64"
	case macho.CpuPpc:
		return "ppc"
	}
	return c.String()
}
