package gobinary

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fatSlice struct {
	cpu  uint32
	data []byte
}

const (
	cpuAmd64 = 0x01000007
	cpuArm64 = 0x0100000c
)

func fatBytes(slices []fatSlice) []byte {
	const align = 14
	be := binary.BigEndian
	hdr := make([]byte, 8+20*len(slices))
	be.PutUint32(hdr[0:], 0xcafebabe)
	be.PutUint32(hdr[4:], uint32(len(slices)))
	off := uint32(1 << align)
	offsets := make([]uint32, len(slices))
	for i, s := range slices {
		offsets[i] = off
		a := hdr[8+20*i:]
		be.PutUint32(a[0:], s.cpu)
		be.PutUint32(a[8:], off)
		be.PutUint32(a[12:], uint32(len(s.data)))
		be.PutUint32(a[16:], align)
		off += (uint32(len(s.data)) + (1<<align - 1)) &^ (1<<align - 1)
	}
	var buf bytes.Buffer
	buf.Write(hdr)
	for i, s := range slices {
		buf.Write(make([]byte, int(offsets[i])-buf.Len()))
		buf.Write(s.data)
	}
	return buf.Bytes()
}

func writeFile(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "universal")
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// darwinSlices builds the I3 shape: one module, bbolt linked into the arm64
// build only.
func darwinSlices(t *testing.T) (amd, arm []byte) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH; this test needs a toolchain to build its fixture")
	}
	dir := t.TempDir()
	writeModule(t, dir, "module example.test/universal\n\ngo 1.26\n\nrequire go.etcd.io/bbolt v1.5.0\n",
		"package main\n\nfunc main() {}\n")
	if err := os.WriteFile(filepath.Join(dir, "dep_arm64.go"),
		[]byte("//go:build arm64\n\npackage main\n\nimport _ \"go.etcd.io/bbolt\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(arch string) []byte {
		bin := runGoBuild(t, dir, ".", "-buildvcs=false", "GOOS=darwin", "GOARCH="+arch, "CGO_ENABLED=0")
		b, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	amd = read("amd64")
	arm = read("arm64")
	return amd, arm
}

// QA 2026-12-03 I3: both slices are read, the inventory is the union, and
// the two slice orders give one inventory.
func TestParse_UniversalBinaryMergesEverySlice(t *testing.T) {
	amd, arm := darwinSlices(t)
	amdFirst := writeFile(t, fatBytes([]fatSlice{{cpuAmd64, amd}, {cpuArm64, arm}}))
	armFirst := writeFile(t, fatBytes([]fatSlice{{cpuArm64, arm}, {cpuAmd64, amd}}))

	a, as, au, err := Parse(amdFirst)
	if err != nil {
		t.Fatal(err)
	}
	b, bs, bu, err := Parse(armFirst)
	if err != nil {
		t.Fatal(err)
	}
	if len(au) != 0 || len(bu) != 0 {
		t.Errorf("unread = %v / %v, want none", au, bu)
	}
	// Locations name the file; strip the differing temp paths to compare.
	for i := range a.Packages {
		for j := range a.Packages[i].Locations {
			a.Packages[i].Locations[j].Path = ""
		}
	}
	for i := range b.Packages {
		for j := range b.Packages[i].Locations {
			b.Packages[i].Locations[j].Path = ""
		}
	}
	if !reflect.DeepEqual(a, b) || as != bs {
		t.Errorf("slice order changed the inventory:\n%+v %+v\n%+v %+v", a, as, b, bs)
	}
	dep := find(t, a, "go.etcd.io/bbolt")
	if len(dep.Locations) != 1 || dep.Locations[0].Install != "cpu=arm64" {
		t.Errorf("bbolt locations = %+v, want the arm64 slice alone", dep.Locations)
	}
	std := find(t, a, stdlibName)
	if len(std.Locations) != 2 || std.Locations[0].Install != "cpu=amd64" || std.Locations[1].Install != "cpu=arm64" {
		t.Errorf("stdlib locations = %+v, want one per slice in CPU order", std.Locations)
	}
	// Every package once (stdlib is in both slices); the unstamped main
	// module skipped once, not once per slice.
	seen := map[string]bool{}
	for _, p := range a.Packages {
		if seen[p.Name] {
			t.Errorf("%s listed twice", p.Name)
		}
		seen[p.Name] = true
	}
	if as.Cataloged != len(a.Packages) || as.SkippedNoVersion != 1 || as.Components != len(a.Packages)+1 {
		t.Errorf("stats = %+v for %d packages, want each cataloged once and 1 skipped", as, len(a.Packages))
	}
}

// A slice that is not Go beside one that is: the readable slice's inventory,
// and the other named as unread. Every slice unreadable is an error.
func TestParse_UniversalBinaryReportsAnUnreadSlice(t *testing.T) {
	amd, _ := darwinSlices(t)
	junk := bytes.Repeat([]byte{0x5a}, 4096)
	tgt, _, unread, err := Parse(writeFile(t, fatBytes([]fatSlice{{cpuArm64, junk}, {cpuAmd64, amd}})))
	if err != nil {
		t.Fatal(err)
	}
	if len(unread) != 1 || unread[0].CPU != "arm64" || !strings.Contains(unread[0].Reason(), "slice arm64") {
		t.Errorf("unread = %+v, want the arm64 slice", unread)
	}
	if std := find(t, tgt, stdlibName); std.Locations[0].Install != "cpu=amd64" {
		t.Errorf("stdlib = %+v", std)
	}

	path := writeFile(t, fatBytes([]fatSlice{{cpuArm64, junk}, {cpuAmd64, junk}}))
	if _, _, _, err := Parse(path); err == nil || !strings.Contains(err.Error(), path) ||
		!strings.Contains(err.Error(), "no slice of the universal binary") {
		t.Errorf("err = %v, want one naming the file and the universal binary", err)
	}
}

func TestFatArches_RefusesHeadersThatAreNotUniversal(t *testing.T) {
	be := binary.BigEndian
	ok := fatBytes([]fatSlice{{cpuAmd64, make([]byte, 100)}})
	if arches, isFat := fatArches(bytes.NewReader(ok), int64(len(ok))); !isFat || len(arches) != 1 || arches[0].size != 100 {
		t.Fatalf("well-formed header = %+v %v", arches, isFat)
	}
	for _, tt := range []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"thin magic", func(b []byte) []byte { be.PutUint32(b[0:], 0xfeedfacf); return b }},
		{"no slices", func(b []byte) []byte { be.PutUint32(b[4:], 0); return b }},
		{"more entries than the file holds (a class file's version)", func(b []byte) []byte { be.PutUint32(b[4:], 0xffffffff); return b }},
		{"slice past the end", func(b []byte) []byte { be.PutUint32(b[8+12:], 1<<20); return b }},
		{"slice inside the header", func(b []byte) []byte { be.PutUint32(b[8+8:], 4); return b }},
		{"empty slice", func(b []byte) []byte { be.PutUint32(b[8+12:], 0); return b }},
		{"truncated header", func(b []byte) []byte { return b[:12] }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := tt.mut(append([]byte(nil), ok...))
			if arches, isFat := fatArches(bytes.NewReader(b), int64(len(b))); isFat {
				t.Errorf("fatArches = %+v, true; want not a universal binary", arches)
			}
		})
	}
	// FAT_MAGIC_64: 32-byte entries with 64-bit offset and size.
	b := make([]byte, 64+50)
	be.PutUint32(b[0:], magicFat64)
	be.PutUint32(b[4:], 1)
	be.PutUint32(b[8:], cpuArm64)
	be.PutUint64(b[16:], 64)
	be.PutUint64(b[24:], 50)
	if arches, isFat := fatArches(bytes.NewReader(b), int64(len(b))); !isFat || arches[0].offset != 64 || arches[0].size != 50 || cpuName(arches[0].cpu) != "arm64" {
		t.Errorf("fat64 = %+v %v", arches, isFat)
	}
}
