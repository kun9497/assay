package gobinary

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// D160: the image probe hands a binary's bytes, not a path. ParseBytes must
// yield exactly what Parse yields for the same binary, located at the path
// the caller names (the binary's path inside the image).
func TestParseBytes_MatchesParseAndLocatesAtTheGivenPath(t *testing.T) {
	bin := buildFixtureNoVCS(t,
		"module example.test/app\n\ngo 1.26\n\nrequire go.etcd.io/bbolt v1.5.0\n",
		"package main\n\nimport _ \"go.etcd.io/bbolt\"\n\nfunc main() {}\n")
	data, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	fromPath, statsPath, _, err := Parse(bin)
	if err != nil {
		t.Fatal(err)
	}
	fromBytes, statsBytes, err := ParseBytes(data, "usr/bin/tool", false)
	if err != nil {
		t.Fatal(err)
	}
	// The one difference: the unstamped "(devel)" main module is a counted
	// skip for a file: target and not a component for an in-image probe.
	if statsPath.SkippedNoVersion != 1 || statsBytes.SkippedNoVersion != 0 ||
		statsBytes.Components != statsPath.Components-1 || statsBytes.Cataloged != statsPath.Cataloged {
		t.Errorf("stats: bytes %+v, path %+v -- want the probe's to drop exactly the unversioned main module's skip", statsBytes, statsPath)
	}
	if len(fromBytes.Packages) != len(fromPath.Packages) || len(fromBytes.Packages) == 0 {
		t.Fatalf("ParseBytes yielded %d packages, Parse %d", len(fromBytes.Packages), len(fromPath.Packages))
	}
	for i := range fromBytes.Packages {
		b, p := fromBytes.Packages[i], fromPath.Packages[i]
		if len(b.Locations) != 1 || b.Locations[0].Path != "usr/bin/tool" {
			t.Errorf("package %s located at %+v, want usr/bin/tool", b.Name, b.Locations)
		}
		b.Locations, p.Locations = nil, nil
		if !reflect.DeepEqual(b, p) {
			t.Errorf("package %d differs:\n bytes: %+v\n path:  %+v", i, b, p)
		}
	}
	if find(t, fromBytes, "go.etcd.io/bbolt").Version != "v1.5.0" {
		t.Error("the linked dependency did not come through ParseBytes")
	}
}

// Bytes that are not a Go binary are an error naming the path, so the image
// probe can skip them silently while a direct caller still learns which file.
func TestParseBytes_RejectsNonGoBytesNamingThePath(t *testing.T) {
	_, _, err := ParseBytes([]byte("\x7fELF not really an elf file at all"), "usr/bin/cprogram", false)
	if err == nil || !strings.Contains(err.Error(), "usr/bin/cprogram") {
		t.Errorf("err = %v, want an error naming usr/bin/cprogram", err)
	}
}

// ParseBytes says ErrNotGo for a file with no Go build info and for no
// other: what is there and cannot be read is a different answer, whatever
// debug/buildinfo calls it.
func TestParseBytes_TellsUnreadableBuildInfoFromNone(t *testing.T) {
	data := buildFor(t, "amd64")
	magic := []byte(buildInfoMagic)
	at := bytes.LastIndex(data, magic)
	if at < 0 {
		t.Fatal("no build-info magic in the fixture")
	}
	edit := func(f func(b []byte)) []byte {
		b := append([]byte(nil), data...)
		f(b)
		return b
	}
	none := edit(func(b []byte) {
		for i := bytes.Index(b, magic); i >= 0; i = bytes.Index(b, magic) {
			b[i+3] = 'x'
		}
	})
	badLength := edit(func(b []byte) {
		// The version's length: ten bytes of varint that end nowhere near.
		for i := 0; i < 9; i++ {
			b[at+buildInfoHeaderSize+i] = 0xfe
		}
	})
	// The program header table behind the data, where the forward read
	// cannot tell a Go binary from any other: held whole, it can.
	moveHeaders := func(b []byte) []byte {
		phoff := binary.LittleEndian.Uint64(b[0x20:])
		n := uint64(binary.LittleEndian.Uint16(b[0x36:])) * uint64(binary.LittleEndian.Uint16(b[0x38:]))
		out := append([]byte(nil), b...)
		binary.LittleEndian.PutUint64(out[0x20:], uint64(len(out)))
		return append(out, b[phoff:phoff+n]...)
	}
	for _, tc := range []struct {
		name  string
		data  []byte
		notGo bool
		text  string
	}{
		{"no build info", none, true, "not a Go binary"},
		{"no build info, headers behind the data", moveHeaders(none), true, "not a Go binary"},
		{"not an ELF", []byte("#!/bin/sh and no more than that"), true, "not a Go binary"},
		{"version length past the end", badLength, false, "toolchain version runs past"},
		{"version length past the end, headers behind the data", moveHeaders(badLength), false, "toolchain version runs past"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ParseBytes(tc.data, "usr/bin/x", false)
			if err == nil {
				t.Fatal("read without an error")
			}
			if errors.Is(err, ErrNotGo) != tc.notGo || !strings.Contains(err.Error(), tc.text) {
				t.Errorf("err = %v; want ErrNotGo %v and %q", err, tc.notGo, tc.text)
			}
		})
	}
	if _, _, err := ParseBytes(moveHeaders(data), "usr/bin/x", false); err != nil {
		t.Errorf("control, a sound binary with its headers behind the data: %v", err)
	}
}
