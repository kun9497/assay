package scancmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/severity"
)

// fatSlice is one CPU slice of a Mach-O universal binary fixture.
type fatSlice struct {
	cpu, subtype uint32
	data         []byte
}

const (
	machoCPUAmd64 = 0x01000007
	machoCPUArm64 = 0x0100000c
)

// writeFat assembles a Mach-O universal binary: the big-endian fat header,
// one fat_arch per slice, each slice at a 16 KiB-aligned offset.
func writeFat(t *testing.T, slices []fatSlice) string {
	t.Helper()
	const align = 14
	var buf bytes.Buffer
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
		be.PutUint32(a[4:], s.subtype)
		be.PutUint32(a[8:], off)
		be.PutUint32(a[12:], uint32(len(s.data)))
		be.PutUint32(a[16:], align)
		off += (uint32(len(s.data)) + (1<<align - 1)) &^ (1<<align - 1)
	}
	buf.Write(hdr)
	for i, s := range slices {
		buf.Write(make([]byte, int(offsets[i])-buf.Len()))
		buf.Write(s.data)
	}
	path := filepath.Join(t.TempDir(), "universal")
	if err := os.WriteFile(path, buf.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// buildDarwinSlices cross-builds one program for darwin/amd64 and
// darwin/arm64 where only the arm64 build links go.etcd.io/bbolt (a build
// tag), the shape of QA 2026-12-03 I3's fixture: two slices with different
// dependency sets.
func buildDarwinSlices(t *testing.T) (amd64, arm64 []byte) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH; this test needs a toolchain to build its fixture")
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":       "module example.test/universal\n\ngo 1.26\n\nrequire go.etcd.io/bbolt v1.5.0\n",
		"main.go":      "package main\n\nfunc main() {}\n",
		"dep_arm64.go": "//go:build arm64\n\npackage main\n\nimport _ \"go.etcd.io/bbolt\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	build := func(arch string) []byte {
		bin := filepath.Join(dir, "app-"+arch)
		cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOPROXY=off", "GOSUMDB=off",
			"GOOS=darwin", "GOARCH="+arch, "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "module lookup disabled by GOPROXY=off") {
				t.Skipf("go build failed (%v); fixture needs a module not in the local cache:\n%s", err, out)
			}
			t.Fatalf("go build %s failed (%v):\n%s", arch, err, out)
		}
		b, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return build("amd64"), build("arm64")
}

// QA 2026-12-03 I3: a universal binary is judged on every slice, whichever
// comes first. The arm64 slice alone links bbolt; with amd64 first the scan
// read amd64's build info only and passed.
func TestRun_UniversalGoBinaryIsJudgedOnEverySlice(t *testing.T) {
	amd, arm := buildDarwinSlices(t)
	db := buildMatrixDB(t, []matrixAdv{
		{id: "GHSA-universal-hit", pkg: "go.etcd.io/bbolt", fixed: "99.0.0", vectors: []string{vecCritical}},
	})
	high := severity.High
	for _, tt := range []struct {
		name   string
		slices []fatSlice
	}{
		{"amd64 first", []fatSlice{{machoCPUAmd64, 3, amd}, {machoCPUArm64, 0, arm}}},
		{"arm64 first", []fatSlice{{machoCPUArm64, 0, arm}, {machoCPUAmd64, 3, amd}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fat := writeFat(t, tt.slices)
			var out, errOut bytes.Buffer
			// A bare path: Classify must still take the file for a Go binary.
			code := Run(context.Background(), db, fat, Options{Output: "json", FailOn: &high}, &out, &errOut)
			if code != 1 {
				t.Fatalf("Run = %d, want 1; stderr:\n%s", code, errOut.String())
			}
			var doc struct {
				Summary struct {
					Findings         int `json:"findings"`
					TargetIncomplete int `json:"targetIncomplete"`
				} `json:"summary"`
				Findings []struct {
					Package struct {
						Name      string `json:"name"`
						Locations []struct {
							Install string `json:"install"`
						} `json:"locations"`
					} `json:"package"`
				} `json:"findings"`
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("decode: %v\n%s", err, out.String())
			}
			// The unstamped main module (-buildvcs=false) is the one
			// target-incomplete package, counted once, not once per slice.
			if doc.Summary.Findings != 1 || doc.Summary.TargetIncomplete != 1 {
				t.Errorf("summary = %+v, want 1 finding, 1 incomplete (the unstamped main module)", doc.Summary)
			}
			var bbolt []string
			for _, f := range doc.Findings {
				if f.Package.Name == "go.etcd.io/bbolt" {
					for _, l := range f.Package.Locations {
						bbolt = append(bbolt, l.Install)
					}
				}
			}
			if strings.Join(bbolt, ",") != "cpu=arm64" {
				t.Errorf("bbolt locations = %q, want the arm64 slice alone", bbolt)
			}
		})
	}
}

// A slice that is not readable Go build info, beside one that is, is the
// target's own incompleteness: named on stderr, counted in targetIncomplete,
// and exit 2 under --fail-on-incomplete=target.
func TestRun_UniversalGoBinaryWithAnUnreadSliceIsIncomplete(t *testing.T) {
	amd, _ := buildDarwinSlices(t)
	db := buildMatrixDB(t, []matrixAdv{
		{id: "GHSA-universal-miss", pkg: "go.etcd.io/bbolt", fixed: "99.0.0", vectors: []string{vecCritical}},
	})
	fat := writeFat(t, []fatSlice{{machoCPUAmd64, 3, amd}, {machoCPUArm64, 0, bytes.Repeat([]byte{0x5a}, 4096)}})

	var out, errOut bytes.Buffer
	if code := Run(context.Background(), db, "file:"+fat, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("Run without the gate = %d, want 0; stderr:\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "not read: "+fat+" (Mach-O universal binary slice arm64 holds no readable Go build info") {
		t.Errorf("stderr does not name the unread slice:\n%s", errOut.String())
	}
	var doc struct {
		Summary struct {
			TargetIncomplete int `json:"targetIncomplete"`
		} `json:"summary"`
		Unread []struct {
			Path   string `json:"path"`
			Reason string `json:"reason"`
		} `json:"unread"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// 2: the unstamped main module, and the arm64 slice.
	if doc.Summary.TargetIncomplete != 2 || len(doc.Unread) != 1 || !strings.Contains(doc.Unread[0].Reason, "slice arm64") {
		t.Errorf("summary/unread = %+v / %+v, want the arm64 slice unread and counted", doc.Summary, doc.Unread)
	}

	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), db, "file:"+fat, Options{Output: "json", FailOnIncompleteTarget: true}, &out, &errOut); code != 2 {
		t.Fatalf("Run --fail-on-incomplete=target = %d, want 2; stderr:\n%s", code, errOut.String())
	}
}

// The same at the scan's own seam for a slice the arch table places past the
// end of the file: reported and gated, where the file was read by its first
// slice alone and the scan said nothing.
func TestRun_UniversalGoBinaryWithASlicePastTheEndIsIncomplete(t *testing.T) {
	amd, arm := buildDarwinSlices(t)
	db := buildMatrixDB(t, []matrixAdv{
		{id: "GHSA-universal-miss", pkg: "go.etcd.io/bbolt", fixed: "99.0.0", vectors: []string{vecCritical}},
	})
	fat := writeFat(t, []fatSlice{{machoCPUAmd64, 3, amd}, {machoCPUArm64, 0, arm}})
	b, err := os.ReadFile(fat)
	if err != nil {
		t.Fatal(err)
	}
	const secondSize = 8 + 20 + 12
	binary.BigEndian.PutUint32(b[secondSize:], uint32(len(arm))+1)
	if err := os.WriteFile(fat, b, 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), db, "file:"+fat, Options{Output: "json", FailOnIncompleteTarget: true}, &out, &errOut); code != 2 {
		t.Errorf("exit = %d, want 2", code)
	}
	// The exit alone shows nothing: the unstamped main module makes it 2.
	var doc struct {
		Summary struct {
			TargetIncomplete int `json:"targetIncomplete"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.TargetIncomplete != 2 {
		t.Errorf("targetIncomplete = %d, want 2: the main module and the slice", doc.Summary.TargetIncomplete)
	}
	if !strings.Contains(errOut.String(), "not read: "+fat+" (Mach-O universal binary slice arm64") ||
		!strings.Contains(errOut.String(), "run past the end of the") {
		t.Errorf("stderr does not name the slice and why:\n%s", errOut.String())
	}
}
