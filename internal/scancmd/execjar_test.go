package scancmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
)

// noise is n bytes deflate cannot shrink, the same every run.
func noise(n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	sum := sha256.Sum256([]byte("assay"))
	for len(out) < n {
		out = append(out, sum[:]...)
		sum = sha256.Sum256(sum[:])
	}
	return out[:n]
}

// The caller's test (Codex review 2026-12-14, P1-3): the same archive with
// the same bytes reaches the gate whatever its mode and wherever it stands.
// At /usr/local/bin/tool.jar with mode 0755 it was read by nobody: no Maven
// package, nothing not evaluated, exit 0 where 0644 was exit 1.
func TestRun_AnExecutableArchiveInABinDirectoryIsRead(t *testing.T) {
	log4j := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	high := severity.High
	for _, tc := range []struct {
		name string
		mode int64
	}{
		{"usr/local/bin/tool.jar", 0o644},
		{"usr/local/bin/tool.jar", 0o755},
		{"app/tool.jar", 0o755},
	} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeLayeredProbeImage(t, tarPath, alpineLayer(), []probeLayerEntry{{name: tc.name, body: log4j, mode: tc.mode}})
		var out, errOut bytes.Buffer
		code := Run(context.Background(), d193DB(t), "docker-archive:"+tarPath,
			Options{Output: "json", FailOn: &high, FailOnIncomplete: true}, &out, &errOut)
		var doc struct {
			Findings []struct {
				Package struct {
					PURL      string
					Locations []struct{ Path string }
				} `json:"package"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s %o: %v\n%s", tc.name, tc.mode, err, errOut.String())
		}
		if code != 1 || len(doc.Findings) != 1 || doc.Findings[0].Package.PURL != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" ||
			doc.Findings[0].Package.Locations[0].Path != tc.name {
			t.Errorf("%s mode %o: exit %d, findings %+v; want 1 with log4j-core at the archive", tc.name, tc.mode, code, doc.Findings)
		}
	}
}

// Every bin directory, and every shape a file named as an archive takes
// there with an execute bit: a real archive is read, one that cannot be
// read is listed, and an ELF is the Go reader's. Nothing is silent.
func TestProbes_ArchiveNamesWithAnExecuteBit(t *testing.T) {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	lib := jarWith(t, "org.example", "lib", "1.0", nil)
	if len(lib) >= minExecutableBytes {
		t.Fatalf("the fixture is %d bytes; this test needs one under the executable floor", len(lib))
	}
	padded := jarWith(t, "org.example", "padded", "2.0", map[string][]byte{"pad.bin": noise(4 << 10)})
	if len(padded) < minExecutableBytes {
		t.Fatalf("the padded fixture is %d bytes, under the executable floor", len(padded))
	}
	script := append([]byte("#!/bin/sh\nexec java -jar \"$0\"\n"), padded...)
	var entries []probeLayerEntry
	var want, wantUnread []string
	for _, dir := range append(append([]string{}, goBinDirs...), "app/lib") {
		entries = append(entries,
			probeLayerEntry{name: dir + "/padded.jar", body: padded, mode: 0o755},
			// Under the kilobyte an executable must have to be looked at.
			probeLayerEntry{name: dir + "/small.jar", body: lib, mode: 0o755},
			probeLayerEntry{name: dir + "/empty.jar", mode: 0o755},
			probeLayerEntry{name: dir + "/script.jar", body: script, mode: 0o755},
			probeLayerEntry{name: dir + "/cut.war", body: padded[:len(padded)-9], mode: 0o755},
			// A Go binary under an archive's name (D180), in a bin
			// directory and outside one.
			probeLayerEntry{name: dir + "/gotool.jar", body: bin, mode: 0o755},
			// With no execute bit the Go probe looks at no file, under
			// this name or any other: the Java reader lists it.
			probeLayerEntry{name: dir + "/godata.jar", body: bin},
			// An executable that is no Go binary: an ELF launcher, say,
			// with the archive appended. Listed, not dropped.
			probeLayerEntry{name: dir + "/stub.jar", body: append([]byte("\x7fELF"), noise(2<<10)...), mode: 0o755},
			// And one under the kilobyte the Go probe asks for.
			probeLayerEntry{name: dir + "/tiny.jar", body: []byte("\x7fELF\x02\x01\x01"), mode: 0o755},
		)
		want = append(want,
			"Maven org.example:padded@2.0 @ "+dir+"/padded.jar",
			"Maven org.example:lib@1.0 @ "+dir+"/small.jar",
			"Go go.etcd.io/bbolt @ "+dir+"/gotool.jar")
		wantUnread = append(wantUnread,
			dir+"/empty.jar: Java archive could not be read: it is empty",
			dir+"/stub.jar: Java archive could not be read: it is an executable and not a Go binary, and was not read as an archive",
			dir+"/tiny.jar: Java archive could not be read: it does not begin with a zip entry (a launch script or other data in front of the archive)",
			dir+"/godata.jar: Java archive could not be read: it does not begin with a zip entry (a launch script or other data in front of the archive)",
			dir+"/script.jar: Java archive could not be read: it does not begin with a zip entry (a launch script or other data in front of the archive)",
			dir+"/cut.war: Java archive could not be read: it ends inside its end record (truncated)")
	}
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", entries)}}
	pkgs, _, scope, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pkgs {
		if p.Ecosystem == "Maven" || p.Name == "go.etcd.io/bbolt" {
			v := "@" + p.Version
			if p.Ecosystem == "Go" {
				v = ""
			}
			got = append(got, p.Ecosystem+" "+p.Name+v+" @ "+p.Locations[0].Path)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("packages =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	var unread []string
	for _, u := range img.Unresolved() {
		unread = append(unread, u.Path+": "+u.Reason)
	}
	sort.Strings(unread)
	sort.Strings(wantUnread)
	if !reflect.DeepEqual(unread, wantUnread) {
		t.Errorf("unread =\n  %s\nwant\n  %s", strings.Join(unread, "\n  "), strings.Join(wantUnread, "\n  "))
	}
	for _, s := range scope {
		// Eight of the nine names in each of the eight directories are
		// counted as archives; the Go binary that was read is not one.
		if s.Ecosystem == "Maven" && (s.Archives == nil || *s.Archives != 8*8 || s.State != "partial") {
			t.Errorf("Maven record: %s, archives %v; want partial with 64", s.State, s.Archives)
		}
	}
}

// An archive over the per-file limit with an execute bit in a bin directory
// was handed to the Go stream reader, which kept nothing of it: read now,
// as one outside a bin directory was.
func TestProbes_ALargeExecutableArchiveInABinDirectoryIsRead(t *testing.T) {
	lowerLimit(t, &source.MaxFileBytes, 4<<10)
	big := jarWith(t, "org.example", "big", "3.0", map[string][]byte{"pad.bin": noise(6 << 10)})
	if int64(len(big)) <= source.MaxFileBytes {
		t.Fatalf("the fixture is %d bytes, not over the lowered limit", len(big))
	}
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		{name: "usr/bin/big.jar", body: big, mode: 0o755},
	})}}
	pkgs, _, _, _, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "org.example:big" || pkgs[0].Locations[0].Path != "usr/bin/big.jar" {
		t.Errorf("packages = %+v, want org.example:big at usr/bin/big.jar", pkgs)
	}
}
