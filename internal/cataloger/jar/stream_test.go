package jar

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source"
)

// D193. rawEntry is one zip entry written by hand, so a test can choose the
// shapes a real jar takes and the ones archive/zip's writer never makes.
type rawEntry struct {
	name string
	body []byte
	// stored writes the body as it is; otherwise it is deflated.
	stored bool
	// descriptor writes the sizes after the data instead of in the header;
	// noSig leaves the descriptor's optional signature out, wide writes its
	// sizes as 64-bit numbers.
	descriptor, noSig, wide bool
	// unlisted leaves the entry out of the central directory.
	unlisted bool
	// badCRC states a checksum, in both places, that is not the body's.
	badCRC bool
	// zip64 writes the sizes, and in the directory the offset, as the
	// placeholder 0xffffffff with the values in a zip64 extra field, as a
	// writer does for an entry past 4 GiB. swapped writes the local field's
	// two sizes in the wrong order.
	zip64, swapped bool
}

func le16(b *bytes.Buffer, v uint16) { binary.Write(b, binary.LittleEndian, v) }
func le32(b *bytes.Buffer, v uint32) { binary.Write(b, binary.LittleEndian, v) }
func le64(b *bytes.Buffer, v uint64) { binary.Write(b, binary.LittleEndian, v) }

// rawZip writes the entries as a zip archive.
func rawZip(t *testing.T, entries ...rawEntry) []byte {
	t.Helper()
	var out, central bytes.Buffer
	listed := 0
	for _, e := range entries {
		data := e.body
		method := uint16(methodStored)
		if !e.stored {
			var z bytes.Buffer
			w, err := flate.NewWriter(&z, flate.DefaultCompression)
			if err != nil {
				t.Fatal(err)
			}
			w.Write(e.body)
			w.Close()
			data, method = z.Bytes(), methodDeflate
		}
		crc := crc32.ChecksumIEEE(e.body)
		if e.badCRC {
			crc++
		}
		offset := uint32(out.Len())
		flags := uint16(0)
		hcrc, hc, hu := crc, uint32(len(data)), uint32(len(e.body))
		if e.descriptor {
			flags, hcrc, hc, hu = flagDescriptor, 0, 0, 0
		}
		var lextra, cextra bytes.Buffer
		if e.zip64 {
			hc, hu = 0xffffffff, 0xffffffff
			le16(&lextra, 1)
			le16(&lextra, 16)
			if e.swapped {
				le64(&lextra, uint64(len(data)))
				le64(&lextra, uint64(len(e.body)))
			} else {
				le64(&lextra, uint64(len(e.body)))
				le64(&lextra, uint64(len(data)))
			}
			le16(&cextra, 1)
			le16(&cextra, 24)
			le64(&cextra, uint64(len(e.body)))
			le64(&cextra, uint64(len(data)))
			le64(&cextra, uint64(offset))
		}
		le32(&out, sigLocal)
		le16(&out, 20)
		le16(&out, flags)
		le16(&out, method)
		le16(&out, 0)
		le16(&out, 0)
		le32(&out, hcrc)
		le32(&out, hc)
		le32(&out, hu)
		le16(&out, uint16(len(e.name)))
		le16(&out, uint16(lextra.Len()))
		out.WriteString(e.name)
		out.Write(lextra.Bytes())
		out.Write(data)
		if e.descriptor {
			if !e.noSig {
				le32(&out, sigDescriptor)
			}
			le32(&out, crc)
			if e.wide {
				le64(&out, uint64(len(data)))
				le64(&out, uint64(len(e.body)))
			} else {
				le32(&out, uint32(len(data)))
				le32(&out, uint32(len(e.body)))
			}
		}
		if e.unlisted {
			continue
		}
		listed++
		le32(&central, sigCentral)
		le16(&central, 20)
		le16(&central, 20)
		le16(&central, flags)
		le16(&central, method)
		le16(&central, 0)
		le16(&central, 0)
		le32(&central, crc)
		if e.zip64 {
			le32(&central, 0xffffffff)
			le32(&central, 0xffffffff)
		} else {
			le32(&central, uint32(len(data)))
			le32(&central, uint32(len(e.body)))
		}
		le16(&central, uint16(len(e.name)))
		le16(&central, uint16(cextra.Len()))
		le16(&central, 0)
		le16(&central, 0)
		le16(&central, 0)
		le32(&central, 0)
		if e.zip64 {
			le32(&central, 0xffffffff)
		} else {
			le32(&central, offset)
		}
		central.WriteString(e.name)
		central.Write(cextra.Bytes())
	}
	cdOffset := uint32(out.Len())
	out.Write(central.Bytes())
	le32(&out, sigEnd)
	le16(&out, 0)
	le16(&out, 0)
	le16(&out, uint16(listed))
	le16(&out, uint16(listed))
	le32(&out, uint32(central.Len()))
	le32(&out, cdOffset)
	le16(&out, 0)
	return out.Bytes()
}

func pom(group, artifact, version string) rawEntry {
	return rawEntry{name: "META-INF/maven/" + group + "/" + artifact + "/pom.properties",
		body: []byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + version + "\n")}
}

func class(name string, size int) rawEntry {
	return rawEntry{name: name, body: bytes.Repeat([]byte("class "), size)}
}

// both reads data with the stream reader and, written to a file, with Parse,
// and fails if they differ: the whole-file reader is what the stream reader
// stands in for.
func both(t *testing.T, name string, data []byte) StreamResult {
	t.Helper()
	got, _ := bothIn(t, name, t.TempDir(), data)
	return got
}

// bothIn is both with the archive written into dir, and returns the
// archive's path beside the result: a location is that path, or that path,
// the separator and an entry name, and the only sound way to take the outer
// path off one is as that prefix. The path may itself hold the separator.
func bothIn(t *testing.T, name, dir string, data []byte) (StreamResult, string) {
	t.Helper()
	path := filepath.Join(dir, "app.jar")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got := ReadStream(bytes.NewReader(data), path)
	pkgs, stats, unid, err := ParseNamed(path)
	if err != nil {
		t.Fatalf("%s: Parse: %v", name, err)
	}
	// D196: both readers name the same units, one per counted skip.
	if len(unid) != stats.SkippedNoVersion || len(got.Unidentified) != got.Stats.SkippedNoVersion {
		t.Errorf("%s: %d and %d named for %d and %d counted skips", name, len(unid), len(got.Unidentified), stats.SkippedNoVersion, got.Stats.SkippedNoVersion)
	}
	if a, b := unidKeys(got.Unidentified, path), unidKeys(unid, path); !reflect.DeepEqual(a, b) {
		t.Errorf("%s: the stream names %v, Parse names %v", name, a, b)
	}
	if got.Unreadable != "" {
		t.Fatalf("%s: the stream reader says unreadable (%s) where Parse read %d package(s)", name, got.Unreadable, len(pkgs))
	}
	if !reflect.DeepEqual(got.Packages, pkgs) || got.Stats != stats {
		t.Errorf("%s: stream\n  %+v\n  %+v\nParse\n  %+v\n  %+v", name, got.Packages, got.Stats, pkgs, stats)
	}
	return got, path
}

// unidKeys is what was named, as "entry: reason", sorted; each must be
// under the archive at path.
func unidKeys(us []Unidentified, path string) []string {
	out := []string{}
	for _, u := range us {
		if u.Path != path {
			out = append(out, "WRONG PATH "+u.Path)
		}
		out = append(out, u.Entry+": "+u.Reason)
	}
	sort.Strings(out)
	return out
}

// D196: what each shape that is counted and not named is recorded as.
func TestUnidentified_EachCountedSkipIsNamed(t *testing.T) {
	inner := rawZip(t, pom("org.inner", "lib", "1.0"), class("a/B.class", 50))
	nameless := rawZip(t, class("a/B.class", 10))
	deep := rawZip(t, rawEntry{name: "lib/inner.jar", body: inner, stored: true}, pom("org.mid", "mid", "2.0"))
	deeper := rawZip(t, rawEntry{name: "lib/deep.jar", body: deep, stored: true}, pom("org.x", "deeper", "1"))
	deepest := rawZip(t, rawEntry{name: "lib/deeper.jar", body: deeper, stored: true}, pom("org.x", "deepest", "1"))
	tooDeep := rawZip(t, rawEntry{name: "lib/deepest.jar", body: deepest, stored: true}, pom("org.x", "top", "1"))
	bad := func() rawEntry { e := pom("org.example", "bad", "1"); e.badCRC = true; return e }()
	for name, tc := range map[string]struct {
		data []byte
		want []string
	}{
		"identified":                         {rawZip(t, pom("org.example", "app", "1.2.3")), []string{}},
		"no pom.properties":                  {nameless, []string{": no-pom-properties"}},
		"no entry at all":                    {rawZip(t), []string{": no-pom-properties"}},
		"a nameless nested":                  {rawZip(t, rawEntry{name: "BOOT-INF/lib/plain.jar", body: nameless, stored: true}, pom("org.example", "boot", "3.0")), []string{"BOOT-INF/lib/plain.jar: no-pom-properties"}},
		"nested, outer too":                  {rawZip(t, rawEntry{name: "lib/plain.jar", body: nameless, stored: true}), []string{": no-pom-properties", "lib/plain.jar: no-pom-properties"}},
		"a nested that is no zip":            {rawZip(t, rawEntry{name: "lib/broken.jar", body: []byte("not a zip"), stored: true}, pom("org.example", "app", "1.0")), []string{"lib/broken.jar: nested-archive-unreadable"}},
		"past the depth":                     {tooDeep, []string{"lib/deepest.jar!lib/deeper.jar!lib/deep.jar!lib/inner.jar: nested-archive-too-deep"}},
		"a key missing":                      {rawZip(t, rawEntry{name: "META-INF/maven/g/a/pom.properties", body: []byte("groupId=g\nartifactId=a\n")}), []string{"META-INF/maven/g/a/pom.properties: pom-properties-incomplete"}},
		"the JVM refuses it":                 {rawZip(t, rawEntry{name: "META-INF/maven/g/a/pom.properties", body: []byte("groupId=g\nartifactId=a\nversion=1" + string(rune(92)) + "u12\n")}), []string{"META-INF/maven/g/a/pom.properties: pom-properties-invalid"}},
		"a checksum that is not the entry's": {rawZip(t, bad, class("z/Z.class", 3)), []string{"META-INF/maven/org.example/bad/pom.properties: pom-properties-unreadable"}},
	} {
		got, path := bothIn(t, name, t.TempDir(), tc.data)
		if keys := unidKeys(got.Unidentified, path); !reflect.DeepEqual(keys, tc.want) {
			t.Errorf("%s: named %v, want %v", name, keys, tc.want)
		}
	}
}

// The two readers agree on every shape a jar takes.
func TestReadStream_AgreesWithParse(t *testing.T) {
	inner := rawZip(t, pom("org.inner", "lib", "1.0"), class("a/B.class", 50))
	nameless := rawZip(t, class("a/B.class", 10))
	deep := rawZip(t, rawEntry{name: "lib/inner.jar", body: inner, stored: true}, pom("org.mid", "mid", "2.0"))
	deeper := rawZip(t, rawEntry{name: "lib/deep.jar", body: deep, stored: true})
	deepest := rawZip(t, rawEntry{name: "lib/deeper.jar", body: deeper, stored: true})
	tooDeep := rawZip(t, rawEntry{name: "lib/deepest.jar", body: deepest, stored: true})
	for name, data := range map[string][]byte{
		"one identity":                     rawZip(t, class("a/A.class", 100), pom("org.example", "app", "1.2.3")),
		"sizes after the data":             rawZip(t, rawEntry{name: "a/A.class", body: bytes.Repeat([]byte("x"), 5000), descriptor: true}, func() rawEntry { e := pom("org.example", "app", "1.2.3"); e.descriptor = true; return e }()),
		"a descriptor with no signature":   rawZip(t, func() rawEntry { e := pom("org.example", "app", "1.2.3"); e.descriptor, e.noSig = true, true; return e }(), class("z/Z.class", 3)),
		"a descriptor with wide sizes":     rawZip(t, func() rawEntry { e := pom("org.example", "app", "1.2.3"); e.descriptor, e.wide = true, true; return e }(), class("z/Z.class", 3)),
		"a shaded jar":                     rawZip(t, pom("org.example", "app", "1.0"), pom("org.apache.logging.log4j", "log4j-core", "2.14.1"), pom("com.google.guava", "guava", "31.0")),
		"no identity":                      nameless,
		"no entry at all":                  rawZip(t),
		"a Spring Boot jar":                rawZip(t, class("org/springframework/boot/loader/Launcher.class", 20), rawEntry{name: "BOOT-INF/lib/inner.jar", body: inner, stored: true}, rawEntry{name: "BOOT-INF/lib/plain.jar", body: nameless, stored: true}, pom("org.example", "boot", "3.0")),
		"a deflated nested jar":            rawZip(t, rawEntry{name: "lib/inner.jar", body: inner}),
		"a nested jar that is no zip":      rawZip(t, rawEntry{name: "lib/broken.jar", body: []byte("not a zip"), stored: true}, pom("org.example", "app", "1.0")),
		"nested three deep":                deepest,
		"nested past the depth":            tooDeep,
		"a war inside":                     rawZip(t, rawEntry{name: "WEB-INF/app.war", body: inner, stored: true}),
		"a pom.properties missing a key":   rawZip(t, rawEntry{name: "META-INF/maven/g/a/pom.properties", body: []byte("groupId=g\nartifactId=a\n")}),
		"a pom.properties the JVM refuses": rawZip(t, rawEntry{name: "META-INF/maven/g/a/pom.properties", body: []byte("groupId=g\nartifactId=a\nversion=1" + string(rune(92)) + "u12\n")}),
		"a stored pom.properties":          rawZip(t, func() rawEntry { e := pom("org.example", "app", "1.2.3"); e.stored = true; return e }()),
	} {
		both(t, name, data)
	}

	// What the first of them actually is, so the agreement is not two
	// readers agreeing on nothing.
	// Once in an ordinary directory and once in one whose own name holds the
	// separator: this check split a location at its first "!" and failed
	// wherever the temporary directory's path had one (a sandbox's
	// "#!sandbox", Codex review 2026-12-14).
	for _, sub := range []string{"plain", "#!sandbox", "a!b!c"} {
		dir := filepath.Join(t.TempDir(), sub)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		got, path := bothIn(t, "check in "+sub, dir, rawZip(t, rawEntry{name: "BOOT-INF/lib/inner.jar", body: inner, stored: true}, pom("org.example", "boot", "3.0")))
		var names []string
		for _, p := range got.Packages {
			loc := p.Locations[0].Path
			if !strings.HasPrefix(loc, path) {
				t.Fatalf("%s: location %q does not begin with the archive's path %q", sub, loc, path)
			}
			names = append(names, p.Name+"@"+p.Version+" app.jar"+strings.TrimPrefix(loc, path))
		}
		want := []string{"org.example:boot@3.0 app.jar", "org.inner:lib@1.0 app.jar!BOOT-INF/lib/inner.jar"}
		if !reflect.DeepEqual(names, want) || got.Stats.Cataloged != 2 || got.Stats.Components != 2 {
			t.Errorf("%s: packages = %v, stats %+v; want %v", sub, names, got.Stats, want)
		}
	}
}

// A jar written by archive/zip, whose compressed entries all carry their
// sizes after the data, is read too.
func TestReadStream_ReadsWhatArchiveZipWrites(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"META-INF/MANIFEST.MF":                          "Manifest-Version: 1.0\n",
		"META-INF/maven/org.example/app/pom.properties": "groupId=org.example\nartifactId=app\nversion=4.5.6\n",
		"org/example/App.class":                         strings.Repeat("bytecode", 1000),
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	zw.Close()
	got := both(t, "archive/zip", buf.Bytes())
	if len(got.Packages) != 1 || got.Packages[0].PURL != "pkg:maven/org.example/app@4.5.6" {
		t.Errorf("packages = %+v", got.Packages)
	}
}

// An archive the walk cannot read front to back is unreadable with a
// reason, and yields nothing: never an archive with no identity, and never
// half of one.
func TestReadStream_Unreadable(t *testing.T) {
	whole := rawZip(t, class("a/A.class", 200), pom("org.example", "app", "1.2.3"), class("z/Z.class", 200))
	withStoredDescriptor := rawZip(t, rawEntry{name: "lib/inner.jar", body: rawZip(t, pom("g", "a", "1")), stored: true, descriptor: true}, pom("org.example", "app", "1.0"))
	// The directory lists an entry at an offset the walk met nothing at.
	shifted := append([]byte(nil), whole...)
	cd := bytes.Index(shifted, []byte{0x50, 0x4b, 0x01, 0x02})
	binary.LittleEndian.PutUint32(shifted[cd+42:], 7)
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"a launch script in front":   {append([]byte("#!/bin/sh\nexec java -jar \"$0\"\n"), whole...), "does not begin with a zip entry"},
		"a stored entry sized after": {withStoredDescriptor, "stored with its size written after it"},
		"bytes after the end record": {append(append([]byte(nil), whole...), 'x'), "bytes follow its end record"},
		"another archive after it":   {append(append([]byte(nil), whole...), whole...), "bytes follow its end record"},
		"empty":                      {nil, "it is empty"},
		"not a zip":                  {[]byte("just some text, long enough to have four bytes"), "does not begin with a zip entry"},
		"a directory naming nothing": {shifted, "its central directory lists an entry that is not where it says (byte 7)"},
	} {
		got := ReadStream(bytes.NewReader(tc.data), "app.jar")
		if !strings.Contains(got.Unreadable, tc.want) || len(got.Packages) != 0 || got.Stats != (StreamResult{}).Stats {
			t.Errorf("%s: unreadable %q, %d package(s), stats %+v; want %q and nothing else", name, got.Unreadable, len(got.Packages), got.Stats, tc.want)
		}
	}

	// Cut anywhere, the archive is unreadable: there is no length short of
	// the whole at which the walk returns an inventory.
	for cut := 0; cut < len(whole); cut++ {
		if got := ReadStream(bytes.NewReader(whole[:cut]), "app.jar"); got.Unreadable == "" {
			t.Fatalf("cut at %d of %d: read as an archive with %d package(s)", cut, len(whole), len(got.Packages))
		}
	}
	if got := ReadStream(bytes.NewReader(whole), "app.jar"); got.Unreadable != "" || len(got.Packages) != 1 {
		t.Fatalf("the whole archive: %+v", got)
	}
}

// An entry the central directory does not list is not in the archive a JVM
// reads, and contributes nothing: not its identity, not its absence.
func TestReadStream_OnlyWhatTheDirectoryLists(t *testing.T) {
	ghost := pom("org.ghost", "ghost", "9.9.9")
	ghost.unlisted = true
	got := ReadStream(bytes.NewReader(rawZip(t, ghost, pom("org.example", "app", "1.0"))), "app.jar")
	if got.Unreadable != "" || len(got.Packages) != 1 || got.Packages[0].Name != "org.example:app" || got.Stats.Components != 1 {
		t.Errorf("result = %+v, want the listed identity alone", got)
	}
	// With the only pom.properties unlisted, the archive has no identity.
	got = ReadStream(bytes.NewReader(rawZip(t, ghost, class("a/A.class", 5))), "app.jar")
	if got.Unreadable != "" || len(got.Packages) != 0 || got.Stats.Components != 1 || got.Stats.SkippedNoVersion != 1 {
		t.Errorf("result = %+v, want one unidentified archive", got)
	}
}

// What is inflated to be passed over is charged to the archive's budget, as
// what is kept is: a small entry that inflates without end stops the walk.
func TestReadStream_Budget(t *testing.T) {
	old := source.MaxScanBytes
	source.MaxScanBytes = 64 << 10
	t.Cleanup(func() { source.MaxScanBytes = old })
	bomb := rawEntry{name: "a/Big.class", body: make([]byte, 1<<20), descriptor: true}
	got := ReadStream(bytes.NewReader(rawZip(t, bomb, pom("org.example", "app", "1.0"))), "app.jar")
	if got.Unreadable == "" || len(got.Packages) != 0 || !strings.Contains(got.Unreadable, "app.jar") {
		t.Errorf("result = %+v, want the archive unreadable for its budget", got)
	}
	// The same entry with its sizes in the header is passed over unread,
	// and costs nothing.
	bomb.descriptor = false
	got = ReadStream(bytes.NewReader(rawZip(t, bomb, pom("org.example", "app", "1.0"))), "app.jar")
	if got.Unreadable != "" || len(got.Packages) != 1 {
		t.Errorf("result = %+v, want the identity read", got)
	}
}
