package jar

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source"
)

// D193 review: the directory is held to what the walk read, the end record
// to the directory, and what one archive may make the walk remember is
// bounded.

func sigBytes(sig uint32) []byte { return binary.LittleEndian.AppendUint32(nil, sig) }

// cut splits a rawZip archive with no nested archive into its entries, its
// central directory and its end record.
func cut(t *testing.T, data []byte) (entries, directory, end []byte) {
	t.Helper()
	c, e := bytes.Index(data, sigBytes(sigCentral)), bytes.LastIndex(data, sigBytes(sigEnd))
	if c < 0 || e < c {
		t.Fatal("no central directory to cut at")
	}
	return data[:c], data[c:e], data[e:]
}

// endRecord writes an end record for a directory of n records and size
// bytes that starts at offset.
func endRecord(n, size, offset int) []byte {
	var b bytes.Buffer
	le32(&b, sigEnd)
	le16(&b, 0)
	le16(&b, 0)
	le16(&b, uint16(n))
	le16(&b, uint16(n))
	le32(&b, uint32(size))
	le32(&b, uint32(offset))
	le16(&b, 0)
	return b.Bytes()
}

// An archive whose directory and entries disagree is one a JVM reads
// differently than the walk did. Each of these read as a clean inventory,
// and a wrong one, before the review.
func TestReadStream_DirectoryHeldToTheEntries(t *testing.T) {
	const disagree = "disagree on the entry's name, method, size or checksum"
	pomName := "META-INF/maven/g/evil/pom.properties"
	other := strings.Repeat("x", len(pomName)-4) + ".txt"
	body := []byte("groupId=g\nartifactId=evil\nversion=1.0\n")

	// The local header calls the entry a pom.properties and the directory
	// does not: a JVM sees a text file.
	localOnly := rawZip(t, rawEntry{name: pomName, body: body, stored: true})
	i := bytes.LastIndex(localOnly, []byte(pomName))
	copy(localOnly[i:], other)

	// The other way round: a JVM sees the pom.properties, the walk a text
	// file, and the library went missing.
	centralOnly := rawZip(t, rawEntry{name: pomName, body: body, stored: true})
	copy(centralOnly[bytes.Index(centralOnly, []byte(pomName)):], other)

	// The local header's size stops short of what the directory says the
	// entry holds: the walk read version 1.0, a JVM reads 2.0. The rest of
	// the entry is dressed as a second entry the directory does not list.
	head := []byte("groupId=g\nartifactId=a\nversion=1.0\n")
	tail := []byte("\nversion=2.0\n")
	var fake bytes.Buffer
	le32(&fake, sigLocal)
	le16(&fake, 20)
	le16(&fake, 0)
	le16(&fake, methodStored)
	le16(&fake, 0)
	le16(&fake, 0)
	le32(&fake, 0)
	le32(&fake, uint32(len(tail)))
	le32(&fake, uint32(len(tail)))
	le16(&fake, 1)
	le16(&fake, 0)
	fake.WriteString("x")
	whole := append(append(append([]byte(nil), head...), fake.Bytes()...), tail...)
	short := rawZip(t, rawEntry{name: "META-INF/maven/g/a/pom.properties", body: whole, stored: true})
	binary.LittleEndian.PutUint32(short[18:], uint32(len(head)))
	binary.LittleEndian.PutUint32(short[22:], uint32(len(head)))

	// One entry listed twice.
	entries, directory, _ := cut(t, rawZip(t, pom("org.example", "app", "1.0")))
	twice := append(append(append(append([]byte(nil), entries...), directory...), directory...),
		endRecord(2, 2*len(directory), len(entries))...)

	// Two records, and an end record that describes a directory holding
	// only the second: that is the one a JVM reads.
	good, evil := pom("good", "good", "2.0"), pom("evil", "evil", "1.0")
	entries, directory, _ = cut(t, rawZip(t, evil, good))
	first := 46 + len(evil.name)
	outside := append(append(append([]byte(nil), entries...), directory...),
		endRecord(1, len(directory)-first, len(entries)+first)...)
	// And each of the three facts on its own.
	wrongCount := append(append(append([]byte(nil), entries...), directory...), endRecord(1, len(directory), len(entries))...)
	wrongSize := append(append(append([]byte(nil), entries...), directory...), endRecord(2, len(directory)-1, len(entries))...)
	wrongStart := append(append(append([]byte(nil), entries...), directory...), endRecord(2, len(directory), len(entries)+1)...)

	const endWrong = "its end record does not describe the central directory in front of it"
	for _, c := range []struct {
		name string
		data []byte
		want string
	}{
		{"named a pom.properties by the local header alone", localOnly, disagree},
		{"named a pom.properties by the directory alone", centralOnly, disagree},
		{"a local size short of the directory's", short, disagree},
		{"an entry listed twice", twice, "its central directory lists the entry at byte 0 twice"},
		{"a record outside the directory the end record describes", outside, endWrong},
		{"an end record with the wrong count", wrongCount, endWrong},
		{"an end record with the wrong size", wrongSize, endWrong},
		{"an end record with the wrong start", wrongStart, endWrong},
	} {
		got := ReadStream(bytes.NewReader(c.data), "app.jar")
		if !strings.Contains(got.Unreadable, c.want) || len(got.Packages) != 0 || got.Stats.Components != 0 {
			t.Errorf("%s: %+v, want unreadable for %q and nothing else", c.name, got, c.want)
		}
	}

	// Each fact the two must agree on, one at a time, on an entry nothing
	// is kept of: the directory's method, checksum, and each size.
	plain := rawZip(t, rawEntry{name: "a.txt", body: []byte("hello"), stored: true}, pom("org.example", "app", "1.0"))
	dir := bytes.Index(plain, sigBytes(sigCentral))
	for name, at := range map[string]int{"method": 10, "checksum": 16, "compressed size": 20, "size": 24} {
		data := append([]byte(nil), plain...)
		data[dir+at] ^= 1
		if got := ReadStream(bytes.NewReader(data), "app.jar"); !strings.Contains(got.Unreadable, disagree) {
			t.Errorf("a directory with another %s: %+v, want unreadable", name, got)
		}
	}
	if got := ReadStream(bytes.NewReader(plain), "app.jar"); got.Unreadable != "" || len(got.Packages) != 1 {
		t.Fatalf("the archive those were made from: %+v", got)
	}
}

// The shapes the review found no test for, each held to Parse.
func TestReadStream_AgreesWithParse_Review(t *testing.T) {
	// An empty entry's descriptor reads the same narrow and wide, and what
	// follows it tells which it is.
	emptyWide := rawEntry{name: "a/empty", descriptor: true, wide: true}
	emptyNarrow := rawEntry{name: "a/empty", descriptor: true}
	both(t, "an empty entry, wide descriptor", rawZip(t, emptyWide, pom("org.example", "app", "1.0")))
	both(t, "an empty entry, narrow descriptor", rawZip(t, emptyNarrow, pom("org.example", "app", "1.0")))
	both(t, "an empty entry, narrow descriptor, last", rawZip(t, pom("org.example", "app", "1.0"), emptyNarrow))

	// A descriptor that does not state the sizes that were read is said so,
	// not left for the next record to trip on.
	lying := rawZip(t, rawEntry{name: "a/A.class", body: []byte("class class class"), descriptor: true}, pom("org.example", "app", "1.0"))
	d := bytes.Index(lying, sigBytes(sigDescriptor))
	lying[d+12] ^= 1
	if got := ReadStream(bytes.NewReader(lying), "app.jar"); got.Unreadable != "entry a/A.class: its data descriptor does not state the sizes that were read" {
		t.Errorf("a descriptor with another size: unreadable = %q", got.Unreadable)
	}
	// An encrypted entry is counted, as Parse counts it.
	locked := rawZip(t, func() rawEntry { e := pom("org.example", "app", "1.0"); e.stored = true; return e }())
	locked[6] |= flagEncrypted
	locked[bytes.Index(locked, sigBytes(sigCentral))+8] |= flagEncrypted
	for i := bytes.Index(locked, []byte("groupId")); locked[i] != 'P'; i++ {
		locked[i] ^= 0x5a
	}
	if got := both(t, "an encrypted pom.properties", locked); len(got.Packages) != 0 || got.Stats.SkippedNoVersion != 1 {
		t.Errorf("an encrypted pom.properties: %+v, want no package and one skip", got)
	}

	// A stored pom.properties that states, in both places, a size short of
	// its bytes, with the checksum of all of them: counted, not read.
	sized := rawZip(t, func() rawEntry { e := pom("org.example", "app", "1.0"); e.stored = true; return e }())
	binary.LittleEndian.PutUint32(sized[22:], 5)
	binary.LittleEndian.PutUint32(sized[bytes.Index(sized, sigBytes(sigCentral))+24:], 5)
	if got := both(t, "a pom.properties with another size", sized); len(got.Packages) != 0 || got.Stats.SkippedNoVersion != 1 {
		t.Errorf("a pom.properties with another size: %+v, want no package and one skip", got)
	}

	// Sizes and an offset written the zip64 way, on an entry that is kept
	// and one that is not, the kept one second so its offset is not zero.
	wide := pom("org.example", "app", "1.0")
	wide.zip64 = true
	filler := rawEntry{name: "a/A.class", body: bytes.Repeat([]byte("class "), 40), zip64: true}
	// Not held to Parse: source.OpenZip looks for the first entry at the
	// directory's narrow offset, and a writer puts an offset in the zip64
	// field only past 4 GiB, which is past what Parse opens at all.
	if got := ReadStream(bytes.NewReader(rawZip(t, filler, wide)), "app.jar"); got.Unreadable != "" || len(got.Packages) != 1 ||
		got.Packages[0].PURL != "pkg:maven/org.example/app@1.0" || got.Stats.Cataloged != 1 {
		t.Errorf("zip64 sizes and offsets: %+v, want the one package", got)
	}
	// The local field's sizes are read in their order: uncompressed first.
	// (A body that deflates well, so the two sizes differ.)
	wide.body = append(wide.body, bytes.Repeat([]byte("# padding\n"), 60)...)
	wide.swapped = true
	if got := ReadStream(bytes.NewReader(rawZip(t, filler, wide)), "app.jar"); got.Unreadable == "" {
		t.Errorf("zip64 sizes in the wrong order: %+v, want unreadable", got)
	}

	// A pom.properties whose checksum is not its content's: archive/zip
	// refuses it at its last byte, and it is counted, not read.
	bad := pom("org.example", "app", "1.0")
	bad.badCRC = true
	got := both(t, "a pom.properties with a wrong checksum", rawZip(t, bad))
	if len(got.Packages) != 0 || got.Stats.SkippedNoVersion != 1 {
		t.Errorf("a wrong checksum: %+v, want no package and one skip", got)
	}
	bad.descriptor = true
	both(t, "the same, sizes after the data", rawZip(t, bad))

	// More than 65,535 entries: a zip64 end record and its locator.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < 65600; i++ {
		if _, err := zw.Create(fmt.Sprintf("c/%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	w, _ := zw.Create("META-INF/maven/org.example/many/pom.properties")
	w.Write([]byte("groupId=org.example\nartifactId=many\nversion=9\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	many := buf.Bytes()
	if !bytes.Contains(many, sigBytes(sigEnd64)) || !bytes.Contains(many, sigBytes(sigEnd64Loc)) {
		t.Fatal("the fixture has no zip64 end record")
	}
	if got := both(t, "a zip64 end record", many); len(got.Packages) != 1 {
		t.Errorf("a zip64 end record: %d packages, want 1", len(got.Packages))
	}
	// The zip64 record is held as the narrow one is, and to its locator.
	at := bytes.LastIndex(many, sigBytes(sigEnd64))
	for name, off := range map[string]int{"count": 4 + 8 + 20, "size": 4 + 8 + 28, "start": 4 + 8 + 36} {
		data := append([]byte(nil), many...)
		data[at+off] ^= 1
		if got := ReadStream(bytes.NewReader(data), "app.jar"); !strings.Contains(got.Unreadable, "its end record does not describe") {
			t.Errorf("a zip64 end record with another %s: unreadable = %q", name, got.Unreadable)
		}
	}
	loc := bytes.LastIndex(many, sigBytes(sigEnd64Loc))
	data := append([]byte(nil), many...)
	data[loc+8] ^= 1
	if got := ReadStream(bytes.NewReader(data), "app.jar"); !strings.Contains(got.Unreadable, "its zip64 end locator does not point at its zip64 end record") {
		t.Errorf("a locator pointing elsewhere: unreadable = %q", got.Unreadable)
	}

	// The order of the records is part of what the end record describes:
	// a zip64 end record with no locator, two of them, and a directory
	// record after one are each refused by name.
	end := bytes.LastIndex(many, sigBytes(sigEnd))
	dirAt := bytes.Index(many, sigBytes(sigCentral))
	record := many[dirAt : dirAt+46+int(binary.LittleEndian.Uint16(many[dirAt+28:]))+int(binary.LittleEndian.Uint16(many[dirAt+30:]))+int(binary.LittleEndian.Uint16(many[dirAt+32:]))]
	for _, c := range []struct {
		name string
		data [][]byte
		want string
	}{
		{"no locator", [][]byte{many[:loc], many[end:]}, "its zip64 end record has no locator"},
		{"two zip64 end records", [][]byte{many[:loc], many[at:]}, "it has two zip64 end records"},
		{"a record after the zip64 end record", [][]byte{many[:end], record, many[end:]}, "a central directory record follows its zip64 end record"},
	} {
		if got := ReadStream(bytes.NewReader(bytes.Join(c.data, nil)), "app.jar"); got.Unreadable != c.want {
			t.Errorf("%s: unreadable = %q, want %q", c.name, got.Unreadable, c.want)
		}
	}

	// A nested archive over the per-file cap, its sizes after its data:
	// one skip, as Parse counts it, and the archive's own identity kept.
	inner := rawZip(t, rawEntry{name: "a/B.class", body: bytes.Repeat([]byte("class "), 2000), stored: true})
	old := source.MaxFileBytes
	source.MaxFileBytes = 4000
	t.Cleanup(func() { source.MaxFileBytes = old })
	got = both(t, "a nested archive over the cap", rawZip(t, rawEntry{name: "lib/inner.jar", body: inner, descriptor: true}, pom("org.example", "app", "1.0")))
	if len(got.Packages) != 1 || got.Stats.SkippedNoVersion != 1 {
		t.Errorf("a nested archive over the cap: %+v, want the identity and one skip", got)
	}
}

// The archive's own packages carry its hash, as Parse's do, and a nested
// archive's do not; the hash is carried beside them for a caller that
// passes the result through JSON.
func TestReadStream_Hash(t *testing.T) {
	inner := rawZip(t, pom("org.inner", "lib", "1.0"))
	data := rawZip(t, rawEntry{name: "lib/inner.jar", body: inner, stored: true}, pom("org.example", "app", "1.0"))
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	got := ReadStream(bytes.NewReader(data), "app.jar")
	if got.SHA256 != want || len(got.Packages) != 2 {
		t.Fatalf("result = %+v, want two packages and hash %s", got, want)
	}
	for _, p := range got.Packages {
		nested := strings.Contains(p.Locations[0].Path, "!")
		if d := p.Digests["sha256"]; (nested && d != "") || (!nested && d != want) {
			t.Errorf("%s at %s carries hash %q", p.Name, p.Locations[0].Path, d)
		}
	}
	for i := range got.Packages {
		got.Packages[i].Digests = nil
	}
	got.Stamp("app.jar")
	if got.Packages[0].Digests["sha256"] != want && got.Packages[1].Digests["sha256"] != want {
		t.Error("Stamp did not restore the hash")
	}
}

// What one archive may make the walk remember is bounded.
func TestReadStream_Bounds(t *testing.T) {
	oldEntries, oldKept := MaxStreamEntries, MaxStreamKept
	t.Cleanup(func() { MaxStreamEntries, MaxStreamKept = oldEntries, oldKept })

	MaxStreamEntries = 3
	three := rawZip(t, class("a", 1), class("b", 1), pom("org.example", "app", "1.0"))
	if got := ReadStream(bytes.NewReader(three), "app.jar"); got.Unreadable != "" || len(got.Packages) != 1 {
		t.Errorf("three entries under a bound of three: %+v", got)
	}
	four := rawZip(t, class("a", 1), class("b", 1), class("c", 1), pom("org.example", "app", "1.0"))
	if got := ReadStream(bytes.NewReader(four), "app.jar"); got.Unreadable != "it holds more than 3 entries" || len(got.Packages) != 0 {
		t.Errorf("four entries under a bound of three: %+v", got)
	}

	MaxStreamEntries, MaxStreamKept = oldEntries, 1
	one := rawZip(t, class("a", 1), class("b", 1), pom("org.example", "app", "1.0"))
	if got := ReadStream(bytes.NewReader(one), "app.jar"); got.Unreadable != "" || len(got.Packages) != 1 {
		t.Errorf("one identity under a bound of one: %+v", got)
	}
	// An unlisted identity is remembered until the directory is read, so it
	// counts toward the bound too.
	hidden := pom("org.hidden", "x", "1.0")
	hidden.unlisted = true
	two := rawZip(t, hidden, pom("org.example", "app", "1.0"))
	if got := ReadStream(bytes.NewReader(two), "app.jar"); got.Unreadable != "it holds more than 1 pom.properties and nested archives" {
		t.Errorf("two identities under a bound of one: %+v", got)
	}
}
