package source

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// zipBytes builds an archive from entries in order; a name ending .jar is
// written STORED, the way Spring Boot packs BOOT-INF/lib.
func zipBytes(t *testing.T, comment string, entries ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e[0], Method: zip.Deflate}
		if strings.HasSuffix(e[0], ".jar") {
			h.Method = zip.Store
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if comment != "" {
		if err := zw.SetComment(comment); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func openZip(data []byte) error {
	_, err := OpenZip(bytes.NewReader(data), int64(len(data)))
	return err
}

// rebase rewrites a prefixed archive's directory offsets onto the file, the
// way Spring Boot's launch-script jars are written (the QA self-launching.jar
// is one): every local header offset and the directory offset grow by the
// prefix, so the directory's base is 0 though the archive starts later.
func rebase(t *testing.T, prefix, archive []byte) []byte {
	t.Helper()
	out := append(append([]byte{}, prefix...), archive...)
	n := uint32(len(prefix))
	end := len(out) - zipEndLen // no comment in these fixtures
	if binary.LittleEndian.Uint32(out[end:]) != zipEndSig {
		t.Fatal("fixture has a comment; rebase expects none")
	}
	cdOff := binary.LittleEndian.Uint32(out[end+16:])
	entries := int(binary.LittleEndian.Uint16(out[end+10:]))
	binary.LittleEndian.PutUint32(out[end+16:], cdOff+n)
	p := int(cdOff + n)
	for range entries {
		off := binary.LittleEndian.Uint32(out[p+42:])
		binary.LittleEndian.PutUint32(out[p+42:], off+n)
		p += zipCentralHdrLen + int(binary.LittleEndian.Uint16(out[p+28:])) +
			int(binary.LittleEndian.Uint16(out[p+30:])) + int(binary.LittleEndian.Uint16(out[p+32:]))
	}
	return out
}

// Archives a scan must read: plain, commented, prefixed with offsets relative
// to the archive (what Go's writer leaves) and rebased onto the file (Spring
// Boot's), empty, and one whose directory is not in file order.
func TestOpenZip_AcceptsWholeArchives(t *testing.T) {
	script := []byte("#!/bin/bash\nexec java -jar \"$0\" \"$@\"\n")
	inner := zipBytes(t, "", [2]string{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"})
	jar := zipBytes(t, "", [2]string{"META-INF/MANIFEST.MF", "x"}, [2]string{"lib/inner.jar", string(inner)})

	reordered := append([]byte{}, jar...)
	{
		// Swap the two central headers so the directory lists the later
		// local header first: the lowest offset, not the first entry's,
		// marks the archive's start.
		end := len(reordered) - zipEndLen
		cd := int(binary.LittleEndian.Uint32(reordered[end+16:]))
		dir := reordered[cd:end]
		l0 := zipCentralHdrLen + int(binary.LittleEndian.Uint16(dir[28:])) +
			int(binary.LittleEndian.Uint16(dir[30:])) + int(binary.LittleEndian.Uint16(dir[32:]))
		swapped := append(append([]byte{}, dir[l0:]...), dir[:l0]...)
		copy(reordered[cd:end], swapped)
	}

	for name, data := range map[string][]byte{
		"plain":               jar,
		"commented":           zipBytes(t, "built by hand", [2]string{"a.txt", "x"}),
		"prefixed":            append(append([]byte{}, script...), jar...),
		"prefixed, rebased":   rebase(t, script, jar),
		"empty":               zipBytes(t, ""),
		"directory reordered": reordered,
	} {
		if err := openZip(data); err != nil {
			t.Errorf("%s: OpenZip = %v, want nil", name, err)
		}
	}
	if _, err := zip.NewReader(bytes.NewReader(reordered), int64(len(reordered))); err != nil {
		t.Fatalf("the reordered fixture is not a valid zip: %v", err)
	}
}

// Archives whose inventory cannot be confirmed, each refused as damaged.
func TestOpenZip_RefusesDamagedArchives(t *testing.T) {
	script := []byte("#!/bin/bash\nexec java -jar \"$0\" \"$@\"\n")
	inner := zipBytes(t, "", [2]string{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"})
	jar := zipBytes(t, "", [2]string{"META-INF/MANIFEST.MF", "x"}, [2]string{"lib/inner.jar", string(inner)})
	nestedEnd := bytes.Index(jar, inner) + len(inner)
	prefixed := append(append([]byte{}, script...), jar...)

	short := append([]byte{}, jar...)
	{
		// One more entry counted than the directory holds.
		end := len(short) - zipEndLen
		binary.LittleEndian.PutUint16(short[end+8:], 3)
		binary.LittleEndian.PutUint16(short[end+10:], 3)
	}
	misplaced := append([]byte{}, jar...)
	{
		// The directory size understated: it no longer ends at the record.
		end := len(misplaced) - zipEndLen
		sz := binary.LittleEndian.Uint32(misplaced[end+12:])
		binary.LittleEndian.PutUint32(misplaced[end+12:], sz-1)
	}

	for name, data := range map[string][]byte{
		"tail cut":                        jar[:len(jar)-10],
		"tail cut, prefixed":              prefixed[:len(prefixed)-10],
		"cut at the nested end":           jar[:nestedEnd],
		"cut at the nested end, prefixed": prefixed[:len(script)+nestedEnd],
		"bytes appended":                  append(append([]byte{}, jar...), "trailer"...),
		"fewer entries than counted":      short,
		"directory misplaced":             misplaced,
	} {
		err := openZip(data)
		if !errors.Is(err, ErrZipDamaged) {
			t.Errorf("%s: OpenZip = %v, want ErrZipDamaged", name, err)
		}
	}

	// No end record at all is not a damaged zip but no zip: archive/zip's
	// own error, which Classify keeps as "not a jar".
	if err := openZip([]byte("#!/bin/sh\necho hi\n")); !errors.Is(err, zip.ErrFormat) || errors.Is(err, ErrZipDamaged) {
		t.Errorf("text: OpenZip = %v, want zip.ErrFormat", err)
	}
}

// A signature split across hasLocalSig's chunk boundary is still found, and
// one starting at or past n is not.
func TestHasLocalSig_ChunkBoundaryAndLimit(t *testing.T) {
	const chunk = 64 << 10
	data := make([]byte, 2*chunk)
	at := chunk - 2
	binary.LittleEndian.PutUint32(data[at:], zipLocalSig)
	r := bytes.NewReader(data)
	if found, err := hasLocalSig(r, int64(at+1)); err != nil || !found {
		t.Errorf("hasLocalSig(split, n past start) = %v, %v; want true", found, err)
	}
	if found, err := hasLocalSig(r, int64(at)); err != nil || found {
		t.Errorf("hasLocalSig(n at the signature's start) = %v, %v; want false", found, err)
	}
}

// QA 2026-12-04 L6, at the classifier: a damaged archive under a Java
// archive's name is said to be damaged; the same bytes under another name are
// just not a jar.
func TestClassify_ADamagedPrefixedJavaArchiveSaysSo(t *testing.T) {
	script := []byte("#!/bin/bash\nexec java -jar \"$0\" \"$@\"\n")
	inner := zipBytes(t, "", [2]string{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"})
	jar := zipBytes(t, "", [2]string{"META-INF/MANIFEST.MF", "x"}, [2]string{"lib/inner.jar", string(inner)})
	cut := append(append([]byte{}, script...), jar[:len(jar)-10]...)
	dir := t.TempDir()

	named := filepath.Join(dir, "app.jar")
	if err := os.WriteFile(named, cut, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Classify(named); !errors.Is(err, ErrZipDamaged) || !strings.Contains(err.Error(), named) {
		t.Errorf("Classify(%s) = %v, want ErrZipDamaged naming the file", named, err)
	}
	unnamed := filepath.Join(dir, "app.bin")
	if err := os.WriteFile(unnamed, cut, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Classify(unnamed); err == nil || errors.Is(err, ErrZipDamaged) || !strings.Contains(err.Error(), "and not a jar") {
		t.Errorf("Classify(%s) = %v, want the not-a-jar input error", unnamed, err)
	}
	// A damaged zip that opens with the zip magic and has no Java archive's
	// name reaches the structural test too, and is only not a jar: nothing
	// said it was one.
	bundle := filepath.Join(dir, "bundle.zip")
	if err := os.WriteFile(bundle, jar[:len(jar)-10], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Classify(bundle); err == nil || errors.Is(err, ErrZipDamaged) || !strings.Contains(err.Error(), "and not a jar") {
		t.Errorf("Classify(%s) = %v, want the not-a-jar input error", bundle, err)
	}
}

// Past 65,535 entries archive/zip writes zip64 records, and the end record's
// directory fields hold their 0xFFFFFFFF markers: the directory's place is
// the zip64 record's, which archive/zip reads, and such an archive is whole.
func TestOpenZip_AcceptsAZip64Directory(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range 1 << 16 {
		if _, err := zw.CreateHeader(&zip.FileHeader{Name: "e" + strconv.Itoa(i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	if err := openZip(data); err != nil {
		t.Errorf("OpenZip(zip64) = %v, want nil", err)
	}
	if err := openZip(data[:len(data)-5]); !errors.Is(err, ErrZipDamaged) {
		t.Errorf("OpenZip(zip64, cut) = %v, want ErrZipDamaged", err)
	}
}

// A rebased launch-script jar whose directory names a local header inside
// the script, where none is: no local signature precedes that offset, so
// only the check that a local header stands where the directory says
// refuses it (mutation M18 on the L6 table survived without this case).
func TestOpenZip_RefusesADirectoryPointingIntoThePrefix(t *testing.T) {
	prefix := []byte("#!/bin/bash\n# launch script, no zip magic in here\nexec java -jar \"$0\" \"$@\"\n")
	data := rebase(t, prefix, zipBytes(t, "", [2]string{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"}))
	if err := openZip(data); err != nil {
		t.Fatalf("the whole rebased archive: %v", err)
	}
	end := len(data) - zipEndLen
	cd := int(binary.LittleEndian.Uint32(data[end+16:]))
	binary.LittleEndian.PutUint32(data[cd+42:], 12) // inside the script
	if err := openZip(data); !errors.Is(err, ErrZipDamaged) {
		t.Fatalf("a directory naming a header inside the prefix: err = %v, want ErrZipDamaged", err)
	}
}
