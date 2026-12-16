package dbcmd

import (
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/store"
)

// publishDBBearing is publishDB whose osv provider also recorded, per secdb
// file, the packages that name a CVE fix (nil: no such record, as a
// database built before it).
func publishDBBearing(t *testing.T, files, bearing map[string]int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var rs []advisory.Rating
	for i := 0; i < 3; i++ {
		rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2026-%d", i), Source: "NVD"})
	}
	for i := 0; i < 100; i++ {
		rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2025-%d", i), Source: "EPSS"})
	}
	for i := 0; i < 20; i++ {
		rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2024-%d", i), Source: "KEV", KEV: true})
	}
	if err := w.PutRatings(rs); err != nil {
		t.Fatal(err)
	}
	known := store.Provenance{CoversSinceKnown: true}
	if err := w.SetMeta(store.Meta{
		BuiltAt: time.Now().UTC(),
		Providers: map[string]store.Provenance{"osv": {DataAsOf: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
			SecDBFiles: files, SecDBFixBearing: bearing}},
		Ratings: map[string]store.Provenance{"NVD": known, "EPSS": known, "KEV": known},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// D190 revised 2026-12-16, through Push. A candidate whose secdb file names
// the packages it did and fewer of them name a CVE fix, beyond CountFell, is
// refused with each file and both counts named; within the tolerance it
// publishes. A file the candidate did not read is the package-count guard's
// and is reported once, by it. A file read and not counted (a database
// built before the record) is refused. The counts are v3.25's files of
// 2026-12-14: 304 and 523 packages, 298 and 512 of them with a CVE fix.
func TestPush_D190_RefusesACandidateWhoseSecDBFilesLostTheirCVEFixes(t *testing.T) {
	files := map[string]int{"v3.25/main": 304, "v3.25/community": 523}
	published := map[string]int{"v3.25/main": 298, "v3.25/community": 512}
	with := func(m map[string]int, file string, n int) map[string]int {
		m = maps.Clone(m)
		if n < 0 {
			delete(m, file)
		} else {
			m[file] = n
		}
		return m
	}
	const means = "name fewer packages that name a CVE fix"
	for _, tc := range []struct {
		name           string
		files, bearing map[string]int
		want, notWant  string // want "" publishes
	}{
		{"the same counts", files, published, "", ""},
		{"more packages with a fix", files, with(published, "v3.25/community", 600), "", ""},
		{"within 5% fewer", files, with(published, "v3.25/community", 512-26), "", ""},
		{"beyond 5% fewer", files, with(published, "v3.25/community", 512-27), "v3.25/community 512 -> 485", ""},
		{"half rewritten, every package still named", files, with(published, "v3.25/community", 256), "v3.25/community 512 -> 256", ""},
		{"none left with a fix", files, with(published, "v3.25/main", 0), "v3.25/main 298 -> 0", ""},
		{"both files", files, map[string]int{"v3.25/main": 100, "v3.25/community": 100}, "v3.25/community 512 -> 100, v3.25/main 298 -> 100", ""},
		{"read and not counted", files, nil, "v3.25/community 512 -> not counted, v3.25/main 298 -> not counted", ""},
		// Not read: the package-count guard's message alone.
		{"a file not read", with(files, "v3.25/community", -1), with(published, "v3.25/community", -1), "v3.25/community 523 -> not read", means},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := liveRegistry(t)
			if code, errOut := pushTo(t, publishDBBearing(t, files, published), ref, false); code != 0 {
				t.Fatalf("publishing the baseline = %d\n%s", code, errOut)
			}
			if got := publishedMeta(t, ref).SecDBFixBearing; !maps.Equal(got, published) {
				t.Fatalf("published annotation = %v, want %v", got, published)
			}
			code, errOut := pushTo(t, publishDBBearing(t, tc.files, tc.bearing), ref, false)
			if tc.want == "" {
				if code != 0 {
					t.Errorf("Push = %d, want 0\n%s", code, errOut)
				}
				if got := publishedMeta(t, ref).SecDBFixBearing; tc.bearing != nil && !maps.Equal(got, tc.bearing) {
					t.Errorf("published annotation after the push = %v, want %v", got, tc.bearing)
				}
				return
			}
			if code != 2 || !strings.Contains(errOut, tc.want) {
				t.Errorf("Push = %d, want 2 naming %q\n%s", code, tc.want, errOut)
			}
			if tc.notWant == "" && (!strings.Contains(errOut, means) || !strings.Contains(errOut, "--force")) {
				t.Errorf("the refusal does not say what fell or the way through:\n%s", errOut)
			}
			if tc.notWant != "" && strings.Contains(errOut, tc.notWant) {
				t.Errorf("a file not read is reported twice:\n%s", errOut)
			}
			if got := publishedMeta(t, ref).SecDBFixBearing; !maps.Equal(got, published) {
				t.Errorf("the refused push replaced the artifact: annotation now %v", got)
			}
			// --force, the documented override, publishes it.
			if code, errOut := pushTo(t, publishDBBearing(t, tc.files, tc.bearing), ref, true); code != 0 {
				t.Errorf("Push --force = %d, want 0\n%s", code, errOut)
			}
		})
	}
}

// A published artifact with no record of the packages that name a CVE fix
// -- every artifact before it, today's included, whose manifest carries
// only dev.assay.secdb-files -- compares nothing for this record, while the
// package-count guard still holds it. And one published from a database
// without the record carries "{}", which compares nothing either.
func TestPush_D190_APublishedArtifactWithoutTheFixRecordComparesNothing(t *testing.T) {
	files := map[string]int{"v3.25/main": 304, "v3.25/community": 523}
	t.Run("only the old annotation", func(t *testing.T) {
		ref := liveRegistry(t)
		if code, errOut := pushTo(t, publishDBBearing(t, files, map[string]int{"v3.25/main": 298, "v3.25/community": 512}), ref, false); code != 0 {
			t.Fatalf("baseline = %d\n%s", code, errOut)
		}
		stripAnnotations(t, ref, dbartifact.AnnotationSecDBFixBearing)
		m := publishedMeta(t, ref)
		if m.SecDBFixBearing != nil || !maps.Equal(m.SecDBFiles, files) {
			t.Fatalf("stripped manifest: SecDBFixBearing = %v, SecDBFiles = %v", m.SecDBFixBearing, m.SecDBFiles)
		}
		if code, errOut := pushTo(t, publishDBBearing(t, files, map[string]int{"v3.25/main": 1, "v3.25/community": 1}), ref, false); code != 0 {
			t.Errorf("Push = %d, want 0 (nothing to compare)\n%s", code, errOut)
		}
		// The package-count guard still holds the same artifact.
		stripAnnotations(t, ref, dbartifact.AnnotationSecDBFixBearing)
		code, errOut := pushTo(t, publishDBBearing(t, map[string]int{"v3.25/main": 304}, map[string]int{"v3.25/main": 298}), ref, false)
		if code != 2 || !strings.Contains(errOut, "v3.25/community 523 -> not read") {
			t.Errorf("Push = %d, want 2 from the package-count guard\n%s", code, errOut)
		}
	})
	t.Run("an empty record", func(t *testing.T) {
		ref := liveRegistry(t)
		if code, errOut := pushTo(t, publishDBBearing(t, files, nil), ref, false); code != 0 {
			t.Fatalf("baseline = %d\n%s", code, errOut)
		}
		if got := publishedMeta(t, ref).SecDBFixBearing; got == nil || len(got) != 0 {
			t.Fatalf("annotation of a database without the record = %v, want {} (written, empty)", got)
		}
		if code, errOut := pushTo(t, publishDBBearing(t, files, map[string]int{"v3.25/main": 1}), ref, false); code != 0 {
			t.Errorf("Push = %d, want 0\n%s", code, errOut)
		}
	})
}

// The record round-trips from the database the build wrote to the manifest
// a push reads, beside the package count.
func TestMetaOf_SecDBFixBearing(t *testing.T) {
	path := publishDBBearing(t, map[string]int{"v3.21/main": 41}, map[string]int{"v3.21/main": 40})
	m, err := artifactMetaFromDB(path)
	if err != nil {
		t.Fatal(err)
	}
	img, err := dbartifact.Pack(path, m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := dbartifact.MetaOf(img)
	if err != nil || !maps.Equal(got.SecDBFixBearing, map[string]int{"v3.21/main": 40}) || !maps.Equal(got.SecDBFiles, map[string]int{"v3.21/main": 41}) {
		t.Errorf("MetaOf = %v, %v, %v", got.SecDBFixBearing, got.SecDBFiles, err)
	}
}

// The guard itself, for the branch Push cannot reach: a file not read is
// passed over here (the package-count guard runs first and refuses it).
func TestSecDBFixRegression_AFileNotReadIsTheNeighboursToReport(t *testing.T) {
	cur := dbartifact.Meta{SecDBFiles: map[string]int{"v3.25/main": 304}, SecDBFixBearing: map[string]int{"v3.25/main": 298}}
	if got := secdbFixRegression(cur, dbartifact.Meta{}); got != "" {
		t.Errorf("a file not read: %q, want nothing (secdbFileRegression reports it)", got)
	}
	if got := secdbFixRegression(dbartifact.Meta{SecDBFiles: cur.SecDBFiles}, dbartifact.Meta{SecDBFiles: cur.SecDBFiles, SecDBFixBearing: map[string]int{"v3.25/main": 0}}); got != "" {
		t.Errorf("no published record: %q, want nothing", got)
	}
}
