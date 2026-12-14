package dbcmd

import (
	"bytes"
	"context"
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

// publishDB builds a database whose osv provider recorded files (nil: no
// record) and which holds epss EPSS and kev KEV ratings beside three NVD
// ones, built now -- so each later call is not "built before" the last.
func publishDB(t *testing.T, files map[string]int, epss, kev int) string {
	t.Helper()
	return publishDBFrozen(t, files, nil, epss, kev)
}

// publishDBFrozen is publishDB whose osv provider also carried frozen keys
// forward from its seed (D110).
func publishDBFrozen(t *testing.T, files map[string]int, frozen []string, epss, kev int) string {
	t.Helper()
	var fz map[string]time.Time
	for _, key := range frozen {
		if fz == nil {
			fz = map[string]time.Time{}
		}
		fz[key] = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	}
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var rs []advisory.Rating
	for i := 0; i < 3; i++ {
		rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2026-%d", i), Source: "NVD"})
	}
	for i := 0; i < epss; i++ {
		rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2025-%d", i), Source: "EPSS"})
	}
	for i := 0; i < kev; i++ {
		rs = append(rs, advisory.Rating{CVE: fmt.Sprintf("CVE-2024-%d", i), Source: "KEV", KEV: true})
	}
	if err := w.PutRatings(rs); err != nil {
		t.Fatal(err)
	}
	known := store.Provenance{CoversSinceKnown: true}
	if err := w.SetMeta(store.Meta{
		BuiltAt:   time.Now().UTC(),
		Providers: map[string]store.Provenance{"osv": {DataAsOf: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC), SecDBFiles: files, Frozen: fz}},
		Ratings:   map[string]store.Provenance{"NVD": known, "EPSS": known, "KEV": known},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// N-DB-1 through Push. The supplement is a few hundred records beside an
// Alpine key's ten thousand, so a candidate that lost a secdb file passed
// the per-key 20% guard; the per-file record the build writes is what the
// guard holds it to now. Refused: a file not read, or one whose pairs fell
// beyond the tolerance; published: one pair fewer, a file more, and a
// published artifact that recorded nothing.
func TestPush_D190_RefusesACandidateThatLostASecDBFile(t *testing.T) {
	published := map[string]int{"v3.25/main": 3797, "v3.25/community": 7664, "v3.3/community": 0}
	with := func(file string, n int) map[string]int {
		m := maps.Clone(published)
		if n < 0 {
			delete(m, file)
		} else {
			m[file] = n
		}
		return m
	}
	for _, tc := range []struct {
		name  string
		files map[string]int
		want  string // "" publishes
	}{
		{"the same files", published, ""},
		{"a file within 5% fewer", with("v3.25/community", 7664-384), ""},
		{"a file more", with("v3.26/main", 10), ""},
		{"a file not read", with("v3.25/community", -1), "v3.25/community 7664 -> not read"},
		{"a file emptied", with("v3.25/community", 0), "v3.25/community 7664 -> 0"},
		{"a file beyond 5% fewer", with("v3.25/community", 7664-385), "v3.25/community 7664 -> 7279"},
		{"the legitimately empty file not read", with("v3.3/community", -1), "v3.3/community 0 -> not read"},
		{"no record at all (ALPINE_SECDB_ENABLE=0)", nil, "v3.25/community 7664 -> not read, v3.25/main 3797 -> not read, v3.3/community 0 -> not read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := liveRegistry(t)
			var out, errOut bytes.Buffer
			if code := Push(context.Background(), publishDB(t, published, 100, 20), ref, false, &out, &errOut); code != 0 {
				t.Fatalf("publishing the baseline = %d\n%s", code, errOut.String())
			}
			if got := publishedMeta(t, ref).SecDBFiles; !maps.Equal(got, published) {
				t.Fatalf("published annotation = %v, want %v", got, published)
			}
			out.Reset()
			errOut.Reset()
			code := Push(context.Background(), publishDB(t, tc.files, 100, 20), ref, false, &out, &errOut)
			if tc.want == "" {
				if code != 0 {
					t.Errorf("Push = %d, want 0\n%s", code, errOut.String())
				}
				return
			}
			if code != 2 || !strings.Contains(errOut.String(), tc.want) || !strings.Contains(errOut.String(), "ALPINE_SECDB_ENABLE=0") {
				t.Errorf("Push = %d, want 2 naming %q\n%s", code, tc.want, errOut.String())
			}
			if got := publishedMeta(t, ref).SecDBFiles; !maps.Equal(got, published) {
				t.Errorf("the refused push replaced the artifact: annotation now %v", got)
			}
		})
	}
	// A one-pair file emptied: inside the one-row allowance by arithmetic,
	// and a fall all the same, because a fall to zero always is.
	t.Run("a one-pair file emptied", func(t *testing.T) {
		ref := liveRegistry(t)
		var out, errOut bytes.Buffer
		one := map[string]int{"v3.25/main": 3797, "v3.21/community": 1}
		if code := Push(context.Background(), publishDB(t, one, 100, 20), ref, false, &out, &errOut); code != 0 {
			t.Fatalf("baseline = %d\n%s", code, errOut.String())
		}
		errOut.Reset()
		code := Push(context.Background(), publishDB(t, map[string]int{"v3.25/main": 3797, "v3.21/community": 0}, 100, 20), ref, false, &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "v3.21/community 1 -> 0") {
			t.Errorf("Push = %d, want 2 naming the emptied file\n%s", code, errOut.String())
		}
	})
	// A published artifact that recorded nothing (before the record, or
	// built with the supplement off) has nothing to compare.
	t.Run("nothing recorded on the published side", func(t *testing.T) {
		ref := liveRegistry(t)
		var out, errOut bytes.Buffer
		if code := Push(context.Background(), publishDB(t, nil, 100, 20), ref, false, &out, &errOut); code != 0 {
			t.Fatalf("baseline = %d\n%s", code, errOut.String())
		}
		if got := publishedMeta(t, ref).SecDBFiles; got == nil || len(got) != 0 {
			t.Fatalf("annotation of an artifact with no record = %v, want {} (written, empty)", got)
		}
		if code := Push(context.Background(), publishDB(t, map[string]int{"v3.25/main": 1}, 100, 20), ref, false, &out, &errOut); code != 0 {
			t.Errorf("Push = %d, want 0\n%s", code, errOut.String())
		}
	})
}

// D110 through Push: a candidate that carries Alpine:v3.25 frozen did not
// ask secdb for v3.25's files, so their absence is not compared; an Alpine
// key frozen beside them does not excuse another release's lost file, and a
// file the candidate did read under a frozen key is still held.
func TestPush_D190_AFrozenKeysSecDBFilesAreNotCompared(t *testing.T) {
	published := map[string]int{"v3.25/main": 3797, "v3.25/community": 7664, "v3.19/main": 2000}
	for _, tc := range []struct {
		name   string
		files  map[string]int
		frozen []string
		want   string // "" publishes
	}{
		{"v3.25 frozen, its files not read", map[string]int{"v3.19/main": 2000}, []string{"Alpine:v3.25"}, ""},
		{"v3.25 not frozen, its files not read", map[string]int{"v3.19/main": 2000}, nil,
			"v3.25/community 7664 -> not read, v3.25/main 3797 -> not read"},
		{"another key frozen", map[string]int{"v3.25/main": 3797, "v3.25/community": 7664}, []string{"Alpine:v3.25", "Debian:11"},
			"v3.19/main 2000 -> not read"},
		{"a file read under a frozen key still held", map[string]int{"v3.25/main": 3797, "v3.25/community": 10, "v3.19/main": 2000}, []string{"Alpine:v3.25"},
			"v3.25/community 7664 -> 10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := liveRegistry(t)
			var out, errOut bytes.Buffer
			if code := Push(context.Background(), publishDB(t, published, 100, 20), ref, false, &out, &errOut); code != 0 {
				t.Fatalf("publishing the baseline = %d\n%s", code, errOut.String())
			}
			errOut.Reset()
			code := Push(context.Background(), publishDBFrozen(t, tc.files, tc.frozen, 100, 20), ref, false, &out, &errOut)
			if tc.want == "" {
				if code != 0 {
					t.Errorf("Push = %d, want 0\n%s", code, errOut.String())
				}
				return
			}
			if code != 2 || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("Push = %d, want 2 naming %q\n%s", code, tc.want, errOut.String())
			}
		})
	}
}

// N-DB-2 through Push: EPSS and KEV are re-fetched whole and may shrink, but
// not to almost nothing. One row each over 100 and 20 was published before.
func TestPush_NDB2_ASnapshotThatShrankToAlmostNothingIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name      string
		epss, kev int
		want      string
	}{
		{"both as before", 100, 20, ""},
		{"EPSS 5% fewer, KEV one fewer", 95, 19, ""},
		{"EPSS to one", 1, 20, "holds 100 rating(s) and this one holds 1 from EPSS"},
		{"KEV to one", 100, 1, "holds 20 rating(s) and this one holds 1 from KEV"},
		{"EPSS 6% fewer", 94, 20, "holds 100 rating(s) and this one holds 94 from EPSS"},
		{"KEV two fewer", 100, 18, "holds 20 rating(s) and this one holds 18 from KEV"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := liveRegistry(t)
			var out, errOut bytes.Buffer
			if code := Push(context.Background(), publishDB(t, nil, 100, 20), ref, false, &out, &errOut); code != 0 {
				t.Fatalf("baseline = %d\n%s", code, errOut.String())
			}
			errOut.Reset()
			code := Push(context.Background(), publishDB(t, nil, tc.epss, tc.kev), ref, false, &out, &errOut)
			if tc.want == "" {
				if code != 0 {
					t.Errorf("Push = %d, want 0\n%s", code, errOut.String())
				}
				return
			}
			if code != 2 || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("Push = %d, want 2 naming %q\n%s", code, tc.want, errOut.String())
			}
			if got := publishedMeta(t, ref).RatingCounts; got["EPSS"] != 100 || got["KEV"] != 20 {
				t.Errorf("the refused push replaced the artifact: %v", got)
			}
		})
	}
}

// The annotation round-trips from the database the build wrote to the
// manifest a push reads (artifactMetaFromDB, then Pack and MetaOf).
func TestMetaOf_SecDBFiles(t *testing.T) {
	path := publishDB(t, map[string]int{"v3.21/main": 41}, 0, 0)
	m, err := artifactMetaFromDB(path)
	if err != nil {
		t.Fatal(err)
	}
	img, err := dbartifact.Pack(path, m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := dbartifact.MetaOf(img)
	if err != nil || !maps.Equal(got.SecDBFiles, map[string]int{"v3.21/main": 41}) {
		t.Errorf("MetaOf = %v, %v", got.SecDBFiles, err)
	}
}
