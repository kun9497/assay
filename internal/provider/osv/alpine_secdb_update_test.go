package osv

import (
	"bytes"
	"context"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/dbcmd"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/store"
)

// R2 through the build itself, the caller of SeedFrom and the writer of the
// record: `db build` records each secdb file it read in the database it
// writes, and a `db build --seed` of that database refuses a build in which
// one of those files answers 404 -- where, unseeded, the same 404 is a
// repository the release does not publish and builds.
func TestUpdate_D190_ASeededBuildRefusesASecDBFileItsSeedRead(t *testing.T) {
	records, main321 := alpineFixture(40)
	secdb := map[string]string{
		"/v3.21/main.json":      secdbJSON(map[string]map[string][]string{"aom": main321, "libpng": {"1.6.59-r0": {"CVE-2026-46675"}}}),
		"/v3.21/community.json": secdbJSON(map[string]map[string][]string{"croc": {"10.0.11-r0": {"CVE-2026-0008"}}}),
	}
	srv, _ := alpineServer(t, records, secdb)
	build := func(dst, seed string) (int, string) {
		p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
		p.alpineSecDBURL = srv.URL
		var stderr bytes.Buffer
		p.WithProgress(&stderr)
		code := dbcmd.Update(context.Background(), dst, seed, "", false, []provider.Provider{p}, nil, nil, nil, &bytes.Buffer{}, &stderr)
		return code, stderr.String()
	}
	dir := t.TempDir()
	first := filepath.Join(dir, "first", "vulnerability.db")
	if code, out := build(first, ""); code != 0 {
		t.Fatalf("first build = %d\n%s", code, out)
	} else if !strings.Contains(out, "recorded 2 file(s) as the baseline") {
		t.Errorf("the first build does not say it recorded the baseline:\n%s", out)
	}
	db, err := store.Open(first)
	if err != nil {
		t.Fatal(err)
	}
	m, err := db.Meta()
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"v3.21/main": 41, "v3.21/community": 1}; !maps.Equal(m.Providers[SourceName].SecDBFiles, want) {
		t.Fatalf("stored SecDBFiles = %v, want %v", m.Providers[SourceName].SecDBFiles, want)
	}

	// Seeded, the same files: held and said to be.
	second := filepath.Join(dir, "second", "vulnerability.db")
	if code, out := build(second, first); code != 0 || !strings.Contains(out, "2 file(s) held to the seed's per-file record") {
		t.Fatalf("seeded build of the same files = %d\n%s", code, out)
	}

	// The community file goes: seeded, the build fails naming it.
	delete(secdb, "/v3.21/community.json")
	third := filepath.Join(dir, "third", "vulnerability.db")
	code, out := build(third, first)
	if code != 2 || !strings.Contains(out, "/v3.21/community.json answers 404, and the seed's build read it with 1 fix pair(s)") ||
		!strings.Contains(out, "set ALPINE_SECDB_ENABLE=0 to build without it") {
		t.Errorf("seeded build with a recorded file gone = %d, want 2 naming the file and the switch\n%s", code, out)
	}
	if _, err := store.Open(third); err == nil {
		t.Error("the refused build left a database behind")
	}
	// Unseeded, nothing is compared: the 404 is "not published".
	if code, out := build(filepath.Join(dir, "fourth", "vulnerability.db"), ""); code != 0 {
		t.Errorf("unseeded build with the file gone = %d, want 0\n%s", code, out)
	}
}
