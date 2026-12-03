package dbcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/store"
)

// ratedSeed is a finished database holding one advisory and one NVD rating,
// with digests recorded by SetMeta.
func ratedSeed(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "seed.db")
	w, err := store.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-seed-0001", Database: "GHSA", Aliases: []string{"CVE-2026-12345"},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "qa-demo", Versions: []string{"1.0.0"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.PutRatings([]advisory.Rating{{CVE: "CVE-2026-12345", Source: "NVD",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}}); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	if err := w.SetMeta(store.Meta{BuiltAt: when,
		Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"npm"}, Records: 1, DataAsOf: when}},
		Ratings:   map[string]store.Provenance{"NVD": {DataAsOf: when, Records: 1, CoversSinceKnown: true}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

// damageRatings deletes the seed's NVD ratings after its digests were
// recorded: the shape QA 2026-12-02 E6 measured.
func damageRatings(t *testing.T, p string) {
	t.Helper()
	w, err := store.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.DeleteRatings("NVD"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// dropDigests rewrites the metadata record without its digests: a seed built
// before D173.
func dropDigests(t *testing.T, p string) {
	t.Helper()
	db, err := bolt.Open(p, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket([]byte("meta"))
		var m map[string]any
		if err := json.Unmarshal(bk.Get([]byte("meta")), &m); err != nil {
			return err
		}
		delete(m, "digests")
		blob, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return bk.Put([]byte("meta"), blob)
	}); err != nil {
		t.Fatal(err)
	}
}

// QA 2026-12-02 E6, through Update: a ratings-only build, and a seeded full
// build, of a seed whose entries are not what its build recorded fail with
// exit 2 and install nothing. Before, the ratings-only build stamped fresh
// digests over the loss and `db verify` passed the result.
func TestUpdate_RefusesADamagedSeed(t *testing.T) {
	annot := []provider.Annotator{fakeAnnotator{name: "test-annotator"}}
	osv := []provider.Provider{fakeProvider{name: "osv", covers: []string{"npm"}, advs: []advisory.Advisory{
		{ID: "GHSA-seed-0001", Database: "GHSA", Affected: []advisory.Affected{{Ecosystem: "npm", Name: "qa-demo", Versions: []string{"1.0.0"}}}}}}}
	for _, tc := range []struct {
		name        string
		ratingsOnly bool
		prepare     func(t *testing.T, p string)
		want        int
		stderr      string
	}{
		{"ratings-only healthy", true, func(*testing.T, string) {}, 0, ""},
		{"ratings-only damaged", true, damageRatings, 2, "bucket ratings does not hold what its build recorded"},
		{"ratings-only legacy", true, dropDigests, 0, "records no content digests"},
		{"seeded healthy", false, func(*testing.T, string) {}, 0, ""},
		{"seeded damaged", false, damageRatings, 2, "bucket ratings does not hold what its build recorded"},
		{"seeded legacy", false, dropDigests, 0, "records no content digests"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := ratedSeed(t)
			tc.prepare(t, seed)
			dst := filepath.Join(t.TempDir(), "vulnerability.db")
			var errOut bytes.Buffer
			var ps []provider.Provider
			if !tc.ratingsOnly {
				ps = osv
			}
			rc := Update(context.Background(), dst, seed, "", tc.ratingsOnly, ps, annot, nil, nil, io.Discard, &errOut)
			if rc != tc.want {
				t.Fatalf("Update = %d, want %d:\n%s", rc, tc.want, errOut.String())
			}
			if tc.stderr != "" && !strings.Contains(errOut.String(), tc.stderr) {
				t.Errorf("stderr does not say %q:\n%s", tc.stderr, errOut.String())
			}
			if tc.want != 0 {
				for _, p := range []string{dst, dst + ".tmp"} {
					if _, err := os.Stat(p); err == nil {
						t.Errorf("%s exists after a refused build", p)
					}
				}
				return
			}
			var out, verr bytes.Buffer
			if code := Verify(dst, &out, &verr); code != 0 {
				t.Errorf("db verify of the build = %d: %s", code, verr.String())
			}
			db, err := store.Open(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if rs, err := db.RatingsFor("CVE-2026-12345"); err != nil || len(rs) != 1 {
				t.Errorf("the seed's NVD rating did not come across: %v, %v", rs, err)
			}
		})
	}
}
