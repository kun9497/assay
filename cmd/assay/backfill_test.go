package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/provider/nvd"
	"github.com/kun9497/assay/internal/store"
)

// One slice of db-backfill.yml: the command and the environment that
// workflow runs. A past slice whose records have all been modified since is
// empty at NVD, truthfully, and it has to be recorded as covered: coverage
// only extends when slices touch, so one slice that cannot finish ends the
// walk.
func TestRun_DBBackfillSliceThatIsEmptyExtendsCoverage(t *testing.T) {
	now := time.Now().UTC()
	const kept = "CVE-2026-7777"
	path := filepath.Join(t.TempDir(), "seed.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PutRating(advisory.Rating{CVE: kept, Source: "NVD"}); err != nil {
		t.Fatal(err)
	}
	// The walk so far, down to 1210 days ago.
	reached := store.Provenance{CoversSince: now.AddDate(0, 0, -1210), CoversSinceKnown: true, CoversUntil: now.Add(-time.Hour), CoversUntilKnown: true}
	if err := w.SetMeta(store.Meta{BuiltAt: now, Ratings: map[string]store.Provenance{"NVD": reached}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	reg := httptest.NewServer(registry.New())
	defer reg.Close()
	u, err := url.Parse(reg.URL)
	if err != nil {
		t.Fatal(err)
	}
	ref := fmt.Sprintf("%s/assay-db:v%d", u.Host, store.SchemaVersion)
	img, err := dbartifact.Pack(path, dbartifact.Meta{SchemaVersion: store.SchemaVersion, BuiltAt: now})
	if err != nil {
		t.Fatal(err)
	}
	target, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(target, img); err != nil {
		t.Fatal(err)
	}
	signPublished(t, ref)

	calls := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 1 { // a slice asked for twice was refused once; 400 is not retried
			http.Error(w, "asked again", http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"totalResults":0,"timestamp":"2026-12-23T06:00:00.000","vulnerabilities":[]}`)
	}))
	defer api.Close()
	orig := newNVDAnnotator
	newNVDAnnotator = func(o nvd.Options) *nvd.Provider { o.BaseURL = api.URL; return orig(o) }
	defer func() { newNVDAnnotator = orig }()

	dir := t.TempDir()
	t.Setenv("ASSAY_DB_DIR", dir)
	t.Setenv("NVD_ENABLE", "1")
	t.Setenv("NVD_SINCE_DAYS", "1320")
	t.Setenv("NVD_UNTIL_DAYS", "1210")
	t.Setenv("NVD_API_KEY", "")
	// Off for the network's sake; none of them is the slice.
	for _, k := range []string{"KISA_ENABLE", "EPSS_ENABLE", "KEV_ENABLE", "EOL_ENABLE"} {
		t.Setenv(k, "0")
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"db", "build", "--seed", ref, "--ratings-only"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("db build = %d, want 0\n%s", code, stderr.String())
	}
	db, err := store.Open(filepath.Join(dir, "vulnerability.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m, err := db.Meta()
	if err != nil {
		t.Fatal(err)
	}
	got := m.Ratings["NVD"]
	if calls != 1 || !got.CoversSinceKnown || !got.CoversSince.Before(now.AddDate(0, 0, -1319)) || !got.CoversUntil.Equal(reached.CoversUntil) {
		t.Errorf("after %d requests NVD covers %v..%v, want 1 request and 1320 days ago..%v", calls, got.CoversSince, got.CoversUntil, reached.CoversUntil)
	}
	if rs, err := db.RatingsFor(kept); err != nil || len(rs) != 1 {
		t.Errorf("RatingsFor(%s) = %v, %v; want the seed's rating carried", kept, rs, err)
	}
}
