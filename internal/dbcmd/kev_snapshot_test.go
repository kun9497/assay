package dbcmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/provider/kev"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-03 H4, through Update and the real KEV annotator, rebuilding
// the database in place as the nightly does: a catalog whose declared count
// matches its array but whose rows repeat or blank a cveID fails the build,
// and the database already installed keeps its KEV listing for the CVE the
// bad row displaced. A catalog that really drops a CVE, and says so in its
// count, is taken.
func TestUpdate_KEVSnapshotMustNameDistinctCVEs(t *testing.T) {
	const listed, other = "CVE-2021-44228", "CVE-2021-45046"
	var feed string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, feed) }))
	defer srv.Close()
	catalog := func(count int, ids ...string) string {
		rows := ""
		for i, id := range ids {
			if i > 0 {
				rows += ","
			}
			rows += fmt.Sprintf(`{"cveID":%q,"dateAdded":"2021-12-10","knownRansomwareCampaignUse":"Known"}`, id)
		}
		return fmt.Sprintf(`{"dateReleased":"2026-11-30T19:44:39.2733Z","count":%d,"vulnerabilities":[%s]}`, count, rows)
	}
	dst := filepath.Join(t.TempDir(), "vulnerability.db")
	kevOf := func() bool {
		t.Helper()
		db, err := store.Open(dst)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		rs, err := db.RatingsFor(listed)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			if r.Source == kev.SourceName && r.KEV {
				return true
			}
		}
		return false
	}
	build := func(body string) int {
		t.Helper()
		feed = body
		var errOut bytes.Buffer
		rc := Update(context.Background(), dst, ratedSeed(t), "", true, nil,
			[]provider.Annotator{kev.New(kev.Options{URL: srv.URL})}, nil, nil, io.Discard, &errOut)
		t.Logf("build: exit %d\n%s", rc, errOut.String())
		return rc
	}

	if rc := build(catalog(2, listed, other)); rc != 0 || !kevOf() {
		t.Fatalf("healthy catalog: exit %d, %s listed %v; want 0 and listed", rc, listed, kevOf())
	}
	for name, body := range map[string]string{
		"duplicate": catalog(2, other, other),
		"blank":     catalog(2, "", other),
	} {
		if rc := build(body); rc != 2 {
			t.Errorf("%s catalog: exit %d, want 2", name, rc)
		}
		if !kevOf() {
			t.Errorf("%s catalog: the installed database lost %s's KEV listing", name, listed)
		}
	}
	if rc := build(catalog(1, other)); rc != 0 || kevOf() {
		t.Errorf("a catalog that drops %s and counts 1: exit %d, still listed %v; want 0 and no listing", listed, rc, kevOf())
	}
}
