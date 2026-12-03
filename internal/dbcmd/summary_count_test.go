package dbcmd

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-02 B10: the "database updated: N advisories" line names what
// the database holds, on a full build that carried frozen records and on a
// ratings-only build of it. The ratings-only line had summed the seed's
// provider counts and printed 3 over a database of 5.
func TestUpdate_SummaryCountsTheStoredRecords(t *testing.T) {
	stored := func(path string) int {
		t.Helper()
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		total, _, err := db.AdvisoryCounts()
		if err != nil {
			t.Fatal(err)
		}
		return total
	}
	full := filepath.Join(t.TempDir(), "with-frozen.db")
	var out, errOut bytes.Buffer
	if rc := Update(context.Background(), full, t1Seed(t), "", false, []provider.Provider{goOnly()}, nil, nil, nil, &out, &errOut); rc != 0 {
		t.Fatalf("full build = %d:\n%s", rc, errOut.String())
	}
	n := stored(full)
	if n != 5 {
		t.Fatalf("fixture: full build stored %d advisories, want 5 (3 fetched, 2 carried)", n)
	}
	if want := fmt.Sprintf("database updated: %d advisories at ", n); !strings.HasPrefix(out.String(), want) {
		t.Errorf("full build printed %q, want it to start %q", out.String(), want)
	}

	rerate := filepath.Join(t.TempDir(), "rerate.db")
	out.Reset()
	errOut.Reset()
	annot := fakeAnnotator{name: "NVD", ratings: []advisory.Rating{{CVE: "CVE-2026-0001", Source: "NVD"}}}
	if rc := Update(context.Background(), rerate, full, "", true, nil, []provider.Annotator{annot}, nil, nil, &out, &errOut); rc != 0 {
		t.Fatalf("ratings-only build = %d:\n%s", rc, errOut.String())
	}
	if got := stored(rerate); got != n {
		t.Fatalf("fixture: ratings-only build stored %d advisories, want the seed's %d", got, n)
	}
	if want := fmt.Sprintf("database updated: %d advisories at ", n); !strings.HasPrefix(out.String(), want) {
		t.Errorf("ratings-only build printed %q, want it to start %q", out.String(), want)
	}
}
