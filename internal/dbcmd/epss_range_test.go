package dbcmd

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/provider/epss"
	"github.com/kun9497/assay/internal/store"
)

func mustFloat(t *testing.T, s string) float64 {
	t.Helper()
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// QA 2026-12-02 E8, through Update and the real EPSS annotator: a score or
// percentile outside [0, 1] fails the build with exit 2 and reaches no
// database, as an unparseable one already did; 0 and 1 are accepted.
func TestUpdate_EPSSOutsideZeroOneIsRefused(t *testing.T) {
	for _, tc := range []struct {
		label, score, pct string
		want              int
	}{
		{"valid", "0.80", "0.99", 0},
		{"zero", "0", "0", 0},
		{"one", "1", "1", 0},
		{"negative score", "-0.80", "0.99", 2},
		{"score above one", "1.8", "0.99", 2},
		{"percentile above one", "0.5", "1.01", 2},
		{"NaN score", "NaN", "0.5", 2},
		{"infinite percentile", "0.5", "+Inf", 2},
		{"unparseable", "none", "0.99", 2},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var zipped bytes.Buffer
			gz := gzip.NewWriter(&zipped)
			fmt.Fprintf(gz, "#model_version:v2025.03.14,score_date:2026-11-20T00:00:00Z\ncve,epss,percentile\nCVE-2026-12345,%s,%s\n", tc.score, tc.pct)
			gz.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(zipped.Bytes()) }))
			defer srv.Close()
			dst := filepath.Join(t.TempDir(), "vulnerability.db")
			var errOut bytes.Buffer
			rc := Update(context.Background(), dst, ratedSeed(t), "", true, nil,
				[]provider.Annotator{epss.New(epss.Options{URL: srv.URL})}, nil, nil, io.Discard, &errOut)
			if rc != tc.want {
				t.Fatalf("Update = %d, want %d:\n%s", rc, tc.want, errOut.String())
			}
			if rc != 0 {
				if !strings.Contains(errOut.String(), "annotator EPSS") {
					t.Errorf("the refusal does not name the EPSS annotator:\n%s", errOut.String())
				}
				if _, err := os.Stat(dst); err == nil {
					t.Error("a refused build installed a database")
				}
				return
			}
			db, err := store.Open(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			rs, err := db.RatingsFor("CVE-2026-12345")
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, r := range rs {
				if r.Source == "EPSS" {
					found = true
					if want := fmt.Sprint(mustFloat(t, tc.score)); fmt.Sprint(r.EPSS) != want {
						t.Errorf("stored EPSS %v, want %s", r.EPSS, want)
					}
				}
			}
			if !found {
				t.Errorf("no EPSS rating stored for an in-range row: %+v", rs)
			}
		})
	}
}
