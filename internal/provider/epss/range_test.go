package epss

import (
	"context"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// QA 2026-12-02 E8: each column is held to [0, 1] on its own, the bounds
// themselves are accepted, and the refusal names the column that failed.
func TestAnnotate_HoldsBothColumnsToZeroOne(t *testing.T) {
	for _, tc := range []struct {
		row, wantErr string
	}{
		{"CVE-2026-0001,0,0", ""},
		{"CVE-2026-0001,1,1", ""},
		{"CVE-2026-0001,-0.0001,0.5", "score"},
		{"CVE-2026-0001,1.0001,0.5", "score"},
		{"CVE-2026-0001,NaN,0.5", "score"},
		{"CVE-2026-0001,-Inf,0.5", "score"},
		{"CVE-2026-0001,0.5,-0.0001", "percentile"},
		{"CVE-2026-0001,0.5,1.0001", "percentile"},
		{"CVE-2026-0001,0.5,NaN", "percentile"},
	} {
		srv := serveGzip(t, "#model_version:v1,score_date:2026-11-20T00:00:00Z\ncve,epss,percentile\n"+tc.row+"\n")
		emitted := 0
		_, err := New(Options{URL: srv.URL}).Annotate(context.Background(), func(advisory.Rating) error { emitted++; return nil })
		srv.Close()
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: %v, want accepted", tc.row, err)
		case tc.wantErr == "" && emitted != 1:
			t.Errorf("%s: %d emitted, want 1", tc.row, emitted)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr+" ")):
			t.Errorf("%s: %v, want a refusal naming the %s", tc.row, err, tc.wantErr)
		case tc.wantErr != "" && emitted != 0:
			t.Errorf("%s: an out-of-range row was emitted", tc.row)
		}
	}
}
