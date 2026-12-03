package nvd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// QA 2026-12-03 C15: a page answered with an earlier page's records. The
// cursor advanced by the records returned, the second CVE was never read and
// kept its stale rating, and the window was recorded as covered.
func TestAnnotate_APageThatBeginsElsewhereIsNotTheCursorsPage(t *testing.T) {
	const critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	rec := func(n int) string {
		return fmt.Sprintf(`{"cve":{"id":"CVE-2099-2000%d","metrics":{"cvssMetricV31":[{"cvssData":{"vectorString":%q}}]}}}`, n, critical)
	}
	page := func(w http.ResponseWriter, start int) {
		fmt.Fprintf(w, `{"totalResults":2,"startIndex":%d,"timestamp":"2026-11-02T00:00:00.000","vulnerabilities":[%s]}`, start, rec(start+1))
	}
	restoreWaits := retryWaits
	retryWaits = []time.Duration{0, 0, 0}
	defer func() { retryWaits = restoreWaits }()

	for name, repeats := range map[string]int{"repeated once, then answered": 1, "repeated on every attempt": 99} {
		t.Run(name, func(t *testing.T) {
			served := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				start := 0
				fmt.Sscanf(r.URL.Query().Get("startIndex"), "%d", &start)
				if start == 1 && served < repeats {
					served++
					page(w, 0) // the first page again
					return
				}
				page(w, start)
			}))
			defer srv.Close()
			got := map[string]string{}
			p := New(Options{BaseURL: srv.URL, PageSize: 1, Pause: durPtr(0)})
			_, err := p.Annotate(context.Background(), func(r advisory.Rating) error {
				got[r.CVE] = r.Severity[0].Score
				return nil
			})
			if repeats == 1 {
				if err != nil || got["CVE-2099-20002"] != critical {
					t.Fatalf("err = %v, ratings %v: the page asked again should have rated CVE-2099-20002", err, got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "asked for the page at startIndex 1 and was answered with the page at startIndex 0") {
				t.Fatalf("err = %v, ratings %v: a window whose second page never came must not be recorded as read", err, got)
			}
		})
	}
}

// An answer with no startIndex says nothing about where it begins, and is
// read as before: the field is not one every mirror carries.
func TestAnnotate_AnAnswerWithoutStartIndexIsRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"totalResults":1,"timestamp":"2026-11-02T00:00:00.000","vulnerabilities":[{"cve":{"id":"CVE-2099-1","metrics":{"cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}]}`)
	}))
	defer srv.Close()
	n := 0
	p := New(Options{BaseURL: srv.URL, PageSize: 1, Pause: durPtr(0)})
	if _, err := p.Annotate(context.Background(), func(advisory.Rating) error { n++; return nil }); err != nil || n != 1 {
		t.Fatalf("err = %v after %d ratings, want the page read", err, n)
	}
}
