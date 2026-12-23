package nvd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// NVD filters on each record's CURRENT lastModified, so a window that closed
// in the past empties as its records are modified again: 2023-05-01 to
// 2023-08-28 answered totalResults 0 on 2026-12-23. Only a window reaching
// the present is one NVD cannot have nothing for.
func TestAnnotate_AnEmptyWindowClosedInThePastIsCoverage(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	old := nowUTC
	nowUTC = func() time.Time { return now }
	t.Cleanup(func() { nowUTC = old })
	const empty = `{"totalResults":0,"timestamp":"2026-12-23T06:00:00.000","vulnerabilities":[]}`
	page := onePage("2026-12-23T06:00:00.000")
	day := 24 * time.Hour

	for _, tc := range []struct {
		name         string
		since, until time.Time
		seed         time.Time // the seed's CoversUntil, if any
		// bodies[i] answers request i; the last one answers every later one.
		bodies  []string
		refused bool
		calls   int // when not refused: an accepted answer is not asked for again
		rated   int
	}{
		{"a backfill slice", now.Add(-1320 * day), now.Add(-1210 * day), time.Time{}, []string{empty}, false, 1, 0},
		{"ended a second over 24 hours ago", now.Add(-10 * day), now.Add(-day - time.Second), time.Time{}, []string{empty}, false, 1, 0},
		// 300 days and one of overlap: windows ending 181 and 61 days ago,
		// and now.
		{"the first two of a resume's three windows", now.Add(-3 * day), time.Time{}, now.Add(-300 * day), []string{empty, empty, page}, false, 3, 1},

		{"ended exactly 24 hours ago", now.Add(-10 * day), now.Add(-day), time.Time{}, []string{empty}, true, 0, 0},
		{"ended an hour ago", now.Add(-10 * day), now.Add(-time.Hour), time.Time{}, []string{empty}, true, 0, 0},
		// A walk's window is judged by its own end, not by the walk's.
		{"a resume's first window, ended 12 hours ago", now.Add(-3 * day), time.Time{}, now.Add(-maxWindow + 12*time.Hour), []string{empty}, true, 0, 0},
		{"the last of a resume's three windows", now.Add(-3 * day), time.Time{}, now.Add(-300 * day), []string{empty, empty, empty}, true, 0, 0},
		// No start, no dates in the request: the whole feed is what was
		// asked for, whatever until says.
		{"the whole feed with an end in the past", time.Time{}, now.Add(-1210 * day), time.Time{}, []string{empty}, true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, tc.bodies[min(calls, len(tc.bodies)-1)])
				calls++
			}))
			defer srv.Close()
			p := New(Options{BaseURL: srv.URL, Since: tc.since, Until: tc.until, Pause: durPtr(0)})
			if !tc.seed.IsZero() {
				if err := p.ResumeFrom(store.Provenance{CoversUntil: tc.seed, CoversUntilKnown: true}); err != nil {
					t.Fatal(err)
				}
			}
			rated := 0
			prov, err := p.Annotate(context.Background(), func(advisory.Rating) error { rated++; return nil })
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "totalResults 0 for") {
					t.Fatalf("err = %v, want the empty window refused", err)
				}
				if prov.CoversSinceKnown || prov.CoversUntilKnown {
					t.Errorf("coverage %v..%v recorded for a window that was not read", prov.CoversSince, prov.CoversUntil)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wantUntil := tc.until
			if wantUntil.IsZero() {
				wantUntil = now
			}
			if !prov.CoversUntilKnown || !prov.CoversUntil.Equal(wantUntil) || calls != tc.calls || rated != tc.rated {
				t.Errorf("CoversUntil = %v after %d requests with %d rated, want %v after %d with %d",
					prov.CoversUntil, calls, rated, wantUntil, tc.calls, tc.rated)
			}
		})
	}
}

// The run reads the clock once. Judged by a clock read per window, or per
// retry, a window ending just inside the 24 hours is refused, waits its
// retry out, and is taken as empty.
func TestAnnotate_ARetryDoesNotCloseTheWindow(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	old, calls := nowUTC, 0
	nowUTC = func() time.Time { calls++; return now.Add(time.Duration(calls) * time.Hour) }
	t.Cleanup(func() { nowUTC = old })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"totalResults":0,"vulnerabilities":[]}`)
	}))
	defer srv.Close()
	// 23.5 hours before the first reading, 24.5 before the second.
	p := New(Options{BaseURL: srv.URL, Since: now.AddDate(0, 0, -10), Until: now.Add(-22*time.Hour - 30*time.Minute), Pause: durPtr(0)})
	if _, err := p.Annotate(context.Background(), func(advisory.Rating) error { return nil }); err == nil || !strings.Contains(err.Error(), "totalResults 0 for") {
		t.Errorf("err = %v, want the empty window refused", err)
	}
}

// A closed window may be empty only as the answer to its first request. Zero
// from a later page was taken as the window's content: the shrink rule
// stepped back to nothing, the walk ended as complete with the pages after it
// unread, and the bound moved past them for good.
func TestAnnotate_AWindowDoesNotEmptyBetweenTwoRequests(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	old := nowUTC
	nowUTC = func() time.Time { return now }
	t.Cleanup(func() { nowUTC = old })
	day := 24 * time.Hour
	const empty = `{"totalResults":0,"vulnerabilities":[]}`
	// one rated record of total, at the offset the walk asks for.
	holding := func(total, startIndex int) string {
		return fmt.Sprintf(`{"totalResults":%d,"startIndex":%d,"vulnerabilities":[{"cve":{"id":"CVE-2026-%d","metrics":{`+
			`"cvssMetricV31":[{"cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}]}`, total, startIndex, startIndex+1)
	}

	for _, tc := range []struct {
		name         string
		since, until time.Time
		// bodies[i] answers request i; the last one answers every later one.
		bodies []string
		// refused is what the error says the walk had been told, "" for a
		// walk that ends well.
		refused string
		rated   int
	}{
		{"the second page of a slice closed long ago", now.Add(-240 * day), now.Add(-121 * day),
			[]string{holding(5, 0), empty}, "at startIndex 1, after an earlier page of the same walk reported 5", 1},
		// The cursor is back at 0, and the request is still not the window's
		// first: page two said one record had left, the walk stepped back.
		{"the first offset again, after a step back", now.Add(-240 * day), now.Add(-121 * day),
			[]string{holding(5, 0), holding(4, 1), empty}, "at startIndex 0, after an earlier page of the same walk reported 4", 1},
		{"the second page of a window that reaches the present", now.Add(-10 * day), time.Time{},
			[]string{holding(5, 0), empty}, "at startIndex 1, after an earlier page of the same walk reported 5", 1},
		{"the second page of a window under a day long", now.Add(-200*day - 6*time.Hour), now.Add(-200 * day),
			[]string{holding(5, 0), empty}, "at startIndex 1, after an earlier page of the same walk reported 5", 1},

		// What is not refused: a total that falls and is still above zero is
		// the shrink rule's, and the walk goes on to its end.
		{"a total that fell by one", now.Add(-240 * day), now.Add(-121 * day),
			[]string{holding(3, 0), holding(2, 1), holding(2, 0), holding(2, 1)}, "", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, tc.bodies[min(calls, len(tc.bodies)-1)])
				calls++
			}))
			defer srv.Close()
			p := New(Options{BaseURL: srv.URL, Since: tc.since, Until: tc.until, Pause: durPtr(0)})
			rated := 0
			prov, err := p.Annotate(context.Background(), func(advisory.Rating) error { rated++; return nil })
			if tc.refused == "" {
				if err != nil || !prov.CoversUntilKnown || rated != tc.rated {
					t.Fatalf("err = %v, coverage known = %v, %d rated; want the walk to end well with %d rated", err, prov.CoversUntilKnown, rated, tc.rated)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.refused) {
				t.Fatalf("err = %v, want the walk refused: %s", err, tc.refused)
			}
			if prov.CoversSinceKnown || prov.CoversUntilKnown {
				t.Errorf("coverage %v..%v recorded for a window that was not read to its end", prov.CoversSince, prov.CoversUntil)
			}
			// The empty answer is asked for again before the walk gives up.
			if want := len(tc.bodies) + len(retryWaits); calls != want {
				t.Errorf("%d requests, want %d: the page asked for once and again after each wait", calls, want)
			}
			if rated != tc.rated {
				t.Errorf("%d rated before the refusal, want %d", rated, tc.rated)
			}
		})
	}
}
