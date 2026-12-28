package buildepoch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/store"
)

func TestJudge(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stated   int
		recorded []int
		want     store.BuildEpoch
		change   bool
	}{
		{"no such build", 0, nil, store.BuildEpoch{}, false},
		{"none on either side", 0, []int{0}, store.BuildEpoch{}, false},
		{"the same epoch", 2, []int{2}, store.BuildEpoch{}, false},
		{"stated without one", 0, []int{2}, store.BuildEpoch{Low: 2, High: 2}, true},
		{"stated without one, recorded under two", 0, []int{3, 1}, store.BuildEpoch{Low: 1, High: 3}, true},
		{"recorded as stated and under another", 0, []int{1, 0}, store.BuildEpoch{}, false},
		{"another epoch above", 1, []int{2}, store.BuildEpoch{Low: 1, High: 2}, true},
		{"another epoch below", 2, []int{0}, store.BuildEpoch{Low: 0, High: 2}, true},
	} {
		if got, change := Judge(tc.stated, tc.recorded); got != tc.want || change != tc.change {
			t.Errorf("%s: %+v, %v; want %+v, %v", tc.name, got, change, tc.want, tc.change)
		}
	}
}

func TestRequest_WhatIsTriedAgain(t *testing.T) {
	old := backoff
	backoff = time.Millisecond
	defer func() { backoff = old }()
	for _, tc := range []struct {
		name     string
		statuses []int
		body     string
		calls    int
		ok       bool
	}{
		{"an answer", []int{200}, "fine", 1, true},
		{"down once", []int{503, 200}, "fine", 2, true},
		{"told to slow down", []int{429, 200}, "fine", 2, true},
		{"down for good", []int{500, 502, 503, 200}, "fine", 3, false},
		{"not there", []int{404, 200}, "fine", 1, false},
		{"longer than allowed", []int{200, 200, 200}, "far too long", 1, false},
	} {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.statuses[calls])
			calls++
			_, _ = w.Write([]byte(tc.body))
		}))
		data, status, err := Request(context.Background(), srv.URL, nil, 6)
		srv.Close()
		if (err == nil) != tc.ok || calls != tc.calls || (tc.ok && string(data) != tc.body) || (tc.statuses[0] == 404 && status != 404) {
			t.Errorf("%s: %q, %d, %v after %d calls; want ok %v after %d", tc.name, data, status, err, calls, tc.ok, tc.calls)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Request(ctx, "http://127.0.0.1:1/", nil, 1); err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Errorf("a cancelled build: %v", err)
	}
}

func TestEach_OneFailureIsPassedOverAndARunOfThemEndsIt(t *testing.T) {
	first, later := errors.New("first"), errors.New("later")
	for _, tc := range []struct {
		name    string
		answers string // one item each: '.' answered, 'x' not
		asked   int
		said    string
	}{
		{"all answered", "...", 3, ""},
		{"one not", ".x.", 3, "1 of 3 request(s) not answered, the first because: first"},
		{"the last not", "..x", 3, "1 of 3 "},
		{"never five in a row", "xxxx.xxxx.", 10, "8 of 10 "},
		{"five in a row", ".xxxxx....", 6, "9 of 10 "},
	} {
		asked, failed := 0, 0
		err := Each(context.Background(), []byte(tc.answers), func(b byte) error {
			asked++
			if b == '.' {
				return nil
			}
			if failed++; failed == 1 {
				return first
			}
			return later
		})
		if asked != tc.asked || (tc.said == "") != (err == nil) || (err != nil && (!errors.Is(err, first) || !strings.Contains(err.Error(), tc.said))) {
			t.Errorf("%s: %d asked, %v; want %d, %q", tc.name, asked, err, tc.asked, tc.said)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	asked := 0
	err := Each(ctx, []int{1, 2, 3}, func(int) error { asked++; cancel(); return ctx.Err() })
	if asked != 1 || err == nil || !strings.Contains(err.Error(), "3 of 3 ") {
		t.Errorf("out of time: %d asked, %v; want one, and all three counted", asked, err)
	}
}
