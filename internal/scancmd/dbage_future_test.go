package scancmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-03 G5: a data date a year ahead of this machine's clock read as
// an age below zero and passed --db-max-age 1h and --db-max-rating-age 1h.
// Driven through Run, for advisories and ratings each, at a past, a present
// and a future date.
func TestRun_AFutureDataDateIsNoAge(t *testing.T) {
	ahead := time.Now().Add(366 * 24 * time.Hour)
	for _, tc := range []struct {
		name       string
		osv, nvd   time.Time
		opts       Options
		wantCode   int
		wantStderr string
	}{
		{"advisories now", time.Now(), time.Now(), Options{DBMaxAge: time.Hour}, 0, ""},
		{"advisories a day back", daysAgo(1), time.Now(), Options{DBMaxAge: time.Hour}, 2, "past the 1h0m0s allowed by --db-max-age"},
		{"advisories a year ahead", ahead, time.Now(), Options{DBMaxAge: time.Hour}, 2,
			"error: --db-max-age given, but osv (Alpine:v3.19) recorded its data as current at " + ahead.UTC().Format(time.RFC3339)},
		{"ratings now", time.Now(), time.Now(), Options{DBMaxRatingAge: time.Hour}, 0, ""},
		{"ratings a day back", time.Now(), daysAgo(1), Options{DBMaxRatingAge: time.Hour}, 2, "past the 1h0m0s allowed by --db-max-rating-age"},
		{"ratings a year ahead", time.Now(), ahead, Options{DBMaxRatingAge: time.Hour}, 2,
			"error: --db-max-rating-age given, but NVD recorded its data as current at " + ahead.UTC().Format(time.RFC3339)},
		// Inside the skew a date ahead is still read as an age.
		{"advisories an hour ahead", time.Now().Add(time.Hour), time.Now(), Options{DBMaxAge: time.Hour}, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := d113DB(t, store.Meta{
				Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19"}, DataAsOf: tc.osv}},
				Ratings:   map[string]store.Provenance{"NVD": {DataAsOf: tc.nvd}},
			})
			out, errOut, code := scanImage(t, db, alpine319Files(), tc.opts)
			if code != tc.wantCode || (tc.wantStderr != "" && !strings.Contains(errOut, tc.wantStderr)) {
				t.Fatalf("Run = %d, want %d with %q\nstdout: %s\nstderr: %s", code, tc.wantCode, tc.wantStderr, out, errOut)
			}
		})
	}
}

// A future date beside a fresh one is still found: the floor is the oldest
// date, and a date a year ahead is never the oldest.
func TestCheckDBAge_AFutureKeyDateBesideAFreshProviderIsRefused(t *testing.T) {
	m := store.Meta{Providers: map[string]store.Provenance{
		"fedora": {Ecosystems: []string{"Fedora:44"}, DataAsOf: now},
		"osv":    {Ecosystems: []string{"npm"}, DataAsOf: now, KeyAsOf: map[string]time.Time{"npm": now.AddDate(1, 0, 0)}},
	}}
	var buf bytes.Buffer
	if code := checkDBAge(m, []string{"Fedora:44", "npm"}, time.Hour, now, &buf); code != 2 ||
		!strings.Contains(buf.String(), "osv (npm) recorded its data as current at 2027-08-13") {
		t.Errorf("checkDBAge = %d, want 2 naming osv's npm date\n%s", code, buf.String())
	}
	// A frozen key's freeze date ahead of the clock is refused the same way.
	m = store.Meta{Providers: map[string]store.Provenance{
		"osv": {Ecosystems: []string{"Debian:11"}, DataAsOf: now, Frozen: map[string]time.Time{"Debian:11": now.AddDate(0, 0, 3)}},
	}}
	buf.Reset()
	if code := checkDBAge(m, []string{"Debian:11"}, time.Hour, now, &buf); code != 2 ||
		!strings.Contains(buf.String(), "osv (Debian:11, frozen)") {
		t.Errorf("checkDBAge = %d, want 2 naming the frozen key\n%s", code, buf.String())
	}
	// Out of scope, a future date is not this scan's concern.
	buf.Reset()
	if code := checkDBAge(m, []string{"npm"}, time.Hour, now, &buf); code != 0 {
		t.Errorf("checkDBAge(out of scope) = %d, want 0\n%s", code, buf.String())
	}
}

// The skew boundary: exactly maxClockSkew ahead is an age, a second more is
// not.
func TestFirstFuture_Boundary(t *testing.T) {
	if _, ok := firstFuture([]datedSource{{"a", now.Add(maxClockSkew)}}, now); ok {
		t.Error("a date exactly maxClockSkew ahead was refused")
	}
	if _, ok := firstFuture([]datedSource{{"a", now.Add(maxClockSkew + time.Second)}}, now); !ok {
		t.Error("a date a second past maxClockSkew was read as an age")
	}
}
