package osv

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// revisionRecord is one revision of a record naming both npm and PyPI, so it
// ships in both archives -- the shape QA 2026-12-03 I2 measured.
func revisionRecord(modified, fixed string) string {
	return fmt.Sprintf(`{"id":"GHSA-rev0-0000-0001","modified":%q,
		"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected":[
		 {"package":{"name":"qa-demo","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":%q}]}]},
		 {"package":{"name":"qa-demo","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
		modified, fixed, fixed)
}

// fetchStored runs Fetch over an npm and a PyPI archive in the given order
// and returns what a last-writer-wins store would hold for the id, the
// number of times it was emitted, and the progress output.
func fetchStored(t *testing.T, npm, pypi string, order []string) (fixed string, emits int, progress string) {
	t.Helper()
	files := map[string][]byte{
		"/npm/all.zip":  zipWith(t, map[string]string{"GHSA-rev0-0000-0001.json": npm}),
		"/PyPI/all.zip": zipWith(t, map[string]string{"GHSA-rev0-0000-0001.json": pypi}),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Last-Modified", "Wed, 02 Dec 2026 01:00:00 GMT")
		w.Write(body)
	}))
	defer srv.Close()
	var log bytes.Buffer
	var last advisory.Advisory
	_, err := New(order, srv.URL).WithProgress(&log).Fetch(context.Background(), func(a advisory.Advisory) error {
		if a.ID == "GHSA-rev0-0000-0001" {
			last = a
			emits++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Fetch(%v): %v", order, err)
	}
	for _, e := range last.Affected[0].Ranges[0].Events {
		if e.Fixed != "" {
			fixed = e.Fixed
		}
	}
	return fixed, emits, log.String()
}

// The record the store ends up holding is the newest revision in both archive
// orders. Before the fix the older revision read last replaced the newer one
// and an installed 1.5.0 was judged fixed by 1.0.0.
func TestFetch_NewestRevisionWinsWhateverTheArchiveOrder(t *testing.T) {
	newer := revisionRecord("2026-12-01T00:00:00Z", "2.0.0")
	older := revisionRecord("2026-11-30T00:00:00Z", "1.0.0")
	for _, order := range [][]string{{"npm", "PyPI"}, {"PyPI", "npm"}} {
		fixed, _, log := fetchStored(t, newer, older, order)
		if fixed != "2.0.0" {
			t.Errorf("order %v: stored fix %q, want the newer revision's 2.0.0", order, fixed)
		}
		// Counted only when the older one arrives second; arriving first it
		// is stored and then replaced, which is no supersession.
		want := "0 older revision(s)"
		if order[0] == "npm" {
			want = "1 older revision(s)"
		}
		if !strings.Contains(log, want+" not stored over a newer one") {
			t.Errorf("order %v: progress does not say %q:\n%s", order, want, log)
		}
	}
}

// One record shipped identically in two archives is emitted once and is no
// conflict.
func TestFetch_IdenticalCopiesAreEmittedOnce(t *testing.T) {
	rec := revisionRecord("2026-12-01T00:00:00Z", "2.0.0")
	fixed, emits, log := fetchStored(t, rec, rec, []string{"npm", "PyPI"})
	if fixed != "2.0.0" || emits != 1 {
		t.Errorf("stored %q after %d emits, want 2.0.0 once", fixed, emits)
	}
	if !strings.Contains(log, "1 identical copy(ies) skipped") || strings.Contains(log, "warning:") {
		t.Errorf("progress for identical copies:\n%s", log)
	}
}

// Two contents under one modified time: the same one is kept in both orders,
// and the id is named as a conflict.
func TestFetch_TiedRevisionsResolveTheSameInBothOrdersAndAreNamed(t *testing.T) {
	a := revisionRecord("2026-12-01T00:00:00Z", "2.0.0")
	b := revisionRecord("2026-12-01T00:00:00Z", "1.0.0")
	first, _, log1 := fetchStored(t, a, b, []string{"npm", "PyPI"})
	second, _, log2 := fetchStored(t, a, b, []string{"PyPI", "npm"})
	if first != second {
		t.Errorf("tied revisions kept %q in one order and %q in the other", first, second)
	}
	for _, log := range []string{log1, log2} {
		if !strings.Contains(log, "warning: 1 record id(s) arrived in two archives with different content") ||
			!strings.Contains(log, "GHSA-rev0-0000-0001") {
			t.Errorf("tie not named on progress:\n%s", log)
		}
	}
}
