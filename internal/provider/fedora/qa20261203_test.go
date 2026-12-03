package fedora

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// fetchAll runs Fetch for releases against srv and returns what it emitted.
func fetchAll(t *testing.T, srv *httptest.Server, releases ...Release) ([]advisory.Advisory, error) {
	t.Helper()
	var got []advisory.Advisory
	_, err := New(Options{Releases: releases, BaseURL: srv.URL}).Fetch(context.Background(),
		func(a advisory.Advisory) error { got = append(got, a); return nil })
	return got, err
}

var f43 = Release{Name: "F43", Ecosystem: "Fedora:43"}

// QA 2026-12-03 F1, the shape of FEDORA-2026-f1116dd963: the CVE is named
// only by the update's security bug. It reaches Related, so the NVD rating
// joins; a non-security bug's CVE does not.
func TestFetch_ReadsCVEsFromTheUpdatesSecurityBugsOnly(t *testing.T) {
	srv := bodhiServer(t, map[int][]updateFixture{1: {{
		alias: "FEDORA-2026-f1116dd963", title: "node-exporter-1.13.1-2.fc43", notes: "Update to 1.13.1",
		severity: "unspecified", dateStable: "2026-11-30 01:11:26",
		builds: []buildFixture{{nvr: "node-exporter-1.13.1-2.fc43"}},
		bugs: []bodhiBug{
			{Title: "CVE-2026-119566 node-exporter: Prometheus: Information disclosure [fedora-43]", Security: true},
			{Title: "CVE-2026-119566 node-exporter: the same CVE again [epel-all]", Security: true},
			{Title: "node-exporter-1.13.1 is available; upstream also mentions CVE-2026-128085", Security: false},
		},
	}}})
	defer srv.Close()
	got, err := fetchAll(t, srv, f43)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(got) != 1 || !slices.Equal(got[0].Related, []string{"CVE-2026-119566"}) {
		t.Fatalf("Related = %v, want exactly [CVE-2026-119566] from the security bug", got[0].Related)
	}
}

// The CVE the notes already carry is not listed twice when a security bug
// names it as well, and the notes' order comes first.
func TestFetch_SecurityBugCVEsJoinTitleAndNotesDeduplicated(t *testing.T) {
	srv := bodhiServer(t, map[int][]updateFixture{1: {{
		alias: "FEDORA-2026-0b0b", title: "chromium-158.0-1.fc43", notes: "Fixes CVE-2026-121101.",
		severity: "high", dateStable: "2026-11-30 01:00:00",
		builds: []buildFixture{{nvr: "chromium-158.0-1.fc43"}},
		bugs:   []bodhiBug{{Title: "CVE-2026-121029 CVE-2026-121101 ... chromium: various flaws [fedora-all]", Security: true}},
	}}})
	defer srv.Close()
	got, err := fetchAll(t, srv, f43)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if want := []string{"CVE-2026-121101", "CVE-2026-121029"}; !slices.Equal(got[0].Related, want) {
		t.Errorf("Related = %v, want %v", got[0].Related, want)
	}
}

// QA 2026-12-03 F5: each release key carries its own data date, so an F44
// scan is judged by F44's updates and not by a week-old F43.
func TestFetch_DatesEachReleaseKeyByItsOwnUpdates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := r.URL.Query().Get("releases")
		u := updateFixture{alias: "FEDORA-2026-" + rel, title: "qa-widget", severity: "high",
			builds: []buildFixture{{nvr: "qa-widget-2.0.0-1.fc44"}}, relName: rel, relVersion: strings.TrimPrefix(rel, "F")}
		u.dateStable = "2026-12-02 07:52:30"
		if rel == "F43" {
			u.dateStable = "2026-11-25 07:52:30"
		}
		w.Write(bodhiPageJSON(t, []updateFixture{u}, 1, 1, 1))
	}))
	defer srv.Close()
	p := New(Options{Releases: []Release{{Name: "F44", Ecosystem: "Fedora:44"}, f43}, BaseURL: srv.URL})
	prov, err := p.Fetch(context.Background(), func(advisory.Advisory) error { return nil })
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	fresh := time.Date(2026, 12, 2, 7, 52, 30, 0, time.UTC)
	old := time.Date(2026, 11, 25, 7, 52, 30, 0, time.UTC)
	if !prov.KeyAsOf["Fedora:44"].Equal(fresh) || !prov.KeyAsOf["Fedora:43"].Equal(old) {
		t.Errorf("KeyAsOf = %v, want Fedora:44 %v and Fedora:43 %v", prov.KeyAsOf, fresh, old)
	}
	// The provider-wide floor is unchanged: the stalest release.
	if !prov.DataAsOf.Equal(old) {
		t.Errorf("DataAsOf = %v, want the stalest release's %v", prov.DataAsOf, old)
	}
}

// QA 2026-12-03 F6: a response naming another release than the one asked for
// is refused, and the release is not declared covered.
func TestFetch_RefusesAnUpdateOfAnotherRelease(t *testing.T) {
	for name, u := range map[string]updateFixture{
		"name and version of F43": {relName: "F43", relVersion: "43"},
		"version only":            {relName: "-", relVersion: "43"},
		"name only":               {relName: "F43", relVersion: "-"},
	} {
		t.Run(name, func(t *testing.T) {
			u.alias, u.title, u.severity, u.dateStable = "FEDORA-2026-wrong", "qa-widget", "high", "2026-11-25 07:52:30"
			u.builds = []buildFixture{{nvr: "qa-widget-1.0.0-1.fc43"}}
			srv := bodhiServer(t, map[int][]updateFixture{1: {u}})
			defer srv.Close()
			got, err := fetchAll(t, srv, Release{Name: "F44", Ecosystem: "Fedora:44"})
			if err == nil || !strings.Contains(err.Error(), "in a response to the query for F44") {
				t.Fatalf("err = %v after %d emitted, want the F43 update refused", err, len(got))
			}
		})
	}
	// The control: the release's own updates, and one whose release fields
	// are both absent, are read.
	for name, u := range map[string]updateFixture{
		"its own release":    {relName: "F44", relVersion: "44"},
		"both fields absent": {relName: "-", relVersion: "-"},
		"lower-case name":    {relName: "f44", relVersion: "44"},
	} {
		t.Run(name, func(t *testing.T) {
			u.alias, u.title, u.severity, u.dateStable = "FEDORA-2026-right", "qa-widget", "high", "2026-12-02 07:52:30"
			u.builds = []buildFixture{{nvr: "qa-widget-2.0.0-1.fc44"}}
			srv := bodhiServer(t, map[int][]updateFixture{1: {u}})
			defer srv.Close()
			got, err := fetchAll(t, srv, Release{Name: "F44", Ecosystem: "Fedora:44"})
			if err != nil || len(got) != 1 || got[0].Affected[0].Ranges[0].Events[1].Fixed != "2.0.0-1.fc44" {
				t.Fatalf("got %v, err %v; want the F44 update read with its fix", got, err)
			}
		})
	}
}

// QA 2026-12-03 K4: a page boundary that repeats the previous page's last
// update hands over ten rows holding nine updates. Counted by row that met a
// promise of ten; counted by update it is one short, and refused.
func TestFetch_RepeatedUpdateAcrossPagesDoesNotStandInForAMissingOne(t *testing.T) {
	up := func(n int) updateFixture {
		return updateFixture{alias: fmt.Sprintf("FEDORA-2026-%04d", n), title: "update", severity: "high",
			dateStable: "2026-11-30 10:00:00", builds: []buildFixture{{nvr: fmt.Sprintf("pkg%d-1.0-1.fc43", n)}}}
	}
	var page1, page2 []updateFixture
	for i := 0; i < 5; i++ {
		page1 = append(page1, up(i))
	}
	// Page 2 starts with page 1's last update; update 5 is never served.
	page2 = append(page2, up(4))
	for i := 6; i < 10; i++ {
		page2 = append(page2, up(i))
	}
	serve := func(p1, p2 []updateFixture) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page") == "1" {
				w.Write(bodhiPageJSON(t, p1, 1, 2, 10))
				return
			}
			w.Write(bodhiPageJSON(t, p2, 2, 2, 10))
		}))
	}
	srv := serve(page1, page2)
	defer srv.Close()
	got, err := fetchAll(t, srv, f43)
	if err == nil || !strings.Contains(err.Error(), "received 9 of the 10 updates") {
		t.Fatalf("err = %v after %d emitted, want the overlapping walk refused as 9 of 10", err, len(got))
	}

	// The control: the same boundary without the repeat reads all ten.
	good := append([]updateFixture{up(5)}, page2[1:]...)
	srv2 := serve(page1, good)
	defer srv2.Close()
	got, err = fetchAll(t, srv2, f43)
	if err != nil || len(got) != 10 {
		t.Fatalf("control: %d emitted, err %v; want all ten", len(got), err)
	}
}

// A repeat that costs nothing -- an update pushed mid-walk shifting the
// boundary, so the repeated row is extra rather than a stand-in -- is read
// once and the walk is complete.
func TestFetch_RepeatedUpdateIsEmittedOnce(t *testing.T) {
	up := func(n int) updateFixture {
		return updateFixture{alias: fmt.Sprintf("FEDORA-2026-%04d", n), title: "update", severity: "high",
			dateStable: "2026-11-30 10:00:00", builds: []buildFixture{{nvr: fmt.Sprintf("pkg%d-1.0-1.fc43", n)}}}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "1" {
			w.Write(bodhiPageJSON(t, []updateFixture{up(0), up(1)}, 1, 2, 3))
			return
		}
		w.Write(bodhiPageJSON(t, []updateFixture{up(1), up(2)}, 2, 2, 3))
	}))
	defer srv.Close()
	got, err := fetchAll(t, srv, f43)
	if err != nil || len(got) != 3 {
		t.Fatalf("%d emitted, err %v; want three distinct updates, the repeat once", len(got), err)
	}
}
