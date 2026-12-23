package dbcmd

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/store"
)

// agedDB is a database built at built whose advisories are as old as
// advisories says; zero means they were built with it, as a full build's are.
func agedDB(t *testing.T, built, advisories time.Time, ratings int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-aged-0001", Affected: []advisory.Affected{{Ecosystem: "Go", Name: "p"}}}); err != nil {
		t.Fatal(err)
	}
	rs := make([]advisory.Rating, ratings)
	for i := range rs {
		rs[i] = advisory.Rating{CVE: fmt.Sprintf("CVE-2026-%d", 10000+i), Source: "NVD"}
	}
	if err := w.PutRatings(rs); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{BuiltAt: built, AdvisoriesBuiltAt: advisories,
		Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Go"}}},
		Ratings:   map[string]store.Provenance{"NVD": {}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// Review of c68ec056. A --ratings-only build stamps BuiltAt with now and
// keeps its seed's advisories, so one seeded from an old database was newer
// than the tag by the only clock the guard read: built two days after the
// published artifact, holding advisories ten days older, it was published
// and every client took the older advisories as an update.
func TestPush_RefusesAdvisoriesOlderThanTheTags(t *testing.T) {
	ns := 123456789 * time.Nanosecond
	const refused = "advisories were built"
	for _, tc := range []struct {
		name                       string
		pubBuilt, pubAdvisories    time.Time
		candBuilt, candAdvisories  time.Time
		strip                      []string // annotations the tag is republished without
		pubTag, candTag            string   // "" is one tag for both
		wantCode                   int
		wantPublished, wantRefused string // the two dates of the message
	}{
		{name: "ratings-only over ten-day-old advisories", pubBuilt: nov(20), candBuilt: nov(22), candAdvisories: nov(10),
			wantCode: 2, wantPublished: "2026-11-20T00:00:00Z", wantRefused: "2026-11-10T00:00:00Z"},
		{name: "the tag itself holds a ratings-only build", pubBuilt: nov(20), pubAdvisories: nov(15), candBuilt: nov(22), candAdvisories: nov(14),
			wantCode: 2, wantPublished: "2026-11-15T00:00:00Z", wantRefused: "2026-11-14T00:00:00Z"},
		// The manifest states it and another annotation does not read, so the
		// comparison runs against the layer.
		{name: "older than a tag read from its layer", pubBuilt: nov(20), candBuilt: nov(22), candAdvisories: nov(10),
			strip:    []string{dbartifact.AnnotationSchema},
			wantCode: 2, wantPublished: "2026-11-20T00:00:00Z", wantRefused: "2026-11-10T00:00:00Z"},
		{name: "exactly the tag's time", pubBuilt: nov(20), candBuilt: nov(22), candAdvisories: nov(20)},
		// db-backfill seeds from the live tag: the same advisories, whose
		// time the database keeps to the nanosecond and the manifest does not.
		{name: "seeded from the tag", pubBuilt: nov(20).Add(ns), candBuilt: nov(22), candAdvisories: nov(20).Add(ns)},
		{name: "seeded from a tag that was itself seeded", pubBuilt: nov(20), pubAdvisories: nov(15).Add(ns), candBuilt: nov(22), candAdvisories: nov(15).Add(ns)},
		{name: "newer advisories than a ratings-only tag, though older than its build", pubBuilt: nov(20), pubAdvisories: nov(15), candBuilt: nov(22), candAdvisories: nov(16)},
		{name: "a full build", pubBuilt: nov(20), candBuilt: nov(22)},
		{name: "a candidate that records no time", pubBuilt: nov(20)},
		// The transition: today's tag does not say how old its advisories
		// are, and nothing is newly refused against it.
		{name: "a tag without the annotation", pubBuilt: nov(20), candBuilt: nov(22), candAdvisories: nov(10), strip: []string{dbartifact.AnnotationAdvisoriesBuiltAt}},
		{name: "a tag without it, read from its layer for another one", pubBuilt: nov(20), candBuilt: nov(22), candAdvisories: nov(10),
			strip: []string{dbartifact.AnnotationAdvisoriesBuiltAt, dbartifact.AnnotationRatingsUntil}},
		{name: "a tag without it, whose schema annotation is gone too", pubBuilt: nov(20), candBuilt: nov(22), candAdvisories: nov(10),
			strip: []string{dbartifact.AnnotationAdvisoriesBuiltAt, dbartifact.AnnotationSchema}},
		// The previous schema's tag orders nothing about this one (D60).
		{name: "the first push to a new schema's tag", pubBuilt: nov(20), candBuilt: nov(22), candAdvisories: nov(10),
			pubTag: fmt.Sprintf("v%d", store.SchemaVersion-1), candTag: fmt.Sprintf("v%d", store.SchemaVersion)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := registryHost(t) + "/assay-db:"
			pubRef, ref := repo+"v6", repo+"v6"
			if tc.pubTag != "" {
				pubRef, ref = repo+tc.pubTag, repo+tc.candTag
			}
			if code, msg := pushTo(t, agedDB(t, tc.pubBuilt, tc.pubAdvisories, 5), pubRef, false); code != 0 {
				t.Fatalf("baseline push = %d: %s", code, msg)
			}
			if tc.strip != nil {
				stripAnnotations(t, pubRef, tc.strip...)
			}
			before := manifestDigest(t, pubRef)
			candidate := agedDB(t, tc.candBuilt, tc.candAdvisories, 5)
			code, msg := pushTo(t, candidate, ref, false)
			if code != tc.wantCode {
				t.Fatalf("push = %d, want %d: %s", code, tc.wantCode, msg)
			}
			if tc.wantCode == 0 {
				if strings.Contains(msg, refused) {
					t.Errorf("published, and said the advisories are older: %s", msg)
				}
				return
			}
			want := "the published artifact's advisories were built " + tc.wantPublished + " and this one's " + tc.wantRefused + ", earlier"
			if !strings.Contains(msg, want) {
				t.Errorf("the refusal does not say %q:\n%s", want, msg)
			}
			if got := manifestDigest(t, ref); got != before {
				t.Errorf("the refused push moved the tag from %s to %s", before, got)
			}
			code, msg = pushTo(t, candidate, ref, true)
			if code != 0 || !strings.Contains(msg, "warning: "+want) {
				t.Errorf("push --force = %d, want 0 with the warning: %s", code, msg)
			}
		})
	}
}

// The age is one failed check among the others, not the one that ends the
// list, and a build older in both clocks is told both.
func TestPush_NamesOlderAdvisoriesBesideTheOtherChecks(t *testing.T) {
	ref := liveRegistry(t)
	if code, msg := pushTo(t, agedDB(t, nov(20), time.Time{}, 5), ref, false); code != 0 {
		t.Fatalf("baseline push = %d: %s", code, msg)
	}
	code, msg := pushTo(t, agedDB(t, nov(19), nov(10), 3), ref, false)
	if code != 2 {
		t.Fatalf("push = %d, want 2: %s", code, msg)
	}
	for _, want := range []string{
		"the published artifact was built 2026-11-20T00:00:00Z and this one 2026-11-19T00:00:00Z, earlier",
		"the published artifact's advisories were built 2026-11-20T00:00:00Z and this one's 2026-11-10T00:00:00Z, earlier",
		"the published artifact holds 5 rating(s) and this one holds 3 from NVD",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say %q:\n%s", want, msg)
		}
	}
}

// What a push writes, read back from the manifest: the advisories' own time
// where the database records one, else its build time, and no annotation for
// a database that records neither.
func TestPush_StatesWhenTheAdvisoriesWereBuilt(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		built, advisories, want time.Time
	}{
		{"ratings-only", nov(22), nov(10), nov(10)},
		{"full build", nov(22), time.Time{}, nov(22)},
		{"no time recorded", time.Time{}, time.Time{}, time.Time{}},
	} {
		ref := liveRegistry(t)
		if code, msg := pushTo(t, agedDB(t, tc.built, tc.advisories, 1), ref, false); code != 0 {
			t.Fatalf("%s: push = %d: %s", tc.name, code, msg)
		}
		m := publishedMeta(t, ref)
		if !m.AdvisoriesBuiltAt.Equal(tc.want) || !m.BuiltAt.Equal(tc.built) {
			t.Errorf("%s: the manifest says advisories %v, built %v; want %v, %v", tc.name, m.AdvisoriesBuiltAt, m.BuiltAt, tc.want, tc.built)
		}
		img, err := remote.Image(mustRef(t, ref))
		if err != nil {
			t.Fatal(err)
		}
		mf, err := img.Manifest()
		if err != nil {
			t.Fatal(err)
		}
		if raw, ok := mf.Annotations["dev.assay.advisories-built-at"]; ok == tc.want.IsZero() {
			t.Errorf("%s: the annotation is %q (present %v)", tc.name, raw, ok)
		}
	}
}
