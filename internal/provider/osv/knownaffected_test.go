package osv

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// The fetch is what calls the bound's reader and what prints its count. One
// record names an npm and a PyPI package and ships in both archives: each
// entry is counted in its own archive, so the line says two and not four.
func TestFetch_ClosesAndCountsTheGitHubBoundsOfBothArchives(t *testing.T) {
	const rec = `{"id":"GHSA-kab0-0000-0001","modified":"2026-12-01T00:00:00Z","affected":[
	 {"package":{"name":"qa-demo","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],
	  "database_specific":{"last_known_affected_version_range":"< 2.0.0"}},
	 {"package":{"name":"qa-demo","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"}]}],
	  "versions":["1.0","1.5","3.0","3.1"],
	  "database_specific":{"last_known_affected_version_range":"< 3.0"}},
	 {"package":{"name":"qa-other","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
	  "database_specific":{"last_known_affected_version_range":"<= 3.0"}}]}`
	files := map[string][]byte{
		"/npm/all.zip":  zipWith(t, map[string]string{"GHSA-kab0-0000-0001.json": rec}),
		"/PyPI/all.zip": zipWith(t, map[string]string{"GHSA-kab0-0000-0001.json": rec}),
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
	var got []advisory.Advisory
	_, err := New([]string{"npm", "PyPI"}, srv.URL).WithProgress(&log).Fetch(context.Background(), func(a advisory.Advisory) error {
		got = append(got, a)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "osv: github bounds (D13): 2 open range(s) closed at the bound the record states, " +
		"2 listed version(s) at or above it dropped, 1 stated bound(s) not read and the range left open\n"
	if !strings.Contains(log.String(), want) {
		t.Errorf("progress does not say %q:\n%s", want, log.String())
	}
	if len(got) == 0 {
		t.Fatal("nothing emitted")
	}
	for _, a := range got {
		if events := fmt.Sprint(a.Affected[0].Ranges[0].Events); events != "[{0   } {   2.0.0}]" {
			t.Errorf("the stored npm range is %s, want its introduced and the limit 2.0.0", events)
		}
		if !reflect.DeepEqual(a.Affected[1].Versions, []string{"1.0", "1.5"}) {
			t.Errorf("the stored PyPI list is %v, want the versions below the bound", a.Affected[1].Versions)
		}
	}
}

// Each shape the reader meets, driven through convert so that the entry is
// the one the provider stores.
func TestConvert_AnOpenRangeIsClosedAtGitHubsBoundAndNothingElseIs(t *testing.T) {
	const (
		open    = `{"introduced":"0"}`
		closing = `"< 2.0.0"`
	)
	type want struct {
		events                   string // the first range's events, as they are stored
		versions                 []string
		bounded, dropped, unread int
	}
	stored := func(events ...advisory.Event) string { return fmt.Sprint(events) }
	intro, limit := advisory.Event{Introduced: "0"}, advisory.Event{Limit: "2.0.0"}
	for _, tc := range []struct {
		label, ecosystem, rangeType, events, versions, specific string
		want                                                    want
	}{
		{"an open range and a bound", "npm", "SEMVER", open, ``, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, limit), nil, 1, 0, 0}},
		{"no space after the sign", "npm", "SEMVER", open, ``, `{"last_known_affected_version_range":"<2.0.0"}`,
			want{stored(intro, limit), nil, 1, 0, 0}},
		{"space around the bound", "npm", "SEMVER", open, ``, `{"last_known_affected_version_range":"  <   2.0.0  "}`,
			want{stored(intro, limit), nil, 1, 0, 0}},
		{"the list is held to the bound", "npm", "SEMVER", open, `"1.0.0","1.9.9","2.0.0","2.0.1","2.0.0-rc.1"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, limit), []string{"1.0.0", "1.9.9", "2.0.0-rc.1"}, 1, 2, 0}},
		{"a listed version that cannot be placed stays", "npm", "SEMVER", open, `"1.0.0","not.a.version","3.0.0"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, limit), []string{"1.0.0", "not.a.version"}, 1, 1, 0}},
		{"every listed version is past it", "npm", "SEMVER", open, `"2.0.0","2.1.0"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, limit), nil, 1, 2, 0}},
		{"a range opening above 0", "npm", "SEMVER", `{"introduced":"1.5.0"}`, ``, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(advisory.Event{Introduced: "1.5.0"}, limit), nil, 1, 0, 0}},
		{"Maven, in Maven's order", "Maven", "ECOSYSTEM", open, `"2.3.0.Final","2.4.0.Beta1","2.4.0.Final"`, `{"last_known_affected_version_range":"< 2.4.0.Beta1"}`,
			want{stored(intro, advisory.Event{Limit: "2.4.0.Beta1"}), []string{"2.3.0.Final"}, 1, 2, 0}},
		// The list is held to the bound in the ecosystem's order, the one it
		// is matched in, also beside a range typed SEMVER: SemVer reads
		// neither of these two, and PEP 440 puts one on each side.
		{"the list in the ecosystem's order beside a SEMVER range", "PyPI", "SEMVER", open, `"0.9","1.0.0.post1"`, `{"last_known_affected_version_range":"< 1.0.0"}`,
			want{stored(intro, advisory.Event{Limit: "1.0.0"}), []string{"0.9"}, 1, 1, 0}},
		// The key inside another key's value is no bound.
		{"the key's name as a value", "npm", "SEMVER", open, `"9.9.9"`, `{"source":"last_known_affected_version_range"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 0}},

		// Nothing stated, or nothing open: read as it always was, uncounted.
		{"no database_specific", "npm", "SEMVER", open, `"9.9.9"`, ``, want{stored(intro), []string{"9.9.9"}, 0, 0, 0}},
		{"another key only", "npm", "SEMVER", open, `"9.9.9"`, `{"source":"https://example.invalid/x.json"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 0}},
		{"a null bound", "npm", "SEMVER", open, ``, `{"last_known_affected_version_range":null}`, want{stored(intro), nil, 0, 0, 0}},
		{"a blank bound", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"  "}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 0}},
		{"a fix beside the bound", "npm", "SEMVER", `{"introduced":"0"},{"fixed":"2.0.1"}`, `"2.0.0"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, advisory.Event{Fixed: "2.0.1"}), []string{"2.0.0"}, 0, 0, 0}},
		{"a last affected version beside the bound", "npm", "SEMVER", `{"introduced":"0"},{"last_affected":"1.9.9"}`, `"2.0.0"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, advisory.Event{LastAffected: "1.9.9"}), []string{"2.0.0"}, 0, 0, 0}},
		{"the record's own limit", "npm", "SEMVER", `{"introduced":"0"},{"limit":"5.0.0"}`, ``, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, advisory.Event{Limit: "5.0.0"}), nil, 0, 0, 0}},
		{"an ecosystem with no comparer", "Hex", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro), []string{"9.9.9"}, 0, 0, 0}},
		{"an ecosystem with no comparer and no readable bound", "Hex", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"<= 2.0.0"}`,
			want{stored(intro), []string{"9.9.9"}, 0, 0, 0}},
		// No well-formed record has either of these; a range is open only
		// when every event says where it opens and nothing more.
		{"an event stating two things", "npm", "SEMVER", `{"introduced":"0","fixed":"2.0.1"}`, `"2.0.0"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(advisory.Event{Introduced: "0", Fixed: "2.0.1"}), []string{"2.0.0"}, 0, 0, 0}},
		{"an event stating nothing", "npm", "SEMVER", `{"introduced":"0"},{}`, `"2.0.0"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(intro, advisory.Event{}), []string{"2.0.0"}, 0, 0, 0}},

		// A bound that is stated and not read: the range stays open, counted.
		{"an inclusive bound", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"<= 2.0.0"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		{"no sign", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"2.0.0"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		{"a lower bound", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"> 2.0.0"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		{"two bounds", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"< 2.0.0, < 3.0.0"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		{"the sign alone", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"<"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		{"no string at all", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":["< 2.0.0"]}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		{"no version of the ecosystem", "npm", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"< two"}`, want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		// The range is typed SEMVER, so the scan reads its limit as SemVer
		// whatever the ecosystem's own order is: a bound PEP 440 can read
		// and SemVer cannot would be unreadable at every scan.
		{"readable in the ecosystem's order and not in the range's", "PyPI", "SEMVER", open, `"9.9.9"`, `{"last_known_affected_version_range":"< 1.0.post1"}`,
			want{stored(intro), []string{"9.9.9"}, 0, 0, 1}},
		{"a bound at the version the range opens at", "npm", "SEMVER", `{"introduced":"2.0.0"}`, `"9.9.9"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(advisory.Event{Introduced: "2.0.0"}), []string{"9.9.9"}, 0, 0, 1}},
		{"a bound below the version the range opens at", "npm", "SEMVER", `{"introduced":"3.0.0"}`, `"9.9.9"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(advisory.Event{Introduced: "3.0.0"}), []string{"9.9.9"}, 0, 0, 1}},
		{"an opening that cannot be placed", "npm", "SEMVER", `{"introduced":"one"}`, `"9.9.9"`, `{"last_known_affected_version_range":` + closing + `}`,
			want{stored(advisory.Event{Introduced: "one"}), []string{"9.9.9"}, 0, 0, 1}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			specific := ""
			if tc.specific != "" {
				specific = `,"database_specific":` + tc.specific
			}
			raw := `{"id":"GHSA-kab0-0000-0002","modified":"2026-12-01T00:00:00Z","affected":[
			 {"package":{"name":"qa-demo","ecosystem":"` + tc.ecosystem + `"},"ranges":[{"type":"` + tc.rangeType + `","events":[` + tc.events + `]}],
			  "versions":[` + tc.versions + `]` + specific + `},
			 {"package":{"name":"qa-kept","ecosystem":"npm"},"versions":["1.0.0"]}]}`
			var st stats
			a, ok, err := convert([]byte(raw), tc.ecosystem, &st, nil)
			if err != nil || !ok {
				t.Fatalf("convert: %v %t", err, ok)
			}
			got := a.Affected[0]
			if events := fmt.Sprint(got.Ranges[0].Events); events != tc.want.events {
				t.Errorf("events %s, want %s", events, tc.want.events)
			}
			if !reflect.DeepEqual(got.Versions, tc.want.versions) && (len(got.Versions) != 0 || len(tc.want.versions) != 0) {
				t.Errorf("versions %q, want %q", got.Versions, tc.want.versions)
			}
			if st.KnownAffectedBounded != tc.want.bounded || st.KnownAffectedVersions != tc.want.dropped || st.KnownAffectedUnread != tc.want.unread {
				t.Errorf("counted %d bounded, %d dropped, %d unread; want %d, %d, %d",
					st.KnownAffectedBounded, st.KnownAffectedVersions, st.KnownAffectedUnread, tc.want.bounded, tc.want.dropped, tc.want.unread)
			}
		})
	}
}

// The bound closes every open range of its entry and no range of another
// entry, and an entry counted in its own archive is not counted in another's.
func TestConvert_TheBoundIsItsOwnEntrys(t *testing.T) {
	const raw = `{"id":"GHSA-kab0-0000-0003","modified":"2026-12-01T00:00:00Z","affected":[
	 {"package":{"name":"qa-demo","ecosystem":"npm"},
	  "ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]},{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"}]},{"type":"ECOSYSTEM","events":[{"introduced":"1.5.0"}]}],
	  "database_specific":{"last_known_affected_version_range":"< 2.0.0"}},
	 {"package":{"name":"qa-demo","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"3.0.0"}]}]},
	 {"package":{"name":"qa-demo","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
	  "database_specific":{"last_known_affected_version_range":"< 7.0"}}]}`
	var st stats
	a, ok, err := convert([]byte(raw), "npm", &st, nil)
	if err != nil || !ok {
		t.Fatalf("convert: %v %t", err, ok)
	}
	var got []string
	for _, aff := range a.Affected {
		for _, r := range aff.Ranges {
			got = append(got, fmt.Sprint(r.Events))
		}
	}
	want := []string{"[{0   } {   2.0.0}]", "[{1.0.0   } { 1.2.0  }]", "[{1.5.0   } {   2.0.0}]", "[{3.0.0   }]", "[{0   } {   7.0}]"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stored ranges\n %v\nwant\n %v", got, want)
	}
	// The npm archive counts its own entry; the PyPI one is closed in the
	// stored record all the same and is counted when PyPI's archive is read.
	if st.KnownAffectedBounded != 1 {
		t.Errorf("%d entr(ies) counted from the npm archive, want 1", st.KnownAffectedBounded)
	}
}

// A range with no event is not an open one. convert stores no such range,
// so only the helper can be asked.
func TestOpenRange_ARangeWithNoEventIsNotOpen(t *testing.T) {
	if openRange(advisory.Range{Type: advisory.RangeSemver}) {
		t.Error("a range with no event was read as open")
	}
	if !openRange(advisory.Range{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Introduced: "3.0.0"}}}) {
		t.Error("a range of two openings and nothing else was not read as open")
	}
}

// exclusiveBound is the one place the bound's spelling is read.
func TestExclusiveBound(t *testing.T) {
	for in, want := range map[string]string{
		"< 1.2.3":        "1.2.3",
		"<1.2.3":         "1.2.3",
		" <\t1.2.3 ":     "1.2.3",
		"< 2.4.0.Beta1":  "2.4.0.Beta1",
		"< 1184.v85d16b": "1184.v85d16b",
		"<= 1.2.3":       "",
		"<=1.2.3":        "",
		"1.2.3":          "",
		"> 1.2.3":        "",
		">= 1.0, < 2.0":  "",
		"< 1.0, < 2.0":   "",
		"< 1.0 2.0":      "",
		"< <1.0":         "",
		"< =1.0":         "",
		"<":              "",
		"":               "",
	} {
		got, ok := exclusiveBound(in)
		if got != want || ok != (want != "") {
			t.Errorf("exclusiveBound(%q) = %q, %t; want %q", in, got, ok, want)
		}
	}
}
