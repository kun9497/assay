package osv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// D188. debianRecord is a DEBIAN-CVE record as OSV exports it: a fix-less
// range per release, whatever the tracker's status for that release is.
func debianRecord(cve, pkg string, releases ...string) string {
	var aff []string
	for _, rel := range releases {
		aff = append(aff, `{"package":{"name":"`+pkg+`","ecosystem":"Debian:`+rel+`"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}`)
	}
	return `{"id":"DEBIAN-` + cve + `","upstream":["` + cve + `"],"affected":[` + strings.Join(aff, ",") + `]}`
}

// debianTrackerDoc is the tracker's document for the fixtures below.
const debianTrackerDoc = `{
 "pam": {
  "CVE-2025-8941": {"releases": {
    "bookworm": {"status": "undetermined", "urgency": "not yet assigned"},
    "trixie": {"status": "open", "urgency": "not yet assigned"},
    "sid": {"status": "undetermined"}}},
  "CVE-2025-6020": {"releases": {"bookworm": {"status": "open"}}},
  "CVE-2024-0001": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "1.5.2-6"}}}
 },
 "sqlite3": {
  "CVE-2026-119586": {"releases": {"bookworm": {"status": "undetermined"}}},
  "TEMP-0000000-ABCDEF": {"releases": {"bookworm": {"status": "undetermined"}}}
 }
}`

// debianServer serves a Debian archive and the tracker, and counts the
// tracker's requests.
func debianServer(t *testing.T, records map[string]string, tracker string, trackerStatus int) (*httptest.Server, *int) {
	t.Helper()
	body := zipWith(t, records)
	hits := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Debian/all.zip":
			w.Write(body)
		case "/tracker":
			*hits++
			w.Header().Set("Last-Modified", "Fri, 11 Dec 2026 01:26:43 GMT")
			w.WriteHeader(trackerStatus)
			w.Write([]byte(tracker))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func debianFixStates(t *testing.T, p *Provider) (map[string]advisory.FixState, error) {
	t.Helper()
	got := map[string]advisory.FixState{}
	_, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		for _, aff := range a.Affected {
			for _, rng := range aff.Ranges {
				got[a.ID+" "+aff.Name+" "+aff.Ecosystem] = rng.FixState
			}
		}
		return nil
	})
	return got, err
}

// The caller's test: through Fetch, as `db build` drives it, a fix-less
// Debian range is stamped undetermined exactly where the tracker says so
// for that package, CVE and release, and nowhere else.
func TestFetch_D188_StampsWhatDebiansTrackerCallsUndetermined(t *testing.T) {
	srv, hits := debianServer(t, map[string]string{
		"DEBIAN-CVE-2025-8941.json":   debianRecord("CVE-2025-8941", "pam", "12", "13"),
		"DEBIAN-CVE-2025-6020.json":   debianRecord("CVE-2025-6020", "pam", "12"),
		"DEBIAN-CVE-2026-119586.json": debianRecord("CVE-2026-119586", "sqlite3", "12"),
		// The tracker has the CVE under another package only.
		"DEBIAN-CVE-2026-119586b.json": strings.Replace(debianRecord("CVE-2026-119586", "lemon", "12"), "DEBIAN-CVE-2026-119586", "DEBIAN-CVE-2026-119586-B", 1),
		// Not in the tracker at all.
		"DEBIAN-CVE-2026-0002.json": debianRecord("CVE-2026-0002", "zlib", "12"),
		// A range with a fix is fixed, whatever the tracker says.
		"DEBIAN-CVE-2024-0001.json": `{"id":"DEBIAN-CVE-2024-0001","upstream":["CVE-2024-0001"],"affected":[{"package":{"name":"pam","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.5.2-6"}]}]}]}`,
	}, debianTrackerDoc, http.StatusOK)

	var progress strings.Builder
	p := New([]string{"Debian"}, srv.URL).WithProgress(&progress).WithDebianTracker(true)
	p.debianTrackerURL = srv.URL + "/tracker"
	got, err := debianFixStates(t, p)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	want := map[string]advisory.FixState{
		"DEBIAN-CVE-2025-8941 pam Debian:12":       advisory.FixStateUndetermined,
		"DEBIAN-CVE-2025-8941 pam Debian:13":       "",
		"DEBIAN-CVE-2025-6020 pam Debian:12":       "",
		"DEBIAN-CVE-2026-119586 sqlite3 Debian:12": advisory.FixStateUndetermined,
		"DEBIAN-CVE-2026-119586-B lemon Debian:12": "",
		"DEBIAN-CVE-2026-0002 zlib Debian:12":      "",
		"DEBIAN-CVE-2024-0001 pam Debian:12":       "",
	}
	if len(got) != len(want) {
		t.Errorf("ranges = %v, want %d of them", got, len(want))
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g != w {
			t.Errorf("%s: FixState = %q (present %v), want %q", k, g, ok, w)
		}
	}
	if *hits != 1 {
		t.Errorf("the tracker was requested %d times, want once for the whole build", *hits)
	}
	// 6 release entries under a release this build keys (sid is not one):
	// pam's four and sqlite3's two. Three of them undetermined.
	for _, line := range []string{
		"osv: debian tracker (D188): 6 release entr(y/ies) read, 3 undetermined, as of 2026-12-11T01:26:43Z",
		"osv: debian undetermined (D188): 2 of 4 fix-less Debian range(s) the tracker names stamped undetermined (6 fix-less in all)",
	} {
		if !strings.Contains(progress.String(), line+"\n") {
			t.Errorf("progress lacks %q:\n%s", line, progress.String())
		}
	}
}

// Off, which is New()'s default: the tracker is not requested, nothing is
// stamped, and the build says what it did not consult.
func TestFetch_D188_DisabledSaysSoAndFetchesNothing(t *testing.T) {
	srv, hits := debianServer(t, map[string]string{
		"DEBIAN-CVE-2025-8941.json": debianRecord("CVE-2025-8941", "pam", "12"),
	}, debianTrackerDoc, http.StatusOK)
	var progress strings.Builder
	p := New([]string{"Debian"}, srv.URL).WithProgress(&progress)
	p.debianTrackerURL = srv.URL + "/tracker"
	got, err := debianFixStates(t, p)
	if err != nil {
		t.Fatal(err)
	}
	if got["DEBIAN-CVE-2025-8941 pam Debian:12"] != "" || *hits != 0 {
		t.Errorf("FixState = %q, tracker requests = %d; want nothing stamped and nothing fetched", got["DEBIAN-CVE-2025-8941 pam Debian:12"], *hits)
	}
	if !strings.Contains(progress.String(), debianTrackerDisabledDisclosure+"\n") {
		t.Errorf("progress lacks the disclosure:\n%s", progress.String())
	}
}

// A build that does not fetch Debian does not fetch its tracker.
func TestFetch_D188_OnlyWhenDebianIsFetched(t *testing.T) {
	hits := 0
	body := zipWith(t, map[string]string{"GHSA-x.json": `{"id":"GHSA-x","affected":[{"package":{"name":"left-pad","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/tracker" {
			hits++
		}
		w.Write(body)
	}))
	defer srv.Close()
	var progress strings.Builder
	p := New([]string{"npm"}, srv.URL).WithProgress(&progress).WithDebianTracker(true)
	p.debianTrackerURL = srv.URL + "/tracker"
	if _, err := debianFixStates(t, p); err != nil {
		t.Fatal(err)
	}
	if hits != 0 || strings.Contains(progress.String(), "debian") || strings.Contains(progress.String(), "DEBIAN") {
		t.Errorf("tracker requests = %d, progress = %q; want neither a request nor a line about Debian", hits, progress.String())
	}
}

// A tracker that cannot be used stops the build and names the switch: a
// database built without it reports every undetermined entry as affected
// again, and differs from the night before for no reason a reader can see.
func TestFetch_D188_AnUnusableTrackerFailsTheBuild(t *testing.T) {
	records := map[string]string{"DEBIAN-CVE-2025-8941.json": debianRecord("CVE-2025-8941", "pam", "12")}
	for name, tc := range map[string]struct {
		doc    string
		status int
		want   string
	}{
		"not served":            {debianTrackerDoc, http.StatusServiceUnavailable, "503"},
		"not JSON":              {`<html>`, http.StatusOK, "/tracker"},
		"cut short":             {`{"pam": {"CVE-2025-8941": {"releases": {"bookworm": {"status": "open"}}}}`, http.StatusOK, "/tracker"},
		"an array":              {`[]`, http.StatusOK, "not a JSON object"},
		"no release it keys":    {`{"pam": {"CVE-2025-8941": {"releases": {"sid": {"status": "open"}}}}}`, http.StatusOK, "no entry for any release this build keys"},
		"names no range":        {`{"other": {"CVE-2020-0001": {"releases": {"bookworm": {"status": "open"}}}}}`, http.StatusOK, "none names any of 1 fix-less Debian range(s)"},
		"empty":                 {`{}`, http.StatusOK, "no entry for any release this build keys"},
		"a package is a list":   {`{"pam": []}`, http.StatusOK, "package pam"},
		"trailing second value": {debianTrackerDoc + `{}`, http.StatusOK, ""},
	} {
		srv, _ := debianServer(t, records, tc.doc, tc.status)
		p := New([]string{"Debian"}, srv.URL).WithDebianTracker(true)
		p.debianTrackerURL = srv.URL + "/tracker"
		_, err := debianFixStates(t, p)
		if name == "trailing second value" {
			// The document ended where its object did; what follows is not
			// this reader's to judge.
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "debian tracker: ") || !strings.Contains(err.Error(), tc.want) ||
			!strings.Contains(err.Error(), "set DEBIAN_TRACKER_ENABLE=0 to build without Debian's undetermined states") {
			t.Errorf("%s: err = %v, want a debian tracker error naming %q and the switch", name, err, tc.want)
		}
	}
}

// A record that names several CVEs is undetermined only when every one the
// tracker knows for the package and release is: one open CVE among them is
// an affected range. An alias counts as upstream does (D3).
func TestStampDebianUndetermined_SeveralIDs(t *testing.T) {
	tr, err := parseDebianTracker(strings.NewReader(debianTrackerDoc))
	if err != nil {
		t.Fatal(err)
	}
	rec := func(id string, upstream, aliases []string, pkg string) advisory.Advisory {
		return advisory.Advisory{ID: id, Upstream: upstream, Aliases: aliases, Affected: []advisory.Affected{{
			Ecosystem: "Debian:12", Name: pkg,
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}}}}}}}
	}
	for name, tc := range map[string]struct {
		a    advisory.Advisory
		want advisory.FixState
	}{
		"its own id":                    {rec("DEBIAN-CVE-2025-8941", nil, nil, "pam"), advisory.FixStateUndetermined},
		"upstream only":                 {rec("DLA-1", []string{"CVE-2025-8941"}, nil, "pam"), advisory.FixStateUndetermined},
		"an alias only":                 {rec("DLA-1", nil, []string{"CVE-2025-8941"}, "pam"), advisory.FixStateUndetermined},
		"undetermined and open":         {rec("DLA-1", []string{"CVE-2025-8941", "CVE-2025-6020"}, nil, "pam"), ""},
		"undetermined and unknown":      {rec("DLA-1", []string{"CVE-2025-8941", "CVE-2099-0001"}, nil, "pam"), advisory.FixStateUndetermined},
		"undetermined and resolved":     {rec("DLA-1", []string{"CVE-2025-8941", "CVE-2024-0001"}, nil, "pam"), advisory.FixStateUndetermined},
		"a temporary id is not matched": {rec("DEBIAN-TEMP-0000000-ABCDEF", nil, nil, "sqlite3"), ""},
		"no id at all":                  {rec("DLA-1", nil, nil, "pam"), ""},
	} {
		a := tc.a
		stampDebianUndetermined(&a, tr, nil)
		if got := a.Affected[0].Ranges[0].FixState; got != tc.want {
			t.Errorf("%s: FixState = %q, want %q", name, got, tc.want)
		}
	}

	// Another ecosystem's range of the same name and CVE is not Debian's,
	// and a state already stamped is kept.
	a := rec("DEBIAN-CVE-2025-8941", nil, nil, "pam")
	a.Affected[0].Ecosystem = "Ubuntu:22.04:LTS"
	stampDebianUndetermined(&a, tr, nil)
	if got := a.Affected[0].Ranges[0].FixState; got != "" {
		t.Errorf("an Ubuntu range was stamped %q", got)
	}
	a = rec("DEBIAN-CVE-2025-8941", nil, nil, "pam")
	a.Affected[0].Ranges[0].FixState = advisory.FixStateWontFix
	stampDebianUndetermined(&a, tr, nil)
	if got := a.Affected[0].Ranges[0].FixState; got != advisory.FixStateWontFix {
		t.Errorf("a stamped state was replaced by %q", got)
	}
	// And no tracker stamps nothing.
	a = rec("DEBIAN-CVE-2025-8941", nil, nil, "pam")
	stampDebianUndetermined(&a, nil, nil)
	if got := a.Affected[0].Ranges[0].FixState; got != "" {
		t.Errorf("without a tracker the range was stamped %q", got)
	}
}

// The counts are of Debian's ranges alone. The stamp is handed every record
// of every archive a build fetches, and the check that stops a build whose
// tracker names nothing reads these numbers.
func TestStampDebianUndetermined_CountsOnlyDebian(t *testing.T) {
	tr, err := parseDebianTracker(strings.NewReader(debianTrackerDoc))
	if err != nil {
		t.Fatal(err)
	}
	fixless := []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}}}}
	a := advisory.Advisory{ID: "DEBIAN-CVE-2025-8941", Affected: []advisory.Affected{
		{Ecosystem: "Debian:12", Name: "pam", Ranges: append([]advisory.Range{}, fixless...)},
		{Ecosystem: "Ubuntu:22.04:LTS", Name: "pam", Ranges: append([]advisory.Range{}, fixless...)},
		{Ecosystem: "npm", Name: "pam", Ranges: append([]advisory.Range{}, fixless...)},
	}}
	var st stats
	stampDebianUndetermined(&a, tr, &st)
	if st.DebianFixless != 1 || st.DebianTrackerNamed != 1 || st.DebianStampedUndetermined != 1 {
		t.Errorf("stats = %d fix-less, %d named, %d stamped; want 1, 1, 1 for the one Debian range",
			st.DebianFixless, st.DebianTrackerNamed, st.DebianStampedUndetermined)
	}
}
