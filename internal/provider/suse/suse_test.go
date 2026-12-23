package suse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// nl is a newline, assembled rather than typed (CLAUDE.md's escape-sequence
// hazard).
var nl = string(rune(10))

// fixture reads a checked-in testdata archive. compress/bzip2 has no Writer
// in the Go standard library, so these are generated once by a python
// script and checked in, the same workaround internal/provider/oracle's
// mini-elsa.xml.bz2 uses for the identical gap (see oracle_test.go's doc
// comment). Each was built from the SAME JSON shape csaf_test.go's buildDoc
// produces.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read testdata/%s: %v", name, err)
	}
	return b
}

// unchangedSince is a changes.csv whose one row is older than every fixture
// archive. The real file lists every document published, so "nothing changed"
// is old rows, never no rows.
var unchangedSince = changesCSV([2]string{"1999/cve-1999-0001.json", "1999-12-31T00:00:00Z"})

// feed is a whole SUSE CSAF VEX endpoint: the archive (with its own
// Last-Modified), changes.csv, and the individual documents a delta pass
// fetches.
type feed struct {
	archive         []byte
	archiveModified time.Time // zero means "no Last-Modified header at all"
	// changes is the body served at csaf-vex/changes.csv. Empty means
	// unchangedSince -- a delta pass that finds nothing changed.
	changes string
	// changesEmpty serves a changes.csv of zero bytes with a 200 instead.
	changesEmpty bool
	// docs are served at their own paths under csaf-vex/; anything listed in
	// changes and absent here 404s (the withdrawn-between-files race).
	docs map[string]string
	// status overrides the response code for a path.
	status map[string]int
	// headModified, when set, is the Last-Modified a HEAD on the archive
	// reports, so a test can serve an archive regenerated between a
	// pre-flight HEAD and the GET that downloads it. Zero means the same as
	// archiveModified.
	headModified time.Time
	// hits counts requests per path, so a test can assert what was and was
	// not fetched; order records every request as "METHOD path" in the order
	// it arrived, so a test can assert what was fetched before what.
	mu    sync.Mutex
	hits  map[string]int
	order []string
}

func serve(t *testing.T, f *feed) *httptest.Server {
	t.Helper()
	f.hits = map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		f.mu.Lock()
		f.hits[p]++
		f.order = append(f.order, r.Method+" "+p)
		f.mu.Unlock()
		if code := f.status[p]; code != 0 {
			http.Error(w, "nope", code)
			return
		}
		switch {
		case p == archiveName:
			modified := f.archiveModified
			if r.Method == http.MethodHead && !f.headModified.IsZero() {
				modified = f.headModified
			}
			if !modified.IsZero() {
				w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
			}
			w.Write(f.archive)
		case p == "csaf-vex/"+changesFile:
			switch {
			case f.changesEmpty:
			case f.changes == "":
				fmt.Fprint(w, unchangedSince)
			default:
				fmt.Fprint(w, f.changes)
			}
		case f.docs[strings.TrimPrefix(p, "csaf-vex/")] != "":
			fmt.Fprint(w, f.docs[strings.TrimPrefix(p, "csaf-vex/")])
		case strings.HasPrefix(p, "csaf-vex/") && strings.HasSuffix(p, ".json"):
			// Listed in changes.csv and no longer published.
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func (f *feed) hitsFor(p string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[p]
}

// requests is every request the feed answered, as "METHOD path", in order.
func (f *feed) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.order...)
}

func changesCSV(rows ...[2]string) string {
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%q,%q"+nl, r[0], r[1])
	}
	return b.String()
}

func fetchAll(t *testing.T, s *httptest.Server) ([]advisory.Advisory, string, error) {
	t.Helper()
	var progress bytes.Buffer
	p := New(Options{BaseURL: s.URL, Progress: &progress})
	var got []advisory.Advisory
	prov, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		got = append(got, a)
		return nil
	})
	if err != nil {
		return nil, progress.String(), err
	}
	t.Logf("provenance: source=%s asOf=%s records=%d ecosystems=%v",
		prov.Source, prov.DataAsOf.Format(time.RFC3339), prov.Records, prov.Ecosystems)
	return got, progress.String(), nil
}

var archiveBuilt2026 = time.Date(2026, 8, 19, 0, 47, 14, 0, time.UTC)

func TestFetch(t *testing.T) {
	s := serve(t, &feed{
		archive:         fixture(t, "archive.tar.bz2"),
		archiveModified: archiveBuilt2026,
	})

	got, progress, err := fetchAll(t, s)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("emitted %d advisories, want 2 (CVE-2024-9999 names only a product this "+
			"provider does not ingest): %+v", len(got), got)
	}
	byID := map[string]advisory.Advisory{}
	for _, a := range got {
		byID[a.ID] = a
	}
	// D90: emitted IDs are SUSE-prefixed. D108: the SLES:15.SP6 openssh fix is
	// also mirrored onto openSUSE Leap:15.6 (no native Leap openssh entry in
	// the fixture), disclosing its SLE codestream origin.
	fix := byID["SUSE-CVE-2024-6387"]
	fixByEco := map[string]advisory.Affected{}
	for _, a := range fix.Affected {
		fixByEco[a.Ecosystem] = a
	}
	if len(fix.Affected) != 2 {
		t.Errorf("CVE-2024-6387 affected = %+v, want 2 (SLES:15.SP6 openssh + its D108 Leap mirror)", fix.Affected)
	}
	if a := fixByEco["SLES:15.SP6"]; a.Name != "openssh" || a.CrossMappedFrom != "" {
		t.Errorf("CVE-2024-6387 SLES entry = %+v, want native openssh", a)
	}
	if a, ok := fixByEco["openSUSE Leap:15.6"]; !ok || a.Name != "openssh" || a.CrossMappedFrom != "SLES:15.SP6" {
		t.Errorf("CVE-2024-6387 Leap mirror = %+v (present=%v), want openssh cross-mapped from SLES:15.SP6", a, ok)
	}
	if fix.Database != "SUSE" || fix.Source != SourceName {
		t.Errorf("CVE-2024-6387 identity = %q/%q", fix.Database, fix.Source)
	}

	unfixed := byID["SUSE-CVE-2002-2439"]
	if len(unfixed.Affected) != 1 || unfixed.Affected[0].Ecosystem != "openSUSE Leap:15.6" || unfixed.Affected[0].Name != "gcc" {
		t.Fatalf("CVE-2002-2439 affected = %+v", unfixed.Affected)
	}
	ev := unfixed.Affected[0].Ranges[0].Events
	if len(ev) != 1 || ev[0].Introduced != "0" || ev[0].Fixed != "" {
		t.Errorf("CVE-2002-2439 events = %+v, want one introduced-0 event and no fixed one", ev)
	}
	// Discards are disclosed, not silent.
	if !strings.Contains(progress, "documents") {
		t.Errorf("progress = %q, want it to account for what was read", progress)
	}
}

// D12: how current the data is comes from the archive's own HTTP
// Last-Modified header, never from the clock on the machine running the
// sync -- SUSE's archive carries no date in its name the way Red Hat's does.
func TestFetch_DataAsOfComesFromTheArchiveHeader(t *testing.T) {
	s := serve(t, &feed{
		archive:         fixture(t, "archive.tar.bz2"),
		archiveModified: archiveBuilt2026,
	})
	p := New(Options{BaseURL: s.URL})
	prov, err := p.Fetch(context.Background(), func(advisory.Advisory) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if !prov.DataAsOf.Equal(archiveBuilt2026) {
		t.Errorf("DataAsOf = %s, want %s -- a mirror serving a stale snapshot fetched today must "+
			"not report as fresh", prov.DataAsOf, archiveBuilt2026)
	}
	want := []string{"SLES:15.SP6", "openSUSE Leap:15.6"}
	if fmt.Sprint(prov.Ecosystems) != fmt.Sprint(want) {
		t.Errorf("Ecosystems = %v, want %v (D20's coverage set)", prov.Ecosystems, want)
	}
}

// A response with no Last-Modified header at all must fail the build rather
// than silently reporting an unknown asOf as "now".
func TestFetch_MissingLastModifiedIsAnError(t *testing.T) {
	s := serve(t, &feed{archive: fixture(t, "archive.tar.bz2")}) // archiveModified left zero
	_, _, err := fetchAll(t, s)
	if err == nil {
		t.Fatal("an archive response with no Last-Modified header was accepted")
	}
	if !strings.Contains(err.Error(), "Last-Modified") {
		t.Errorf("error = %v, want it to name the missing header", err)
	}
}

// A non-200 on the archive GET must fail the build. (Until D135 a pre-flight
// HEAD caught this before the GET; the HEAD is gone because its
// Last-Modified could describe a different generation of the file than the
// GET delivered.)
func TestFetch_ArchiveGetFailureIsAnError(t *testing.T) {
	s := serve(t, &feed{
		archive:         fixture(t, "archive.tar.bz2"),
		archiveModified: archiveBuilt2026,
		status:          map[string]int{archiveName: http.StatusServiceUnavailable},
	})
	_, _, err := fetchAll(t, s)
	if err == nil {
		t.Fatal("a 503 on the archive was accepted")
	}
}

// D20's guard. An archive that yields no SLES or openSUSE Leap records must
// fail the build rather than write a database whose every scan of them
// reports clean.
func TestFetch_NoRecordsIsAnError(t *testing.T) {
	s := serve(t, &feed{
		archive:         fixture(t, "archive_no_records.tar.bz2"),
		archiveModified: archiveBuilt2026,
	})
	_, _, err := fetchAll(t, s)
	if err == nil {
		t.Fatal("an archive with no SLES/Leap records was accepted")
	}
	if !strings.Contains(err.Error(), "no SLES or openSUSE Leap records") {
		t.Errorf("error = %v, want it to name what was missing", err)
	}
}

// One unreadable document is counted and the sync continues.
func TestFetch_OneBadDocumentDoesNotFailTheSync(t *testing.T) {
	s := serve(t, &feed{
		archive:         fixture(t, "archive_with_bad_doc.tar.bz2"),
		archiveModified: archiveBuilt2026,
	})
	got, progress, err := fetchAll(t, s)
	if err != nil {
		t.Fatalf("one unreadable document failed the whole sync: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("emitted %d advisories, want the one that parsed", len(got))
	}
	if !strings.Contains(progress, "1 unreadable documents") {
		t.Errorf("progress = %q, want the unreadable document counted", progress)
	}
}

// The delta pass fetches a document changes.csv lists as changed on or after
// the archive's own Last-Modified, and its emission wins over the archive's
// (last write wins, emitted after the archive walk).
func TestFetch_DeltaFetchesChangedDocuments(t *testing.T) {
	updatedOpenssh := docJSONForTest("CVE-2024-6387",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{"openssh-9.6p1-2.1": "pkg:rpm/suse/openssh@9.6p1-2.1?upstream=openssh-9.6p1-2.1.src.rpm"},
		[]string{"SUSE Linux Enterprise Server 15 SP6:openssh-9.6p1-2.1"}, nil)
	newDoc := docJSONForTest("CVE-2026-0001",
		[]string{"openSUSE Leap 15.6"},
		map[string]string{"newpkg-1.0-1.1": "pkg:rpm/suse/newpkg@1.0-1.1?upstream=newpkg-1.0-1.1.src.rpm"},
		[]string{"openSUSE Leap 15.6:newpkg-1.0-1.1"}, nil)

	f := &feed{
		archive:         fixture(t, "archive.tar.bz2"),
		archiveModified: archiveBuilt2026,
		// D122: SUSE's layout since 2026-10-15 -- every row year-prefixed,
		// the newest first, and the directory not the CVE's own year (live:
		// "2023/cve-2004-2541.json"), so the path has to be taken from the
		// row rather than rebuilt from the CVE ID. The documents are served
		// ONLY at the year path; the flat one 404s, as it does live.
		changes: changesCSV(
			[2]string{"2026/cve-2026-0001.json", archiveBuilt2026.Add(2 * time.Hour).Format(time.RFC3339)},
			[2]string{"2025/cve-2024-6387.json", archiveBuilt2026.Add(time.Hour).Format(time.RFC3339)},
			[2]string{"2023/cve-1999-0003.json", "1999-01-01T00:00:00Z"},
		),
		docs: map[string]string{
			"2025/cve-2024-6387.json": updatedOpenssh,
			"2026/cve-2026-0001.json": newDoc,
		},
	}
	s := serve(t, f)

	got, _, err := fetchAll(t, s)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]advisory.Advisory{}
	for _, a := range got {
		byID[a.ID] = a
	}
	// D90: emitted IDs are SUSE-prefixed.
	if _, ok := byID["SUSE-CVE-2026-0001"]; !ok {
		t.Fatalf("the delta document was not fetched: %+v", got)
	}
	// Last write wins: the delta's fixed version must be the one that
	// survives, not the archive's.
	fix := byID["SUSE-CVE-2024-6387"]
	found := false
	for _, r := range fix.Affected[0].Ranges {
		if r.Events[1].Fixed == "9.6p1-2.1" {
			found = true
		}
	}
	if !found {
		t.Errorf("CVE-2024-6387 = %+v, want the delta's fixed version (9.6p1-2.1) to have replaced "+
			"the archive's own (9.6p1-1.1)", fix.Affected)
	}
	// The pre-1999 row, well before the cutoff, must not have been fetched.
	if got := f.hitsFor("csaf-vex/2023/cve-1999-0003.json"); got != 0 {
		t.Errorf("2023/cve-1999-0003.json was fetched %d times, want 0 -- it is well before the cutoff", got)
	}
	// Each changed document fetched once, at the row's own year path.
	for _, p := range []string{"csaf-vex/2025/cve-2024-6387.json", "csaf-vex/2026/cve-2026-0001.json"} {
		if got := f.hitsFor(p); got != 1 {
			t.Errorf("%s was fetched %d times, want 1", p, got)
		}
	}
}

// D129: a document the delta fetched supersedes the archive's copy entirely,
// including when the newer document converts to nothing. SUSE corrected
// CVE-2024-6387 to known_not_affected for the package the archive still
// lists as fixed; the archive's record must not survive the build (external
// review #5: before D129 the delta emitted nothing for it and the archive's
// stale affected range stood until the archive was regenerated).
func TestFetch_DeltaCorrectionToNotAffectedLeavesNoRecord(t *testing.T) {
	corrected := docJSONWithNotAffected("CVE-2024-6387",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{"openssh": "pkg:rpm/suse/openssh@?upstream=openssh.src.rpm"},
		nil, nil,
		[]string{"SUSE Linux Enterprise Server 15 SP6:openssh"})
	f := &feed{
		archive:         fixture(t, "archive.tar.bz2"),
		archiveModified: archiveBuilt2026,
		changes:         changesCSV([2]string{"2025/cve-2024-6387.json", archiveBuilt2026.Add(time.Hour).Format(time.RFC3339)}),
		docs:            map[string]string{"2025/cve-2024-6387.json": corrected},
	}
	got, progress, err := fetchAll(t, serve(t, f))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		if a.ID == "SUSE-CVE-2024-6387" {
			t.Fatalf("the archive's record survived SUSE's correction to not affected: %+v", a.Affected)
		}
	}
	if f.hitsFor("csaf-vex/2025/cve-2024-6387.json") != 1 {
		t.Errorf("the corrected document was fetched %d times, want 1", f.hitsFor("csaf-vex/2025/cve-2024-6387.json"))
	}
	if !strings.Contains(progress, "1 archive documents superseded by a newer copy the delta fetched (D129)") {
		t.Errorf("progress does not account for the superseded archive copy:\n%s", progress)
	}
}

// The supersede key is the document's own CVE, not its file name:
// archive_respelled.tar.bz2 is archive.tar.bz2 with the openssh document at
// "csaf-vex/2025/CVE-2024-6387.json" (a year directory and upper case the
// changes.csv row does not have), and it is still skipped. Keyed on a file
// name, that drift made the walk emit the archive's stale copy AFTER the
// delta's -- the one failure the old order could not have (D129's review).
func TestFetch_DeltaSupersedeIsByDocumentIDNotFileName(t *testing.T) {
	corrected := docJSONWithNotAffected("CVE-2024-6387",
		[]string{"SUSE Linux Enterprise Server 15 SP6"},
		map[string]string{"openssh": "pkg:rpm/suse/openssh@?upstream=openssh.src.rpm"},
		nil, nil,
		[]string{"SUSE Linux Enterprise Server 15 SP6:openssh"})
	f := &feed{
		archive:         fixture(t, "archive_respelled.tar.bz2"),
		archiveModified: archiveBuilt2026,
		changes:         changesCSV([2]string{"2025/cve-2024-6387.json", archiveBuilt2026.Add(time.Hour).Format(time.RFC3339)}),
		docs:            map[string]string{"2025/cve-2024-6387.json": corrected},
	}
	got, progress, err := fetchAll(t, serve(t, f))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		if a.ID == "SUSE-CVE-2024-6387" {
			t.Fatalf("the respelled archive entry escaped the supersede and its stale record survived: %+v", a.Affected)
		}
	}
	if !strings.Contains(progress, "1 archive documents superseded") {
		t.Errorf("progress does not count the superseded copy:\n%s", progress)
	}
}

// The other direction of D129's rule: a document the delta LISTED but could
// not fetch (404 -- the withdrawn-between-files race, or a stuck .json.new)
// keeps its archive copy. Superseding on the listing alone would drop a live
// advisory for a night on every transient.
func TestFetch_DeltaGoneDocumentKeepsTheArchivesCopy(t *testing.T) {
	f := &feed{
		archive:         fixture(t, "archive.tar.bz2"),
		archiveModified: archiveBuilt2026,
		changes:         changesCSV([2]string{"2025/cve-2024-6387.json", archiveBuilt2026.Add(time.Hour).Format(time.RFC3339)}),
		// Listed, not served.
	}
	got, progress, err := fetchAll(t, serve(t, f))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range got {
		if a.ID == "SUSE-CVE-2024-6387" {
			found = true
		}
	}
	if !found {
		t.Fatal("the archive's record was dropped for a document the delta listed but could not fetch")
	}
	if !strings.Contains(progress, "1 already withdrawn") || !strings.Contains(progress, "0 archive documents superseded") {
		t.Errorf("progress should count the gone document and no superseded copy:\n%s", progress)
	}
}

// D128 through the provider's own Fetch path, not convert alone: a served
// document in which SLE 15 SP6 fixes glibc and Leap 15.6 lists it bare
// known_affected comes out with SLE's fix on the Leap key, disclosed, and
// the progress line says so.
func TestFetch_NativeLeapNoFixTakesTheSLEFix(t *testing.T) {
	doc := docJSONForTest("CVE-2026-0002",
		[]string{"SUSE Linux Enterprise Server 15 SP6", "openSUSE Leap 15.6"},
		map[string]string{
			"glibc":                 "pkg:rpm/suse/glibc@?upstream=glibc.src.rpm",
			"glibc-2.40-150600.3.1": "pkg:rpm/suse/glibc@2.40-150600.3.1?upstream=glibc-2.40-150600.3.1.src.rpm",
		},
		[]string{"SUSE Linux Enterprise Server 15 SP6:glibc-2.40-150600.3.1"},
		[]string{"openSUSE Leap 15.6:glibc"})
	f := &feed{
		archive:         fixture(t, "archive.tar.bz2"),
		archiveModified: archiveBuilt2026,
		changes:         changesCSV([2]string{"2026/cve-2026-0002.json", archiveBuilt2026.Add(time.Hour).Format(time.RFC3339)}),
		docs:            map[string]string{"2026/cve-2026-0002.json": doc},
	}
	got, progress, err := fetchAll(t, serve(t, f))
	if err != nil {
		t.Fatal(err)
	}
	var leap *advisory.Affected
	for i := range got {
		if got[i].ID != "SUSE-CVE-2026-0002" {
			continue
		}
		for j := range got[i].Affected {
			if a := &got[i].Affected[j]; a.Ecosystem == "openSUSE Leap:15.6" && a.Name == "glibc" {
				leap = a
			}
		}
	}
	if leap == nil || leap.CrossMappedFrom != "SLES:15.SP6" || len(leap.Ranges) != 1 || len(leap.Ranges[0].Events) != 2 ||
		leap.Ranges[0].Events[1].Fixed != "2.40-150600.3.1" {
		t.Fatalf("openSUSE Leap:15.6/glibc = %+v, want SLE's fixed range as CrossMappedFrom (D128)", leap)
	}
	if !strings.Contains(progress, "1 native Leap no-fix entries given their SLE twin's fix (D128") {
		t.Errorf("progress does not account for the D128 replacement:\n%s", progress)
	}
}

// D122: a changes.csv row is turned into a URL, so a row on or after the
// cutoff that is not exactly "<year>/cve-<year>-<n>.json" fails the build
// rather than being fetched or skipped. The flat name SUSE used until
// 2026-10-15 is rejected too: those URLs 404 now, and a delta that met one
// would count it gone and look complete. A bad row BEFORE the cutoff is
// never read past its timestamp, so it cannot fail anything.
func TestChangedSince_RejectsRowsThatAreNotDocumentPaths(t *testing.T) {
	cutoff := time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	after := cutoff.Add(time.Hour).Format(time.RFC3339)
	for _, bad := range []string{
		"cve-2026-0001.json",                   // the pre-2026-10-15 flat layout
		"../cve-2026-0001.json",                // escapes csaf-vex/
		"2026/../../cve-2026-0001.json",        // escapes through a year
		"/2026/cve-2026-0001.json",             // absolute
		"https://example.com/cve-2026-01.json", // another host
		"26/cve-2026-0001.json",                // not a four-digit year
		"2026/2025/cve-2026-0001.json",         // nested
		"2026/cve-2026-0001.json.asc",          // a signature sibling
		"2026/CVE-2026-0001.json",              // not SUSE's spelling
	} {
		t.Run(bad, func(t *testing.T) {
			s := serve(t, &feed{changes: changesCSV(
				[2]string{"2026/cve-2026-0002.json", after},
				[2]string{bad, after},
			)})
			paths, err := New(Options{BaseURL: s.URL}).changedSince(context.Background(), cutoff)
			if err == nil {
				t.Fatalf("changedSince accepted %q (returned %v), want an error", bad, paths)
			}
			// The row's own number and quoted name, so the assertion cannot
			// pass on the format string's fixed text alone.
			if want := fmt.Sprintf("row 2 names %q", bad); !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want it to contain %s", err, want)
			}
		})
	}

	t.Run("before the cutoff", func(t *testing.T) {
		s := serve(t, &feed{changes: changesCSV(
			[2]string{"2026/cve-2026-0002.json", after},
			[2]string{"cve-2019-0001.json", "2019-01-01T00:00:00Z"},
		)})
		paths, err := New(Options{BaseURL: s.URL}).changedSince(context.Background(), cutoff)
		if err != nil {
			t.Fatalf("a malformed row before the cutoff failed the read: %v", err)
		}
		if fmt.Sprint(paths) != "[2026/cve-2026-0002.json]" {
			t.Errorf("changedSince = %v, want [2026/cve-2026-0002.json]", paths)
		}
	})
}

// TestFetch_DeltaOnlyEcosystemSatisfiesTheCoverageGuard is the caller-first
// proof that the delta pass's own covered[a.Ecosystem] write (D20) actually
// feeds Fetch's zero-coverage guard: an archive that yields NOTHING
// (archive_no_records.tar.bz2, the same fixture TestFetch_NoRecordsIsAnError
// uses) paired with a delta document that DOES name a covered platform must
// succeed, with that platform in Provenance.Ecosystems -- not trip the D20
// guard the way an archive-only zero-coverage build would. Every other delta
// test in this file (TestFetch_DeltaFetchesChangedDocuments) starts from an
// archive that already covers something on its own, so none of them can
// tell whether the delta's own write to `covered` did anything at all.
func TestFetch_DeltaOnlyEcosystemSatisfiesTheCoverageGuard(t *testing.T) {
	newDoc := docJSONForTest("CVE-2026-0004",
		[]string{"openSUSE Leap 15.6"},
		map[string]string{"newpkg-1.0-1.1": "pkg:rpm/suse/newpkg@1.0-1.1?upstream=newpkg-1.0-1.1.src.rpm"},
		[]string{"openSUSE Leap 15.6:newpkg-1.0-1.1"}, nil)

	f := &feed{
		archive:         fixture(t, "archive_no_records.tar.bz2"),
		archiveModified: archiveBuilt2026,
		changes: changesCSV(
			[2]string{"2026/cve-2026-0004.json", archiveBuilt2026.Add(time.Hour).Format(time.RFC3339)},
		),
		docs: map[string]string{
			"2026/cve-2026-0004.json": newDoc,
		},
	}
	s := serve(t, f)

	p := New(Options{BaseURL: s.URL})
	var got []advisory.Advisory
	prov, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		got = append(got, a)
		return nil
	})
	if err != nil {
		t.Fatalf("Fetch: %v -- a delta-only ecosystem must satisfy D20's coverage guard, not trip it", err)
	}
	if len(got) != 1 {
		t.Fatalf("emitted %d advisories, want 1 (the delta document): %+v", len(got), got)
	}
	want := []string{"openSUSE Leap:15.6"}
	if fmt.Sprint(prov.Ecosystems) != fmt.Sprint(want) {
		t.Errorf("Ecosystems = %v, want %v -- the delta-only platform must reach D20's coverage set",
			prov.Ecosystems, want)
	}
}

// changes.csv is read start to finish, not stopped at the first row before
// the cutoff. SUSE has shipped the file in both orders -- oldest first when
// verified live on 2026-08-20, newest first since 2026-10-15 (D122) -- and an
// early exit is correct for at most one of them: borrowed from Red Hat's
// newest-first file it returns NOTHING on the ascending one, whose very first
// row is always old. Both orders must yield the same rows.
func TestChangedSince_ReadsWholeFileInEitherOrder(t *testing.T) {
	ascending := [][2]string{
		{"2023/cve-1999-0003.json", "1999-01-01T00:00:00Z"},
		{"2024/cve-2010-0001.json", "2010-01-01T00:00:00Z"},
		{"2026/cve-2026-0002.json", "2026-08-19T12:00:00Z"},
		{"2026/cve-2026-0003.json", "2026-08-19T13:00:00Z"},
	}
	descending := make([][2]string, len(ascending))
	for i, r := range ascending {
		descending[len(ascending)-1-i] = r
	}
	cutoff := time.Date(2026, 8, 19, 0, 0, 0, 0, time.UTC)
	want := map[string]bool{"2026/cve-2026-0002.json": true, "2026/cve-2026-0003.json": true}

	for name, rows := range map[string][][2]string{"ascending": ascending, "descending": descending} {
		t.Run(name, func(t *testing.T) {
			s := serve(t, &feed{changes: changesCSV(rows...)})
			paths, err := New(Options{BaseURL: s.URL}).changedSince(context.Background(), cutoff)
			if err != nil {
				t.Fatal(err)
			}
			if len(paths) != len(want) {
				t.Fatalf("changedSince = %v, want exactly %v", paths, want)
			}
			for _, p := range paths {
				if !want[p] {
					t.Errorf("changedSince returned %q, not one of the rows on or after the cutoff", p)
				}
			}
		})
	}
}

// A context cancelled mid-stream stops the archive walk, mirroring
// redhat_test.go's TestFetch_HonoursContextCancellation.
func TestFetch_HonoursContextCancellation(t *testing.T) {
	s := serve(t, &feed{
		archive:         fixture(t, "archive_many.tar.bz2"),
		archiveModified: archiveBuilt2026,
	})

	ctx, cancel := context.WithCancel(context.Background())
	emitted := 0
	_, err := New(Options{BaseURL: s.URL}).Fetch(ctx, func(advisory.Advisory) error {
		emitted++
		cancel()
		return nil
	})
	if err == nil {
		t.Fatal("a context cancelled mid-stream did not stop the fetch")
	}
	if emitted > 2 {
		t.Errorf("kept emitting after cancellation: %d advisories", emitted)
	}
}

// docJSONForTest renders one CSAF document in the shape the fixtures use,
// for tests that need to serve one over HTTP directly (the delta path)
// rather than via a checked-in archive.
func docJSONForTest(cve string, platforms []string, packages map[string]string, recommended, knownAffected []string) string {
	return docJSONWithNotAffected(cve, platforms, packages, recommended, knownAffected, nil)
}

// docJSONWithNotAffected is docJSONForTest with the known_not_affected bucket
// spelled by the caller: the shape a document takes once SUSE corrects a
// finding away (D129).
func docJSONWithNotAffected(cve string, platforms []string, packages map[string]string, recommended, knownAffected, knownNotAffected []string) string {
	var kids []map[string]any
	for _, name := range platforms {
		kids = append(kids, map[string]any{
			"category": "product_name", "name": name,
			"product": map[string]any{"product_id": name},
		})
	}
	for id, purl := range packages {
		kids = append(kids, map[string]any{
			"category": "product_version", "name": id,
			"product": map[string]any{
				"product_id":                    id,
				"product_identification_helper": map[string]any{"purl": purl},
			},
		})
	}
	b, _ := json.Marshal(map[string]any{
		"document":     map[string]any{"title": "test", "tracking": map[string]any{"id": cve}},
		"product_tree": map[string]any{"branches": []any{map[string]any{"category": "vendor", "name": "SUSE", "branches": []any{map[string]any{"category": "product_family", "name": "SUSE Linux Enterprise", "branches": kids}}}}},
		"vulnerabilities": []any{map[string]any{
			"cve": cve,
			"product_status": map[string]any{
				"recommended": recommended, "known_affected": knownAffected,
				"known_not_affected": knownNotAffected,
			},
		}},
	})
	return string(b)
}

// changes.csv lists every document published, about 71,600 rows, so one with
// no rows is a failed answer and not "nothing changed since the archive"
// (review of c68ec056), matching redhat's test of the same name.
func TestDelta_AChangesFileWithNoRowsFailsTheFetch(t *testing.T) {
	for _, tc := range []struct {
		name string
		feed *feed
		want string // empty: the fetch succeeds
	}{
		{"zero bytes", &feed{changesEmpty: true}, "changes.csv lists no documents"},
		{"blank lines only", &feed{changes: nl + nl}, "changes.csv lists no documents"},
		// The control: rows, none of them newer than the archive.
		{"one older row", &feed{changes: changesCSV([2]string{"2020/cve-2020-1111.json", "2020-01-01T00:00:00Z"})}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.feed
			f.archive, f.archiveModified = fixture(t, "archive.tar.bz2"), archiveBuilt2026
			got, progress, err := fetchAll(t, serve(t, f))
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 2 || !strings.Contains(progress, "0 changed since the archive") {
				t.Errorf("%d advisories, progress %q; want the archive's two and an empty delta", len(got), progress)
			}
		})
	}
}
