package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// titledRecord is a Rocky or AlmaLinux record as the archives write one:
// entries is each affected package's name and fixed build.
func titledRecord(t *testing.T, id, eco, title string, entries [][2]string) string {
	t.Helper()
	var affected []map[string]any
	for _, e := range entries {
		affected = append(affected, map[string]any{
			"package": map[string]any{"name": e[0], "ecosystem": eco},
			"ranges": []any{map[string]any{"type": "ECOSYSTEM",
				"events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": e[1]}}}},
		})
	}
	b, err := json.Marshal(map[string]any{"id": id, "summary": title, "affected": affected,
		"upstream": []string{"CVE-2022-41724"}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// judgeTitled serves rec as db's archive, builds a database from it the way
// `db build` does, and judges pkg against it. It returns the streams stored
// on the record's entries, the matcher's verdict and the build's log line.
func judgeTitled(t *testing.T, db, rec string, pkg pkgmeta.Package) (streams []string, res matcher.Result, progress string) {
	t.Helper()
	body := zipWith(t, map[string]string{"R.json": rec})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+db+"/all.zip" {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "v.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if _, err := New([]string{db}, srv.URL).WithProgress(&log).Fetch(context.Background(), func(a advisory.Advisory) error {
		for _, aff := range a.Affected {
			streams = append(streams, aff.ModuleStream)
		}
		return w.Put(a)
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{pkg.Ecosystem}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	res, err = matcher.New(s).Match(pkgmeta.Target{Packages: []pkgmeta.Package{pkg}})
	if err != nil {
		t.Fatal(err)
	}
	return streams, res, log.String()
}

// goToolset is the golang Rocky Linux 8.7 ships, with the label its rpm
// header carries: below the fix of every go-toolset record here.
func goToolset(eco string) pkgmeta.Package {
	return pkgmeta.Package{Name: "golang", Version: "1.18.10-1.module+el8.7.0+1176+40c90211",
		Type: "rpm", Ecosystem: eco, ModuleStream: "go-toolset:rhel8"}
}

// The two live titles Rocky's rebranding rewrote, with their real entries.
// Read as "go-toolset:Rocky", a stream no package has, both records were
// passed over in silence and three Go CVEs were missed.
func TestFetch_ARockyTitleWhoseStreamWasRebranded(t *testing.T) {
	for _, tc := range []struct {
		id, title string
		entries   [][2]string
	}{
		{"RLSA-2023:3083", "Moderate: go-toolset:Rocky Linux8 security and bug fix update", [][2]string{
			{"delve", "0:1.9.1-1.module+el8.8.0+1263+19d1a562"},
			{"golang", "0:1.19.6-1.module+el8.8.0+1263+19d1a562"},
			{"go-toolset", "0:1.19.6-1.module+el8.8.0+1263+19d1a562"}}},
		{"RLSA-2023:3319", "Important: go-toolset:Rocky Linux8 security update", [][2]string{
			{"delve", "0:1.9.1-1.module+el8.8.0+1263+19d1a562"},
			{"golang", "0:1.19.9-1.module+el8.8.0+1298+7af20600"},
			{"go-toolset", "0:1.19.9-1.module+el8.8.0+1298+7af20600"}}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			streams, res, _ := judgeTitled(t, "Rocky Linux",
				titledRecord(t, tc.id, "Rocky Linux:8", tc.title, tc.entries), goToolset("Rocky Linux:8"))
			if got := strings.Join(streams, " "); got != "go-toolset:rhel8 go-toolset:rhel8 go-toolset:rhel8" {
				t.Errorf("streams stored = %q, want go-toolset:rhel8 on all three entries", got)
			}
			if len(res.Findings) != 1 || res.Findings[0].Advisory.ID != tc.id || len(res.Skipped) != 0 {
				t.Errorf("%d findings and %d skipped, want the one finding %s", len(res.Findings), len(res.Skipped), tc.id)
			}
		})
	}
}

// Which titles state a stream that can be trusted. A stream left off is loud
// (the package is skipped, not counted clean), so every refused row expects
// the skip; a wrong stream is what the matcher passes over in silence.
func TestFetch_ATitleTokenIsTrustedOnlyWhole(t *testing.T) {
	for _, tc := range []struct {
		db, id, title, stream string
	}{
		// What the archives' module titles go on with after the stream.
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8 security update", "go-toolset:rhel8"},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8 security, bug fix, and enhancement update", "go-toolset:rhel8"},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8 bug fix update", "go-toolset:rhel8"},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8 enhancement update", "go-toolset:rhel8"},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8 update", "go-toolset:rhel8"},
		{"AlmaLinux", "ALSA-2031:0001", "go-toolset:rhel8 metadata for the AlmaLinux 8 module matrix", "go-toolset:rhel8"},
		{"AlmaLinux", "ALSA-2031:0001", "Moderate: go-toolset:rhel8 and delve security update", "go-toolset:rhel8"},
		{"AlmaLinux", "ALSA-2031:0001", "Moderate: go-toolset:rhel8", "go-toolset:rhel8"},
		{"AlmaLinux", "ALSA-2031:0001", "Moderate: go-toolset:rhel8, delve security update", "go-toolset:rhel8"},
		{"Rocky Linux", "RLSA-2031:0001", "Important: go-toolset:rhel8/golang security update", "go-toolset:rhel8"},

		// A stream that may go on past where the token stopped.
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:Rocky Linux 8 security update", ""},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:Rocky Enterprise8 security update", ""},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8-beta security update", ""},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8+1 security update", ""},
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8 update2 security update", ""},
		// A token written twice is one stream, and each writing is held.
		{"Rocky Linux", "RLSA-2031:0001", "Moderate: go-toolset:rhel8 security update, go-toolset:rhel8-beta", ""},
		// Rocky's rebranding is undone on Rocky's records only.
		{"AlmaLinux", "ALSA-2031:0001", "Moderate: go-toolset:Rocky Linux8 security update", ""},

		// ALSA-2022:5468 opens its title with its own id, which has a token's
		// shape. Another record's id is not read past.
		{"AlmaLinux", "ALSA-2022:5468", "ALSA-2022:5468: go-toolset:rhel8 security update (Important)", "go-toolset:rhel8"},
		{"AlmaLinux", "ALSA-2031:0001", "ALSA-2022:5468: go-toolset:rhel8 security update (Important)", ""},
	} {
		t.Run(tc.title+" in "+tc.id, func(t *testing.T) {
			eco := tc.db + ":8"
			streams, res, _ := judgeTitled(t, tc.db, titledRecord(t, tc.id, eco, tc.title,
				[][2]string{{"golang", "0:1.19.6-1.module+el8.8.0+1263+19d1a562"}}), goToolset(eco))
			findings, skipped := 1, 0
			if tc.stream == "" {
				findings, skipped = 0, 1
			}
			if len(streams) != 1 || streams[0] != tc.stream || len(res.Findings) != findings || len(res.Skipped) != skipped {
				t.Errorf("stream %q with %d findings and %d skipped, want %q with %d and %d",
					streams, len(res.Findings), len(res.Skipped), tc.stream, findings, skipped)
			}
		})
	}
}

// The stream is turned back with the digit its title gives. Every rebranded
// title in the archive says 8, so nothing else holds that the digit is read.
func TestFetch_ARebrandedStreamKeepsTheTitlesDigit(t *testing.T) {
	streams, _, _ := judgeTitled(t, "Rocky Linux", titledRecord(t, "RLSA-2031:0001", "Rocky Linux:9",
		"Moderate: go-toolset:Rocky Linux9 security update",
		[][2]string{{"golang", "0:1.19.6-1.module+el9.2.0+1263+19d1a562"}}), goToolset("Rocky Linux:9"))
	if len(streams) != 1 || streams[0] != "go-toolset:rhel9" {
		t.Errorf("stream %q, want go-toolset:rhel9", streams)
	}
}

// A record left without a stream for this reason is counted, on the line the
// build prints, apart from the two reasons before it.
func TestFetch_ACutShortStreamIsCounted(t *testing.T) {
	_, _, log := judgeTitled(t, "Rocky Linux", titledRecord(t, "RLSA-2031:0001", "Rocky Linux:8",
		"Moderate: go-toolset:rhel8-beta security update",
		[][2]string{{"golang", "0:1.19.6-1.module+el8.8.0+1263+19d1a562"}}), goToolset("Rocky Linux:8"))
	want := fmt.Sprint("0 module-tagged Rocky/AlmaLinux entr(y/ies) streamed from summary prose, ",
		"0 record(s) left stream-less for no token, 0 record(s) left stream-less for 2+ tokens, ",
		"1 record(s) left stream-less for a token that may be cut short")
	if !strings.Contains(log, want) {
		t.Errorf("progress = %q, want it to contain %q", log, want)
	}
}

// RXSA is Rocky's errata namespace for its cloud kernel. RXSA-2024:5101
// carries no CVSS vector, as its twin RLSA-2024:5101 does not, and states
// Important in the same title; it was stored with no rating at all.
func TestConvert_ARockyCloudKernelRecordKeepsItsSeverityWord(t *testing.T) {
	for id, fixed := range map[string]string{
		"RLSA-2024:5101": "0:4.18.0-553.16.1.el8_10",
		"RXSA-2024:5101": "0:4.18.0-553.16.1.el8_10.cloud.0.1",
	} {
		got, ok, err := Convert([]byte(titledRecord(t, id, "Rocky Linux:8", "Important: kernel security update",
			[][2]string{{"kernel", fixed}})), "Rocky Linux")
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", id, ok, err)
		}
		if len(got.Severity) != 1 || got.Severity[0].Type != "VENDOR_WORD" || got.Severity[0].Score != "Important" {
			t.Errorf("%s: severity = %+v, want the title's word Important", id, got.Severity)
		}
	}
}
