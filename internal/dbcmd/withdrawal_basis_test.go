package dbcmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/provider/osv"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-02 I4, end to end: the real OSV provider over a served archive,
// Update seeded from the previous night's database, and a scan of the result.
// An explicit withdrawal under a release the upstream still served is a
// retraction and is never restored from the seed -- even when it was the
// key's last advisory, a 100% loss by count. A bulk withdrawal under a
// release past its EOL is an end-of-support cleanup and is kept, marked
// uncertain. A release that simply vanished with no withdrawal stays frozen
// (D110). Each decision survives the next seeded build.

const (
	wdDay1 = "2026-11-30T00:00:00Z"
	wdDay2 = "2026-12-01T00:00:00Z"
)

var debian6 = store.EOLRelease{DistroID: "debian", Release: "6.0", EOLFrom: "2016-02-29", EOASFrom: "2014-05-31"}

func wdRecord(id, pkg string, withdrawn bool, ecos ...string) map[string]any {
	var aff []map[string]any
	for _, eco := range ecos {
		aff = append(aff, map[string]any{
			"package": map[string]any{"name": pkg, "ecosystem": eco},
			"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]any{{"introduced": "0"}, {"fixed": "2.0"}}}},
		})
	}
	r := map[string]any{
		"schema_version": "1.7.0", "id": id, "modified": wdDay1, "summary": "fixture", "affected": aff,
		"severity": []map[string]any{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
	}
	if withdrawn {
		r["modified"], r["withdrawn"] = wdDay2, wdDay2
	}
	return r
}

func wdArchive(t *testing.T, recs ...map[string]any) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, r := range recs {
		f, err := z.Create(r["id"].(string) + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(f).Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// wdNight serves archive as OSV's Debian export and builds a database from
// it, seeded from seed when seed is not empty.
func wdNight(t *testing.T, seed string, archive []byte) (string, string) {
	t.Helper()
	return wdNightEOL(t, seed, archive, catalog(debian6, debian12))
}

// wdNightEOL is wdNight with its own end-of-life calendar.
func wdNightEOL(t *testing.T, seed string, archive []byte, eol fakeEOLSource) (string, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/Debian/all.zip" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Last-Modified", "Wed, 02 Dec 2026 01:00:00 GMT")
		_, _ = w.Write(archive)
	}))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "out.db")
	var errOut bytes.Buffer
	code := Update(context.Background(), dst, seed, "", false,
		[]provider.Provider{osv.New([]string{"Debian"}, srv.URL).WithProgress(io.Discard)},
		nil, nil, eol, io.Discard, &errOut)
	if code != 0 {
		t.Fatalf("Update = %d:\n%s", code, errOut.String())
	}
	return dst, errOut.String()
}

// wdScan scans one Debian 6.0 package at 1.0 (below every fixture's fix).
func wdScan(t *testing.T, db, pkg string) (int, string) {
	t.Helper()
	sbom := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
		`{"type":"operating-system","name":"debian","version":"6.0"},`+
		`{"type":"library","name":%q,"version":"1.0","purl":"pkg:deb/debian/%s@1.0?arch=amd64&distro=debian-6.0"}]}`, pkg, pkg)
	p := filepath.Join(t.TempDir(), "target.cdx.json")
	if err := os.WriteFile(p, []byte(sbom), 0o600); err != nil {
		t.Fatal(err)
	}
	high := severity.High
	var out, errOut bytes.Buffer
	rc := scancmd.Run(context.Background(), db, "sbom:"+p, scancmd.Options{Output: "json", FailOn: &high}, &out, &errOut)
	return rc, errOut.String()
}

func wdMeta(t *testing.T, db string) (store.Provenance, *store.Bolt) {
	t.Helper()
	b, m := openOut(t, db)
	return m.Providers["osv"], b
}

func has(t *testing.T, b *store.Bolt, id string) bool {
	t.Helper()
	_, ok, err := b.Advisory(id)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestCarryForward_WithdrawalVersusEndOfSupport(t *testing.T) {
	pinCarryClock(t)
	other := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")

	t.Run("a retraction of the key's only advisory is not restored, and stays so", func(t *testing.T) {
		seed, _ := wdNight(t, "", wdArchive(t, wdRecord("DEBIAN-CVE-2026-12345", "qa-demo", false, "Debian:6.0"), other))
		if rc, _ := wdScan(t, seed, "qa-demo"); rc != 1 {
			t.Fatalf("day 1 scan = %d, want 1", rc)
		}
		day2 := wdArchive(t, wdRecord("DEBIAN-CVE-2026-12345", "qa-demo", true, "Debian:6.0"), other)
		db, logs := wdNight(t, seed, day2)
		prov, b := wdMeta(t, db)
		if has(t, b, "DEBIAN-CVE-2026-12345") {
			t.Errorf("the withdrawn advisory was restored from the seed:\n%s", logs)
		}
		if _, frozen := prov.Frozen["Debian:6.0"]; frozen {
			t.Error("Debian:6.0 frozen though its only advisory was withdrawn")
		}
		ret, ok := prov.Retired["Debian:6.0"]
		if !ok || len(ret.Withdrawn) != 1 || ret.Withdrawn[0].ID != "DEBIAN-CVE-2026-12345" || ret.Withdrawn[0].At.Format("2006-01-02") != "2026-12-01" {
			t.Errorf("Retired[Debian:6.0] = %+v, want the withdrawal with its id and date", ret)
		}
		// The same verdict a build with no seed reaches: no data, not clean.
		fresh, _ := wdNight(t, "", day2)
		rcSeeded, _ := wdScan(t, db, "qa-demo")
		rcFresh, _ := wdScan(t, fresh, "qa-demo")
		if rcSeeded != 2 || rcFresh != 2 {
			t.Errorf("scan seeded=%d fresh=%d, want 2 and 2 (Debian 6.0 no longer evaluated)", rcSeeded, rcFresh)
		}
		// The next night the upstream no longer ships the withdrawn record.
		day3, _ := wdNight(t, db, wdArchive(t, other))
		prov3, b3 := wdMeta(t, day3)
		if has(t, b3, "DEBIAN-CVE-2026-12345") {
			t.Error("the withdrawn advisory came back on the next seeded build")
		}
		if _, ok := prov3.Retired["Debian:6.0"]; !ok {
			t.Error("the retirement's basis was lost on the next seeded build")
		}
	})

	t.Run("a bulk withdrawal under a release past EOL is kept, marked uncertain", func(t *testing.T) {
		var day1, day2 []map[string]any
		for i := range 12 {
			id := fmt.Sprintf("DEBIAN-CVE-2026-%05d", 20000+i)
			day1 = append(day1, wdRecord(id, "qa-bulk", false, "Debian:6.0"))
			day2 = append(day2, wdRecord(id, "qa-bulk", true, "Debian:6.0"))
		}
		seed, _ := wdNight(t, "", wdArchive(t, append(day1, other)...))
		db, logs := wdNight(t, seed, wdArchive(t, append(day2, other)...))
		prov, b := wdMeta(t, db)
		if !has(t, b, "DEBIAN-CVE-2026-20000") {
			t.Errorf("an end-of-support cleanup dropped the release's advisories:\n%s", logs)
		}
		basis := prov.FrozenBasis["Debian:6.0"]
		if _, frozen := prov.Frozen["Debian:6.0"]; !frozen || !basis.Uncertain || len(basis.Withdrawn) != 12 {
			t.Errorf("frozen=%v basis=%+v, want frozen, uncertain, 12 withdrawals recorded", frozen, basis)
		}
		if rc, _ := wdScan(t, db, "qa-bulk"); rc != 1 {
			t.Errorf("scan = %d, want 1", rc)
		}
	})

	t.Run("a release that vanished with no withdrawal stays frozen (D110)", func(t *testing.T) {
		seed, _ := wdNight(t, "", wdArchive(t, wdRecord("DEBIAN-CVE-2026-30000", "qa-gone", false, "Debian:6.0"), other))
		db, _ := wdNight(t, seed, wdArchive(t, other))
		prov, b := wdMeta(t, db)
		basis := prov.FrozenBasis["Debian:6.0"]
		if !has(t, b, "DEBIAN-CVE-2026-30000") || basis.Uncertain || len(basis.Withdrawn) != 0 || basis.Reason == "" {
			t.Errorf("basis = %+v, want carried, certain, no withdrawals, a reason", basis)
		}
		if rc, _ := wdScan(t, db, "qa-gone"); rc != 1 {
			t.Errorf("scan = %d, want 1", rc)
		}
	})

	t.Run("a retraction inside a vanished release is left out of the freeze, and stays out", func(t *testing.T) {
		seed, _ := wdNight(t, "", wdArchive(t,
			wdRecord("DEBIAN-CVE-2026-40000", "qa-retracted", false, "Debian:6.0"),
			wdRecord("DEBIAN-CVE-2026-40001", "qa-kept", false, "Debian:6.0"), other))
		db, _ := wdNight(t, seed, wdArchive(t, wdRecord("DEBIAN-CVE-2026-40000", "qa-retracted", true, "Debian:6.0"), other))
		prov, b := wdMeta(t, db)
		if has(t, b, "DEBIAN-CVE-2026-40000") || !has(t, b, "DEBIAN-CVE-2026-40001") {
			t.Error("want the retraction out and its sibling carried")
		}
		basis := prov.FrozenBasis["Debian:6.0"]
		if len(basis.Withdrawn) != 1 || basis.Withdrawn[0].ID != "DEBIAN-CVE-2026-40000" || basis.Uncertain {
			t.Errorf("basis = %+v, want the one withdrawal recorded, certain", basis)
		}
		if rc, _ := wdScan(t, db, "qa-retracted"); rc != 0 {
			t.Errorf("scan of the retracted package = %d, want 0", rc)
		}
		if rc, _ := wdScan(t, db, "qa-kept"); rc != 1 {
			t.Errorf("scan of the carried package = %d, want 1", rc)
		}
		day3, _ := wdNight(t, db, wdArchive(t, other))
		prov3, b3 := wdMeta(t, day3)
		if has(t, b3, "DEBIAN-CVE-2026-40000") || !has(t, b3, "DEBIAN-CVE-2026-40001") {
			t.Error("the next seeded build changed the verdict")
		}
		if got := prov3.FrozenBasis["Debian:6.0"].Withdrawn; len(got) != 1 || got[0].ID != "DEBIAN-CVE-2026-40000" {
			t.Errorf("next night's basis lost the withdrawal: %+v", got)
		}
	})
}

// QA 2026-12-04 (independent cross-check of #421), two defects.
//
// The bulk rule counted every withdrawn id naming the key, so nine ids the
// seed never held lifted one real retraction of a seed advisory into a
// "cleanup" and kept it. Both sides now count the seed's advisories under
// the key.
//
// A night with nothing new withdrawn rewrote an uncertain basis as certain
// ("withdrew none of the advisories carried") while the same advisories and
// the same withdrawal record were still carried. The basis now stands until
// a build brings evidence of its own -- held over three seeded builds.
func TestCarryForward_BulkCountsTheSeedsOwnAdvisories(t *testing.T) {
	pinCarryClock(t)
	other := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")
	const key = "Debian:6.0"

	t.Run("withdrawn ids the seed never held do not make one retraction a bulk cleanup", func(t *testing.T) {
		day1 := []map[string]any{other, wdRecord("DEBIAN-CVE-2026-50000", "qa-target", false, key)}
		day2 := []map[string]any{other, wdRecord("DEBIAN-CVE-2026-50000", "qa-target", true, key)}
		for i := 1; i < 12; i++ {
			day1 = append(day1, wdRecord(fmt.Sprintf("DEBIAN-CVE-2026-%d", 50000+i), "qa-sibling", false, key))
		}
		for i := 0; i < 9; i++ {
			day2 = append(day2, wdRecord(fmt.Sprintf("DEBIAN-CVE-2026-%d", 60000+i), "qa-never-seeded", true, key))
		}
		seed, _ := wdNight(t, "", wdArchive(t, day1...))
		db, logs := wdNight(t, seed, wdArchive(t, day2...))
		prov, b := wdMeta(t, db)
		if has(t, b, "DEBIAN-CVE-2026-50000") {
			t.Fatalf("the one real retraction was kept as cleanup:\n%s", logs)
		}
		if !has(t, b, "DEBIAN-CVE-2026-50001") {
			t.Error("a sibling the upstream did not withdraw was not carried")
		}
		basis := prov.FrozenBasis[key]
		if basis.Uncertain || len(basis.Withdrawn) != 1 || basis.Withdrawn[0].Kept ||
			!strings.Contains(basis.Reason, "1 advisor(ies) under it withdrawn upstream were left out as retractions") {
			t.Errorf("basis = %+v, want one withdrawal left out, certain, and a reason saying so", basis)
		}
		if rc, _ := wdScan(t, db, "qa-target"); rc != 0 {
			t.Errorf("scan of the retracted package = %d, want 0", rc)
		}
	})

	t.Run("a majority of a small release withdrawn is not bulk below the floor of ten", func(t *testing.T) {
		// Thirteen withdrawals in the run, so the provider passes the
		// prefilter; four of them name the seed's six advisories.
		var day1, day2 []map[string]any
		for i := 0; i < 6; i++ {
			id := fmt.Sprintf("DEBIAN-CVE-2026-%d", 56000+i)
			day1 = append(day1, wdRecord(id, "qa-small", false, key))
			if i < 4 {
				day2 = append(day2, wdRecord(id, "qa-small", true, key))
			}
		}
		for i := 0; i < 9; i++ {
			day2 = append(day2, wdRecord(fmt.Sprintf("DEBIAN-CVE-2026-%d", 61000+i), "qa-never-seeded", true, key))
		}
		seed, _ := wdNight(t, "", wdArchive(t, append(day1, other)...))
		db, logs := wdNight(t, seed, wdArchive(t, append(day2, other)...))
		prov, b := wdMeta(t, db)
		if has(t, b, "DEBIAN-CVE-2026-56000") || !has(t, b, "DEBIAN-CVE-2026-56005") {
			t.Fatalf("want the four retractions out and the rest carried:\n%s", logs)
		}
		if basis := prov.FrozenBasis[key]; basis.Uncertain || len(basis.Withdrawn) != 4 {
			t.Errorf("basis = %+v, want four left out, certain", basis)
		}
	})

	// The thresholds, unchanged by the fix: at least ten seed advisories
	// withdrawn and at least half of the seed's.
	for _, tc := range []struct {
		held, withdrawn int
		kept            bool
	}{{18, 9, false}, {20, 10, true}, {21, 10, false}} {
		t.Run(fmt.Sprintf("%d of %d", tc.withdrawn, tc.held), func(t *testing.T) {
			var day1, day2 []map[string]any
			for i := 0; i < tc.held; i++ {
				id := fmt.Sprintf("DEBIAN-CVE-2026-%d", 51000+i)
				day1 = append(day1, wdRecord(id, "qa-edge", false, key))
				if i < tc.withdrawn {
					day2 = append(day2, wdRecord(id, "qa-edge", true, key))
				}
			}
			seed, _ := wdNight(t, "", wdArchive(t, append(day1, other)...))
			db, logs := wdNight(t, seed, wdArchive(t, append(day2, other)...))
			prov, b := wdMeta(t, db)
			if got := has(t, b, "DEBIAN-CVE-2026-51000"); got != tc.kept {
				t.Fatalf("withdrawn advisory carried = %v, want %v:\n%s", got, tc.kept, logs)
			}
			basis := prov.FrozenBasis[key]
			if basis.Uncertain != tc.kept {
				t.Errorf("uncertain = %v, want %v (%s)", basis.Uncertain, tc.kept, basis.Reason)
			}
			want := fmt.Sprintf("kept because it was a bulk withdrawal after the release ended (%d of the %d advisories the seed held under it)", tc.withdrawn, tc.held)
			if tc.kept != strings.Contains(basis.Reason, want) {
				t.Errorf("reason = %q, want it to name the bulk count only when kept", basis.Reason)
			}
		})
	}
}

func TestCarryForward_BasisSurvivesQuietNights(t *testing.T) {
	pinCarryClock(t)
	other := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")
	const key = "Debian:6.0"
	// quiet runs n more seeded builds with no Debian 6.0 record served and
	// checks each against the day the decision was made.
	quiet := func(t *testing.T, db string, n int, check func(day int, prov store.Provenance, b *store.Bolt, rc int)) {
		t.Helper()
		for day := 3; day < 3+n; day++ {
			db, _ = wdNight(t, db, wdArchive(t, other))
			prov, b := wdMeta(t, db)
			rc, _ := wdScan(t, db, "qa-q")
			check(day, prov, b, rc)
			b.Close()
		}
	}

	t.Run("a bulk cleanup stays uncertain, with its reason and kept withdrawals", func(t *testing.T) {
		var day1, day2 []map[string]any
		for i := 0; i < 12; i++ {
			id := fmt.Sprintf("DEBIAN-CVE-2026-%d", 52000+i)
			day1 = append(day1, wdRecord(id, "qa-q", false, key))
			day2 = append(day2, wdRecord(id, "qa-q", true, key))
		}
		seed, _ := wdNight(t, "", wdArchive(t, append(day1, other)...))
		db, _ := wdNight(t, seed, wdArchive(t, append(day2, other)...))
		prov2, b2 := wdMeta(t, db)
		day2Basis := prov2.FrozenBasis[key]
		b2.Close()
		if !day2Basis.Uncertain || !strings.Contains(day2Basis.Reason, "bulk withdrawal") {
			t.Fatalf("day 2 basis = %+v, want an uncertain bulk cleanup", day2Basis)
		}
		quiet(t, db, 3, func(day int, prov store.Provenance, b *store.Bolt, rc int) {
			got := prov.FrozenBasis[key]
			if !got.Uncertain || got.Reason != day2Basis.Reason {
				t.Errorf("day %d basis = uncertain %v, %q; want day 2's uncertain basis", day, got.Uncertain, got.Reason)
			}
			kept := 0
			for _, wd := range got.Withdrawn {
				if wd.Kept {
					kept++
				}
			}
			if len(got.Withdrawn) != 12 || kept != 12 {
				t.Errorf("day %d withdrawn = %d (kept %d), want 12 kept", day, len(got.Withdrawn), kept)
			}
			if !has(t, b, "DEBIAN-CVE-2026-52000") || rc != 1 {
				t.Errorf("day %d: carried = %v, scan = %d; want carried and 1", day, has(t, b, "DEBIAN-CVE-2026-52000"), rc)
			}
		})
	})

	t.Run("a single withdrawal under an already frozen key says why it was kept, and keeps saying it", func(t *testing.T) {
		rec := wdRecord("DEBIAN-CVE-2026-53000", "qa-q", false, key)
		seed, _ := wdNight(t, "", wdArchive(t, rec, other))
		frozen, _ := wdNight(t, seed, wdArchive(t, other))
		db, _ := wdNight(t, frozen, wdArchive(t, wdRecord("DEBIAN-CVE-2026-53000", "qa-q", true, key), other))
		prov2, b2 := wdMeta(t, db)
		day2Basis := prov2.FrozenBasis[key]
		b2.Close()
		if !day2Basis.Uncertain || !strings.Contains(day2Basis.Reason, "the key was already frozen (since ") ||
			len(day2Basis.Withdrawn) != 1 || !day2Basis.Withdrawn[0].Kept {
			t.Fatalf("day 2 basis = %+v, want uncertain, kept because already frozen", day2Basis)
		}
		quiet(t, db, 3, func(day int, prov store.Provenance, b *store.Bolt, rc int) {
			got := prov.FrozenBasis[key]
			if !got.Uncertain || got.Reason != day2Basis.Reason || len(got.Withdrawn) != 1 || rc != 1 {
				t.Errorf("day %d basis = %+v, scan %d; want day 2's basis and 1", day, got, rc)
			}
		})
	})

	t.Run("a retraction left out keeps its reason on quiet nights", func(t *testing.T) {
		seed, _ := wdNight(t, "", wdArchive(t,
			wdRecord("DEBIAN-CVE-2026-54000", "qa-gone", false, key),
			wdRecord("DEBIAN-CVE-2026-54001", "qa-q", false, key), other))
		db, _ := wdNight(t, seed, wdArchive(t, wdRecord("DEBIAN-CVE-2026-54000", "qa-gone", true, key), other))
		prov2, b2 := wdMeta(t, db)
		day2Basis := prov2.FrozenBasis[key]
		b2.Close()
		quiet(t, db, 3, func(day int, prov store.Provenance, b *store.Bolt, rc int) {
			got := prov.FrozenBasis[key]
			if got.Uncertain || got.Reason != day2Basis.Reason || len(got.Withdrawn) != 1 || has(t, b, "DEBIAN-CVE-2026-54000") {
				t.Errorf("day %d basis = %+v; want day 2's %q with the retraction still out", day, got, day2Basis.Reason)
			}
		})
	})

	t.Run("a new retraction under an uncertain freeze leaves it uncertain", func(t *testing.T) {
		// Debian:12 is live in the catalog, so a withdrawal under its freeze
		// is a retraction, left out and certain. The freeze was uncertain
		// already: DEBIAN-CVE-2026-57001 vanished from Debian:6.0, which the
		// upstream still served, with no withdrawal to say why.
		const live = "Debian:12"
		served := wdRecord("DEBIAN-CVE-2026-57009", "qa-served", false, key)
		seed, _ := wdNight(t, "", wdArchive(t,
			wdRecord("DEBIAN-CVE-2026-57000", "qa-q", false, live),
			wdRecord("DEBIAN-CVE-2026-57001", "qa-q", false, live, key),
			wdRecord("DEBIAN-CVE-2026-57002", "qa-q", false, live), served))
		day2, _ := wdNight(t, seed, wdArchive(t, served))
		prov2, b2 := wdMeta(t, day2)
		earlier := prov2.FrozenBasis[live]
		b2.Close()
		if !earlier.Uncertain {
			t.Fatalf("day 2 basis = %+v, want uncertain (a record left a served key unexplained)", earlier)
		}
		day3, _ := wdNight(t, day2, wdArchive(t, wdRecord("DEBIAN-CVE-2026-57000", "qa-q", true, live), served))
		prov3, b3 := wdMeta(t, day3)
		defer b3.Close()
		got := prov3.FrozenBasis[live]
		if has(t, b3, "DEBIAN-CVE-2026-57000") {
			t.Error("the retraction under a live release was kept")
		}
		if !got.Uncertain || !strings.Contains(got.Reason, "still uncertain from an earlier build: "+earlier.Reason) {
			t.Errorf("day 3 basis = %+v, want the new retraction stated and the earlier uncertainty kept", got)
		}
	})

	t.Run("a plain omission stays certain", func(t *testing.T) {
		seed, _ := wdNight(t, "", wdArchive(t, wdRecord("DEBIAN-CVE-2026-55000", "qa-q", false, key), other))
		db, _ := wdNight(t, seed, wdArchive(t, other))
		quiet(t, db, 3, func(day int, prov store.Provenance, b *store.Bolt, rc int) {
			got := prov.FrozenBasis[key]
			if got.Uncertain || len(got.Withdrawn) != 0 || rc != 1 {
				t.Errorf("day %d basis = %+v, scan %d; want certain, no withdrawals, 1", day, got, rc)
			}
		})
	})
}

// db status says why, not only that a basis is uncertain (QA 2026-12-04):
// the basis line for a kept withdrawal, and the retired line for a key whose
// every advisory was withdrawn -- which no status line showed before.
func TestStatus_ShowsTheFreezeBasisAndRetiredKeys(t *testing.T) {
	pinCarryClock(t)
	other := wdRecord("DEBIAN-CVE-2026-90000", "qa-other", false, "Debian:12")
	const key = "Debian:6.0"
	status := func(db string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := Status(db, &out, &errOut); code != 0 {
			t.Fatalf("Status = %d: %s", code, errOut.String())
		}
		return out.String()
	}

	seed, _ := wdNight(t, "", wdArchive(t, wdRecord("DEBIAN-CVE-2026-58000", "qa-q", false, key), other))
	frozen, _ := wdNight(t, seed, wdArchive(t, other))
	kept, _ := wdNight(t, frozen, wdArchive(t, wdRecord("DEBIAN-CVE-2026-58000", "qa-q", true, key), other))
	out := status(kept)
	if want := "\nbasis:      Debian:6.0 (osv) [uncertain] [withdrawn 1, kept 1]: the upstream stopped serving the key; 1 of the carried advisories were then withdrawn upstream on 2026-12-01, read as end-of-support cleanup and kept because the key was already frozen (since "; !strings.Contains(out, want) {
		t.Errorf("status lacks the basis line %q:\n%s", want, out)
	}

	retiredSeed, _ := wdNight(t, "", wdArchive(t, wdRecord("DEBIAN-CVE-2026-58100", "qa-q", false, key), other))
	retired, _ := wdNight(t, retiredSeed, wdArchive(t, wdRecord("DEBIAN-CVE-2026-58100", "qa-q", true, key), other))
	out = status(retired)
	if want := "\nretired:    Debian:6.0 (osv) [withdrawn 1, kept 0]: every advisory the seed held under it (1) was withdrawn upstream\n"; !strings.Contains(out, want) {
		t.Errorf("status lacks the retired line %q:\n%s", want, out)
	}
}
