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
		nil, nil, catalog(debian6, debian12), io.Discard, &errOut)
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
