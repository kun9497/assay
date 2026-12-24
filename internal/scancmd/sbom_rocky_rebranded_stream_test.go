package scancmd

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider/osv"
	"github.com/kun9497/assay/internal/store"
)

// From Rocky's archive to the report. RLSA-2023:3083 is titled
// "go-toolset:Rocky Linux8" where every package is labelled
// go-toolset:rhel8, and a scan of the golang Rocky 8.7 ships named neither
// the record nor a package it could not judge.
func TestRun_ARockyPackageIsJudgedByARebrandedTitle(t *testing.T) {
	const rec = `{"id":"RLSA-2023:3083","summary":"Moderate: go-toolset:Rocky Linux8 security and bug fix update",
	 "upstream":["CVE-2022-41724","CVE-2022-41725"],"affected":[
	 {"package":{"name":"golang","ecosystem":"Rocky Linux:8"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:1.19.6-1.module+el8.8.0+1263+19d1a562"}]}]}]}`
	var body bytes.Buffer
	zw := zip.NewWriter(&body)
	f, err := zw.Create("RLSA-2023:3083.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(rec)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body.Bytes()) }))
	defer srv.Close()

	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := osv.New([]string{"Rocky Linux"}, srv.URL).Fetch(context.Background(), func(a advisory.Advisory) error { return w.Put(a) }); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Rocky Linux:8"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		version, stream string
		findings        int
	}{
		{"1.18.10-1.module+el8.7.0+1176+40c90211", "go-toolset:rhel8:8070020230404162600:347cc21f", 1},
		// The fixed build, and another stream of the module: judged, clean.
		{"1.19.6-1.module+el8.8.0+1263+19d1a562", "go-toolset:rhel8:8080020230516191011:347cc21f", 0},
		{"1.18.10-1.module+el8.7.0+1176+40c90211", "go-toolset:other:8070020230404162600:347cc21f", 0},
	} {
		sbom := writeSBOM(t, "cyclonedx", trivyBOM("rocky", "8.7",
			"pkg:rpm/rocky/golang@"+tc.version+"?arch=x86_64&distro=rocky-8.7", "golang", tc.version,
			`{"name":"syft:metadata:modularityLabel","value":"`+tc.stream+`"}`))
		_, got, stderr := runSBOMJSON(t, db, sbom)
		if len(got.Findings) != tc.findings || len(got.Skipped) != 0 {
			t.Errorf("%s in %s: %d findings and %d skipped, want %d and 0\nstderr: %s",
				tc.version, tc.stream, len(got.Findings), len(got.Skipped), tc.findings, stderr)
		}
		if tc.findings == 1 && len(got.Findings) == 1 && got.Findings[0].Advisory.ID != "RLSA-2023:3083" {
			t.Errorf("finding is %s, want RLSA-2023:3083", got.Findings[0].Advisory.ID)
		}
	}
}
