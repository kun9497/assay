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

// From the two archives to the report. OSV.dev writes bind's epoch 32 as 2 in
// Rocky's records, so the bind every Rocky host runs was above every fix and
// the scan was clean with nothing counted. AlmaLinux's twin has the epoch.
func TestRun_ARockyFixThatLostADigitOfItsEpoch(t *testing.T) {
	archives := map[string]string{
		"/Rocky Linux/all.zip": `{"id":"RLSA-2022:8068","summary":"Moderate: bind security update","upstream":["CVE-2021-25220"],"affected":[
		 {"package":{"name":"bind","ecosystem":"Rocky Linux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:9.16.23-5.el9_1"}]}]}]}`,
		"/AlmaLinux/all.zip": `{"id":"ALSA-2022:8068","summary":"Moderate: bind security update","related":["CVE-2021-25220"],"affected":[
		 {"package":{"name":"bind","ecosystem":"AlmaLinux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"32:9.16.23-5.el9_1"}]}]}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zw := zip.NewWriter(w)
		f, err := zw.Create("record.json")
		if err == nil {
			_, err = bytes.NewBufferString(archives[r.URL.Path]).WriteTo(f)
		}
		if err == nil {
			err = zw.Close()
		}
		if err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()

	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	// The order the build lists them in: Rocky first.
	prov, err := osv.New([]string{"Rocky Linux", "AlmaLinux"}, srv.URL).Fetch(context.Background(),
		func(a advisory.Advisory) error { return w.Put(a) })
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": prov}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	for version, findings := range map[string]int{
		"9.16.23-1.el9":   1,
		"9.16.23-5.el9_1": 0,
	} {
		sbom := writeSBOM(t, "cyclonedx", trivyBOM("rocky", "9.6",
			"pkg:rpm/rocky/bind@"+version+"?arch=x86_64&distro=rocky-9.6&epoch=32", "bind", "32:"+version, ""))
		_, got, stderr := runSBOMJSON(t, db, sbom)
		if len(got.Findings) != findings || len(got.Skipped) != 0 {
			t.Fatalf("bind 32:%s: %d findings and %d skipped, want %d and 0\nstderr: %s",
				version, len(got.Findings), len(got.Skipped), findings, stderr)
		}
		if findings == 1 && got.Findings[0].Advisory.ID != "RLSA-2022:8068" {
			t.Errorf("finding is %s, want RLSA-2022:8068", got.Findings[0].Advisory.ID)
		}
	}
}
