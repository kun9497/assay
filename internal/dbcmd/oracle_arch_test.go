package dbcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/provider/oracle"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
)

// QA 2026-12-03 L4, from the vendor's own data to the verdict: Oracle's
// ELSA-2026-13284 (the fixture is that definition and what it references,
// cut from the live archive) fixes LibRaw under "Oracle Linux arch is
// x86_64" alone. Built arch-blind, the aarch64 build was reported too.
func TestOracleArchScope_EndToEnd(t *testing.T) {
	compressed, err := os.ReadFile(filepath.Join("..", "provider", "oracle", "testdata", "libraw-x86_64-only.xml.bz2"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(compressed) }))
	defer srv.Close()
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	var log bytes.Buffer
	if rc := Update(context.Background(), db, "", "", false,
		[]provider.Provider{oracle.New(oracle.Options{URL: srv.URL, Progress: &log})}, nil, nil, nil, &log, &log); rc != 0 {
		t.Fatalf("build exit %d\n%s", rc, log.String())
	}
	for _, tc := range []struct {
		arch, version string
		wantFindings  int
		wantCode      int
	}{
		{"x86_64", "0.19.5-3.el8", 1, 1},
		{"aarch64", "0.19.5-3.el8", 0, 0},
		{"x86_64", "0.19.5-6.el8_10", 0, 0},
		{"aarch64", "0.19.5-6.el8_10", 0, 0},
		// No architecture anywhere in the inventory: the system's cannot be
		// told, and the vendor's fix is applied rather than dropped.
		{"", "0.19.5-3.el8", 1, 1},
	} {
		t.Run(tc.arch+" "+tc.version, func(t *testing.T) {
			purl := "pkg:rpm/ol/LibRaw@" + tc.version + "?distro=ol-8"
			if tc.arch != "" {
				purl = "pkg:rpm/ol/LibRaw@" + tc.version + "?arch=" + tc.arch + "&distro=ol-8"
			}
			bom := filepath.Join(t.TempDir(), "bom.cdx.json")
			doc := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
				`{"type":"operating-system","name":"ol","version":"8","properties":[{"name":"syft:distro:id","value":"ol"},{"name":"syft:distro:versionID","value":"8"}]},`+
				`{"type":"library","name":"LibRaw","version":%q,"purl":%q}]}`, tc.version, purl)
			if err := os.WriteFile(bom, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			high := severity.High
			var out, errOut bytes.Buffer
			rc := scancmd.Run(context.Background(), db, "sbom:"+bom,
				scancmd.Options{Output: "json", FailOn: &high, IgnoreFile: scancmd.IgnoreNone}, &out, &errOut)
			var rep struct {
				Findings []struct {
					Advisory struct{ ID string } `json:"advisory"`
				} `json:"findings"`
				Summary struct{ Evaluated int } `json:"summary"`
			}
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("exit %d, %v\n%s", rc, err, errOut.String())
			}
			if len(rep.Findings) != tc.wantFindings || rc != tc.wantCode || rep.Summary.Evaluated != 1 {
				t.Errorf("%d findings %v, evaluated %d, exit %d; want %d findings, exit %d\n%s",
					len(rep.Findings), rep.Findings, rep.Summary.Evaluated, rc, tc.wantFindings, tc.wantCode, errOut.String())
			}
		})
	}
}
