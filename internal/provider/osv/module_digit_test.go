package osv

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// "Moderate: 389-ds:1.4 security update" was read as naming the module
// stream "ds:1.4". Stored on the entry, it is another stream than the
// installed package's "389-ds:1.4", and the matcher passes over another
// stream's entry in silence: on AlmaLinux 8 and Rocky Linux 8 the package
// was counted clean. Driven from the archive to the verdict, because the
// silence is the defect.
func TestFetch_AModuleNameThatBeginsWithADigit(t *testing.T) {
	const bound = "1.4.3.28-7.module_el8.6.0+3000+aaaaaaaa"
	for _, tc := range []struct {
		db, title, stream string
		// What a 389-ds-base below the fix gets, by its installed stream.
		installed         string
		findings, skipped int
	}{
		{"AlmaLinux", "Moderate: 389-ds:1.4 security update", "389-ds:1.4", "389-ds:1.4", 1, 0},
		{"Rocky Linux", "Critical: 389-ds:1.4 security, bug fix, and enhancement update", "389-ds:1.4", "389-ds:1.4", 1, 0},
		// The rest of the rule. Another stream of the module is still
		// another stream; no token or two is no stream, and that is loud.
		{"AlmaLinux", "Moderate: 389-ds:1.4 security update", "389-ds:1.4", "389-ds:1.3", 0, 0},
		{"AlmaLinux", "Important: 389-ds security update", "", "389-ds:1.4", 0, 1},
		{"AlmaLinux", "Moderate: 389-ds:1.4 and idm:DL1 security update", "", "389-ds:1.4", 0, 1},
		{"AlmaLinux", "Moderate: idm:DL1 security update", "idm:DL1", "idm:DL1", 1, 0},
	} {
		t.Run(tc.db+" "+tc.title+" on "+tc.installed, func(t *testing.T) {
			eco := tc.db + ":8"
			body := zipWith(t, map[string]string{"R.json": fmt.Sprintf(
				`{"id":"XLSA-2022:0001","summary":%q,"related":["CVE-2022-0918"],"affected":[{"package":{"name":"389-ds-base","ecosystem":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
				tc.title, eco, bound)})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/"+tc.db+"/all.zip" {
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
			var stored string
			if _, err := New([]string{tc.db}, srv.URL).Fetch(context.Background(), func(a advisory.Advisory) error {
				stored = a.Affected[0].ModuleStream
				return w.Put(a)
			}); err != nil {
				t.Fatal(err)
			}
			if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			res, err := matcher.New(db).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{
				Name: "389-ds-base", Version: "1.4.3.28-6.module_el8.6.0+2900+bbbbbbbb", Type: "rpm", Ecosystem: eco, ModuleStream: tc.installed}}})
			if err != nil {
				t.Fatal(err)
			}
			if stored != tc.stream || len(res.Findings) != tc.findings || len(res.Skipped) != tc.skipped {
				t.Errorf("stream %q with %d findings and %d skipped, want %q with %d and %d",
					stored, len(res.Findings), len(res.Skipped), tc.stream, tc.findings, tc.skipped)
			}
		})
	}
}
