package dbcmd

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/provider/osv"
	"github.com/kun9497/assay/internal/store"
)

// archRecord is one record of Chainguard's feed: a package, an architecture
// ("" for none), a vulnerability and a fix ("" for none).
type archRecord struct {
	id, key, name, arch, cve, fixed string
	withdrawn                       bool
}

func chainguardFeed(t *testing.T, recs ...archRecord) *osv.Provider {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, r := range recs {
		w, err := zw.Create(r.id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		purl, withdrawn, fixed := "pkg:apk/x/"+r.name, "", ""
		if r.arch != "" {
			purl += "?arch=" + r.arch
		}
		if r.withdrawn {
			withdrawn = `"withdrawn":"2031-02-01T00:00:00Z",`
		}
		if r.fixed != "" {
			fixed = fmt.Sprintf(`,{"fixed":%q}`, r.fixed)
		}
		fmt.Fprintf(w, `{"id":%q,"modified":"2031-01-01T00:00:00Z",%s"upstream":[%q],"affected":[{"package":{"name":%q,"ecosystem":%q,"purl":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}%s]}]}]}`,
			r.id, withdrawn, r.cve, r.name, r.key, purl, fixed)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(b.Bytes()) }))
	t.Cleanup(srv.Close)
	return osv.New([]string{"Chainguard"}, srv.URL).WithProgress(t.Output())
}

func apkFindings(t *testing.T, db *store.Bolt, key, name, arch string) []string {
	t.Helper()
	res, err := matcher.New(db).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: name, Version: "1.0.0-r0", Type: "apk", Ecosystem: key, Arch: arch}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("%s: skipped %+v", name, res.Skipped)
	}
	var ids []string
	for _, f := range res.Findings {
		ids = append(ids, f.Advisory.ID)
	}
	slices.Sort(ids)
	return ids
}

// D184 revised 2026-12-28, from the feed to the verdict: the vendor's withdrawn
// record for one architecture is told from no record at all, without the
// withdrawn record coming back (D16), and neither lets a range with no end
// cross over.
func TestUpdate_AWithdrawnArchitectureIsNotReadFromTheOther(t *testing.T) {
	for _, key := range []string{"Wolfi", "Chainguard"} {
		seed := mustBuild(t, "", chainguardFeed(t,
			archRecord{"CGA-gone-x86", key, "gone", "x86_64", "CVE-2031-8001", "2.0.0-r0", false},
			archRecord{"CGA-gone-arm", key, "gone", "aarch64", "CVE-2031-8001", "1.5.0-r0", true},
			archRecord{"CGA-never-x86", key, "never", "x86_64", "CVE-2031-8002", "2.0.0-r0", false},
			// Withdrawn and written again: the new record is the statement.
			archRecord{"CGA-again-x86", key, "again", "x86_64", "CVE-2031-8003", "2.0.0-r0", false},
			archRecord{"CGA-again-old", key, "again", "aarch64", "CVE-2031-8003", "1.5.0-r0", true},
			archRecord{"CGA-again-arm", key, "again", "aarch64", "CVE-2031-8003", "1.8.0-r0", false},
			archRecord{"CGA-open-x86", key, "open", "x86_64", "CVE-2031-8004", "", false},
			archRecord{"CGA-shut-x86", key, "shut", "x86_64", "CVE-2031-8005", "", false},
			archRecord{"CGA-shut-arm", key, "shut", "aarch64", "CVE-2031-8005", "", true},
			// A withdrawal for another vulnerability of the package.
			archRecord{"CGA-other-x86", key, "other", "x86_64", "CVE-2031-8006", "2.0.0-r0", false},
			archRecord{"CGA-other-arm", key, "other", "aarch64", "CVE-2031-8007", "2.0.0-r0", true},
			// A withdrawn record for no architecture says nothing of one.
			archRecord{"CGA-none-x86", key, "none", "x86_64", "CVE-2031-8008", "2.0.0-r0", false},
			archRecord{"CGA-none-all", key, "none", "", "CVE-2031-8008", "2.0.0-r0", true},
		))
		check := func(label, path string) {
			db, m := openOut(t, path)
			for _, tc := range []struct {
				name, arch string
				want       []string
			}{
				{"gone", "x86_64", []string{"CGA-gone-x86"}},
				{"gone", "aarch64", nil},
				{"never", "x86_64", []string{"CGA-never-x86"}},
				{"never", "aarch64", []string{"CGA-never-x86"}},
				{"again", "aarch64", []string{"CGA-again-arm"}},
				{"open", "x86_64", []string{"CGA-open-x86"}},
				{"open", "aarch64", nil},
				{"shut", "x86_64", []string{"CGA-shut-x86"}},
				{"shut", "aarch64", nil},
				{"other", "aarch64", []string{"CGA-other-x86"}},
				{"none", "aarch64", []string{"CGA-none-x86"}},
			} {
				if got := apkFindings(t, db, key, tc.name, tc.arch); !slices.Equal(got, tc.want) {
					t.Errorf("%s, %s: %s on %s: %v, want %v", label, key, tc.name, tc.arch, got, tc.want)
				}
			}
			for _, id := range []string{"CGA-gone-arm", "CGA-again-old", "CGA-shut-arm", "CGA-other-arm", "CGA-none-all"} {
				if _, ok, err := db.Advisory(id); err != nil || ok {
					t.Errorf("%s: withdrawn %s is stored (%v, %v)", label, id, ok, err)
				}
			}
			var kept []string
			for _, w := range m.Providers["osv"].WithdrawnArches {
				kept = append(kept, fmt.Sprint(w))
			}
			want := []string{fmt.Sprintf("{%s gone aarch64 [CVE-2031-8001]}", key), fmt.Sprintf("{%s shut aarch64 [CVE-2031-8005]}", key)}
			if !slices.Equal(kept, want) {
				t.Errorf("%s: kept %v, want %v", label, kept, want)
			}
		}
		check("built", seed)

		// The key's records frozen from the seed bring the evidence along.
		other := map[string]string{"Wolfi": "Chainguard", "Chainguard": "Wolfi"}[key]
		check("carried", mustBuild(t, seed, chainguardFeed(t, archRecord{"CGA-z", other, "z", "x86_64", "CVE-2031-8010", "2.0.0-r0", false})))
	}
}
