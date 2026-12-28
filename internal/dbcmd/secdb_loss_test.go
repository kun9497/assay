package dbcmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/store"
)

// secdbProvider is an osv run that read Alpine's secdb files: every package
// still named, and each with some fix, whatever happened to the newest ones.
type secdbProvider struct {
	fakeProvider
	files, bearing map[string]int
}

func (p secdbProvider) Fetch(ctx context.Context, emit func(advisory.Advisory) error) (store.Provenance, error) {
	prov, err := p.fakeProvider.Fetch(ctx, emit)
	prov.SecDBFiles, prov.SecDBFixBearing = p.files, p.bearing
	return prov, err
}

// D190 revised 2026-12-28, item 6's other shape, through Update and Push. A
// secdb file can keep every package and leave each one an older fix, and
// lose the newest: neither per-file record moves. The rows the seed's
// supplement held are asked for one by one instead. A row OSV has taken over
// is held; so few rows as an allowance of 5% covers, and any number under one
// package, publish, because secdb withdraws a fix and trims one package's
// history on its own.
func TestPush_D190_RefusesACandidateThatLostTheSupplementsOwnFixes(t *testing.T) {
	const key = "Alpine:v3.25"
	files, bearing := map[string]int{"v3.25/main": 304, "v3.25/community": 523}, map[string]int{"v3.25/main": 298, "v3.25/community": 512}
	cve := func(i int) string { return fmt.Sprintf("CVE-2026-1%03d", i) }
	// rowsOf is the rows from (inclusive) to to, as the supplement's records
	// or as OSV's own; one record holds one package, the one pkg gives.
	rowsOf := func(pkg func(int) string, from, to int, osvs bool) []advisory.Advisory {
		var out []advisory.Advisory
		for i := from; i < to; i++ {
			a := adv("ALPINE-SECDB-"+cve(i), affects(key, pkg(i)))
			if osvs {
				a.ID = "ALPINE-" + cve(i)
			}
			a.Upstream = []string{cve(i)}
			out = append(out, a)
		}
		return out
	}
	each := func(i int) string { return fmt.Sprintf("pkg%d", i) }
	rows := func(from, to int, osvs bool) []advisory.Advisory { return rowsOf(each, from, to, osvs) }
	// few is v3.21's supplement of 2026-12-28 in shape: its first rows are
	// mbedtls's and two others', the packages an old copy of main.json
	// loses (13, 2 and 1 rows), and one package holds the rest.
	few := func(i int) string {
		switch {
		case i < 13:
			return "mbedtls"
		case i < 15:
			return "xen"
		case i < 16:
			return "varnish"
		}
		return "croc"
	}
	// 400 of OSV's own records, so the key's count falls by less than the
	// 20% advisoryRegression refuses.
	base := rows(1000, 1400, true)
	seedOf := func(t *testing.T, sup []advisory.Advisory) string {
		return carrySeed(t, map[string]store.Provenance{"osv": {Ecosystems: []string{key}, DataAsOf: seedFreezeTime,
			SecDBFiles: files, SecDBFixBearing: bearing}}, append(sup, base...)...)
	}
	for _, tc := range []struct {
		name string
		seed []advisory.Advisory
		now  []advisory.Advisory
		want string // "" publishes
	}{
		{"every row still there", rows(0, 40, false), rows(0, 40, false), ""},
		{"OSV carries all of them now", rows(0, 40, false), rows(0, 40, true), ""},
		{"half to OSV, a withdrawn few", rows(0, 40, false), append(rows(0, 20, true), rows(20, 38, false)...), ""},
		{"two of 40 gone", rows(0, 40, false), rows(2, 40, false), ""},
		{"three of 40 gone", rows(0, 40, false), rows(3, 40, false), key + " 3 of 40 (3 package(s), ALPINE-SECDB-CVE-2026-1000 pkg0 first)"},
		{"half gone, the rest OSV's", rows(0, 40, false), rows(20, 40, true), key + " 20 of 40"},
		{"an old copy's loss over three packages", rowsOf(few, 0, 41, false), rowsOf(few, 16, 41, false), key + " 16 of 41 (3 package(s)"},
		{"a small release losing two packages' rows", rows(0, 3, false), rows(2, 3, false), key + " 2 of 3 (2 package(s)"},
		{"one package's history trimmed", rowsOf(few, 0, 41, false), rowsOf(few, 13, 41, false), ""},
		{"a small release losing its one row", rows(0, 1, false), nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := seedOf(t, tc.seed)
			ref := liveRegistry(t)
			if code, errOut := pushTo(t, seed, ref, false); code != 0 {
				t.Fatalf("publishing the baseline = %d\n%s", code, errOut)
			}
			p := secdbProvider{fakeProvider{name: "osv", covers: []string{key}, advs: append(tc.now, base...)}, files, bearing}
			dst, code, logs := build(t, seed, p)
			if code != 0 {
				t.Fatalf("Update = %d\n%s", code, logs)
			}
			if tc.want != "" && !strings.Contains(logs, "fixes secdb gave the seed are in no record of this build") {
				t.Errorf("the build does not say what was lost:\n%s", logs)
			}
			code, errOut := pushTo(t, dst, ref, false)
			if tc.want == "" {
				if code != 0 {
					t.Errorf("Push = %d, want 0\n%s", code, errOut)
				}
				return
			}
			if code != 2 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "--force") {
				t.Errorf("Push = %d, want 2 naming %q\n%s", code, tc.want, errOut)
			}
			if code, errOut := pushTo(t, dst, ref, true); code != 0 {
				t.Errorf("Push --force = %d, want 0\n%s", code, errOut)
			}
			// What one build lost is not the next one's: forced through, a
			// build seeded from it, and a ratings-only one, both publish.
			if code, errOut := pushTo(t, mustBuild(t, dst, p), ref, false); code != 0 {
				t.Errorf("the next night's Push = %d, want 0\n%s", code, errOut)
			}
			ro, code, logs := buildRatingsOnly(t, dst)
			if code != 0 {
				t.Fatalf("ratings-only build = %d\n%s", code, logs)
			}
			if _, m := openOut(t, ro); m.Providers["osv"].SecDBRowsLost != nil || !maps.Equal(m.Providers["osv"].SecDBFiles, files) {
				t.Errorf("a ratings-only build kept its seed's loss: %+v", m.Providers["osv"])
			}
		})
	}
}

// A build that did not read secdb at all is the file guard's to refuse, and
// says so once.
func TestPush_D190_SecDBTurnedOffIsReportedAsFilesAlone(t *testing.T) {
	const key = "Alpine:v3.25"
	var sup, base []advisory.Advisory
	for i := 0; i < 40; i++ {
		a := adv(fmt.Sprintf("ALPINE-SECDB-CVE-2026-1%03d", i), affects(key, fmt.Sprintf("pkg%d", i)))
		sup = append(sup, a)
	}
	for i := 0; i < 400; i++ {
		base = append(base, adv(fmt.Sprintf("ALPINE-CVE-2025-1%03d", i), affects(key, "curl")))
	}
	files := map[string]int{"v3.25/main": 304}
	seed := carrySeed(t, map[string]store.Provenance{"osv": {Ecosystems: []string{key}, DataAsOf: seedFreezeTime, SecDBFiles: files}}, append(sup, base...)...)
	ref := liveRegistry(t)
	if code, errOut := pushTo(t, seed, ref, false); code != 0 {
		t.Fatalf("baseline = %d\n%s", code, errOut)
	}
	code, errOut := pushTo(t, mustBuild(t, seed, fakeProvider{name: "osv", covers: []string{key}, advs: base}), ref, false)
	if code != 2 || !strings.Contains(errOut, "v3.25/main 304 -> not read") || strings.Contains(errOut, "40 of 40") {
		t.Errorf("Push = %d, want 2 from the file guard alone\n%s", code, errOut)
	}
}

func buildRatingsOnly(t *testing.T, seed string) (string, int, string) {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "ratings.db")
	var errOut bytes.Buffer
	nvd := fakeAnnotator{name: "NVD", ratings: []advisory.Rating{{CVE: "CVE-2026-0004", Source: "NVD"}}}
	code := Update(context.Background(), dst, seed, "", true, nil, []provider.Annotator{nvd}, nil, nil, io.Discard, &errOut)
	return dst, code, errOut.String()
}
