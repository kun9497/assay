package osv

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/kun9497/assay/internal/dbcmd"
	"github.com/kun9497/assay/internal/provider"
)

// D190 revised 2026-12-28, through db build and db push with this provider.
// A fix the seed's supplement held and this build lacks is a loss only where
// secdb's own file does not account for it: moved to "0", which is secdb
// saying the package is not affected, or taken out of a package whose newest
// fix is still at or past it. A file that lost its newest entries does
// neither, and is still refused.
func TestPush_D190_AFixSecDBTookBackIsNotALostOne(t *testing.T) {
	const pkgs = 40
	// night is the feed in which the first n packages are as change leaves
	// them and the others state both of their fixes. 1.0-r0's CVE and
	// 1.1-r0's second one are in OSV's archive; 1.1-r0's first is the
	// supplement's.
	night := func(t *testing.T, n int, change func(name, cve, held string) map[string][]string) *Provider {
		records, aom := alpineFixture(400)
		community := map[string]map[string][]string{}
		for i := range pkgs {
			name, cve := fmt.Sprintf("pkg%02d", i), fmt.Sprintf("CVE-2026-1%03d", i)
			old, held := fmt.Sprintf("CVE-2025-1%03d", i), fmt.Sprintf("CVE-2025-2%03d", i)
			records[old+".json"] = strings.Replace(alpineRecord(old, name, "v3.21", "1.0-r0"), `"id":"`, `"modified":"2026-12-01T00:00:00Z","id":"`, 1)
			records[held+".json"] = strings.Replace(alpineRecord(held, name, "v3.21", "1.1-r0"), `"id":"`, `"modified":"2026-12-01T00:00:00Z","id":"`, 1)
			fixes := map[string][]string{"1.1-r0": {cve, held}}
			if i < n {
				fixes = change(name, cve, held)
			}
			fixes["1.0-r0"] = append(fixes["1.0-r0"], old)
			community[name] = fixes
		}
		srv, _ := alpineServer(t, records, map[string]string{
			"/v3.21/main.json":      secdbJSON(map[string]map[string][]string{"aom": aom}),
			"/v3.21/community.json": secdbJSON(community),
		})
		p := New([]string{"Alpine"}, srv.URL).WithAlpineSecDB(true)
		p.alpineSecDBURL = srv.URL
		return p
	}
	build := func(t *testing.T, seed string, p *Provider) (string, string) {
		dst := filepath.Join(t.TempDir(), "out.db")
		var logs bytes.Buffer
		if code := dbcmd.Update(context.Background(), dst, seed, "", false, []provider.Provider{p}, nil, nil, nil, io.Discard, &logs); code != 0 {
			t.Fatalf("Update = %d\n%s", code, logs.String())
		}
		return dst, logs.String()
	}
	seed, _ := build(t, "", night(t, 0, nil))
	for _, tc := range []struct {
		name   string
		n      int
		change func(name, cve, held string) map[string][]string
		refuse bool
		say    string
	}{
		{"moved to not affected", 3, func(_, cve, held string) map[string][]string {
			return map[string][]string{"0": {cve}, "1.1-r0": {held}}
		}, false, "3 as not affected"},
		// Nothing newer is left, so the statement alone accounts for it.
		{"moved to not affected, the version with it", 3, func(_, cve, _ string) map[string][]string {
			return map[string][]string{"0": {cve}}
		}, false, "3 as not affected"},
		{"withdrawn from a version that is still there", 3, func(_, _, held string) map[string][]string {
			return map[string][]string{"1.1-r0": {held}}
		}, false, "3 taken out"},
		{"withdrawn, and a newer fix stated", 3, func(_, _, held string) map[string][]string {
			return map[string][]string{"1.2-r0": {held}}
		}, false, "3 taken out"},
		{"the newest entry gone", 3, func(_, _, _ string) map[string][]string {
			return map[string][]string{}
		}, true, "3 of the 40"},
		{"not affected stated of another CVE", 3, func(_, _, _ string) map[string][]string {
			return map[string][]string{"0": {"CVE-2026-9999"}}
		}, true, "3 of the 40"},
		{"a newer version that names no CVE", 3, func(_, _, _ string) map[string][]string {
			return map[string][]string{"1.2-r0": {"XSA-1"}}
		}, true, "3 of the 40"},
		{"a newer version that does not read", 3, func(_, _, held string) map[string][]string {
			return map[string][]string{"1.2.-r0": {held}}
		}, true, "3 of the 40"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
			t.Cleanup(reg.Close)
			ref := strings.TrimPrefix(reg.URL, "http://") + "/assay-db:v9"
			var errOut bytes.Buffer
			if code := dbcmd.Push(context.Background(), seed, ref, false, io.Discard, &errOut); code != 0 {
				t.Fatalf("publishing the seed = %d\n%s", code, errOut.String())
			}
			dst, logs := build(t, seed, night(t, tc.n, tc.change))
			if !strings.Contains(logs, tc.say) {
				t.Errorf("the build does not say %q:\n%s", tc.say, logs)
			}
			errOut.Reset()
			code := dbcmd.Push(context.Background(), dst, ref, false, io.Discard, &errOut)
			if !tc.refuse && code != 0 {
				t.Errorf("Push = %d, want 0\n%s", code, errOut.String())
			}
			if tc.refuse && (code != 2 || !strings.Contains(errOut.String(), "Alpine:v3.21 3 of 40 (3 package(s)")) {
				t.Errorf("Push = %d, want 2 naming the three fixes\n%s", code, errOut.String())
			}
		})
	}
}
