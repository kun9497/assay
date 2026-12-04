package osv

import (
	"slices"
	"testing"
)

// QA 2026-12-04 C8: a Go entry keeps the import paths it is written against,
// so the matcher can say which package a fix on another release line covers.
// GO-2025-3442 as vuln.go.dev serves it, trimmed to the fields read here.
func TestConvert_GoEntriesKeepTheirImportPaths(t *testing.T) {
	const rec = `{"id":"GO-2025-3442","modified":"2025-11-18T15:33:53Z","aliases":["CVE-2025-24371"],
"affected":[
 {"package":{"name":"github.com/cometbft/cometbft","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.38.17"}]}],
  "ecosystem_specific":{"imports":[{"path":"github.com/cometbft/cometbft/blocksync","symbols":["BlockPool.SetPeerRange","Reactor.Receive"]}]}},
 {"package":{"name":"github.com/cometbft/cometbft","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}],
  "ecosystem_specific":{"imports":[{"path":"github.com/cometbft/cometbft/internal/blocksync"},{"path":"github.com/cometbft/cometbft/internal/blocksync"}]}}]}`
	got, ok, err := convert([]byte(rec), "Go", &stats{}, nil)
	if err != nil || !ok || len(got.Affected) != 2 {
		t.Fatalf("convert: ok=%v err=%v affected=%d", ok, err, len(got.Affected))
	}
	if !slices.Equal(got.Affected[0].Imports, []string{"github.com/cometbft/cometbft/blocksync"}) ||
		!slices.Equal(got.Affected[1].Imports, []string{"github.com/cometbft/cometbft/internal/blocksync"}) {
		t.Errorf("imports = %q / %q", got.Affected[0].Imports, got.Affected[1].Imports)
	}
}

// Another database's ecosystem_specific, or a Go block of another shape,
// costs the paths and nothing else: the record still converts whole.
func TestConvert_EcosystemSpecificOfAnotherShapeIsIgnored(t *testing.T) {
	for _, tc := range []struct{ eco, block string }{
		{"Go", `{"imports":"github.com/x/y"}`},
		{"Go", `[1,2]`},
		{"npm", `{"imports":[{"path":"left-pad"}]}`},
	} {
		rec := `{"id":"X-1","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"m","ecosystem":"` + tc.eco + `"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}],"ecosystem_specific":` + tc.block + `}]}`
		got, ok, err := convert([]byte(rec), tc.eco, &stats{}, nil)
		if err != nil || !ok || len(got.Affected) != 1 || len(got.Affected[0].Ranges) != 1 {
			t.Errorf("%s %s: ok=%v err=%v %+v", tc.eco, tc.block, ok, err, got.Affected)
			continue
		}
		if got.Affected[0].Imports != nil {
			t.Errorf("%s %s: imports %q, want none", tc.eco, tc.block, got.Affected[0].Imports)
		}
	}
}
