package osv

import (
	"reflect"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// D182: a Go entry keeps the ranges it states in versions that are not the
// module's, as written, beside its module ranges. GO-2026-5528 as
// vuln.go.dev serves it, trimmed to the fields read here.
func TestConvert_GoEntriesKeepTheirProductRanges(t *testing.T) {
	const rec = `{"id":"GO-2026-5528","modified":"2026-12-04T21:11:25Z","aliases":["CVE-2026-21728","GHSA-p4r4-xvrq-gvmc"],
"affected":[{"package":{"name":"github.com/grafana/tempo","ecosystem":"Go"},
 "ranges":[{"type":"SEMVER","events":[{"introduced":"1.3.0"},{"fixed":"1.5.1-0.20260220174128-650eb1985a07"}]}],
 "ecosystem_specific":{"custom_ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.8.4"},{"introduced":"2.9.0"},{"fixed":"2.9.2"}]}],
  "imports":[{"path":"github.com/grafana/tempo/modules/frontend"}]}}]}`
	got, ok, err := convert([]byte(rec), "Go", &stats{}, nil)
	if err != nil || !ok || len(got.Affected) != 1 {
		t.Fatalf("convert: ok=%v err=%v affected=%d", ok, err, len(got.Affected))
	}
	aff := got.Affected[0]
	want := []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{
		{Introduced: "0"}, {Fixed: "2.8.4"}, {Introduced: "2.9.0"}, {Fixed: "2.9.2"}}}}
	if !reflect.DeepEqual(aff.GoProductRanges, want) {
		t.Errorf("GoProductRanges = %+v\n  want %+v", aff.GoProductRanges, want)
	}
	// The module range is untouched: the product windows are not ranges an
	// installed version is compared with.
	if len(aff.Ranges) != 1 || aff.Ranges[0].Events[1].Fixed != "1.5.1-0.20260220174128-650eb1985a07" {
		t.Errorf("Ranges = %+v, want the module range alone", aff.Ranges)
	}
	// Another ecosystem's block of the same shape is not kept, and neither
	// is one that does not parse.
	for _, tc := range []struct{ eco, block string }{
		{"npm", `{"custom_ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.8.4"}]}]}`},
		{"Go", `{"custom_ranges":"2.8.4"}`},
		{"Go", `{"custom_ranges":[{"type":"ECOSYSTEM","events":[{}]}]}`},
	} {
		r := `{"id":"X-1","modified":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"m","ecosystem":"` + tc.eco + `"},
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}],"ecosystem_specific":` + tc.block + `}]}`
		got, ok, err := convert([]byte(r), tc.eco, &stats{}, nil)
		if err != nil || !ok || len(got.Affected) != 1 || got.Affected[0].GoProductRanges != nil {
			t.Errorf("%s %s: ok=%v err=%v %+v", tc.eco, tc.block, ok, err, got.Affected)
		}
	}
}
