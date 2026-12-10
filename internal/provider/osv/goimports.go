package osv

import (
	"encoding/json"
	"slices"

	"github.com/kun9497/assay/internal/advisory"
)

// goImports reads a Go entry's import paths from its ecosystem_specific
// block (QA 2026-12-04 C8; advisory.Affected.Imports says what they are for).
// Any other ecosystem, a block of another shape, or none at all yields nil:
// the paths only ever explain an advice the matcher cannot give, so a record
// whose block does not parse loses that explanation and nothing else.
func goImports(ecosystem string, raw json.RawMessage) []string {
	if ecosystem != "Go" || len(raw) == 0 {
		return nil
	}
	var es struct {
		Imports []struct {
			Path string `json:"path"`
		} `json:"imports"`
	}
	if json.Unmarshal(raw, &es) != nil {
		return nil
	}
	var out []string
	for _, im := range es.Imports {
		if im.Path != "" && !slices.Contains(out, im.Path) {
			out = append(out, im.Path)
		}
	}
	return out
}

// goPlatforms reads the platform conditions of a Go entry's imports (D181;
// advisory.Affected.GoPlatforms says what they are for): one element per
// import, and nil unless every import states a goos or a goarch. An entry
// with an unconditioned import applies everywhere through that import, so
// nothing is kept for it. A block that does not parse yields nil, which is
// "applies everywhere": the record is then judged as it was before the field
// existed, never excluded on a condition that could not be read.
func goPlatforms(ecosystem string, raw json.RawMessage) []advisory.GoPlatform {
	if ecosystem != "Go" || len(raw) == 0 {
		return nil
	}
	var es struct {
		Imports []struct {
			GOOS   []string `json:"goos"`
			GOARCH []string `json:"goarch"`
		} `json:"imports"`
	}
	if json.Unmarshal(raw, &es) != nil || len(es.Imports) == 0 {
		return nil
	}
	out := make([]advisory.GoPlatform, 0, len(es.Imports))
	for _, im := range es.Imports {
		if len(im.GOOS) == 0 && len(im.GOARCH) == 0 {
			return nil
		}
		p := advisory.GoPlatform{GOOS: im.GOOS, GOARCH: im.GOARCH}
		if !slices.ContainsFunc(out, func(o advisory.GoPlatform) bool {
			return slices.Equal(o.GOOS, p.GOOS) && slices.Equal(o.GOARCH, p.GOARCH)
		}) {
			out = append(out, p)
		}
	}
	return out
}

// goProductRanges reads the ranges a Go entry states in versions that are
// not the module's (D182; advisory.Affected.GoProductRanges says what they
// are for): the Go database's custom_ranges, kept as written. A block that
// does not parse yields nil, and the record is then judged as it was before
// the field existed.
func goProductRanges(ecosystem string, raw json.RawMessage) []advisory.Range {
	if ecosystem != "Go" || len(raw) == 0 {
		return nil
	}
	var es struct {
		CustomRanges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"custom_ranges"`
	}
	if json.Unmarshal(raw, &es) != nil {
		return nil
	}
	var out []advisory.Range
	for _, cr := range es.CustomRanges {
		r := advisory.Range{Type: advisory.RangeType(cr.Type)}
		for _, e := range cr.Events {
			if e.Introduced == "" && e.Fixed == "" && e.LastAffected == "" {
				continue
			}
			r.Events = append(r.Events, advisory.Event{Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected})
		}
		if len(r.Events) > 0 {
			out = append(out, r)
		}
	}
	return out
}
