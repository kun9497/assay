package osv

import (
	"encoding/json"
	"slices"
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
