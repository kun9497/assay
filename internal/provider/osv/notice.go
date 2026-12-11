package osv

import (
	"encoding/json"
	"slices"
	"strings"
)

// noticeCVEs reads the CVEs a USN states for one release from the entry's
// database_specific.cves_map, and reports whether the entry stated such a
// list (D172 revised; advisory.Affected.NoticeCVEs says what it is for).
// Only USN records on a mainline Ubuntu key: no other notice was measured to
// carry the map, and an entry without one is read as it always was.
//
// With the tracker loaded, a CVE the record's upstream names and the map
// leaves out is kept all the same when Canonical's tracker still calls the
// source affected in that release (the five words ubuntuFixState reads).
// CVE-2024-26720 on focal's linux is the case: USN-6767-1 fixed it, the fix
// was reverted, and Canonical took the CVE out of the notice's map while
// the tracker says "ignored (end of standard support, was needed)". Without
// this the one place that CVE appears for the package would fold away.
func noticeCVEs(id, ecosystem, source string, raw json.RawMessage, upstream []string, tracker *ubuntuTracker) ([]string, bool) {
	if !strings.HasPrefix(id, "USN-") || len(raw) == 0 {
		return nil, false
	}
	release, ok := ubuntuReleaseFromEcosystem(ecosystem)
	if !ok {
		return nil, false
	}
	var ds struct {
		Map *struct {
			CVEs []struct {
				ID string `json:"id"`
			} `json:"cves"`
		} `json:"cves_map"`
	}
	if json.Unmarshal(raw, &ds) != nil || ds.Map == nil {
		return nil, false
	}
	var out []string
	for _, c := range ds.Map.CVEs {
		if cve := noticeCVE(c.ID); cve != "" && !slices.Contains(out, cve) {
			out = append(out, cve)
		}
	}
	for _, u := range upstream {
		cve := noticeCVE(u)
		if cve == "" || slices.Contains(out, cve) {
			continue
		}
		if entry, found := tracker.lookup(cve, source, release); found {
			if _, affected := ubuntuFixState(entry.state); affected {
				out = append(out, cve)
			}
		}
	}
	slices.Sort(out)
	return out, true
}

// noticeCVE spells an identifier as the CVE it names ("UBUNTU-CVE-x" is
// "CVE-x"), or "" for one that names none.
func noticeCVE(id string) string {
	u := strings.TrimPrefix(strings.ToUpper(id), "UBUNTU-")
	if strings.HasPrefix(u, "CVE-") {
		return u
	}
	return ""
}
