package matcher

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/version"
)

// goEcosystem is the OSV ecosystem name of Go modules.
const goEcosystem = "Go"

// goReleaseLineAdvice keeps the advised fix of a Go finding on the installed
// version's own release line (QA 2026-12-04 C8).
//
// The Go database splits one module into several entries, one per import
// path or per release line, and writes each open from version 0. CometBFT's
// GO-2025-3442 lists [0, 0.38.17) for .../blocksync and [0, 1.0.1) for
// .../internal/blocksync; CosmWasm's GO-2025-3448 lists one import path of
// wasmvm/v2 three times, fixed in 2.0.6, 2.1.5 and 2.2.2. coalesceAffected
// judges such entries as one union (QA 2026-12-03 C8, so their order cannot
// change the verdict), and the union is cleared only at the last line's fix:
// 0.38.16 was advised 1.0.1, and 0.38.17 -- the fix the vendor names for
// that line -- was still found and advised 1.0.1.
//
// The union stays the verdict: the scan does not know which packages of a
// module a build imports, and the ranges say every version below 1.0.1 is
// affected, so dropping the finding would be a silent miss. What changes is
// the advice. When an entry holding v is fixed on another release line
// while some entry names a fix on v's own line, that other fix is not advice
// for this install:
//
//   - v is below its own line's fix: that fix is advised, and the reason
//     names the entries it does not clear;
//   - v is at or above it: no version is advised (Evidence.Fixed is empty)
//     and the reason says the module version cannot settle it.
//
// It returns the evidence unchanged in every other shape -- one entry, an
// entry holding v with no fix at all, no fix on v's line anywhere, or a
// version it cannot read as major.minor.
func goReleaseLineAdvice(c version.Comparer, v, name string, entries []advisory.Affected, ev version.Evidence) version.Evidence {
	if len(entries) < 2 || ev.Fixed == "" {
		return ev
	}
	line, ok := goReleaseLine(v)
	if !ok {
		return ev
	}
	type held struct {
		aff advisory.Affected
		ev  version.Evidence
	}
	var near, far []held
	// ownFix is the highest fix on v's line that v has already reached, in
	// an entry that does not hold v; own collects the entries naming a fix
	// on v's line, held or not, for the import-path comparison.
	var ownFix string
	var own []advisory.Affected
	for _, e := range entries {
		hit, eev, _, err := version.AffectsVersion(c, v, e)
		if err != nil {
			return ev
		}
		if !hit {
			for _, r := range e.Ranges {
				for _, x := range r.Events {
					if x.Fixed == "" || !onLine(x.Fixed, line) {
						continue
					}
					if n, err := c.Compare(x.Fixed, v); err != nil || n > 0 {
						continue
					}
					if !slices.ContainsFunc(own, func(o advisory.Affected) bool { return sameEntry(o, e) }) {
						own = append(own, e)
					}
					if ownFix == "" {
						ownFix = x.Fixed
					} else if n, err := c.Compare(x.Fixed, ownFix); err == nil && n > 0 {
						ownFix = x.Fixed
					}
				}
			}
			continue
		}
		if eev.Fixed == "" {
			// An entry open on v: no version clears it, and the union's own
			// rules already decide what that means (settleFix).
			return ev
		}
		if onLine(eev.Fixed, line) {
			near = append(near, held{e, eev})
			own = append(own, e)
		} else {
			far = append(far, held{e, eev})
		}
	}
	if len(far) == 0 || (len(near) == 0 && ownFix == "") {
		return ev
	}

	var farFixes []string
	var farAffs []advisory.Affected
	for _, h := range far {
		if !slices.Contains(farFixes, h.ev.Fixed) {
			farFixes = append(farFixes, h.ev.Fixed)
		}
		farAffs = append(farAffs, h.aff)
	}
	other := fmt.Sprintf("the record also lists %s %s affected below %s, a fix on another release line",
		name, entryPaths(farAffs, own), strings.Join(farFixes, " and "))
	why := splitWhy(farAffs, own)

	if len(near) > 0 {
		best := near[0]
		for _, h := range near[1:] {
			if n, err := c.Compare(h.ev.Fixed, best.ev.Fixed); err == nil && n > 0 {
				best = h
			}
		}
		out := best.ev
		out.Reason = fmt.Sprintf("%s; %s; %s, so the fix named is the one on %s's own release line (%s)",
			out.Reason, other, why, v, line)
		return out
	}
	out := ev
	out.Fixed = ""
	out.Reason = fmt.Sprintf("%s is at or above %s, the fix the record names on its own release line (%s), but %s; %s, "+
		"so no version is advised: the module version alone cannot show whether this install is still affected",
		v, ownFix, line, other, why)
	return out
}

// splitWhy says why the entries cannot be told apart by version, from what
// the database recorded of their import paths.
func splitWhy(far, own []advisory.Affected) string {
	farP, ownP := importsOf(far), importsOf(own)
	switch {
	case farP == nil || ownP == nil:
		return "the Go database splits a module into entries by import path or by release line, " +
			"each open from version 0, and this database does not record which import paths each entry names"
	case slices.Equal(farP, ownP):
		return "the Go database lists the same import path in one entry per release line, each open from " +
			"version 0, so the ranges cannot say whether this line's fix also clears the others"
	default:
		return "whether this build imports that path (govulncheck can tell) is not something the module version shows"
	}
}

// entryPaths names the far entries by import path when the database recorded
// them and they differ from the own line's, else as entries.
func entryPaths(far, own []advisory.Affected) string {
	farP, ownP := importsOf(far), importsOf(own)
	if farP == nil || ownP == nil || slices.Equal(farP, ownP) {
		if len(far) == 1 {
			return "in another entry"
		}
		return fmt.Sprintf("in %d other entries", len(far))
	}
	return "for import path " + strings.Join(farP, ", ")
}

// importsOf is the sorted union of the entries' import paths, or nil when any
// entry records none: an entry without paths could name any of them.
func importsOf(affs []advisory.Affected) []string {
	var out []string
	for _, a := range affs {
		if len(a.Imports) == 0 {
			return nil
		}
		for _, p := range a.Imports {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out)
	return out
}

func sameEntry(a, b advisory.Affected) bool {
	return a.Name == b.Name && slices.Equal(a.Imports, b.Imports) && fmt.Sprint(a.Ranges) == fmt.Sprint(b.Ranges)
}

// goReleaseLine is a Go module version's major.minor ("0.38" for 0.38.17,
// "1.0" for v1.0.1-rc.1): the line a maintained branch ships patch releases
// on. A version that does not start with two numbers has no line, and the
// caller leaves its advice alone.
func goReleaseLine(v string) (string, bool) {
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return "", false
	}
	for _, p := range parts[:2] {
		if _, err := strconv.ParseUint(p, 10, 64); err != nil {
			return "", false
		}
	}
	return parts[0] + "." + parts[1], true
}

func onLine(v, line string) bool {
	l, ok := goReleaseLine(v)
	return ok && l == line
}

// goEntriesFor is the record's own entries for one Go package, before
// coalesceAffected merges them.
func goEntriesFor(a advisory.Advisory, ecosystem, name string, norm func(string, string) string) []advisory.Affected {
	var out []advisory.Affected
	for _, e := range a.Affected {
		if e.Ecosystem == ecosystem && norm(e.Ecosystem, e.Name) == name {
			out = append(out, e)
		}
	}
	return out
}
