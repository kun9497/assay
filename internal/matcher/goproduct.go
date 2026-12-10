package matcher

import (
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// Product versions in a Go range (D182). Some Go modules are versioned
// apart from the product they build: Grafana Tempo ships as 2.10 while its
// module is v1.5. A GHSA record for such a module states its range in the
// product's versions ([1.3.0, 2.8.4)), and compared with a module version
// every build of the v1 module is inside it. The Go vulnerability database
// says so itself: its record for the same vulnerability keeps the product
// windows apart (custom_ranges: "versions the module proxy does not know")
// and states the fix again as a module version.
//
// So a window of another record that ends where a product window of the Go
// record ends is read on the Go record's module ranges instead. Only that:
// a window the Go record does not name is judged as written, and where the
// Go record translated no fix (its module range is open) nothing is read
// differently, because there is nothing to read it on.

// goTranslation is what one Go record says about one module: the
// vulnerability's identifiers, where its product windows end, and the module
// ranges that restate them.
type goTranslation struct {
	id      string
	ids     []string
	uppers  []string
	modules []advisory.Range
}

// goTranslations collects, from the records looked up for one Go module, the
// ones that keep product windows apart and restate every one of them as a
// bounded module range.
func goTranslations(candidates []advisory.Advisory, name string) []goTranslation {
	var out []goTranslation
	for _, a := range candidates {
		var t goTranslation
		bounded := true
		for _, e := range a.Affected {
			if e.Ecosystem != goEcosystem || pkgmeta.NormalizeName(e.Ecosystem, e.Name) != name {
				continue
			}
			for _, r := range e.GoProductRanges {
				for _, ev := range r.Events {
					if u := upperOf(ev); u != "" && !slices.Contains(t.uppers, u) {
						t.uppers = append(t.uppers, u)
					}
				}
			}
			for _, r := range e.Ranges {
				if !rangeBounded(r) {
					bounded = false
				}
				t.modules = append(t.modules, r)
			}
			// An entry that lists versions one by one states them as module
			// versions too, and a range cannot restate a list.
			if len(e.Versions) > 0 {
				bounded = false
			}
		}
		if len(t.uppers) == 0 || len(t.modules) == 0 || !bounded {
			continue
		}
		t.id, t.ids = a.ID, identifiers(a)
		out = append(out, t)
	}
	return out
}

// upperOf is the version an event closes a window at, without a leading "v",
// or "" for an event that opens one.
func upperOf(ev advisory.Event) string {
	u := ev.Fixed
	if u == "" {
		u = ev.LastAffected
	}
	return strings.TrimPrefix(u, "v")
}

// rangeBounded reports whether every window of r is closed: a range read in
// place of another must not turn "fixed at 2.8.4" into "never fixed".
func rangeBounded(r advisory.Range) bool {
	if r.Type == advisory.RangeGit || len(r.Events) == 0 {
		return false
	}
	open := false
	for _, ev := range r.Events {
		switch {
		case ev.Introduced != "":
			open = true
		case upperOf(ev) != "":
			open = false
		}
	}
	return !open
}

// throughGoModuleVersions returns aff, an entry of record a for the module,
// with each range that ends at a product window of a Go record for the same
// vulnerability replaced by that record's module ranges. via is the Go
// record's ID and product the version the replaced range ended at; both are
// "" when nothing was replaced, and aff is then returned as it came. own is
// aff with only the ranges that were kept, the record's own statement about
// module versions.
func throughGoModuleVersions(aff advisory.Affected, a advisory.Advisory, ts []goTranslation) (out, own advisory.Affected, via, product string) {
	for _, t := range ts {
		if t.id == a.ID || !sharesAny(identifiers(a), t.ids) {
			continue
		}
		var kept []advisory.Range
		for _, r := range aff.Ranges {
			if u := productUpper(r, t.uppers); u != "" {
				if product == "" {
					product = u
				}
				continue
			}
			kept = append(kept, r)
		}
		if product == "" {
			continue
		}
		own = aff
		own.Ranges = kept
		aff.Ranges = append(kept[:len(kept):len(kept)], t.modules...)
		return aff, own, t.id, product
	}
	return aff, aff, "", ""
}

// productUpper returns the version r ends at when every window of r ends at
// one of uppers, and "" otherwise: a range with one window the Go record
// does not name is judged as written.
func productUpper(r advisory.Range, uppers []string) string {
	last := ""
	for _, ev := range r.Events {
		u := upperOf(ev)
		if u == "" {
			continue
		}
		if !slices.Contains(uppers, u) {
			return ""
		}
		last = u
	}
	// rangeBounded also refuses a commit range, whose events are not
	// versions at all.
	if last == "" || !rangeBounded(r) {
		return ""
	}
	return last
}

func sharesAny(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}
