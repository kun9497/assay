package version

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// D30 revised: a version a last_affected event names is affected. The
// caller's tests are in internal/scancmd (last_affected_named_test.go);
// these rows are the shapes of the range itself.
func TestInRange_AVersionNamedAsLastAffected(t *testing.T) {
	ev := func(kv ...string) []advisory.Event {
		var out []advisory.Event
		for i := 0; i < len(kv); i += 2 {
			switch kv[i] {
			case "I":
				out = append(out, advisory.Event{Introduced: kv[i+1]})
			case "F":
				out = append(out, advisory.Event{Fixed: kv[i+1]})
			case "L":
				out = append(out, advisory.Event{LastAffected: kv[i+1]})
			case "limit":
				out = append(out, advisory.Event{Limit: kv[i+1]})
			}
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		c      Comparer
		events []advisory.Event
		v      string
		want   bool
		// The evidence of a hit: the window's bounds, or the named version
		// alone with no introduced.
		introduced, lastAffected string
	}{
		{"inside the window: the window's evidence", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0"), "3.0.0", true, "0", "3.0.0"},
		{"named after the window closed", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0"), "3.1.0", true, "", "3.1.0"},
		{"between two named versions", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0"), "3.0.5", false, "", ""},
		{"above every named version", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0"), "3.1.1", false, "", ""},
		{"the third of three", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0", "L", "3.2.0"), "3.2.0", true, "", "3.2.0"},
		{"the second of three", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0", "L", "3.2.0"), "3.1.0", true, "", "3.1.0"},
		// File order does not matter: the events are sorted before the walk,
		// and a named version is looked for among all of them.
		{"events out of order", PEP440{}, ev("L", "3.1.0", "I", "0", "L", "3.0.0"), "3.1.0", true, "", "3.1.0"},
		// Equal under the comparer is the version named.
		{"another spelling of the named version", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0"), "3.1", true, "", "3.1.0"},
		{"a local label on the installed side", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0"), "3.1.0+cu118", true, "", "3.1.0"},
		{"a bound with a local label of its own", PEP440{}, ev("I", "0", "L", "3.0.0", "L", "3.1.0+a"), "3.1.0+b", false, "", ""},
		// Only a LATER close names a version. A window's own close is the
		// window's to judge (a close below its open holds nothing, as
		// before), and so is a close with no introduced below it.
		{"a window's own close below its open", SemVer{}, ev("I", "2.0.0", "L", "1.5.0"), "1.5.0", false, "", ""},
		{"a close below every introduced", SemVer{}, ev("I", "2.0.0", "L", "1.5.0", "L", "2.4.0"), "1.5.0", false, "", ""},
		{"the same range, inside its window", SemVer{}, ev("I", "2.0.0", "L", "1.5.0", "L", "2.4.0"), "2.4.0", true, "2.0.0", "2.4.0"},
		// Each window has its own run of closes.
		{"a later close of the second window", SemVer{}, ev("I", "1.0.0", "L", "1.2.0", "I", "2.0.0", "L", "2.2.0", "L", "2.5.0"), "2.5.0", true, "", "2.5.0"},
		{"the second window's own close is not a later one", SemVer{}, ev("I", "1.0.0", "L", "1.2.0", "I", "2.0.0", "L", "2.2.0", "L", "2.5.0"), "2.3.0", false, "", ""},
		// A window that opens at the named version takes it, with its own
		// evidence: the walk meets the open first, and the close reads as
		// that window's.
		{"a window opening where a later close names", SemVer{}, ev("I", "1.0.0", "L", "1.2.0", "L", "2.0.0", "I", "2.0.0", "F", "3.0.0"), "2.0.0", true, "2.0.0", "2.0.0"},
		// A last_affected after a fixed is a later close too.
		{"named after a fixed", SemVer{}, ev("I", "1.0.0", "F", "1.2.0", "L", "2.0.0"), "2.0.0", true, "", "2.0.0"},
		// A fixed event names the first version that is not affected.
		{"a second fixed names nothing", SemVer{}, ev("I", "1.0.0", "F", "1.2.0", "F", "2.0.0"), "2.0.0", false, "", ""},
		// A limit bounds the whole range, the named versions with it.
		{"named at the limit", SemVer{}, ev("I", "1.0.0", "L", "1.2.0", "L", "2.0.0", "limit", "2.0.0"), "2.0.0", false, "", ""},
		{"named below the limit", SemVer{}, ev("I", "1.0.0", "L", "1.2.0", "L", "2.0.0", "limit", "3.0.0"), "2.0.0", true, "", "2.0.0"},
	} {
		got, e, err := InRange(tc.c, tc.v, advisory.Range{Type: advisory.RangeEcosystem, Events: tc.events})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: InRange(%q) = %v, want %v", tc.name, tc.v, got, tc.want)
			continue
		}
		if got && (e.Introduced != tc.introduced || e.LastAffected != tc.lastAffected) {
			t.Errorf("%s: evidence introduced %q lastAffected %q fixed %q, want %q %q",
				tc.name, e.Introduced, e.LastAffected, e.Fixed, tc.introduced, tc.lastAffected)
		}
	}
}
