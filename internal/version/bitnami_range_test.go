package version

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// A Bitnami range whose bounds do not order against each other is refused,
// with the advisory named as the cause, in whatever order its events are
// written and whatever version is asked about. Each pair of bounds is asked:
// the sort compares only the pairs it needs, so an answer taken from the
// sort's own comparisons would be an error for one order of the events and a
// verdict for another.
func TestInRange_BitnamiBoundsThatDoNotOrderRefuseTheRange(t *testing.T) {
	events := []advisory.Event{
		{Introduced: "0"}, {Fixed: "21.0.12-5-0"},
		{Introduced: "21.0.13-11-0"}, {Fixed: "21.0.13-36"},
	}
	var orders [][]advisory.Event
	var permute func(done, rest []advisory.Event)
	permute = func(done, rest []advisory.Event) {
		if len(rest) == 0 {
			orders = append(orders, append([]advisory.Event(nil), done...))
			return
		}
		for i := range rest {
			next := append(append([]advisory.Event(nil), rest[:i]...), rest[i+1:]...)
			permute(append(done, rest[i]), next)
		}
	}
	permute(nil, events)
	if len(orders) != 24 {
		t.Fatalf("%d orders of four events, want 24", len(orders))
	}
	for _, v := range []string{"21.0.14-10-0", "22.0.0-1-0", "21.0.12-1-0", "21.0.13-20-0", "21.0.13-20", "20.0.0-1-0"} {
		for _, o := range orders {
			hit, _, err := InRange(Bitnami{}, v, advisory.Range{Type: advisory.RangeSemver, Events: o})
			if err == nil || hit || CauseOf(err) != CauseAdvisoryData || !strings.Contains(err.Error(), "do not order against each other") {
				t.Fatalf("%s against %+v: hit %v, err %v (cause %v); want the range refused as the advisory's", v, o, hit, err, CauseOf(err))
			}
		}
	}

	// A bare bound of the same release beside the pair. It equals every
	// build of its release, so the pass that takes out a window opening and
	// closing at one version (splitDegenerate) took the pair's open out with
	// it in some orders of the events, and the walk that was left held no
	// pair to refuse: the same four events were refused in one order and
	// judged in another (the review of the corrections, 2026-12-25). The
	// pair is asked of the range as written, before anything is taken out.
	bare := []advisory.Event{
		{Introduced: "0"}, {Fixed: "21.0.13"},
		{Introduced: "21.0.13-11-0"}, {Fixed: "21.0.13-36"},
	}
	orders = nil
	permute(nil, bare)
	for _, v := range []string{"21.0.13-20", "21.0.12-5-0", "21.0.14-10-0"} {
		for _, o := range orders {
			hit, _, err := InRange(Bitnami{}, v, advisory.Range{Type: advisory.RangeSemver, Events: o})
			if err == nil || hit || CauseOf(err) != CauseAdvisoryData || !strings.Contains(err.Error(), "do not order against each other") {
				t.Fatalf("%s against %+v: hit %v, err %v (cause %v); want the range refused as the advisory's", v, o, hit, err, CauseOf(err))
			}
		}
	}

	// A bound that cannot be read at all is said to be that, as before, and
	// not a pair that does not order.
	_, _, err := InRange(Bitnami{}, "21.0.14-10-0", advisory.Range{Type: advisory.RangeSemver,
		Events: []advisory.Event{{Introduced: "21.0.13-11-0"}, {Fixed: "not a version"}}})
	if err == nil || CauseOf(err) != CauseAdvisoryData || !strings.Contains(err.Error(), "could not be read") {
		t.Errorf("an unreadable bound: err %v (cause %v); want it named as a bound that could not be read", err, CauseOf(err))
	}

	// Controls: bounds that do order are walked as before, in every order.
	for i := range events {
		if events[i].Fixed == "21.0.13-36" {
			events[i].Fixed = "21.0.13-36-0"
		}
	}
	orders = nil
	permute(nil, events)
	for v, want := range map[string]bool{"21.0.14-10-0": false, "21.0.13-20-0": true, "21.0.12-9-0": false, "21.0.12-1-0": true, "22.0.0-1-0": false} {
		for _, o := range orders {
			hit, _, err := InRange(Bitnami{}, v, advisory.Range{Type: advisory.RangeSemver, Events: o})
			if err != nil || hit != want {
				t.Fatalf("%s against %+v: hit %v, err %v; want hit %v", v, o, hit, err, want)
			}
		}
	}
}
