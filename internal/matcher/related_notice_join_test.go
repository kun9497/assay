package matcher

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// A finding's related notices are those of every record joined into it, and
// a notice one of those records IS belongs to the finding as its own name
// (RelatedNotice). Both must hold whichever record arrived first and whichever
// group a later record merged into the other: a waiver is refused or honoured
// by this, and the answer may not depend on the order records are stored in
// (D25). No published record pair reaches the merge today; the fixtures share
// an alias so that they are one finding.
func TestMatch_RelatedNoticesFollowEveryJoinedRecord(t *testing.T) {
	mk := func(id string, related []string, aliases ...string) advisory.Advisory {
		a := advWithRange(id, "PyPI", "django", "0", "3.2.13", advisory.RangeEcosystem)
		a.Database, a.Aliases, a.Related = "QA", aliases, related
		return a
	}
	const notice = "USN-9001-1"
	plain := mk("QA-0001", nil, "QA-JOIN-1")
	relating := mk("QA-0002", []string{notice}, "QA-JOIN-1")
	// Two groups that a third record joins.
	left := mk("QA-0011", nil, "QA-LEFT")
	right := mk("QA-0012", []string{notice}, "QA-RIGHT")
	link := mk("QA-0013", nil, "QA-LEFT", "QA-RIGHT")
	// The same, where one group is the notice itself.
	isNotice := mk(notice, nil, "QA-LEFT")

	for _, tc := range []struct {
		name    string
		recs    []advisory.Advisory
		related bool // the notice is one the finding only relates to
	}{
		{"the relating record first", []advisory.Advisory{relating, plain}, true},
		{"the relating record second", []advisory.Advisory{plain, relating}, true},
		{"two groups, the relating one second", []advisory.Advisory{left, right, link}, true},
		{"two groups, the relating one first", []advisory.Advisory{right, left, link}, true},
		{"two groups, the link first", []advisory.Advisory{link, left, right}, true},
		// The finding is that notice: a waiver naming it names the finding.
		{"the notice itself first", []advisory.Advisory{isNotice, right, link}, false},
		{"the notice itself second", []advisory.Advisory{right, isNotice, link}, false},
		{"the notice itself, joined by an alias, first", []advisory.Advisory{mk(notice, nil, "QA-JOIN-1"), relating}, false},
		{"the notice itself, joined by an alias, second", []advisory.Advisory{relating, mk(notice, nil, "QA-JOIN-1")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fakeStore{byKey: map[string][]advisory.Advisory{key("PyPI", "django"): tc.recs}}
			res, err := New(s).Match(djangoTarget())
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != 1 {
				t.Fatalf("got %d findings, want the records joined into 1", len(res.Findings))
			}
			f := res.Findings[0]
			if got := f.RelatedNotice(notice); got != tc.related {
				t.Errorf("RelatedNotice(%s) = %v, want %v (identifiers %v)", notice, got, tc.related, f.Identifiers)
			}
			if got := f.RelatedNotice("usn-9001-1"); got != tc.related {
				t.Errorf("in lower case: RelatedNotice = %v, want %v", got, tc.related)
			}
			if f.RelatedNotice("QA-JOIN-1") || f.RelatedNotice("USN-9999-1") {
				t.Error("an id that is no related notice of the finding was called one")
			}
		})
	}
}
