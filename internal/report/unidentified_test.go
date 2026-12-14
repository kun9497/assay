package report

import (
	"fmt"
	"reflect"
	"testing"
)

// Ten are named and the rest counted; every reason has its own words; the
// order is the report's, not the order they were met in.
func TestUnidentifiedArchiveLines(t *testing.T) {
	if got := UnidentifiedArchiveLines(nil); got != nil {
		t.Errorf("none: %v", got)
	}
	var us []UnidentifiedArchive
	for i := 12; i >= 1; i-- {
		us = append(us, UnidentifiedArchive{Path: fmt.Sprintf("lib/%02d.jar", i), Reason: "no-pom-properties"})
	}
	got := UnidentifiedArchiveLines(sortedUnidentified(us))
	if len(got) != 12 || got[0] != "Java archives or entries with no Maven identity (12), compared with no advisory:" ||
		got[1] != "  lib/01.jar: no pom.properties, so the archive does not say which Maven package it is" ||
		got[10] != "  lib/10.jar: no pom.properties, so the archive does not say which Maven package it is" ||
		got[11] != "  and 2 more: --output json lists every one in unidentifiedArchives[]" {
		t.Errorf("lines =\n%v", got)
	}
	if got := UnidentifiedArchiveLines(us[:10]); len(got) != 11 {
		t.Errorf("exactly ten: %d lines, want the heading and ten", len(got))
	}
	words := map[string]bool{}
	for _, r := range []string{"no-pom-properties", "pom-properties-unreadable", "pom-properties-invalid", "pom-properties-incomplete", "nested-archive-unreadable", "nested-archive-too-deep"} {
		w := unidentifiedReasonText(r)
		if w == r || words[w] {
			t.Errorf("reason %q is worded %q", r, w)
		}
		words[w] = true
	}
	in := []UnidentifiedArchive{{Path: "b.jar", Reason: "x"}, {Path: "a.jar", Entry: "z", Reason: "x"}, {Path: "a.jar", Entry: "y", Reason: "x"}, {Path: "a.jar", Entry: "y", Reason: "a"}, {Path: "a.jar", Reason: "x"}}
	want := []UnidentifiedArchive{{Path: "a.jar", Reason: "x"}, {Path: "a.jar", Entry: "y", Reason: "a"}, {Path: "a.jar", Entry: "y", Reason: "x"}, {Path: "a.jar", Entry: "z", Reason: "x"}, {Path: "b.jar", Reason: "x"}}
	if got := sortedUnidentified(in); !reflect.DeepEqual(got, want) {
		t.Errorf("order = %+v", got)
	}
}
