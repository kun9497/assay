package report

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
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
		w := unidentifiedReasonText(r, "")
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

// A path or an entry name is the image's own text, and a terminal is shown
// none of it raw: an archive named with an escape sequence does not get to
// send one (branch review).
func TestUnidentifiedArchiveLines_AreTerminalSafe(t *testing.T) {
	esc := string(rune(27))
	lines := UnidentifiedArchiveLines([]UnidentifiedArchive{{Path: "opt/x" + esc + "]0;PWNED" + string(rune(7)) + "evil.jar", Entry: "lib/y" + esc + "[31mRED.jar", Reason: "no-pom-properties"}})
	for _, l := range lines {
		for _, r := range l {
			if r == 27 || r == 7 {
				t.Fatalf("a control character reaches the terminal: %q", l)
			}
		}
	}
	if len(lines) != 2 || !strings.Contains(lines[1], "evil.jar") || !strings.Contains(lines[1], "RED.jar") {
		t.Errorf("lines = %q, want the names kept, spelled safely", lines)
	}
}

// Two units with one entry string are ordered by their levels, whichever
// order they arrive in, and entryPath is written exactly when entry is (R5).
func TestUnidentified_EntryPathOrdersAndIsWrittenWithEntry(t *testing.T) {
	split := UnidentifiedArchive{Path: "a.jar", Entry: "x.jar!y.jar", EntryPath: []string{"x.jar", "y.jar"}, Reason: "no-pom-properties"}
	whole := UnidentifiedArchive{Path: "a.jar", Entry: "x.jar!y.jar", EntryPath: []string{"x.jar!y.jar"}, Reason: "no-pom-properties"}
	for _, in := range [][]UnidentifiedArchive{{split, whole}, {whole, split}} {
		if got := sortedUnidentified(in); !reflect.DeepEqual(got, []UnidentifiedArchive{split, whole}) {
			t.Errorf("order of %+v = %+v", in, got)
		}
	}
	b, err := json.Marshal([]UnidentifiedArchive{{Path: "a.jar", Reason: "no-pom-properties"}, whole})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"path":"a.jar","reason":"no-pom-properties"},{"path":"a.jar","entry":"x.jar!y.jar","entryPath":["x.jar!y.jar"],"reason":"no-pom-properties"}]`
	if string(b) != want {
		t.Errorf("JSON = %s\nwant   %s", b, want)
	}
}
