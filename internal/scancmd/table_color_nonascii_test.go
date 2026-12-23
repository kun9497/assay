package scancmd

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// With colour on, the coloured span is the SEVERITY cell on every row,
// whatever script the cells before it are written in. The span was cut at the
// header's byte offsets while the table is padded by character, so a package
// named with three Hangul syllables had "-x    critical (" coloured
// (review 2026-12-23). The rows are read from Run's own stdout.
func TestRun_ColourCoversTheSeverityCellOfANonASCIIRow(t *testing.T) {
	// Code points rather than the characters: one, two, three and four
	// bytes each, all one column to the table.
	plain, accented, hangul, wide := "plain", "caf"+string(rune(0xE9)), string([]rune{0xAC00, 0xB098, 0xB2E4}), "x"+string(rune(0x20BB7))
	var advs []matrixAdv
	var pkgs []matrixPkg
	for i, name := range []string{plain, accented, hangul, wide} {
		advs = append(advs, matrixAdv{id: "GHSA-tint-" + string(rune('a'+i)), pkg: name, fixed: "2.0.0", vectors: []string{vecCritical}})
		pkgs = append(pkgs, matrixPkg{name: name, purlType: "golang"})
	}
	db, sbom := buildMatrixDB(t, advs), buildMatrixSBOM(t, pkgs)
	run := func(colorize bool) []string {
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), db, sbom, Options{Colorize: colorize}, &out, &errOut); code != 0 {
			t.Fatalf("Run() = %d, want 0\nstderr:\n%s", code, errOut.String())
		}
		return strings.Split(out.String(), "\n")
	}
	esc := string(rune(27))
	red, reset := esc+"[1;31m", esc+"[0m"
	uncoloured := run(false)
	rows := 0
	for i, line := range run(true) {
		if !strings.Contains(line, "GHSA-tint-") {
			continue
		}
		rows++
		_, rest, ok := strings.Cut(line, red)
		span, _, closed := strings.Cut(rest, reset)
		if !ok || !closed || span != "critical (9.8)" {
			t.Errorf("row %q: coloured span %q, want the severity cell", line, span)
		}
		if got := strings.NewReplacer(red, "", reset, "").Replace(line); got != uncoloured[i] {
			t.Errorf("row %q without its colour is not the uncoloured row %q", got, uncoloured[i])
		}
	}
	if rows != 4 {
		t.Errorf("%d finding rows, want 4:\n%s", rows, strings.Join(uncoloured, "\n"))
	}
}
