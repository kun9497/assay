package store

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"testing"
)

// CountFell's boundaries: ceil(5%) of before may go, at least one, and a
// fall to zero is always a fall. 523 is the packages v3.25's community
// file named on 2026-12-14 (tolerance 27).
func TestCountFell(t *testing.T) {
	for _, tc := range []struct {
		before, after int
		want          bool
	}{
		{0, 0, false},
		{0, 5, false},
		{1, 1, false},
		{1, 0, true},
		{2, 1, false},
		{2, 0, true},
		{14, 13, false},
		{14, 12, true},
		{20, 19, false},
		{20, 18, true},
		{100, 95, false},
		{100, 94, true},
		{523, 523 - 27, false},
		{523, 523 - 28, true},
		{523, 9000, false},
		{426203, 1, true},
		{5, -1, true},
	} {
		if got := CountFell(tc.before, tc.after); got != tc.want {
			t.Errorf("CountFell(%d, %d) = %v, want %v", tc.before, tc.after, got, tc.want)
		}
	}
}

// SecDBFiles rides in Meta as an additive field: written by SetMeta, read
// back by Meta, and a Meta record without it -- what every database built
// before it holds -- decodes with it nil; a record with it decodes in a
// struct that does not know it, which is how a released binary reads one.
func TestProvenanceSecDBFiles_RoundTripsAndIsAdditive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]int{"v3.21/main": 41, "v3.3/community": 0}
	if err := w.SetMeta(Meta{Providers: map[string]Provenance{"osv": {SecDBFiles: files}}}); err != nil {
		t.Fatal(err)
	}
	m, err := w.Meta()
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if !maps.Equal(m.Providers["osv"].SecDBFiles, files) {
		t.Errorf("SecDBFiles = %v, want %v", m.Providers["osv"].SecDBFiles, files)
	}
	var old Provenance
	if err := json.Unmarshal([]byte(`{"source":"x","records":3}`), &old); err != nil || old.SecDBFiles != nil {
		t.Errorf("a Provenance without the field: %v, %v", old.SecDBFiles, err)
	}
	raw, err := json.Marshal(m.Providers["osv"])
	if err != nil {
		t.Fatal(err)
	}
	var released struct {
		Source  string `json:"source"`
		Records int    `json:"records"`
	}
	if err := json.Unmarshal(raw, &released); err != nil {
		t.Errorf("a struct without the field cannot read one with it: %v", err)
	}
}
