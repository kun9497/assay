package arch

import (
	"os"
	"slices"
	"testing"
)

// The archive's own page for gnome-keyring, recorded 2026-12-28.
func TestReadListing_ARecordedPage(t *testing.T) {
	page, err := os.ReadFile("testdata/listing-gnome-keyring.html")
	if err != nil {
		t.Fatal(err)
	}
	got := readListing(string(page), "gnome-keyring")
	if len(got) != 21 || got[0] != "1:3.31.91-1" || !slices.Contains(got, "1:48alpha-1") {
		t.Errorf("%d builds %v, want the 21 the page lists", len(got), got)
	}
	if other := readListing(string(page), "gnome"); len(other) != 0 {
		t.Errorf("read for another package: %v, want none", other)
	}
}
