package store

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// The fields a provider puts on an entry reach a scan only through the
// store's encoding. The matcher's tests use an in-memory store and the
// providers' tests stop at conversion, so nothing else holds that a field
// survives Put, Close, Open and Lookup: a tag of "-" on any of these would
// leave every suite green and every built database without the field, and
// the rule it carries would silently not apply.
func TestAffectedFieldsSurviveTheStore(t *testing.T) {
	want := advisory.Affected{
		Ecosystem: "Ubuntu:22.04:LTS", Name: "openssl",
		Ranges:          []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "3.0.2-0ubuntu1.21"}}}},
		NoticeCVEs:      []string{"CVE-2025-15467"},
		NoticeScoped:    true,
		Arches:          []string{"x86_64"},
		Imports:         []string{"os"},
		GoPlatforms:     []advisory.GoPlatform{{GOOS: []string{"windows"}, GOARCH: []string{"amd64"}}},
		ModuleStream:    "nodejs:18",
		CrossMappedFrom: "SLES:15.SP6",
	}
	path := filepath.Join(t.TempDir(), "v.db")
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "USN-7980-1", Kind: advisory.KindVulnerability, Database: "USN",
		Upstream: []string{"CVE-2025-15467"}, Affected: []advisory.Affected{want}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(Meta{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.Lookup("Ubuntu:22.04:LTS", "openssl")
	if err != nil || len(got) != 1 || len(got[0].Affected) != 1 {
		t.Fatalf("Lookup: %v, %d records", err, len(got))
	}
	if !reflect.DeepEqual(got[0].Affected[0], want) {
		t.Errorf("entry read back differs:\n got %+v\nwant %+v", got[0].Affected[0], want)
	}
	// An entry scoped to an empty list is not the same as one that is not
	// scoped: the marker has to survive on its own.
	empty := advisory.Affected{Ecosystem: "Ubuntu:22.04:LTS", Name: "curl", NoticeScoped: true}
	path2 := filepath.Join(t.TempDir(), "w.db")
	w, err = Create(path2)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "USN-1-1", Kind: advisory.KindVulnerability, Affected: []advisory.Affected{empty}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(Meta{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := Open(path2)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	got, err = db2.Lookup("Ubuntu:22.04:LTS", "curl")
	if err != nil || len(got) != 1 || !got[0].Affected[0].NoticeScoped || got[0].Affected[0].NoticeCVEs != nil {
		t.Errorf("an entry scoped to no CVE: %v, %+v", err, got)
	}
}
