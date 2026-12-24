package scancmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// namedReleasesDB holds one record shaped like PYSEC-2025-128: one introduced
// and a last_affected for each affected release, with no list of versions.
func namedReleasesDB(t *testing.T, eco, name string, rt advisory.RangeType, events ...advisory.Event) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "PYSEC-NAMED", Kind: advisory.KindVulnerability, Database: "fixture",
		Aliases: []string{"CVE-2031-9701"},
		Affected: []advisory.Affected{{Ecosystem: eco, Name: name,
			Ranges: []advisory.Range{{Type: rt, Events: events}}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"fixture": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// A record that names each affected release as a last_affected after one
// introduced closes its window at the first of them, and the releases named
// after it were judged not affected with nothing counted: lunasvg 3.1.0
// against PYSEC-2025-128 to 131, whose events are introduced 0,
// last_affected 3.0.0, last_affected 3.1.0. A version such an event names is
// affected. A version between two of them is not: that is what the events
// say, and what osv.dev answers.
func TestRun_AVersionNamedAsLastAffectedIsAffected(t *testing.T) {
	db := namedReleasesDB(t, "PyPI", "gadget", advisory.RangeEcosystem,
		advisory.Event{Introduced: "0"}, advisory.Event{LastAffected: "3.0.0"}, advisory.Event{LastAffected: "3.1.0"})
	for _, tc := range []struct {
		version  string
		affected bool
		reason   string // part of the evidence
	}{
		{"2.4.1", true, "at or below 3.0.0"},
		{"3.0.0", true, "at or below 3.0.0"},
		{"3.0.1", false, ""},
		{"3.1.0", true, "3.1.0 is a version the advisory names as last affected"},
		// The same version in another spelling, and a locally labelled
		// build of it (which a last_affected bound holds as it holds a
		// listed version).
		{"3.1", true, "3.1 is a version the advisory names as last affected"},
		{"3.1.0+cu118", true, "3.1.0+cu118 is a version the advisory names as last affected"},
		{"3.1.1", false, ""},
		{"4.0.0", false, ""},
	} {
		purl := "pkg:pypi/gadget@" + strings.ReplaceAll(tc.version, "+", "%2B")
		code, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", onePurl("cyclonedx", "gadget", tc.version, purl)))
		if len(doc.Skipped) != 0 || doc.Summary.Evaluated != 1 {
			t.Errorf("%s: skipped %+v evaluated %d, want the package judged\nstderr: %s", tc.version, doc.Skipped, doc.Summary.Evaluated, stderr)
			continue
		}
		if !tc.affected {
			if code != 0 || len(doc.Findings) != 0 {
				t.Errorf("%s: exit %d findings %d, want clean", tc.version, code, len(doc.Findings))
			}
			continue
		}
		if code != 1 || len(doc.Findings) != 1 {
			t.Errorf("%s: exit %d findings %d, want the record reported\nstderr: %s", tc.version, code, len(doc.Findings), stderr)
			continue
		}
		if got := doc.Findings[0].Evidence.Reason; !strings.Contains(got, tc.reason) {
			t.Errorf("%s: reason %q, want %q", tc.version, got, tc.reason)
		}
		if got := doc.Findings[0].Evidence.Fixed; got != "" {
			t.Errorf("%s: a fix %q is named; the record states none", tc.version, got)
		}
	}
}

// The rule is the event's, not the ecosystem's, and it is last_affected's
// alone: a `fixed` event names the first version that is NOT affected.
func TestRun_OnlyLastAffectedNamesAnAffectedVersion(t *testing.T) {
	semver := namedReleasesDB(t, "npm", "gadget", advisory.RangeSemver,
		advisory.Event{Introduced: "1.0.0"}, advisory.Event{LastAffected: "1.2.0"}, advisory.Event{LastAffected: "2.0.0"})
	fixed := namedReleasesDB(t, "npm", "gadget", advisory.RangeSemver,
		advisory.Event{Introduced: "1.0.0"}, advisory.Event{Fixed: "1.2.0"}, advisory.Event{Fixed: "2.0.0"})
	for _, tc := range []struct {
		name     string
		db       string
		version  string
		affected bool
	}{
		{"last_affected, the second named", semver, "2.0.0", true},
		{"last_affected, between the two", semver, "1.5.0", false},
		{"last_affected, above both", semver, "2.0.1", false},
		{"fixed, the second named", fixed, "2.0.0", false},
		{"fixed, between the two", fixed, "1.5.0", false},
		{"fixed, inside the window", fixed, "1.1.0", true},
	} {
		code, doc, stderr := runSBOMJSON(t, tc.db, writeSBOM(t, "cyclonedx", onePurl("cyclonedx", "gadget", tc.version, "pkg:npm/gadget@"+tc.version)))
		if got := len(doc.Findings) == 1; got != tc.affected || len(doc.Skipped) != 0 || (tc.affected && code != 1) || (!tc.affected && code != 0) {
			t.Errorf("%s (%s): exit %d findings %d skipped %d, want affected=%v\nstderr: %s", tc.name, tc.version, code, len(doc.Findings), len(doc.Skipped), tc.affected, stderr)
		}
	}
}
