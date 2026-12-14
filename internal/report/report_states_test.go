package report

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// The location fields a directory scan never sets, worded on --explain's
// location line; a location with no path, or the SBOM placeholder, says nothing.
func TestLocationLines(t *testing.T) {
	got := locationLines([]pkgmeta.Location{
		{Path: "usr/lib/node_modules/npm/package-lock.json", Install: "node_modules/alias", LayerDigest: "sha256:aa",
			OwnedBy: &pkgmeta.Owner{Name: "nodejs", Version: "20.1-r0"}},
		{},
		{Path: pkgmeta.SBOMLocation},
		{Path: "b.jar"},
	})
	want := []string{
		"location: usr/lib/node_modules/npm/package-lock.json (installed at node_modules/alias) (owned by nodejs 20.1-r0) (layer sha256:aa)",
		"location: b.jar",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("locationLines =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// The EOL note is the table's line, terminal-safe, and absent when the
// table prints none.
func TestExplainEOLNote(t *testing.T) {
	var b bytes.Buffer
	if err := ExplainEOLNote(&b, EOLStatus{Known: true, EOL: false, DistroID: "alpine", Release: "3.19"}); err != nil || b.Len() != 0 {
		t.Errorf("a current release: %q, %v", b.String(), err)
	}
	if err := ExplainEOLNote(&b, EOLStatus{Known: true, EOL: true, DistroID: "alp" + string(rune(27)) + "ine", Release: "3.19", EOLFrom: "2026-01-01"}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(b.String(), 27) || !strings.HasPrefix(b.String(), "note: EOL: alp") || !strings.HasSuffix(b.String(), " 3.19 reached end of support on 2026-01-01\n") {
		t.Errorf("note = %q", b.String())
	}
}

// Two repeated rows are counted as two, in the plural.
func TestTable_RepeatedRowsAreCounted(t *testing.T) {
	f := matcher.Finding{Package: pkgmeta.Package{Name: "x", Version: "1", Ecosystem: "Go"}, Advisory: advisory.Advisory{ID: "GHSA-1"}}
	var buf bytes.Buffer
	if _, err := Table(&buf, matcher.Result{Findings: []matcher.Finding{f, f, f}}, cyclonedx.Stats{Components: 3, Cataloged: 3}, nil, EOLStatus{}, Coverage{}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "\n2 rows repeat another row exactly: ") {
		t.Errorf("table:\n%s", buf.String())
	}
}

// A suppressed result matched through another name says so, as the
// unsuppressed message does, and asserts nothing about the package.
func TestSuppressedMessage_NamesTheJoin(t *testing.T) {
	f := matcher.Finding{Package: pkgmeta.Package{Name: "libssl3", Version: "3.1"}, MatchedName: "openssl", Advisory: advisory.Advisory{ID: "ALPINE-1"}}
	for _, tc := range []struct {
		provides bool
		reason   string
		want     string
	}{
		{false, "accepted.", "ALPINE-1 for libssl3 3.1 (matched through source package openssl) in img is suppressed by ignore-file and not counted toward the verdict: accepted."},
		{true, "accepted", "ALPINE-1 for libssl3 3.1 (matched through apk provides openssl) in img is suppressed by ignore-file and not counted toward the verdict: accepted."},
	} {
		f.MatchedViaProvides = tc.provides
		if got := suppressedMessage(matcher.Suppressed{Finding: f, Reason: tc.reason, Source: "ignore-file"}, "img"); got != tc.want {
			t.Errorf("message = %q\nwant      %q", got, tc.want)
		}
	}
}
