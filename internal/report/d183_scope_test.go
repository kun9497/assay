package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
)

func goScope(os string, unversioned ...string) *InventoryScopeRecord {
	zero := 0
	return &InventoryScopeRecord{OSPackages: os, ApplicationPackages: ScopePartial, ApplicationScope: []ApplicationScopeRecord{
		{Ecosystem: "Go", State: ScopeRead, Reach: ReachImage, OSOwned: &zero, Unversioned: unversioned},
		{Ecosystem: "Maven", State: ScopeNotRead},
	}}
}

// D183: the two sentences an image scan adds when it went on without an OS
// inventory, and when a program's own module carries no version.
func TestOSPackagesSentenceAndUnversionedGoLine(t *testing.T) {
	for state, want := range map[string]string{
		ScopeRead:    "",
		ScopeNone:    "no OS package database was found in the image, so no OS package was checked",
		ScopeNotRead: "the image names an OS distribution but its package database was not found, so its OS packages were not checked",
	} {
		if got := OSPackagesSentence(goScope(state)); got != want {
			t.Errorf("OSPackagesSentence(%s) = %q, want %q", state, got, want)
		}
	}
	if got := OSPackagesSentence(nil); got != "" {
		t.Errorf("no scope record: %q", got)
	}
	if got := UnversionedGoLine(goScope(ScopeRead)); got != "" {
		t.Errorf("none unversioned: %q", got)
	}
	const want = "2 Go binary(ies) state no version for their own module (a (m/a), b (m/b)): advisories for the program itself were not checked, its dependencies and toolchain were"
	if got := UnversionedGoLine(goScope(ScopeRead, "a (m/a)", "b (m/b)")); got != want {
		t.Errorf("UnversionedGoLine = %q\n  want %q", got, want)
	}
}

// SARIF's scope result carries both, since code scanning shows results and
// not the scanner's stderr.
func TestSARIF_D183_ScopeResultSaysTheOSHalfIsAbsentAndNamesUnversionedBinaries(t *testing.T) {
	render := func(s *InventoryScopeRecord) string {
		var buf bytes.Buffer
		if _, err := SARIF(&buf, matcher.Result{}, cyclonedx.Stats{Components: 1, Cataloged: 1}, nil, "img", "", "test", EOLStatus{}, Coverage{InventoryScope: s}); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	out := render(goScope(ScopeNone, "bin/app (example.test/app)"))
	for _, want := range []string{
		"This image scan read no OS package (no OS package database was found in the image, so no OS package was checked) and these application packages: ",
		" Also: 1 Go binary(ies) state no version for their own module (bin/app (example.test/app)): ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("SARIF lacks %q:\n%s", want, out)
		}
	}
	plain := render(goScope(ScopeRead))
	if strings.Contains(plain, "read no OS package") || strings.Contains(plain, "state no version") {
		t.Errorf("an ordinary image says one of them:\n%s", plain)
	}
	if !strings.Contains(plain, "This image scan read OS packages and these application packages: ") {
		t.Errorf("an ordinary image lost its sentence:\n%s", plain)
	}
}

// The SARIF sentence for an image that names a distribution and has no
// database is its own: saying it "read OS packages" there would be false.
func TestSARIF_D183_NotReadIsNotReportedAsRead(t *testing.T) {
	var buf bytes.Buffer
	if _, err := SARIF(&buf, matcher.Result{}, cyclonedx.Stats{Components: 1, Cataloged: 1}, nil, "img", "", "test", EOLStatus{}, Coverage{InventoryScope: goScope(ScopeNotRead)}); err != nil {
		t.Fatal(err)
	}
	const want = "This image scan read no OS package (the image names an OS distribution but its package database was not found, so its OS packages were not checked) and these application packages: "
	if !strings.Contains(buf.String(), want) || strings.Contains(buf.String(), "This image scan read OS packages and") {
		t.Errorf("SARIF scope sentence for not-read:\n%s", buf.String())
	}
}

// More than ten are counted in full and named ten at a time.
func TestUnversionedGoLine_NamesTen(t *testing.T) {
	var many []string
	for i := 0; i < 12; i++ {
		many = append(many, "bin/p"+string(rune('a'+i))+" (m)")
	}
	got := UnversionedGoLine(goScope(ScopeRead, many...))
	if !strings.HasPrefix(got, "12 Go binary(ies) ") || !strings.Contains(got, "bin/pj (m) and 2 more)") || strings.Contains(got, "bin/pk") {
		t.Errorf("line = %q", got)
	}
}
