package report

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/severity"
)

// ApplicationScopeSentence's arms the one production record never exercises:
// nil, a single entry on a side, and no roots. The Run-level D160 tests hold
// the production wording; this holds the builder's edges so a mutation of
// joinAnd's one-element arm or the nil guard is not a survivor.
func TestApplicationScopeSentence_Edges(t *testing.T) {
	if r, n := ApplicationScopeSentence(nil); r != "" || n != "" {
		t.Errorf("nil record = %q / %q, want empty", r, n)
	}
	for _, tc := range []struct {
		name        string
		scope       []ApplicationScopeRecord
		read, notRd string
	}{
		{"nothing", nil, "", ""},
		{"one read, no roots", []ApplicationScopeRecord{{Ecosystem: "npm", State: ScopeRead}}, "npm packages", ""},
		{"one none with one root", []ApplicationScopeRecord{{Ecosystem: "Go", State: ScopeNone, Roots: []string{"usr/bin"}}}, "Go binaries directly in usr/bin", ""},
		{"two roots", []ApplicationScopeRecord{{Ecosystem: "npm", State: ScopeRead, Roots: []string{"a", "b"}}}, "npm packages under a and b", ""},
		{"one not-read", []ApplicationScopeRecord{{Ecosystem: "PyPI", State: ScopeNotRead}}, "", "Python packages"},
		{"two not-read", []ApplicationScopeRecord{{Ecosystem: "PyPI", State: ScopeNotRead}, {Ecosystem: "Maven", State: ScopeNotRead}}, "", "Python packages and Java packages"},
		{"unknown ecosystem keeps its key", []ApplicationScopeRecord{{Ecosystem: "Hex", State: ScopeNotRead}}, "", "Hex packages"},
		{"D187's names", []ApplicationScopeRecord{
			{Ecosystem: "RubyGems", State: ScopeRead, Reach: ReachImage, OSOwned: intp(69)},
			{Ecosystem: "Packagist", State: ScopeRead, Reach: ReachImage, OSOwned: intp(2)},
			{Ecosystem: "NuGet", State: ScopePartial, Reach: ReachImage},
			{Ecosystem: "crates.io", State: ScopeNotRead}},
			"Ruby gems by their installed specifications anywhere in the image (69 installed by OS packages are left to the OS inventory), " +
				"Composer packages in any vendor directory's composer/installed.json (2 installed.json file(s) installed by OS packages are left to the OS inventory) and " +
				"NuGet packages named by any .deps.json in the image (some behind links that did not resolve, listed unread)",
			"Rust crates"},
		// D180: reach, and the three counts the record carries.
		{"npm reaching the image", []ApplicationScopeRecord{{Ecosystem: "npm", State: ScopeRead, Reach: ReachImage, Roots: []string{"a", "b"}}},
			"npm packages anywhere in the image (symbolic links followed only under a and b)", ""},
		{"PyPI reaching the image", []ApplicationScopeRecord{{Ecosystem: "PyPI", State: ScopeNone, Reach: ReachImage}},
			"Python packages in any python3 site-packages or dist-packages directory", ""},
		{"a probe of fixed roots leaves the rest", []ApplicationScopeRecord{{Ecosystem: "Go", State: ScopeRead, Reach: ReachRoots, Roots: []string{"usr/bin"}}},
			"Go binaries directly in usr/bin", "Go binaries elsewhere"},
		{"OS-owned manifests are named when there are some", []ApplicationScopeRecord{
			{Ecosystem: "PyPI", State: ScopeRead, Reach: ReachImage, OSOwned: intp(3)},
			{Ecosystem: "npm", State: ScopeRead, Reach: ReachImage, OSOwned: intp(0)}},
			"Python packages in any python3 site-packages or dist-packages directory (3 installed by OS packages are left to the OS inventory) and npm packages anywhere in the image", ""},
		{"Java archives read (D193)", []ApplicationScopeRecord{
			{Ecosystem: "Maven", State: ScopeRead, Reach: ReachImage, Archives: intp(12), Unidentified: intp(0)}},
			"Java packages named by the pom.properties of any Java archive or unpacked application in the image", ""},
		{"Java archives with no identity are said", []ApplicationScopeRecord{
			{Ecosystem: "Maven", State: ScopeRead, Reach: ReachImage, Archives: intp(12), Unidentified: intp(3)}},
			"Java packages named by the pom.properties of any Java archive or unpacked application in the image (3 archive(s) or entries with no Maven identity are not evaluated)", ""},
		{"a Java archive that could not be read is not behind a link", []ApplicationScopeRecord{
			{Ecosystem: "Maven", State: ScopePartial, Reach: ReachImage, Archives: intp(2)}},
			"Java packages named by the pom.properties of any Java archive or unpacked application in the image (some could not be read, listed unread)", ""},
		{"a Plug'n'Play install is not read", []ApplicationScopeRecord{
			{Ecosystem: "npm", State: ScopeNone, Reach: ReachImage, Unreadable: []string{"app/.pnp.cjs"}}},
			"npm packages anywhere in the image", "the npm packages of 1 Yarn Plug'n'Play install(s) (.pnp.cjs)"},
		{"each loader by the name it has", []ApplicationScopeRecord{
			{Ecosystem: "npm", State: ScopeNone, Reach: ReachImage, Unreadable: []string{"a/.pnp.js", "b/.pnp.cjs", "c/.pnp.js"}}},
			"npm packages anywhere in the image", "the npm packages of 3 Yarn Plug'n'Play install(s) (.pnp.cjs, .pnp.js)"},
		// D180 stage 2: Go reaches the image too, and its partial state is
		// a binary that could not be read, not a link.
		{"Go reaching the image", []ApplicationScopeRecord{{Ecosystem: "Go", State: ScopeRead, Reach: ReachImage, OSOwned: intp(0)}},
			"Go binaries anywhere in the image", ""},
		{"Go partial", []ApplicationScopeRecord{{Ecosystem: "Go", State: ScopePartial, Reach: ReachImage}},
			"Go binaries anywhere in the image (some could not be read, listed unread)", ""},
		{"partial keeps its clause after the roots", []ApplicationScopeRecord{{Ecosystem: "npm", State: ScopePartial, Reach: ReachImage, Roots: []string{"a"}}},
			"npm packages anywhere in the image (symbolic links followed only under a) (some behind links that did not resolve, listed unread)", ""},
	} {
		r, n := ApplicationScopeSentence(&InventoryScopeRecord{ApplicationScope: tc.scope})
		if r != tc.read || n != tc.notRd {
			t.Errorf("%s: = %q / %q, want %q / %q", tc.name, r, n, tc.read, tc.notRd)
		}
	}
}

func intp(n int) *int { return &n }

// D191's sentence: a runtime with no version is named without one, and ten
// are named of however many there are.
func TestUnpackagedRuntimesLine(t *testing.T) {
	if got := UnpackagedRuntimesLine(nil); got != "" {
		t.Errorf("nil record: %q", got)
	}
	if got := UnpackagedRuntimesLine(&InventoryScopeRecord{}); got != "" {
		t.Errorf("no runtime: %q", got)
	}
	s := &InventoryScopeRecord{UnpackagedRuntimes: []RuntimeRecord{
		{Name: "Node.js", Version: "20.12.1", Path: "usr/local/bin/node"},
		{Name: "Python", Path: "usr/local/bin/python3.10"},
	}}
	const want = "2 language runtime(s) not installed by an OS package were found and compared with no advisory: " +
		"Node.js 20.12.1 (usr/local/bin/node), Python (usr/local/bin/python3.10)"
	if got := UnpackagedRuntimesLine(s); got != want {
		t.Errorf("line = %q\nwant   %q", got, want)
	}
	var many []RuntimeRecord
	for i := 0; i < 12; i++ {
		many = append(many, RuntimeRecord{Name: "PHP", Path: "opt/" + string(rune('a'+i)) + "/php"})
	}
	got := UnpackagedRuntimesLine(&InventoryScopeRecord{UnpackagedRuntimes: many})
	if !strings.HasPrefix(got, "12 language runtime(s)") || !strings.HasSuffix(got, "PHP (opt/j/php) and 2 more") || strings.Contains(got, "opt/k/php") {
		t.Errorf("twelve runtimes: %q", got)
	}
}

// D192: which ratings are said to have no recorded scorer. Only one NVD
// distributed and scored: not an unrated NVD row, not a source that gives
// no severity opinion, not another database's, not one whose scorers are
// known.
func TestAssessmentLines_ScorerNotRecorded(t *testing.T) {
	for name, tc := range map[string]struct {
		r    matcher.Rating
		want int
	}{
		"an NVD rating stored bare":  {matcher.Rating{Database: "NVD", Severity: severity.Critical, Score: 9.8}, 1},
		"an NVD row with no band":    {matcher.Rating{Database: "NVD", Severity: severity.Unknown}, 0},
		"an NVD row with no opinion": {matcher.Rating{Database: "NVD", Severity: severity.Critical, NoSeverityOpinion: true}, 0},
		"another database":           {matcher.Rating{Database: "GHSA", Severity: severity.Critical, Score: 9.8}, 0},
		"an NVD rating with its scorer": {matcher.Rating{Database: "NVD", Severity: severity.Critical, Score: 9.8,
			Assessments: []matcher.Assessment{{Scorer: "nvd@nist.gov", Type: "Primary", Version: "3.1", Severity: severity.Critical, Score: 9.8}}}, 1},
	} {
		lines := assessmentLines(tc.r)
		if len(lines) != tc.want {
			t.Errorf("%s: %d line(s) %v, want %d", name, len(lines), lines, tc.want)
		}
		said := len(lines) == 1 && strings.Contains(lines[0], "scorer not recorded")
		if want := name == "an NVD rating stored bare"; said != want {
			t.Errorf("%s: says the scorer is not recorded = %v, want %v (%v)", name, said, want, lines)
		}
	}
}
