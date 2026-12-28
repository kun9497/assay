package scancmd

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// foldRowDB is a 20.04 database whose key is frozen: source alpha has two
// high CVEs with no state, the first of them also described by KISA and
// rated critical by NVD's record; source beta two low ones closed as
// wont-fix; source gamma one medium one with a fix. No row but a folded line
// has a marker or a no-fix state.
func foldRowDB(t *testing.T) string {
	t.Helper()
	const focal = "Ubuntu:20.04:LTS"
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range []struct {
		src, word, fixed string
		state            advisory.FixState
	}{
		{"alpha", "high", "", ""}, {"alpha", "high", "", ""},
		{"beta", "low", "", advisory.FixStateWontFix}, {"beta", "low", "", advisory.FixStateWontFix},
		{"gamma", "medium", "9", ""},
	} {
		ev := []advisory.Event{{Introduced: "0"}}
		if r.fixed != "" {
			ev = append(ev, advisory.Event{Fixed: r.fixed})
		}
		cve := fmt.Sprintf("CVE-2026-%d", 7101+i)
		if err := w.Put(advisory.Advisory{ID: "UBUNTU-" + cve, Kind: advisory.KindVulnerability, Database: "UBUNTU",
			Upstream: []string{cve}, Severity: []advisory.Severity{{Type: "Ubuntu", Score: r.word}},
			Affected: []advisory.Affected{{Ecosystem: focal, Name: r.src,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: ev, FixState: r.state}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{
		Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{focal},
			Frozen: map[string]time.Time{focal: time.Date(2026, 5, 31, 0, 0, 0, 0, time.UTC)}}},
		Ratings: map[string]store.Provenance{"NVD": {}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	putEnrichment(t, path, kisaNotice("CVE-2026-7101"))
	putRating(t, path, advisory.Rating{CVE: "CVE-2026-7101", Source: "NVD",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}}})
	return path
}

// What a folded line stands for is said as it is for a row: its color, its
// markers, and the footnotes they earn, though no row of its own has them.
func TestRun_TableFoldedLineCarriesWhatItsFindingsDo(t *testing.T) {
	sbom := foldSBOM(t, "ubuntu-20.04", [][3]string{{"alpha", "1", "alpha"}, {"beta", "1", "beta"}, {"gamma", "1", "gamma"}})
	db := foldRowDB(t)
	out, _ := foldScanSBOM(t, db, sbom, Options{})
	rows := tableLines(out)
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3:\n%s", len(rows), out)
	}
	for i, want := range []string{
		"alpha | 1 | none | Ubuntu:20.04:LTS @ | 2 findings + | up to critical (9.8) * | UBUNTU-CVE-2026-7101,UBUNTU-CVE-2026-7102",
		"beta | 1 | won't fix | Ubuntu:20.04:LTS @ | 2 findings | up to low (",
		"gamma | 1 | 9 | Ubuntu:20.04:LTS @ | UBUNTU-CVE-2026-7105 | medium (",
	} {
		if !strings.HasPrefix(rows[i], want) {
			t.Errorf("row %d = %q, want it to start %q", i, rows[i], want)
		}
	}
	for _, want := range []string{
		"\nnone = no source records a version that fixes this",
		"\nwon't fix = the vendor has said this will not be fixed",
		"\n* sources disagree on severity",
		"\n+ also described by KISA;",
	} {
		if strings.Count(out, want) != 1 {
			t.Errorf("want %q once:\n%s", want, out)
		}
	}

	// Each SEVERITY cell in the color of its own band, below a folded line
	// too.
	colored, _ := foldScanSBOM(t, db, sbom, Options{Colorize: true})
	esc := string(rune(27))
	cell := regexp.MustCompile(esc + `\[([0-9;]+)m((?:up to )?(?:critical|high|medium|low) \([^` + esc + `]*)` + esc)
	var got []string
	for _, m := range cell.FindAllStringSubmatch(colored, -1) {
		got = append(got, m[1]+" "+strings.Fields(strings.TrimPrefix(m[2], "up to "))[0])
	}
	if want := "1;31 critical,36 low,33 medium"; strings.Join(got, ",") != want {
		t.Errorf("colors = %q, want %q", strings.Join(got, ","), want)
	}
}

// Two installed versions of one source are two lines, when the document
// states the source's version and when it states its name alone.
func TestRun_TableFoldsOneSourceVersionPerLine(t *testing.T) {
	db := foldRowDB(t)
	for _, tc := range []struct{ name, up1, up2 string }{
		{"the source's name alone", "alpha", "alpha"},
		{"the source's version", "alpha@1", "alpha@2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := foldScanSBOM(t, db, foldSBOM(t, "ubuntu-20.04", [][3]string{{"libalpha1", "1", tc.up1}, {"libalpha2", "2", tc.up2}}), Options{})
			rows := tableLines(out)
			if len(rows) != 2 || !strings.HasPrefix(rows[0], "libalpha1 (alpha) | 1 | none | Ubuntu:20.04:LTS @ | 2 findings + |") ||
				!strings.HasPrefix(rows[1], "libalpha2 (alpha) | 2 | none | Ubuntu:20.04:LTS @ | 2 findings + |") {
				t.Errorf("want one line of 2 findings per version:\n%s", out)
			}
		})
	}
}

// Binaries numbered apart from the one source build they came from are one
// line, at the source's version, which is the one a deb is judged on.
func TestRun_TableFoldsBinariesNumberedApart(t *testing.T) {
	out, _ := foldScanSBOM(t, foldRowDB(t), foldSBOM(t, "ubuntu-20.04", [][3]string{{"libalpha1", "1", "alpha@3"}, {"libalpha2", "2", "alpha@3"}}), Options{})
	if rows := tableLines(out); len(rows) != 1 || !strings.HasPrefix(rows[0], "libalpha1 and 1 more (alpha) | 3 | none | Ubuntu:20.04:LTS @ | 4 findings + |") {
		t.Errorf("want one line of 4 findings at version 3:\n%s", out)
	}
}

// A folded line leaves out installed packages and advisories, so the table
// says that it cannot be searched for one, and where to look.
func TestRun_TableSaysAFoldedLineOmitsNames(t *testing.T) {
	db := foldDB(t)
	const want = "A line names one installed package and at most 10 advisories: to look for a package or a CVE, search --output json and not this table"
	if out, _ := foldScan(t, db, "ubuntu-20.04", Options{}); !strings.Contains(out, want) {
		t.Errorf("the table lacks %q:\n%s", want, out)
	}
	if out, _ := foldScan(t, db, "ubuntu-20.04", Options{FailOnUnfixable: true}); strings.Contains(out, want) {
		t.Errorf("no line is folded, and the table says one omits names:\n%s", out)
	}
}

// The database holds no Ubuntu Pro fix (D53), so where an Ubuntu finding has
// no fix the text output says that one may exist there. A finding with a fix
// and another distribution's finding say nothing of it.
func TestRun_UbuntuNoFixSaysProIsNotCounted(t *testing.T) {
	const want = "a fix published in Ubuntu Pro alone is not named"
	row, fold := foldRowDB(t), foldDB(t)
	for _, tc := range []struct {
		name, db, distro string
		pkg              [3]string
		opts             Options
		want             int
	}{
		{"folded, no state", row, "ubuntu-20.04", [3]string{"alpha", "1", "alpha"}, Options{}, 1},
		{"folded, wont-fix", row, "ubuntu-20.04", [3]string{"beta", "1", "beta"}, Options{}, 1},
		{"a row of its own", fold, "ubuntu-20.04", [3]string{"solo", "1-1", "solo"}, Options{}, 1},
		{"a fix", row, "ubuntu-20.04", [3]string{"gamma", "1", "gamma"}, Options{}, 0},
		{"Debian", fold, "debian-12", [3]string{"libkrb5-3", "1.17-6", "krb5"}, Options{}, 0},
		{"--explain", row, "ubuntu-20.04", [3]string{"alpha", "1", "alpha"}, Options{Explain: "UBUNTU-CVE-2026-7102"}, 1},
		{"--explain, a fix", row, "ubuntu-20.04", [3]string{"gamma", "1", "gamma"}, Options{Explain: "UBUNTU-CVE-2026-7105"}, 0},
		{"--explain, Debian", fold, "debian-12", [3]string{"libkrb5-3", "1.17-6", "krb5"}, Options{Explain: "DEBIAN-CVE-2026-7037"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := foldScanSBOM(t, tc.db, foldSBOM(t, tc.distro, [][3]string{tc.pkg}), tc.opts)
			if !strings.Contains(out, "CVE-2026-7") {
				t.Fatalf("no finding is shown:\n%s", out)
			}
			if got := strings.Count(out, want); got != tc.want {
				t.Errorf("%q %d time(s), want %d:\n%s", want, got, tc.want, out)
			}
		})
	}
}
