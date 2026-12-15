package scancmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/severity"
)

// A Maven package's location names its nesting levels one element per level
// (D201 revised, 2026-12-15): a package in an entry literally named
// "a.jar!b.jar" and one in b.jar inside a nested a.jar carry one joined
// `path`, and were two byte-identical findings in JSON, one SARIF result
// twice and two identical --explain blocks. They are two installs.

// nestedLocationFixture is an application jar holding log4j-core 2.14.1
// twice, at the two spellings that join alike, and 2.14.0 once in an
// ordinary nested library; a directory holding it; and an image holding it.
type nestedLocationFixture struct {
	db, tarPath, dir, jarPath string
}

func newNestedLocationFixture(t *testing.T) nestedLocationFixture {
	t.Helper()
	log4j := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	older := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.0", nil)
	a := jarWith(t, "", "", "", map[string][]byte{"b.jar": log4j})
	app := jarWith(t, "com.example", "app", "1.0.0", map[string][]byte{
		"a.jar!b.jar":        log4j,
		"a.jar":              a,
		"BOOT-INF/lib/x.jar": older,
	})
	fx := nestedLocationFixture{db: d193DB(t), tarPath: filepath.Join(t.TempDir(), "image.tar"), dir: t.TempDir()}
	writeLayeredProbeImage(t, fx.tarPath, alpineLayer(), []probeLayerEntry{{name: "app/app.jar", body: app}})
	fx.jarPath = filepath.Join(fx.dir, "app.jar")
	if err := os.WriteFile(fx.jarPath, app, 0o644); err != nil {
		t.Fatal(err)
	}
	return fx
}

// targets is each target kind with the path the outer jar is named by there.
func (fx nestedLocationFixture) targets() map[string]string {
	return map[string]string{
		"docker-archive:" + fx.tarPath: "app/app.jar",
		"dir:" + fx.dir:                "app.jar",
		fx.jarPath:                     fx.jarPath,
	}
}

// locationRows is each record's name, version and locations as written:
// path and entryPath as JSON, "-" when the key is absent.
func locationRows(t *testing.T, recs []map[string]json.RawMessage) []string {
	t.Helper()
	out := []string{}
	for _, r := range recs {
		pkg := r
		if p, ok := r["package"]; ok {
			pkg = nil
			if err := json.Unmarshal(p, &pkg); err != nil {
				t.Fatal(err)
			}
		}
		var name, ver string
		json.Unmarshal(pkg["name"], &name)
		json.Unmarshal(pkg["version"], &ver)
		var locs []map[string]json.RawMessage
		json.Unmarshal(pkg["locations"], &locs)
		row := name + " " + ver
		for _, l := range locs {
			var path string
			json.Unmarshal(l["path"], &path)
			levels := "-"
			if b, ok := l["entryPath"]; ok {
				var c bytes.Buffer
				json.Compact(&c, b)
				levels = c.String()
			}
			row += " | " + path + " | " + levels
		}
		out = append(out, row)
	}
	return out
}

// The caller's test for the JSON report: both installs are findings, each
// with its own levels, on findings and on packages[], through the stream
// reader (image), ReadOpen (directory) and a jar named alone; a package of
// the archive itself carries no entryPath. Both stay findings and the gate
// still trips.
func TestRun_NestedPackageLocationsTellNestingFromAName(t *testing.T) {
	fx := newNestedLocationFixture(t)
	high := severity.High
	for target, outer := range fx.targets() {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), fx.db, target, Options{Output: "json", FailOn: &high, ListPackages: true}, &out, &errOut)
		if code != 1 {
			t.Errorf("%s: exit %d, want 1\n%s", target, code, errOut.String())
		}
		var doc struct {
			Findings []map[string]json.RawMessage `json:"findings"`
			Packages []map[string]json.RawMessage `json:"packages"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: %v\n%s", target, err, out.String())
		}
		joined := outer + "!a.jar!b.jar"
		wantFindings := []string{
			"org.apache.logging.log4j:log4j-core 2.14.0 | " + outer + "!BOOT-INF/lib/x.jar | [\"BOOT-INF/lib/x.jar\"]",
			"org.apache.logging.log4j:log4j-core 2.14.1 | " + joined + " | [\"a.jar!b.jar\"]",
			"org.apache.logging.log4j:log4j-core 2.14.1 | " + joined + " | [\"a.jar\",\"b.jar\"]",
		}
		if got := locationRows(t, doc.Findings); !reflect.DeepEqual(got, wantFindings) {
			t.Errorf("%s: findings =\n  %s\nwant\n  %s", target, strings.Join(got, "\n  "), strings.Join(wantFindings, "\n  "))
		}
		var maven []map[string]json.RawMessage
		for _, p := range doc.Packages {
			var eco string
			json.Unmarshal(p["ecosystem"], &eco)
			if eco == "Maven" {
				maven = append(maven, p)
			}
		}
		wantPackages := append([]string{"com.example:app 1.0.0 | " + outer + " | -"}, wantFindings...)
		if got := locationRows(t, maven); !reflect.DeepEqual(got, wantPackages) {
			t.Errorf("%s: packages =\n  %s\nwant\n  %s", target, strings.Join(got, "\n  "), strings.Join(wantPackages, "\n  "))
		}
	}
}

type nestedSARIFResult struct {
	RuleID    string `json:"ruleId"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
		} `json:"physicalLocation"`
		LogicalLocations []map[string]string `json:"logicalLocations"`
	} `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

// The caller's test for SARIF: the two installs keep the outer file's URI,
// carry a logical location naming their levels, and get two fingerprints; a
// nested install that collides with nothing keeps the fingerprint D55
// defines (advisory, ecosystem, name, matched name), so its alert is the
// one it was.
func TestRun_SARIFTellsNestedInstallsApart(t *testing.T) {
	fx := newNestedLocationFixture(t)
	d55 := sha256.Sum256([]byte(strings.Join([]string{"GHSA-d193-0000-0001", "Maven",
		"org.apache.logging.log4j:log4j-core", "org.apache.logging.log4j:log4j-core"}, "\x00")))
	for target, outer := range fx.targets() {
		var out, errOut bytes.Buffer
		Run(context.Background(), fx.db, target, Options{Output: "sarif"}, &out, &errOut)
		var doc struct {
			Runs []struct {
				Results []nestedSARIFResult `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Runs) != 1 {
			t.Fatalf("%s: %v\n%s", target, err, errOut.String())
		}
		var got, uris, fpList []string
		fps := map[string]bool{}
		for _, r := range doc.Runs[0].Results {
			if r.RuleID != nestedRule {
				continue
			}
			if len(r.Locations) != 1 {
				t.Fatalf("%s: %d locations", target, len(r.Locations))
			}
			l := r.Locations[0]
			uris = append(uris, l.PhysicalLocation.ArtifactLocation.URI)
			row := "-"
			for _, ll := range l.LogicalLocations {
				row = ll["name"] + " | " + ll["fullyQualifiedName"]
			}
			if len(l.LogicalLocations) != 1 {
				t.Errorf("%s: %d logical locations, want 1", target, len(l.LogicalLocations))
			}
			got = append(got, row)
			fp := r.PartialFingerprints["assay/pkg-advisory/v1"]
			fps[fp] = true
			fpList = append(fpList, fp)
			if r.PartialFingerprints["primaryLocationLineHash"] != fp {
				t.Errorf("%s: primaryLocationLineHash is not the fingerprint: %v", target, r.PartialFingerprints)
			}
		}
		want := []string{
			"BOOT-INF/lib/x.jar | \"BOOT-INF/lib/x.jar\"",
			"a.jar!b.jar | \"a.jar!b.jar\"",
			"b.jar | \"a.jar\"!\"b.jar\"",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: logical locations =\n  %s\nwant\n  %s", target, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
		// The artifact is the file it was: the joined path, as before.
		if len(uris) != 3 || uris[1] != uris[2] || !strings.HasSuffix(uris[1], "%21a.jar%21b.jar") || !strings.HasSuffix(uris[0], "%21BOOT-INF/lib/x.jar") {
			t.Errorf("%s: uris = %v", target, uris)
		}
		if len(fps) != 3 {
			t.Errorf("%s: %d distinct fingerprints over 3 results, want 3", target, len(fps))
		}
		// 2.14.0 is a different install from 2.14.1 by version alone, so QA
		// E13 already gave it its own fingerprint, and the levels leave that
		// one as it was: D55's value rehashed with the version and the path.
		e13 := sha256.Sum256([]byte(hex.EncodeToString(d55[:]) + "\x00" + "2.14.0\x00" + outer + "!BOOT-INF/lib/x.jar"))
		if len(fpList) == 3 && fpList[0] != hex.EncodeToString(e13[:]) {
			t.Errorf("%s: the 2.14.0 result's fingerprint = %s, want QA E13's %x", target, fpList[0], e13)
		}
	}

	// One nested library and nothing else: its fingerprint is D55's, and its
	// logical location is the one level.
	lone := jarWith(t, "com.example", "app", "1.0.0", map[string][]byte{
		"BOOT-INF/lib/x.jar": jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.0", nil),
	})
	p := filepath.Join(t.TempDir(), "lone.jar")
	if err := os.WriteFile(p, lone, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	Run(context.Background(), fx.db, p, Options{Output: "sarif"}, &out, &errOut)
	var doc struct {
		Runs []struct {
			Results []nestedSARIFResult `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Runs) != 1 {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	n := 0
	for _, r := range doc.Runs[0].Results {
		if r.RuleID != nestedRule {
			continue
		}
		n++
		if got := r.PartialFingerprints["assay/pkg-advisory/v1"]; got != hex.EncodeToString(d55[:]) {
			t.Errorf("a lone nested install's fingerprint = %s, want D55's %x", got, d55)
		}
	}
	if n != 1 {
		t.Errorf("%d results for the lone library, want 1", n)
	}
}

// The caller's test for --explain: each install's block states its levels,
// so the two blocks are not identical.
func TestRun_ExplainTellsNestedInstallsApart(t *testing.T) {
	fx := newNestedLocationFixture(t)
	for target, outer := range fx.targets() {
		var out, errOut bytes.Buffer
		Run(context.Background(), fx.db, target, Options{Explain: "GHSA-d193-0000-0001"}, &out, &errOut)
		var got []string
		for _, l := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(l, "location: ") {
				got = append(got, l)
			}
		}
		// An image location also names its layer, cut below; only what
		// precedes it is under test.
		suffix := func(rest string) string { return "location: " + outer + rest }
		want := []string{
			suffix("!BOOT-INF/lib/x.jar (nested entries \"BOOT-INF/lib/x.jar\")"),
			suffix("!a.jar!b.jar (nested entries \"a.jar!b.jar\")"),
			suffix("!a.jar!b.jar (nested entries \"a.jar\"!\"b.jar\")"),
		}
		for i := range got {
			if j := strings.Index(got[i], " (layer "); j >= 0 {
				got[i] = got[i][:j]
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: location lines =\n  %s\nwant\n  %s", target, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
	}
}

// A VEX statement reaches a nested package by its purl, as before: the
// levels are not part of what a statement names. The two installs of one
// purl are both suppressed by a statement naming that purl, and the other
// version is untouched. (No waiver names a location path: VEX products are
// purls, hashes and images, and ignore rules name a vulnerability, a
// package and an ecosystem.)
func TestRun_VEXReachesNestedPackagesByPurlAsBefore(t *testing.T) {
	fx := newNestedLocationFixture(t)
	vexPath := filepath.Join(t.TempDir(), "vex.json")
	doc := `{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/nested",
  "author": "Example VEX Author",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "GHSA-d193-0000-0001"},
      "products": [{"@id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present"
    }
  ]
}`
	if err := os.WriteFile(vexPath, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	high := severity.High
	for target, outer := range fx.targets() {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), fx.db, target, Options{Output: "json", FailOn: &high, VEXFiles: []string{vexPath}}, &out, &errOut)
		if code != 1 {
			t.Errorf("%s: exit %d, want 1 (2.14.0 is not waived)\n%s", target, code, errOut.String())
		}
		var got struct {
			Findings   []map[string]json.RawMessage `json:"findings"`
			Suppressed []map[string]json.RawMessage `json:"suppressed"`
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		joined := outer + "!a.jar!b.jar"
		if f, want := locationRows(t, got.Findings), []string{
			"org.apache.logging.log4j:log4j-core 2.14.0 | " + outer + "!BOOT-INF/lib/x.jar | [\"BOOT-INF/lib/x.jar\"]",
		}; !reflect.DeepEqual(f, want) {
			t.Errorf("%s: findings = %v, want %v", target, f, want)
		}
		if s, want := locationRows(t, got.Suppressed), []string{
			"org.apache.logging.log4j:log4j-core 2.14.1 | " + joined + " | [\"a.jar!b.jar\"]",
			"org.apache.logging.log4j:log4j-core 2.14.1 | " + joined + " | [\"a.jar\",\"b.jar\"]",
		}; !reflect.DeepEqual(s, want) {
			t.Errorf("%s: suppressed = %v, want %v", target, s, want)
		}
	}
}

// nestedRule is the SARIF rule of d193DB's advisory on log4j-core.
const nestedRule = "GHSA-d193-0000-0001-org.apache.logging.log4j:log4j-core"
