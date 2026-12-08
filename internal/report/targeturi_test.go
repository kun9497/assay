package report

import (
	"bytes"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/matcher"
)

// Each spelling of a target, on each path convention, and what a URI parser
// makes of the result. An image reference is the one that must come out as
// it went in.
func TestTargetLocationURI(t *testing.T) {
	const hard = "clean Alpine #1?50%.cdx.json"
	for _, tc := range []struct {
		name              string
		target, localPath string
		windows           bool
		want              string
		scheme, host      string
		path, opaque      string
	}{
		{name: "relative file", target: hard, localPath: hard,
			want: "clean%20Alpine%20%231%3F50%25.cdx.json", path: hard},
		{name: "prefix stripped by the caller", target: "sbom:" + hard, localPath: hard,
			want: "clean%20Alpine%20%231%3F50%25.cdx.json", path: hard},
		{name: "relative with directories", target: "out/a b/s#1.json", localPath: "out/a b/s#1.json",
			want: "out/a%20b/s%231.json", path: "out/a b/s#1.json"},
		{name: "posix absolute", target: "/work/a b/s#1.json", localPath: "/work/a b/s#1.json",
			want: "/work/a%20b/s%231.json", path: "/work/a b/s#1.json"},
		{name: "posix plain path is unchanged", target: "/work/sbom.json", localPath: "/work/sbom.json",
			want: "/work/sbom.json", path: "/work/sbom.json"},
		{name: "posix backslash is a name character", target: `a\b #1.json`, localPath: `a\b #1.json`,
			want: "a%5Cb%20%231.json", path: `a\b #1.json`},
		{name: "relative first segment with a colon", target: "a:b/c.json", localPath: "a:b/c.json",
			want: "a%3Ab/c.json", path: "a:b/c.json"},
		{name: "windows drive", target: `C:\work\a b\s#1.json`, localPath: `C:\work\a b\s#1.json`, windows: true,
			want: "file:///C:/work/a%20b/s%231.json", scheme: "file", path: "/C:/work/a b/s#1.json"},
		{name: "windows drive, forward slashes", target: "c:/work/s.json", localPath: "c:/work/s.json", windows: true,
			want: "file:///c:/work/s.json", scheme: "file", path: "/c:/work/s.json"},
		{name: "windows relative", target: `out\a b\s#1.json`, localPath: `out\a b\s#1.json`, windows: true,
			want: "out/a%20b/s%231.json", path: "out/a b/s#1.json"},
		{name: "windows UNC", target: `\\srv\share\a b\s#1.json`, localPath: `\\srv\share\a b\s#1.json`, windows: true,
			want: "file://srv/share/a%20b/s%231.json", scheme: "file", host: "srv", path: "/share/a b/s#1.json"},
		{name: "windows drive-relative is not a scheme", target: `C:s#1.json`, localPath: `C:s#1.json`, windows: true,
			want: "C%3As%231.json", path: "C:s#1.json"},

		// QA 2026-12-08: the paths the first version resolved to another file,
		// or to none.
		{name: "windows extended-length drive", target: `\\?\C:\work\a b\s#1.json`, localPath: `\\?\C:\work\a b\s#1.json`, windows: true,
			want: "file:///C:/work/a%20b/s%231.json", scheme: "file", path: "/C:/work/a b/s#1.json"},
		{name: "windows extended-length UNC", target: `\\?\UNC\srv\share\s#1.json`, localPath: `\\?\UNC\srv\share\s#1.json`, windows: true,
			want: "file://srv/share/s%231.json", scheme: "file", host: "srv", path: "/share/s#1.json"},
		{name: "windows extended-length UNC, lower case", target: `\\?\unc\srv\share\s.json`, localPath: `\\?\unc\srv\share\s.json`, windows: true,
			want: "file://srv/share/s.json", scheme: "file", host: "srv", path: "/share/s.json"},
		{name: "windows device drive", target: `\\.\C:\work\s.json`, localPath: `\\.\C:\work\s.json`, windows: true,
			want: "file:///C:/work/s.json", scheme: "file", path: "/C:/work/s.json"},
		// The e43f00f cross-check. No file URI is safe for some Windows
		// targets, and which ones is the caller's to measure, not this
		// function's to guess: it is told.
		{name: "a target the caller found no location for", target: `\\?\C:\d\bill.cdx.json.`, localPath: NoFileLocation, windows: true, want: ""},
		{name: "the same, an oci layout", target: `oci-dir:\\?\C:\qa\layout.`, localPath: NoFileLocation, windows: true, want: ""},
		{name: "the same, off Windows", target: "bill.cdx.json", localPath: NoFileLocation, want: ""},
		// A checked path for an image target replaces the typed one and
		// keeps the prefix.
		{name: "oci layout, path given by the caller", target: `oci-dir:lay.`, localPath: `\\?\C:\qa\lay`, windows: true,
			want: "oci-dir:C:/qa/lay", scheme: "oci-dir", opaque: "C:/qa/lay"},
		// A layout's selector is a name, not a path: its backslash is encoded
		// as itself and its slash stays a slash.
		{name: "oci layout, caller's path with a selector", target: `oci-dir:C:layout@a\b/c`, localPath: LayoutLocation(`\\?\C:\qa\layout`, `@a\b/c`), windows: true,
			want: "oci-dir:C:/qa/layout@a%5Cb/c", scheme: "oci-dir", opaque: "C:/qa/layout@a%5Cb/c"},
		{name: "oci layout, relative path with a selector", target: `oci-dir:lay\out@a\b`, localPath: LayoutLocation(`lay\out`, `@a\b`), windows: true,
			want: "oci-dir:lay/out@a%5Cb", scheme: "oci-dir", opaque: "lay/out@a%5Cb"},
		{name: "oci layout with a selector, off Windows", target: "oci-dir:lay/out@docker.io/library/alpine:3.19", localPath: LayoutLocation("lay/out", "@docker.io/library/alpine:3.19"),
			want: "oci-dir:lay/out@docker.io/library/alpine:3.19", scheme: "oci-dir", opaque: "lay/out@docker.io/library/alpine:3.19"},
		// Under the image prefixes a UNC server is written as it is: the
		// location is read by scanning it again.
		{name: "oci layout on localhost", target: `oci-dir:\\localhost\C$\qa\lay@two`, localPath: LayoutLocation(`\\?\UNC\localhost\C$\qa\lay`, "@two"), windows: true,
			want: "oci-dir://localhost/C$/qa/lay@two", scheme: "oci-dir", host: "localhost", path: "/C$/qa/lay@two"},
		{name: "docker archive on localhost, as typed", target: `docker-archive:\\localhost\C$\qa\img.tar`, windows: true,
			want: "docker-archive://localhost/C$/qa/img.tar", scheme: "docker-archive", host: "localhost", path: "/C$/qa/img.tar"},
		{name: "docker archive, path given by the caller", target: `docker-archive:img.tar.`, localPath: `\\?\C:\qa\img #1.tar`, windows: true,
			want: "docker-archive:C:/qa/img%20%231.tar", scheme: "docker-archive", opaque: "C:/qa/img%20%231.tar"},
		// On any other host a trailing dot is an ordinary character, and so
		// is a backslash: this is one file name, not a prefixed path.
		{name: "posix name that looks extended-length", target: `\\?\C:\d\bill.`, localPath: `\\?\C:\d\bill.`,
			want: "%5C%5C%3F%5CC%3A%5Cd%5Cbill.", path: `\\?\C:\d\bill.`},
		{name: "posix trailing dot", target: "/d/bill.cdx.json.", localPath: "/d/bill.cdx.json.",
			want: "/d/bill.cdx.json.", path: "/d/bill.cdx.json."},
		{name: "windows volume GUID has no host", target: `\\?\Volume{ab}\s.json`, localPath: `\\?\Volume{ab}\s.json`, windows: true,
			want: "file:////%3F/Volume%7Bab%7D/s.json", scheme: "file", path: "//?/Volume{ab}/s.json"},
		{name: "windows UNC server that is not a host", target: `\\srv name\share\s.json`, localPath: `\\srv name\share\s.json`, windows: true,
			want: "file:////srv%20name/share/s.json", scheme: "file", path: "//srv name/share/s.json"},
		// A file URI's "localhost" is this machine's own path, not a share.
		{name: "windows UNC server localhost", target: `\\LocalHost\share\s.json`, localPath: `\\LocalHost\share\s.json`, windows: true,
			want: "file:////LocalHost/share/s.json", scheme: "file", path: "//LocalHost/share/s.json"},
		{name: "windows UNC server outside ASCII", target: `\\서버\share\s.json`, localPath: `\\서버\share\s.json`, windows: true,
			want: "file://%EC%84%9C%EB%B2%84/share/s.json", scheme: "file", host: "서버", path: "/share/s.json"},
		{name: "windows UNC server with dots", target: `\\files.corp.example\share\s.json`, localPath: `\\files.corp.example\share\s.json`, windows: true,
			want: "file://files.corp.example/share/s.json", scheme: "file", host: "files.corp.example", path: "/share/s.json"},
		{name: "windows UNC server by address", target: `\\10.0.0.5\share\s.json`, localPath: `\\10.0.0.5\share\s.json`, windows: true,
			want: "file://10.0.0.5/share/s.json", scheme: "file", host: "10.0.0.5", path: "/share/s.json"},
		{name: "windows UNC server with a hyphen", target: `\\build-01\share\s.json`, localPath: `\\build-01\share\s.json`, windows: true,
			want: "file://build-01/share/s.json", scheme: "file", host: "build-01", path: "/share/s.json"},
		{name: "oci layout, windows UNC server outside ASCII", target: `oci-dir:\\서버\share\l`, windows: true,
			want: "oci-dir://%EC%84%9C%EB%B2%84/share/l", scheme: "oci-dir", host: "서버", path: "/share/l"},
		{name: "windows UNC server with an underscore", target: `\\srv_1\share\s.json`, localPath: `\\srv_1\share\s.json`, windows: true,
			want: "file://srv_1/share/s.json", scheme: "file", host: "srv_1", path: "/share/s.json"},
		{name: "posix two leading slashes", target: "//tmp/a b/qa#1.json", localPath: "//tmp/a b/qa#1.json",
			want: "file:////tmp/a%20b/qa%231.json", scheme: "file", path: "//tmp/a b/qa#1.json"},
		{name: "posix three leading slashes are not an authority", target: "///tmp/qa.json", localPath: "///tmp/qa.json",
			want: "file://///tmp/qa.json", scheme: "file", path: "///tmp/qa.json"},
		{name: "oci layout, posix two leading slashes", target: "oci-dir://tmp/lay out", want: "oci-dir:////tmp/lay%20out",
			scheme: "oci-dir", path: "//tmp/lay out"},
		{name: "oci layout, windows extended-length", target: `oci-dir:\\?\C:\qa\l#1`, windows: true,
			want: "oci-dir:C:/qa/l%231", scheme: "oci-dir", opaque: "C:/qa/l%231"},
		{name: "oci layout, windows UNC", target: `oci-dir:\\srv\share\l#1`, windows: true,
			want: "oci-dir://srv/share/l%231", scheme: "oci-dir", host: "srv", path: "/share/l#1"},

		{name: "registry tag", target: "alpine:3.19", want: "alpine:3.19", scheme: "alpine", opaque: "3.19"},
		{name: "registry digest", target: "mirror.gcr.io/library/ubuntu@sha256:2edb", want: "mirror.gcr.io/library/ubuntu@sha256:2edb",
			path: "mirror.gcr.io/library/ubuntu@sha256:2edb"},
		{name: "registry port", target: "localhost:5000/a/b:1", want: "localhost:5000/a/b:1", scheme: "localhost", opaque: "5000/a/b:1"},
		{name: "registry on windows", target: "alpine:3.19", windows: true, want: "alpine:3.19", scheme: "alpine", opaque: "3.19"},

		{name: "oci layout", target: "oci-dir:out/my layout#1", want: "oci-dir:out/my%20layout%231",
			scheme: "oci-dir", opaque: "out/my%20layout%231"},
		{name: "oci layout on a windows drive", target: `oci-dir:C:\qa\my layout#1`, windows: true,
			want: "oci-dir:C:/qa/my%20layout%231", scheme: "oci-dir", opaque: "C:/qa/my%20layout%231"},
		{name: "docker archive", target: "docker-archive:/tmp/a b.tar", want: "docker-archive:/tmp/a%20b.tar",
			scheme: "docker-archive", path: "/tmp/a b.tar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := targetLocationURIFor(tc.target, tc.localPath, tc.windows)
			if got != tc.want {
				t.Fatalf("uri = %q, want %q", got, tc.want)
			}
			u, err := url.Parse(got)
			if err != nil {
				t.Fatalf("%q does not parse: %v", got, err)
			}
			if u.Scheme != tc.scheme || u.Host != tc.host || u.Path != tc.path || u.Opaque != tc.opaque || u.Fragment != "" || u.RawQuery != "" {
				t.Errorf("%q parses to scheme %q host %q path %q opaque %q query %q fragment %q; want scheme %q host %q path %q opaque %q and no query or fragment",
					got, u.Scheme, u.Host, u.Path, u.Opaque, u.RawQuery, u.Fragment, tc.scheme, tc.host, tc.path, tc.opaque)
			}
		})
	}
}

// All four run-level results point at the same place: the not-evaluated
// result of a catalog skip, the frozen-data result, the inventory-scope
// result and the assessment-scope result. One of them left on the raw target
// would be the defect again for that rule alone.
func TestSARIF_EveryRunLevelResultUsesTheTargetURI(t *testing.T) {
	cov := Coverage{
		Keys: []CoverageRecord{
			{Ecosystem: "Alpine:v3.19", Packages: 1, Evaluated: 1, State: CoverageFrozen, FrozenSince: "2026-08-01"},
		},
		InventoryScope: &InventoryScopeRecord{ApplicationPackages: ScopeNotRead},
	}
	cat := cyclonedx.Stats{Components: 2, Cataloged: 1, SkippedNoVersion: 1}
	const path = "out/my sbom #1.json"
	const want = "out/my%20sbom%20%231.json"
	// The message still names the target as it was typed.
	var buf bytes.Buffer
	if _, err := SARIF(&buf, matcher.Result{}, cat, nil, "sbom:"+path, path, "v0", EOLStatus{}, cov); err != nil {
		t.Fatal(err)
	}
	var doc sarifDocument
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range doc.Runs[0].Results {
		if len(r.Locations) != 1 {
			t.Fatalf("%s has %d locations", r.RuleID, len(r.Locations))
		}
		got[r.RuleID] = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
	}
	for _, rule := range []string{notEvaluatedRuleID, frozenDataRuleID, inventoryScopeRuleID, assessmentScopeRuleID} {
		if got[rule] != want {
			t.Errorf("%s location = %q, want %q", rule, got[rule], want)
		}
	}
	if len(got) != 4 {
		t.Errorf("results = %v, want the four run-level rules", got)
	}
}

// A target with no safe file URI gets no location on its run-level results
// (QA 2026-12-08). The first version wrote a placeholder there, `target` or
// `sbom` or `image` or the ecosystem key, and a placeholder is a relative
// path: scanned beside a file named `target`, the link opened that file.
// The statements stay, as results and as notifications, and the run says in
// a notification of its own why they point nowhere.
func TestSARIF_UnnameableTargetGetsNoLocation(t *testing.T) {
	cov := Coverage{
		Keys:           []CoverageRecord{{Ecosystem: "Alpine:v3.19", Packages: 1, Evaluated: 1, State: CoverageFrozen, FrozenSince: "2026-08-01"}},
		InventoryScope: &InventoryScopeRecord{ApplicationPackages: ScopeNotRead},
	}
	cat := cyclonedx.Stats{Components: 2, Cataloged: 1, SkippedNoVersion: 1}
	path := strings.Join([]string{"", "", "?", "C:", "d", "bill.cdx.json."}, string(rune(92)))
	render := func(localPath string) (sarifDocument, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if _, err := SARIF(&buf, matcher.Result{}, cat, nil, path, localPath, "v0", EOLStatus{}, cov); err != nil {
			t.Fatal(err)
		}
		var doc sarifDocument
		var raw map[string]any
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		return doc, raw
	}
	notes := func(doc sarifDocument) []string {
		var out []string
		for _, n := range doc.Runs[0].Invocations[0].ToolExecutionNotifications {
			out = append(out, n.Level+": "+n.Message.Text)
		}
		return out
	}

	located, _ := render(path)
	doc, raw := render(NoFileLocation)
	rules := map[string]bool{}
	for i, r := range doc.Runs[0].Results {
		rules[r.RuleID] = true
		if len(r.Locations) != 0 {
			t.Errorf("%s has the location %+v; want none", r.RuleID, r.Locations)
		}
		// Left out, not written as an empty list or null.
		if _, has := raw["runs"].([]any)[0].(map[string]any)["results"].([]any)[i].(map[string]any)["locations"]; has {
			t.Errorf("%s carries a locations property", r.RuleID)
		}
		// The statement itself is what it was.
		if r.Message.Text != located.Runs[0].Results[i].Message.Text || r.Level != located.Runs[0].Results[i].Level {
			t.Errorf("%s: message or level changed with the location", r.RuleID)
		}
	}
	for _, rule := range []string{notEvaluatedRuleID, frozenDataRuleID, inventoryScopeRuleID, assessmentScopeRuleID} {
		if !rules[rule] {
			t.Errorf("the %s result is gone", rule)
		}
	}
	// Every notification of the located run is still there, and one more.
	got, before := notes(doc), notes(located)
	if len(got) != len(before)+1 || !reflect.DeepEqual(got[:len(before)], before) || got[len(before)] != "warning: "+noTargetLocationNote {
		t.Errorf("notifications = %q\nwant the located run's %q and the no-location warning", got, before)
	}
	for _, n := range before {
		if strings.Contains(n, "carry no location") {
			t.Errorf("a located run says its results have no location: %q", n)
		}
	}
}

// scancmd warns on stderr only when the run has a result about the target,
// so the predicate it asks must agree with what the renderer writes: a
// result without a location exists exactly when the predicate says so.
func TestSARIFHasTargetResults_AgreesWithTheRenderer(t *testing.T) {
	alpine := []CoverageRecord{{Ecosystem: "Alpine:v3.19", Packages: 1, Evaluated: 1, State: CoverageLive}}
	for name, tc := range map[string]struct {
		cat  cyclonedx.Stats
		cov  Coverage
		want bool // stated, so the two cannot be wrong together
	}{
		"nothing about the target": {cyclonedx.Stats{Components: 1, Cataloged: 1}, Coverage{Keys: []CoverageRecord{{Ecosystem: "npm", Packages: 1, Evaluated: 1, State: CoverageLive}}}, false},
		"no version":               {cyclonedx.Stats{Components: 1, SkippedNoVersion: 1}, Coverage{}, true},
		"no purl":                  {cyclonedx.Stats{Components: 1, SkippedNoPURL: 1}, Coverage{}, true},
		"frozen key":               {cyclonedx.Stats{Components: 1, Cataloged: 1}, Coverage{Keys: []CoverageRecord{{Ecosystem: "npm", Packages: 1, Evaluated: 1, State: CoverageFrozen, FrozenSince: "2026-08-01"}}}, true},
		"inventory scope":          {cyclonedx.Stats{Components: 1, Cataloged: 1}, Coverage{InventoryScope: &InventoryScopeRecord{ApplicationPackages: ScopeNotRead}}, true},
		"inventory read":           {cyclonedx.Stats{Components: 1, Cataloged: 1}, Coverage{InventoryScope: &InventoryScopeRecord{ApplicationPackages: ScopeRead}}, false},
		"assessment scope":         {cyclonedx.Stats{Components: 1, Cataloged: 1}, Coverage{Keys: alpine}, true},
	} {
		var buf bytes.Buffer
		if _, err := SARIF(&buf, matcher.Result{}, tc.cat, nil, "t", NoFileLocation, "v0", EOLStatus{}, tc.cov); err != nil {
			t.Fatal(err)
		}
		var doc sarifDocument
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		unlocated, warned := 0, false
		for _, r := range doc.Runs[0].Results {
			if len(r.Locations) == 0 {
				unlocated++
			}
		}
		for _, inv := range doc.Runs[0].Invocations {
			for _, n := range inv.ToolExecutionNotifications {
				warned = warned || n.Message.Text == noTargetLocationNote
			}
		}
		if got := SARIFHasTargetResults(tc.cat, tc.cov); got != tc.want || got != (unlocated > 0) || got != warned {
			t.Errorf("%s: SARIFHasTargetResults = %v, the run has %d unlocated results and warned = %v; want %v for all three", name, got, unlocated, warned, tc.want)
		}
	}
}

// WindowsURIPath is the path a reader of the URI opens, which scancmd checks
// against the scanned file: a drive path or a UNC path, and nothing else.
func TestWindowsURIPath(t *testing.T) {
	for in, want := range map[string]string{
		`C:\d\s.json`:              `C:\d\s.json`,
		`c:/d/s.json`:              `c:\d\s.json`,
		`\\?\C:\d\s.json.`:         `C:\d\s.json.`,
		`\\.\C:\d\s.json`:          `C:\d\s.json`,
		`//?/C:/d/s.json`:          `C:\d\s.json`,
		`\\srv\share\s.json`:       `\\srv\share\s.json`,
		`\\?\UNC\srv\share\s.json`: `\\srv\share\s.json`,
		// No drive or server to open it by.
		`\\?\Volume{ab}\s.json`: "",
		`\\.\pipe\s`:            "",
		`\??\C:\d\s.json`:       "",
		`C:s.json`:              "",
		`\d\s.json`:             "",
		`d\s.json`:              "",
		`\\`:                    "",
		`\\\srv\share`:          "",
	} {
		got, ok := WindowsURIPath(in)
		if got != want || ok != (want != "") {
			t.Errorf("WindowsURIPath(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}
