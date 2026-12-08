package report

import (
	"bytes"
	"encoding/json"
	"net/url"
	"runtime"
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
		// The e43f00f cross-check: under the prefix a trailing dot or space is
		// part of the name, and no file URI opens that file in every reader.
		// "" sends the renderer to its placeholder.
		{name: "windows extended-length, trailing dot", target: `\\?\C:\d\bill.cdx.json.`, localPath: `\\?\C:\d\bill.cdx.json.`, windows: true, want: ""},
		{name: "windows extended-length, trailing space", target: `\\?\C:\d\bill.cdx.json `, localPath: `\\?\C:\d\bill.cdx.json `, windows: true, want: ""},
		{name: "windows extended-length, dotted directory", target: `\\?\C:\d.\bill.cdx.json`, localPath: `\\?\C:\d.\bill.cdx.json`, windows: true, want: ""},
		{name: "windows extended-length, device name", target: `\\?\C:\d\nul.json`, localPath: `\\?\C:\d\nul.json`, windows: true, want: ""},
		{name: "windows extended-length, COM port name", target: `\\?\C:\d\com1`, localPath: `\\?\C:\d\com1`, windows: true, want: ""},
		{name: "windows extended-length UNC, trailing dot", target: `\\?\UNC\srv\share\s.`, localPath: `\\?\UNC\srv\share\s.`, windows: true, want: ""},
		{name: "oci layout, windows extended-length, trailing dot", target: `oci-dir:\\?\C:\qa\layout.`, windows: true, want: ""},
		// Names that only look like them.
		{name: "windows extended-length, a name that starts like a device", target: `\\?\C:\d\console.json`, localPath: `\\?\C:\d\console.json`, windows: true,
			want: "file:///C:/d/console.json", scheme: "file", path: "/C:/d/console.json"},
		{name: "windows extended-length, COM with no digit", target: `\\?\C:\d\comx`, localPath: `\\?\C:\d\comx`, windows: true,
			want: "file:///C:/d/comx", scheme: "file", path: "/C:/d/comx"},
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

// A target with no file URI still gets a location on every run-level result:
// the placeholder each uses for a target with no name, never the raw path.
func TestSARIF_UnnameableTargetGetsThePlaceholders(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the path is unnameable under Windows' rules only")
	}
	cov := Coverage{
		Keys:           []CoverageRecord{{Ecosystem: "Alpine:v3.19", Packages: 1, Evaluated: 1, State: CoverageFrozen, FrozenSince: "2026-08-01"}},
		InventoryScope: &InventoryScopeRecord{ApplicationPackages: ScopeNotRead},
	}
	cat := cyclonedx.Stats{Components: 2, Cataloged: 1, SkippedNoVersion: 1}
	path := strings.Join([]string{"", "", "?", "C:", "d", "bill.cdx.json."}, string(rune(92)))
	var buf bytes.Buffer
	if _, err := SARIF(&buf, matcher.Result{}, cat, nil, path, path, "v0", EOLStatus{}, cov); err != nil {
		t.Fatal(err)
	}
	var doc sarifDocument
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{notEvaluatedRuleID: "sbom", frozenDataRuleID: "Alpine:v3.19", inventoryScopeRuleID: "image", assessmentScopeRuleID: "target"}
	for _, r := range doc.Runs[0].Results {
		if got := r.Locations[0].PhysicalLocation.ArtifactLocation.URI; got != want[r.RuleID] {
			t.Errorf("%s location = %q, want the placeholder %q", r.RuleID, got, want[r.RuleID])
		}
	}
	if len(doc.Runs[0].Results) != 4 {
		t.Errorf("%d results, want the four run-level rules", len(doc.Runs[0].Results))
	}
}
