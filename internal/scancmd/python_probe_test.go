package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// D178 (QA 2026-12-07, python-image/): the requests 2.20.0 wheel installed
// in an image's site-packages. Grype and Trivy reported its four CVEs; the
// image scan read PyPI as not-read and, under --fail-on-incomplete=any,
// exited 0.

const (
	pySite         = "usr/lib/python3.11/site-packages"
	pyRequestsMeta = "Metadata-Version: 2.1\nName: requests\nVersion: 2.20.0\nSummary: Python HTTP for Humans.\n\nrequests body\nName: not-a-header\n"
)

// pyProbeDB holds one PyPI advisory (requests below 2.31.0), rated, beside
// an osv provider declaring Alpine 3.19 and PyPI.
func pyProbeDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-j8r2-6x86-q33q", Kind: advisory.KindVulnerability, Database: "GHSA", Upstream: []string{"CVE-2023-32681"},
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "PyPI", Name: "requests",
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "2.3.0"}, {Fixed: "2.31.0"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19", "PyPI"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// pyLayeredImage writes a docker-archive of one layer per entry list, lowest
// first.
func pyLayeredImage(t *testing.T, layers ...[]p4Entry) string {
	t.Helper()
	var ls []v1.Layer
	for _, es := range layers {
		raw := p4Tar(t, es...)
		l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil })
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
	}
	img, err := mutate.AppendLayers(empty.Image, ls...)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference("scancmd-python:latest")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(path, ref, img); err != nil {
		t.Fatal(err)
	}
	return "docker-archive:" + path
}

type pyScan struct {
	code   int
	doc    probeDoc
	stderr string
	pypi   map[string]string // name@version -> first location path
}

func pyRun(t *testing.T, target string, opts Options) pyScan {
	t.Helper()
	opts.Output = "json"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), pyProbeDB(t), target, opts, &out, &errOut)
	var doc probeDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, errOut.String())
	}
	m := map[string]string{}
	for _, f := range doc.Findings {
		if f.Package.Ecosystem == "PyPI" && len(f.Package.Locations) > 0 {
			m[f.Package.Name+"@"+f.Package.Version] = f.Package.Locations[0].Path
		}
	}
	return pyScan{code, doc, errOut.String(), m}
}

func pyAlpine() []p4Entry {
	return []p4Entry{{name: osReleasePath, body: osReleaseAlpine319}, {name: apkDBPath, body: apkOneRecord}}
}

// The caller first: the wheel's METADATA in site-packages is a PyPI package,
// judged, located at its metadata file with its layer, and the strict gate
// now has something to say about it (exit 1 under --fail-on high).
func TestRun_D178_SitePackagesDistributionIsJudged(t *testing.T) {
	img := pyLayeredImage(t, append(pyAlpine(),
		p4Entry{name: pySite + "/requests-2.20.0.dist-info/METADATA", body: pyRequestsMeta},
		p4Entry{name: pySite + "/requests-2.20.0.dist-info/RECORD", body: "requests/__init__.py,,\n"},
		p4Entry{name: pySite + "/requests/__init__.py", body: "__version__ = '2.20.0'\n"},
	))
	r := pyRun(t, img, Options{FailOn: &bandHigh, FailOnIncomplete: true})
	if r.code != 1 || r.pypi["requests@2.20.0"] != pySite+"/requests-2.20.0.dist-info/METADATA" {
		t.Fatalf("exit=%d pypi findings=%v; want 1 and requests 2.20.0 at its METADATA\n%s", r.code, r.pypi, r.stderr)
	}
	for _, f := range r.doc.Findings {
		if f.Package.Name == "requests" && (f.Package.PURL != "pkg:pypi/requests@2.20.0" || f.Package.Locations[0].LayerDigest == "") {
			t.Errorf("requests package = %+v; want its purl and layer", f.Package)
		}
	}
	if state, roots, ok := r.doc.scopeOf("PyPI"); !ok || state != "read" || len(roots) != 0 {
		t.Errorf("applicationScope PyPI = %q %v (present %v); want read and no roots (D180: the record reaches the whole image)", state, roots, ok)
	}
	if !strings.Contains(r.stderr, "Python packages in any python3 site-packages or dist-packages directory") {
		t.Errorf("stderr does not say the site directories were read:\n%s", r.stderr)
	}
}

// The other spellings of an installed distribution and of a site directory:
// an egg-info directory's PKG-INFO, a single-file egg-info, Debian's
// dist-packages and python3 without a minor, /usr/local; and, since D180, a
// copy a package carries beneath a site directory and a virtual environment
// outside the standard prefixes. Python 2 is still not a distribution this
// reads.
func TestRun_D178_SiteDirectorySpellings(t *testing.T) {
	meta := func(n, v string) string { return "Metadata-Version: 1.1\nName: " + n + "\nVersion: " + v + "\n\n" }
	img := pyLayeredImage(t, append(pyAlpine(),
		p4Entry{name: "usr/lib/python3/dist-packages/requests-2.21.0.egg-info/PKG-INFO", body: meta("requests", "2.21.0")},
		p4Entry{name: "usr/local/lib/python3.12/site-packages/requests-2.22.0.egg-info", body: meta("requests", "2.22.0")},
		p4Entry{name: "usr/lib64/python3.9/site-packages/requests-2.23.0.dist-info/METADATA", body: meta("Requests", "2.23.0")},
		p4Entry{name: pySite + "/pip/_vendor/requests-2.24.0.dist-info/METADATA", body: meta("requests", "2.24.0")},
		p4Entry{name: "opt/venv/lib/python3.11/site-packages/requests-2.25.0.dist-info/METADATA", body: meta("requests", "2.25.0")},
		p4Entry{name: "usr/lib/python2.7/site-packages/requests-2.26.0.dist-info/METADATA", body: meta("requests", "2.26.0")},
	))
	r := pyRun(t, img, Options{})
	want := map[string]string{
		"requests@2.21.0": "usr/lib/python3/dist-packages/requests-2.21.0.egg-info/PKG-INFO",
		"requests@2.22.0": "usr/local/lib/python3.12/site-packages/requests-2.22.0.egg-info",
		"Requests@2.23.0": "usr/lib64/python3.9/site-packages/requests-2.23.0.dist-info/METADATA",
		"requests@2.24.0": pySite + "/pip/_vendor/requests-2.24.0.dist-info/METADATA",
		"requests@2.25.0": "opt/venv/lib/python3.11/site-packages/requests-2.25.0.dist-info/METADATA",
	}
	if len(r.pypi) != len(want) {
		t.Fatalf("pypi findings = %v; want exactly %v", r.pypi, want)
	}
	for k, v := range want {
		if r.pypi[k] != v {
			t.Errorf("%s at %q; want %q", k, r.pypi[k], v)
		}
	}
}

// D162's line: a distribution an OS package installed is that package's
// files, judged by the distro's advisories, and is not reported again as
// PyPI. The same wheel pip-installed beside it is.
func TestRun_D178_OSOwnedDistributionIsNotListedTwice(t *testing.T) {
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:py3-requests\nV:2.20.0-r0\nA:noarch\no:py3-requests\n" +
		"F:usr/lib/python3.11/site-packages/requests-2.20.0.dist-info\nR:METADATA\n\n"
	img := pyLayeredImage(t, []p4Entry{
		{name: osReleasePath, body: osReleaseAlpine319},
		{name: apkDBPath, body: apkDB},
		{name: pySite + "/requests-2.20.0.dist-info/METADATA", body: pyRequestsMeta},
		{name: "usr/local/lib/python3.11/site-packages/requests-2.20.0.dist-info/METADATA", body: pyRequestsMeta},
	})
	r := pyRun(t, img, Options{})
	var paths []string
	for _, f := range r.doc.Findings {
		if f.Package.Ecosystem == "PyPI" {
			for _, l := range f.Package.Locations {
				paths = append(paths, l.Path)
			}
		}
	}
	if len(paths) != 1 || paths[0] != "usr/local/lib/python3.11/site-packages/requests-2.20.0.dist-info/METADATA" {
		t.Errorf("PyPI finding locations = %v; want only the pip-installed copy in usr/local", paths)
	}
	if state, _, _ := r.doc.scopeOf("PyPI"); state != "read" {
		t.Errorf("PyPI scope = %q; want read", state)
	}
}

// Layers decide what is installed: a later layer's whiteout removes the
// distribution, and an upgrade in a later layer replaces it.
func TestRun_D178_LayersDecideWhatIsInstalled(t *testing.T) {
	base := append(pyAlpine(), p4Entry{name: pySite + "/requests-2.20.0.dist-info/METADATA", body: pyRequestsMeta})
	removed := pyRun(t, pyLayeredImage(t, base, []p4Entry{{name: pySite + "/.wh.requests-2.20.0.dist-info"}}), Options{})
	if len(removed.pypi) != 0 {
		t.Errorf("whited out: pypi findings = %v; want none", removed.pypi)
	}
	if state, _, _ := removed.doc.scopeOf("PyPI"); state != "none" {
		t.Errorf("whited out: PyPI scope = %q; want none", state)
	}
	opaque := pyRun(t, pyLayeredImage(t, base, []p4Entry{{name: pySite + "/.wh..wh..opq"}}), Options{})
	if len(opaque.pypi) != 0 {
		t.Errorf("opaque directory: pypi findings = %v; want none", opaque.pypi)
	}
	upgraded := pyRun(t, pyLayeredImage(t, base, []p4Entry{
		{name: pySite + "/.wh.requests-2.20.0.dist-info"},
		{name: pySite + "/requests-2.32.0.dist-info/METADATA", body: "Name: requests\nVersion: 2.32.0\n\n"},
	}), Options{})
	if len(upgraded.pypi) != 0 || upgraded.doc.Summary.Components != 2 {
		t.Errorf("upgraded: pypi findings = %v components = %d; want none (2.32.0 is fixed) and 2 components", upgraded.pypi, upgraded.doc.Summary.Components)
	}
}

// A METADATA without a version is a counted skip (D36), so the target gate
// sees it, never a silent drop.
func TestRun_D178_MetadataWithoutAVersionIsACountedSkip(t *testing.T) {
	img := pyLayeredImage(t, append(pyAlpine(),
		p4Entry{name: pySite + "/broken-0.dist-info/METADATA", body: "Metadata-Version: 2.1\nName: broken\n\n"}))
	r := pyRun(t, img, Options{FailOnIncomplete: true, FailOnIncompleteTarget: true})
	if r.code != 2 {
		t.Errorf("exit = %d; want 2 (a distribution with no version is a target incompleteness)\n%s", r.code, r.stderr)
	}
}
