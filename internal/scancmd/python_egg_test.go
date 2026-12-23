package scancmd

import (
	"testing"

	"github.com/kun9497/assay/internal/cataloger/pythoninstalled"
)

// A distribution setuptools installed as an egg DIRECTORY keeps its metadata
// at <x>.egg/EGG-INFO/PKG-INFO. It was read by neither rule and counted by
// none: requests 2.20.0 installed so was no package and no finding, exit 0,
// where the same metadata as a dist-info is one.
func TestRun_EggDirectoriesAreRead(t *testing.T) {
	const venv = "opt/venv/lib/python3.11/site-packages"
	meta := func(v string) string { return "Metadata-Version: 2.1\nName: requests\nVersion: " + v + "\n\n" }
	img := pyLayeredImage(t, append(pyAlpine(),
		p4Entry{name: pySite + "/requests-2.20.0-py3.11.egg/EGG-INFO/PKG-INFO", body: meta("2.20.0")},
		p4Entry{name: pySite + "/requests-2.20.0-py3.11.egg/EGG-INFO/requires.txt", body: "urllib3\n"},
		// One built for a platform, which is why it is a directory.
		p4Entry{name: "usr/local/lib/python3.9/site-packages/requests-2.21.0-py3.9-linux-x86_64.egg/EGG-INFO/PKG-INFO", body: meta("2.21.0")},
		p4Entry{name: venv + "/requests-2.22.0-py3.11.egg/EGG-INFO/PKG-INFO", body: meta("2.22.0")},
		// Not one of these is an installed egg this reads.
		p4Entry{name: "usr/lib/python2.7/site-packages/requests-2.26.0-py2.7.egg/EGG-INFO/PKG-INFO", body: meta("2.26.0")},
		p4Entry{name: venv + "/requests-2.27.0-py3.11.egg", body: meta("2.27.0")},
		p4Entry{name: venv + "/requests-2.28.0/EGG-INFO/PKG-INFO", body: meta("2.28.0")},
		p4Entry{name: venv + "/requests-2.29.0-py3.11.egg/PKG-INFO", body: meta("2.29.0")},
		p4Entry{name: venv + "/requests-2.30.0-py3.11.egg/requests/PKG-INFO", body: meta("2.30.0")},
	))
	r := pyRun(t, img, Options{FailOn: &bandHigh})
	want := map[string]string{
		"requests@2.20.0": pySite + "/requests-2.20.0-py3.11.egg/EGG-INFO/PKG-INFO",
		"requests@2.21.0": "usr/local/lib/python3.9/site-packages/requests-2.21.0-py3.9-linux-x86_64.egg/EGG-INFO/PKG-INFO",
		"requests@2.22.0": venv + "/requests-2.22.0-py3.11.egg/EGG-INFO/PKG-INFO",
	}
	if r.code != 1 {
		t.Errorf("exit = %d, want 1\n%s", r.code, r.stderr)
	}
	if len(r.pypi) != len(want) {
		t.Errorf("PyPI findings = %v, want exactly %v", r.pypi, want)
	}
	for k, v := range want {
		if r.pypi[k] != v {
			t.Errorf("%s at %q, want %q", k, r.pypi[k], v)
		}
	}
	// The zipped egg is not read, and still nothing says so.
	if r.doc.Summary.Components != 4 {
		t.Errorf("components = %d, want the apk and three eggs", r.doc.Summary.Components)
	}
}

// An egg the distribution packages is the distribution's to judge, in a
// standard site directory and outside one, as every other shape is.
func TestRun_AnOSOwnedEggIsLeftToTheOSInventory(t *testing.T) {
	const venv = "opt/venv/lib/python3.11/site-packages"
	const egg = "/requests-2.20.0-py3.11.egg/EGG-INFO"
	img := pyLayeredImage(t, []p4Entry{
		{name: osReleasePath, body: osReleaseAlpine319},
		{name: apkDBPath, body: "P:py3-requests\nV:2.20.0-r0\nA:noarch\no:py3-requests\nF:" + pySite + egg + "\nR:PKG-INFO\nF:" + venv + egg + "\nR:PKG-INFO\n\n"},
		{name: pySite + egg + "/PKG-INFO", body: pyRequestsMeta},
		{name: venv + egg + "/PKG-INFO", body: pyRequestsMeta},
	})
	r := pyRun(t, img, Options{})
	if len(r.pypi) != 0 || r.doc.Summary.Components != 1 {
		t.Errorf("PyPI findings = %v, components = %d; want none and the apk alone", r.pypi, r.doc.Summary.Components)
	}
	if state, _, _ := r.doc.scopeOf("PyPI"); state != "read" {
		t.Errorf("PyPI scope = %q, want read", state)
	}
}

// Two metadata files of one distribution in one directory are one package:
// an egg is installed in the directory that holds the .egg, not in itself.
func TestEggAndEggInfoInOneDirectoryAreOnePackage(t *testing.T) {
	pkgs, stats := pythoninstalled.Catalog(map[string][]byte{
		pySite + "/requests-2.20.0-py3.11.egg/EGG-INFO/PKG-INFO": []byte(pyRequestsMeta),
		pySite + "/requests-2.20.0.dist-info/METADATA":           []byte(pyRequestsMeta),
	})
	if len(pkgs) != 1 || len(pkgs[0].Locations) != 2 || stats.Components != 1 {
		t.Errorf("packages = %+v, stats = %+v; want one package at two locations", pkgs, stats)
	}
}
