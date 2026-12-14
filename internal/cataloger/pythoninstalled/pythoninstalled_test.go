package pythoninstalled

import "testing"

func TestIsMetadata(t *testing.T) {
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{"usr/lib/python3.11/site-packages/requests-2.20.0.dist-info/METADATA", true},
		{"usr/lib/python3/dist-packages/requests-2.21.0.egg-info/PKG-INFO", true},
		{"usr/local/lib/python3.12/site-packages/requests-2.22.0.egg-info", true},
		{"usr/lib64/python3.9/site-packages/x-1.dist-info/METADATA", true},
		{"usr/local/lib64/python3.9/site-packages/x-1.dist-info/METADATA", true},
		{"usr/lib/python3.11/site-packages/x-1.dist-info/RECORD", false},
		{"usr/lib/python3.11/site-packages/pip/_vendor/x-1.dist-info/METADATA", false},
		{"usr/lib/python2.7/site-packages/x-1.dist-info/METADATA", false},
		// A free-threaded build's directory (PEP 703), and what only looks
		// like one.
		{"usr/local/lib/python3.13t/site-packages/x-1.dist-info/METADATA", true},
		{"usr/lib/python3.13tools/site-packages/x-1.dist-info/METADATA", false},
		{"usr/lib/python3.13t-old/site-packages/x-1.dist-info/METADATA", false},
		{"usr/lib/python3t/site-packages/x-1.dist-info/METADATA", false},
		{"opt/venv/lib/python3.11/site-packages/x-1.dist-info/METADATA", false},
		{"usr/lib/python3.11/x-1.dist-info/METADATA", false},
		{"usr/lib/python3.11/site-packages/x-1.egg-info/METADATA", false},
		{"usr/lib/python3.11/site-packages/x-1.dist-info/PKG-INFO", false},
	} {
		if got := IsMetadata(tc.p); got != tc.want {
			t.Errorf("IsMetadata(%q) = %v, want %v", tc.p, got, tc.want)
		}
	}
}

func TestCatalog(t *testing.T) {
	const site = "usr/lib/python3.11/site-packages/"
	pkgs, stats := Catalog(map[string][]byte{
		site + "a-1.dist-info/METADATA":     []byte("Metadata-Version: 2.1\r\nName: A_b\r\nSummary: x\r\n  continued: Version: 9\r\nVersion: 1.0\r\nVersion: 2.0\r\n\r\nName: other\n"),
		site + "a_b-1.0.egg-info":           []byte("Name: a-b\nVersion: 1.0\n"),
		site + "nover-1.dist-info/METADATA": []byte("Name: nover\n\nVersion: 1\n"),
		site + "c-1.dist-info/RECORD":       []byte("Name: c\nVersion: 1\n"),
	})
	if stats.Components != 2 || stats.Cataloged != 1 || stats.SkippedNoVersion != 1 {
		t.Errorf("stats = %+v; want 2 components (a dist-info and an egg-info of one name and version are one), 1 cataloged, 1 without a version", stats)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "A_b" || pkgs[0].Version != "1.0" || pkgs[0].Ecosystem != "PyPI" || pkgs[0].PURL != "pkg:pypi/a_b@1.0" || len(pkgs[0].Locations) != 2 {
		t.Errorf("pkgs = %+v; want A_b 1.0 (first Version, continuation ignored, headers end at the blank line) with both locations", pkgs)
	}
}

// The anywhere rule admits the same interpreter directories as the fixed
// one: both are built on interpreterDir.
func TestIsMetadataAnywhere_FreeThreaded(t *testing.T) {
	for name, want := range map[string]bool{
		"opt/venv/lib/python3.13t/site-packages/x-1.dist-info/METADATA":  true,
		"opt/venv/lib/python3.13/site-packages/x-1.dist-info/METADATA":   true,
		"opt/venv/lib/python3.13tx/site-packages/x-1.dist-info/METADATA": false,
		"opt/venv/lib/python2.7/site-packages/x-1.dist-info/METADATA":    false,
	} {
		if got := IsMetadataAnywhere(name); got != want {
			t.Errorf("IsMetadataAnywhere(%q) = %v, want %v", name, got, want)
		}
	}
}
