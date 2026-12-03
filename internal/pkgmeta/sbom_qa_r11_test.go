package pkgmeta

import "testing"

// F2: both source rpm architectures, and nothing else.
func TestIsSourceRPMArch(t *testing.T) {
	for arch, want := range map[string]bool{"src": true, "nosrc": true, "x86_64": false, "noarch": false, "": false, "SRC": false, "source": false} {
		if got := IsSourceRPMArch(arch); got != want {
			t.Errorf("IsSourceRPMArch(%q) = %v, want %v", arch, got, want)
		}
	}
}

// F2: the purl reader skips a nosrc package as it skips a src one, and a
// nosrc upstream names the source.
func TestResolveDistroPURL_NoSrc(t *testing.T) {
	for _, raw := range []string{"pkg:rpm/rocky/openssl@1.1.1k-1.el8?arch=nosrc&distro=rocky-8", "pkg:rpm/rocky/openssl@1.1.1k-1.el8?arch=src&distro=rocky-8"} {
		p, err := ParsePURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if res := ResolveDistroPURL(p, "", "", false); !res.Skip {
			t.Errorf("%s: not skipped", raw)
		}
	}
	p, err := ParsePURL("pkg:rpm/rocky/openssl-libs@1.1.1k-1.el8?arch=x86_64&distro=rocky-8&upstream=openssl-1.1.1k-1.el8.nosrc.rpm")
	if err != nil {
		t.Fatal(err)
	}
	res := ResolveDistroPURL(p, "", "", false)
	if res.Skip || res.Source == nil || *res.Source != (SourcePackage{Name: "openssl", Version: "1.1.1k-1.el8"}) {
		t.Errorf("nosrc upstream: skip %v source %+v; want openssl 1.1.1k-1.el8", res.Skip, res.Source)
	}
}

// B7: the epoch qualifier reaches a version taken from component.version.
func TestResolveDistroPURL_EpochOnComponentVersion(t *testing.T) {
	for _, tt := range []struct{ purl, component, want string }{
		{"pkg:rpm/redhat/mod_ssl?arch=x86_64&epoch=1", "2.4.62-1.el9", "1:2.4.62-1.el9"},
		{"pkg:rpm/redhat/mod_ssl?arch=x86_64&epoch=1", "1:2.4.62-1.el9", "1:2.4.62-1.el9"},
		{"pkg:rpm/redhat/mod_ssl?arch=x86_64&epoch=0", "2.4.62-1.el9", "2.4.62-1.el9"},
		{"pkg:rpm/redhat/mod_ssl?arch=x86_64", "2.4.62-1.el9", "2.4.62-1.el9"},
		{"pkg:rpm/redhat/mod_ssl?arch=x86_64&epoch=1", "", ""},
		{"pkg:deb/debian/dpkg?arch=amd64&epoch=2", "1.21.22", "2:1.21.22"},
		// an apk has no epoch; the qualifier is not read for it
		{"pkg:apk/alpine/musl?arch=x86_64&epoch=1", "1.2.4-r2", "1.2.4-r2"},
		// the purl's own @version still wins over component.version
		{"pkg:rpm/redhat/mod_ssl@2.4.62-1.el9?arch=x86_64&epoch=1", "9.9-9", "1:2.4.62-1.el9"},
	} {
		p, err := ParsePURL(tt.purl)
		if err != nil {
			t.Fatal(err)
		}
		if got := ResolveDistroPURL(p, tt.component, "", false).Version; got != tt.want {
			t.Errorf("%s with component.version %q: version %q, want %q", tt.purl, tt.component, got, tt.want)
		}
	}
}

// J5: only pkg:golang/stdlib is normalized.
func TestGoStdlibVersion(t *testing.T) {
	for _, tt := range []struct{ purl, version, want string }{
		{"pkg:golang/stdlib@1.21rc1", "1.21rc1", "1.21.0-rc.1"},
		{"pkg:golang/stdlib", "go1.21rc1", "1.21.0-rc.1"},
		{"pkg:golang/stdlib@1.20", "1.20", "1.20.0"},
		{"pkg:golang/stdlib@1.20.1", "1.20.1", "1.20.1"},
		{"pkg:golang/stdlib@go1.22beta1", "go1.22beta1", "1.22.0-beta.1"},
		{"pkg:golang/stdlib@devel", "devel", "devel"},
		{"pkg:golang/example.com/stdlib@1.21rc1", "1.21rc1", "1.21rc1"},
		{"pkg:golang/example.com/mod@1.21rc1", "1.21rc1", "1.21rc1"},
		// a namespace-less module that is not the toolchain
		{"pkg:golang/gopkg@1.21rc1", "1.21rc1", "1.21rc1"},
		{"pkg:npm/stdlib@1.21rc1", "1.21rc1", "1.21rc1"},
	} {
		p, err := ParsePURL(tt.purl)
		if err != nil {
			t.Fatal(err)
		}
		if got := GoStdlibVersion(p, tt.version); got != tt.want {
			t.Errorf("GoStdlibVersion(%s, %q) = %q, want %q", tt.purl, tt.version, got, tt.want)
		}
	}
}
