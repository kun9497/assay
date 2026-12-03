package scancmd

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/dpkgdb"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/source"
)

func sourceFile(s string) source.FileFromLayer { return source.FileFromLayer{Data: []byte(s)} }

// QA 2026-12-03 I5. A local dpkg diversion moves the distro's lodash to
// package.json.distrib and the administrator's own 4.17.20 sits at the
// original path. The scan judged 4.17.20 -- correctly -- but reported it as
// owned by the distro package whose list names the original path, so a
// reader was told the finding was the OS vendor's to fix.

const (
	qaLodashPath   = "usr/lib/node_modules/lodash/package.json"
	qaBundleStatus = "Package: qa-bundle\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\nDescription: QA npm bundle\n\n"
)

func lodashManifest(v string) string { return `{"name":"lodash","version":"` + v + `"}` }

func diversionImage(diversions string, list string) map[string]string {
	files := map[string]string{
		osReleasePath:                      "ID=debian\nVERSION_ID=12\n",
		dpkgDBPath:                         qaBundleStatus,
		qaLodashPath:                       lodashManifest("4.17.20"),
		"var/lib/dpkg/info/qa-bundle.list": list,
	}
	if diversions != "" {
		files[dpkgdb.DiversionsPath] = diversions
		files[qaLodashPath+".distrib"] = lodashManifest("4.17.21")
	}
	return files
}

// The caller's test, through Run: the QA's three images.
func TestRun_ALocallyDivertedFileIsNotTheListingPackages(t *testing.T) {
	db := ecosDB(t, []string{"Debian:12", "npm"},
		ecoAdv{"npm", "GHSA-qa00-0000-0001", "CVE-2031-9401", "lodash", "4.17.21"})
	listed := "/" + qaLodashPath + "\n"
	local := "/" + qaLodashPath + "\n/" + qaLodashPath + ".distrib\n:\n"
	for _, tc := range []struct {
		name      string
		files     map[string]string
		wantOwner string
	}{
		{"normal", diversionImage("", listed), "qa-bundle"},
		{"local diversion", diversionImage(local, listed), ""},
		{"unlisted", diversionImage(local, "/usr/share/doc/qa-bundle/LICENSE\n"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, doc, stderr := runImage(t, db, tc.files, Options{FailOnUnknown: true})
			var lodash []pkgmeta.Owner
			found := false
			for _, f := range doc.Findings {
				if f.Package.Name != "lodash" {
					continue
				}
				found = true
				if f.Package.Version != "4.17.20" {
					t.Errorf("lodash %s judged, want the 4.17.20 at the original path", f.Package.Version)
				}
				for _, l := range f.Package.Locations {
					if l.OwnedBy != nil {
						lodash = append(lodash, pkgmeta.Owner{Name: l.OwnedBy.Name, Version: l.OwnedBy.Version})
					}
				}
			}
			if code != 1 || !found {
				t.Fatalf("exit=%d lodash found=%v, want exit 1 and the 4.17.20 finding (stderr: %s)", code, found, stderr)
			}
			switch {
			case tc.wantOwner == "" && len(lodash) != 0:
				t.Errorf("ownedBy = %+v, want none: the file at a locally diverted path is the administrator's", lodash)
			case tc.wantOwner != "" && (len(lodash) == 0 || lodash[0].Name != tc.wantOwner):
				t.Errorf("ownedBy = %+v, want %s", lodash, tc.wantOwner)
			}
		})
	}
}

// The helper's branches the scan cannot all reach through the npm probe: a
// diversion BY a package keeps that package's file at the original, the
// diverted-to path is the listing package's, and a diversions file that
// does not read owns nothing to any dpkg list.
func TestFileOwners_DiversionsDecideDpkgOwnership(t *testing.T) {
	pkgs := []pkgmeta.Package{
		{Name: "orig", Version: "1", Type: "deb"},
		{Name: "diverter", Version: "2", Type: "deb"},
	}
	// The diverter's list is read FIRST, as sorted names put it ("diverter"
	// < "orig"), so the diverted-to path cannot be answered by whichever
	// list happened to come first.
	build := func(diversions string) *fileOwners {
		o := newFileOwners(nil)
		if diversions != "-" {
			o.fromDiversions([]byte(diversions))
		}
		o.addList("var/lib/dpkg/info/diverter.list", sourceFile("/usr/bin/tool\n"), pkgs)
		o.addList("var/lib/dpkg/info/orig.list", sourceFile("/usr/bin/tool\n/usr/bin/plain\n"), pkgs)
		return o
	}
	owner := func(o *fileOwners, p string) string {
		if ow, ok := o.lookup(p, ""); ok {
			return ow.Name
		}
		return ""
	}
	byPkg := build("/usr/bin/tool\n/usr/bin/tool.distrib\ndiverter\n")
	for p, want := range map[string]string{"usr/bin/tool": "diverter", "usr/bin/tool.distrib": "orig", "usr/bin/plain": "orig"} {
		if got := owner(byPkg, p); got != want {
			t.Errorf("diverted by a package: %s owned by %q, want %q", p, got, want)
		}
	}
	local := build("/usr/bin/tool\n/usr/bin/tool.distrib\n:\n")
	// Under a local diversion both packages' copies of tool go to
	// tool.distrib: which one is there cannot be told, so neither owns it.
	for p, want := range map[string]string{"usr/bin/tool": "", "usr/bin/tool.distrib": "", "usr/bin/plain": "orig"} {
		if got := owner(local, p); got != want {
			t.Errorf("local diversion: %s owned by %q, want %q", p, got, want)
		}
	}
	// One listing package under a local diversion: its file is the one at
	// tool.distrib.
	single := newFileOwners(nil)
	single.fromDiversions([]byte("/usr/bin/tool\n/usr/bin/tool.distrib\n:\n"))
	single.addList("var/lib/dpkg/info/orig.list", sourceFile("/usr/bin/tool\n"), pkgs)
	if got, want := owner(single, "usr/bin/tool.distrib"), "orig"; got != want {
		t.Errorf("local diversion, one lister: tool.distrib owned by %q, want %q", got, want)
	}
	if got := owner(single, "usr/bin/tool"); got != "" {
		t.Errorf("local diversion, one lister: tool owned by %q, want none", got)
	}
	none := build("-")
	if got := owner(none, "usr/bin/tool"); got == "" {
		t.Errorf("no diversions file: usr/bin/tool owned by nobody, want a listing package")
	}
	broken := build("/usr/bin/tool\n/usr/bin/tool.distrib\n")
	for _, p := range []string{"usr/bin/tool", "usr/bin/plain"} {
		if got := owner(broken, p); got != "" {
			t.Errorf("unreadable diversions: %s owned by %q, want none -- which list a diversion moved cannot be told", p, got)
		}
	}
}

func TestParseDiversions(t *testing.T) {
	ds, err := dpkgdb.ParseDiversions(strings.NewReader("/a\n/a.distrib\n:\n/b\n/b.real\npkg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 || ds[0] != (dpkgdb.Diversion{From: "/a", To: "/a.distrib"}) || ds[1] != (dpkgdb.Diversion{From: "/b", To: "/b.real", By: "pkg"}) {
		t.Errorf("diversions = %+v", ds)
	}
	for _, bad := range []string{"/a\n/a.distrib\n", "/a\n\n:\n"} {
		if _, err := dpkgdb.ParseDiversions(strings.NewReader(bad)); err == nil {
			t.Errorf("%q parsed; dpkg refuses a record that is not three lines", bad)
		}
	}
}
