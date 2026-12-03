package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// QA 2026-12-02 C1, C2 and F8: what an image's identity and inventory are
// read from.

// ecoAdv is one advisory for ecosDB, under its own ecosystem.
type ecoAdv struct {
	eco, id, cve, pkg, fixed string
}

// ecosDB builds a database whose osv provider covers every ecosystem in ecos,
// so a scan mixing an OS and an npm inventory evaluates both halves.
func ecosDB(t *testing.T, ecos []string, advs ...ecoAdv) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range advs {
		if err := w.Put(advisory.Advisory{
			ID: a.id, Kind: advisory.KindVulnerability, Aliases: []string{a.cve}, Database: "TEST",
			Affected: []advisory.Affected{{
				Ecosystem: a.eco, Name: a.pkg,
				Ranges: []advisory.Range{{
					Type:   advisory.RangeEcosystem,
					Events: []advisory.Event{{Introduced: "0"}, {Fixed: a.fixed}},
				}},
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{
		Providers: map[string]store.Provenance{"osv": {Ecosystems: ecos}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// qaNpmPackage is one installed global npm package the D160 probe reads, so
// a scan has an evaluated application package beside its OS inventory: the
// shape that let an unkeyed OS inventory pass every gate.
const qaNpmPackagePath = "usr/lib/node_modules/qa-app/package.json"
const qaNpmPackage = `{"name":"qa-app","version":"1.0.0"}`

func runImage(t *testing.T, db string, files map[string]string, opts Options) (int, report.Document, string) {
	t.Helper()
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tarPath, files)
	opts.Output = "json"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, "docker-archive:"+tarPath, opts, &out, &errOut)
	var doc report.Document
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("decode: %v (stderr: %s)", err, errOut.String())
		}
	}
	return code, doc, errOut.String()
}

// C1, through Run: os-release(5) names /usr/lib/os-release as the file to
// read when /etc/os-release is missing. An image that ships only the vendor
// copy had read as having no distro, so dpkg's packages went unkeyed and,
// beside one evaluated npm package, the scan exited 0 under
// --fail-on-incomplete=target with its openssl finding gone.
func TestRun_UsrLibOSReleaseIsReadWhenEtcHasNone(t *testing.T) {
	db := ecosDB(t, []string{"Debian:12", "npm"},
		ecoAdv{"Debian:12", "DEBIAN-2031-0201", "CVE-2031-0201", "openssl", "99.0-1"})
	opts := Options{FailOnUnknown: true, FailOnIncomplete: true, FailOnIncompleteTarget: true}
	for _, at := range []string{osReleasePath, osReleaseFallbackPath} {
		t.Run(at, func(t *testing.T) {
			code, doc, stderr := runImage(t, db, map[string]string{
				at:               osReleaseDebian12Bookworm,
				dpkgDBPath:       dpkgOpensslAndGlibc,
				qaNpmPackagePath: qaNpmPackage,
			}, opts)
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (the openssl finding) (stderr: %s)", code, stderr)
			}
			if doc.Summary.NotEvaluated != 0 || doc.Summary.TargetIncomplete != 0 {
				t.Errorf("notEvaluated=%d targetIncomplete=%d, want 0/0: the dpkg inventory is keyed",
					doc.Summary.NotEvaluated, doc.Summary.TargetIncomplete)
			}
			found := false
			for _, f := range doc.Findings {
				if f.Package.Ecosystem == "Debian:12" && f.Package.Name == "openssl" {
					found = true
				}
			}
			if !found {
				t.Errorf("findings = %+v, want openssl under Debian:12", doc.Findings)
			}
		})
	}
}

// C1: when both files are there, /etc's wins -- os-release(5) says to use
// its data exclusively.
func TestRun_EtcOSReleaseWinsOverUsrLib(t *testing.T) {
	db := ecosDB(t, []string{"Debian:12", "Debian:11"},
		ecoAdv{"Debian:12", "DEBIAN-2031-0202", "CVE-2031-0202", "openssl", "99.0-1"})
	code, doc, stderr := runImage(t, db, map[string]string{
		osReleasePath:         osReleaseDebian12Bookworm,
		osReleaseFallbackPath: "ID=debian\nVERSION_ID=\"11\"\n",
		dpkgDBPath:            dpkgOpensslAndGlibc,
	}, Options{FailOnUnknown: true})
	if code != 1 || len(doc.Findings) == 0 {
		t.Fatalf("exit=%d findings=%d, want the Debian:12 finding /etc/os-release names (stderr: %s)",
			code, len(doc.Findings), stderr)
	}
	for _, f := range doc.Findings {
		if f.Package.Ecosystem != "Debian:12" {
			t.Errorf("finding keyed %q, want Debian:12 (etc/os-release), not usr/lib's Debian:11", f.Package.Ecosystem)
		}
	}
}

// C2, through Run: a Debian 12 image with no dpkg database and a one-record
// apk database. The apk record was keyed Debian:12, judged by the deb
// comparer and Debian's data, and with an npm package beside it the scan
// passed --fail-on-incomplete=target with Debian's inventory never read.
// Now the apk packages are reported as what they are -- not evaluated --
// and the missing dpkg database is the image's own incompleteness.
func TestRun_AForeignDatabaseIsNotJudgedAsTheImagesDistro(t *testing.T) {
	// An advisory the apk record WOULD match if it were keyed Debian:12:
	// busybox-binsh's source is busybox, and 1.36.1-r15 sorts below 99.
	db := ecosDB(t, []string{"Debian:12", "npm"},
		ecoAdv{"Debian:12", "DEBIAN-2031-0203", "CVE-2031-0203", "busybox", "99.0-1"})
	files := map[string]string{
		osReleasePath:    osReleaseDebian12Bookworm,
		apkDBPath:        apkOneRecord,
		qaNpmPackagePath: qaNpmPackage,
	}
	strict := Options{FailOnUnknown: true, FailOnIncomplete: true, FailOnIncompleteTarget: true}
	code, doc, stderr := runImage(t, db, files, strict)
	if code != 2 {
		t.Fatalf("exit = %d, want 2: Debian's own inventory was not read (stderr: %s)", code, stderr)
	}
	if len(doc.Findings) != 0 {
		t.Errorf("findings = %+v, want none: an apk record is not judged by Debian:12's data", doc.Findings)
	}
	if doc.Summary.TargetIncomplete == 0 {
		t.Errorf("targetIncomplete = 0, want the missing dpkg database counted")
	}
	var apk *report.SkippedRecord
	for i, s := range doc.Skipped {
		if s.Package.Name == "busybox-binsh" {
			apk = &doc.Skipped[i]
		}
	}
	if apk == nil {
		t.Fatalf("skipped = %+v, want the apk record listed as not evaluated", doc.Skipped)
	}
	if apk.Package.Ecosystem != "" || apk.Package.PURL != "" {
		t.Errorf("apk record keyed %q purl %q, want neither: it is not a Debian package",
			apk.Package.Ecosystem, apk.Package.PURL)
	}
	if len(apk.Package.Locations) != 1 || apk.Package.Locations[0].Path != "/"+apkDBPath {
		t.Errorf("apk record located at %+v, want the apk database it came from", apk.Package.Locations)
	}
	named := false
	for _, u := range doc.Unread {
		if u.Path == dpkgDBPath && strings.Contains(u.Reason, `reports itself as "debian"`) &&
			strings.Contains(u.Reason, "the apk database was read instead") {
			named = true
		}
	}
	if !named {
		t.Errorf("unread = %+v, want %s named with what was read instead", doc.Unread, dpkgDBPath)
	}
}

// C2's control: the image's own database read, with or without a stray
// second one, keeps its verdict (D170), and an image with no identity still
// reads its apk database keyed as before -- nothing there is foreign.
func TestCatalogFromImage_AForeignDatabaseOnlyWhenTheIdentityImpliesAnother(t *testing.T) {
	for _, tc := range []struct {
		name       string
		files      map[string]string
		wantEco    string
		wantNative bool
	}{
		{"debian identity, only apk", map[string]string{osReleasePath: osReleaseDebian12Bookworm, apkDBPath: apkOneRecord}, "", true},
		{"debian identity at usr/lib, only apk", map[string]string{osReleaseFallbackPath: osReleaseDebian12Bookworm, apkDBPath: apkOneRecord}, "", true},
		{"rhel identity, only apk", map[string]string{osReleasePath: osReleaseRHEL9, apkDBPath: apkOneRecord}, "", true},
		{"alpine identity, apk", map[string]string{osReleasePath: osReleaseAlpine319, apkDBPath: apkOneRecord}, "Alpine:v3.19", false},
		{"no identity, apk", map[string]string{apkDBPath: apkOneRecord}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := archImage(t, tc.files)
			target, _, _, err := catalogFromImage(context.Background(), "test-image", img)
			if err != nil {
				t.Fatal(err)
			}
			if len(target.Packages) != 1 || target.Packages[0].Type != "apk" {
				t.Fatalf("packages = %+v, want the one apk record", target.Packages)
			}
			if got := target.Packages[0].Ecosystem; got != tc.wantEco {
				t.Errorf("ecosystem = %q, want %q", got, tc.wantEco)
			}
			native := false
			for _, u := range img.Unresolved() {
				if strings.Contains(u.Reason, "package database is not in the image") {
					native = true
				}
			}
			if native != tc.wantNative {
				t.Errorf("unresolved = %+v, want the missing native database named: %v", img.Unresolved(), tc.wantNative)
			}
		})
	}
}

// F8: an apk package is located at the database the scan read, not at
// /lib/apk/db/installed whichever of the three it was.
func TestCatalogFromImage_ApkPackagesAreLocatedAtTheDatabaseRead(t *testing.T) {
	for _, at := range apkDBPaths {
		t.Run(at, func(t *testing.T) {
			img := archImage(t, map[string]string{osReleasePath: osReleaseAlpine319, at: apkOneRecord})
			target, _, _, err := catalogFromImage(context.Background(), "test-image", img)
			if err != nil {
				t.Fatal(err)
			}
			if len(target.Packages) != 1 {
				t.Fatalf("packages = %+v, want one", target.Packages)
			}
			if l := target.Packages[0].Locations; len(l) != 1 || l[0].Path != "/"+at || l[0].LayerDigest != "sha256:arch" {
				t.Errorf("locations = %+v, want /%s in its layer", l, at)
			}
		})
	}
}
