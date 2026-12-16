package scancmd

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/adler32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
)

// The rpmdb fixtures are read from the cataloger's own testdata rather than
// copied here. They are built by real sqlite3 (see that package's
// sqlite_test.go), and a second copy would be 127 KB of identical bytes that
// could drift out of step with the expectations both files share.
const (
	rpmFixture    = "../cataloger/rpmdb/testdata/rpmdb.sqlite"
	rpmWALFixture = "../cataloger/rpmdb/testdata/rpmdb-wal.sqlite"
	bdbFixture    = "../cataloger/rpmdb/testdata/Packages"
	rpmWALSidecar = "../cataloger/rpmdb/testdata/rpmdb-wal.sqlite-wal"
)

// osReleaseRHEL9 is a real ubi9 /etc/os-release, trimmed to the fields that
// matter. ID is "rhel" — the field this build routes on, because ubi, Alma and
// Rocky all report an el9 release string and only the ID tells them apart.
const osReleaseRHEL9 = `NAME="Red Hat Enterprise Linux"
VERSION="9.8 (Plow)"
ID="rhel"
VERSION_ID="9.8"
PRETTY_NAME="Red Hat Enterprise Linux 9.8 (Plow)"
`

// osReleaseRHEL8 is a real ubi8 /etc/os-release, and the fixture database was
// built from that same image -- so a scan of the two together keys on Red Hat:8
// and reads packages that really do belong to it.
const osReleaseRHEL8 = `NAME="Red Hat Enterprise Linux"
VERSION="8.10 (Ootpa)"
ID="rhel"
VERSION_ID="8.10"
PRETTY_NAME="Red Hat Enterprise Linux 8.10 (Ootpa)"
`

// osReleaseMariner2 is verbatim from a real mcr.microsoft.com/cbl-mariner/base/core:2.0
// pull (measured 2026-08-26). ID is "mariner" -- D94's routing case.
const osReleaseMariner2 = `NAME="Common Base Linux Mariner"
VERSION="2.0.20260304"
ID=mariner
VERSION_ID="2.0"
PRETTY_NAME="CBL-Mariner/Linux"
`

// osReleaseAzureLinux3 is verbatim from a real mcr.microsoft.com/azurelinux/base/core:3.0
// pull (measured 2026-08-26). ID is "azurelinux" -- Microsoft's mid-2024
// rename of the same lineage, routed to the same "Azure Linux:" key family
// as mariner above (D94).
const osReleaseAzureLinux3 = `NAME="Microsoft Azure Linux"
VERSION="3.0.20260809"
ID=azurelinux
VERSION_ID="3.0"
PRETTY_NAME="Microsoft Azure Linux 3.0"
`

// osReleasePhoton5 is verbatim from a real
// mirror.gcr.io/library/photon:5.0 pull (measured 2026-08-26). ID is
// "photon" -- D96's routing case, with no ID_LIKE at all (unlike mariner/
// azurelinux, there is no sibling os-release ID to route alongside it).
const osReleasePhoton5 = `NAME="VMware Photon OS"
VERSION="5.0"
ID=photon
VERSION_ID=5.0
PRETTY_NAME="VMware Photon OS/Linux"
`

// osReleaseHummingbird is verbatim from a real quay.io/hummingbird/nginx:1.30.4
// pull (measured 2026-08-27; a Go puller against go-containerregistry, not
// docker/skopeo, since neither is installed on this box). ID is
// "hummingbird" -- D98's routing case. ID_LIKE carries "fedora rhel", which
// Distro has no field to read at all, so it cannot leak this image into
// RHEL's key the way a routing bug based on ID_LIKE could.
//
// VERSION_ID is the dated build snapshot ("20251124") the CPE-scoped purl
// qualifier also carries (distro=hummingbird-20251124) -- ignored entirely
// by pkgmeta.Distro.Ecosystem's "hummingbird" case, the same way Wolfi's and
// MinimOS's frozen VERSION_IDs are.
//
// Verified live: usr/lib/os-release carries this content and etc/os-release
// is present but empty in the tar stream (a symlink, the same "etc/os-release
// -> ../usr/lib/os-release" shape D88/D92/D95 already resolve via
// source/walk.go's symlink-following read).
const osReleaseHummingbird = `NAME="Hummingbird OS"
VERSION="20251124"
VERSION_ID="20251124"
ID="hummingbird"
ID_LIKE="fedora rhel"
CPE_NAME="cpe:/a:redhat:hummingbird:1"
HOME_URL="https://project-hummingbird.io/"
VENDOR_NAME="Red Hat"
VENDOR_URL="https://project-hummingbird.io/"
BUG_REPORT_URL="https://issues.redhat.com/"
PRETTY_NAME="Hummingbird OS 20251124"
`

func fixtureBytes(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// rpmImage wraps one set of tar entries as a single-layer image.
func rpmImage(t *testing.T, files map[string]string) *source.Image {
	t.Helper()
	return &source.Image{Layers: []source.Layer{imageLayer(t, "sha256:rpm", files)}}
}

// Both rpmdb locations are probed. The relocated one is not an exotic case:
// RHEL 10, CentOS Stream 10 and Fedora 36+ all keep the real directory at
// /usr/lib/sysimage/rpm and leave /var/lib/rpm as a symlink to it.
func TestCatalogFromImage_RPMAtEitherLocation(t *testing.T) {
	db := fixtureBytes(t, rpmFixture)
	for _, dir := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm"} {
		t.Run(dir, func(t *testing.T) {
			img := rpmImage(t, map[string]string{
				osReleasePath:         osReleaseRHEL9,
				dir + "/rpmdb.sqlite": db,
			})
			target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Cataloged != 6 {
				t.Fatalf("cataloged %d packages, want 6", stats.Cataloged)
			}
			byName := map[string]string{}
			for _, p := range target.Packages {
				byName[p.Name] = p.Version
			}
			// Two rows the report would actually print, one of which carries an
			// epoch. Checked by exact value: "openssl" is a substring of
			// "openssl-libs", so a Contains assertion here would pass off the
			// wrong column (CLAUDE.md).
			if got := byName["openssl-libs"]; got != "1:3.5.5-6.el9_8" {
				t.Errorf("openssl-libs = %q, want 1:3.5.5-6.el9_8", got)
			}
			if got := byName["glibc"]; got != "2.34-274.el9_8" {
				t.Errorf("glibc = %q, want 2.34-274.el9_8", got)
			}
			if _, ok := byName["gpg-pubkey"]; ok {
				t.Error("a gpg-pubkey keyring entry reached the inventory")
			}
			if target.Distro == nil || target.Distro.ID != "rhel" {
				t.Errorf("Distro = %+v, want ID rhel", target.Distro)
			}
			for _, p := range target.Packages {
				if p.Locations[0].LayerDigest != "sha256:rpm" {
					t.Errorf("%s LayerDigest = %q", p.Name, p.Locations[0].LayerDigest)
				}
			}
		})
	}
}

// D47: RPM packages are keyed on the mainline major, so they are actually
// evaluated. This is the line slice 12 deliberately did not cross -- with no
// provider, a key here would have sent every lookup into an empty bucket and
// reported clean.
func TestCatalogFromImage_RPMPackagesAreKeyed(t *testing.T) {
	img := rpmImage(t, map[string]string{
		osReleasePath:              osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite": fixtureBytes(t, rpmFixture),
	})
	target, _, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range target.Packages {
		// The MINOR is dropped: os-release says 9.8, the advisories are keyed
		// on the major, and a "Red Hat:9.8" key would match nothing at all.
		if p.Ecosystem != "Red Hat:9" {
			t.Errorf("%s has ecosystem %q, want Red Hat:9", p.Name, p.Ecosystem)
		}
		if p.Source == nil || p.Source.Name == "" {
			t.Errorf("%s has no Source; SOURCERPM is what D8 looks the advisory up under", p.Name)
		}
	}
}

// TestCatalogFromImage_AzureLinuxPackagesAreKeyed is D94's own version of
// TestCatalogFromImage_RPMPackagesAreKeyed: the same real sqlite rpmdb
// fixture, read through the identical generic pipeline, but behind BOTH of
// Azure Linux's os-release IDs -- proving distro.go's "mariner"/"azurelinux"
// routing is what actually reaches a cataloged package's Ecosystem field,
// not just what Distro.Ecosystem() returns in isolation (pkgmeta's own
// TestDistroEcosystem_AzureLinux already covers that half).
func TestCatalogFromImage_AzureLinuxPackagesAreKeyed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		osRelease string
		wantEco   string
	}{
		{"mariner 2.0", osReleaseMariner2, "Azure Linux:2"},
		{"azurelinux 3.0", osReleaseAzureLinux3, "Azure Linux:3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := rpmImage(t, map[string]string{
				osReleasePath:              tc.osRelease,
				"var/lib/rpm/rpmdb.sqlite": fixtureBytes(t, rpmFixture),
			})
			target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Cataloged != 6 {
				t.Fatalf("cataloged %d packages, want 6", stats.Cataloged)
			}
			for _, p := range target.Packages {
				if p.Ecosystem != tc.wantEco {
					t.Errorf("%s has ecosystem %q, want %q", p.Name, p.Ecosystem, tc.wantEco)
				}
				// D8 rides free here too: the rpmdb cataloger reads SOURCERPM
				// regardless of distro ID.
				if p.Source == nil || p.Source.Name == "" {
					t.Errorf("%s has no Source; SOURCERPM is what D8 looks the advisory up under", p.Name)
				}
			}
		})
	}
}

// TestCatalogFromImage_AzureLinuxDistroWithNoDatabase closes the gap left
// since D43 (commit 15d611d): rpmFamilies has carried "mariner" and
// "azurelinux" since the very first RPM-family error message existed, years
// before either had a real ecosystem or provider, and nothing ever drove a
// scan through those two map entries specifically. Mirrors
// TestCatalogFromImage_RPMDistroWithNoDatabase's own rhel case.
func TestCatalogFromImage_AzureLinuxDistroWithNoDatabase(t *testing.T) {
	for _, tc := range []struct {
		name, id, osRelease string
	}{
		{"mariner", "mariner", osReleaseMariner2},
		{"azurelinux", "azurelinux", osReleaseAzureLinux3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := rpmImage(t, map[string]string{osReleasePath: tc.osRelease})
			_, _, _, err := catalogFromImage(context.Background(), "test-image", img)
			if err == nil {
				t.Fatal("an RPM image with no database was catalogued without error")
			}
			for _, want := range []string{tc.id, "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
		})
	}
}

// TestCatalogFromImage_PhotonPackagesAreKeyed is D96's own version of
// TestCatalogFromImage_RPMPackagesAreKeyed/AzureLinuxPackagesAreKeyed: the
// same real sqlite rpmdb fixture, read through the identical generic
// pipeline, but behind Photon's os-release ID -- proving distro.go's
// "photon" routing is what actually reaches a cataloged package's Ecosystem
// field, not just what Distro.Ecosystem() returns in isolation (pkgmeta's
// own TestDistroEcosystem_Photon already covers that half).
func TestCatalogFromImage_PhotonPackagesAreKeyed(t *testing.T) {
	img := rpmImage(t, map[string]string{
		osReleasePath:              osReleasePhoton5,
		"var/lib/rpm/rpmdb.sqlite": fixtureBytes(t, rpmFixture),
	})
	target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Cataloged != 6 {
		t.Fatalf("cataloged %d packages, want 6", stats.Cataloged)
	}
	for _, p := range target.Packages {
		if p.Ecosystem != "Photon OS:5" {
			t.Errorf("%s has ecosystem %q, want %q", p.Name, p.Ecosystem, "Photon OS:5")
		}
		// D8 rides free here too: the rpmdb cataloger reads SOURCERPM
		// regardless of distro ID.
		if p.Source == nil || p.Source.Name == "" {
			t.Errorf("%s has no Source; SOURCERPM is what D8 looks the advisory up under", p.Name)
		}
	}
	if target.Distro == nil || target.Distro.ID != "photon" {
		t.Errorf("Distro = %+v, want ID photon", target.Distro)
	}
}

// TestCatalogFromImage_PhotonDistroWithNoDatabase is the "photon" entry's
// held test (CLAUDE.md: a rpmFamilies row added without one is exactly the
// D43 gap TestCatalogFromImage_AzureLinuxDistroWithNoDatabase closed for
// mariner/azurelinux years after those entries were seeded) -- "photon" was
// genuinely absent from rpmFamilies before this slice, verified by grep, so
// there is no multi-year gap to close here, only the same guard every other
// entry in the map already carries.
func TestCatalogFromImage_PhotonDistroWithNoDatabase(t *testing.T) {
	img := rpmImage(t, map[string]string{osReleasePath: osReleasePhoton5})
	_, _, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err == nil {
		t.Fatal("a Photon OS image with no database was catalogued without error")
	}
	for _, want := range []string{"photon", "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// TestCatalogFromImage_HummingbirdDistroWithNoDatabase is "hummingbird"'s
// held test, the same discipline "photon"'s own comment names: verified
// absent from rpmFamilies by grep before this slice added it, so this is
// what proves the entry is actually reached rather than sitting unexercised
// the way mariner/azurelinux did for years before D94's own review found
// them.
func TestCatalogFromImage_HummingbirdDistroWithNoDatabase(t *testing.T) {
	img := rpmImage(t, map[string]string{osReleasePath: osReleaseHummingbird})
	_, _, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err == nil {
		t.Fatal("a Hummingbird image with no database was catalogued without error")
	}
	for _, want := range []string{"hummingbird", "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// A RHEL image against a database with no Red Hat data is NOT clean. D20's
// coverage set is what carries this: the ecosystem resolves, the lookup finds
// nothing, and the difference between "ingested and nothing matched" and
// "never ingested" is the whole reason that set is stored.
func TestRun_RHELImageAgainstADatabaseWithoutRedHat(t *testing.T) {
	dbPath := testDB(t) // declares Alpine, Go, npm, PyPI -- no Red Hat
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tarPath, map[string]string{
		osReleasePath:              osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite": fixtureBytes(t, rpmFixture),
	})

	var out, errOut bytes.Buffer
	code := Run(context.Background(), dbPath, "docker-archive:"+tarPath, Options{}, &out, &errOut)
	if code != 2 {
		t.Errorf("Run = %d, want 2 (stdout: %s, stderr: %s)", code, out.String(), errOut.String())
	}
	for _, want := range []string{
		`ecosystem "Red Hat:9" is not in this database`,
		"6 component(s) seen, 0 evaluated",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout does not contain %q: %s", want, out.String())
		}
	}
}

// Image.Files follows a symlink that IS the wanted path and, since the
// release check of 2026-11-11, one on a directory component of it too: RHEL
// 10's `var/lib/rpm -> ../../usr/lib/sysimage/rpm` reaches the relocated
// database under the traditional name. The two-directory probe stays: an
// image whose layers carry the database only under the physical name, with
// no link entry at all, is found by the second spelling. This test held the
// opposite claim ("does NOT follow one on a directory component") while that
// was the resolver's limitation; it now holds that both spellings read one
// database.
func TestCatalogFromImage_DirectorySymlinkIsFollowed(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	// The real database, under the relocated directory.
	body := fixtureBytes(t, rpmFixture)
	for _, e := range []struct {
		name, body, link string
		typ              byte
	}{
		{name: osReleasePath, body: osReleaseRHEL9, typ: tar.TypeReg},
		{name: "usr/lib/sysimage/rpm/rpmdb.sqlite", body: body, typ: tar.TypeReg},
		// exactly what RHEL 10 ships
		{name: "var/lib/rpm", link: "../../usr/lib/sysimage/rpm", typ: tar.TypeSymlink},
	} {
		h := &tar.Header{Name: e.name, Mode: 0o644, Typeflag: e.typ, Linkname: e.link}
		if e.typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	img := &source.Image{Layers: []source.Layer{{
		DiffID: "sha256:relocated",
		Open:   func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil },
	}}}

	// The traditional path resolves through the directory link to the
	// relocated database -- the same bytes as the physical name --
	files, err := img.Files(context.Background(), []string{"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	if got := files["var/lib/rpm/rpmdb.sqlite"].Data; !bytes.Equal(got, []byte(body)) {
		t.Errorf("Image.Files read %d bytes through the directory link var/lib/rpm, want the %d-byte database", len(got), len(body))
	}
	// …and the scan finds the database once, whichever spelling it lands on.
	target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatalf("an image whose /var/lib/rpm is a symlink was not catalogued: %v", err)
	}
	if stats.Cataloged != 6 || len(target.Packages) != 6 {
		t.Errorf("cataloged %d packages from the relocated directory, want 6", stats.Cataloged)
	}
}

// A live write-ahead log reaches ReadSQLite as its real size and the scan is
// refused (D45). Without the sibling probe this image would report two
// packages where three are installed.
func TestCatalogFromImage_LiveWALIsRefused(t *testing.T) {
	files := map[string]string{
		osReleasePath:                  osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite":     fixtureBytes(t, rpmWALFixture),
		"var/lib/rpm/rpmdb.sqlite-wal": fixtureBytes(t, rpmWALSidecar),
	}
	if _, _, _, err := catalogFromImage(context.Background(), "test-image", rpmImage(t, files)); err == nil {
		t.Fatal("an image carrying a live write-ahead log was catalogued from the main file alone")
	} else if !strings.Contains(err.Error(), "write-ahead log") {
		t.Errorf("error = %v, want one naming the write-ahead log", err)
	} else if msg := err.Error(); strings.Contains(msg, "copy the -wal") ||
		!strings.Contains(msg, "sqlite3 /var/lib/rpm/rpmdb.sqlite 'PRAGMA wal_checkpoint(TRUNCATE)'") {
		// QA 2026-12-03 L9: the advice names a step that makes the image
		// readable, at the path the image holds the database, and not the
		// copy that cannot help.
		t.Errorf("error = %v, want the checkpoint command for this database and no copy advice", err)
	}

	// L9: the -shm beside the log changes nothing -- the advice it replaced
	// said it would.
	files["var/lib/rpm/rpmdb.sqlite-shm"] = string(make([]byte, 32768))
	if _, _, _, err := catalogFromImage(context.Background(), "test-image", rpmImage(t, files)); err == nil {
		t.Fatal("a -shm beside the live log made the main file alone readable")
	}
	delete(files, "var/lib/rpm/rpmdb.sqlite-shm")

	// L9: what the advice produces -- the database checkpointed by real
	// SQLite and an empty log -- is read, all three packages.
	ckpt := map[string]string{
		osReleasePath:                  osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite":     fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-wal-checkpointed.sqlite"),
		"var/lib/rpm/rpmdb.sqlite-wal": "",
	}
	if _, stats, _, err := catalogFromImage(context.Background(), "test-image", rpmImage(t, ckpt)); err != nil || stats.Cataloged != 3 {
		t.Errorf("checkpointed copy: cataloged %d, %v; want the three packages the log held", stats.Cataloged, err)
	}

	// The same image WITHOUT the log is read normally, so the refusal above is
	// caused by the sibling and not by the database.
	delete(files, "var/lib/rpm/rpmdb.sqlite-wal")
	if _, stats, _, err := catalogFromImage(context.Background(), "test-image", rpmImage(t, files)); err != nil {
		t.Errorf("the same database with no log was refused: %v", err)
	} else if stats.Cataloged != 2 {
		t.Errorf("cataloged %d packages, want 2", stats.Cataloged)
	}
}

// Both backends are read, and which one an image carries is a property of its
// release rather than of anything the caller asked for. RHEL 8 keeps a
// BerkeleyDB hash file where RHEL 9 keeps a SQLite one, and the packages that
// come out are the same shape either way.
func TestCatalogFromImage_BerkeleyDBIsRead(t *testing.T) {
	img := rpmImage(t, map[string]string{
		osReleasePath:          osReleaseRHEL8,
		"var/lib/rpm/Packages": fixtureBytes(t, bdbFixture),
	})
	target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Cataloged != 6 {
		t.Fatalf("cataloged %d packages, want 6: %+v", stats.Cataloged, target.Packages)
	}
	byName := map[string]string{}
	for _, p := range target.Packages {
		byName[p.Name] = p.Version
		// RHEL 8, not 9: the key follows os-release, and a scan that read the
		// database correctly but keyed it on the wrong release would match
		// nothing while looking perfectly healthy.
		if p.Ecosystem != "Red Hat:8" {
			t.Errorf("%s ecosystem = %q, want Red Hat:8", p.Name, p.Ecosystem)
		}
		if p.Locations[0].LayerDigest != "sha256:rpm" {
			t.Errorf("%s LayerDigest = %q", p.Name, p.Locations[0].LayerDigest)
		}
	}
	if got := byName["libnsl2"]; got != "1.2.0-2.20180605git4a062cf.el8" {
		t.Errorf("libnsl2 = %q, want 1.2.0-2.20180605git4a062cf.el8", got)
	}
	// D8 through SOURCERPM, on the backend that did not have it a slice ago.
	for _, p := range target.Packages {
		if p.Name == "langpacks-en" && (p.Source == nil || p.Source.Name != "langpacks") {
			t.Errorf("langpacks-en Source = %+v, want name langpacks", p.Source)
		}
	}
}

// The relocated directory holds a BerkeleyDB database on some images too, so
// both backends are probed at both paths rather than one path each.
func TestCatalogFromImage_BerkeleyDBAtTheRelocatedPath(t *testing.T) {
	img := rpmImage(t, map[string]string{
		osReleasePath:                   osReleaseRHEL8,
		"usr/lib/sysimage/rpm/Packages": fixtureBytes(t, bdbFixture),
	})
	_, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Cataloged != 6 {
		t.Errorf("cataloged %d packages, want 6", stats.Cataloged)
	}
}

// ndb is read, not refused (D76). openSUSE and SLES are the only
// distributions that use it, and there is still no SUSE advisory source
// behind it — but that is a matching-and-routing gap (D50), not a reason to
// fail the catalog step: the packages are readable and D43's own precedent
// (every unrouted RPM family is catalogued and reported not evaluated) says
// they should be catalogued, unkeyed, the same way.
func TestCatalogFromImage_NDBIsRouted(t *testing.T) {
	db := buildNDBFixture(t, 5, []ndbFixtureEntry{
		{pkgidx: 1, name: "libzypp", version: "17.35.9", release: "1.1", sourcerpm: "libzypp-17.35.9-1.1.src.rpm"},
		{pkgidx: 2, name: "openssl-3", version: "3.1.4", release: "1.1", sourcerpm: "openssl-3-3.1.4-1.1.src.rpm"},
	})
	img := rpmImage(t, map[string]string{
		osReleasePath:                      osReleaseSLES15,
		"usr/lib/sysimage/rpm/Packages.db": string(db),
	})
	target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatalf("an ndb database was refused rather than read: %v", err)
	}
	if stats.Cataloged != 2 {
		t.Fatalf("cataloged %d packages, want 2: %+v", stats.Cataloged, target.Packages)
	}
	byName := map[string]string{}
	for _, p := range target.Packages {
		byName[p.Name] = p.Version
		// D77: sles now resolves a real ecosystem key (SUSE's own CSAF VEX
		// provider, internal/provider/suse), so this is the sibling of
		// TestCatalogFromImage_NDBIsRouted's own name — D76 shipped the ndb
		// backend with the package coming through UNKEYED, and this pins
		// that it is D77's own wiring, not a coincidence of this fixture's
		// VERSION_ID, that changed it.
		if p.Ecosystem != "SLES:15.SP6" {
			t.Errorf("%s Ecosystem = %q, want %q (D77)", p.Name, p.Ecosystem, "SLES:15.SP6")
		}
		// D8, reached through the header pipeline ndb shares with the other
		// two backends: SOURCERPM is stripped to a source package name.
		if p.Source == nil || p.Source.Name == "" {
			t.Errorf("%s has no Source; the shared header pipeline was not reached from ndb", p.Name)
		}
	}
	if got := byName["libzypp"]; got != "17.35.9-1.1" {
		t.Errorf("libzypp = %q, want 17.35.9-1.1", got)
	}
	if got := byName["openssl-3"]; got != "3.1.4-1.1" {
		t.Errorf("openssl-3 = %q, want 3.1.4-1.1", got)
	}
}

// A corrupt ndb database fails the scan rather than yielding a short list or
// silently reporting fewer packages — the same rule
// TestCatalogFromImage_DamagedBerkeleyDBIsRefused proves for BerkeleyDB.
// Damaging the slot table (rather than a single blob) is chosen deliberately:
// it is the failure ReadNDB treats as whole-file corruption rather than a
// per-package skip (D76's split, mirroring D45's for the other two backends).
func TestCatalogFromImage_DamagedNDBIsRefused(t *testing.T) {
	db := buildNDBFixture(t, 5, []ndbFixtureEntry{
		{pkgidx: 1, name: "libzypp", version: "17.35.9", release: "1.1"},
	})
	// Flip a byte in the FIRST slot's own magic (byte offset 32, the start of
	// the slot table proper) rather than anywhere in the header or blob, so
	// this is unambiguously the slot-table corruption path.
	db[32] ^= 0xff
	img := rpmImage(t, map[string]string{
		osReleasePath:                      osReleaseSLES15,
		"usr/lib/sysimage/rpm/Packages.db": string(db),
	})
	if _, _, _, err := catalogFromImage(context.Background(), "test-image", img); err == nil {
		t.Fatal("a damaged ndb database was catalogued")
	} else if !strings.Contains(err.Error(), "corrupt") {
		t.Errorf("error = %v, want it to say the slot table is corrupt", err)
	}
}

// The whole path, end to end: an ndb-backed SLES image now scans to
// completion instead of failing to open its package database at all. It
// still cannot pass — D76 is cataloging only, and there is no SUSE advisory
// provider yet (D50) — but the FAILURE has to change shape: "0 evaluated,
// N not evaluated" is a database gap a caller can act on
// (`assay db update` will not fix it, a SUSE provider will), where "cannot
// read the package database" looks like a bug in assay itself.
func TestRun_SLESImageIsCatalogedButNotEvaluated(t *testing.T) {
	db := buildNDBFixture(t, 3, []ndbFixtureEntry{
		{pkgidx: 1, name: "libzypp", version: "17.35.9", release: "1.1", sourcerpm: "libzypp-17.35.9-1.1.src.rpm"},
	})
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tarPath, map[string]string{
		osReleasePath:                      osReleaseSLES15,
		"usr/lib/sysimage/rpm/Packages.db": string(db),
	})

	var out, errOut bytes.Buffer
	code := Run(context.Background(), testDB(t), "docker-archive:"+tarPath, Options{}, &out, &errOut)
	if code != 2 {
		t.Errorf("Run = %d, want 2 (stdout: %s, stderr: %s)", code, out.String(), errOut.String())
	}
	// The catalog step itself must not have failed: a package was read and
	// counted, which is the whole deliverable D76 adds. Failure now comes
	// from the matcher finding no comparer for the package's (empty)
	// ecosystem, not from the image loader refusing the database by name.
	for _, unwanted := range []string{"does not read", "which this build", "cannot be trusted; this result"} {
		if strings.Contains(out.String()+errOut.String(), unwanted) {
			t.Errorf("output still reads like the old by-name refusal (%q found):\nstdout: %s\nstderr: %s",
				unwanted, out.String(), errOut.String())
		}
	}
	if !strings.Contains(out.String(), "1 component(s) seen, 0 evaluated") {
		t.Errorf("stdout does not show the package was catalogued and left not evaluated:\n%s", out.String())
	}
}

// osReleaseSLES15 is a representative SUSE Linux Enterprise Server
// /etc/os-release. ID is "sles" -- rpmFamilies routes it for the "found a
// database this build cannot read" error message (moot since D76, when ndb
// support shipped) and, since D77, pkgmeta.Distro.Ecosystem resolves
// VERSION_ID "15.6" to "SLES:15.SP6" through SUSE's own CSAF VEX provider.
const osReleaseSLES15 = `NAME="SLES"
VERSION="15-SP6"
ID="sles"
VERSION_ID="15.6"
PRETTY_NAME="SUSE Linux Enterprise Server 15 SP6"
`

// ndbFixtureEntry is one package to write into a synthetic ndb file.
type ndbFixtureEntry struct {
	pkgidx                 uint32
	name, version, release string
	sourcerpm              string
	epoch                  int32 // 0 writes no EPOCH tag, as rpm does for an epoch-less package
	// header, when set, is written as the entry's rpm header verbatim (a
	// blob carrying file-list tags, rpmHeaderWithFiles) instead of one built
	// from the fields above.
	header []byte
}

// buildNDBFixture hand-assembles a complete, well-formed ndb (openSUSE/SLES
// rpmdb container, D76) database directly in the test — the format is simple
// enough that a few-KB synthetic file is the right fixture, not a multi-MB
// binary pulled from a real image. Reimplemented independently of
// internal/cataloger/rpmdb's own ndb.go and its test helper (different
// package, so there is nothing to import), from the same source facts:
// rpm-software-management/rpm's lib/backend/ndb/rpmpkg.c. Verified during
// development against a REAL registry.suse.com/bci/bci-base Packages.db
// (not committed) — see the roadmap's D76 entry for the byte-for-byte
// comparison and the package counts.
func buildNDBFixture(t *testing.T, nextpkgidx uint32, entries []ndbFixtureEntry) []byte {
	t.Helper()
	const (
		headerSize = 32
		slotSize   = 16
		blkSize    = 16
		pageSize   = 4096
		slotStart  = headerSize / slotSize // the header occupies the first two slots
		blobHead   = 16                    // magic(4) pkgidx(4) generation(4) bloblen(4)
		blobTail   = 12                    // adler32(4) bloblen(4) magic(4)
		slotnpages = 1
	)
	magic := func(s string) []byte { return []byte(s) } // ASCII only, no escapes: RpmP/Slot/BlbS/BlbE

	header := make([]byte, headerSize)
	copy(header[0:4], magic("RpmP"))
	binary.LittleEndian.PutUint32(header[4:8], 0)  // version
	binary.LittleEndian.PutUint32(header[8:12], 1) // generation; never read back
	binary.LittleEndian.PutUint32(header[12:16], slotnpages)
	binary.LittleEndian.PutUint32(header[16:20], nextpkgidx)

	slots := make([]byte, slotnpages*pageSize)
	for off := 0; off+slotSize <= len(slots); off += slotSize {
		copy(slots[off:off+4], magic("Slot"))
	}
	copy(slots[0:headerSize], header)

	var blocks []byte
	blkoff := uint32(slotnpages * pageSize / blkSize)
	slotOff := slotStart * slotSize
	for _, e := range entries {
		rpmHeader := e.header
		if rpmHeader == nil {
			rpmHeader = buildRPMHeaderBlobFixtureEpoch(e.name, e.version, e.release, e.sourcerpm, e.epoch)
		}
		blkcnt := uint32((blobHead + len(rpmHeader) + blobTail + blkSize - 1) / blkSize)
		total := int(blkcnt) * blkSize

		blob := make([]byte, total)
		copy(blob[0:4], magic("BlbS"))
		binary.LittleEndian.PutUint32(blob[4:8], e.pkgidx)
		binary.LittleEndian.PutUint32(blob[8:12], 1) // generation counter; never read back
		binary.LittleEndian.PutUint32(blob[12:16], uint32(len(rpmHeader)))
		copy(blob[blobHead:], rpmHeader)
		adl := adler32.Checksum(blob[:total-blobTail])
		tail := blob[total-blobTail:]
		binary.LittleEndian.PutUint32(tail[0:4], adl)
		binary.LittleEndian.PutUint32(tail[4:8], uint32(len(rpmHeader)))
		copy(tail[8:12], magic("BlbE"))

		binary.LittleEndian.PutUint32(slots[slotOff+4:slotOff+8], e.pkgidx)
		binary.LittleEndian.PutUint32(slots[slotOff+8:slotOff+12], blkoff)
		binary.LittleEndian.PutUint32(slots[slotOff+12:slotOff+16], blkcnt)
		blocks = append(blocks, blob...)
		blkoff += blkcnt
		slotOff += slotSize
	}
	return append(slots, blocks...)
}

// buildRPMHeaderBlobFixture writes the raw rpm header shape
// internal/cataloger/rpmdb/header.go's parseHeader reads: an 8-byte prefix
// (index-entry count, data-store size, both big-endian), one 16-byte index
// entry per tag, then the NUL-terminated string data store. Tag numbers are
// rpm's own, stable ones (NAME=1000, VERSION=1001, RELEASE=1002,
// SOURCERPM=1044); type 6 is STRING.
func buildRPMHeaderBlobFixture(name, version, release, sourcerpm string) []byte {
	return buildRPMHeaderBlobFixtureEpoch(name, version, release, sourcerpm, 0)
}

// buildRPMHeaderBlobFixtureEpoch is buildRPMHeaderBlobFixture with an EPOCH
// tag (1003, INT32, type 4) when epoch is non-zero. The integer goes first in
// the data store, so it sits at offset 0, aligned as rpm aligns INT32 data.
func buildRPMHeaderBlobFixtureEpoch(name, version, release, sourcerpm string, epoch int32) []byte {
	type field struct {
		tag uint32
		s   string
	}
	fields := []field{{1000, name}, {1001, version}, {1002, release}}
	if sourcerpm != "" {
		fields = append(fields, field{1044, sourcerpm})
	}
	var data []byte
	type idx struct{ tag, typ, offset uint32 }
	var idxs []idx
	const typeInt32, typeString = 4, 6
	if epoch != 0 {
		idxs = append(idxs, idx{tag: 1003, typ: typeInt32, offset: 0})
		data = binary.BigEndian.AppendUint32(data, uint32(epoch))
	}
	for _, f := range fields {
		idxs = append(idxs, idx{tag: f.tag, typ: typeString, offset: uint32(len(data))})
		data = append(data, f.s...)
		data = append(data, 0) // NUL terminator, as a byte, never as an escape (CLAUDE.md)
	}
	buf := binary.BigEndian.AppendUint32(nil, uint32(len(idxs)))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(data)))
	for _, e := range idxs {
		buf = binary.BigEndian.AppendUint32(buf, e.tag)
		buf = binary.BigEndian.AppendUint32(buf, e.typ)
		buf = binary.BigEndian.AppendUint32(buf, e.offset)
		buf = binary.BigEndian.AppendUint32(buf, 1) // count
	}
	return append(buf, data...)
}

// A BerkeleyDB file that is damaged fails the scan rather than yielding a
// short list, the same way a damaged SQLite one does.
func TestCatalogFromImage_DamagedBerkeleyDBIsRefused(t *testing.T) {
	b := []byte(fixtureBytes(t, bdbFixture))
	truncated := string(b[:len(b)-4096])
	img := rpmImage(t, map[string]string{
		osReleasePath:          osReleaseRHEL8,
		"var/lib/rpm/Packages": truncated,
	})
	if _, _, _, err := catalogFromImage(context.Background(), "test-image", img); err == nil {
		t.Fatal("a truncated BerkeleyDB database was catalogued")
	} else if !strings.Contains(err.Error(), "truncated") {
		t.Errorf("error = %v, want it to say the database is truncated", err)
	}
}

// An RPM distribution with no database at all is a hard error naming what was
// looked for — never an empty inventory. This is the highest-likelihood false
// negative in the whole path: a probe that missed the relocated directory would
// find nothing on RHEL 10, and "nothing" from a scanner reads as a clean image.
func TestCatalogFromImage_RPMDistroWithNoDatabase(t *testing.T) {
	img := rpmImage(t, map[string]string{osReleasePath: osReleaseRHEL9})
	_, _, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err == nil {
		t.Fatal("an RPM image with no database was catalogued without error")
	}
	// The message has to carry the distro it identified AND the paths it
	// checked, because those are the two things that let a reader tell a
	// missing database from a database somewhere this build did not look.
	for _, want := range []string{"rhel", "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

// A damaged header is counted, not dropped. The count has to reach
// Summary.TargetIncomplete, which is what an operator gates on with
// --fail-on-incomplete=target (D36).
func TestCatalogFromImage_UnreadableHeaderIsCounted(t *testing.T) {
	db := []byte(fixtureBytes(t, rpmFixture))
	// Blank one record's NAME so it reads as empty, which toPackage rejects.
	//
	// Located by the NAME/VERSION pair rather than by the name alone: the
	// string "alternatives" also occurs inside that package's own file list,
	// and corrupting one of those would damage a tag nothing reads and leave
	// the record perfectly parseable — a test that passed by not testing.
	// The NUL is a byte here, never an escape in a string (CLAUDE.md).
	// EVERY occurrence is blanked, not the first. The fixture holds two: the
	// live record on a leaf page, and a stale copy left in free space on page 2
	// from before that page split. Corrupting only the first hits the dead one
	// and the record parses perfectly — which is exactly what this test did on
	// its first run, and it passed the scan while asserting nothing.
	nul := []byte{0}
	needle := append(append([]byte("alternatives"), nul...), []byte("1.24")...)
	found := 0
	for i := 0; ; {
		j := bytes.Index(db[i:], needle)
		if j < 0 {
			break
		}
		copy(db[i+j:i+j+len("alternatives")], bytes.Repeat(nul, len("alternatives")))
		i += j + len(needle)
		found++
	}
	if found == 0 {
		t.Fatal("the fixture no longer contains the NAME/VERSION pair this test damages")
	}

	img := rpmImage(t, map[string]string{
		osReleasePath:              osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite": string(db),
	})
	_, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatalf("one damaged record failed the whole scan: %v", err)
	}
	if stats.SkippedNoVersion != 1 {
		t.Errorf("SkippedNoVersion = %d, want 1 — a record whose header cannot be read is a "+
			"package we could not evaluate, and dropping it silently is the miss this counts", stats.SkippedNoVersion)
	}
	if stats.Cataloged != 5 {
		t.Errorf("cataloged %d, want the other 5", stats.Cataloged)
	}
	// Components must include it, or the skipped record vanishes from every
	// denominator the report computes.
	if stats.Components != 6 {
		t.Errorf("Components = %d, want 6 (5 read + 1 skipped)", stats.Components)
	}
}

// redHatDB is a database carrying Red Hat records for the fixture image, in
// the two shapes the CSAF VEX provider emits (D48): a range that closes on a
// fixed version, and one that never closes because Red Hat says there is
// nothing to upgrade to.
func redHatDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	put := func(id, name string, events []advisory.Event) {
		t.Helper()
		if err := w.Put(advisory.Advisory{
			ID:       id,
			Database: "REDHAT",
			Source:   "redhat",
			Kind:     advisory.KindVulnerability,
			Upstream: []string{id},
			Affected: []advisory.Affected{{
				Ecosystem: "Red Hat:9",
				Name:      name,
				Ranges:    []advisory.Range{{Type: advisory.RangeEcosystem, Events: events}},
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Installed openssl-libs is 1:3.5.5-6.el9_8, below the fix.
	put("CVE-2024-0001", "openssl-libs",
		[]advisory.Event{{Introduced: "0"}, {Fixed: "1:3.5.5-8.el9_8"}})
	// Installed glibc is 2.34-274.el9_8, above the fix: not a finding, which is
	// what proves the comparer is running rather than everything matching.
	put("CVE-2024-0002", "glibc",
		[]advisory.Event{{Introduced: "0"}, {Fixed: "2.34-100.el9"}})
	// The shape this whole slice exists for. No fixed event at all.
	put("CVE-2005-2541", "zlib", []advisory.Event{{Introduced: "0"}})
	// Written against the SOURCE package (D8): the image has audit-libs, whose
	// SOURCERPM names audit. An advisory naming audit must still reach it.
	put("CVE-2024-0003", "audit", []advisory.Event{{Introduced: "0"}, {Fixed: "3.1.5-99.el9"}})

	if err := w.SetMeta(store.Meta{
		Providers: map[string]store.Provenance{"redhat": {Ecosystems: []string{"Red Hat:9"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func rhelTar(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, p, map[string]string{
		osReleasePath:              osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite": fixtureBytes(t, rpmFixture),
	})
	return p
}

// The whole path, end to end: an rpmdb read out of an image layer, packages
// keyed on Red Hat:9, versions ordered by rpmvercmp, and findings rendered.
func TestRun_RHELImageProducesFindings(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), redHatDB(t), "docker-archive:"+rhelTar(t), Options{}, &out, &errOut)
	if code != 0 {
		t.Errorf("Run = %d, want 0 — findings exist but no --fail-on gate was set "+
			"(stderr: %s)", code, errOut.String())
	}
	s := out.String()

	// Asserted per ROW, by locating the line the advisory is on and checking
	// the other cells of that same line. A bare Contains over the whole report
	// would pass off a neighbouring row: "openssl" is a substring of
	// "openssl-libs", and "zlib" appears in the fixture's own file lists.
	for _, tc := range []struct{ advisory, wantPkg, wantVersion, wantFixed string }{
		{"CVE-2024-0001", "openssl-libs", "1:3.5.5-6.el9_8", "1:3.5.5-8.el9_8"},
		// D8: the advisory names the SOURCE package, and the row has to show
		// both so a reader can check the claim against the advisory they look
		// up.
		{"CVE-2024-0003", "audit-libs (audit)", "3.1.5-8.el9", "3.1.5-99.el9"},
		// D48: no fixed event at all, and the cell says so in a word rather
		// than with the "-" that means "not in this record".
		{"CVE-2005-2541", "zlib", "1.2.11-40.el9", "none"},
	} {
		line := lineWith(s, tc.advisory)
		if line == "" {
			t.Errorf("no row for %s: %s", tc.advisory, s)
			continue
		}
		for _, want := range []string{tc.wantPkg, tc.wantVersion, tc.wantFixed} {
			if !strings.Contains(line, want) {
				t.Errorf("row %s = %q, missing %q", tc.advisory, line, want)
			}
		}
	}

	// glibc is above its fix and must NOT appear. This is the row that shows
	// the comparer decided something rather than everything matching.
	if strings.Contains(s, "CVE-2024-0002") {
		t.Errorf("glibc 2.34-274.el9_8 was reported against a fix of 2.34-100.el9:\n%s", s)
	}
	if !strings.Contains(s, "3 finding(s)") {
		t.Errorf("want exactly 3 findings:\n%s", s)
	}
	// D48's rendering: the unfixable row says so, and says it differently from
	// a row whose fix simply is not in this record.
	if !strings.Contains(s, "1 with no fix available") {
		t.Errorf("summary does not count the unfixable finding:\n%s", s)
	}
	if !strings.Contains(s, "no source records a version that fixes this") {
		t.Errorf("the FIXED IN footnote is missing:\n%s", s)
	}
}

// D48's gate. The findings here are all unrated, so --fail-on cannot reach
// them and this flag is the only thing that can — which is why it exists as a
// flag rather than as a band.
func TestRun_RHELFailOnUnfixable(t *testing.T) {
	dbPath, tarPath := redHatDB(t), rhelTar(t)
	critical, none := severity.Critical, severity.None
	for _, tc := range []struct {
		name string
		opts Options
		want int
	}{
		{"no gate", Options{}, 0},
		{"--fail-on-unfixable", Options{FailOnUnfixable: true}, 1},
		// A severity threshold cannot express this ask: every finding here is
		// unrated, and D17 keeps Unknown outside the ordering.
		{"--fail-on critical", Options{FailOn: &critical}, 0},
		{"--fail-on none", Options{FailOn: &none}, 0},
		// The gates are independent: nothing in this scan was incomplete, so
		// the incompleteness gate stays quiet and only the unfixable one
		// fires. A gate that fired on somebody else's condition would be
		// indistinguishable from one that worked.
		{"unfixable and incomplete together, nothing incomplete", Options{FailOnUnfixable: true, FailOnIncomplete: true}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := Run(context.Background(), dbPath, "docker-archive:"+tarPath, tc.opts, &out, &errOut); code != tc.want {
				t.Errorf("Run = %d, want %d (stdout: %s)", code, tc.want, out.String())
			}
		})
	}
}

// lineWith returns the single output line containing needle, or "".
func lineWith(out, needle string) string {
	for _, l := range strings.Split(out, string(rune(10))) {
		if strings.Contains(l, needle) {
			return l
		}
	}
	return ""
}

// D47's debt. A RHEL finding is matched against MAINLINE errata, and a host on
// EUS, AUS, TUS or E4S may have a different fixed version for the same CVE.
// The reader has to be told, because the alternative is discovering it when a
// quoted fixed version turns out not to be installable.
func TestRun_RedHatFindingsDiscloseTheMainlineCaveat(t *testing.T) {
	var out, errOut bytes.Buffer
	Run(context.Background(), redHatDB(t), "docker-archive:"+rhelTar(t), Options{}, &out, &errOut)
	if !strings.Contains(errOut.String(), "mainline RHEL errata") {
		t.Errorf("stderr does not disclose the mainline-errata caveat:\n%s", errOut.String())
	}
	// D47 revised 2026-11-06: ELS is named beside the minor-pinned channels,
	// because an ELS host's fixed builds are the ones the reader drops. The
	// phrase occurs nowhere else on stderr.
	if !strings.Contains(errOut.String(), "Extended Life-cycle Support") {
		t.Errorf("stderr does not name Extended Life-cycle Support in the caveat:\n%s", errOut.String())
	}
	// On stderr, never stdout: `--output json | jq` has to stay clean, and the
	// whole of D18's stream discipline rests on nothing but the report reaching
	// stdout.
	if strings.Contains(out.String(), "mainline RHEL errata") {
		t.Errorf("the caveat reached stdout, which breaks `--output json | jq`:\n%s", out.String())
	}
	var jsonOut, jsonErr bytes.Buffer
	Run(context.Background(), redHatDB(t), "docker-archive:"+rhelTar(t),
		Options{Output: "json"}, &jsonOut, &jsonErr)
	if !json.Valid(jsonOut.Bytes()) {
		t.Errorf("--output json did not produce a valid document:\n%s", jsonOut.String())
	}
	if !strings.Contains(jsonErr.String(), "mainline RHEL errata") {
		t.Errorf("the caveat is missing from the json run's stderr:\n%s", jsonErr.String())
	}
}

// And it is printed only when a Red Hat finding was actually emitted. A caveat
// attached to nothing is one readers learn to skip past, and the next one they
// skip may be the one that mattered.
func TestRun_NoRedHatFindingsNoCaveat(t *testing.T) {
	// An Alpine image against the ordinary fixture database: findings or not,
	// nothing here was matched under a Red Hat key.
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tarPath, map[string]string{
		osReleasePath: osReleaseAlpine319,
		apkDBPath:     apkOneRecord,
	})
	var out, errOut bytes.Buffer
	Run(context.Background(), testDB(t), "docker-archive:"+tarPath, Options{}, &out, &errOut)
	if strings.Contains(errOut.String(), "mainline RHEL errata") {
		t.Errorf("an Alpine scan disclosed a Red Hat caveat:\n%s", errOut.String())
	}
}

// Docker Hub's oraclelinux:9 of 2026-12 carries two rpm databases: one with
// no package in it where the relocated directory is, and the real one at
// /var/lib/rpm. The first found was read, and an official base image exited
// 2 with "none of [...] holds an rpm database". The fixture is that image's
// own empty database.
func TestCatalogFromImage_ADatabaseWithNoPackageDoesNotHideTheOneThatHasThem(t *testing.T) {
	real, empty := fixtureBytes(t, rpmFixture), fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-no-packages.sqlite")
	for name, tc := range map[string]struct {
		files map[string]string
		want  string // the database the packages are read from; "" for the refusal
	}{
		"empty where the relocated directory is": {map[string]string{"usr/lib/sysimage/rpm/rpmdb.sqlite": empty, "var/lib/rpm/rpmdb.sqlite": real}, "var/lib/rpm/rpmdb.sqlite"},
		"empty at /var/lib/rpm":                  {map[string]string{"usr/lib/sysimage/rpm/rpmdb.sqlite": real, "var/lib/rpm/rpmdb.sqlite": empty}, "usr/lib/sysimage/rpm/rpmdb.sqlite"},
		// Both hold packages: the preference stands.
		"both hold packages": {map[string]string{"usr/lib/sysimage/rpm/rpmdb.sqlite": real, "var/lib/rpm/rpmdb.sqlite": real}, "usr/lib/sysimage/rpm/rpmdb.sqlite"},
		// An older backend that holds packages is taken over an empty SQLite.
		"empty SQLite beside a BerkeleyDB": {map[string]string{"usr/lib/sysimage/rpm/rpmdb.sqlite": empty, "var/lib/rpm/Packages": fixtureBytes(t, "../cataloger/rpmdb/testdata/Packages")}, "var/lib/rpm/Packages"},
		// Nothing holds a package: refused as before, never a clean scan.
		"only the empty one": {map[string]string{"usr/lib/sysimage/rpm/rpmdb.sqlite": empty}, ""},
		"two empty ones":     {map[string]string{"usr/lib/sysimage/rpm/rpmdb.sqlite": empty, "var/lib/rpm/rpmdb.sqlite": empty}, ""},
	} {
		tc.files[osReleasePath] = osReleaseRHEL9
		target, stats, _, err := catalogFromImage(context.Background(), "test-image", rpmImage(t, tc.files))
		if tc.want == "" {
			if err == nil || !strings.Contains(err.Error(), "holds an rpm database") {
				t.Errorf("%s: err = %v, %d cataloged; want the refusal that no database holds one", name, err, stats.Cataloged)
			}
			continue
		}
		if err != nil || stats.Cataloged == 0 {
			t.Errorf("%s: %d cataloged, %v; want the packages of %s", name, stats.Cataloged, err, tc.want)
			continue
		}
		for _, p := range target.Packages {
			if len(p.Locations) != 1 || p.Locations[0].Path != tc.want {
				t.Errorf("%s: %s is read from %+v, want %s", name, p.Name, p.Locations, tc.want)
				break
			}
		}
	}
}

// D170 revised again. On main 19a5dacb an image with two rpm databases
// that both held packages was read from the preferred one and the other was
// never mentioned: 186 installed packages unjudged, exit 0 under
// --fail-on-incomplete. And a preferred database that did not read was
// passed over for a second one in the same silence, where alone it stops the
// scan. Both are reported not read; an empty one and the same file reached
// through a link are not a second inventory and stay unreported.
func TestCatalogFromImage_ASecondRPMDatabaseIsReportedNotRead(t *testing.T) {
	const sys, vlr = "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"
	real, empty := fixtureBytes(t, rpmFixture), fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-no-packages.sqlite")
	other := fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-files.sqlite")
	bdb := fixtureBytes(t, "../cataloger/rpmdb/testdata/Packages")
	broken := real[:len(real)/2]
	for name, tc := range map[string]struct {
		files      map[string]string
		read       string
		unread     string // "" when nothing is to be reported
		wantReason string
	}{
		"two that hold packages":          {map[string]string{sys: real, vlr: other}, sys, vlr, "a second rpm database holding"},
		"the same two, the other way":     {map[string]string{sys: other, vlr: real}, sys, vlr, "a second rpm database holding"},
		"SQLite beside a BerkeleyDB":      {map[string]string{vlr: real, "var/lib/rpm/Packages": bdb}, vlr, "var/lib/rpm/Packages", "a second rpm database holding"},
		"the preferred one is unreadable": {map[string]string{sys: broken, vlr: real}, vlr, sys, "which could not be read"},
		"the second one is unreadable":    {map[string]string{sys: real, vlr: broken}, sys, vlr, "which could not be read"},
		"an empty one is no inventory":    {map[string]string{sys: empty, vlr: real}, vlr, "", ""},
		"one file under both names":       {map[string]string{sys: real, vlr: real}, sys, "", ""},
		"one database":                    {map[string]string{vlr: real}, vlr, "", ""},
	} {
		tc.files[osReleasePath] = osReleaseRHEL9
		img := rpmImage(t, tc.files)
		target, stats, _, err := catalogFromImage(context.Background(), "test-image", img)
		if err != nil || stats.Cataloged == 0 {
			t.Errorf("%s: %d cataloged, %v; want the packages of %s", name, stats.Cataloged, err, tc.read)
			continue
		}
		if got := target.Packages[0].Locations[0].Path; got != tc.read {
			t.Errorf("%s: read from %s, want %s", name, got, tc.read)
		}
		un := img.Unresolved()
		if tc.unread == "" {
			if len(un) != 0 {
				t.Errorf("%s: reported not read: %+v, want nothing", name, un)
			}
			continue
		}
		if len(un) != 1 || un[0].Path != tc.unread || !strings.Contains(un[0].Reason, tc.wantReason) || !strings.Contains(un[0].Reason, "the one at "+tc.read+" was read") {
			t.Errorf("%s: not read = %+v, want %s (%s), naming %s as read", name, un, tc.unread, tc.wantReason, tc.read)
		}
	}
}

// The same through the command: the line on stderr, unread[] and exit 2
// under --fail-on-incomplete=target, which is what a pipeline sees; and the
// same file under both names, every relocated image's shape, stays exit 0.
func TestRun_ASecondRPMDatabaseTripsTheIncompleteGate(t *testing.T) {
	const sys, vlr = "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"
	real := fixtureBytes(t, rpmFixture)
	other := fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-files.sqlite")
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0101", "CVE-2031-0101", "no-such-package", "99.0-1"})
	for name, tc := range map[string]struct {
		second string
		exit   int
	}{"a second database": {other, 2}, "one file under both names": {real, 0}} {
		tarPath := filepath.Join(t.TempDir(), "image.tar")
		writeImageTar(t, tarPath, map[string]string{osReleasePath: osReleaseRHEL9, sys: real, vlr: tc.second})
		var out, errOut bytes.Buffer
		code := Run(context.Background(), db, "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true, FailOnIncompleteTarget: true}, &out, &errOut)
		var doc report.Document
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: decode: %v (stderr: %s)", name, err, errOut.String())
		}
		said := strings.Contains(errOut.String(), "not read: "+vlr+" (a second rpm database holding")
		if code != tc.exit || (len(doc.Unread) == 1) != (tc.exit == 2) || said != (tc.exit == 2) {
			t.Errorf("%s: exit %d, unread %+v, said on stderr %v; want exit %d\n%s", name, code, doc.Unread, said, tc.exit, errOut.String())
		}
		if tc.exit == 2 && (len(doc.Unread) != 1 || doc.Unread[0].Path != vlr) {
			t.Errorf("%s: unread = %+v, want %s", name, doc.Unread, vlr)
		}
	}
}

// Where another format is the inventory, no rpm database was read, so none
// is said to have been: the chosen one is the second package database, as
// before, and the other is not described against it.
func TestCatalogFromImage_TwoRPMDatabasesBesideAnotherInventory(t *testing.T) {
	img := rpmImage(t, map[string]string{
		osReleasePath: osReleaseDebian12Bookworm, dpkgDBPath: dpkgOpensslAndGlibc,
		"usr/lib/sysimage/rpm/rpmdb.sqlite": fixtureBytes(t, rpmFixture),
		"var/lib/rpm/rpmdb.sqlite":          fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-files.sqlite"),
	})
	if _, _, _, err := catalogFromImage(context.Background(), "test-image", img); err != nil {
		t.Fatal(err)
	}
	for _, u := range img.Unresolved() {
		if strings.Contains(u.Reason, "second rpm database") || strings.Contains(u.Reason, "was read as this image's inventory and") && !strings.Contains(u.Reason, "dpkg") {
			t.Errorf("not read: %+v, which names an rpm database as read where dpkg's was", u)
		}
	}
	if len(img.Unresolved()) != 1 {
		t.Errorf("not read = %+v, want the one second package database", img.Unresolved())
	}
}

// With no database that holds a package the preferred one is the one read,
// so its own failure is what the scan reports, not the second one's.
func TestCatalogFromImage_NoRPMDatabaseHoldsAPackage_ThePreferredOneAnswers(t *testing.T) {
	real, empty := fixtureBytes(t, rpmFixture), fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-no-packages.sqlite")
	img := rpmImage(t, map[string]string{
		osReleasePath: osReleaseRHEL9, "usr/lib/sysimage/rpm/rpmdb.sqlite": real[:len(real)/2], "var/lib/rpm/rpmdb.sqlite": empty,
	})
	_, _, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err == nil || !strings.Contains(err.Error(), "usr/lib/sysimage/rpm/rpmdb.sqlite") || strings.Contains(err.Error(), "holds an rpm database") {
		t.Errorf("err = %v, want the preferred database's own read error", err)
	}
}
