package scancmd

import (
	"context"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/osrelease"
)

// QA 2026-12-02 F7. Arch's own os-release (the filesystem package's) has no
// VERSION_ID and BUILD_ID=rolling. Its pacman packages were matched under
// Arch:rolling but carried no purl, so a VEX statement about libxml2 matched
// nothing and the finding gated: exit 1 where the same image with
// VERSION_ID=rolling, and the same package in an SBOM, were suppressed.

const osReleaseArchFilesystem = "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n"

func archLibxml2Image(osRelease string) map[string]string {
	return map[string]string{
		osReleasePath: osRelease,
		"var/lib/pacman/local/libxml2-2.15.3-1/desc": archDesc("libxml2", "2.15.3-1", "libxml2"),
	}
}

// The caller's test, through Run: the VEX statement reaches the package.
func TestRun_ArchRollingPackagesAnswerToTheirPURL(t *testing.T) {
	db := vexDB(t, "Arch:rolling", vexAdv{"AVG-2898", "CVE-2031-2898", "libxml2", "2.15.4-1"})
	vex := writeVEX(t, stmt("AVG-2898", product("pkg:alpm/arch/libxml2@2.15.3-1")))
	for _, tc := range []struct {
		name      string
		osRelease string
	}{
		{"BUILD_ID=rolling, no VERSION_ID", osReleaseArchFilesystem},
		{"VERSION_ID=rolling", "ID=arch\nVERSION_ID=rolling\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, doc, stderr := runImage(t, db, archLibxml2Image(tc.osRelease),
				Options{FailOnUnknown: true, VEXFiles: []string{vex}})
			if code != 0 || len(doc.Findings) != 0 || len(doc.Suppressed) != 1 {
				t.Fatalf("exit=%d findings=%d suppressed=%d, want 0/0/1: the statement names this package (stderr: %s)",
					code, len(doc.Findings), len(doc.Suppressed), stderr)
			}
			if got := doc.Suppressed[0].Package.PURL; !strings.Contains(got, "distro=arch-rolling") {
				t.Errorf("purl = %q, want syft's distro=arch-rolling", got)
			}
		})
	}
	// The control: no VEX, the finding stands.
	code, doc, stderr := runImage(t, db, archLibxml2Image(osReleaseArchFilesystem), Options{FailOnUnknown: true})
	if code != 1 || len(doc.Findings) != 1 {
		t.Fatalf("without VEX: exit=%d findings=%d, want the AVG-2898 finding (stderr: %s)", code, len(doc.Findings), stderr)
	}
}

// BUILD_ID is read, and fills a missing release for Arch alone: a Debian sid
// with a BUILD_ID still gets no purl (no measured spelling, no key).
func TestCatalogFromImage_BuildIDFillsArchsReleaseOnly(t *testing.T) {
	d, err := osrelease.Parse(strings.NewReader(osReleaseArchFilesystem))
	if err != nil || d.BuildID != "rolling" {
		t.Fatalf("Parse = %+v, %v; want BuildID rolling", d, err)
	}
	img := archImage(t, archLibxml2Image(osReleaseArchFilesystem))
	target, _, _, err := catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	if len(target.Packages) != 1 || target.Packages[0].PURL != "pkg:alpm/arch/libxml2@2.15.3-1?distro=arch-rolling&upstream=libxml2" {
		t.Fatalf("packages = %+v, want libxml2 with distro=arch-rolling", target.Packages)
	}

	img = archImage(t, map[string]string{
		osReleasePath: "ID=debian\nBUILD_ID=rolling\n",
		dpkgDBPath:    dpkgOpensslAndGlibc,
	})
	target, _, _, err = catalogFromImage(context.Background(), "test-image", img)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range target.Packages {
		if p.PURL != "" {
			t.Errorf("%s got purl %q; a Debian with no VERSION_ID gets none", p.Name, p.PURL)
		}
	}
}
