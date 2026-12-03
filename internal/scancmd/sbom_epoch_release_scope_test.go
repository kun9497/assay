package scancmd

import (
	"fmt"
	"testing"

	"github.com/kun9497/assay/internal/cataloger/rpmdb"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// QA 2026-12-03 H1. D153's source-epoch pass pooled every rpm of an SBOM by
// SRPM file name and package name, whatever release it named. A Rocky 9
// openssl of epoch 2 built from openssl-1.1.1k-1.el8.src.rpm lent its epoch
// to Rocky 8's qa-binary, whose source then read 2:1.1.1k-1.el8 and sorted
// above every Rocky 8 fix: the Rocky 8 findings were gone and the scan
// exited 0, in CycloneDX and SPDX alike, with no VEX involved.

// sbomRPMRows is sbomRPM with a distro per row: {name, version, epoch,
// upstream, distro}.
func sbomRPMRows(format string, rows [][5]string) string {
	var purls []string
	for _, r := range rows {
		purl := fmt.Sprintf("pkg:rpm/rocky/%s@%s?arch=x86_64&distro=%s&upstream=%s", r[0], r[1], r[4], r[3])
		if r[2] != "" {
			purl += "&epoch=" + r[2]
		}
		purls = append(purls, purl)
	}
	var body string
	for i, r := range rows {
		if i > 0 {
			body += ","
		}
		switch format {
		case "cyclonedx":
			body += fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":%q}`, r[0], r[1], purls[i])
		case "spdx":
			body += fmt.Sprintf(`{"SPDXID":"SPDXRef-%d","name":%q,"externalRefs":[{"referenceType":"purl","referenceLocator":%q}]}`, i, r[0], purls[i])
		}
	}
	if format == "cyclonedx" {
		return `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[` + body + `]}`
	}
	return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[` + body + `]}`
}

func TestRun_AnotherReleasesEpochDoesNotReachThisReleasesSource(t *testing.T) {
	db := vexDB(t, "Rocky Linux:8", vexAdv{"RLSA-2031:1", "CVE-2031-9301", "openssl", "1:1.1.1k-2.el8"})
	rocky8 := [5]string{"qa-binary", "1.1.1k-1.el8", "", "openssl-1.1.1k-1.el8.src.rpm", "rocky-8"}
	rocky9 := [5]string{"openssl", "1.1.1k-1.el8", "2", "openssl-1.1.1k-1.el8.src.rpm", "rocky-9"}
	for _, format := range []string{"cyclonedx", "spdx"} {
		for name, rows := range map[string][][5]string{
			"rocky 8 alone":      {rocky8},
			"rocky 9 after":      {rocky8, rocky9},
			"rocky 9 first":      {rocky9, rocky8},
			"rocky 9 epoch 1":    {rocky8, {"openssl", "1.1.1k-1.el8", "1", "openssl-1.1.1k-1.el8.src.rpm", "rocky-9"}},
			"rocky 9 subpackage": {rocky8, {"openssl-libs", "1.1.1k-1.el8", "2", "openssl-1.1.1k-1.el8.src.rpm", "rocky-9"}},
		} {
			t.Run(format+"/"+name, func(t *testing.T) {
				sbom := writeSBOM(t, format, sbomRPMRows(format, rows))
				code, doc, stderr := runSBOMJSON(t, db, sbom)
				var found bool
				for _, f := range doc.Findings {
					if f.Package.Name == "qa-binary" && f.Package.Ecosystem == "Rocky Linux:8" {
						found = true
						if f.Package.Source == nil || f.Package.Source.Version != "1.1.1k-1.el8" {
							t.Errorf("qa-binary source = %+v, want openssl 1.1.1k-1.el8: no Rocky 8 package carries an epoch", f.Package.Source)
						}
					}
				}
				// Rocky 9's own packages are outside the database's coverage, so
				// exit is 2 where they are listed; the Rocky 8 finding is what is
				// held, and it must be there in every shape.
				if !found {
					t.Errorf("exit=%d findings=%+v, want the Rocky 8 qa-binary finding (stderr: %s)", code, doc.Findings, stderr)
				}
			})
		}
	}
}

// The helper, directly: within one release D153's order is unchanged (the
// main package's epoch reaches its subpackage), across releases nothing
// is lent.
func TestResolveSourceVersions_ScopedToTheEcosystemKey(t *testing.T) {
	src := func(name string) *pkgmeta.SourcePackage { return &pkgmeta.SourcePackage{Name: name} }
	pkgs := []pkgmeta.Package{
		{Name: "openssl", Version: "2:1.1.1k-1.el8", Ecosystem: "Rocky Linux:9", Upstream: "openssl-1.1.1k-1.el8.src.rpm", Source: src("openssl")},
		{Name: "qa-binary", Version: "1.1.1k-1.el8", Ecosystem: "Rocky Linux:8", Upstream: "openssl-1.1.1k-1.el8.src.rpm", Source: src("openssl")},
		{Name: "perl", Version: "4:5.32.1-484.el9", Ecosystem: "Red Hat:9", Upstream: "perl-5.32.1-484.el9.src.rpm", Source: src("perl")},
		{Name: "perl-B", Version: "1.80-484.el9", Ecosystem: "Red Hat:9", Upstream: "perl-5.32.1-484.el9.src.rpm", Source: src("perl")},
	}
	rpmdb.ResolveSourceVersions(pkgs)
	for i, want := range []string{"2:1.1.1k-1.el8", "1.1.1k-1.el8", "4:5.32.1-484.el9", "4:5.32.1-484.el9"} {
		if got := pkgs[i].Source.Version; got != want {
			t.Errorf("%s (%s) source version = %q, want %q", pkgs[i].Name, pkgs[i].Ecosystem, got, want)
		}
	}
}
