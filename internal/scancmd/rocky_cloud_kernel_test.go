package scancmd

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// cloudKernelDB holds, under eco, the three kernel records the rule is about:
// a cloud record and its mainline twin for one CVE, and a cloud record that
// has no twin. The CVE is in upstream, where Rocky's records carry it, so the
// twins are two findings and not one.
func cloudKernelDB(t *testing.T, eco string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ id, cve, fixed string }{
		{"RXSA-TWIN", "CVE-2031-9601", "0:4.18.0-553.180.1.el8_10.cloud.0.1"},
		{"RLSA-TWIN", "CVE-2031-9601", "0:4.18.0-553.180.1.el8_10"},
		{"RXSA-ALONE", "CVE-2031-9602", "0:4.18.0-425.13.1.el8_7.cloud"},
	} {
		if err := w.Put(advisory.Advisory{ID: r.id, Kind: advisory.KindVulnerability, Database: "fixture",
			Upstream: []string{r.cve},
			Affected: []advisory.Affected{{Ecosystem: eco, Name: "kernel",
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: r.fixed}}}}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"fixture": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// Rocky's cloud kernel advisories (RXSA) state their fix as the cloud
// rebuild, under the plain Rocky key. rpm orders the mainline build with the
// same fix just below its cloud twin, so the patched mainline kernel was
// reported: kernel-headers 4.18.0-553.180.1.el8_10, the very build
// RLSA-2026:92209 names as the fix, with RXSA-2026:92209 as a critical
// finding (21 of the 28 RXSA records have such a twin).
//
// A package that is not a cloud build is held against a cloud record at the
// build the cloud one was rebuilt from. Below that build nothing changes,
// which keeps the CVEs of the four RXSA records that have no RLSA.
func TestRun_ARockyCloudKernelRecordIsReadAtItsMainlineBuild(t *testing.T) {
	db := cloudKernelDB(t, "Rocky Linux:8")
	for _, tc := range []struct {
		name      string
		installed string
		want      []string // the records reported
	}{
		// Mainline builds.
		{"mainline at the twin's fix", "4.18.0-553.180.1.el8_10", nil},
		{"mainline above it", "4.18.0-553.181.1.el8_10", nil},
		{"mainline below it", "4.18.0-553.123.1.el8_10", []string{"RLSA-TWIN", "RXSA-TWIN"}},
		{"mainline at the build the lone cloud record was rebuilt from", "4.18.0-425.13.1.el8_7", []string{"RLSA-TWIN", "RXSA-TWIN"}},
		{"mainline below the lone cloud record", "4.18.0-425.10.1.el8_7", []string{"RLSA-TWIN", "RXSA-ALONE", "RXSA-TWIN"}},
		// Cloud builds, compared as written.
		{"cloud at its fix", "4.18.0-553.180.1.el8_10.cloud.0.1", nil},
		{"cloud below its fix", "4.18.0-553.123.1.el8_10.cloud.0.1", []string{"RLSA-TWIN", "RXSA-TWIN"}},
		{"cloud at the lone record's fix", "4.18.0-425.13.1.el8_7.cloud", []string{"RLSA-TWIN", "RXSA-TWIN"}},
		{"cloud below the lone record's fix", "4.18.0-425.10.1.el8_7.cloud", []string{"RLSA-TWIN", "RXSA-ALONE", "RXSA-TWIN"}},
		// An earlier rebuild of the same mainline build is still below a
		// later one: the tail is cut for a mainline package only.
		{"cloud at an earlier rebuild of the fix's build", "4.18.0-553.180.1.el8_10.cloud.0.0", []string{"RXSA-TWIN"}},
	} {
		purl := "pkg:rpm/rocky/kernel@" + tc.installed + "?arch=x86_64&distro=rocky-8.10"
		_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", onePurl("cyclonedx", "kernel", tc.installed, purl)))
		var got []string
		for _, f := range doc.Findings {
			got = append(got, f.Advisory.ID)
		}
		sort.Strings(got)
		if strings.Join(got, " ") != strings.Join(tc.want, " ") || len(doc.Skipped) != 0 {
			t.Errorf("%s (%s): findings %v skipped %+v, want %v\nstderr: %s", tc.name, tc.installed, got, doc.Skipped, tc.want, stderr)
		}
	}

	// A subpackage is judged on its source's version, and that is where the
	// tail is looked for.
	const headers = "pkg:rpm/rocky/kernel-headers@4.18.0-553.180.1.el8_10?arch=x86_64&distro=rocky-8.10&upstream=kernel-4.18.0-553.180.1.el8_10.src.rpm"
	if code, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", onePurl("cyclonedx", "kernel-headers", "4.18.0-553.180.1.el8_10", headers))); code != 0 || len(doc.Findings) != 0 {
		t.Errorf("kernel-headers at the fix: exit %d findings %d, want clean\nstderr: %s", code, len(doc.Findings), stderr)
	}
}

// The tail means Rocky's cloud kernel under a Rocky key only. Elsewhere a
// release that ends the same way is compared as written.
func TestRun_TheCloudTailIsReadOnRockyKeysOnly(t *testing.T) {
	db := cloudKernelDB(t, "AlmaLinux:8")
	purl := "pkg:rpm/almalinux/kernel@4.18.0-553.180.1.el8_10?arch=x86_64&distro=almalinux-8.10"
	_, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, "cyclonedx", onePurl("cyclonedx", "kernel", "4.18.0-553.180.1.el8_10", purl)))
	if len(doc.Findings) != 1 || doc.Findings[0].Advisory.ID != "RXSA-TWIN" {
		t.Errorf("findings %+v, want RXSA-TWIN: under another key the bound is an ordinary version above the installed one\nstderr: %s", doc.Findings, stderr)
	}
}
