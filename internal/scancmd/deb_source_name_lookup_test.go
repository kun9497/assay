package scancmd

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// rangeAdv is one record for one package: fixed "" is a range no fix closes.
type rangeAdv struct {
	id, pkg, fixed string
}

// rangeDB builds a database covering eco with advs in it, each its own CVE.
func rangeDB(t *testing.T, eco string, advs ...rangeAdv) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range advs {
		events := []advisory.Event{{Introduced: "0"}}
		if a.fixed != "" {
			events = append(events, advisory.Event{Fixed: a.fixed})
		}
		if err := w.Put(advisory.Advisory{
			ID: a.id, Kind: advisory.KindVulnerability, Database: "TEST",
			Aliases: []string{fmt.Sprintf("CVE-2031-%04d", 9300+i)},
			Affected: []advisory.Affected{{Ecosystem: eco, Name: a.pkg,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: events}}}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{eco}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// onePurl is a document holding one package, in both formats.
func onePurl(format, name, version, purl string) string {
	if format == "spdx" {
		return fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[
 {"SPDXID":"SPDXRef-p","name":%q,"versionInfo":%q,"externalRefs":[{"referenceType":"purl","referenceLocator":%q}]}]}`, name, version, purl)
	}
	return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
 {"type":"library","name":%q,"version":%q,"purl":%q}]}`, name, version, purl)
}

// On Debian and Ubuntu an advisory names a SOURCE package. Ubuntu 22.04
// builds the binary runc from the source runc-app, and keeps another source
// that is called runc, builds only a -dev package and is never fixed. A
// package was looked up under its own name as well as its source's, so the
// patched binary was judged by the other source's record and reported with
// no fix: 67 findings on four patched packages of one release, 64 of them
// reached through the binary's name alone (measured 2026-12-23).
//
// Each row has a record under the binary's name that no fix closes, so a
// lookup under that name always reports.
func TestRun_ADebBinaryIsNotJudgedByAnotherSourceOfItsName(t *testing.T) {
	type row struct {
		name     string
		eco      string
		purl     string // the binary gadget at 1.3.4-1
		want     []string
		matched  string // the name the one finding was reached under
		wantExit int
	}
	const (
		byBinaryName = "OTHER-SOURCE-NAMED-LIKE-THE-BINARY"
		bySource     = "OWN-SOURCE"
	)
	rows := []row{
		{"ubuntu: source at its fix",
			"Ubuntu:22.04:LTS", "pkg:deb/ubuntu/gadget@1.3.4-1?arch=amd64&distro=ubuntu-22.04&upstream=gadget-app", nil, "", 0},
		{"ubuntu: source below its fix",
			"Ubuntu:22.04:LTS", "pkg:deb/ubuntu/gadget@1.3.4-1?arch=amd64&distro=ubuntu-22.04&upstream=gadget-app%401.3.3-1", []string{bySource}, "gadget-app", 1},
		{"debian: source at its fix",
			"Debian:12", "pkg:deb/debian/gadget@1.3.4-1?arch=amd64&distro=debian-12&upstream=gadget-app", nil, "", 0},
		{"debian: source below its fix",
			"Debian:12", "pkg:deb/debian/gadget@1.3.4-1?arch=amd64&distro=debian-12&upstream=gadget-app%401.3.3-1", []string{bySource}, "gadget-app", 1},

		// The document names no source: the package's own name is the only
		// one there is, and it is looked up as before.
		{"ubuntu: no source stated",
			"Ubuntu:22.04:LTS", "pkg:deb/ubuntu/gadget@1.3.4-1?arch=amd64&distro=ubuntu-22.04", []string{byBinaryName}, "gadget", 1},
		// The package is its own source.
		{"ubuntu: the source has the binary's name",
			"Ubuntu:22.04:LTS", "pkg:deb/ubuntu/gadget@1.3.4-1?arch=amd64&distro=ubuntu-22.04&upstream=gadget", []string{byBinaryName}, "gadget", 1},

		// Where the feed names binary packages too, both names are still
		// looked up: 1,520 of Alpine's 33,589 entries name no source, and
		// the rpm feeds are written against binary names.
		{"alpine: both names",
			"Alpine:v3.19", "pkg:apk/alpine/gadget@1.3.4-r1?arch=x86_64&distro=alpine-3.19&upstream=gadget-app", []string{byBinaryName}, "gadget", 1},
		{"rocky: both names",
			"Rocky Linux:9", "pkg:rpm/rocky/gadget@1.3.4-1.el9?arch=x86_64&distro=rocky-9.4&upstream=gadget-app-1.3.4-1.el9.src.rpm", []string{byBinaryName}, "gadget", 1},
	}
	for _, tc := range rows {
		fixed := "1.3.4-1"
		switch {
		case strings.HasPrefix(tc.eco, "Alpine:"):
			fixed = "1.3.4-r1"
		case strings.HasPrefix(tc.eco, "Rocky"):
			fixed = "0:1.3.4-1.el9"
		}
		db := rangeDB(t, tc.eco, rangeAdv{byBinaryName, "gadget", ""}, rangeAdv{bySource, "gadget-app", fixed})
		version := strings.TrimPrefix(tc.purl[strings.Index(tc.purl, "@")+1:strings.Index(tc.purl, "?")], "")
		for _, format := range []string{"cyclonedx", "spdx"} {
			code, doc, stderr := runSBOMJSON(t, db, writeSBOM(t, format, onePurl(format, "gadget", version, tc.purl)))
			var ids []string
			for _, f := range doc.Findings {
				ids = append(ids, f.Advisory.ID)
			}
			sort.Strings(ids)
			if code != tc.wantExit || strings.Join(ids, ",") != strings.Join(tc.want, ",") || len(doc.Skipped) != 0 {
				t.Errorf("%s, %s: exit %d findings %v skipped %d, want exit %d findings %v and no skip\nstderr: %s",
					tc.name, format, code, ids, len(doc.Skipped), tc.wantExit, tc.want, stderr)
				continue
			}
			if len(doc.Findings) == 1 && doc.Findings[0].MatchedName != tc.matched {
				t.Errorf("%s, %s: reached under %q, want %q", tc.name, format, doc.Findings[0].MatchedName, tc.matched)
			}
			if doc.Summary.Evaluated != 1 {
				t.Errorf("%s, %s: evaluated %d, want 1: the package is judged, by its source", tc.name, format, doc.Summary.Evaluated)
			}
		}
	}
}
