package scancmd

import (
	"strings"
	"testing"
)

// QA 2026-12-02 C7 and F9: what a Bitnami marker contributes to the
// incompleteness count. C7: a legacy .bitnami_components.json naming a
// product with no version dropped it in silence, so the image passed the
// strict gate where the same content as an SPDX marker failed it. F9: a
// marker's out-of-scope Maven entry (D99 drops it) failed the strict gate
// when it had no version and passed when it had one.

const dpkgOneBase = "Package: qa-base\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n"

func bitnamiMarkerWith(purls ...string) string {
	var pkgs []string
	for i, purl := range purls {
		id := string(rune('a' + i))
		pkgs = append(pkgs, `{"name":"p`+id+`","SPDXID":"SPDXRef-`+id+`","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"`+purl+`"}]}`)
	}
	return `{"SPDXID":"SPDXRef-DOCUMENT","spdxVersion":"SPDX-2.3","packages":[` + strings.Join(pkgs, ",") + `]}`
}

func TestRun_BitnamiVersionlessProductsGateAlikeInBothMarkers(t *testing.T) {
	db := ecosDB(t, []string{"Debian:12", "Bitnami"})
	strict := Options{FailOnUnknown: true, FailOnIncomplete: true, FailOnIncompleteTarget: true}
	for _, tc := range []struct {
		name     string
		marker   map[string]string
		wantCode int
		wantInc  int
	}{
		// C7: the legacy file and an SPDX marker, the same unversioned
		// PostgreSQL, the same verdict.
		{"legacy, no version", map[string]string{bitnamiLegacyPath: `{"postgresql":{"arch":"amd64","type":"NAMI"}}`}, 2, 1},
		{"spdx, no version", map[string]string{"opt/bitnami/postgresql/.spdx-postgresql.spdx": bitnamiMarkerWith("pkg:bitnami/postgresql")}, 2, 1},
		{"legacy, versioned", map[string]string{bitnamiLegacyPath: `{"postgresql":{"arch":"amd64","type":"NAMI","version":"17.5.0-14"}}`}, 0, 0},
		// The legacy file's unversioned entry is not counted again when the
		// SPDX marker of the same product speaks for it.
		{"legacy unversioned beside a versioned marker", map[string]string{
			bitnamiLegacyPath: `{"postgresql":{"type":"NAMI"}}`,
			"opt/bitnami/postgresql/.spdx-postgresql.spdx": bitnamiMarkerWith("pkg:bitnami/postgresql@17.5.0-14"),
		}, 0, 0},
		// A marker named for another component that lists the product (a
		// common/ marker naming postgresql) speaks for it too.
		{"legacy unversioned beside another marker that versions it", map[string]string{
			bitnamiLegacyPath:                      `{"postgresql":{"type":"NAMI"}}`,
			"opt/bitnami/common/.spdx-common.spdx": bitnamiMarkerWith("pkg:bitnami/postgresql@17.5.0-14"),
		}, 0, 0},
		{"legacy and marker both unversioned: one product, one skip", map[string]string{
			bitnamiLegacyPath: `{"postgresql":{"type":"NAMI"}}`,
			"opt/bitnami/postgresql/.spdx-postgresql.spdx": bitnamiMarkerWith("pkg:bitnami/postgresql"),
		}, 2, 1},
		// F9: an out-of-scope Maven entry is the same with or without a
		// version; a real Bitnami entry without one still gates.
		{"maven versioned", map[string]string{"opt/bitnami/test/.spdx-test.spdx": bitnamiMarkerWith("pkg:bitnami/qa-local@1.0.0", "pkg:maven/org.example/test@1.0")}, 0, 0},
		{"maven versionless", map[string]string{"opt/bitnami/test/.spdx-test.spdx": bitnamiMarkerWith("pkg:bitnami/qa-local@1.0.0", "pkg:maven/org.example/test")}, 0, 0},
		{"bitnami versionless", map[string]string{"opt/bitnami/test/.spdx-test.spdx": bitnamiMarkerWith("pkg:bitnami/qa-local@1.0.0", "pkg:bitnami/test")}, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{osReleasePath: osReleaseDebian12, dpkgDBPath: dpkgOneBase}
			for k, v := range tc.marker {
				files[k] = v
			}
			code, doc, stderr := runImage(t, db, files, strict)
			if code != tc.wantCode || doc.Summary.TargetIncomplete != tc.wantInc {
				t.Errorf("exit=%d targetIncomplete=%d, want %d/%d (summary %+v; stderr: %s)",
					code, doc.Summary.TargetIncomplete, tc.wantCode, tc.wantInc, doc.Summary, stderr)
			}
		})
	}
}
