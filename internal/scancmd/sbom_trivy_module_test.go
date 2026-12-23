package scancmd

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// moduleStreamDB holds one advisory per stream of one modular package, so a
// finding says which stream the package was judged on.
func moduleStreamDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for id, stream := range map[string]string{"RHSA-STREAM-A": "gadget:18", "RHSA-STREAM-B": "gadget:20"} {
		if err := w.Put(advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "fixture",
			Affected: []advisory.Affected{{Ecosystem: "Red Hat:8", Name: "gadget", ModuleStream: stream,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "99.0-1.module+el8.10.0+1+aa"}}}}}},
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"fixture": {Ecosystems: []string{"Red Hat:8"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// Trivy states an rpm's module stream in the purl's modularitylabel
// qualifier and in a property of its own (measured 2026-12-23: all 8 modular
// rpms of ubi8/nodejs-18 carry both, the same label). Neither was read, so
// each was skipped with "no module stream could be read".
func TestRun_TrivyModularityLabelIsTheModuleStream(t *testing.T) {
	db := moduleStreamDB(t)
	const (
		a         = "gadget:18:8100020250506132245:489197e6"
		aRebuilt  = "gadget:18:8100020260101000000:489197e6"
		b         = "gadget:20:8100020250506132245:489197e6"
		skipped   = "" // not judged on either stream
		trivyProp = "aquasecurity:trivy:Modularitylabel"
		syftProp  = "syft:metadata:modularityLabel"
	)
	for _, tc := range []struct {
		name       string
		qualifiers string
		props      [][2]string
		want       string
		reason     string // the skip's
		spdx       bool   // the row needs no property, so SPDX states it too
	}{
		{"qualifier and property agree", "&modularitylabel=" + a, [][2]string{{trivyProp, a}}, "RHSA-STREAM-A", "", false},
		{"qualifier alone", "&modularitylabel=" + b, nil, "RHSA-STREAM-B", "", true},
		{"property alone", "", [][2]string{{trivyProp, b}}, "RHSA-STREAM-B", "", false},
		{"rpmmod still read", "&rpmmod=" + a, nil, "RHSA-STREAM-A", "", true},
		{"rpmmod and the same label", "&rpmmod=" + a + "&modularitylabel=" + a, nil, "RHSA-STREAM-A", "", true},
		{"syft's property still read", "", [][2]string{{syftProp, b}}, "RHSA-STREAM-B", "", false},
		{"syft's property and the same label", "&modularitylabel=" + b, [][2]string{{syftProp, b}, {trivyProp, b}}, "RHSA-STREAM-B", "", false},

		// Two different labels: judged on neither.
		{"qualifier against property", "&modularitylabel=" + a, [][2]string{{trivyProp, b}}, skipped, "not judged on either", false},
		{"two builds of one stream", "&modularitylabel=" + a, [][2]string{{trivyProp, aRebuilt}}, skipped, "not judged on either", false},
		{"two properties", "", [][2]string{{trivyProp, a}, {trivyProp, b}}, skipped, "not judged on either", false},
		{"rpmmod against qualifier", "&rpmmod=" + a + "&modularitylabel=" + b, nil, skipped, "not judged on either", true},
		{"rpmmod against property", "&rpmmod=" + a, [][2]string{{trivyProp, b}}, skipped, "not judged on either", false},
		{"syft's property against qualifier", "&modularitylabel=" + a, [][2]string{{syftProp, b}}, skipped, "not judged on either", false},
		{"syft's property against Trivy's", "", [][2]string{{syftProp, b}, {trivyProp, a}}, skipped, "not judged on either", false},
		// The purl's own two labels differ whatever a property says. With
		// syft's property agreeing with one of them the purl's contradiction
		// was not looked at, and the document was judged where the same purl
		// in SPDX was not.
		{"rpmmod against qualifier, beside syft's property for the qualifier's", "&rpmmod=" + a + "&modularitylabel=" + b, [][2]string{{syftProp, b}}, skipped, "not judged on either", false},
		{"rpmmod against qualifier, beside syft's property for the rpmmod's", "&rpmmod=" + a + "&modularitylabel=" + b, [][2]string{{syftProp, a}}, skipped, "not judged on either", false},
		{"rpmmod against qualifier, beside both properties", "&rpmmod=" + a + "&modularitylabel=" + b, [][2]string{{syftProp, b}, {trivyProp, b}}, skipped, "not judged on either", false},
		// Kept as it was: syft's property stands for the label where the purl
		// states an rpmmod alone. No producer writes both.
		{"syft's property beside another rpmmod", "&rpmmod=" + a, [][2]string{{syftProp, b}}, "RHSA-STREAM-B", "", false},
		// No label, or half of one, is no stream.
		{"no label", "", nil, skipped, "no module stream could be read", true},
		{"half a label", "&modularitylabel=gadget:18", nil, skipped, "no module stream could be read", true},
	} {
		purl := "pkg:rpm/redhat/gadget@1.0-1.module%2Bel8.10.0%2B1%2Baa?arch=x86_64&distro=redhat-8.10" + tc.qualifiers
		var props []string
		for _, p := range tc.props {
			props = append(props, fmt.Sprintf(`{"name":%q,"value":%q}`, p[0], p[1]))
		}
		docs := map[string]string{"cyclonedx": trivyBOM("redhat", "8.10", purl, "gadget", "1.0-1.module+el8.10.0+1+aa", strings.Join(props, ","))}
		if tc.spdx {
			docs["spdx"] = `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-g","name":"gadget","externalRefs":[` + spdxRef(purl) + `]}]}`
		}
		for format, doc := range docs {
			_, got, stderr := runSBOMJSON(t, db, writeSBOM(t, format, doc))
			var ids []string
			for _, f := range got.Findings {
				ids = append(ids, f.Advisory.ID)
			}
			if tc.want != skipped {
				if len(ids) != 1 || ids[0] != tc.want || len(got.Skipped) != 0 {
					t.Errorf("%s, %s: findings %v skipped %+v, want %s\nstderr: %s", format, tc.name, ids, got.Skipped, tc.want, stderr)
				}
				continue
			}
			if len(ids) != 0 || len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0].Reason, tc.reason) {
				t.Errorf("%s, %s: findings %v skipped %+v, want one skip saying %q\nstderr: %s", format, tc.name, ids, got.Skipped, tc.reason, stderr)
			}
		}
	}
}
