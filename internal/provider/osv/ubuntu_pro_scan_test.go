package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/store"
)

// From Canonical's record and tracker to the report: a database written from
// what Fetch emits, scanned with scancmd.Run. Here rather than beside Run's
// own tests because only this package can point the provider at a tracker
// other than Canonical's.
func TestScan_UbuntuProOnlyCVE(t *testing.T) {
	record := func(cve, pkg string) string {
		b, err := json.Marshal(map[string]any{"id": "UBUNTU-" + cve, "upstream": []string{cve},
			"severity": []any{map[string]any{"type": "Ubuntu", "score": "high"}},
			"affected": []any{proEntry("Ubuntu:Pro:20.04:LTS", pkg, "7.1-2+esm3")}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	got, prov, _ := fetchUbuntuPro(t,
		map[string]string{
			"a.json": record("CVE-2026-9320", "closed"),
			"b.json": record("CVE-2026-9321", "unlisted"),
			"c.json": record("CVE-2026-9322", "clean"),
		},
		map[string]string{
			"active/CVE-2026-9320": "Candidate: CVE-2026-9320\nfocal_closed: ignored (end of standard support, was needed)\n",
			"active/CVE-2026-9321": "Candidate: CVE-2026-9321\nesm-infra/focal_unlisted: released (7.1-2+esm3)\n",
			"active/CVE-2026-9322": "Candidate: CVE-2026-9322\nfocal_clean: not-affected (code not present)\n",
		})
	db := ubuntuProDB(t, got, prov)

	for _, tc := range []struct {
		name, source, version string
		finding, state        string
		skipped               int
	}{
		{"mainline, line closed", "closed", "7.1-2", "UBUNTU-CVE-2026-9320", "wont-fix", 0},
		{"mainline, no line", "unlisted", "7.1-2", "UBUNTU-CVE-2026-9321", "unknown", 0},
		{"mainline, not affected", "clean", "7.1-2", "", "", 0},
		{"the ESM build before the fix", "closed", "7.1-2+esm1", "", "", 1},
		{"the ESM build at the fix", "closed", "7.1-2+esm3", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkUbuntuProScan(t, db, tc.source, tc.version, tc.finding, tc.state, tc.skipped)
		})
	}
}

// A Pro range that ends at a build versioned as a mainline one: the scan
// reports exactly the builds the record lists, and neither a build between
// two of them nor the fix, which a Pro system has on this same key.
func TestScan_UbuntuProUnmarkedFixReportsOnlyListedBuilds(t *testing.T) {
	record := func(cve, pkg, fixed string, versions ...string) string {
		b, err := json.Marshal(map[string]any{"id": "UBUNTU-" + cve, "upstream": []string{cve},
			"severity": []any{map[string]any{"type": "Ubuntu", "score": "high"}},
			"affected": []any{proEntry("Ubuntu:Pro:20.04:LTS", pkg, fixed, versions...)}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	got, prov, progress := fetchUbuntuPro(t,
		map[string]string{
			"a.json": record("CVE-2026-9330", "gadget", "5.4.0-218.238", "5.4.0-9.12", "5.4.0-200.220", "5.4.0-216.236", "5.4.0-216.236+esm1"),
			"b.json": record("CVE-2026-9331", "clean", "5.4.0-218.238", "5.4.0-216.236"),
		},
		map[string]string{
			"active/CVE-2026-9330": "Candidate: CVE-2026-9330\nfocal_gadget: ignored (end of standard support, was needed)\nesm-infra/focal_gadget: released (5.4.0-218.238)\n",
			"active/CVE-2026-9331": "Candidate: CVE-2026-9331\nfocal_clean: not-affected (code not present)\n",
		})
	if want := "1 of them name(s) only the 3 build(s) the record lists"; !strings.Contains(progress, want) {
		t.Errorf("progress lacks %q:\n%s", want, progress)
	}
	db := ubuntuProDB(t, got, prov)
	const cve = "UBUNTU-CVE-2026-9330"
	for _, tc := range []struct {
		name, source, version, finding string
		skipped                        int
	}{
		{"the first listed build", "gadget", "5.4.0-9.12", cve, 0},
		{"the last listed build", "gadget", "5.4.0-216.236", cve, 0},
		{"a build between two listed ones", "gadget", "5.4.0-208.228", "", 0},
		{"a build after the last listed one", "gadget", "5.4.0-217.237", "", 0},
		{"the fix", "gadget", "5.4.0-218.238", "", 0},
		{"a build after the fix", "gadget", "5.4.0-220.240", "", 0},
		{"a listed ESM build", "gadget", "5.4.0-216.236+esm1", "", 1},
		{"a package the tracker calls not affected", "clean", "5.4.0-216.236", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkUbuntuProScan(t, db, tc.source, tc.version, tc.finding, "unknown", tc.skipped)
		})
	}
}

// ubuntuProDB writes what Fetch emitted to a database and returns its path.
func ubuntuProDB(t *testing.T, got map[string]advisory.Advisory, prov store.Provenance) string {
	t.Helper()
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range got {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": prov}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return db
}

// checkUbuntuProScan scans one deb package of source src and checks its one
// finding, or that it has none when finding is empty.
func checkUbuntuProScan(t *testing.T, db, src, version, finding, state string, skipped int) {
	t.Helper()
	sbom := filepath.Join(t.TempDir(), "s.cdx.json")
	doc := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
 {"type":"library","name":"libgadget1","version":%q,"purl":"pkg:deb/ubuntu/libgadget1@%s?arch=amd64&distro=ubuntu-20.04&upstream=%s"}]}`,
		version, version, src)
	if err := os.WriteFile(sbom, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	scancmd.Run(context.Background(), db, sbom, scancmd.Options{Output: "json"}, &out, &errOut)
	var rep struct {
		Summary struct {
			NotEvaluated int `json:"notEvaluated"`
		} `json:"summary"`
		Findings []struct {
			Advisory struct {
				ID string `json:"id"`
			} `json:"advisory"`
			FixState  string `json:"fixState"`
			Unfixable bool   `json:"unfixable"`
			Severity  string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	if rep.Summary.NotEvaluated != skipped {
		t.Errorf("not evaluated = %d, want %d\n%s", rep.Summary.NotEvaluated, skipped, out.String())
	}
	if finding == "" {
		if len(rep.Findings) != 0 {
			t.Errorf("findings = %+v, want none", rep.Findings)
		}
		return
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("%d findings, want 1\n%s", len(rep.Findings), out.String())
	}
	if f := rep.Findings[0]; f.Advisory.ID != finding || f.FixState != state || !f.Unfixable || f.Severity != "high" {
		t.Errorf("finding = %+v, want %s, unfixable, state %s, high", f, finding, state)
	}
}
