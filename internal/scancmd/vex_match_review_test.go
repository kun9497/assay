package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"

	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/severity"
)

// The QA 2026-12-02 VEX matching defects (B2, B3, C4, C5, E10), each driven
// through Run -- the path a scan takes -- and held on the verdict: exit code,
// findings and suppressions together.

// datedVEX writes an OpenVEX document dated ts holding statements.
func datedVEX(t *testing.T, id, ts string, statements ...string) string {
	t.Helper()
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex/` + id + `",` +
		`"author":"QA review","timestamp":"` + ts + `","version":1,"statements":[` +
		strings.Join(statements, ",") + `]}`
	p := filepath.Join(t.TempDir(), id+".json")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// affectedStmt is an "affected" statement about cve naming one product.
func affectedStmt(cve, prod string) string {
	return `{"vulnerability":{"name":"` + cve + `"},"products":[{"@id":"` + prod +
		`"}],"status":"affected","action_statement":"Upgrade."}`
}

type vexVerdict struct {
	code       int
	findings   int
	suppressed int
	incomplete int
}

func scanVerdict(t *testing.T, db, target string, opts Options) vexVerdict {
	t.Helper()
	opts.Output = "json"
	if opts.IgnoreFile == "" {
		opts.IgnoreFile = IgnoreNone
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, target, opts, &out, &errOut)
	var doc report.Document
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d, report does not decode: %v\nstderr: %s", code, err, errOut.String())
	}
	return vexVerdict{code, len(doc.Findings), len(doc.Suppressed), doc.Summary.TargetIncomplete}
}

// B2. One statement names two images, each with its own subcomponent: A
// (amd64) with busybox, B (arm64) with libssl3. On A, B's libssl3 is not A's
// to waive -- a subcomponent is "in" the image product that lists it, and
// only an image product that is the target lends the statement its
// subcomponents. Held in both product orders.
func TestRun_VEXImageSubcomponentsApplyOnlyInsideTheirImage(t *testing.T) {
	var adds []mutate.IndexAddendum
	for _, p := range []struct{ arch, apk string }{{"amd64", "x86_64"}, {"arm64", "aarch64"}} {
		base := vexRegistryImage(t, map[string]string{
			osReleasePath: osReleaseAlpine319,
			apkDBPath:     "P:libssl3\nV:3.1.4-r5\nA:" + p.apk + "\no:openssl\n\n",
		})
		cf, err := base.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		cp := cf.DeepCopy()
		cp.OS, cp.Architecture = "linux", p.arch
		img, err := mutate.ConfigFile(base, cp)
		if err != nil {
			t.Fatal(err)
		}
		adds = append(adds, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: cp.OS, Architecture: cp.Architecture}}})
	}
	idx := mutate.AppendManifests(empty.Index, adds...)
	dir := filepath.Join(t.TempDir(), "layout")
	lp, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := lp.AppendIndex(idx); err != nil {
		t.Fatal(err)
	}
	db := alpineVEXDB(t)
	amd := product("pkg:oci/alpine@"+digestOf(t, adds[0].Add), "pkg:apk/alpine/busybox")
	arm := product("pkg:oci/alpine@"+digestOf(t, adds[1].Add), "pkg:apk/alpine/libssl3")
	for _, tc := range []struct {
		name     string
		platform string
		prods    []string
		want     vexVerdict
	}{
		{"amd64, no statement", "linux/amd64", nil, vexVerdict{1, 1, 0, 0}},
		{"amd64, A then B", "linux/amd64", []string{amd, arm}, vexVerdict{1, 1, 0, 0}},
		{"amd64, B then A", "linux/amd64", []string{arm, amd}, vexVerdict{1, 1, 0, 0}},
		{"arm64, A then B", "linux/arm64", []string{amd, arm}, vexVerdict{0, 0, 1, 0}},
		{"arm64, B then A", "linux/arm64", []string{arm, amd}, vexVerdict{0, 0, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{Platform: tc.platform, FailOnUnknown: true}
			if tc.prods != nil {
				opts.VEXFiles = []string{writeVEX(t, stmt("CVE-2031-9002", tc.prods...))}
			}
			if got := scanVerdict(t, db, "oci-dir:"+dir, opts); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// B3. httpd (epoch 0) and mod_ssl (epoch 1) are built from one SRPM,
// httpd-2.4.62-1.el9.src.rpm. A marked source statement names the SOURCE,
// so it is compared with the source's epoch -- the installed main package's,
// D153 -- not with the binary's own: epoch 0 waives mod_ssl's finding,
// epoch 1 (a build of httpd that is not installed) does not.
func TestRun_VEXRPMSourceStatementComparesTheSourceEpoch(t *testing.T) {
	const cve = "CVE-2099-9001"
	const vr = "2.4.62-1.el9"
	const base = "pkg:rpm/redhat/"
	const qs = "?arch=x86_64&distro=rhel-9&upstream=httpd-2.4.62-1.el9.src.rpm"
	high := severity.High
	part := func(n, p string) string {
		return fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":%q}`, n, vr, p)
	}
	bom := func(parts ...string) string {
		return writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+strings.Join(parts, ",")+`]}`)
	}
	db := sourceEVRDB(t, "Red Hat:9", cve, map[string]string{"mod_ssl": "1:2.4.63-1.el9"})
	both := bom(part("httpd", base+"httpd@"+vr+qs), part("mod_ssl", base+"mod_ssl@"+vr+qs+"&epoch=1"))
	for _, tc := range []struct {
		name  string
		epoch string // "" = no statement
		want  vexVerdict
	}{
		{"no statement", "", vexVerdict{1, 1, 0, 0}},
		{"the source's epoch 0", "0", vexVerdict{0, 0, 1, 0}},
		{"epoch 1, mod_ssl's own and not the source's", "1", vexVerdict{1, 1, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{FailOn: &high}
			if tc.epoch != "" {
				opts.VEXFiles = []string{writeVEX(t, stmt(cve, product(base+"httpd@"+vr+"?arch=src&epoch="+tc.epoch)))}
			}
			if got := scanVerdict(t, db, both, opts); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// C4. syft 0.84.1 writes pkg:pypi/Jinja2; the PyPI purl type is
// case-insensitive (lower case, '_' as '-'), so a newer "affected" statement
// spelled jinja2 retracts the older waiver spelled Jinja2, as the same
// spelling does.
func TestRun_VEXPyPINameIsNormalised(t *testing.T) {
	const cve = "CVE-2031-9101"
	db := vexDB(t, "PyPI", vexAdv{"GHSA-qa00-0000-0001", cve, "jinja2", "2.11.3"})
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+
		`{"type":"library","name":"Jinja2","version":"2.11.2","purl":"pkg:pypi/Jinja2@2.11.2"}]}`)
	older := datedVEX(t, "older", "2025-01-01T00:00:00Z", stmt(cve, product("pkg:pypi/Jinja2@2.11.2")))
	for _, tc := range []struct {
		name  string
		newer string // "" = the older waiver alone
		want  vexVerdict
	}{
		{"older waiver alone", "", vexVerdict{0, 0, 1, 0}},
		{"retracted as Jinja2", "pkg:pypi/Jinja2@2.11.2", vexVerdict{1, 1, 0, 0}},
		{"retracted as jinja2", "pkg:pypi/jinja2@2.11.2", vexVerdict{1, 1, 0, 0}},
		{"retracted as JINJA2", "pkg:pypi/JINJA2@2.11.2", vexVerdict{1, 1, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{FailOnUnknown: true, VEXFiles: []string{older}}
			if tc.newer != "" {
				opts.VEXFiles = append(opts.VEXFiles, datedVEX(t, "newer", "2025-02-01T00:00:00Z", affectedStmt(cve, tc.newer)))
			}
			if got := scanVerdict(t, db, sbom, opts); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// C5. A CycloneDX component whose version is in component.version only
// (purl pkg:pypi/requests) is evaluated at that version, so a versioned
// statement is compared with it too: the newer "affected" retracts the older
// version-less waiver on both spellings of the same component.
func TestRun_VEXVersionedStatementReadsTheInventoryVersion(t *testing.T) {
	const cve = "CVE-2031-9102"
	db := vexDB(t, "PyPI", vexAdv{"GHSA-qa00-0000-0002", cve, "requests", "2.20.1"})
	older := datedVEX(t, "older", "2025-01-01T00:00:00Z", stmt(cve, product("pkg:pypi/requests")))
	for _, tc := range []struct {
		name, purl, newer string
		want              vexVerdict
	}{
		{"version in the purl", "pkg:pypi/requests@2.20.0", "pkg:pypi/requests@2.20.0", vexVerdict{1, 1, 0, 0}},
		{"version in component.version only", "pkg:pypi/requests", "pkg:pypi/requests@2.20.0", vexVerdict{1, 1, 0, 0}},
		// Control: a statement about another version is not about this one.
		{"component.version only, statement at another version", "pkg:pypi/requests", "pkg:pypi/requests@2.19.0", vexVerdict{0, 0, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+
				`{"type":"library","name":"requests","version":"2.20.0","purl":"`+tc.purl+`"}]}`)
			newer := datedVEX(t, "newer", "2025-02-01T00:00:00Z", affectedStmt(cve, tc.newer))
			opts := Options{FailOnUnknown: true, VEXFiles: []string{older, newer}}
			if got := scanVerdict(t, db, sbom, opts); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// E10. A not_affected statement's reason must say something: an
// impact_statement (or justification) of only white space is no reason, and
// the statement is skipped as a reasonless one is.
func TestRun_VEXWhitespaceReasonIsNoReason(t *testing.T) {
	const cve = "CVE-2031-9103"
	db := vexDB(t, "PyPI", vexAdv{"GHSA-qa00-0000-0003", cve, "requests", "2.20.1"})
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+
		`{"type":"library","name":"requests","version":"2.20.0","purl":"pkg:pypi/requests@2.20.0"}]}`)
	reasoned := func(field, value string) string {
		return `{"vulnerability":{"name":"` + cve + `"},"products":[{"@id":"pkg:pypi/requests@2.20.0"}],` +
			`"status":"not_affected","` + field + `":"` + value + `"}`
	}
	for _, tc := range []struct {
		name, statement string
		want            vexVerdict
	}{
		{"empty impact_statement", reasoned("impact_statement", ""), vexVerdict{1, 1, 0, 0}},
		{"blank impact_statement", reasoned("impact_statement", "   "), vexVerdict{1, 1, 0, 0}},
		{"tab and newline impact_statement", reasoned("impact_statement", "\\t\\n "), vexVerdict{1, 1, 0, 0}},
		{"blank justification", reasoned("justification", "  "), vexVerdict{1, 1, 0, 0}},
		{"an impact_statement that says something", reasoned("impact_statement", "the parser is never reached"), vexVerdict{0, 0, 1, 0}},
		{"a justification", reasoned("justification", "vulnerable_code_not_present"), vexVerdict{0, 0, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{FailOnUnknown: true, VEXFiles: []string{writeVEX(t, tc.statement)}}
			if got := scanVerdict(t, db, sbom, opts); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
