package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"

	"github.com/kun9497/assay/internal/report"
)

// Caller tests for the QA 2026-12-02/03 VEX scope defects (B1, E5, E9, I1,
// E11). Each goes through Run, so what is held is the verdict a CI job gets,
// not only the vex package's matching rule.

// runVEX runs a JSON scan and returns the decoded document and exit code. A
// scan that exits 2 is returned as is, with an empty document.
func runVEX(t *testing.T, db, target string, opts Options) (report.Document, string, int) {
	t.Helper()
	opts.Output = "json"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, target, opts, &out, &errOut)
	var doc report.Document
	if code != 2 {
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s\nstderr: %s", err, out.String(), errOut.String())
		}
	}
	return doc, errOut.String(), code
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// twoPlatformLayout is an OCI layout holding one index that lists an amd64
// and an arm64 image of the same alpine content, libssl3 in each.
func twoPlatformLayout(t *testing.T) (dir, indexDigest string) {
	t.Helper()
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
		cf = cf.DeepCopy()
		cf.OS, cf.Architecture = "linux", p.arch
		img, err := mutate.ConfigFile(base, cf)
		if err != nil {
			t.Fatal(err)
		}
		plat := v1.Platform{OS: "linux", Architecture: p.arch}
		adds = append(adds, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &plat}})
	}
	idx := mutate.AppendManifests(empty.Index, adds...)
	dir = filepath.Join(t.TempDir(), "layout")
	lp, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := lp.AppendIndex(idx); err != nil {
		t.Fatal(err)
	}
	return dir, digestOf(t, idx)
}

// B1. An index digest names every platform it lists, so a statement scoped
// to "that index, arch=arm64" waives the arm64 image only. Before the fix the
// arch qualifier was ignored and the amd64 scan went from exit 1 to exit 0.
func TestRun_VEXArchQualifierHoldsAnIndexDigestToTheScannedPlatform(t *testing.T) {
	db := alpineVEXDB(t)
	dir, digest := twoPlatformLayout(t)
	target := "oci-dir:" + dir
	arm64 := writeVEX(t, stmt("CVE-2031-9002", product("pkg:oci/alpine@"+digest+"?arch=arm64", "pkg:apk/alpine/libssl3")))
	// The kernel's spelling of the same architecture, as some producers write it.
	aarch64 := writeVEX(t, stmt("CVE-2031-9002", product("pkg:oci/alpine@"+digest+"?arch=aarch64", "pkg:apk/alpine/libssl3")))

	for _, tc := range []struct {
		name, platform string
		vex            []string
		findings, supp int
		code           int
	}{
		{"amd64 control, no VEX", "linux/amd64", nil, 1, 0, 1},
		{"amd64 with arm64 VEX", "linux/amd64", []string{arm64}, 1, 0, 1},
		{"arm64 with arm64 VEX", "linux/arm64", []string{arm64}, 0, 1, 0},
		{"arm64 with aarch64 VEX", "linux/arm64", []string{aarch64}, 0, 1, 0},
		{"amd64 with aarch64 VEX", "linux/amd64", []string{aarch64}, 1, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, stderr, code := runVEX(t, db, target, Options{Platform: tc.platform, FailOnUnknown: true, VEXFiles: tc.vex})
			if doc.Image == nil || doc.Image.IndexDigest != digest || doc.Image.Platform != tc.platform {
				t.Fatalf("scanned %+v, want platform %s of index %s\nstderr: %s", doc.Image, tc.platform, digest, stderr)
			}
			if code != tc.code || len(doc.Findings) != tc.findings || len(doc.Suppressed) != tc.supp {
				t.Errorf("exit %d, findings %d, suppressed %d; want %d, %d, %d\nstderr: %s",
					code, len(doc.Findings), len(doc.Suppressed), tc.code, tc.findings, tc.supp, stderr)
			}
		})
	}
}

// I1. One product naming image A twice: its @id by A's digest and its
// identifiers.purl by the tag A was pushed under. The tag then moves to B.
// The digest decides, so B is not waived whichever identifier holds which;
// A is waived both ways, and a tag-only product (or a document IRI as @id)
// still follows the tag as before.
func TestRun_VEXDigestBesideATagDoesNotFollowTheTag(t *testing.T) {
	isolateCredentials(t)
	ar := openRegistry(t)
	db := alpineVEXDB(t)
	imgA := vexRegistryImage(t, map[string]string{osReleasePath: osReleaseAlpine319, apkDBPath: apkThreePackages})
	imgB := vexRegistryImage(t, map[string]string{osReleasePath: osReleaseAlpine319, apkDBPath: apkThreePackages,
		"usr/share/qa-release.txt": "second build\n"})
	digestA := digestOf(t, imgA)
	if digestA == digestOf(t, imgB) {
		t.Fatal("A and B share a digest; the test cannot tell them apart")
	}
	repo := ar.host + "/qa/multi"
	ref := repo + ":release"

	digestID := "pkg:oci/multi@" + strings.Replace(digestA, ":", "%3A", 1) + "?repository_url=" + repo
	tagPURL := "pkg:oci/multi?repository_url=" + repo + "&tag=release"
	twoIDs := func(id, purl string) string {
		return writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9002"},"products":[{"@id":"`+id+
			`","identifiers":{"purl":"`+purl+`"},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}],`+
			`"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
	}
	digestAndTag := twoIDs(digestID, tagPURL)
	tagAndDigest := twoIDs(tagPURL, digestID)
	iriAndTag := twoIDs("https://example.com/products/multi", tagPURL)
	tagOnly := writeVEX(t, stmt("CVE-2031-9002", product(tagPURL, "pkg:apk/alpine/libssl3")))

	cases := []struct {
		name     string
		vex      string
		waivedOn map[string]bool
	}{
		{"digest @id, tag purl", digestAndTag, map[string]bool{"A": true}},
		{"tag @id, digest purl", tagAndDigest, map[string]bool{"A": true}},
		{"IRI @id, tag purl", iriAndTag, map[string]bool{"A": true, "B": true}},
		{"tag only", tagOnly, map[string]bool{"A": true, "B": true}},
	}
	for _, image := range []struct {
		name string
		img  v1.Image
	}{{"A", imgA}, {"B", imgB}} {
		pushImage(t, ar.host, "qa/multi:release", image.img)
		if doc, _, code := runVEX(t, db, ref, Options{}); code != 0 || len(doc.Suppressed) != 0 ||
			!pairsOf(doc.Findings)[pair{"libssl3", "CVE-2031-9002"}] {
			t.Fatalf("%s control: exit %d, findings %v", image.name, code, pairsOf(doc.Findings))
		}
		for _, tc := range cases {
			doc, stderr, _ := runVEX(t, db, ref, Options{VEXFiles: []string{tc.vex}})
			waived := suppressedPairs(doc)[pair{"libssl3", "CVE-2031-9002"}]
			active := pairsOf(doc.Findings)[pair{"libssl3", "CVE-2031-9002"}]
			if want := tc.waivedOn[image.name]; waived != want || active == want {
				t.Errorf("image %s, %s: waived %v active %v, want waived %v\nstderr: %s",
					image.name, tc.name, waived, active, want, stderr)
			}
		}
	}
}

// E5. "pkg://oci/…" is "pkg:oci/…" (ECMA-427 §5.6.1). Spelled with the
// slashes, the image product stopped scoping its statement and the package
// product beside it waived an SBOM's package; a package product so spelled
// matched nothing, so its retraction never retracted.
func TestRun_VEXSlashedPURLScopesAndRetractsLikeThePlainOne(t *testing.T) {
	db := alpineVEXDB(t)
	sbom := writeAlpineSBOM(t, libssl3PURL)
	for _, outer := range []string{"pkg:oci/app?repository_url=registry.example.org/org/app&tag=v2",
		"pkg://oci/app?repository_url=registry.example.org/org/app&tag=v2"} {
		vexPath := writeVEX(t, stmt("CVE-2031-9002", product(outer), product(libssl3PURL)))
		doc, stderr, code := runVEX(t, db, sbom, Options{VEXFiles: []string{vexPath}, FailOnUnknown: true})
		if code != 1 || len(doc.Suppressed) != 0 || !pairsOf(doc.Findings)[pair{"libssl3", "CVE-2031-9002"}] {
			t.Errorf("%s on an SBOM: exit %d, suppressed %v; want exit 1, nothing suppressed\nstderr: %s",
				outer, code, suppressedPairs(doc), stderr)
		}
		if !strings.Contains(stderr, "(1 name an image that is not this target, ") {
			t.Errorf("%s: not counted out of scope\nstderr: %s", outer, stderr)
		}
	}

	waive := writeVEX(t, stmt("CVE-2031-9002", product(libssl3PURL)))
	for _, spelled := range []string{libssl3PURL, strings.Replace(libssl3PURL, "pkg:", "pkg://", 1)} {
		retract := writeFile(t, "retract.json", `{"@context":"https://openvex.dev/ns/v0.2.0",`+
			`"@id":"https://example.com/vex/retract","author":"T","timestamp":"2026-10-14T00:00:00Z","version":1,`+
			`"statements":[{"vulnerability":{"name":"CVE-2031-9002"},"products":[{"@id":"`+spelled+`"}],`+
			`"status":"affected","action_statement":"Update."}]}`)
		doc, stderr, code := runVEX(t, db, sbom, Options{VEXFiles: []string{waive, retract}, FailOnUnknown: true})
		if code != 1 || len(doc.Suppressed) != 0 || !pairsOf(doc.Findings)[pair{"libssl3", "CVE-2031-9002"}] {
			t.Errorf("retraction spelled %s: exit %d, suppressed %v; want the finding back, exit 1\nstderr: %s",
				spelled, code, suppressedPairs(doc), stderr)
		}
	}
}

// E9. A product purl repeating a qualifier key is not a purl (ECMA-427
// §5.6.6). Read first-value-wins it waived or kept the package by the order
// of its values; it is refused with a warning either way, while a single
// qualifier still decides as before.
func TestRun_VEXRepeatedQualifierKeyIsRefusedInEitherOrder(t *testing.T) {
	db := alpineVEXDB(t)
	sbom := writeAlpineSBOM(t, libssl3PURL)
	base := "pkg:apk/alpine/libssl3@3.1.4-r5?"
	for _, tc := range []struct {
		quals  string
		waived bool
	}{
		{"arch=x86_64", true},
		{"arch=aarch64", false},
		{"arch=x86_64&arch=aarch64", false},
		{"arch=aarch64&arch=x86_64", false},
	} {
		vexPath := writeVEX(t, stmt("CVE-2031-9002", product(base+tc.quals)))
		doc, stderr, code := runVEX(t, db, sbom, Options{VEXFiles: []string{vexPath}, FailOnUnknown: true})
		waived := suppressedPairs(doc)[pair{"libssl3", "CVE-2031-9002"}]
		wantCode := 1
		if tc.waived {
			wantCode = 0
		}
		if waived != tc.waived || code != wantCode {
			t.Errorf("%s: waived %v exit %d, want waived %v exit %d\nstderr: %s", tc.quals, waived, code, tc.waived, wantCode, stderr)
		}
		if dup := strings.Count(tc.quals, "arch=") > 1; dup != strings.Contains(stderr, "qualifier key given more than once") {
			t.Errorf("%s: repeated-key warning present = %v, want %v\nstderr: %s", tc.quals, !dup, dup, stderr)
		}
	}
}

// E11. The ignore file is one YAML document. A valid waiver followed by a
// second, broken one was applied in part (exit 0); it is refused whole, the
// way the broken half alone already was.
func TestRun_IgnoreFileWithASecondDocumentIsRefused(t *testing.T) {
	db := alpineVEXDB(t)
	sbom := writeAlpineSBOM(t, libssl3PURL)
	rule := "ignore:\n  - package: libssl3\n    reason: offline integration test fixture\n"
	for _, tc := range []struct {
		name, body string
		code       int
		why        string // the refusal's own words, so each case is told apart
	}{
		{"one document", rule, 0, ""},
		{"one document with a leading marker", "---\n" + rule, 0, ""},
		{"broken second document", rule + "---\nignore: [\n", 2, "after the first document: yaml:"},
		{"valid second document", rule + "---\n" + rule, 2, "holds more than one YAML document"},
		{"broken alone", "ignore: [\n", 2, "did not find expected node content"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeFile(t, "assay.yaml", tc.body)
			doc, stderr, code := runVEX(t, db, sbom, Options{IgnoreFile: cfg, FailOnUnknown: true})
			if code != tc.code {
				t.Fatalf("exit %d, want %d\nstderr: %s", code, tc.code, stderr)
			}
			if tc.code == 0 && !suppressedPairs(doc)[pair{"libssl3", "CVE-2031-9002"}] {
				t.Errorf("the one-document waiver did not apply: %v", suppressedPairs(doc))
			}
			if tc.code == 2 && !strings.Contains(stderr, "parse ignore config "+cfg+": ") {
				t.Errorf("exit 2 without naming the config\nstderr: %s", stderr)
			}
			if !strings.Contains(stderr, tc.why) {
				t.Errorf("stderr does not say %q\nstderr: %s", tc.why, stderr)
			}
		})
	}
}
