package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runOffline judges one target "t" offline over the two captures given and
// returns the exit code, stdout and stderr.
func runOffline(t *testing.T, target Target, assay, grype []byte, extra ...string) (int, string, string) {
	t.Helper()
	targetsPath := writeTargetsFile(t, []Target{target})
	dir := t.TempDir()
	writeOffline(t, dir, map[string][]byte{target.Name + ".assay.json": assay, target.Name + ".grype.json": grype})
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"-targets", targetsPath, "-offline", dir}, extra...), &stdout, &stderr, noExec(t))
	return code, stdout.String(), stderr.String()
}

const fullSummaryZero = `{"components":2,"evaluated":1,"notEvaluated":0,"incompleteChecks":0,"targetIncomplete":0,"findings":1}`

// A5 (QA 2026-12-01): the same findings and grype capture with the summary
// null, empty or absent were judged ok (notEvaluated read as 0) while a real
// count of 1 breached. A summary missing a count the gate reads is not a
// report; one carrying every count is judged on them.
func TestRun_A5_SummaryWithoutTheGatedCountsIsAnError(t *testing.T) {
	findings := `"findings":[{"package":{"name":"demo"},"advisory":{"id":"CVE-2099-1000"}}]`
	doc := func(summary string) []byte {
		if summary == "" {
			return []byte(`{"schemaVersion":24,` + findings + `}`)
		}
		return []byte(`{"schemaVersion":24,` + findings + `,"summary":` + summary + `}`)
	}
	grype := grypeDoc([]grypeMatch{{Vulnerability: grypeVuln{ID: "CVE-2099-1000"}, Artifact: grypeArtifact{Name: "demo", Type: "deb"}}})
	full := func(kv string) string { return strings.Replace(fullSummaryZero, `"notEvaluated":0`, kv, 1) }
	for _, tc := range []struct {
		name, summary string
		code          int
		want          string
	}{
		{"null", "null", exitError, `malformed assay JSON: "summary" is null, not an object`},
		{"empty object", "{}", exitError, `malformed assay JSON: "summary" has no "components" count`},
		{"absent", "", exitError, `malformed assay JSON: no "summary" field`},
		{"missing targetIncomplete", strings.Replace(fullSummaryZero, `,"targetIncomplete":0`, "", 1), exitError, `"summary" has no "targetIncomplete" count`},
		{"missing incompleteChecks", strings.Replace(fullSummaryZero, `,"incompleteChecks":0`, "", 1), exitError, `"summary" has no "incompleteChecks" count`},
		{"missing findings", strings.Replace(fullSummaryZero, `,"findings":1`, "", 1), exitError, `"summary" has no "findings" count`},
		{"missing notEvaluated", strings.Replace(fullSummaryZero, `"notEvaluated":0,`, "", 1), exitError, `"summary" has no "notEvaluated" count`},
		{"null count", full(`"notEvaluated":null`), exitError, `summary.notEvaluated is null, not a non-negative integer`},
		{"negative count", full(`"notEvaluated":-1`), exitError, `summary.notEvaluated is -1, not a non-negative integer`},
		{"fractional count", full(`"notEvaluated":1.5`), exitError, "malformed assay JSON"},
		{"complete, one not evaluated", full(`"notEvaluated":1`), exitFindings, "breach: target=t floor=maxNotEvaluated want=<=0 got=1"},
		{"complete, every floor held", fullSummaryZero, exitOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := Target{Name: "t", Ref: "example.invalid/image:a5", MinAgree: 1, MinFindings: 1, MaxFindings: 2}
			code, stdout, stderr := runOffline(t, target, doc(tc.summary), grype)
			if code != tc.code || (tc.want != "" && !strings.Contains(stderr, tc.want)) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s%s", code, tc.code, tc.want, stderr, stdout)
			}
			if tc.code == exitOK && stderr != "" {
				t.Errorf("stderr = %q, want empty", stderr)
			}
		})
	}
}

// B9 (QA 2026-12-02): a floor key missing one letter decoded to no floor,
// and the npm inventory it was written to hold passed. An unknown key is a
// targets-file error naming the key, nested blocks included.
func TestRun_B9_UnknownTargetKeyIsAnError(t *testing.T) {
	ref := "example.invalid/image@sha256:" + strings.Repeat("a", 64)
	capture := func(coverage string) []byte {
		return []byte(`{"schemaVersion":24,"findings":[],"summary":{"components":1,"evaluated":1,"notEvaluated":0,"incompleteChecks":0,"targetIncomplete":0,"findings":0},"coverage":` + coverage + `}`)
	}
	noNPM := capture(`[{"ecosystem":"Debian:12","packages":1}]`)
	withNPM := capture(`[{"ecosystem":"Debian:12","packages":1},{"ecosystem":"npm","packages":3}]`)
	for _, tc := range []struct {
		name, targets string
		capture       []byte
		code          int
		want          string
	}{
		{"the right key holds the floor", `[{"name":"t","ref":"` + ref + `","minApplicationPackages":{"npm":1}}]`, noNPM, exitFindings, "floor=minApplicationPackages.npm"},
		{"a misspelt key is refused", `[{"name":"t","ref":"` + ref + `","minApplicationPackage":{"npm":1}}]`, noNPM, exitError, `unknown field "minApplicationPackage"`},
		{"a misspelt trivy key is refused", `[{"name":"t","ref":"` + ref + `","trivy":{"maxFindng":1}}]`, withNPM, exitError, `unknown field "maxFindng"`},
		{"a second value after the array is refused", `[{"name":"t","ref":"` + ref + `"}] {}`, withNPM, exitError, "content after the targets array"},
		{"the right key with enough inventory holds", `[{"name":"t","ref":"` + ref + `","minApplicationPackages":{"npm":1}}]` + "\n", withNPM, exitOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			targetsPath := filepath.Join(dir, "targets.json")
			if err := os.WriteFile(targetsPath, []byte(tc.targets), 0o644); err != nil {
				t.Fatal(err)
			}
			cap := filepath.Join(dir, "cap")
			if err := os.Mkdir(cap, 0o755); err != nil {
				t.Fatal(err)
			}
			writeOffline(t, cap, map[string][]byte{"t.assay.json": tc.capture, "t.grype.json": grypeDoc(nil)})
			var stdout, stderr bytes.Buffer
			code := run([]string{"-targets", targetsPath, "-offline", cap, "-regressions-only"}, &stdout, &stderr, noExec(t))
			if code != tc.code || (tc.want != "" && !strings.Contains(stderr.String(), tc.want)) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s", code, tc.code, tc.want, stderr.String())
			}
		})
	}
}

// The committed floors file must still load under the stricter reader.
func TestLoadTargets_CommittedFileLoads(t *testing.T) {
	if _, err := loadTargets("../../.github/scanner-diff-targets.json"); err != nil {
		t.Fatal(err)
	}
}

func grypeConfig(os, arch, variant string) string {
	c := `{"os":"` + os + `","architecture":"` + arch + `"`
	if variant != "" {
		c += `,"variant":"` + variant + `"`
	}
	return base64.StdEncoding.EncodeToString([]byte(c + `}`))
}

// G6 (QA 2026-12-02): an index's amd64 child scanned by assay and its arm64
// child by grype were judged as one target, ok at minAgree 0 and a
// regression at 2. Captures of different children are an error before
// anything is measured; the same child passes, by manifest digest or, when
// grype's manifest is the docker daemon's re-serialisation, by platform.
func TestRun_G6_CapturesOfDifferentChildImagesAreAnError(t *testing.T) {
	const (
		index = "sha256:d0174fe5bace311a4011e1a1d97ae2203cfd2b57da816656a78ccaa129a9e2b9"
		amd   = "sha256:fd3673327896b247460353a715928cee26721be5c94dec5617c6765b342e2ccc"
		arm   = "sha256:1c1c7e4d075a4a3fcd4b54931a38221d007766c708866a3c42f7b599bdf847d1"
		other = "sha256:242208059b2f26ca923c5c80d4d46456c3fbac5fedca3ea789d9a8186fe39c61"
	)
	ref := "127.0.0.1:5000/qa/multi@" + index
	assay := func(manifest, platform string) []byte {
		img := `{"platform":"` + platform + `","manifestDigest":"` + manifest + `","indexDigest":"` + index + `"}`
		return []byte(`{"schemaVersion":24,"findings":[{"package":{"name":"demo"},"advisory":{"id":"CVE-2099-1000"}}],"summary":` + fullSummaryZero +
			`,"provenance":{"target":{"argument":"` + ref + `","image":` + img + `}},"image":` + img + `}`)
	}
	grype := func(manifest, config string) []byte {
		g := grypeDoc([]grypeMatch{{Vulnerability: grypeVuln{ID: "CVE-2099-1000"}, Artifact: grypeArtifact{Name: "demo", Type: "deb"}}})
		var d grypeDocument
		mustUnmarshal(t, g, &d)
		d.Source.Target.UserInput, d.Source.Target.ManifestDigest, d.Source.Target.Config = ref, manifest, config
		return mustMarshal(t, d)
	}
	for _, tc := range []struct {
		name         string
		assay, grype []byte
		code         int
		want         string
	}{
		{"same child by manifest", assay(amd, "linux/amd64"), grype(amd, grypeConfig("linux", "amd64", "")), exitOK, ""},
		// The manifest decides on its own: no platform is needed when it agrees.
		{"same child by manifest, grype records no config", assay(amd, "linux/amd64"), grype(amd, ""), exitOK, ""},
		{"amd64 against arm64", assay(amd, "linux/amd64"), grype(arm, grypeConfig("linux", "arm64", "")), exitError, "different images, not one target's"},
		{"arm64 against amd64", assay(arm, "linux/arm64"), grype(amd, grypeConfig("linux", "amd64", "")), exitError, "different images, not one target's"},
		{"daemon re-serialised manifest, same platform", assay(amd, "linux/amd64"), grype(other, grypeConfig("linux", "amd64", "")), exitOK, ""},
		{"arm64 v8 is arm64", assay(arm, "linux/arm64/v8"), grype(other, grypeConfig("linux", "arm64", "")), exitOK, ""},
		{"arm v6 against arm v7", assay(arm, "linux/arm/v6"), grype(other, grypeConfig("linux", "arm", "v7")), exitError, "different images"},
		{"variant on one side only", assay(arm, "linux/arm/v6"), grype(other, grypeConfig("linux", "arm", "")), exitOK, ""},
		{"different manifests, no platform from grype", assay(amd, "linux/amd64"), grype(other, ""), exitError, "no platform is recorded on both sides"},
		{"grype records no manifest", assay(amd, "linux/amd64"), grype("", ""), exitOK, "warning: target=t the assay and grype captures do not both record the image manifest"},
	} {
		for _, floor := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s minAgree=%d", tc.name, floor), func(t *testing.T) {
				target := Target{Name: "t", Ref: ref, MinAgree: floor, MaxFindings: 100, MaxAssayOnlyFixed: 100}
				code, stdout, stderr := runOffline(t, target, tc.assay, tc.grype, "-regressions-only")
				if code != tc.code || (tc.want != "" && !strings.Contains(stderr, tc.want)) {
					t.Errorf("minAgree %d: exit %d, want %d; stderr lacks %q:\n%s%s", floor, code, tc.code, tc.want, stderr, stdout)
				}
				if tc.code == exitOK && tc.want == "" && stderr != "" {
					t.Errorf("stderr = %q, want empty", stderr)
				}
			})
		}
	}
}

// G6, live: the same check runs before measuring a live pair too.
func TestRun_G6_LivePairOfDifferentChildrenIsAnError(t *testing.T) {
	const index = "sha256:" + "d0174fe5bace311a4011e1a1d97ae2203cfd2b57da816656a78ccaa129a9e2b9"
	ref := "127.0.0.1:5000/qa/multi@" + index
	a := []byte(`{"schemaVersion":24,"findings":[],"summary":` + fullSummaryZero + `,"image":{"platform":"linux/amd64","manifestDigest":"sha256:` + strings.Repeat("1", 64) + `"}}`)
	var g grypeDocument
	mustUnmarshal(t, grypeDoc(nil), &g)
	g.Source.Target.UserInput, g.Source.Target.ManifestDigest, g.Source.Target.Config = ref, "sha256:"+strings.Repeat("2", 64), grypeConfig("linux", "arm64", "")
	target := Target{Name: "t", Ref: ref, MaxFindings: 10}
	exec := newFakeExec(t, map[string]stub{ref: {out: a, code: 0}}, map[string]stub{ref: {out: mustMarshal(t, g), code: 0}})
	var stdout, stderr bytes.Buffer
	code := run([]string{"-targets", writeTargetsFile(t, []Target{target}), "-assay", "assay", "-grype", "grype", "-capture", t.TempDir()}, &stdout, &stderr, exec)
	if code != exitError || !strings.Contains(stderr.String(), "different images, not one target's") {
		t.Errorf("exit %d, want 2 naming the different images:\n%s", code, stderr.String())
	}
}

// G10 (QA 2026-12-02): grype records an oci-dir: target's userInput without
// the scheme, so a capture scandiff had just written live failed its own
// replay. The scheme-less path is the target when grype read the manifest
// assay read; another path, or another manifest at the same path, is not.
func TestRun_G10_LocalLayoutCaptureReplays(t *testing.T) {
	const path = "C:/qa/multi"
	ref := "oci-dir:" + path
	amd := "sha256:" + strings.Repeat("f", 64)
	a := []byte(`{"schemaVersion":24,"findings":[],"summary":` + fullSummaryZero + `,"provenance":{"target":{"argument":"` + ref + `","image":{"platform":"linux/amd64","manifestDigest":"` + amd + `"}}}}`)
	grype := func(input, manifest string) []byte {
		var g grypeDocument
		mustUnmarshal(t, grypeDoc(nil), &g)
		g.Source.Target.UserInput, g.Source.Target.ManifestDigest, g.Source.Target.Config = input, manifest, grypeConfig("linux", "amd64", "")
		return mustMarshal(t, g)
	}
	for _, tc := range []struct {
		name, ref string
		grype     []byte
		code      int
		want      string
	}{
		{"grype's scheme-less path, same manifest", ref, grype(path, amd), exitOK, ""},
		{"another local path", ref, grype(path+"-other", amd), exitError, `offline grype capture is a scan of "C:/qa/multi-other"`},
		{"same path, another manifest", ref, grype(path, "sha256:"+strings.Repeat("b", 64)), exitError, `offline grype capture is a scan of "C:/qa/multi"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runOffline(t, Target{Name: "t", Ref: tc.ref, MaxFindings: 10}, a, tc.grype)
			if code != tc.code || (tc.want != "" && !strings.Contains(stderr, tc.want)) {
				t.Errorf("exit %d, want %d; stderr lacks %q:\n%s%s", code, tc.code, tc.want, stderr, stdout)
			}
		})
	}
}

// docker-archive: and oci-archive: are stripped by grype the same way.
func TestGrypeArgument_LocalSchemes(t *testing.T) {
	m := "sha256:" + strings.Repeat("f", 64)
	var adoc assayDocument
	adoc.Image = &assayImageRecord{ManifestDigest: m}
	for _, s := range []string{"oci-dir:", "oci-archive:", "docker-archive:"} {
		var g grypeDocument
		g.Source.Target.UserInput, g.Source.Target.ManifestDigest = "/x/img.tar", m
		if got := grypeArgument(Target{Ref: s + "/x/img.tar"}, g, adoc); got != s+"/x/img.tar" {
			t.Errorf("%s: grypeArgument = %q", s, got)
		}
	}
	var g grypeDocument
	g.Source.Target.UserInput, g.Source.Target.ManifestDigest = "/x/img.tar", m
	if got := grypeArgument(Target{Ref: "oci-dir:/x/img.tar"}, g, assayDocument{}); got != "/x/img.tar" {
		t.Errorf("no assay manifest: grypeArgument = %q, want the recorded input", got)
	}
	// A registry: ref names a remote image; its scheme is never restored.
	if got := grypeArgument(Target{Ref: "registry:/x/img.tar"}, g, adoc); got != "/x/img.tar" {
		t.Errorf("registry: grypeArgument = %q, want the recorded input", got)
	}
}

func mustUnmarshal(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
}
