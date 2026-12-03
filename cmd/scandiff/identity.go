package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// assaySummaryCounts are the summary counts the gate judges: notEvaluated
// (maxNotEvaluated), incompleteChecks and targetIncomplete (D145),
// components (minComponents) and findings. Every assay report since schema
// 4 writes all five whether or not they are zero (report.Summary), so a
// capture missing one is not a report the gate can read: decoded as it was,
// `"summary": null` or `{}` read as zero not-evaluated packages and passed a
// target whose floor the real count breached (QA 2026-12-01).
var assaySummaryCounts = []string{"components", "notEvaluated", "incompleteChecks", "targetIncomplete", "findings"}

// summaryShape is "" when raw (the summary's JSON value) is an object
// carrying every count in assaySummaryCounts as a non-negative integer, and
// otherwise names the first that is not. A zero count is a measurement; an
// absent one is not.
func summaryShape(raw json.RawMessage) string {
	var sum map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sum); err != nil || sum == nil {
		return fmt.Sprintf("\"summary\" is %s, not an object", strings.TrimSpace(string(raw)))
	}
	for _, k := range assaySummaryCounts {
		v, ok := sum[k]
		if !ok {
			return fmt.Sprintf("\"summary\" has no %q count", k)
		}
		// The value is already valid JSON (the document parsed), so digits
		// alone are a non-negative integer; null, a string, a sign, a
		// fraction or an exponent are not a count.
		s := strings.TrimSpace(string(v))
		if s == "" || strings.Trim(s, "0123456789") != "" {
			return fmt.Sprintf("summary.%s is %s, not a non-negative integer", k, s)
		}
	}
	return ""
}

// childMismatch is "" when the assay and grype captures of one target are
// scans of the same image, and otherwise says why they are not. Both may
// name the same index (captureMismatch holds each to the ref) and still
// have read different children of it: two runs on different hosts, or a
// capture pair assembled by hand, mixed amd64 and arm64 results and the
// gate judged the disagreement as a regression (QA 2026-12-02, G6).
//
// The manifest digests decide when they agree. When they do not, grype's
// may simply not be the registry's: through the docker daemon -- the CI
// runner's default -- grype records the digest of the manifest docker
// re-serialised, so on every committed target it differs from the one assay
// pulled. The platform is then the evidence: assay records the platform it
// resolved (D119), grype the image config it read, and two children of one
// index are told apart by their platform. A variant is compared only when
// both sides name one, since a config often carries none where the index
// descriptor does (L5). Different manifests with no platform on a side is
// refused: nothing says they are the same image. A pair that records no
// manifest on a side at all -- a capture from before D119 -- cannot be
// checked and is accepted with the returned note, as captureMismatch
// accepts an unidentifiable capture.
func childMismatch(adoc assayDocument, gdoc grypeDocument) (fatal, note string) {
	var am, ap string
	if img := adoc.image(); img != nil {
		am, ap = img.ManifestDigest, img.Platform
	}
	gm := gdoc.Source.Target.ManifestDigest
	if am == "" || gm == "" {
		return "", "the assay and grype captures do not both record the image manifest they read, so which child image each scanned is unchecked"
	}
	if am == gm {
		return "", ""
	}
	gp := grypePlatform(gdoc.Source.Target.Config)
	if ap == "" || gp == "" {
		return fmt.Sprintf("assay scanned manifest %s and grype manifest %s, and no platform is recorded on both sides to show they are one image", am, gm), ""
	}
	if !samePlatform(ap, gp) {
		return fmt.Sprintf("assay scanned manifest %s (%s) and grype manifest %s (%s): different images, not one target's", am, ap, gm, gp), ""
	}
	return "", ""
}

// grypePlatform is "os/arch[/variant]" from grype's base64 image config, or
// "" when it does not decode to one naming both os and architecture.
func grypePlatform(b64 string) string {
	if b64 == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	var c struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	}
	if json.Unmarshal(raw, &c) != nil || c.OS == "" || c.Architecture == "" {
		return ""
	}
	p := c.OS + "/" + c.Architecture
	if c.Variant != "" {
		p += "/" + c.Variant
	}
	return p
}

// samePlatform compares two "os/arch[/variant]" strings: os and
// architecture always, the variant only when both name one. arm64's v8 is
// its default variant and is dropped first, as containerd's normaliser does.
func samePlatform(a, b string) bool {
	split := func(s string) (os, arch, variant string) {
		parts := strings.SplitN(strings.ToLower(s), "/", 3)
		for len(parts) < 3 {
			parts = append(parts, "")
		}
		if parts[1] == "arm64" && parts[2] == "v8" {
			parts[2] = ""
		}
		return parts[0], parts[1], parts[2]
	}
	ao, aa, av := split(a)
	bo, ba, bv := split(b)
	if ao != bo || aa != ba {
		return false
	}
	return av == "" || bv == "" || av == bv
}

// localSchemes are the target prefixes naming an image on local disk. grype
// records such a target's userInput without the scheme (QA 2026-12-02, G10:
// a live `oci-dir:` capture replayed offline as "a scan of <path>, not of
// oci-dir:<path>"), where assay records the argument as given.
var localSchemes = []string{"oci-dir:", "oci-archive:", "docker-archive:"}

// grypeArgument is the target grype's capture records, read as the target
// ref when it is that ref's local path with the scheme dropped AND grype's
// manifest digest is the one assay recorded: the path alone is not the
// image -- a layout rewritten in place between the two scans is another one
// -- so the scheme is restored only when the bytes read agree. Any other
// userInput is returned as recorded, for captureMismatch to judge.
func grypeArgument(t Target, gdoc grypeDocument, adoc assayDocument) string {
	arg := gdoc.Source.Target.UserInput
	for _, s := range localSchemes {
		path, ok := strings.CutPrefix(t.Ref, s)
		if !ok || arg != path {
			continue
		}
		img := adoc.image()
		if img != nil && img.ManifestDigest != "" && img.ManifestDigest == gdoc.Source.Target.ManifestDigest {
			return t.Ref
		}
	}
	return arg
}
