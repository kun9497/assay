package vex

import (
	"testing"
	"time"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// QA 2026-12-02/03 scope defects at the vex level. The scancmd tests hold
// Run's verdicts for B1, E5, E9 and I1; these hold H3, which needs a Docker
// Hub reference no test registry can serve, through ApplyAll with the Target
// the scan builds (TargetFromReference), and the helpers' branches the
// callers do not reach.

// H3. A retraction naming the image by a transport spelling must retract
// whichever equivalent spelling it uses. docker://alpine was refused as not
// an image reference, so it scoped the retraction to no target and the older
// waiver stood.
func TestApplyAll_TransportShorthandRetracts(t *testing.T) {
	const purl = "pkg:npm/qa-demo@1.0.0"
	fs := []matcher.Finding{finding("CVE-2031-7001", purl)}
	repository, tag := TargetFromReference("docker.io/library/alpine:latest")
	target := Target{Image: true, Repository: repository, Tag: tag}
	old := doc1(productFor(purl))
	old.Timestamp, old.HasTimestamp = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), true

	for _, tc := range []struct {
		image     string
		retracts  bool
		wantWarns bool
	}{
		{"docker://alpine", true, false},
		{"docker://alpine:latest", true, false},
		{"docker://library/alpine", true, false},
		{"docker://docker.io/library/alpine:latest", true, false},
		{"oci://alpine", true, false},
		{"docker://debian:latest", false, false},
		{"docker://debian", false, false},
		// Not a repository name, and none: which image was meant is lost, so
		// the waiver does not stand (2026-12-28; it did, with this warning).
		{"docker://Alpine", true, true},
		{"docker://", true, true},
	} {
		correction := doc1(Product{ID: tc.image, Subcomponents: []Product{productFor(purl)}})
		correction.Timestamp, correction.HasTimestamp = old.Timestamp.Add(time.Hour), true
		correction.Statements[0].Status = "affected"
		correction.Statements[0].Justification = ""
		correction.Statements[0].ActionStatement = "Upgrade."
		c := &collector{}
		kept, sup, st := ApplyAll([]*Document{old, correction}, fs, target, c.warn)
		retracted := len(kept) == 1 && len(sup) == 0
		if retracted != tc.retracts {
			t.Errorf("%s: retracted = %v (kept %d, suppressed %d), want %v; warnings %v",
				tc.image, retracted, len(kept), len(sup), tc.retracts, c.msgs)
		}
		if (st[1].OutOfScope == 1) == tc.retracts {
			t.Errorf("%s: out of scope = %d, want it counted only when it does not retract", tc.image, st[1].OutOfScope)
		}
		if got := len(c.msgs) > 0; got != tc.wantWarns {
			t.Errorf("%s: warned %v, want %v: %v", tc.image, got, tc.wantWarns, c.msgs)
		}
	}
	// A bare word without a transport is still the D104 table's plain
	// identifier, not docker.io/library/alpine.
	if lp, _ := buildLiveProduct(false, Product{ID: "alpine"}, func(m string) { t.Fatal(m) }); lp.image != nil {
		t.Errorf("bare \"alpine\" read as an image: %+v", *lp.image)
	}
}

func TestPlatformScopeMatches(t *testing.T) {
	for _, tc := range []struct {
		quals   map[string]string
		scanned string
		want    bool
	}{
		{nil, "", true},
		{nil, "linux/amd64", true},
		{map[string]string{"arch": "arm64"}, "linux/arm64", true},
		{map[string]string{"arch": "arm64"}, "linux/amd64", false},
		{map[string]string{"arch": "arm64"}, "", false}, // unknown platform never confirms
		{map[string]string{"arch": "aarch64"}, "linux/arm64", true},
		{map[string]string{"arch": "x86_64"}, "linux/amd64", true},
		{map[string]string{"arch": "AMD64"}, "linux/amd64", true},
		{map[string]string{"arch": "i686"}, "linux/386", true},
		{map[string]string{"arch": "arm"}, "linux/arm/v6", true},
		{map[string]string{"arch": "armhf"}, "linux/arm/v7", true},
		{map[string]string{"arch": "armhf"}, "linux/arm/v6", false},
		{map[string]string{"arch": "armel"}, "linux/arm/v6", true},
		{map[string]string{"os": "linux"}, "linux/amd64", true},
		{map[string]string{"os": "windows"}, "linux/amd64", false},
		{map[string]string{"platform": "linux/arm64/v8"}, "linux/arm64", true},
		{map[string]string{"platform": "linux/arm/v7"}, "linux/arm/v6", false},
		{map[string]string{"platform": "linux/arm/v7"}, "linux/arm/v7", true},
		{map[string]string{"platform": "linux/amd64", "arch": "arm64"}, "linux/amd64", false}, // contradictory
		{map[string]string{"platform": "linux/amd64", "arch": "x86_64"}, "linux/amd64", true},
		{map[string]string{"platform": "linux/arm/v7", "arch": "armel"}, "linux/arm/v7", false},
		// variant, which the OCI platform has and the purl spec does not.
		{map[string]string{"arch": "arm", "variant": "v7"}, "linux/arm/v7", true},
		{map[string]string{"arch": "arm", "variant": "v7"}, "linux/arm/v6", false},
		{map[string]string{"variant": "v6"}, "linux/arm/v6", true},
		{map[string]string{"variant": "v6"}, "linux/arm/v7", false},
		{map[string]string{"variant": "v7"}, "linux/amd64", false},
		{map[string]string{"variant": "v7"}, "", false},
		{map[string]string{"arch": "arm", "variant": "V7"}, "linux/arm/v7", true},
		{map[string]string{"arch": "armhf", "variant": "v6"}, "linux/arm/v6", false}, // armhf is v7
		{map[string]string{"arch": "armhf", "variant": "v6"}, "linux/arm/v7", false},
		{map[string]string{"arch": "arm64", "variant": "v8"}, "linux/arm64", true},
		{map[string]string{"platform": "linux/arm64", "variant": "v8"}, "linux/arm64", true},
		{map[string]string{"platform": "linux/arm/v7", "variant": "v6"}, "linux/arm/v7", false},
	} {
		if got := platformFromQualifiers(tc.quals).matches(tc.scanned); got != tc.want {
			t.Errorf("%v against %q = %v, want %v", tc.quals, tc.scanned, got, tc.want)
		}
	}
}

// B1 at the vex level, for the purl type the scancmd test does not use and
// for the scope with no platform recorded.
func TestImageArchQualifierScopesTheStatement(t *testing.T) {
	f := []matcher.Finding{finding("CVE-2031-7001", "pkg:apk/alpine/libssl3@3.1.4-r5")}
	d := doc1(Product{PURLAttr: "pkg:docker/library/alpine@" + testDigest + "?arch=arm64",
		Subcomponents: []Product{productFor("pkg:apk/alpine/libssl3")}})
	for _, tc := range []struct {
		platform string
		want     bool
	}{{"linux/arm64", true}, {"linux/amd64", false}, {"", false}} {
		target := Target{Image: true, Digests: []string{testDigest}, Platform: tc.platform}
		_, sup, _ := d.Apply(f, target, func(string) {})
		if got := len(sup) == 1; got != tc.want {
			t.Errorf("platform %q: suppressed = %v, want %v", tc.platform, got, tc.want)
		}
	}
}

// I1's helper: what one product naming its image by @id and by
// identifiers.purl identifies.
func TestImageAlsoNamedByID(t *testing.T) {
	const otherDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	tagPURL := "pkg:oci/app?repository_url=ghcr.io/org/app&tag=release"
	digestPURL := "pkg:oci/app@" + testDigest + "?repository_url=ghcr.io/org/app"
	tagged := Target{Image: true, Repository: "ghcr.io/org/app", Tag: "release", Digests: []string{otherDigest}}
	own := Target{Image: true, Repository: "ghcr.io/org/app", Tag: "release", Digests: []string{testDigest}}
	byDigestOnly := Target{Image: true, Digests: []string{testDigest}}
	both := Target{Image: true, Digests: []string{testDigest, otherDigest}}
	for _, tc := range []struct {
		name, id, purl string
		matches        map[string]bool
		warns          bool
	}{
		{"digest @id, tag purl", digestPURL, tagPURL, map[string]bool{"own": true, "byDigest": true, "both": true}, false},
		{"digest reference @id, tag purl", "ghcr.io/org/app@" + testDigest, tagPURL, map[string]bool{"own": true, "byDigest": true, "both": true}, false},
		{"tag @id, digest purl", tagPURL, digestPURL, map[string]bool{"own": true, "byDigest": true, "both": true}, false},
		{"IRI @id, tag purl", "https://example.com/p/app", tagPURL, map[string]bool{"tagged": true, "own": true}, false},
		{"tag reference @id, tag purl", "ghcr.io/org/app:release", tagPURL, map[string]bool{"tagged": true, "own": true}, false},
		{"two digests", "pkg:oci/app@" + otherDigest, digestPURL, map[string]bool{"both": true}, false},
		{"unreadable digest @id", "ghcr.io/org/app@sha256:", tagPURL, map[string]bool{}, true},
		{"unreadable image purl @id", "pkg:oci/app?arch=amd64&arch=arm64", tagPURL, map[string]bool{}, true},
		{"package purl @id", "pkg:npm/app@1.0.0", tagPURL, map[string]bool{"tagged": true, "own": true}, false},
	} {
		c := &collector{}
		lp, ok := buildLiveProduct(false, Product{ID: tc.id, PURLAttr: tc.purl}, c.warn)
		if !ok || lp.image == nil {
			t.Errorf("%s: not an image product", tc.name)
			continue
		}
		for name, target := range map[string]Target{"tagged": tagged, "own": own, "byDigest": byDigestOnly, "both": both} {
			if got := lp.image.matches(target); got != tc.matches[name] {
				t.Errorf("%s: matches %s = %v, want %v", tc.name, name, got, tc.matches[name])
			}
		}
		if got := len(c.msgs) > 0; got != tc.warns {
			t.Errorf("%s: warned %v, want %v: %v", tc.name, got, tc.warns, c.msgs)
		}
	}
	// The platform qualifiers of both identifiers are held together.
	lp, _ := buildLiveProduct(false, Product{ID: "pkg:oci/app@" + testDigest + "?arch=arm64", PURLAttr: tagPURL}, func(m string) { t.Fatal(m) })
	if lp.image.matches(Target{Image: true, Digests: []string{testDigest}, Platform: "linux/amd64"}) ||
		!lp.image.matches(Target{Image: true, Digests: []string{testDigest}, Platform: "linux/arm64"}) {
		t.Errorf("the @id's arch qualifier was not held: %+v", *lp.image)
	}
}

// E9 on an image product: a repeated key makes it unreadable, and an
// unreadable image product still scopes its statement -- to no target --
// so the bare package beside it does not apply on every image.
func TestRepeatedQualifierOnAnImageProductScopesToNothing(t *testing.T) {
	f := []matcher.Finding{finding("CVE-2031-7001", "pkg:apk/alpine/libssl3@3.1.4-r5")}
	for _, img := range []string{
		"pkg:oci/app@" + testDigest + "?arch=amd64&arch=arm64",
		"pkg:oci/app@" + testDigest + "?arch=arm64&arch=amd64",
	} {
		d := doc1(Product{PURLAttr: img}, productFor("pkg:apk/alpine/libssl3"))
		c := &collector{}
		_, sup, st := d.Apply(f, Target{Image: true, Digests: []string{testDigest}, Platform: "linux/amd64"}, c.warn)
		if len(sup) != 0 || st.OutOfScope != 1 || !c.contains("names an image but could not be parsed") {
			t.Errorf("%s: suppressed %d, out of scope %d, warnings %v", img, len(sup), st.OutOfScope, c.msgs)
		}
	}
}

// E9 on the finding's side: a package purl repeating a key answers to
// neither value, so a single-valued statement cannot waive it by whichever
// value happened to come first.
func TestRepeatedQualifierOnTheFindingPURLMatchesNeitherValue(t *testing.T) {
	for _, purl := range []string{
		"pkg:apk/alpine/libssl3@3.1.4-r5?arch=x86_64&arch=aarch64",
		"pkg:apk/alpine/libssl3@3.1.4-r5?arch=aarch64&arch=x86_64",
	} {
		for _, stated := range []string{"x86_64", "aarch64"} {
			d := doc1(productFor("pkg:apk/alpine/libssl3@3.1.4-r5?arch=" + stated))
			if _, sup, _ := d.Apply([]matcher.Finding{finding("CVE-2031-7001", purl)}, Target{}, func(string) {}); len(sup) != 0 {
				t.Errorf("finding %s waived by arch=%s", purl, stated)
			}
		}
	}
}

func TestIsImagePURLTypeSkipsSchemeSlashes(t *testing.T) {
	for s, want := range map[string]bool{
		"pkg:oci/app": true, "pkg://oci/app": true, "pkg:/docker/alpine": true, "PKG://Docker/alpine": true,
		"pkg://npm/app": false, "pkg:ocix/app": false, "oci/app": false,
	} {
		if got := isImagePURLType(s); got != want {
			t.Errorf("isImagePURLType(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestParsePURLStrictRefusesARepeatedKey(t *testing.T) {
	for _, s := range []string{"pkg:apk/alpine/x@1?arch=a&arch=b", "pkg:apk/alpine/x@1?arch=a&ARCH=a"} {
		if _, err := pkgmeta.ParsePURLStrict(s); err == nil {
			t.Errorf("ParsePURLStrict(%q) accepted a repeated key", s)
		}
		if p, err := pkgmeta.ParsePURL(s); err != nil || p.Qualifiers["arch"] != "a" {
			t.Errorf("ParsePURL(%q) = %+v, %v; want first value kept", s, p, err)
		}
	}
}
