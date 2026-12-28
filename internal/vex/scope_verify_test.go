package vex

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/matcher"
)

// What the branch's independent verification found in the image scope
// (2026-12-25). The scan-level rows are in internal/scancmd; these hold the
// pieces the scan cannot reach one at a time.

const (
	digestOne   = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digestTwo   = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	digestThree = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// A product can name three digests: one in its purl, one in its @id and one
// in its hashes. The target must hold each. With one slot for "the other
// digest", the @id's replaced the hash's, and a statement whose hash named
// another build waived this one.
func TestAnImageProductIsHeldToEveryDigestItNames(t *testing.T) {
	hexOf := func(d string) string { return strings.TrimPrefix(d, "sha256:") }
	f := []matcher.Finding{finding("CVE-2031-7001", "pkg:apk/alpine/libssl3@3.1.4-r5")}
	// The scanned image is manifest digestTwo, listed in index digestOne.
	target := Target{Image: true, Digests: []string{digestTwo, digestOne}}
	for _, tc := range []struct {
		name string
		p    Product
		want bool
	}{
		{"the index, the manifest and the manifest's hash",
			Product{PURLAttr: "pkg:oci/app@" + digestOne, ID: "ghcr.io/org/app@" + digestTwo, Hashes: map[string]string{"sha256": hexOf(digestTwo)}}, true},
		{"the index, the manifest and another build's hash",
			Product{PURLAttr: "pkg:oci/app@" + digestOne, ID: "ghcr.io/org/app@" + digestTwo, Hashes: map[string]string{"sha256": hexOf(digestThree)}}, false},
		{"the index, another manifest and this one's hash",
			Product{PURLAttr: "pkg:oci/app@" + digestOne, ID: "ghcr.io/org/app@" + digestThree, Hashes: map[string]string{"sha256": hexOf(digestTwo)}}, false},
		{"another index, this manifest and its hash",
			Product{PURLAttr: "pkg:oci/app@" + digestThree, ID: "ghcr.io/org/app@" + digestTwo, Hashes: map[string]string{"sha256": hexOf(digestTwo)}}, false},
		// A purl that names nothing by itself takes its image from the @id,
		// and the hash is still asked.
		{"a purl with no digest, the manifest, and another build's hash",
			Product{PURLAttr: "pkg:oci/app", ID: "ghcr.io/org/app@" + digestTwo, Hashes: map[string]string{"sha256": hexOf(digestThree)}}, false},
		{"a purl with no digest, the manifest, and its hash",
			Product{PURLAttr: "pkg:oci/app", ID: "ghcr.io/org/app@" + digestTwo, Hashes: map[string]string{"sha256": hexOf(digestTwo)}}, true},
		// The hash alone names the image, under whatever name.
		{"a tag of another repository with this manifest's hash",
			Product{ID: "ghcr.io/other/app:1.0", Hashes: map[string]string{"sha256": hexOf(digestTwo)}}, true},
	} {
		tc.p.Subcomponents = []Product{productFor("pkg:apk/alpine/libssl3")}
		_, suppressed, _ := doc1(tc.p).Apply(f, target, func(string) {})
		if got := len(suppressed) == 1; got != tc.want {
			t.Errorf("%s: waived %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Hashes the scan cannot hold an image to put the product in no target, and
// nothing else the product says brings it back. "No target" was once the
// zero value, and the @id folded in next gave the product a digest again: a
// purl naming build A, an @id naming build B and a sha-512 waived on B.
func TestAnImageProductThatCannotBeHeldIsNotBroughtBack(t *testing.T) {
	f := []matcher.Finding{finding("CVE-2031-7001", "pkg:apk/alpine/libssl3@3.1.4-r5")}
	sha512 := map[string]string{"sha512": strings.Repeat("ab", 64)}
	hashTwo := map[string]string{"sha256": strings.TrimPrefix(digestTwo, "sha256:")}
	for _, tc := range []struct {
		name  string
		p     Product
		warns string
	}{
		{"a sha-512 beside a purl of another build and an @id of this one",
			Product{PURLAttr: "pkg:oci/app@" + digestOne + "?repository_url=ghcr.io/org/app", ID: "ghcr.io/org/app@" + digestTwo, Hashes: sha512}, "hashes"},
		{"a sha-512 beside a purl and an @id of this build",
			Product{PURLAttr: "pkg:oci/app@" + digestTwo, ID: "ghcr.io/org/app@" + digestTwo, Hashes: sha512}, "hashes"},
		{"a sha-512 beside an @id of this build",
			Product{ID: "ghcr.io/org/app@" + digestTwo, Hashes: sha512}, "hashes"},
		{"an @id that does not parse beside a purl and a hash of this build",
			Product{PURLAttr: "pkg:oci/app@" + digestTwo, ID: "ghcr.io/org/app@sha256:truncated", Hashes: hashTwo}, "could not be parsed"},
		{"an @id that does not parse, alone, with a hash of this build",
			Product{ID: "ghcr.io/org/app@sha256:truncated", Hashes: hashTwo}, "could not be parsed"},
		{"two spellings of sha-256 that differ",
			Product{ID: "ghcr.io/org/app@" + digestTwo, Hashes: normHashes(map[string]string{"sha-256": hashTwo["sha256"], "sha256": strings.Repeat("3", 64)})}, "two different values for its sha256"},
	} {
		tc.p.Subcomponents = []Product{productFor("pkg:apk/alpine/libssl3")}
		var c collector
		_, suppressed, stats := doc1(tc.p).Apply(f, Target{Image: true, Digests: []string{digestTwo}}, c.warn)
		if len(suppressed) != 0 || stats.OutOfScope != 1 {
			t.Errorf("%s: %d waived, %d out of scope; want none waived and the statement out of scope", tc.name, len(suppressed), stats.OutOfScope)
		}
		if !strings.Contains(strings.Join(c.msgs, "\n"), tc.warns) {
			t.Errorf("%s: warnings %q, want one naming %q", tc.name, c.msgs, tc.warns)
		}
	}
}

// An @id standing alone that is an image and names nothing a target can be
// held to (a file transport; an image purl in capitals, which that path does
// not read) was the zero value, and the hashes read next gave it a digest:
// "PKG:oci/app@<another build>?arch=arm64" with the scanned image's hash
// waived it, the purl's own digest and architecture never asked (the final
// review, 2026-12-25). Without hashes each of these is in no target, as on
// main; that is the control.
func TestAnIDThatNamesNothingIsNotBroughtBackByAHash(t *testing.T) {
	f := []matcher.Finding{finding("CVE-2031-7001", "pkg:apk/alpine/libssl3@3.1.4-r5")}
	hashTwo := map[string]string{"sha256": strings.TrimPrefix(digestTwo, "sha256:")}
	target := Target{Image: true, Digests: []string{digestTwo}, Platform: "linux/amd64"}
	for _, id := range []string{
		"PKG:oci/app@" + digestTwo + "?arch=arm64",
		"PKG:oci/app@" + digestOne,
		"PKG:oci/app?arch=a&arch=b",
		"docker-archive:/srv/app.tar",
		"oci-dir:./layout",
		"oci:/srv/layout",
	} {
		for name, hashes := range map[string]map[string]string{"with the target's hash": hashTwo, "without hashes": nil} {
			p := Product{ID: id, Hashes: hashes, Subcomponents: []Product{productFor("pkg:apk/alpine/libssl3")}}
			_, suppressed, stats := doc1(p).Apply(f, target, func(string) {})
			if len(suppressed) != 0 || stats.OutOfScope != 1 {
				t.Errorf("%q %s: %d waived, %d out of scope; want none waived and the statement out of scope", id, name, len(suppressed), stats.OutOfScope)
			}
		}
	}
	// What a hash does name: the same hash under a reference that is read.
	p := Product{ID: "ghcr.io/other/app:1.0", Hashes: hashTwo, Subcomponents: []Product{productFor("pkg:apk/alpine/libssl3")}}
	if _, suppressed, _ := doc1(p).Apply(f, target, func(string) {}); len(suppressed) != 1 {
		t.Errorf("a tag with the target's hash: %d waived, want 1 (the control)", len(suppressed))
	}
}

// A package product whose hashes contradict themselves in two algorithms is
// told once for each, in one order: written inside the loop over the map, the
// two lines changed places between identical runs.
func TestTwoContradictoryHashAlgorithmsAreToldInOneOrder(t *testing.T) {
	p := Product{ID: "pkg:apk/alpine/libssl3", Hashes: normHashes(map[string]string{
		"sha-256": strings.Repeat("a", 64), "sha256": strings.Repeat("b", 64),
		"sha-512": strings.Repeat("c", 128), "sha512": strings.Repeat("d", 128)})}
	var first string
	for i := 0; i < 200; i++ {
		var c collector
		if _, ok := buildLiveProduct(false, p, c.warn); !ok {
			t.Fatal("the product was dropped")
		}
		got := strings.Join(c.msgs, "\n")
		if len(c.msgs) != 2 || !strings.Contains(c.msgs[0], "sha256 hash") || !strings.Contains(c.msgs[1], "sha512 hash") {
			t.Fatalf("run %d: warnings %q, want one for sha256 and then one for sha512", i, c.msgs)
		}
		if i == 0 {
			first = got
		} else if got != first {
			t.Fatalf("run %d: %q, the first run said %q", i, got, first)
		}
	}
}

// combineImageRefs only adds the @id's reading to the purl's. Written as an
// assignment of the whole value, the case where the purl names no digest
// dropped whatever else the purl's side held.
func TestCombineImageRefsKeepsWhatThePurlSideHolds(t *testing.T) {
	got := combineImageRefs(imageRef{never: true, hashDigest: digestThree}, imageRef{repository: "ghcr.io/org/app", digest: digestTwo})
	want := imageRef{repository: "ghcr.io/org/app", digest: digestTwo, never: true, hashDigest: digestThree}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// Two spellings of one algorithm with different values are no value. One of
// them used to win by the order a map was walked in, and one document gave two
// verdicts over repeated scans.
func TestNormHashesTwoSpellingsThatDifferAreNoValue(t *testing.T) {
	for i := 0; i < 200; i++ {
		got := normHashes(map[string]string{"sha-256": "aa", "sha256": "bb", "SHA_256": "aa", "sha-512": "cc", "SHA512": "CC"})
		if got["sha256"] != contradictoryHash || got["sha512"] != "cc" || len(got) != 2 {
			t.Fatalf("round %d: %v, want sha256 contradictory and sha512 cc", i, got)
		}
	}
	// On a package product such hashes agree with no package, whatever
	// another algorithm says.
	want := map[string]string{"sha256": contradictoryHash, "sha512": strings.Repeat("c", 128)}
	if ok, _ := hashesAgree(want, map[string]string{"sha512": want["sha512"]}); ok {
		t.Error("contradictory sha-256 beside a matching sha-512 agreed with a package")
	}
	if ok, _ := hashesAgree(map[string]string{"sha256": "cc"}, map[string]string{"sha256": "cc", "md5": "dd"}); !ok {
		t.Error("control: the one stated algorithm did not agree")
	}
	var c collector
	if _, ok := buildLiveProduct(false, Product{PURLAttr: "pkg:apk/alpine/libssl3", Hashes: want}, c.warn); !ok || len(c.msgs) != 1 ||
		!strings.Contains(c.msgs[0], "two different values for its sha256 hash") {
		t.Errorf("a package product with contradictory hashes: warnings %q, want one naming the algorithm", c.msgs)
	}
}

// A variant is compared as the scan records one (source.ParsePlatform): the
// spellings containerd reads as one variant are one, and the variant an
// architecture has when none is written is none.
func TestPlatformScopeReadsAVariantAsTheScanRecordsIt(t *testing.T) {
	for _, tc := range []struct {
		quals   map[string]string
		scanned string
		want    bool
	}{
		{map[string]string{"arch": "arm", "variant": "7"}, "linux/arm/v7", true},
		{map[string]string{"arch": "arm", "variant": "7"}, "linux/arm/v6", false},
		{map[string]string{"arch": "arm", "variant": "6"}, "linux/arm/v6", true},
		{map[string]string{"variant": "7"}, "linux/arm/v7", true},
		{map[string]string{"arch": "arm64", "variant": "8"}, "linux/arm64", true},
		{map[string]string{"arch": "aarch64", "variant": "v8"}, "linux/arm64", true},
		{map[string]string{"variant": "v8"}, "linux/arm64", true},
		{map[string]string{"variant": "v8"}, "linux/arm/v8", true},
		{map[string]string{"variant": "v8"}, "linux/arm/v7", false},
		{map[string]string{"arch": "amd64", "variant": "v1"}, "linux/amd64", true},
		{map[string]string{"variant": "v1"}, "linux/amd64", true},
		{map[string]string{"arch": "amd64", "variant": "v2"}, "linux/amd64", false},
		{map[string]string{"arch": "amd64", "variant": "v2"}, "linux/amd64/v2", true},
		{map[string]string{"arch": "amd64", "variant": "3"}, "linux/amd64/v3", true},
		// v8 is not v9: arm64's unwritten variant is v8, and no other.
		{map[string]string{"arch": "arm64", "variant": "v8"}, "linux/arm64/v9", false},
		{map[string]string{"arch": "arm64", "variant": "v9"}, "linux/arm64/v9", true},
		{map[string]string{"arch": "arm64", "variant": "v9"}, "linux/arm64", false},
		// Two statements of one variant agree whatever case each is written
		// in: they are compared before the scan's reading lowers either.
		{map[string]string{"platform": "linux/arm/v7", "variant": "V7"}, "linux/arm/v7", true},
		{map[string]string{"platform": "linux/arm/v7", "variant": "V6"}, "linux/arm/v7", false},
		// Two spellings of one variant are one (2026-12-28; they contradicted
		// while they were compared as written).
		{map[string]string{"platform": "linux/arm/v7", "variant": "7"}, "linux/arm/v7", true},
		{map[string]string{"arch": "armhf", "variant": "7"}, "linux/arm/v7", true},
		// v8 stated in the platform is no less stated than in its own field.
		{map[string]string{"platform": "linux/arm64/v8"}, "linux/arm64/v9", false},
		{map[string]string{"platform": "linux/arm64/v8", "variant": "v9"}, "linux/arm64/v9", false},
		{map[string]string{"platform": "linux"}, "linux/arm64/v9", true},
		// One statement of it, in the platform's own field, is read like any.
		{map[string]string{"platform": "linux/arm/7"}, "linux/arm/v7", true},
		// A variant the scan's reading refuses equals nothing recorded.
		{map[string]string{"arch": "arm", "variant": "v7/x"}, "linux/arm/v7", false},
		{map[string]string{"arch": "arm", "variant": "v7:1"}, "linux/arm/v7", false},
		// And is not "no variant": an image recorded without one is not it.
		{map[string]string{"arch": "amd64", "variant": "v2/x"}, "linux/amd64", false},
	} {
		if got := platformFromQualifiers(tc.quals).matches(tc.scanned); got != tc.want {
			t.Errorf("%v against %q = %v, want %v", tc.quals, tc.scanned, got, tc.want)
		}
	}
}

// The architecture may be named by one identifier and the variant by the
// other: "arch=arm64" in the purl and "variant=v8" in the @id are arm64.
func TestAVariantInOneIdentifierIsOfTheArchitectureInTheOther(t *testing.T) {
	f := []matcher.Finding{finding("CVE-2031-7001", "pkg:apk/alpine/libssl3@3.1.4-r5")}
	for _, tc := range []struct {
		purlQuals, idQuals, platform string
		want                         bool
	}{
		{"arch=arm64", "variant=v8", "linux/arm64", true},
		{"variant=v8", "arch=arm64", "linux/arm64", true},
		{"arch=arm64", "variant=v8", "linux/arm64/v9", false},
		{"arch=arm", "variant=7", "linux/arm/v7", true},
		{"arch=arm", "variant=7", "linux/arm/v6", false},
		{"arch=amd64", "variant=v1", "linux/amd64", true},
	} {
		p := Product{PURLAttr: "pkg:oci/app@" + digestOne + "?" + tc.purlQuals, ID: "pkg:oci/app@" + digestOne + "?" + tc.idQuals,
			Subcomponents: []Product{productFor("pkg:apk/alpine/libssl3")}}
		_, suppressed, _ := doc1(p).Apply(f, Target{Image: true, Digests: []string{digestOne}, Platform: tc.platform}, func(string) {})
		if got := len(suppressed) == 1; got != tc.want {
			t.Errorf("purl ?%s, @id ?%s on %s: waived %v, want %v", tc.purlQuals, tc.idQuals, tc.platform, got, tc.want)
		}
	}
}

// Beside a package purl, an @id is the image the package is in only where it
// can be nothing else. The first form of the rule read any "sha...:" after
// the "@" and the short transport "oci:" so, and stopped statements about a
// package that main applied.
func TestOnlyAnUnmistakableIDScopesAPackageProduct(t *testing.T) {
	hex64, hex40, hex128 := strings.Repeat("ab", 32), strings.Repeat("ab", 20), strings.Repeat("ab", 64)
	for id, image := range map[string]bool{
		"ghcr.io/org/app@sha256:" + hex64:                true,
		"libssl3@sha256:" + hex64:                        true, // how an image is pinned, whatever was meant
		"ghcr.io/org/app@sha256:truncated":               true, // an image that cannot be read: no target
		"docker://ghcr.io/org/app:1.0":                   true,
		"OCI://ghcr.io/org/app:1.0":                      true,
		"docker-daemon:app:1.0":                          true,
		"docker-archive:/srv/app.tar":                    true,
		"oci-archive:/srv/app.tar":                       true,
		"oci-dir:./layout":                               true,
		"pkg:oci/app@sha256%3A" + hex64:                  true,
		"PKG:DOCKER/library/alpine@3.19":                 true,
		"libssl3@sha512:" + hex128:                       false,
		"github.com/org/app@sha1:" + hex40:               false,
		"openssl@sha-abc:1":                              false,
		"OCI:product-line":                               false,
		"oci:/srv/layout":                                false,
		"libssl3@SHA256:" + hex64:                        true,
		"myproduct:release":                              false,
		"ghcr.io/org/app:1.0":                            false,
		"libssl3@1:3.1.4-r5":                             false,
		"pkg:apk/alpine/openssl":                         false,
		"https://example.com/products/app@sha1:" + hex40: false,
		// An IRI is a page's address unless it pins an image as a registry
		// does (B4, 2026-12-28).
		"https://example.com/products/app@sha256:" + hex64: true,
		"docker-image://ghcr.io/org/app:1.0":               true,
		"https://example.com/products/app":                 false,
		"urn:example:app@sha256:" + hex64:                  false,
		// A purl of a package is one however it is written, and whatever URL
		// a qualifier of it holds.
		"pkg://generic/app@sha256:" + hex64:                                  false,
		"pkg:golang/x/y?vcs_url=git%2Bhttps://example.com/x@sha256:" + hex64: false,
	} {
		lp, ok := buildLiveProduct(false, Product{ID: id, PURLAttr: "pkg:apk/alpine/libssl3"}, func(string) {})
		if !ok {
			t.Fatalf("%q: the product was dropped", id)
		}
		if got := lp.inImage != nil; got != image {
			t.Errorf("%q beside a package purl: read as the image the package is in %v, want %v", id, got, image)
		}
	}
}
