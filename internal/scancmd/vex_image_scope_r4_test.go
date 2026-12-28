package scancmd

import (
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
)

// Review of 2026-12-24, fourth round. Three ways a statement that names an
// image was read as naming every image (D121, D124).

// twoBuilds pushes two images of the same packages under two tags of one
// repository and returns the repository and each image's digest.
func twoBuilds(t *testing.T, ar *authRegistry, name string) (repo, digestA, digestB string) {
	t.Helper()
	imgA := vexRegistryImage(t, map[string]string{osReleasePath: osReleaseAlpine319, apkDBPath: apkThreePackages})
	imgB := vexRegistryImage(t, map[string]string{osReleasePath: osReleaseAlpine319, apkDBPath: apkThreePackages,
		"usr/share/qa-release.txt": "second build\n"})
	digestA, digestB = digestOf(t, imgA), digestOf(t, imgB)
	if digestA == digestB {
		t.Fatal("A and B share a digest; the test cannot tell them apart")
	}
	pushImage(t, ar.host, name+":a", imgA)
	pushImage(t, ar.host, name+":b", imgB)
	return ar.host + "/" + name, digestA, digestB
}

// A product whose identifiers.purl is a package and whose @id is an image is
// that package IN that image. Only the purl was read, the @id never, so the
// statement named no image at all and waived the package wherever it was
// found: build A went from exit 1 to exit 0 on a statement about build B.
//
// The @id is read as an image only where it cannot be anything else: an image
// purl, a reference pinned by digest, or one written with a transport. A
// name with a tag stays unread beside a package purl, because a product label
// has that shape too (myproduct:release).
func TestRun_VEXAPackageProductWhoseIDNamesAnImageIsHeldToThatImage(t *testing.T) {
	isolateCredentials(t)
	ar := openRegistry(t)
	db := alpineVEXDB(t)
	repo, digestA, digestB := twoBuilds(t, ar, "qa/within")
	const pkgPURL = "pkg:apk/alpine/libssl3"
	finding := pair{"libssl3", "CVE-2031-9002"}
	escaped := strings.Replace(digestB, ":", "%3A", 1)
	for _, tc := range []struct {
		name, id   string
		onA, onB   bool // waived on build A, on build B
		unreadable bool // the scan says the @id could not be read
	}{
		{"a reference pinned to B's digest", repo + "@" + digestB, false, true, false},
		{"an image purl with B's digest", "pkg:oci/within@" + escaped + "?repository_url=" + repo, false, true, false},
		{"an image purl in capitals", "PKG:OCI/within@" + escaped + "?repository_url=" + repo, false, true, false},
		{"an image purl with B's tag", "pkg:oci/within?repository_url=" + repo + "&tag=b", false, true, false},
		{"a transport reference to B", "docker://" + repo + "@" + digestB, false, true, false},
		{"a transport reference to B's tag", "docker://" + repo + ":b", false, true, false},
		// An image that names nothing the scan can compare, and one that does
		// not parse: an image all the same, so the statement applies to none.
		{"an image named by a file", "docker-archive:/srv/within.tar", false, false, false},
		{"a digest that is not one", repo + "@sha256:truncated", false, false, true},
		{"an image purl that does not parse", "pkg:oci/within@" + escaped + "?repository_url=" + repo + "&arch=a&arch=b", false, false, true},

		// Controls: what is no image, or may be a label, scopes nothing.
		{"a document IRI", "https://example.com/products/libssl3", true, true, false},
		{"a product label", "myproduct:release", true, true, false},
		{"a name with a tag and a registry", repo + ":b", true, true, false},
		{"a package spelled name@version", "libssl3@3.1.4-r5", true, true, false},
		{"a version with an epoch after the at sign", "libssl3@1:3.1.4-r5", true, true, false},
		{"another package purl", "pkg:apk/alpine/openssl", true, true, false},
		{"the purl itself", pkgPURL, true, true, false},
		// What the rule's first form read as an image, and so stopped, where
		// main applied the statement (the branch's verification, 2026-12-25).
		{"a package pinned by a sha-512", "libssl3@sha512:" + strings.Repeat("ab", 64), true, true, false},
		{"a repository pinned by a commit", "github.com/org/app@sha1:" + strings.Repeat("ab", 20), true, true, false},
		{"a word that only starts like an algorithm", "openssl@sha-abc:1", true, true, false},
		{"a label that starts like a transport", "OCI:product-line", true, true, false},
		// The stated cost: this is how an image is pinned, whatever was meant,
		// and a digest in capitals is the same digest (2026-12-28).
		{"a name pinned by a sha-256 no image here has", "libssl3@sha256:" + strings.Repeat("ab", 32), false, false, false},
		{"B's digest written in capitals", repo + "@sha256:" + strings.ToUpper(strings.TrimPrefix(digestB, "sha256:")), false, true, false},
		{"an image named by a layout directory", "oci-dir:./layout", false, false, false},
	} {
		vexPath := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9002"},"products":[{"@id":"`+tc.id+
			`","identifiers":{"purl":"`+pkgPURL+`"}}],"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
		for tag, want := range map[string]bool{"a": tc.onA, "b": tc.onB} {
			doc, stderr, code := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{vexPath}})
			waived, active := suppressedPairs(doc)[finding], pairsOf(doc.Findings)[finding]
			if code != 0 || waived != want || active == want {
				t.Errorf("%s on :%s: exit %d waived %v active %v, want waived %v\nstderr: %s", tc.name, tag, code, waived, active, want, stderr)
			}
			if got := strings.Contains(stderr, "could not be parsed"); got != tc.unreadable {
				t.Errorf("%s on :%s: says it could not be parsed %v, want %v\nstderr: %s", tc.name, tag, got, tc.unreadable, stderr)
			}
			scopedOut := tc.onA != tc.onB && !want || (!tc.onA && !tc.onB)
			if got := strings.Contains(stderr, "(1 name an image that is not this target, "); got != scopedOut {
				t.Errorf("%s on :%s: counted as naming another image %v, want %v\nstderr: %s", tc.name, tag, got, scopedOut, stderr)
			}
		}
	}

	// D121: a statement that names an image speaks for that image as a whole,
	// so the bare product beside this one is held to the image as well.
	vexPath := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9001"},"products":[{"@id":"`+repo+"@"+digestB+
		`","identifiers":{"purl":"pkg:apk/alpine/libssl3"}},{"@id":"pkg:apk/alpine/busybox"}],`+
		`"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
	busybox := pair{"busybox", "CVE-2031-9001"}
	for tag, want := range map[string]bool{"a": false, "b": true} {
		doc, stderr, _ := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{vexPath}})
		if waived := suppressedPairs(doc)[busybox]; waived != want {
			t.Errorf("the bare product beside it on :%s: waived %v, want %v\nstderr: %s", tag, waived, want, stderr)
		}
	}

	// Two packages, each said to be in another build: the statement is about
	// both images, and each product applies in its own alone.
	vexPath = writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9001"},"products":[`+
		`{"@id":"`+repo+"@"+digestB+`","identifiers":{"purl":"pkg:apk/alpine/busybox"}},`+
		`{"@id":"`+repo+"@"+digestA+`","identifiers":{"purl":"pkg:apk/alpine/busybox-binsh"}}],`+
		`"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
	binsh := pair{"busybox-binsh", "CVE-2031-9001"}
	for tag, inA := range map[string]bool{"a": true, "b": false} {
		doc, stderr, _ := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{vexPath}})
		sup := suppressedPairs(doc)
		if sup[binsh] != inA || sup[busybox] == inA {
			t.Errorf("a product in each build, on :%s: busybox-binsh waived %v and busybox waived %v, want %v and %v\nstderr: %s",
				tag, sup[binsh], sup[busybox], inA, !inA, stderr)
		}
	}
}

// armVariantsLayout is an OCI layout holding one index that lists an arm/v6
// and an arm/v7 image of the same alpine content, libssl3 in each.
func armVariantsLayout(t *testing.T) (dir, indexDigest string, manifests map[string]string) {
	t.Helper()
	manifests = map[string]string{}
	var adds []mutate.IndexAddendum
	for _, variant := range []string{"v6", "v7"} {
		base := vexRegistryImage(t, map[string]string{
			osReleasePath:              osReleaseAlpine319,
			apkDBPath:                  "P:libssl3\nV:3.1.4-r5\nA:armhf\no:openssl\n\n",
			"usr/share/qa-variant.txt": variant + "\n",
		})
		cf, err := base.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		cf = cf.DeepCopy()
		cf.OS, cf.Architecture, cf.Variant = "linux", "arm", variant
		img, err := mutate.ConfigFile(base, cf)
		if err != nil {
			t.Fatal(err)
		}
		plat := v1.Platform{OS: "linux", Architecture: "arm", Variant: variant}
		adds = append(adds, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &plat}})
		manifests[variant] = digestOf(t, img)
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
	return dir, digestOf(t, idx), manifests
}

// An index digest names every platform it lists (B1), and two of them can
// differ in the variant alone. The variant qualifier was not read, so a
// statement about arm/v7 of an index waived its arm/v6 image, while the same
// statement spelled platform=linux/arm/v7 did not.
func TestRun_VEXVariantQualifierHoldsAnIndexToTheScannedVariant(t *testing.T) {
	db := alpineVEXDB(t)
	dir, digest, _ := armVariantsLayout(t)
	target := "oci-dir:" + dir
	for _, tc := range []struct {
		name, quals string
		v6, v7      bool // waived on the arm/v6 image, on the arm/v7 one
	}{
		{"arch and variant", "arch=arm&variant=v7", false, true},
		// As the scan itself reads --platform linux/arm/7 (D119).
		{"the variant without its v", "arch=arm&variant=7", false, true},
		{"the variant alone, without its v", "variant=6", true, false},
		{"the variant alone", "variant=v6", true, false},
		{"the variant in capitals", "arch=arm&variant=V7", false, true},
		{"a variant the architecture's own spelling contradicts", "arch=armhf&variant=v6", false, false},
		{"platform and the same variant", "platform=linux/arm/v7&variant=v7", false, true},
		{"platform and another variant", "platform=linux/arm/v7&variant=v6", false, false},
		// Controls: as before.
		{"the architecture alone is both", "arch=arm", true, true},
		{"platform", "platform=linux/arm/v6", true, false},
		{"another architecture", "arch=arm64&variant=v8", false, false},
	} {
		vexPath := writeVEX(t, stmt("CVE-2031-9002", product("pkg:oci/alpine@"+digest+"?"+tc.quals, "pkg:apk/alpine/libssl3")))
		for platform, want := range map[string]bool{"linux/arm/v6": tc.v6, "linux/arm/v7": tc.v7} {
			doc, stderr, _ := runVEX(t, db, target, Options{Platform: platform, VEXFiles: []string{vexPath}})
			if doc.Image == nil || doc.Image.Platform != platform {
				t.Fatalf("%s: scanned %+v, want platform %s\nstderr: %s", tc.name, doc.Image, platform, stderr)
			}
			if waived := len(doc.Suppressed) == 1; waived != want || len(doc.Findings) == 1 == want {
				t.Errorf("%s on %s: waived %v (findings %d), want %v\nstderr: %s", tc.name, platform, waived, len(doc.Findings), want, stderr)
			}
		}
	}
}

// A product's hashes name its build. On a package product they are held to
// the package's own digests (L3); on an image product they were held to
// nothing when the statement was scoped, and to the packages' digests when a
// subcomponent was matched, which no package has. So a tag with the sha-256
// of build B waived whatever the tag held, and an image named by its digest
// and its matching hash lent its subcomponents to nothing.
func TestRun_VEXAnImageProductsHashIsHeldToTheImage(t *testing.T) {
	isolateCredentials(t)
	ar := openRegistry(t)
	db := alpineVEXDB(t)
	repo, digestA, digestB := twoBuilds(t, ar, "qa/hashed")
	hexOf := func(digest string) string { return strings.TrimPrefix(digest, "sha256:") }
	finding := pair{"libssl3", "CVE-2031-9002"}
	sub := `,"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]`
	for _, tc := range []struct {
		name, products string
		onA, onB       bool
		warns          string
	}{
		{"a tag with B's hash, the package beside it",
			`{"@id":"` + repo + `:a","hashes":{"sha-256":"` + hexOf(digestB) + `"}},{"@id":"pkg:apk/alpine/libssl3"}`, false, true, ""},
		{"a tag with A's hash, the package beside it",
			`{"@id":"` + repo + `:a","hashes":{"sha-256":"` + hexOf(digestA) + `"}},{"@id":"pkg:apk/alpine/libssl3"}`, true, false, ""},
		{"A's digest and A's hash, the package under it",
			`{"@id":"` + repo + `@` + digestA + `","hashes":{"sha-256":"` + strings.ToUpper(hexOf(digestA)) + `"}` + sub + `}`, true, false, ""},
		{"A's digest and B's hash name no one image",
			`{"@id":"` + repo + `@` + digestA + `","hashes":{"sha-256":"` + hexOf(digestB) + `"}` + sub + `}`, false, false, ""},
		{"the repository with B's hash",
			`{"@id":"pkg:oci/hashed?repository_url=` + repo + `","hashes":{"sha-256":"` + hexOf(digestB) + `"}` + sub + `}`, false, true, ""},
		// A hash the scan cannot hold an image to names no target it can
		// confirm, and the scan says so.
		{"a hash in an algorithm no image digest is in",
			`{"@id":"` + repo + `:a","hashes":{"sha-512":"00ff"}}` + `,{"@id":"pkg:apk/alpine/libssl3"}`, false, false, "hashes"},
		{"a sha-256 that is not one",
			`{"@id":"` + repo + `:a","hashes":{"sha-256":"zz"}}` + `,{"@id":"pkg:apk/alpine/libssl3"}`, false, false, "hashes"},
		{"a sha-256 cut short",
			`{"@id":"` + repo + `:a","hashes":{"sha-256":"` + hexOf(digestA)[:40] + `"}}` + `,{"@id":"pkg:apk/alpine/libssl3"}`, false, false, "hashes"},
		{"a sha-256 of the right length that is not hex",
			`{"@id":"` + repo + `:a","hashes":{"sha-256":"` + strings.Repeat("g", 64) + `"}}` + `,{"@id":"pkg:apk/alpine/libssl3"}`, false, false, "hashes"},
		// An @id that cannot be read scopes the product to no target, and a
		// hash that does name the target does not bring it back.
		{"an @id that does not parse beside a hash that matches",
			`{"@id":"` + repo + `@sha256:truncated","identifiers":{"purl":"pkg:oci/hashed?repository_url=` + repo +
				`"},"hashes":{"sha-256":"` + hexOf(digestA) + `"}` + sub + `}`, false, false, "could not be parsed"},
		// The branch's verification, 2026-12-25. Hashes the scan cannot hold
		// an image to are not brought back by the product's other identifier:
		// this one waived on B.
		{"a sha-512 beside a purl of A and an @id of B",
			`{"@id":"` + repo + `@` + digestB + `","identifiers":{"purl":"pkg:oci/hashed@` + strings.Replace(digestA, ":", "%3A", 1) +
				`?repository_url=` + repo + `"},"hashes":{"sha-512":"` + strings.Repeat("ab", 64) + `"}` + sub + `}`, false, false, "hashes"},
		{"an @id that does not parse, alone, beside a hash that matches",
			`{"@id":"` + repo + `@sha256:truncated","hashes":{"sha-256":"` + hexOf(digestA) + `"}},{"@id":"pkg:apk/alpine/libssl3"}`,
			false, false, "could not be parsed"},
		// The final review, 2026-12-25. An @id that is an image and names
		// nothing the scan can compare (an image purl in capitals, which is not
		// read where it stands alone; an image in a file, whose hash may be the
		// file's) is in no target, and a hash that is the target's digest does
		// not bring it back: each of these waived on A.
		{"an image purl in capitals, alone, beside A's hash",
			`{"@id":"PKG:oci/hashed@` + strings.Replace(digestB, ":", "%3A", 1) + `?repository_url=` + repo +
				`","hashes":{"sha-256":"` + hexOf(digestA) + `"}` + sub + `}`, false, false, ""},
		{"an image purl in capitals that does not parse, alone, beside A's hash",
			`{"@id":"PKG:oci/hashed?arch=a&arch=b","hashes":{"sha-256":"` + hexOf(digestA) + `"}` + sub + `}`, false, false, "could not be parsed"},
		{"an image in a file beside A's hash",
			`{"@id":"docker-archive:/srv/hashed.tar","hashes":{"sha-256":"` + hexOf(digestA) + `"}` + sub + `}`, false, false, ""},
		// One of the two used to win by chance.
		{"two spellings of sha-256 that name A and B",
			`{"@id":"` + repo + `:a","hashes":{"sha-256":"` + hexOf(digestA) + `","sha256":"` + hexOf(digestB) + `"}},{"@id":"pkg:apk/alpine/libssl3"}`,
			false, false, "two different values for its sha256 hash"},
		// A stated limit: the value is the hex alone.
		{"a sha-256 written with its prefix",
			`{"@id":"` + repo + `:a","hashes":{"sha-256":"` + digestA + `"}},{"@id":"pkg:apk/alpine/libssl3"}`, false, false, "64 hex digits"},
		// Controls: no hash, and a hash on the package product, are as before.
		{"a tag without hashes", `{"@id":"` + repo + `:a"},{"@id":"pkg:apk/alpine/libssl3"}`, true, false, ""},
		{"a hash on the package product, which no installed package carries",
			`{"@id":"` + repo + `:a"},{"@id":"pkg:apk/alpine/libssl3","hashes":{"sha-256":"` + hexOf(digestA) + `"}}`, false, false, ""},
	} {
		vexPath := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9002"},"products":[`+tc.products+
			`],"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
		for tag, want := range map[string]bool{"a": tc.onA, "b": tc.onB} {
			doc, stderr, code := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{vexPath}})
			waived, active := suppressedPairs(doc)[finding], pairsOf(doc.Findings)[finding]
			if code != 0 || waived != want || active == want {
				t.Errorf("%s on :%s: exit %d waived %v active %v, want waived %v\nstderr: %s", tc.name, tag, code, waived, active, want, stderr)
			}
			if tc.warns != "" && !strings.Contains(stderr, "warning: vex product") || tc.warns != "" && !strings.Contains(stderr, tc.warns) ||
				tc.warns == "" && strings.Contains(stderr, "warning: vex product") {
				t.Errorf("%s on :%s: warning, want one naming %q only where given\nstderr: %s", tc.name, tag, tc.warns, stderr)
			}
		}
	}
}

// A product can name its image three times: in its purl, in its @id and in
// its hashes. An index and one of its manifests are both the scanned image's
// digests, so a purl naming the index and an @id naming the manifest agree,
// and the hash is asked as well. It was not: the @id's digest took the place
// the hash's was kept in, and a statement whose hash named the arm/v6 build
// waived the arm/v7 one (the branch's verification, 2026-12-25).
func TestRun_VEXAnImageProductIsHeldToItsHashBesideTwoIdentifiers(t *testing.T) {
	db := alpineVEXDB(t)
	dir, index, manifests := armVariantsLayout(t)
	hexOf := func(digest string) string { return strings.TrimPrefix(digest, "sha256:") }
	for _, tc := range []struct {
		name, id, hash string
		waived         bool
	}{
		{"the index, the v7 manifest and the v7 manifest's hash", manifests["v7"], manifests["v7"], true},
		{"the index, the v7 manifest and the index's hash", manifests["v7"], index, true},
		{"the index, the v7 manifest and the v6 manifest's hash", manifests["v7"], manifests["v6"], false},
		{"the index, the v6 manifest and the v7 manifest's hash", manifests["v6"], manifests["v7"], false},
	} {
		vexPath := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9002"},"products":[{"@id":"ghcr.io/qa/alpine@`+tc.id+
			`","identifiers":{"purl":"pkg:oci/alpine@`+index+`"},"hashes":{"sha-256":"`+hexOf(tc.hash)+
			`"},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}],"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
		doc, stderr, _ := runVEX(t, db, "oci-dir:"+dir, Options{Platform: "linux/arm/v7", VEXFiles: []string{vexPath}})
		if doc.Image == nil || doc.Image.Platform != "linux/arm/v7" {
			t.Fatalf("%s: scanned %+v, want linux/arm/v7\nstderr: %s", tc.name, doc.Image, stderr)
		}
		if got := len(doc.Suppressed) == 1; got != tc.waived || len(doc.Findings) == 1 == tc.waived {
			t.Errorf("%s: waived %v (findings %d), want %v\nstderr: %s", tc.name, got, len(doc.Findings), tc.waived, stderr)
		}
	}
}
