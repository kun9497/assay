package scancmd

import (
	"archive/zip"
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"

	"github.com/kun9497/assay/internal/severity"
)

// The crosscheck of main 216a3788 (2026-12-28). Every row here drives a whole
// scan: what a statement restricts itself to is only as good as what the exit
// code does with it.

func hexSums(b []byte) (m, s1, s256, s512 string) {
	a, c, d, e := md5.Sum(b), sha1.Sum(b), sha256.Sum256(b), sha512.Sum512(b)
	return hex.EncodeToString(a[:]), hex.EncodeToString(c[:]), hex.EncodeToString(d[:]), hex.EncodeToString(e[:])
}

// Item 14, and additional 1 on a package. A product that states no hashes is
// about every build; one that states a hash it then leaves empty is about a
// build nobody can tell, and used to be read as the first.
func TestRun_VEXADamagedHashRefusesTheWaiver(t *testing.T) {
	const group, artifact, ver = "com.example.damaged", "hash-damaged", "1.0.0"
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("META-INF/maven/" + group + "/" + artifact + "/pom.properties")
	w.Write([]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + ver + "\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "app.jar")
	if err := os.WriteFile(jarPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	tar := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tar, map[string]string{osReleasePath: osReleaseAlpine319, "app/app.jar": buf.String()})
	image := "docker-archive:" + tar
	m5, s1, s256, s512 := hexSums(buf.Bytes())
	db := buildMavenDB(t, group+":"+artifact)
	for _, tc := range []struct {
		name, hashes string
		waived       bool
		warns        string
	}{
		{"no hashes", ``, true, ""},
		{"hashes null", `,"hashes":null`, true, ""},
		{"an object stating nothing", `,"hashes":{}`, true, ""},
		{"the build's sha-256", `,"hashes":{"sha-256":"` + s256 + `"}`, true, ""},
		{"one value twice", `,"hashes":{"sha256":"` + s256 + `","SHA-256":"` + strings.ToUpper(s256) + `"}`, true, ""},
		{"every hash of the build", `,"hashes":{"md5":"` + m5 + `","sha1":"` + s1 + `","sha-256":"` + s256 + `","sha-512":"` + s512 + `"}`, true, ""},

		{"an empty value", `,"hashes":{"sha256":""}`, false, "states no value for its sha256 hash"},
		{"a blank value", `,"hashes":{"sha256":" \t"}`, false, "states no value for its sha256 hash"},
		{"a null value", `,"hashes":{"sha256":null}`, false, "states no value for its sha256 hash"},
		{"an empty algorithm", `,"hashes":{"":"` + s256 + `"}`, false, "states a hash with no algorithm"},
		{"a blank algorithm", `,"hashes":{" ":"` + s256 + `"}`, false, "states a hash with no algorithm"},
		{"an empty entry", `,"hashes":{"":""}`, false, "states a hash with no algorithm"},
		{"the build's sha-256 beside an empty sha-512", `,"hashes":{"sha256":"` + s256 + `","sha512":""}`, false, "states no value for its sha512 hash"},
		{"a value that is no sha-256", `,"hashes":{"sha256":"xx"}`, false, "is not 64 hex digits"},
		{"two values under two spellings", `,"hashes":{"sha256":"` + s256 + `","SHA-256":"` + strings.Repeat("b", 64) + `"}`, false, "two different values for its sha256 hash"},
		{"two values under one key", `,"hashes":{"sha256":"` + strings.Repeat("b", 64) + `","sha256":"` + s256 + `"}`, false, "two different values for its sha256 hash"},
		{"two values under one key, the other way round", `,"hashes":{"sha256":"` + s256 + `","sha256":"` + strings.Repeat("b", 64) + `"}`, false, "two different values for its sha256 hash"},
		{"two values of another algorithm", `,"hashes":{"sha256":"` + s256 + `","sha512":"` + s512 + `","SHA-512":"` + strings.Repeat("f", 128) + `"}`, false, "two different values for its sha512 hash"},
		{"the build's sha-256 beside another sha-512", `,"hashes":{"sha256":"` + s256 + `","sha512":"` + strings.Repeat("f", 128) + `"}`, false, "its sha512 is not"},
		{"the build's sha-256 beside another md5", `,"hashes":{"sha256":"` + s256 + `","md5":"` + strings.Repeat("f", 32) + `"}`, false, "its md5 is not"},
		{"the build's sha-256 beside another sha-1", `,"hashes":{"sha256":"` + s256 + `","sha1":"` + strings.Repeat("f", 40) + `"}`, false, "its sha1 is not"},
		{"the build's sha-256 beside one no scan computes", `,"hashes":{"sha256":"` + s256 + `","blake3":"` + strings.Repeat("f", 64) + `"}`, false, "blake3 hash, which a scan does not compute"},
		{"the build's sha-512 alone", `,"hashes":{"sha512":"` + s512 + `"}`, false, "states no sha256 hash"},
	} {
		doc := writeVEX(t, `{"vulnerability":{"name":"GHSA-jar-routing"},"products":[{"@id":"pkg:maven/`+group+`/`+artifact+`@`+ver+`"`+tc.hashes+`}],`+
			`"status":"not_affected","justification":"vulnerable_code_not_present"}`)
		for _, target := range []string{jarPath, dir, image} {
			got, stderr, code := runVEX(t, db, target, Options{FailOn: band(severity.High), VEXFiles: []string{doc}})
			want := 1
			if tc.waived {
				want = 0
			}
			if code != want || (len(got.Suppressed) == 1) != tc.waived || (len(got.Findings) == 0) != tc.waived {
				t.Errorf("%s on %s: exit %d, %d active, %d suppressed; want waived %v\nstderr: %s",
					tc.name, target, code, len(got.Findings), len(got.Suppressed), tc.waived, stderr)
			}
			if n := strings.Count(stderr, "warning: vex "); (tc.warns == "") != (n == 0) || !strings.Contains(stderr, tc.warns) {
				t.Errorf("%s on %s: want the reason %q\nstderr: %s", tc.name, target, tc.warns, stderr)
			}
		}
	}
}

// platformsLayout is an OCI layout of one index listing an image per platform.
func platformsLayout(t *testing.T, platforms ...v1.Platform) (dir, index string, idx v1.ImageIndex, images map[string]v1.Image) {
	t.Helper()
	images = map[string]v1.Image{}
	var adds []mutate.IndexAddendum
	for _, p := range platforms {
		key := p.OS + "/" + p.Architecture + "/" + p.Variant
		base := vexRegistryImage(t, map[string]string{
			osReleasePath: osReleaseAlpine319, apkDBPath: "P:libssl3\nV:3.1.4-r5\nA:noarch\no:openssl\n\n",
			"usr/share/qa-variant.txt": key + "\n",
		})
		cf, err := base.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		cf = cf.DeepCopy()
		cf.OS, cf.Architecture, cf.Variant = p.OS, p.Architecture, p.Variant
		img, err := mutate.ConfigFile(base, cf)
		if err != nil {
			t.Fatal(err)
		}
		plat := p
		adds = append(adds, mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &plat}})
		images[key] = img
	}
	idx = mutate.AppendManifests(empty.Index, adds...)
	dir = filepath.Join(t.TempDir(), "layout")
	lp, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := lp.AppendIndex(idx); err != nil {
		t.Fatal(err)
	}
	return dir, digestOf(t, idx), idx, images
}

// Additional 1. An image's hashes are of its manifest (or of the index it was
// listed in), and every one a product states must be of the same bytes. Only
// the sha-256 was read: a product stating two different sha-512 values, or one
// that is not the manifest's, waived the Critical.
func TestRun_VEXEveryHashOfAnImageProductIsOfOneManifest(t *testing.T) {
	db := alpineVEXDB(t)
	v7, v6 := v1.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}, v1.Platform{OS: "linux", Architecture: "arm", Variant: "v6"}
	dir, index, idx, images := platformsLayout(t, v6, v7)
	raw, err := images["linux/arm/v7"].RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	rawIndex, err := idx.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	m5, s1, s256, s512 := hexSums(raw)
	_, _, i256, i512 := hexSums(rawIndex)
	if "sha256:"+i256 != index {
		t.Fatal("the index's own bytes are not what its digest names")
	}
	isolateCredentials(t)
	pushed := pushIndex(t, openRegistry(t).host, "qa/hashes:1", idx)
	wrong := strings.Repeat("f", 128)
	for _, tc := range []struct {
		name, hashes string
		waived       bool
		warns        string
	}{
		{"control", `"sha256":"` + s256 + `"`, true, ""},
		{"correct", `"sha256":"` + s256 + `","sha512":"` + s512 + `"`, true, ""},
		{"wrong", `"sha256":"` + s256 + `","sha512":"` + wrong + `"`, false, "its sha512 is not"},
		{"only", `"sha512":"` + wrong + `"`, false, "states no sha256 hash"},
		{"conflict", `"sha256":"` + s256 + `","sha512":"` + s512 + `","SHA-512":"` + wrong + `"`, false, "two different values for its sha512 hash"},
		{"conflict256", `"sha256":"` + s256 + `","SHA-256":"` + strings.Repeat("b", 64) + `","sha512":"` + s512 + `"`, false, "two different values for its sha256 hash"},

		{"every algorithm", `"md5":"` + m5 + `","sha1":"` + s1 + `","sha256":"` + s256 + `","sha512":"` + s512 + `"`, true, ""},
		{"another sha-1", `"sha256":"` + s256 + `","sha1":"` + strings.Repeat("f", 40) + `"`, false, "its sha1 is not"},
		{"the index's two", `"sha256":"` + i256 + `","sha512":"` + i512 + `"`, true, ""},
		// Both digests are the scanned image's, and no one file has the two.
		{"the manifest's sha-256 and the index's sha-512", `"sha256":"` + s256 + `","sha512":"` + i512 + `"`, false, "its sha512 is not"},
		{"one no scan computes", `"sha256":"` + s256 + `","blake2b-256":"` + strings.Repeat("f", 64) + `"`, false, "blake2b256 hash, which a scan does not compute"},
		{"an empty one beside it", `"sha256":"` + s256 + `","sha512":""`, false, "states no value for its sha512 hash"},
		{"no algorithm beside it", `"sha256":"` + s256 + `","":"x"`, false, "states a hash with no algorithm"},
		{"an empty sha-256", `"sha256":""`, false, "states no value for its sha256 hash"},
	} {
		// The bare product beside the image is the shape that widens: with the
		// image lost, it is about the package everywhere.
		doc := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9002"},"products":[{"@id":"pkg:oci/alpine@`+index+`","hashes":{`+tc.hashes+
			`},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]},{"@id":"pkg:apk/alpine/libssl3"}],"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
		for _, target := range []string{"oci-dir:" + dir, pushed} {
			got, stderr, _ := runVEX(t, db, target, Options{Platform: "linux/arm/v7", VEXFiles: []string{doc}})
			if (len(got.Suppressed) == 1) != tc.waived || (len(got.Findings) == 1) == tc.waived {
				t.Errorf("%s on %s: %d active, %d suppressed, want waived %v\nstderr: %s", tc.name, target, len(got.Findings), len(got.Suppressed), tc.waived, stderr)
			}
			if n := strings.Count(stderr, "warning: vex "); (tc.warns == "") != (n == 0) || !strings.Contains(stderr, tc.warns) {
				t.Errorf("%s on %s: want the reason %q\nstderr: %s", tc.name, target, tc.warns, stderr)
			}
		}
	}
}

// Item 18 and additional 2. One index, an arm64 image for v8 and one for v9.
// A variant that is written is a restriction whatever its value: v8 is the one
// an arm64 image has when it writes none, and "v8" used to be erased with it.
func TestRun_VEXAStatedVariantIsHeldAndContradictionsWaiveNothing(t *testing.T) {
	db := alpineVEXDB(t)
	dir, index, _, _ := platformsLayout(t,
		v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v9"},
		v1.Platform{OS: "linux", Architecture: "amd64"}, v1.Platform{OS: "linux", Architecture: "amd64", Variant: "v3"})
	const arm8, arm9, amd1, amd3 = "linux/arm64", "linux/arm64/v9", "linux/amd64", "linux/amd64/v3"
	image := func(quals string) string {
		return `{"@id":"pkg:oci/qa@` + index + `?` + quals + `","subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}`
	}
	two := func(id, purl string) string {
		return `{"@id":"pkg:oci/qa@` + index + `?` + id + `","identifiers":{"purl":"pkg:oci/qa@` + index + `?` + purl +
			`"},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}`
	}
	esc := func(p string) string { return "platform=" + strings.ReplaceAll(p, "/", "%2F") }
	for _, tc := range []struct {
		name, product string
		on            []string // where it waives
		warns         string
	}{
		{"arch alone is every variant", image("arch=arm64"), []string{arm8, arm9}, ""},
		{"platform without a variant is every variant", image(esc("linux/arm64")), []string{arm8, arm9}, ""},
		{"v8", image(esc("linux/arm64/v8")), []string{arm8}, ""},
		{"8", image(esc("linux/arm64/8")), []string{arm8}, ""},
		{"v8.0", image(esc("linux/arm64/v8.0")), []string{arm8}, ""},
		{"aarch64/v8", image(esc("linux/aarch64/v8")), []string{arm8}, ""},
		{"v8 in its own field", image("arch=arm64&variant=v8"), []string{arm8}, ""},
		{"v8 with no architecture", image("variant=v8"), []string{arm8}, ""},
		{"v9", image(esc("linux/arm64/v9")), []string{arm9}, ""},
		{"9 and v9 are one variant", image(esc("linux/arm64/9") + "&variant=v9"), []string{arm9}, ""},
		{"v8 and 8.0 are one variant", image(esc("linux/arm64/v8") + "&variant=8.0"), []string{arm8}, ""},
		{"amd64/v1", image(esc("linux/amd64/v1")), []string{amd1}, ""},
		{"amd64 and 1", image("arch=x86_64&variant=1"), []string{amd1}, ""},
		{"amd64/v3", image(esc("linux/amd64/3")), []string{amd3}, ""},

		{"v8 and v9", image(esc("linux/arm64/v8") + "&variant=v9"), nil, "contradict"},
		{"v9 and v8", image(esc("linux/arm64/v9") + "&variant=v8"), nil, "contradict"},
		{"v1 and v3", image(esc("linux/amd64/v1") + "&variant=v3"), nil, "contradict"},
		{"v8 in one identifier and v9 in the other", two(esc("linux/arm64/v8"), "arch=arm64&variant=v9"), nil, "contradict"},
		{"v8 in one identifier, the architecture in the other", two("variant=v8", "arch=arm64"), []string{arm8}, ""},
		{"two architectures", image(esc("linux/arm64") + "&arch=amd64"), nil, "contradict"},
		{"a fourth piece", image(esc("linux/arm64/v9/bad")), nil, "is not os/arch[/variant]"},
		{"a fourth piece that repeats", image(esc("linux/arm64/v8/v8")), nil, "is not os/arch[/variant]"},
		{"an empty variant", image(esc("linux/arm64/")), nil, "is not os/arch[/variant]"},
		{"an empty architecture", image(esc("linux//v9")), nil, "is not os/arch[/variant]"},
	} {
		doc := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9002"},"products":[`+tc.product+
			`],"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
		for _, plat := range []string{arm8, arm9, amd1, amd3} {
			want := false
			for _, p := range tc.on {
				want = want || p == plat
			}
			got, stderr, _ := runVEX(t, db, "oci-dir:"+dir, Options{Platform: plat, VEXFiles: []string{doc}})
			if got.Image == nil || got.Image.Platform != plat {
				t.Fatalf("%s: scanned %+v, want %s\nstderr: %s", tc.name, got.Image, plat, stderr)
			}
			if (len(got.Suppressed) == 1) != want || (len(got.Findings) == 1) == want {
				t.Errorf("%s on %s: waived %v, want %v\nstderr: %s", tc.name, plat, len(got.Suppressed) == 1, want, stderr)
			}
			if n := strings.Count(stderr, "warning: vex "); (tc.warns == "") != (n == 0) || !strings.Contains(stderr, tc.warns) {
				t.Errorf("%s on %s: want the reason %q\nstderr: %s", tc.name, plat, tc.warns, stderr)
			}
		}
	}
}

// Item 20. "name" is every version; "name@" is a version its author meant to
// write and did not.
func TestRun_VEXAnEmptyVersionIsNotEveryVersion(t *testing.T) {
	db := alpineVEXDB(t)
	target := alpineArchive(t, apkThreePackages)
	doc, _ := scanVEXJSON(t, db, target)
	digest := doc.Image.ManifestDigest
	want := pair{"libssl3", "CVE-2031-9002"}
	for _, tc := range []struct {
		name, products string
		waived         bool
	}{
		{"no version", `{"@id":"pkg:apk/alpine/libssl3"}`, true},
		{"no version, a subpath", `{"@id":"pkg:apk/alpine/libssl3#lib"}`, true},
		{"the version", `{"@id":"pkg:apk/alpine/libssl3@3.1.4-r5"}`, true},
		{"empty", `{"@id":"pkg:apk/alpine/libssl3@"}`, false},
		{"empty before qualifiers", `{"@id":"pkg:apk/alpine/libssl3@?"}`, false},
		{"empty before a subpath", `{"@id":"pkg:apk/alpine/libssl3@#lib"}`, false},
		{"empty in identifiers.purl", `{"@id":"libssl3","identifiers":{"purl":"pkg:apk/alpine/libssl3@"}}`, false},
		{"empty in a subcomponent", `{"@id":"pkg:oci/app@` + digest + `","subcomponents":[{"@id":"pkg:apk/alpine/libssl3@"}]}`, false},
		// An image whose digest was left out scopes its statement to none.
		{"empty on an image", `{"@id":"pkg:oci/app@?repository_url=ghcr.io/org/app"},{"@id":"pkg:apk/alpine/libssl3"}`, false},
	} {
		got, stderr := scanVEXJSON(t, db, target, writeVEX(t, stmt("CVE-2031-9002", tc.products)))
		if suppressedPairs(got)[want] != tc.waived || pairsOf(got.Findings)[want] == tc.waived {
			t.Errorf("%s: want waived %v\nstderr: %s", tc.name, tc.waived, stderr)
		}
		if said := strings.Contains(stderr, `its name ends with "@" and it states no version`); said == tc.waived {
			t.Errorf("%s: says why %v\nstderr: %s", tc.name, said, stderr)
		}
	}
	// On a registry, where an image named without a tag is every tag.
	isolateCredentials(t)
	ar := openRegistry(t)
	ref := pushImage(t, ar.host, "qa/empty:1", vexRegistryImage(t, map[string]string{osReleasePath: osReleaseAlpine319, apkDBPath: apkThreePackages}))
	for id, waived := range map[string]bool{
		"pkg:oci/empty?repository_url=" + ar.host + "/qa/empty":  true,
		"pkg:oci/empty@?repository_url=" + ar.host + "/qa/empty": false,
		ar.host + "/qa/empty":  true,
		ar.host + "/qa/empty:": false,
		ar.host + "/qa/empty@": false,
	} {
		got, stderr := scanVEXJSON(t, db, ref, writeVEX(t, stmt("CVE-2031-9002", product(id), product("pkg:apk/alpine/libssl3"))))
		if suppressedPairs(got)[want] != waived || strings.Contains(stderr, "warning: vex product") == waived {
			t.Errorf("%s: want waived %v, and a reason where not\nstderr: %s", id, waived, stderr)
		}
	}
}

// B4. Beside a package, an identifier that pins an image is the image the
// package is in, however the pin is spelled; one that cannot be read is in no
// image, and said so; a page's address is still a page's address.
func TestRun_VEXAPinnedImageIsHeldHoweverItIsSpelled(t *testing.T) {
	isolateCredentials(t)
	ar := openRegistry(t)
	db := alpineVEXDB(t)
	repo, _, digestB := twoBuilds(t, ar, "qa/pinned")
	hexB := strings.TrimPrefix(digestB, "sha256:")
	want := pair{"libssl3", "CVE-2031-9002"}
	const onB, all, none = "b", "ab", ""
	for _, tc := range []struct {
		name, id, on string
		unreadable   bool
	}{
		{"a URL", "https://" + repo + "@" + digestB, onB, false},
		{"a URL whose at sign is escaped", "https://" + repo + "%40sha256%3A" + hexB, onB, false},
		{"a URL with a query and a fragment", "https://" + repo + "@" + digestB + "?tab=x#layer", onB, false},
		{"a URL of a repository no reference may name", "https://Registry.Example/Org/App@" + digestB, onB, false},
		{"docker-image", "docker-image://" + repo + "@" + digestB, onB, false},
		{"docker-image in capitals", "Docker-Image://" + repo + "@" + digestB, onB, false},
		{"docker-image with a tag", "docker-image://" + repo + ":b", onB, false},
		{"Kubernetes' imageID", "docker-pullable://" + repo + "@" + digestB, onB, false},
		{"the algorithm in capitals", repo + "@SHA256:" + hexB, onB, false},
		{"all of the digest in capitals", repo + "@" + strings.ToUpper(digestB), onB, false},
		{"a purl's digest in capitals", "pkg:oci/pinned@SHA256:" + strings.ToUpper(hexB), onB, false},

		{"the dashed algorithm", repo + "@sha-256:" + hexB, onB, false},
		{"the dashed algorithm in a URL", "https://" + repo + "@SHA-256:" + hexB, onB, false},
		{"the dashed algorithm in a purl", "pkg:oci/pinned@sha-256:" + hexB, onB, false},
		{"a reference escaped as a purl is", repo + "%40sha256%3A" + hexB, onB, false},
		{"a leading space", " " + repo + "@" + digestB, onB, false},
		{"a trailing newline", repo + "@" + digestB + `\n`, onB, false},
		{"a leading space before a URL", " https://" + repo + "@" + digestB, onB, false},
		{"a leading space before a transport", " docker-image://" + repo + "@" + digestB, onB, false},
		{"a leading space before a transport and a tag", " docker-image://" + repo + ":b", onB, false},
		{"a leading space before a purl with a tag", " pkg:oci/pinned?tag=b&repository_url=" + repo, onB, false},
		{"a leading space before a purl", " pkg:oci/pinned@" + digestB, onB, false},

		{"a URL cut short", "https://" + repo + "@sha256:abc", none, true},
		{"a URL past its digest", "https://" + repo + "@" + digestB + "/sbom.json", none, true},
		{"a purl's digest cut short", "pkg:oci/pinned@sha256:abc", none, true},
		{"a digest that is no hex", repo + "@SHA256:" + strings.Repeat("z", 64), none, true},
		{"docker-image cut short", "docker-image://" + repo + "@sha256:abc", none, true},
		{"docker-image naming nothing", "docker-image://", none, true},
		{"a sha-512 pin", repo + "@sha512:" + strings.Repeat("ab", 64), none, true},
		{"a URL with a sha-512 pin", "https://" + repo + "@SHA-512:" + strings.Repeat("ab", 64), none, true},
		{"two pins in a URL", "https://" + repo + "@sha256:" + strings.Repeat("ab", 32) + "@" + digestB, none, true},
		{"two pins in a reference", repo + "@sha256:" + strings.Repeat("ab", 32) + "@" + digestB, none, true},
		{"two pins in a purl", "pkg:oci/pinned@sha256:" + strings.Repeat("ab", 32) + "@" + digestB, none, true},
		{"white space inside the pin", repo + "@sha256: " + hexB, none, true},
		{"a purl whose digest is empty", "pkg:oci/pinned@?repository_url=" + repo, none, true},

		{"a page", "https://example.com/products/libssl3", all, false},
		{"a page with an at sign", "https://example.com/@org/libssl3", all, false},
		{"a page of a tag", "https://" + repo + ":a", all, false},
		{"a page of a commit", "https://example.com/app@sha1:" + strings.Repeat("ab", 20), all, false},
		{"a label", "myproduct:release", all, false},
	} {
		pkg := `"identifiers":{"purl":"pkg:apk/alpine/libssl3"}`
		for shape, products := range map[string]string{
			"beside the package": `{"@id":"` + tc.id + `",` + pkg + `}`,
			// The same statement with the package's purl spoiled: the image
			// still scopes the bare product beside it.
			"beside a purl that does not parse": `{"@id":"` + tc.id + `","identifiers":{"purl":"pkg:apk"}},{"@id":"pkg:apk/alpine/libssl3"}`,
			"on a subcomponent":                 `{"@id":"pkg:oci/pinned?repository_url=` + repo + `","subcomponents":[{"@id":"` + tc.id + `",` + pkg + `}]}`,
		} {
			doc := writeVEX(t, stmt("CVE-2031-9002", products))
			for _, tag := range []string{"a", "b"} {
				got, stderr, _ := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{doc}})
				waived := strings.Contains(tc.on, tag)
				if suppressedPairs(got)[want] != waived || pairsOf(got.Findings)[want] == waived {
					t.Errorf("%s %s on :%s: want waived %v\nstderr: %s", tc.name, shape, tag, waived, stderr)
				}
				if said := strings.Contains(stderr, "its statement applies to no target"); said != tc.unreadable {
					t.Errorf("%s %s on :%s: says it could not be read %v, want %v\nstderr: %s", tc.name, shape, tag, said, tc.unreadable, stderr)
				}
			}
		}
	}
	// identifiers.purl is a purl and nothing else, so one with white space
	// before it cannot be read, and the image it names still scopes the rest.
	for _, tag := range []string{"a", "b"} {
		got, stderr, _ := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{writeVEX(t, stmt("CVE-2031-9002",
			`{"@id":"x","identifiers":{"purl":" pkg:oci/pinned@`+digestB+`"}}`, product("pkg:apk/alpine/libssl3")))}})
		if suppressedPairs(got)[want] || !strings.Contains(stderr, "its statement applies to no target") {
			t.Errorf("a purl with white space before it, on :%s: waived, or not said why\nstderr: %s", tag, stderr)
		}
	}
	// Alone, a pinned URL is an image product: it scopes the bare one beside
	// it, and lends its subcomponents to its image.
	for _, products := range []string{
		product("https://"+repo+"@"+digestB) + "," + product("pkg:apk/alpine/libssl3"),
		product("https://"+repo+"@"+digestB, "pkg:apk/alpine/libssl3"),
		// White space around an identifier takes nothing from what it pins.
		product(" "+repo+"@"+digestB) + "," + product("pkg:apk/alpine/libssl3"),
		product(" pkg:oci/pinned@"+digestB) + "," + product("pkg:apk/alpine/libssl3"),
		`{"@id":" ` + repo + `@` + digestB + `","identifiers":{"purl":"pkg:oci/pinned?repository_url=` + repo +
			`"},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}`,
		// Beside an image purl naming the whole repository it is one more
		// digest the image must hold.
		`{"@id":"https://` + repo + `@` + digestB + `","identifiers":{"purl":"pkg:oci/pinned?repository_url=` + repo +
			`"},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}`,
	} {
		for tag, waived := range map[string]bool{"a": false, "b": true} {
			got, stderr, _ := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{writeVEX(t, stmt("CVE-2031-9002", products))}})
			if suppressedPairs(got)[want] != waived {
				t.Errorf("%s on :%s: want waived %v\nstderr: %s", products, tag, waived, stderr)
			}
		}
	}
}
