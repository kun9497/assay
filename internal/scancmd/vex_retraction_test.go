package scancmd

import (
	"archive/zip"
	"bytes"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"

	"github.com/kun9497/assay/internal/severity"
)

// waivedThen is an older not_affected about waived, a product, and a newer
// statement of status about later.
func waivedThen(cve, waived, status, later string) []string {
	return []string{
		`{"vulnerability":{"name":"` + cve + `"},"products":[` + waived + `],"status":"not_affected",` +
			`"justification":"vulnerable_code_not_present","timestamp":"2026-12-02T00:00:00Z"}`,
		`{"vulnerability":{"name":"` + cve + `"},"products":[` + later + `],"status":"` + status + `",` +
			`"timestamp":"2026-12-10T00:00:00Z"}`,
	}
}

func onePomJar(t *testing.T, group, artifact, ver string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("META-INF/maven/" + group + "/" + artifact + "/pom.properties")
	w.Write([]byte("groupId=" + group + "\nartifactId=" + artifact + "\nversion=" + ver + "\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// moreSums is the four hashes hexSums leaves out.
func moreSums(b []byte) (s384, s3x256, s3x384, s3x512 string) {
	a, c, d, e := sha512.Sum384(b), sha3.Sum256(b), sha3.Sum384(b), sha3.Sum512(b)
	return hex.EncodeToString(a[:]), hex.EncodeToString(c[:]), hex.EncodeToString(d[:]), hex.EncodeToString(e[:])
}

// A restriction that cannot be read is never read in a waiver's favour. In a
// waiver that means the product matches nothing; in a statement that
// withdraws one it means what can be read decides, or the damage that refused
// a waiver would bring the older one back: exit 1 became exit 0.
func TestRun_VEXADamagedRetractionStillWithdrawsTheOlderWaiver(t *testing.T) {
	const group, artifact, ver = "com.example.retracted", "hash-retracted", "1.0.0"
	jar := onePomJar(t, group, artifact, ver)
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "app.jar")
	if err := os.WriteFile(jarPath, []byte(jar), 0o600); err != nil {
		t.Fatal(err)
	}
	tar := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tar, map[string]string{osReleasePath: osReleaseAlpine319, "app/app.jar": jar})
	_, _, s256, s512 := hexSums([]byte(jar))
	db := buildMavenDB(t, group+":"+artifact)
	name := "pkg:maven/" + group + "/" + artifact
	hashed := func(hashes string) string { return `{"@id":"` + name + "@" + ver + `","hashes":{` + hashes + `}}` }
	f := func(n int) string { return strings.Repeat("f", n) }
	for _, tc := range []struct {
		name, later string
		withdrawn   bool
	}{
		{"control", `{"@id":"` + name + "@" + ver + `"}`, true},
		{"this build", hashed(`"sha256":"` + s256 + `"`), true},
		{"an empty value", hashed(`"sha-256":""`), true},
		{"a null value", hashed(`"sha-256":null`), true},
		{"an empty key", hashed(`"":""`), true},
		{"two values", hashed(`"sha256":"` + s256 + `","SHA-256":"` + f(64) + `"`), true},
		{"a value that is no sha-256", hashed(`"sha256":"xx"`), true},
		{"this build beside an algorithm no scan computes", hashed(`"sha256":"` + s256 + `","blake3":"` + f(64) + `"`), true},
		{"this build beside another md5", hashed(`"sha256":"` + s256 + `","md5":"` + f(32) + `"`), true},
		{"this build's sha-512 alone", hashed(`"sha512":"` + s512 + `"`), true},
		{"an empty version", `{"@id":"` + name + `@"}`, true},
		{"an empty version in identifiers.purl", `{"@id":"x","identifiers":{"purl":"` + name + `@"}}`, true},

		// What can be read is still another build, or another package.
		{"another build", hashed(`"sha256":"` + f(64) + `"`), false},
		{"another build beside an empty sha-512", hashed(`"sha256":"` + f(64) + `","sha512":""`), false},
		{"another build beside an algorithm no scan computes", hashed(`"sha256":"` + f(64) + `","blake3":"` + f(64) + `"`), false},
		{"an empty sha-256 beside another build's sha-512", hashed(`"sha256":"","sha512":"` + f(128) + `"`), false},
		{"another version, damaged", `{"@id":"` + name + `@2.0.0","hashes":{"sha256":""}}`, false},
		{"another package, damaged", `{"@id":"pkg:maven/com.example/other@"}`, false},
	} {
		for _, status := range []string{"affected", "under_investigation"} {
			doc := writeVEX(t, waivedThen("GHSA-jar-routing", `{"@id":"`+name+"@"+ver+`"}`, status, tc.later)...)
			for _, target := range []string{jarPath, dir, "docker-archive:" + tar} {
				got, stderr, code := runVEX(t, db, target, Options{FailOn: band(severity.High), VEXFiles: []string{doc}})
				want := 0
				if tc.withdrawn {
					want = 1
				}
				if code != want || (len(got.Findings) == 1) != tc.withdrawn || (len(got.Suppressed) == 0) != tc.withdrawn {
					t.Errorf("%s, %s, on %s: exit %d, %d active, %d suppressed; want withdrawn %v\nstderr: %s",
						tc.name, status, target, code, len(got.Findings), len(got.Suppressed), tc.withdrawn, stderr)
				}
				if strings.Contains(stderr, "matches nothing") {
					t.Errorf("%s: a statement that is applied is said to match nothing\nstderr: %s", tc.name, stderr)
				}
			}
		}
	}

	// An SBOM's packages have no bytes to compare. A SHA-256 that can be read
	// is about one build, which this is not known to be, whatever is damaged
	// beside it; one that cannot be read excludes nothing.
	alpine := alpineVEXDB(t)
	sbom := writeAlpineSBOM(t, "pkg:apk/alpine/libssl3@3.1.4-r5?distro=alpine-3.19.1&upstream=openssl")
	for hashes, withdrawn := range map[string]bool{
		`"sha256":"` + s256 + `"`:                          false,
		`"sha256":"` + s256 + `","blake3":"` + f(64) + `"`: false,
		`"sha256":""`: true,
	} {
		doc := writeVEX(t, waivedThen("CVE-2031-9002", `{"@id":"pkg:apk/alpine/libssl3"}`, "affected", `{"@id":"pkg:apk/alpine/libssl3","hashes":{`+hashes+`}}`)...)
		got, stderr, _ := runVEX(t, alpine, sbom, Options{VEXFiles: []string{doc}})
		if (len(got.Findings) == 1) != withdrawn || (len(got.Suppressed) == 1) == withdrawn {
			t.Errorf("{%s} on an SBOM: %d active, %d suppressed; want withdrawn %v\nstderr: %s", hashes, len(got.Findings), len(got.Suppressed), withdrawn, stderr)
		}
	}
}

// The same of the image a retraction names.
func TestRun_VEXADamagedImageScopeStillWithdrawsTheOlderWaiver(t *testing.T) {
	db := alpineVEXDB(t)
	dir, index, _, images := platformsLayout(t,
		v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}, v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v9"},
		v1.Platform{OS: "linux", Architecture: "amd64"})
	const arm8, arm9, amd = "linux/arm64", "linux/arm64/v9", "linux/amd64"
	raw, err := images["linux/arm64/v9"].RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	_, _, m256, _ := hexSums(raw)
	const sub = `"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]`
	const pkg = `"identifiers":{"purl":"pkg:apk/alpine/libssl3"}`
	other := "sha256:" + strings.Repeat("ab", 32)
	on := func(ref, more string) string { return `{"@id":"` + ref + `",` + more + sub + `}` }
	esc := func(p string) string { return "?platform=" + strings.ReplaceAll(p, "/", "%2F") }
	every, none := []string{arm8, arm9, amd}, []string(nil)
	for _, tc := range []struct {
		name, later string
		withdrawn   []string
	}{
		{"control", on("pkg:oci/qa@"+index, ""), every},
		{"control, v9", on("pkg:oci/qa@"+index+esc("linux/arm64/v9"), ""), []string{arm9}},
		{"this manifest beside another sha-512", on("pkg:oci/qa@sha256:"+m256, `"hashes":{"sha256":"`+m256+`","sha512":"`+strings.Repeat("f", 128)+`"},`), []string{arm9}},
		{"a fourth piece", on("pkg:oci/qa@"+index+esc("linux/arm64/v9/bad"), ""), []string{arm9}},
		{"v8 and v9", on("pkg:oci/qa@"+index+esc("linux/arm64/v8")+"&variant=v9", ""), []string{arm8, arm9}},
		{"two architectures", on("pkg:oci/qa@"+index+esc("linux/arm64")+"&arch=amd64", ""), every},
		{"an empty hash", on("pkg:oci/qa@"+index, `"hashes":{"sha256":""},`), every},
		{"an empty hash and nothing else", on("pkg:oci/qa", `"hashes":{"sha256":""},`), every},
		{"a digest cut short", on("pkg:oci/qa@sha256:abc", ""), every},
		{"a reference cut short", on("ghcr.io/org/qa@sha256:abc", ""), every},
		{"a purl that does not parse", on("pkg:oci/qa@"+index+"?arch=a&arch=b", ""), every},
		{"a damaged reference beside the package", `{"@id":"ghcr.io/org/qa@sha256:abc",` + pkg + `}`, every},
		{"a damaged reference on a subcomponent", `{"@id":"pkg:oci/qa@` + index + `","subcomponents":[{"@id":"ghcr.io/org/qa@sha256:abc",` + pkg + `}]}`, every},

		{"another image", on("pkg:oci/qa@"+other, ""), none},
		{"another image, a fourth piece", on("pkg:oci/qa@"+other+esc("linux/arm64/v9/bad"), ""), none},
		{"another image, an empty hash", on("pkg:oci/qa@"+other, `"hashes":{"sha256":""},`), none},
		{"another image by its hash, the digest cut short", on("pkg:oci/qa@sha256:abc", `"hashes":{"sha256":"`+strings.Repeat("ab", 32)+`"},`), none},
		{"another image beside a purl that does not parse", `{"@id":"ghcr.io/org/qa@` + other + `","identifiers":{"purl":"pkg:oci/qa?arch=a&arch=b"},` + sub + `}`, none},
		{"another repository, a fourth piece", on("pkg:oci/qa"+esc("linux/arm64/v9/bad")+"&repository_url=ghcr.io/org/qa&tag=1", ""), none},
		// Read whole, and it names nothing this scan can be held to.
		{"an image in a file", on("docker-archive:/srv/qa.tar", ""), none},
	} {
		doc := writeVEX(t, waivedThen("CVE-2031-9002", `{"@id":"pkg:apk/alpine/libssl3"}`, "affected", tc.later)...)
		for _, plat := range every {
			want := false
			for _, p := range tc.withdrawn {
				want = want || p == plat
			}
			got, stderr, _ := runVEX(t, db, "oci-dir:"+dir, Options{Platform: plat, VEXFiles: []string{doc}})
			if (len(got.Findings) == 1) != want || (len(got.Suppressed) == 1) == want {
				t.Errorf("%s on %s: %d active, %d suppressed; want withdrawn %v\nstderr: %s", tc.name, plat, len(got.Findings), len(got.Suppressed), want, stderr)
			}
			if strings.Contains(stderr, "applies to no target") || strings.Contains(stderr, "matches no target") {
				t.Errorf("%s: a statement read as far as it can be is said to apply to no target\nstderr: %s", tc.name, stderr)
			}
		}
	}
	// A tag two identifiers disagree on, and the platform of a tagged image.
	isolateCredentials(t)
	ar := openRegistry(t)
	repo, _, _ := twoBuilds(t, ar, "qa/retract")
	// The tagged image is built for the machine the test runs on, so the
	// damaged platform names that machine's: written as linux/amd64 alone,
	// the readable half of it named another image on an arm64 runner and
	// the row failed there (macOS CI, 2026-12-29). The variant is the one
	// the image carries by default.
	damaged, ok := map[string]string{"amd64": "linux/amd64/v1/bad", "arm64": "linux/arm64/v8/bad"}[runtime.GOARCH]
	if !ok {
		t.Skipf("no default variant known for %s", runtime.GOARCH)
	}
	for later, withdrawn := range map[string]string{
		`{"@id":"` + repo + `:a","identifiers":{"purl":"pkg:oci/retract?repository_url=` + repo + `&tag=b"},` + sub + `}`: "ab",
		on("pkg:oci/retract"+esc(damaged)+"&repository_url="+repo+"&tag=b", ""):                                           "b",
		on("pkg:oci/retract@?repository_url="+repo, ""):                                                                   "ab",
		on("pkg:oci/other@?repository_url="+repo+"-other", ""):                                                            "",
	} {
		doc := writeVEX(t, waivedThen("CVE-2031-9002", `{"@id":"pkg:apk/alpine/libssl3"}`, "affected", later)...)
		for _, tag := range []string{"a", "b"} {
			got, stderr, _ := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{doc}})
			lib := pair{"libssl3", "CVE-2031-9002"}
			if want := strings.Contains(withdrawn, tag); pairsOf(got.Findings)[lib] != want || suppressedPairs(got)[lib] == want {
				t.Errorf("%s on :%s: want withdrawn %v\nstderr: %s", later, tag, want, stderr)
			}
		}
	}
}

// A build named by every hash a CycloneDX tool writes is the build, whichever
// of them the statement repeats.
func TestRun_VEXEveryHashAnSBOMToolWritesIsChecked(t *testing.T) {
	const group, artifact, ver = "com.example.eight", "eight-hashes", "1.0.0"
	jar := onePomJar(t, group, artifact, ver)
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "app.jar")
	if err := os.WriteFile(jarPath, []byte(jar), 0o600); err != nil {
		t.Fatal(err)
	}
	tar := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tar, map[string]string{osReleasePath: osReleaseAlpine319, "app/app.jar": jar})
	m5, s1, s256, s512 := hexSums([]byte(jar))
	s384, s3x256, s3x384, s3x512 := moreSums([]byte(jar))
	right := map[string]string{"MD5": m5, "SHA-1": s1, "SHA-512": s512, "SHA-384": s384, "SHA3-256": s3x256, "SHA3-384": s3x384, "SHA3-512": s3x512}
	all := `"SHA-256":"` + s256 + `"`
	hashes := map[string]bool{}
	for algo, v := range right {
		all += `,"` + algo + `":"` + v + `"`
		hashes[`"SHA-256":"`+s256+`","`+algo+`":"`+v+`"`] = true
		hashes[`"SHA-256":"`+s256+`","`+algo+`":"`+strings.Repeat("f", len(v))+`"`] = false
	}
	hashes[all] = true
	db := buildMavenDB(t, group+":"+artifact)
	for h, waived := range hashes {
		doc := writeVEX(t, stmt("GHSA-jar-routing", `{"@id":"pkg:maven/`+group+`/`+artifact+`@`+ver+`","hashes":{`+h+`}}`))
		for _, target := range []string{jarPath, dir, "docker-archive:" + tar} {
			got, stderr, _ := runVEX(t, db, target, Options{VEXFiles: []string{doc}})
			if (len(got.Suppressed) == 1) != waived || (len(got.Findings) == 0) != waived {
				t.Errorf("{%s} on %s: want waived %v\nstderr: %s", h, target, waived, stderr)
			}
		}
	}

	// An image's, and those of an index above the one that lists it.
	idb := alpineVEXDB(t)
	outer, digests := nestedVEXIndex(t, false)
	ldir := filepath.Join(t.TempDir(), "layout")
	lp, err := layout.Write(ldir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := lp.AppendIndex(outer); err != nil {
		t.Fatal(err)
	}
	inner, err := outer.ImageIndex(hashOf(t, digests["inner"]))
	if err != nil {
		t.Fatal(err)
	}
	for named, r := range map[string]interface{ RawManifest() ([]byte, error) }{"outer": outer, "inner": inner} {
		b, err := r.RawManifest()
		if err != nil {
			t.Fatal(err)
		}
		_, _, i256, i512 := hexSums(b)
		if "sha256:"+i256 != digests[named] {
			t.Fatalf("the %s index's bytes are not what its digest names", named)
		}
		i384, i3x256, _, _ := moreSums(b)
		for h, waived := range map[string]bool{
			`"sha512":"` + i512 + `","sha384":"` + i384 + `","sha3-256":"` + i3x256 + `"`: true,
			`"sha512":"` + strings.Repeat("f", 128) + `"`:                                 false,
		} {
			doc := writeVEX(t, stmt("CVE-2031-9002", `{"@id":"pkg:oci/alpine@`+digests[named]+`","hashes":{"sha256":"`+i256+`",`+h+
				`},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}`))
			got, stderr, _ := runVEX(t, idb, "oci-dir:"+ldir, Options{VEXFiles: []string{doc}})
			if suppressedPairs(got)[pair{"libssl3", "CVE-2031-9002"}] != waived {
				t.Errorf("the %s index with %s: want waived %v\nstderr: %s", named, h, waived, stderr)
			}
		}
	}
}

func hashOf(t *testing.T, digest string) v1.Hash {
	t.Helper()
	h, err := v1.NewHash(digest)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// A document is read once, before the inventory, and a bad one still ends the
// scan at exit 2 with its own error.
func TestRun_VEXABadDocumentStillEndsTheScan(t *testing.T) {
	db := alpineVEXDB(t)
	bad := writeFile(t, "bad.json", "{")
	_, stderr, code := runVEX(t, db, alpineArchive(t, apkThreePackages), Options{VEXFiles: []string{bad}})
	if code != 2 || strings.Count(stderr, "error: ") != 1 || !strings.Contains(stderr, "bad.json") {
		t.Errorf("exit %d, want 2 and one error naming the document\nstderr: %s", code, stderr)
	}
}
