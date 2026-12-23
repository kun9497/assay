package scancmd

import (
	"strings"
	"testing"
)

// One product naming its image twice with no digest on either side: a tag
// either identifier states narrows the product to that tag. Only the purl's
// was read, so an @id of app:1.0 beside a repository-only identifiers.purl
// waived the finding on app:2.0 as well (review 2026-12-23). Two different
// tags name no one image and are held as two different digests are: matching
// nothing, counted as naming another image, without a warning of their own.
// The @id's tag counts only where the @id names the purl's own repository: a
// product label shaped like one (myproduct:release) is about something else
// (review 2026-12-23, second round).
func TestRun_VEXTagOnEitherIdentifierNarrowsTheProduct(t *testing.T) {
	isolateCredentials(t)
	ar := openRegistry(t)
	db := alpineVEXDB(t)
	img := vexRegistryImage(t, map[string]string{osReleasePath: osReleaseAlpine319, apkDBPath: apkThreePackages})
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	repo := ar.host + "/qa/tagged"
	for _, tag := range []string{"one", "two"} {
		pushImage(t, ar.host, "qa/tagged:"+tag, img)
	}
	repoPURL := "pkg:oci/tagged?repository_url=" + repo
	finding := pair{"libssl3", "CVE-2031-9002"}
	for _, tc := range []struct {
		name, id, purl string
		one, two       bool // waived on :one, on :two
	}{
		{"tag reference @id, repository purl", repo + ":one", repoPURL, true, false},
		{"tag purl @id, repository purl", repoPURL + "&tag=one", repoPURL, true, false},
		{"repository @id, tag purl", repo, repoPURL + "&tag=one", true, false},
		{"the same tag twice", repo + ":two", repoPURL + "&tag=two", false, true},
		{"two different tags", repo + ":one", repoPURL + "&tag=two", false, false},
		// Controls: no tag anywhere is every tag.
		{"repository @id, repository purl", repo, repoPURL, true, true},
		{"IRI @id, repository purl", "https://example.com/products/tagged", repoPURL, true, true},

		// A purl's scheme and type are case-insensitive, so an @id spelled in
		// capitals says what its lower-case spelling says.
		{"tag purl @id, scheme in capitals", "PKG:oci/tagged?repository_url=" + repo + "&tag=one", repoPURL, true, false},
		{"tag purl @id, scheme and type in capitals", "PKG:OCI/tagged?repository_url=" + repo + "&tag=two", repoPURL, false, true},
		// Both tags name the one image, so its digest waives both, whatever
		// tag the purl beside it states (I1).
		{"digest purl @id in capitals, tag purl", "PKG:oci/tagged@" + digest.String(), repoPURL + "&tag=one", true, true},
		{"package purl @id in capitals, tag purl", "PKG:npm/tagged@two", repoPURL + "&tag=one", true, false},

		// An @id that does not name the purl's repository narrows nothing:
		// the purl's reading stands.
		{"a label shorter than a scheme", "app", repoPURL + "&tag=one", true, false},
		{"product label @id, tag purl", "myproduct:release", repoPURL + "&tag=one", true, false},
		{"product label @id, repository purl", "myproduct:release", repoPURL, true, true},
		{"another repository's tag, tag purl", ar.host + "/qa/another:two", repoPURL + "&tag=one", true, false},
		{"another repository's tag, repository purl", ar.host + "/qa/another:two", repoPURL, true, true},
		{"tag purl @id naming no repository", "pkg:oci/tagged?tag=two", repoPURL + "&tag=one", true, false},
	} {
		vexPath := writeVEX(t, `{"vulnerability":{"name":"CVE-2031-9002"},"products":[{"@id":"`+tc.id+
			`","identifiers":{"purl":"`+tc.purl+`"},"subcomponents":[{"@id":"pkg:apk/alpine/libssl3"}]}],`+
			`"status":"not_affected","justification":"inline_mitigations_already_exist"}`)
		for tag, want := range map[string]bool{"one": tc.one, "two": tc.two} {
			doc, stderr, code := runVEX(t, db, repo+":"+tag, Options{VEXFiles: []string{vexPath}})
			waived, active := suppressedPairs(doc)[finding], pairsOf(doc.Findings)[finding]
			if code != 0 || waived != want || active == want {
				t.Errorf("%s on :%s: exit %d waived %v active %v, want waived %v\nstderr: %s", tc.name, tag, code, waived, active, want, stderr)
			}
			if out := strings.Contains(stderr, "(1 name an image that is not this target, "); out == want {
				t.Errorf("%s on :%s: counted out of scope %v, want %v\nstderr: %s", tc.name, tag, out, !want, stderr)
			}
			if strings.Contains(stderr, "could not be parsed") {
				t.Errorf("%s on :%s: warned about an identifier that parses: %s", tc.name, tag, stderr)
			}
		}
	}
}
