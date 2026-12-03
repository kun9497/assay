package dbcmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// rescoreAfterDigests rewrites the seed's NVD rating to a Low after SetMeta
// recorded its digests: the rating rows keep their count, their contents are
// no longer what the build recorded (QA 2026-12-02 G1).
func rescoreAfterDigests(t *testing.T, p string) {
	t.Helper()
	w, err := store.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.PutRatings([]advisory.Rating{{CVE: "CVE-2026-12345", Source: "NVD",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func manifestDigest(t *testing.T, ref string) string {
	t.Helper()
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	d, err := remote.Head(r)
	if err != nil {
		t.Fatal(err)
	}
	return d.Digest.String()
}

func scanHigh(t *testing.T, dbPath string) int {
	t.Helper()
	sbom := filepath.Join(t.TempDir(), "target.cdx.json")
	if err := os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+
		`{"type":"library","name":"qa-demo","version":"1.0.0","purl":"pkg:npm/qa-demo@1.0.0"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	high := severity.High
	var out, errOut bytes.Buffer
	return scancmd.Run(context.Background(), dbPath, "sbom:"+sbom, scancmd.Options{Output: "json", FailOn: &high}, &out, &errOut)
}

// QA 2026-12-02 G1, the publisher's half, through Push: a candidate `db
// verify` refuses is not published, with or without --force, and the tag
// keeps the artifact it held. The healthy control publishes, and a client
// that installs it fails --fail-on high on the Critical it carries.
func TestPush_RefusesACandidateThatDoesNotVerify(t *testing.T) {
	ref := liveRegistry(t)
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if code := Push(ctx, ratedSeed(t), ref, false, &out, &errOut); code != 0 {
		t.Fatalf("healthy push = %d: %s", code, errOut.String())
	}
	signPublished(t, ref)
	before := manifestDigest(t, ref)

	damaged := ratedSeed(t)
	rescoreAfterDigests(t, damaged)
	for _, force := range []bool{false, true} {
		out.Reset()
		errOut.Reset()
		if code := Push(ctx, damaged, ref, force, &out, &errOut); code != 2 {
			t.Errorf("push of a damaged candidate (force=%v) = %d, want 2: %s", force, code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "does not hold what its build recorded") {
			t.Errorf("force=%v: the refusal does not say why:\n%s", force, errOut.String())
		}
		if got := manifestDigest(t, ref); got != before {
			t.Errorf("force=%v: the tag moved from %s to %s", force, before, got)
		}
	}

	client := filepath.Join(t.TempDir(), "client.db")
	errOut.Reset()
	if code := Pull(ctx, client, ref, false, &out, &errOut); code != 0 {
		t.Fatalf("pull of the healthy tag = %d: %s", code, errOut.String())
	}
	if rc := scanHigh(t, client); rc != 1 {
		t.Errorf("--fail-on high on the healthy database = %d, want 1", rc)
	}
}

// QA 2026-12-02 G1, the client's half, through Pull: an artifact whose
// database does not verify is refused even though it is signed, and the
// database already installed stays, still failing --fail-on high.
func TestPull_RefusesASignedArtifactThatDoesNotVerify(t *testing.T) {
	ctx := context.Background()
	client := filepath.Join(t.TempDir(), "client.db")
	var out, errOut bytes.Buffer
	if code := Pull(ctx, client, publishedFrom(t, ratedSeed(t), store.SchemaVersion, nil), false, &out, &errOut); code != 0 {
		t.Fatalf("healthy pull = %d: %s", code, errOut.String())
	}
	installed, err := os.ReadFile(client)
	if err != nil {
		t.Fatal(err)
	}

	damaged := ratedSeed(t)
	rescoreAfterDigests(t, damaged)
	ref := publishedFrom(t, damaged, store.SchemaVersion, nil) // signed, as the QA's was
	errOut.Reset()
	if code := Pull(ctx, client, ref, false, &out, &errOut); code != 2 {
		t.Fatalf("pull of a damaged, signed artifact = %d, want 2: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "does not hold what its build recorded") {
		t.Errorf("the refusal does not say why:\n%s", errOut.String())
	}
	if now, err := os.ReadFile(client); err != nil || !bytes.Equal(now, installed) {
		t.Errorf("the installed database changed (err %v)", err)
	}
	if _, err := os.Stat(client + ".tmp"); err == nil {
		t.Error("the refused download was left at .tmp")
	}
	if rc := scanHigh(t, client); rc != 1 {
		t.Errorf("--fail-on high on the kept database = %d, want 1", rc)
	}
}

// An artifact built before D173 records no digests: it installs as it always
// did, with a warning that its contents cannot be verified.
func TestPull_InstallsALegacyArtifactWithAWarning(t *testing.T) {
	legacy := ratedSeed(t)
	dropDigests(t, legacy)
	client := filepath.Join(t.TempDir(), "client.db")
	var out, errOut bytes.Buffer
	if code := Pull(context.Background(), client, publishedFrom(t, legacy, store.SchemaVersion, nil), false, &out, &errOut); code != 0 {
		t.Fatalf("pull of a legacy artifact = %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "records no content digests") {
		t.Errorf("no warning for an artifact without digests:\n%s", errOut.String())
	}
}
