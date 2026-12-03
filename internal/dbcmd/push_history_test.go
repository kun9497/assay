package dbcmd

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/store"
)

func nov(day int) time.Time { return time.Date(2026, 11, day, 0, 0, 0, 0, time.UTC) }

// historyDB is a finished database built at builtAt, whose NVD window runs
// from Nov 1 to until (an unrecorded end when until is zero), holding the
// given end-of-life rows.
func historyDB(t *testing.T, builtAt, until time.Time, eol ...store.EOLRelease) string {
	t.Helper()
	return historyDBEnd(t, builtAt, until, !until.IsZero(), eol...)
}

// historyDBEnd is historyDB with the window end's Known flag set apart from
// its value: a known zero end ran to the moment of its build, an unknown
// non-zero one is a date nothing vouches for.
func historyDBEnd(t *testing.T, builtAt, until time.Time, known bool, eol ...store.EOLRelease) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GHSA-hist-0001", Database: "GHSA", Aliases: []string{"CVE-2026-10000"},
		Affected: []advisory.Affected{{Ecosystem: "npm", Name: "qa-demo", Versions: []string{"1.0.0"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.PutRating(advisory.Rating{Source: "NVD", CVE: "CVE-2026-10000",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}}); err != nil {
		t.Fatal(err)
	}
	nvd := store.Provenance{CoversSinceKnown: true, CoversSince: nov(1), DataAsOf: builtAt, Records: 1}
	nvd.CoversUntil, nvd.CoversUntilKnown = until, known
	if !until.IsZero() {
		nvd.Window = fmt.Sprintf("modified 2026-11-01..%s", until.Format("2006-01-02"))
	}
	if err := w.SetMeta(store.Meta{BuiltAt: builtAt, EOL: eol,
		Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"npm"}, Records: 1, DataAsOf: nov(8)}},
		Ratings:   map[string]store.Provenance{"NVD": nvd}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func pushTo(t *testing.T, path, ref string, force bool) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Push(context.Background(), path, ref, force, &out, &errOut)
	return code, errOut.String()
}

// stripAnnotations republishes the image at ref without the named manifest
// annotations: what a tag published before them looks like.
func stripAnnotations(t *testing.T, ref string, keys ...string) {
	t.Helper()
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	img, err := remote.Image(r)
	if err != nil {
		t.Fatal(err)
	}
	mf, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	anns := map[string]string{}
	for k, v := range mf.Annotations {
		anns[k] = v
	}
	for _, k := range keys {
		delete(anns, k)
	}
	// Rebuilt from the layer, because mutate.Annotations merges into the
	// annotations an image already has and so cannot remove one.
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	bare := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	bare = mutate.ConfigMediaType(bare, cfg.Config.MediaType)
	bare, err = mutate.Append(bare, mutate.Addendum{Layer: layers[0], MediaType: cfg.Layers[0].MediaType})
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, mutate.Annotations(bare, anns).(v1.Image)); err != nil {
		t.Fatal(err)
	}
}

// QA 2026-12-02 E7, through Push: a candidate built before the artifact the
// tag holds is refused and the tag keeps the newer one; the same build
// republished, a newer build, and --force (the deliberate rollback) are
// taken; and the first push to a new schema's tag is not ordered against the
// previous schema's build.
func TestPush_RefusesABuildOlderThanTheTag(t *testing.T) {
	ref := liveRegistry(t)
	newer, older := historyDB(t, nov(25), nov(24)), historyDB(t, nov(20), nov(24))
	if code, msg := pushTo(t, newer, ref, false); code != 0 {
		t.Fatalf("first push = %d: %s", code, msg)
	}
	before := manifestDigest(t, ref)
	code, msg := pushTo(t, older, ref, false)
	if code != 2 || !strings.Contains(msg, "was built 2026-11-25T00:00:00Z and this one 2026-11-20T00:00:00Z") {
		t.Errorf("push of an older build = %d, want 2 naming both build times:\n%s", code, msg)
	}
	if got := manifestDigest(t, ref); got != before {
		t.Errorf("the refused push moved the tag from %s to %s", before, got)
	}
	if got := publishedMeta(t, ref).BuiltAt; !got.Equal(nov(25)) {
		t.Errorf("the tag's build time is %s, want 2026-11-25", got)
	}
	if code, msg := pushTo(t, newer, ref, false); code != 0 {
		t.Errorf("republishing the same build = %d, want 0: %s", code, msg)
	}
	if code, msg := pushTo(t, older, ref, true); code != 0 || !strings.Contains(msg, "publishing anyway because --force was given") {
		t.Errorf("explicit rollback with --force = %d, want 0 with the warning: %s", code, msg)
	}
	if code, msg := pushTo(t, historyDB(t, nov(26), nov(24)), ref, false); code != 0 {
		t.Errorf("a newer build = %d, want 0: %s", code, msg)
	}

	// The previous schema's tag holds a later build than the first push to
	// this schema's tag: nothing about this tag's history is broken.
	host := strings.SplitN(ref, "/", 2)[0]
	prev := fmt.Sprintf("%s/bootstrap:v%d", host, store.SchemaVersion-1)
	if code, msg := pushTo(t, newer, prev, false); code != 0 {
		t.Fatalf("seeding the previous schema's tag = %d: %s", code, msg)
	}
	if code, msg := pushTo(t, older, fmt.Sprintf("%s/bootstrap:v%d", host, store.SchemaVersion), false); code != 0 {
		t.Errorf("first push to a new schema's tag = %d, want 0: %s", code, msg)
	}
}

// QA 2026-12-02 B8, through Push: a candidate whose NVD window keeps its
// start and stops ten days short is refused, and the tag keeps the window to
// Nov 20; the same window and a longer one are taken, as is --force. A tag
// published before the annotation is compared from its layer, and a window
// whose end was never recorded is not compared.
func TestPush_RefusesARatingWindowThatEndsEarlier(t *testing.T) {
	ref := liveRegistry(t)
	if code, msg := pushTo(t, historyDB(t, nov(21), nov(20)), ref, false); code != 0 {
		t.Fatalf("baseline push = %d: %s", code, msg)
	}
	before := manifestDigest(t, ref)
	code, msg := pushTo(t, historyDB(t, nov(22), nov(10)), ref, false)
	if code != 2 || !strings.Contains(msg, "NVD ratings run to 2026-11-20 and this one's only to 2026-11-10") {
		t.Errorf("push of a shorter window = %d, want 2 naming both ends:\n%s", code, msg)
	}
	if got := manifestDigest(t, ref); got != before {
		t.Errorf("the refused push moved the tag")
	}
	if got := publishedMeta(t, ref).RatingsUntil["NVD"]; !got.Equal(nov(20)) {
		t.Errorf("the tag's NVD window ends %s, want 2026-11-20", got)
	}
	if code, msg := pushTo(t, historyDB(t, nov(22), nov(20)), ref, false); code != 0 {
		t.Errorf("the same window = %d, want 0: %s", code, msg)
	}
	if code, msg := pushTo(t, historyDB(t, nov(23), nov(25)), ref, false); code != 0 {
		t.Errorf("a longer window = %d, want 0: %s", code, msg)
	}
	if code, msg := pushTo(t, historyDB(t, nov(24), nov(10)), ref, true); code != 0 {
		t.Errorf("--force over a shorter window = %d, want 0: %s", code, msg)
	}

	// A tag published before the annotation: its layer says Nov 20.
	legacy := liveRegistry(t)
	if code, msg := pushTo(t, historyDB(t, nov(21), nov(20)), legacy, false); code != 0 {
		t.Fatalf("legacy baseline push = %d: %s", code, msg)
	}
	stripAnnotations(t, legacy, dbartifact.AnnotationRatingsUntil)
	if publishedMeta(t, legacy).RatingsUntil != nil {
		t.Fatal("fixture: the annotation is still on the legacy tag")
	}
	code, msg = pushTo(t, historyDB(t, nov(22), nov(10)), legacy, false)
	if code != 2 || !strings.Contains(msg, "baseline unpacked from its layer") {
		t.Errorf("shorter window over a pre-annotation tag = %d, want 2 from the unpacked baseline:\n%s", code, msg)
	}

	// A window whose end was never recorded has nothing to compare.
	unrecorded := liveRegistry(t)
	if code, msg := pushTo(t, historyDB(t, nov(21), time.Time{}), unrecorded, false); code != 0 {
		t.Fatalf("unrecorded baseline push = %d: %s", code, msg)
	}
	if code, msg := pushTo(t, historyDB(t, nov(22), nov(10)), unrecorded, false); code != 0 {
		t.Errorf("a recorded end over an unrecorded one = %d, want 0: %s", code, msg)
	}
	// And a candidate that does not record its end is not judged shorter.
	recorded := liveRegistry(t)
	if code, msg := pushTo(t, historyDB(t, nov(21), nov(20)), recorded, false); code != 0 {
		t.Fatalf("recorded baseline push = %d: %s", code, msg)
	}
	if code, msg := pushTo(t, historyDB(t, nov(22), time.Time{}), recorded, false); code != 0 {
		t.Errorf("an unrecorded end over a recorded one = %d, want 0: %s", code, msg)
	}
	// A known zero end ran to its build: not shorter. An unknown end is not
	// compared whatever date it holds.
	if code, msg := pushTo(t, historyDBEnd(t, nov(23), time.Time{}, true), recorded, false); code != 0 {
		t.Errorf("a known open end over a recorded one = %d, want 0: %s", code, msg)
	}
	if code, msg := pushTo(t, historyDBEnd(t, nov(24), nov(10), false), recorded, false); code != 0 {
		t.Errorf("an unknown Nov 10 end over a recorded one = %d, want 0: %s", code, msg)
	}
}

// A database's own times carry nanoseconds and the annotations do not. A
// republish of the same build, compared with a baseline unpacked from the
// tag's layer (which keeps them), is neither older nor shorter.
func TestPush_RepublishAgainstAnUnpackedBaselineIsNotOlder(t *testing.T) {
	built := nov(25).Add(123456789 * time.Nanosecond)
	until := nov(24).Add(987654321 * time.Nanosecond)
	same := historyDB(t, built, until)
	ref := liveRegistry(t)
	if code, msg := pushTo(t, same, ref, false); code != 0 {
		t.Fatalf("first push = %d: %s", code, msg)
	}
	// Both stripped: the window end then comes from the layer, nanoseconds
	// and all, while the build time always comes from its annotation.
	stripAnnotations(t, ref, dbartifact.AnnotationEOLReleases, dbartifact.AnnotationRatingsUntil)
	code, msg := pushTo(t, same, ref, false)
	if code != 0 || !strings.Contains(msg, "baseline unpacked from its layer") {
		t.Errorf("republish against an unpacked baseline = %d, want 0 from the unpacked baseline: %s", code, msg)
	}
}

// QA 2026-12-02 G4, through Push: a candidate that lost one release's
// end-of-life row, or the whole catalog, is refused and the tag keeps both;
// a release added and a row whose dates moved are taken; --force removes one
// and its warning names it. A tag published before the annotation is
// compared from its layer.
func TestPush_RefusesLostEndOfLifeReleases(t *testing.T) {
	d6 := store.EOLRelease{DistroID: "debian", Release: "6", EOLFrom: "2014-05-31"}
	d12 := store.EOLRelease{DistroID: "debian", Release: "12", EOLFrom: "2028-06-30"}
	d13 := store.EOLRelease{DistroID: "debian", Release: "13", EOLFrom: "2030-06-30"}
	d12moved := store.EOLRelease{DistroID: "debian", Release: "12", EOLFrom: "2028-06-10"}
	ref := liveRegistry(t)
	if code, msg := pushTo(t, historyDB(t, nov(20), nov(19), d12, d6), ref, false); code != 0 {
		t.Fatalf("complete catalog push = %d: %s", code, msg)
	}
	before := manifestDigest(t, ref)
	for _, tc := range []struct {
		name string
		rows []store.EOLRelease
		say  string
	}{
		{"one release lost", []store.EOLRelease{d12}, "rows this one lacks: debian:6"},
		{"catalog lost", nil, "this one holds none (built with EOL_ENABLE=0?): debian:12, debian:6"},
	} {
		code, msg := pushTo(t, historyDB(t, nov(21), nov(19), tc.rows...), ref, false)
		if code != 2 || !strings.Contains(msg, tc.say) {
			t.Errorf("%s: push = %d, want 2 saying %q:\n%s", tc.name, code, tc.say, msg)
		}
		if got := manifestDigest(t, ref); got != before {
			t.Errorf("%s: the refused push moved the tag", tc.name)
		}
	}
	if got := publishedMeta(t, ref).EOLReleases; fmt.Sprint(got) != "[debian:12 debian:6]" {
		t.Errorf("the tag's end-of-life releases are %v, want both", got)
	}
	if code, msg := pushTo(t, historyDB(t, nov(22), nov(19), d12moved, d6, d13), ref, false); code != 0 {
		t.Errorf("a release added and a date moved = %d, want 0: %s", code, msg)
	}
	code, msg := pushTo(t, historyDB(t, nov(23), nov(19), d12, d13), ref, true)
	if code != 0 || !strings.Contains(msg, "warning: the published artifact holds end-of-life rows this one lacks: debian:6") {
		t.Errorf("--force removing debian:6 = %d, want 0 with a warning naming it: %s", code, msg)
	}

	legacy := liveRegistry(t)
	if code, msg := pushTo(t, historyDB(t, nov(20), nov(19), d12, d6), legacy, false); code != 0 {
		t.Fatalf("legacy baseline push = %d: %s", code, msg)
	}
	stripAnnotations(t, legacy, dbartifact.AnnotationEOLReleases)
	if code, msg := pushTo(t, historyDB(t, nov(21), nov(19), d12), legacy, false); code != 2 || !strings.Contains(msg, "debian:6") {
		t.Errorf("a lost release over a pre-annotation tag = %d, want 2:\n%s", code, msg)
	}
}
