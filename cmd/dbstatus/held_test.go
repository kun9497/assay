package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/dbcmd/trust/trusttest"
)

// D110 revised 2026-12-28. The keys the tag's artifact holds from an earlier
// build are in status.json with their data's date, and in the file the
// staged alert reads, counted in days from that date. A failed night, or a
// tag that could not be read, keeps the last description and its days go on.
func TestRun_HeldKeysReachStatusAndTheAlertsFile(t *testing.T) {
	ref := trusttest.NewRegistry(t, nil) + "/assay-db:v9"
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(t.TempDir(), "db")
	if err := os.WriteFile(db, []byte("not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	push := func(held map[string]time.Time) {
		t.Helper()
		img, err := dbartifact.Pack(db, dbartifact.Meta{SchemaVersion: 9, BuiltAt: builtAt, DataAsOf: asOf, Held: held})
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(r, img); err != nil {
			t.Fatal(err)
		}
	}
	held := filepath.Join(t.TempDir(), "held.txt")
	status := func(at time.Time, args ...string) (Status, string) {
		t.Helper()
		fixedNow(t, at)
		s, _ := runStatus(t, append([]string{"-workflow", "db-publish", "-run-url", "u", "-held-out", held}, args...)...)
		b, err := os.ReadFile(held)
		if err != nil {
			t.Fatal(err)
		}
		return s, string(b)
	}

	since := time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC)
	push(map[string]time.Time{"Photon OS:5": since, "Photon OS:4": since, "Other:1": since.AddDate(0, 0, -3)})
	// One hour short of seven days from Photon's data.
	s, lines := status(since.AddDate(0, 0, 7).Add(-time.Hour), "-ref", ref, "-result", "success")
	if want := "held\n9\t2026-10-13\tOther:1\n6\t2026-10-16\tPhoton OS:4\n6\t2026-10-16\tPhoton OS:5\n"; lines != want {
		t.Errorf("held file = %q, want %q", lines, want)
	}
	if h := s.Published.Held; len(h) != 3 || h[1].Key != "Photon OS:4" || !h[1].Since.Equal(since) {
		t.Errorf("status.json held = %+v, want the three keys, oldest data first", h)
	}

	// The next night failed and the tag cannot be read.
	_, lines = status(since.AddDate(0, 0, 14), "-ref", "127.0.0.1:1/assay-db:v9", "-result", "failure", "-prev", writePrev(t, s))
	if want := "held\n17\t2026-10-13\tOther:1\n14\t2026-10-16\tPhoton OS:4\n14\t2026-10-16\tPhoton OS:5\n"; lines != want {
		t.Errorf("held file after an unreadable tag = %q, want %q", lines, want)
	}

	push(nil)
	if s, lines = status(t0, "-ref", ref, "-result", "success"); lines != "none\n" || s.Published.Held == nil {
		t.Errorf("nothing held: file %q, status %v; want none and []", lines, s.Published.Held)
	}
	// Never described, and described by a status written before the field.
	if _, lines = status(t0, "-ref", "127.0.0.1:1/assay-db:v9", "-result", "failure"); lines != "unknown\n" {
		t.Errorf("no artifact described: %q, want unknown", lines)
	}
	if _, lines = status(t0, "-ref", "127.0.0.1:1/assay-db:v9", "-result", "failure", "-prev", writePrev(t, Status{Published: &Artifact{Digest: "sha256:x"}})); lines != "unknown\n" {
		t.Errorf("an artifact that does not say: %q, want unknown", lines)
	}
}
