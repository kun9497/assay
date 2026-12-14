package amazon

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

func TestALASRelease(t *testing.T) {
	for _, tt := range []struct {
		id, want string
		ok       bool
	}{
		{"ALAS2-2018-939", "2", true},
		{"ALAS2KERNEL-5.10-2022-001", "2", true},
		{"ALAS2GOLANG1.19-2023-001", "2", true},
		{"ALAS2JAVA-OPENJDK11-2021-001", "2", true},
		{"ALAS2023-2023-001", "2023", true},
		{"ALAS2023NVIDIA-2025-001", "2023", true},
		{"ALAS2023LIVEPATCH-2023-001", "2023", true},
		{"ALAS-2018-1058", "1", true},
		{"ALASKA-2018-1", "", false},
		{"ALAS", "", false},
		{"RHSA-2026:0001", "", false},
	} {
		got, ok := alasRelease(tt.id)
		if got != tt.want || ok != tt.ok {
			t.Errorf("alasRelease(%q) = %q, %v; want %q, %v", tt.id, got, ok, tt.want, tt.ok)
		}
	}
}

// An id with no ALAS namespace states no release: kept, and counted on the
// summary line rather than refused or passed over silently. An update with
// no id at all is not counted here; convertUpdate skips and counts it.
func TestFetch_AnIDWithNoALASNamespaceIsCounted(t *testing.T) {
	srv := repoServer(t, []updateFixture{
		{id: "ALAS2-2026-0301", severity: "low",
			pkgs: []pkgFixture{{name: "curl", epoch: "0", version: "8.0", release: "1.amzn2"}}},
		{id: "XYZ-2026-0302", severity: "low",
			pkgs: []pkgFixture{{name: "zlib", epoch: "0", version: "1.3", release: "1.amzn2"}}},
		{id: "", severity: "low",
			pkgs: []pkgFixture{{name: "bzip2", epoch: "0", version: "1.0", release: "1.amzn2"}}},
	})
	defer srv.Close()
	var progress bytes.Buffer
	n := 0
	_, err := New(Options{
		Repos:         []Repo{{Ecosystem: "Amazon Linux:2", MirrorListURL: srv.URL + "/mirror.list"}},
		ExtrasBaseURL: quietExtrasServer(t),
		Progress:      &progress,
	}).Fetch(context.Background(), func(advisory.Advisory) error { n++; return nil })
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if n != 2 {
		t.Errorf("emitted %d advisories, want 2", n)
	}
	if want := "1 update id(s) named no ALAS release"; !strings.Contains(progress.String(), want) {
		t.Errorf("progress = %q, want it to contain %q", progress.String(), want)
	}
}
