package amazon

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// N-DB-4. A repository's updateinfo is keyed by the release configured for
// it, and before this nothing read what the document says: AL2023's
// updateinfo behind the AL2 core mirror.list was stored under Amazon
// Linux:2 at exit 0. Every ALAS id names its release in its namespace
// (ALAS2..., ALAS2023...; 2026-12-14, all 63 live repositories: 7,618 of
// 7,618 updates name their repository's release), so a document one of
// whose ids names another release is refused, named by its URL.
func TestFetch_AnUpdateinfoThatNamesAnotherReleaseIsRefused(t *testing.T) {
	al2023 := []updateFixture{{
		id: "ALAS2023-2026-0101", severity: "important", cves: []string{"CVE-2026-31001"},
		issued: "2026-01-05 10:00:00",
		pkgs:   []pkgFixture{{name: "openssh", epoch: "0", version: "8.7p1", release: "38.amzn2023", arch: "x86_64"}},
	}}
	al2 := []updateFixture{{
		id: "ALAS2-2026-0102", severity: "important", cves: []string{"CVE-2026-31002"},
		issued: "2026-01-05 10:00:00",
		pkgs:   []pkgFixture{{name: "curl", epoch: "0", version: "8.0", release: "1.amzn2", arch: "x86_64"}},
	}}
	al1 := []updateFixture{{
		id: "ALAS-2026-0103", severity: "important", cves: []string{"CVE-2026-31003"},
		issued: "2026-01-05 10:00:00",
		pkgs:   []pkgFixture{{name: "curl", epoch: "0", version: "8.0", release: "1.amzn1", arch: "x86_64"}},
	}}
	// The release's own update first: one stray id is enough.
	withStray := func(own, stray []updateFixture) []updateFixture {
		return append(append([]updateFixture{}, own...), stray...)
	}
	for _, tt := range []struct {
		name     string
		core     string // the configured release of the core repository
		coreUps  []updateFixture
		topicUps []updateFixture // nil: the quiet extras catalog
		want     []string
	}{
		{"AL2023's document behind the AL2 core mirror", "Amazon Linux:2", withStray(al2, al2023), nil,
			[]string{"amazon: Amazon Linux:2: ", "/resolved/guid/repodata/updateinfo.xml.gz", "ALAS2023-2026-0101 names Amazon Linux 2023"}},
		// ALAS2 is a prefix of ALAS2023: the namespace is read, not prefix-matched.
		{"AL2's document behind an AL2023 mirror", "Amazon Linux:2023", withStray(al2023, al2), nil,
			[]string{"amazon: Amazon Linux:2023: ", "ALAS2-2026-0102 names Amazon Linux 2"}},
		{"Amazon Linux 1's document behind the AL2 core mirror", "Amazon Linux:2", withStray(al2, al1), nil,
			[]string{"ALAS-2026-0103 names Amazon Linux 1"}},
		{"AL2023's document behind an AL2 extras topic", "Amazon Linux:2", al2, al2023,
			[]string{"amazon: extras ", "/extras/docker/latest/x86_64/mirror.list: ", "ALAS2023-2026-0101 names Amazon Linux 2023"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mountRepo(t, mux, "", tt.coreUps)
			srv := httptest.NewServer(mux)
			defer srv.Close()
			extras := quietExtrasServer(t)
			if tt.topicUps != nil {
				emux := http.NewServeMux()
				mountExtrasCatalog(t, emux, []string{"docker"})
				mountRepo(t, emux, "/extras/docker/latest/x86_64", tt.topicUps)
				esrv := httptest.NewServer(emux)
				defer esrv.Close()
				extras = esrv.URL
			}
			var got []advisory.Advisory
			_, err := New(Options{
				Repos:         []Repo{{Ecosystem: tt.core, MirrorListURL: srv.URL + "/mirror.list"}},
				ExtrasBaseURL: extras,
			}).Fetch(context.Background(), func(a advisory.Advisory) error {
				got = append(got, a)
				return nil
			})
			if err == nil {
				t.Fatalf("Fetch accepted a document naming another release; emitted %d advisories", len(got))
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %q, want it to contain %q", err, w)
				}
			}
			if len(got) != 0 {
				t.Errorf("%d advisories were emitted before the refusal, want none", len(got))
			}
		})
	}
}

// The real namespaces the rule must accept: AL2 core and extras topics
// whose namespace runs into a version or a second word (ALAS2KERNEL-5.10-,
// ALAS2JAVA-OPENJDK11-, ALAS2GOLANG1.19-), AL2023's NVIDIA and
// kernel-livepatch repositories, and NVIDIA's fixed versions with no .amzn
// tag (353 on 2026-12-14) -- which is why the namespace is read and the
// dist tag is not.
func TestFetch_RealALASNamespacesAreAccepted(t *testing.T) {
	pk := func(name, release string) []pkgFixture {
		return []pkgFixture{{name: name, epoch: "0", version: "1.0", release: release, arch: "x86_64"}}
	}
	mux := http.NewServeMux()
	mountRepo(t, mux, "/al2", []updateFixture{{id: "ALAS2-2026-0201", severity: "low", pkgs: pk("curl", "1.amzn2")}})
	mountRepo(t, mux, "/al2023", []updateFixture{{id: "ALAS2023-2026-0202", severity: "low", pkgs: pk("curl", "1.amzn2023")}})
	mountRepo(t, mux, "/nvidia", []updateFixture{{id: "ALAS2023NVIDIA-2025-001", severity: "low", pkgs: pk("libnvidia-container-devel", "1")}})
	mountRepo(t, mux, "/livepatch", []updateFixture{{id: "ALAS2023LIVEPATCH-2023-001", severity: "low", pkgs: pk("kernel-livepatch-6.1.12-19.43", "1.amzn2023")}})
	mountExtrasCatalog(t, mux, []string{"kernel-5.10", "java-openjdk11", "golang1.19"})
	mountRepo(t, mux, "/extras/kernel-5.10/latest/x86_64", []updateFixture{{id: "ALAS2KERNEL-5.10-2022-001", severity: "low", pkgs: pk("bpftool", "31.135.amzn2")}})
	mountRepo(t, mux, "/extras/java-openjdk11/latest/x86_64", []updateFixture{{id: "ALAS2JAVA-OPENJDK11-2021-001", severity: "low", pkgs: pk("java-11-openjdk", "1.amzn2.0.3")}})
	mountRepo(t, mux, "/extras/golang1.19/latest/x86_64", []updateFixture{{id: "ALAS2GOLANG1.19-2023-001", severity: "low", pkgs: pk("golang", "1.amzn2.0.2")}})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var progress bytes.Buffer
	var got []string
	_, err := New(Options{
		Repos: []Repo{
			{Ecosystem: "Amazon Linux:2", MirrorListURL: srv.URL + "/al2/mirror.list"},
			{Ecosystem: "Amazon Linux:2023", MirrorListURL: srv.URL + "/al2023/mirror.list"},
			{Ecosystem: "Amazon Linux:2023", MirrorListURL: srv.URL + "/nvidia/mirror.list"},
			{Ecosystem: "Amazon Linux:2023", MirrorListURL: srv.URL + "/livepatch/mirror.list"},
		},
		ExtrasBaseURL: srv.URL,
		Progress:      &progress,
	}).Fetch(context.Background(), func(a advisory.Advisory) error {
		got = append(got, a.ID+" "+a.Affected[0].Ecosystem)
		return nil
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(got) != 7 {
		t.Errorf("emitted %v, want all seven", got)
	}
}

// Review after db37d0c3 (2026-12-15), item 7. An id with white space before
// its namespace (` ALAS2023-2026-2126`) does not start with "ALAS", so it
// was counted unnamespaced and AL2023's fix stored under Amazon Linux:2 --
// with the padded id as the advisory's own. White space around an id names
// nothing (none of the 7,618 ids of the 63 live repositories of 2026-12-14
// carries any), so the id is read without it, by the check and by the
// conversion alike: a padded id of another release is refused, and a padded
// id of the repository's own release is stored as it would be unpadded.
func TestFetch_WhiteSpaceAroundAnIDDoesNotHideAnotherReleasesNamespace(t *testing.T) {
	own := updateFixture{
		id: "ALAS2-2026-0301", severity: "important", cves: []string{"CVE-2026-31011"},
		issued: "2026-01-05 10:00:00",
		pkgs:   []pkgFixture{{name: "curl", epoch: "0", version: "8.0", release: "1.amzn2", arch: "x86_64"}},
	}
	for _, id := range []string{" ALAS2023-2026-2126", "ALAS2023-2026-2126 ", "\n  ALAS2023-2026-2126\n", "\tALAS2023-2026-2126"} {
		stray := updateFixture{
			id: id, severity: "important", cves: []string{"CVE-2026-31012"},
			issued: "2026-01-05 10:00:00",
			pkgs:   []pkgFixture{{name: "crit", epoch: "0", version: "3.17.1", release: "1.amzn2023.0.4", arch: "x86_64"}},
		}
		mux := http.NewServeMux()
		mountRepo(t, mux, "", []updateFixture{own, stray})
		srv := httptest.NewServer(mux)
		var got []string
		_, err := New(Options{
			Repos:         []Repo{{Ecosystem: "Amazon Linux:2", MirrorListURL: srv.URL + "/mirror.list"}},
			ExtrasBaseURL: quietExtrasServer(t),
		}).Fetch(context.Background(), func(a advisory.Advisory) error {
			got = append(got, a.ID)
			return nil
		})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "(first: ALAS2023-2026-2126 names Amazon Linux 2023)") {
			t.Errorf("id %q: err = %v, want it refused as AL2023's", id, err)
		}
		if len(got) != 0 {
			t.Errorf("id %q: emitted %v, want none", id, got)
		}
	}

	padded := own
	padded.id = "\n  ALAS2-2026-0301 "
	mux := http.NewServeMux()
	mountRepo(t, mux, "", []updateFixture{padded})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var got []advisory.Advisory
	var progress bytes.Buffer
	if _, err := New(Options{
		Repos:         []Repo{{Ecosystem: "Amazon Linux:2", MirrorListURL: srv.URL + "/mirror.list"}},
		ExtrasBaseURL: quietExtrasServer(t),
		Progress:      &progress,
	}).Fetch(context.Background(), func(a advisory.Advisory) error {
		got = append(got, a)
		return nil
	}); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(got) != 1 || got[0].ID != "ALAS2-2026-0301" || got[0].Database != "ALAS2" {
		t.Errorf("emitted %+v, want one advisory ALAS2-2026-0301 in database ALAS2", got)
	}
}
