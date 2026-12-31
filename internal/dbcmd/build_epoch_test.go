package dbcmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/provider/arch"
	"github.com/kun9497/assay/internal/provider/fedora"
	"github.com/kun9497/assay/internal/store"
)

// D75 and D97 revised 2026-12-28. Bodhi and the Arch tracker publish some
// fixes without the epoch the build has, and rpm and pacman compare it
// first: every installed build was above such a fix and read clean. The
// epoch is taken, while the database is built, from the distribution's own
// record of that build. These drive the build (Update) with the real
// providers and read the verdict from the database it wrote.

// verdict is what a scan says of one installed build: "clean", the finding's
// fix state, or "skipped".
func verdict(t *testing.T, db *store.Bolt, typ, key, name, version string) string {
	t.Helper()
	res, err := matcher.New(db).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: name, Version: version, Type: typ, Ecosystem: key}}})
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case len(res.Skipped) > 0:
		return "skipped"
	case len(res.Findings) > 1:
		t.Fatalf("%s %s: %d findings, want at most one", name, version, len(res.Findings))
	case len(res.Findings) == 1:
		return string(res.Findings[0].FixState())
	}
	return "clean"
}

type bodhiBuild struct {
	NVR   string `json:"nvr"`
	Epoch int    `json:"epoch"`
	Type  string `json:"type"`
}

// fedoraFeeds serves one Fedora 43 update for each build given and, at /koji,
// Koji's answers. koji maps a build to its epoch, -1 for the nil Koji writes
// for a build without one; a build absent from it is unknown to Koji. A nil
// koji is a server that is down, and noAnswer fails the request that names the
// build.
func fedoraFeeds(t *testing.T, bodhi map[string]int, koji map[string]int) *fedora.Provider {
	t.Helper()
	return fedora.New(fedoraOptions(t, bodhi, koji))
}

const noAnswer = -2

func fedoraOptions(t *testing.T, bodhi map[string]int, koji map[string]int) fedora.Options {
	t.Helper()
	asked := regexp.MustCompile(`<string>([^<]+\.fc43)</string>`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/koji" {
			var ups []map[string]any
			for i, nvr := range sortedKeys(bodhi) {
				ups = append(ups, map[string]any{"alias": fmt.Sprintf("FEDORA-2031-%d", i), "title": "update of CVE-2031-7001",
					"severity": "high", "type": "security", "date_stable": "2031-01-02 03:04:05",
					"release": map[string]string{"name": "F43", "id_prefix": "FEDORA", "version": "43"},
					"builds":  []bodhiBuild{{nvr, bodhi[nvr], "rpm"}}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"updates": ups, "page": 1, "pages": 1, "total": len(ups)})
			return
		}
		if koji == nil {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		for _, m := range asked.FindAllSubmatch(body, -1) {
			if koji[string(m[1])] == noAnswer {
				http.Error(w, "not this one", http.StatusForbidden)
				return
			}
		}
		fmt.Fprint(w, "<methodResponse><params><param><value><array><data>")
		for _, m := range asked.FindAllSubmatch(body, -1) {
			epoch, ok := koji[string(m[1])]
			answer := "<nil/>"
			if ok {
				e := fmt.Sprintf("<int>%d</int>", epoch)
				if epoch < 0 {
					e = "<nil/>"
				}
				answer = fmt.Sprintf("<struct><member><name>nvr</name><value><string>%s</string></value></member>"+
					"<member><name>state</name><value><int>1</int></value></member><member><name>epoch</name><value>%s</value></member></struct>", m[1], e)
			}
			fmt.Fprintf(w, "<value><array><data><value>%s</value></data></array></value>", answer)
		}
		fmt.Fprint(w, "</data></array></value></param></params></methodResponse>")
	}))
	t.Cleanup(srv.Close)
	return fedora.Options{BaseURL: srv.URL + "/updates/", KojiURL: srv.URL + "/koji",
		Releases: []fedora.Release{{Name: "F43", Ecosystem: "Fedora:43"}}, Progress: t.Output()}
}

func TestUpdate_AFedoraFixWithoutItsEpochTakesKojis(t *testing.T) {
	path := mustBuild(t, "", fedoraFeeds(t,
		map[string]int{"rubygem-rack-3.1.16-1.fc43": 0, "plain-2.0-1.fc43": 0, "gone-4.0-1.fc43": 0, "stated-5.0-1.fc43": 3},
		map[string]int{"rubygem-rack-3.1.16-1.fc43": 1, "plain-2.0-1.fc43": -1, "stated-5.0-1.fc43": 3}))
	db, m := openOut(t, path)
	for _, tc := range []struct{ name, installed, want string }{
		{"rubygem-rack", "1:3.1.15-1.fc43", "fixed"},
		{"rubygem-rack", "1:3.1.16-1.fc43", "clean"},
		// Koji records no epoch for it: an omitted epoch is not uncertain.
		{"plain", "1.9-1.fc43", "fixed"},
		{"plain", "2.0-1.fc43", "clean"},
		// A build Koji does not know keeps what Bodhi states.
		{"gone", "3.9-1.fc43", "fixed"},
		{"gone", "4.0-1.fc43", "clean"},
		{"stated", "3:4.9-1.fc43", "fixed"},
		{"stated", "3:5.0-1.fc43", "clean"},
	} {
		if got := verdict(t, db, "rpm", "Fedora:43", tc.name, tc.installed); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.name, tc.installed, got, tc.want)
		}
	}
	got := m.Providers["Fedora Bodhi Updates"].BuildEpochs
	if len(got) != 1 || got["rubygem-rack-3.1.16-1.fc43"] != (store.BuildEpoch{Low: 1, High: 1}) {
		t.Errorf("BuildEpochs = %v, want the one fix Koji changed", got)
	}
}

// Koji not answering costs nothing: the build succeeds, says so, keeps what an
// earlier build learned, and keeps the rest as Bodhi states it.
func TestUpdate_KojiDownKeepsWhatTheSeedLearned(t *testing.T) {
	bodhi := map[string]int{"rubygem-rack-3.1.16-1.fc43": 0, "twice-3.0-1.fc43": 2, "new-1.0-1.fc43": 0}
	seed := mustBuild(t, "", fedoraFeeds(t, bodhi, map[string]int{"rubygem-rack-3.1.16-1.fc43": 1, "twice-3.0-1.fc43": 1}))
	out, code, logs := build(t, seed, fedoraFeeds(t, bodhi, nil))
	if code != 0 {
		t.Fatalf("Update = %d, want 0: a second source that is down must not fail the build\n%s", code, logs)
	}
	db, m := openOut(t, out)
	for _, tc := range []struct{ name, installed, want string }{
		{"rubygem-rack", "1:3.1.15-1.fc43", "fixed"},
		{"twice", "1:3.0-1.fc43", "undetermined"},
		{"new", "0.9-1.fc43", "fixed"},
	} {
		if got := verdict(t, db, "rpm", "Fedora:43", tc.name, tc.installed); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.name, tc.installed, got, tc.want)
		}
	}
	// And it is still there for the night after.
	if got := m.Providers["Fedora Bodhi Updates"].BuildEpochs; len(got) != 2 {
		t.Errorf("BuildEpochs = %v, want both carried on", got)
	}
}

// Bodhi and Koji naming two epochs for one build is the one case that is
// uncertain, and only for the builds between the two.
func TestUpdate_TwoEpochsForOneBuildAreUncertainBetweenThem(t *testing.T) {
	db, _ := openOut(t, mustBuild(t, "", fedoraFeeds(t, map[string]int{"twice-3.0-1.fc43": 2}, map[string]int{"twice-3.0-1.fc43": 1})))
	for installed, want := range map[string]string{
		"1:2.9-1.fc43": "fixed", "1:3.0-1.fc43": "undetermined", "2:2.9-1.fc43": "undetermined", "2:3.0-1.fc43": "clean",
	} {
		if got := verdict(t, db, "rpm", "Fedora:43", "twice", installed); got != want {
			t.Errorf("twice %s: %s, want %s", installed, got, want)
		}
	}
}

// archFeeds is archOptions' provider for one group per package, each fixed in
// the version given and stating nothing else about the package.
func archFeeds(t *testing.T, fixes map[string]string, current map[string]string, archived map[string][]string, requested *[]string) *arch.Provider {
	t.Helper()
	var groups []group
	for _, name := range sortedKeys(fixes) {
		groups = append(groups, group{name, "0-1", fixes[name]})
	}
	return arch.New(archOptions(t, groups, current, archived, requested))
}

// group is one tracker group, numbered by its place in the list.
type group struct{ pkg, affected, fixed string }

// archOptions serves the tracker's groups, the repositories' databases and the
// archive's listings. current is each package's version in the repositories,
// or "down" under a repository's name; archived the versions the archive
// lists, nil for an archive that is down. A package listed with nil is
// refused, one with no version has an empty directory. requested collects the
// packages whose listing was asked for.
func archOptions(t *testing.T, groups []group, current map[string]string, archived map[string][]string, requested *[]string) arch.Options {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/all.json" {
			var rows []map[string]any
			for i, g := range groups {
				rows = append(rows, map[string]any{"name": fmt.Sprintf("AVG-%d", 100+i), "packages": []string{g.pkg}, "status": "Fixed",
					"fixed": g.fixed, "affected": g.affected, "issues": []string{"CVE-2031-7001"}})
			}
			_ = json.NewEncoder(w).Encode(rows)
			return
		}
		if archived == nil {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		if repo, ok := strings.CutPrefix(r.URL.Path, "/repos/last/"); ok {
			if current[strings.SplitN(repo, "/", 2)[0]] == "down" {
				http.Error(w, "refused", http.StatusForbidden)
				return
			}
			var b bytes.Buffer
			gz := gzip.NewWriter(&b)
			tw := tar.NewWriter(gz)
			dirs := []string{"filler-of-" + strings.SplitN(repo, "/", 2)[0] + "-1.0-1/"}
			if strings.HasPrefix(repo, "extra/") {
				for _, name := range sortedKeys(current) {
					dirs = append(dirs, name+"-"+current[name]+"/")
				}
			}
			for _, d := range dirs {
				_ = tw.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755})
			}
			tw.Close()
			gz.Close()
			_, _ = w.Write(b.Bytes())
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		name := parts[len(parts)-1]
		if requested != nil {
			*requested = append(*requested, name)
		}
		builds, ok := archived[name]
		if !ok || len(parts) != 3 || parts[1] != name[:1] {
			http.NotFound(w, r)
			return
		}
		if builds == nil {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		for _, v := range builds {
			f := url.PathEscape(name + "-" + v + "-x86_64.pkg.tar.zst")
			f = strings.ReplaceAll(f, ":", "%3A")
			fmt.Fprintf(w, "<a href=\"%s\">x</a>\n<a href=\"%s.sig\">x</a>\n", f, f)
		}
	}))
	t.Cleanup(srv.Close)
	return arch.Options{URL: srv.URL + "/all.json", ArchiveURL: srv.URL, Progress: t.Output()}
}

func TestUpdate_AnArchFixWithoutItsEpochTakesTheArchives(t *testing.T) {
	var requested []string
	path := mustBuild(t, "", archFeeds(t, map[string]string{
		"samba": "4.22.2-1", "gnome-keyring": "3.27.2-1", "plain": "2.0-1", "libvirt": "6.5.0-2",
		"both": "7.0-1", "older": "3.0-1", "stated": "1:8.0-1", "removed": "5.0-1", "unarchived": "9.0-1",
	}, map[string]string{
		"samba": "2:4.25.4-1", "gnome-keyring": "1:51.1-1", "plain": "3.0-1", "libvirt": "1:12.0-1",
		"both": "3:9.0-1", "older": "1:2.0-1", "stated": "1:9.0-1",
	}, map[string][]string{
		"samba":         {"4.21.0-1", "2:4.22.1-1", "2:4.22.2-1", "2:4.25.4-1"},
		"gnome-keyring": {"1:3.31.91-1", "1:51.1-1"},
		"libvirt":       {"6.5.0-2", "1:6.5.0-2", "1:12.0-1"},
		"both":          {"2:7.0-1", "3:7.0-1", "3:9.0-1"},
		"older":         {"2.9-1", "1:2.0-1"},
		"stated":        {"2:8.0-1"},
		"removed":       {"1:5.0-1"},
	}, &requested))
	db, m := openOut(t, path)
	for _, tc := range []struct{ name, installed, want string }{
		{"samba", "2:4.22.1-1", "fixed"},
		{"samba", "2:4.22.2-1", "clean"},
		// The archive knows the package only at epoch 1 and holds no build of
		// this version, so between the two readings nothing is settled.
		{"gnome-keyring", "3.20.1-1", "fixed"},
		{"gnome-keyring", "1:3.20.1-1", "undetermined"},
		{"gnome-keyring", "1:3.27.2-1", "clean"},
		{"plain", "1.9-1", "fixed"},
		{"plain", "2.0-1", "clean"},
		// The build the tracker names exists as it names it.
		{"libvirt", "1:6.0.0-1", "clean"},
		{"both", "2:6.9-1", "fixed"},
		{"both", "3:6.9-1", "undetermined"},
		{"both", "3:7.0-1", "clean"},
		// The archive holds builds without an epoch, so the tracker's
		// silence contradicts nothing and is kept.
		{"older", "2.9-1", "fixed"},
		{"older", "1:2.0-1", "clean"},
		{"stated", "1:8.0-1", "undetermined"},
		{"removed", "1:4.9-1", "fixed"},
		{"unarchived", "9.0-1", "clean"},
		{"unarchived", "8.0-1", "fixed"},
	} {
		if got := verdict(t, db, "alpm", arch.Ecosystem, tc.name, tc.installed); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.name, tc.installed, got, tc.want)
		}
	}
	if len(m.Providers["Arch Linux Security Tracker"].BuildEpochs) != 5 {
		t.Errorf("BuildEpochs = %v, want samba, gnome-keyring, both, stated and removed", m.Providers["Arch Linux Security Tracker"].BuildEpochs)
	}
	if slices.Contains(requested, "plain") {
		t.Errorf("asked the archive for %v; a package whose current build has no epoch never had one", requested)
	}
}

func TestUpdate_ArchArchiveDownOrPrunedKeepsWhatTheSeedLearned(t *testing.T) {
	fixes := map[string]string{"samba": "4.22.2-1", "gnome-keyring": "3.27.2-1", "plain": "2.0-1"}
	current := map[string]string{"samba": "2:4.25.4-1", "gnome-keyring": "1:51.1-1", "plain": "3.0-1"}
	listed := map[string][]string{"samba": {"2:4.22.2-1", "2:4.25.4-1"}, "gnome-keyring": {"1:51.1-1"}}
	seed := mustBuild(t, "", archFeeds(t, fixes, current, listed, nil))
	for label, archived := range map[string]map[string][]string{
		"down":   nil,
		"pruned": {"samba": {"2:4.25.4-1"}, "gnome-keyring": {"1:51.1-1"}},
	} {
		out, code, logs := build(t, seed, archFeeds(t, fixes, current, archived, nil))
		if code != 0 {
			t.Fatalf("%s: Update = %d, want 0\n%s", label, code, logs)
		}
		db, m := openOut(t, out)
		for _, tc := range []struct{ name, installed, want string }{
			{"samba", "2:4.22.1-1", "fixed"}, {"samba", "2:4.22.2-1", "clean"},
			{"gnome-keyring", "1:3.20.1-1", "undetermined"}, {"plain", "1.9-1", "fixed"},
		} {
			if got := verdict(t, db, "alpm", arch.Ecosystem, tc.name, tc.installed); got != tc.want {
				t.Errorf("%s: %s %s: %s, want %s", label, tc.name, tc.installed, got, tc.want)
			}
		}
		if n := len(m.Providers["Arch Linux Security Tracker"].BuildEpochs); n != 2 {
			t.Errorf("%s: %d epochs kept, want 2", label, n)
		}
	}
}

// What Koji says of a build tonight comes before every other source, and an
// epoch the two leave open settles nothing for another build.
func TestUpdate_KojiComesBeforeTheOtherEvidence(t *testing.T) {
	bodhi := map[string]int{
		"dropped-1.9-1.fc43": 1, "dropped-2.0-1.fc43": 0,
		"twice-3.0-1.fc43": 2, "twice-4.0-1.fc43": 0,
		"moved-5.0-1.fc43": 0,
	}
	seed := mustBuild(t, "", fedoraFeeds(t, bodhi, map[string]int{"moved-5.0-1.fc43": 1}))
	db, _ := openOut(t, mustBuild(t, seed, fedoraFeeds(t, bodhi, map[string]int{
		"dropped-1.9-1.fc43": 1, "dropped-2.0-1.fc43": -1, // the later build has none
		"twice-3.0-1.fc43": 1, // and 4.0-1 is unknown to Koji
		"moved-5.0-1.fc43": 2,
	})))
	for _, tc := range []struct{ name, installed, want string }{
		// The earlier update's epoch 1 is not put on a build Koji records
		// without one.
		{"dropped", "1:1.9-1.fc43", "clean"},
		// Bodhi's 2 is contradicted, so it is not put on 4.0-1.
		{"twice", "2:3.5-1.fc43", "clean"},
		// The seed learned 1.
		{"moved", "2:4.9-1.fc43", "fixed"},
	} {
		if got := verdict(t, db, "rpm", "Fedora:43", tc.name, tc.installed); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.name, tc.installed, got, tc.want)
		}
	}
}

// One request Koji does not answer costs the builds it named and no others.
func TestUpdate_AKojiRequestThatFailsCostsOnlyItsOwnBuilds(t *testing.T) {
	bodhi := map[string]int{"zeta-2.0-1.fc43": 0}
	for i := range 200 { // the first request in full
		bodhi[fmt.Sprintf("a%03d-1.0-1.fc43", i)] = 0
	}
	var said strings.Builder
	opts := fedoraOptions(t, bodhi, map[string]int{"a000-1.0-1.fc43": noAnswer, "zeta-2.0-1.fc43": 1})
	opts.Progress = &said
	db, _ := openOut(t, mustBuild(t, "", fedora.New(opts)))
	if got := verdict(t, db, "rpm", "Fedora:43", "zeta", "1:1.9-1.fc43"); got != "fixed" {
		t.Errorf("zeta 1:1.9-1: %s, want fixed", got)
	}
	if got := verdict(t, db, "rpm", "Fedora:43", "a000", "0.9-1.fc43"); got != "fixed" {
		t.Errorf("a000 0.9-1: %s, want what Bodhi states kept", got)
	}
	if !strings.Contains(said.String(), "1 of 2 request(s)") {
		t.Errorf("the build does not say how much was not answered:\n%s", said.String())
	}
}

// The archive's build of the very version comes before what earlier groups
// and the seed give, and where it holds that version under several epochs the
// earlier groups say which of them are too low.
func TestUpdate_TheArchivesBuildAndTheEarlierGroups(t *testing.T) {
	groups := []group{
		{"dup", "1:1.7-1", "1:1.8-1"}, {"dup", "1:1.9-1", "2.0-1"},
		{"three", "1:1.7-1", "1:1.8-1"}, {"three", "1:1.9-1", "2.0-1"},
		{"above", "3:1.7-1", "1:0.5-1"}, {"above", "3:1.9-1", "2.0-1"},
		{"dropped", "1:1.7-1", "1:1.8-1"}, {"dropped", "0-1", "2.0-1"},
		{"higher", "1:1.7-1", "1:1.8-1"}, {"higher", "0-1", "2.0-1"},
		{"moved", "0-1", "2.0-1"},
	}
	current := map[string]string{"dup": "1:3.0-1", "three": "2:3.0-1", "above": "3:3.0-1", "dropped": "1:3.0-1", "higher": "2:3.0-1", "moved": "2:3.0-1"}
	seed := mustBuild(t, "", arch.New(archOptions(t, groups, current, map[string][]string{"moved": {"1:2.0-1"}}, nil)))
	db, _ := openOut(t, mustBuild(t, seed, arch.New(archOptions(t, groups, current, map[string][]string{
		"dup":     {"2.0-1", "1:1.8-1", "1:1.9-1", "1:2.0-1", "1:3.0-1"},
		"three":   {"2.0-1", "1:1.8-1", "1:2.0-1", "2:2.0-1"},
		"above":   {"2.0-1", "1:2.0-1", "3:1.8-1"},
		"dropped": {"1:1.8-1", "2.0-1"},
		"higher":  {"1:1.8-1", "2:2.0-1"},
		"moved":   {"2:2.0-1"},
	}, nil))))
	for _, tc := range []struct{ name, installed, want string }{
		{"dup", "1:1.9-1", "fixed"},
		{"dup", "1:2.0-1", "clean"},
		{"three", "1:1.9-1", "fixed"},
		{"three", "2:1.9-1", "undetermined"},
		{"three", "2:2.0-1", "clean"},
		// Neither recorded epoch is as high as the groups say.
		{"above", "1:1.9-1", "undetermined"},
		{"above", "3:1.9-1", "undetermined"},
		// One build, recorded without an epoch: that is the build.
		{"dropped", "1:1.9-1", "clean"},
		{"higher", "2:1.9-1", "fixed"},
		// The seed learned 1.
		{"moved", "2:1.9-1", "fixed"},
	} {
		if got := verdict(t, db, "alpm", arch.Ecosystem, tc.name, tc.installed); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.name, tc.installed, got, tc.want)
		}
	}
}

// One package, or one repository, the archive does not answer for costs that
// one and no others.
func TestUpdate_AnArchivePageThatFailsCostsOnlyItself(t *testing.T) {
	groups := []group{{"dup", "0-1", "2.0-1"}, {"gone", "0-1", "2.0-1"}, {"stays", "0-1", "2.0-1"}, {"zeta", "0-1", "2.0-1"}}
	for _, tc := range []struct {
		label, said string
		core        string
		dup         []string
		gone        string
	}{
		{"empty directory", "1 of 3 request(s)", "", []string{}, "fixed"},
		{"refused", "1 of 3 request(s)", "", nil, "fixed"},
		// A package no repository that was read holds may be in this one, so
		// it is not taken for one Arch removed.
		{"repository refused", "1 of 3 request(s)", "down", []string{"1:2.0-1"}, "clean"},
	} {
		var said strings.Builder
		opts := archOptions(t, groups, map[string]string{"dup": "1:3.0-1", "zeta": "1:3.0-1", "stays": "3.0-1", "core": tc.core},
			map[string][]string{"dup": tc.dup, "gone": {"1:2.0-1"}, "zeta": {"1:2.0-1"}}, nil)
		opts.Progress = &said
		db, _ := openOut(t, mustBuild(t, "", arch.New(opts)))
		for name, want := range map[string]string{"zeta": "fixed", "gone": tc.gone} {
			if got := verdict(t, db, "alpm", arch.Ecosystem, name, "1:1.9-1"); got != want {
				t.Errorf("%s: %s 1:1.9-1: %s, want %s", tc.label, name, got, want)
			}
		}
		if got := verdict(t, db, "alpm", arch.Ecosystem, "dup", "1.9-1"); got != "fixed" {
			t.Errorf("%s: dup 1.9-1: %s, want what the tracker states kept", tc.label, got)
		}
		if !strings.Contains(said.String(), tc.said) {
			t.Errorf("%s: the build does not say how much was not answered:\n%s", tc.label, said.String())
		}
	}
}

// What the second record confirmed one night stands the next night it does not
// answer: a build recorded without an epoch is not given the one the
// package's other fixes state (D75 and D97 revised 2026-12-28). A confirmed
// build is remembered only where something else gives the package an epoch.
func TestUpdate_AConfirmedMissingEpochOutlastsAnOutage(t *testing.T) {
	groups := []group{{"dropped", "1:1.7-1", "1:1.8-1"}, {"dropped", "0-1", "2.0-1"}, {"pruned", "0-1", "2.0-1"}}
	current := map[string]string{"dropped": "1:3.0-1", "pruned": "1:3.0-1"}
	bodhi := map[string]int{"dropped-1.9-1.fc43": 1, "dropped-2.0-1.fc43": 0, "koji-1.9-1.fc43": 0, "koji-2.0-1.fc43": 0, "plain-2.0-1.fc43": 0}
	archives := []map[string][]string{
		{"dropped": {"1:1.8-1", "2.0-1"}, "pruned": {"2.0-1", "1:3.0-1"}},
		nil, // down
		{"dropped": {"1:1.8-1"}, "pruned": {"1:3.0-1"}}, // the old files dropped
		nil,
	}
	kojis := []map[string]int{
		{"dropped-1.9-1.fc43": 1, "dropped-2.0-1.fc43": -1, "koji-1.9-1.fc43": 1, "koji-2.0-1.fc43": -1, "plain-2.0-1.fc43": -1},
		nil,
		{"dropped-1.9-1.fc43": 1, "plain-2.0-1.fc43": -1}, // the others unknown
		nil,
	}
	seed := ""
	for night := range archives {
		seed = mustBuild(t, seed, arch.New(archOptions(t, groups, current, archives[night], nil)), fedoraFeeds(t, bodhi, kojis[night]))
		db, m := openOut(t, seed)
		for _, tc := range []struct{ typ, key, name, installed, want string }{
			{"alpm", arch.Ecosystem, "dropped", "1:1.9-1", "clean"},
			{"alpm", arch.Ecosystem, "dropped", "1.9-1", "fixed"},
			{"alpm", arch.Ecosystem, "pruned", "1:1.9-1", "clean"},
			{"rpm", "Fedora:43", "dropped", "1:1.9-1.fc43", "clean"},
			// Koji alone states koji's epoch 1; that is evidence too.
			{"rpm", "Fedora:43", "koji", "1:1.9-1.fc43", "clean"},
		} {
			if got := verdict(t, db, tc.typ, tc.key, tc.name, tc.installed); got != tc.want {
				t.Errorf("night %d: %s %s %s: %s, want %s", night+1, tc.key, tc.name, tc.installed, got, tc.want)
			}
		}
		got := m.Providers["Fedora Bodhi Updates"].BuildEpochs
		if _, ok := got["dropped-2.0-1.fc43"]; !ok || len(got) != 3 {
			t.Errorf("night %d: BuildEpochs = %v, want koji's two builds and dropped's 2.0-1, and not plain", night+1, got)
		}
	}
}
