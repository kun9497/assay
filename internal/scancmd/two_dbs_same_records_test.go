package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/report"
)

// Third review round, on the two-databases rule (J1 to J3).

// scanLayers scans an image of the given layers, lowest first, and returns
// the exit code, the report, the OS packages as name@version, and stderr.
func scanLayers(t *testing.T, eco string, opts Options, layers ...[]p4Entry) (int, report.Document, []string, string) {
	t.Helper()
	opts.Output, opts.ListPackages = "json", true
	var out, errOut bytes.Buffer
	db := vexDB(t, eco, vexAdv{"TEST-2031-0101", "CVE-2031-0101", "nothing-here", "99.0-r1"})
	code := Run(context.Background(), db, pyLayeredImage(t, layers...), opts, &out, &errOut)
	var doc report.Document
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	if doc.Packages != nil {
		for _, p := range *doc.Packages {
			if p.Ecosystem != "npm" {
				got = append(got, p.Name+"@"+p.Version)
			}
		}
	}
	slices.Sort(got)
	return code, doc, got, errOut.String()
}

func stanzaArch(name, version, arch string) string {
	return "Package: " + name + "\nStatus: install ok installed\nArchitecture: " + arch + "\nVersion: " + version + "\n\n"
}

func apkRec(name, version, arch string) string {
	return "P:" + name + "\nV:" + version + "\nA:" + arch + "\no:" + name + "\n\n"
}

// A second database that records nothing the inventory lacks is no loss
// (J3): Bazel's rules_distroless writes both of dpkg's forms from one
// package list, and the walk reaches a Wolfi image's one apk database under
// two names. Each row runs with and without --fail-on-incomplete.
func TestRun_ASecondDatabaseOfTheSameRecords(t *testing.T) {
	debian := p4Entry{name: osReleasePath, body: osReleaseDebian12Bookworm}
	alpine := p4Entry{name: osReleasePath, body: osReleaseAlpine319}
	libc6, tini := stanzaArch("libc6", "2.36-9", "amd64"), stanzaArch("tini", "0.19.0-1", "amd64")
	status := p4Entry{name: dpkgDBPath, body: libc6 + tini}
	inD := func(name, body string) p4Entry { return p4Entry{name: dpkgStatusDir + "/" + name, body: body} }
	both := []string{"libc6@2.36-9", "tini@0.19.0-1"}

	openssl, apkTini := apkRec("openssl", "3.3.0-r0", "x86_64"), apkRec("tini", "0.19.0-r1", "x86_64")
	wolfi := func(lower string) []p4Entry {
		return []p4Entry{alpine, {name: "lib", link: "usr/lib"}, {name: apkDBPathUsrLib, body: lower}}
	}
	upper := []p4Entry{{name: apkDBPath, body: openssl + apkTini}}
	apkBoth := []string{"openssl@3.3.0-r0", "tini@0.19.0-r1"}

	dpkgHeld := func(n string) string {
		return "a second dpkg database holding " + n + " package record(s); the one at " + dpkgDBPath + " was read as this image's inventory and this one was not"
	}
	apkHeld := func(n string) string {
		return "a second apk database holding " + n + " package record(s); the one at " + apkDBPath + " was read as this image's inventory and this one was not"
	}
	for name, tc := range map[string]struct {
		layers       [][]p4Entry
		want         []string
		unread, says string
	}{
		"dpkg: the same records": {[][]p4Entry{{debian, status, inD("libc6", libc6), inD("tini", tini),
			inD("tini.md5sums", "d41d8  usr/share/man/man3/Tini::Main.3.gz\n")}}, both, "", ""},
		"dpkg: a subset": {[][]p4Entry{{debian, status, inD("tini", tini)}}, both, "", ""},
		"dpkg: the same records, one of them in the journal": {[][]p4Entry{{debian, {name: dpkgDBPath, body: libc6},
			{name: dpkgUpdatesDir + "/0001", body: tini}, inD("libc6", libc6), inD("tini", tini)}}, both, "", ""},
		"dpkg: another version": {[][]p4Entry{{debian, status, inD("libc6", libc6), inD("tini", stanzaArch("tini", "0.18.0-1", "amd64"))}},
			both, dpkgStatusDir, dpkgHeld("2")},
		"dpkg: another architecture": {[][]p4Entry{{debian, status, inD("tini", stanzaArch("tini", "0.19.0-1", "i386"))}},
			both, dpkgStatusDir, dpkgHeld("1")},
		"dpkg: another name": {[][]p4Entry{{debian, status, inD("dash", stanzaArch("dash", "0.19.0-1", "amd64"))}},
			both, dpkgStatusDir, dpkgHeld("1")},
		"dpkg: a link where a stanza should be": {[][]p4Entry{{debian, status, inD("tini", tini), {name: statusDLibc6, link: "/opt/libc6"}}},
			both, dpkgStatusDir, dpkgHeld("2")},
		"dpkg: a stanza that names no package": {[][]p4Entry{{debian, status, inD("tini", tini), inD("libc6", "Version: 2.36-9\nArchitecture: amd64\n")}},
			both, dpkgStatusDir, dpkgHeld("1")},
		"dpkg: a file that is no stanza": {[][]p4Entry{{debian, status, inD("tini", tini), inD("libc6", "not a stanza\n")}},
			both, dpkgStatusDir, dpkgHeld("1")},
		"apk: one database under two names, a layer apart": {[][]p4Entry{wolfi(openssl), upper}, apkBoth, "", ""},
		"apk: the lower holds another package": {[][]p4Entry{wolfi(openssl + apkRec("musl", "1.2.5-r0", "x86_64")), upper},
			apkBoth, apkDBPathUsrLib, apkHeld("2")},
		"apk: the lower holds another version": {[][]p4Entry{wolfi(apkRec("openssl", "3.2.0-r0", "x86_64")), upper},
			apkBoth, apkDBPathUsrLib, apkHeld("1")},
		"apk: the lower holds another architecture": {[][]p4Entry{wolfi(apkRec("openssl", "3.3.0-r0", "aarch64")), upper},
			apkBoth, apkDBPathUsrLib, apkHeld("1")},
		"apk: the lower holds a record that names no package": {[][]p4Entry{wolfi(openssl + "C:Q1abc\nV:1.2.5-r0\n\n"), upper},
			apkBoth, apkDBPathUsrLib, apkHeld("1")},
	} {
		for _, gate := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", gated"}[gate], func(t *testing.T) {
				eco := "Debian:12"
				if strings.HasPrefix(name, "apk") {
					eco = "Alpine:v3.19"
				}
				code, doc, got, stderr := scanLayers(t, eco, Options{FailOnIncomplete: gate}, tc.layers...)
				wantCode := 0
				if gate && tc.unread != "" {
					wantCode = 2
				}
				if code != wantCode || !slices.Equal(got, tc.want) {
					t.Errorf("exit %d, inventory %v; want %d, %v\n%s", code, got, wantCode, tc.want, stderr)
				}
				checkOneUnread(t, doc, tc.unread, tc.says, tc.says)
			})
		}
	}
}

// The exemption is against the inventory that was read. Under an rpm
// inventory neither of dpkg's databases was, however alike they are.
func TestCatalogFromImage_TwoLikeDpkgDatabasesInAnRpmImage(t *testing.T) {
	one := stanzaOf("libc6", "2.36-9")
	img := archImage(t, map[string]string{
		osReleasePath:              osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite": string(fixtureBytes(t, rpmFixture)),
		dpkgDBPath:                 one,
		statusDLibc6:               one,
	})
	namesOf(t, img)
	for _, p := range []string{dpkgDBPath, dpkgStatusDir} {
		if r := unreadReasonOf(img, p); r != "a second package database; the rpm database was read as this image's inventory and this one was not" {
			t.Errorf("%s reported as %q", p, r)
		}
	}
}

// J1. The journal's links are what an empty status file may lack: it is a
// database that could not be read, and status.d is still the inventory.
func TestRun_AJournalOfLinksBesideStatusD(t *testing.T) {
	debian := p4Entry{name: osReleasePath, body: osReleaseDebian12Bookworm}
	link := p4Entry{name: dpkgUpdatesDir + "/0001", link: "/opt/x"}
	libc6 := p4Entry{name: statusDLibc6, body: stanzaOf("libc6", "2.36-9")}
	const (
		head  = "a second dpkg database, which could not be read ("
		links = "1 dpkg journal entr(y/ies) are links, which this build does not follow"
		tail  = "); the one at " + dpkgStatusDir + " was read as this image's inventory"
	)
	for name, tc := range map[string]struct {
		entries      []p4Entry
		want         string
		unread, says string
	}{
		"an empty status": {[]p4Entry{debian, {name: dpkgDBPath}, link, libc6}, "libc6@2.36-9", dpkgDBPath, head + links + tail},
		"and an entry dpkg refuses": {[]p4Entry{debian, {name: dpkgDBPath}, link, libc6,
			{name: dpkgUpdatesDir + "/0000002", body: stanzaOf("curl", "7.88.1-10")}}, "libc6@2.36-9", dpkgDBPath,
			head + "dpkg journal entry /" + dpkgUpdatesDir + "/0000002 has a name longer than 5 digits, which dpkg refuses; the journal was not applied; " + links + tail},
		// As before: status is the inventory and the journal is what is said.
		"a status with a package": {[]p4Entry{debian, {name: dpkgDBPath, body: libc6.body}, link, libc6}, "libc6@2.36-9",
			"/" + dpkgUpdatesDir, links + "; the journal was read without them"},
	} {
		for _, gate := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", gated"}[gate], func(t *testing.T) {
				code, doc, got, stderr := scanLayers(t, "Debian:12", Options{FailOnIncomplete: gate}, tc.entries)
				if code != map[bool]int{true: 2}[gate] || !slices.Equal(got, []string{tc.want}) {
					t.Errorf("exit %d, inventory %v; want %s\n%s", code, got, tc.want, stderr)
				}
				checkOneUnread(t, doc, tc.unread, tc.says, tc.says)
			})
		}
	}
}

// J2. No reason says a database was read as the image's inventory where the
// one read holds no package, or where none was read. The npm package is what
// lets the scan go on without an OS inventory (D183).
func TestRun_NoInventoryIsNamedWhereNoneWasRead(t *testing.T) {
	debian := p4Entry{name: osReleasePath, body: osReleaseDebian12Bookworm}
	alpine := p4Entry{name: osReleasePath, body: osReleaseAlpine319}
	app := p4Entry{name: "app/node_modules/x/package.json", body: `{"name":"x","version":"1.0.0"}`}
	empty := p4Entry{name: dpkgDBPath}
	link := p4Entry{name: statusDLibc6, link: "/opt/libc6"}
	tooLong := "X: " + strings.Repeat("a", tooLongLine)
	const (
		oneRecord = "a second dpkg database holding 1 package record(s), which this scan did not read"
		broken    = "a second dpkg database, which could not be read ("
	)
	for name, tc := range map[string]struct {
		entries            []p4Entry
		path, reason, tail string
	}{
		"links alone, no os-release":  {[]p4Entry{app, empty, link}, dpkgStatusDir, oneRecord, oneRecord},
		"links alone, Debian":         {[]p4Entry{app, debian, empty, link}, dpkgStatusDir, oneRecord, oneRecord},
		"a stanza that does not read": {[]p4Entry{app, debian, empty, {name: statusDLibc6, body: tooLong}}, dpkgStatusDir, broken, "token too long)"},
		"the same, no os-release":     {[]p4Entry{app, empty, {name: statusDLibc6, body: tooLong}}, dpkgStatusDir, broken, "token too long)"},
		"a journal's package, not used without an os-release": {[]p4Entry{app, empty, {name: dpkgUpdatesDir + "/0001", body: stanzaOf("libc6", "2.36-9")},
			{name: statusDLibc6, body: stanzaOf("libc6", "2.36-9")}}, dpkgStatusDir, oneRecord, oneRecord},
		"apk: a second one that does not read":    {[]p4Entry{app, alpine, {name: apkDBPath}, {name: apkDBPathVarLib, body: tooLong}}, apkDBPathVarLib, "a second apk database, which could not be read (", "token too long)"},
		"another format beside an empty database": {[]p4Entry{app, debian, empty, {name: apkDBPath, body: apkOneRecord}}, apkDBPath, "a second package database, which this scan did not read", "a second package database, which this scan did not read"},
	} {
		t.Run(name, func(t *testing.T) {
			code, doc, got, stderr := scanLayers(t, "Debian:12", Options{FailOnIncomplete: true}, tc.entries)
			if code != 2 || len(got) != 0 {
				t.Errorf("exit %d, OS inventory %v; want 2 and none\n%.2000s", code, got, stderr)
			}
			found := false
			for _, u := range doc.Unread {
				if strings.Contains(u.Reason, "was read as this image's inventory") {
					t.Errorf("%s: %q names an inventory, and none was read", u.Path, u.Reason)
				}
				if u.Path == tc.path {
					found = strings.HasPrefix(u.Reason, tc.reason) && strings.HasSuffix(u.Reason, tc.tail)
				}
			}
			if !found {
				t.Errorf("unread = %+v, want %s: %s ... %s", doc.Unread, tc.path, tc.reason, tc.tail)
			}
		})
	}
}
