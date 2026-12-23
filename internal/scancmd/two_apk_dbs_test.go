package scancmd

import (
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source"
)

// Second review round, os-inventory-2 and hostile-input-1. The apk database
// is looked for at three paths, and the first that existed was read with
// nothing said of the others: a Wolfi image's 123 findings became 0 under a
// layer that wrote a one-record lib/apk/db/installed. findRPMDB's rule.
func TestRun_TwoApkDatabases(t *testing.T) {
	record := func(name string) string { return "P:" + name + "\nV:1.0.0-r0\nA:x86_64\no:" + name + "\n\n" }
	real, stray := record("openssl")+record("musl"), record("tini")
	unreadable := "P:" + strings.Repeat("a", 32<<20) + "\n\n"
	const (
		held   = "a second apk database holding "
		broken = "a second apk database, which could not be read ("
	)
	for name, tc := range map[string]struct {
		lib, usr, varlib string // "-" for no such file
		packages         int
		findings         int // on openssl
		unread, reason   string
		tail             string
	}{
		"the usr/lib one alone":        {"-", real, "-", 2, 1, "", "", ""},
		"the var/lib one alone":        {"-", "-", real, 2, 1, "", "", ""},
		"lib and usr/lib":              {stray, real, "-", 1, 0, apkDBPathUsrLib, held + "2 package record(s)", "the one at " + apkDBPath + " was read as this image's inventory and this one was not"},
		"usr/lib and var/lib":          {"-", real, stray, 2, 1, apkDBPathVarLib, held + "1 package record(s)", "the one at " + apkDBPathUsrLib + " was read as this image's inventory and this one was not"},
		"an empty one first":           {"", real, "-", 2, 1, "", "", ""},
		"one with no package first":    {"C:Q1abc\nV:1.0-r0\n\n", "-", real, 2, 1, "", "", ""},
		"an empty one second":          {real, "", "-", 2, 1, "", "", ""},
		"the same bytes at two paths":  {real, real, "-", 2, 1, "", "", ""},
		"one that does not read first": {unreadable, real, "-", 2, 1, apkDBPath, broken, "the one at " + apkDBPathUsrLib + " was read as this image's inventory"},
		"one that does not read later": {real, "-", unreadable, 2, 1, apkDBPathVarLib, broken, "the one at " + apkDBPath + " was read as this image's inventory"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{osReleasePath: osReleaseAlpine319}
			for p, b := range map[string]string{apkDBPath: tc.lib, apkDBPathUsrLib: tc.usr, apkDBPathVarLib: tc.varlib} {
				if b != "-" {
					files[p] = b
				}
			}
			code, doc, stderr := scanTwoDB(t, "Alpine:v3.19", "openssl", files, Options{FailOnIncomplete: true})
			wantCode := 0
			if tc.unread != "" {
				wantCode = 2
			}
			if code != wantCode || doc.Summary.Components != tc.packages || len(doc.Findings) != tc.findings {
				t.Errorf("exit %d, %d packages, %d findings; want %d, %d, %d\n%.2000s", code, doc.Summary.Components, len(doc.Findings), wantCode, tc.packages, tc.findings, stderr)
			}
			checkOneUnread(t, doc, tc.unread, tc.reason, tc.tail)
		})
	}
}

// The path every Wolfi image has: `lib` a link to usr/lib, so one file is
// reached under two of the names. One database, nothing to say.
func TestCatalogFromImage_OneApkDatabaseUnderTwoNames(t *testing.T) {
	img := &source.Image{Layers: []source.Layer{statusDLayer(t,
		p4Entry{name: osReleasePath, body: osReleaseAlpine319},
		p4Entry{name: "lib", link: "usr/lib"},
		p4Entry{name: apkDBPathUsrLib, body: apkOneRecord},
	)}}
	if names, _ := namesOf(t, img); len(names) != 1 || len(img.Unresolved()) != 0 {
		t.Errorf("cataloged %v, unread %+v; want one package and none", names, img.Unresolved())
	}
}

// Under another format's inventory each apk database that holds something
// is a second package database.
func TestCatalogFromImage_TwoApkDatabasesInADebianImage(t *testing.T) {
	img := archImage(t, map[string]string{
		osReleasePath:   osReleaseDebian12Bookworm,
		dpkgDBPath:      dpkgOpensslAndGlibc,
		apkDBPath:       apkOneRecord,
		apkDBPathUsrLib: "P:tini\nV:0.19.0-r1\n\n",
	})
	if names, _ := namesOf(t, img); len(names) != 3 {
		t.Fatalf("cataloged %v, want dpkg's 3", names)
	}
	for _, p := range []string{apkDBPath, apkDBPathUsrLib} {
		if r := unreadReasonOf(img, p); r != "a second package database; the dpkg status database was read as this image's inventory and this one was not" {
			t.Errorf("%s reported as %q", p, r)
		}
	}
}
