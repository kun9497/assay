package scancmd

import (
	"strings"
	"testing"
)

// A journal dpkg refuses does not take the inventory from a status file that
// holds packages: both facts are said, and status is read.
func TestRun_ARefusedJournalKeepsAStatusWithPackages(t *testing.T) {
	code, doc, stderr := scanTwoDB(t, "Debian:12", "tini", map[string]string{
		osReleasePath:               osReleaseDebian12Bookworm,
		dpkgDBPath:                  stanzaOf("tini", "0.19.0-1"),
		dpkgUpdatesDir + "/0000001": stanzaOf("curl", "7.88.1-10"),
		statusDLibc6:                stanzaOf("libc6", "2.36-9"),
	}, Options{FailOnIncomplete: true})
	if code != 2 || doc.Summary.Components != 1 || len(doc.Findings) != 1 || len(doc.Unread) != 2 {
		t.Errorf("exit %d, %d packages, %d findings, unread %+v; want 2, tini and its finding, two entries\n%s", code, doc.Summary.Components, len(doc.Findings), doc.Unread, stderr)
	}
}

// Where neither of two databases holds a package that reads, the first
// stands and the scan fails for what is wrong with it, naming the other
// when that one did not read.
func TestRun_NoneOfTwoDatabasesHoldsAPackage(t *testing.T) {
	long := "X: " + strings.Repeat("a", tooLongLine)
	for name, tc := range map[string]struct {
		eco, release string
		files        map[string]string
		want         []string
	}{
		"dpkg: status does not read, status.d has no package": {"Debian:12", osReleaseDebian12Bookworm,
			map[string]string{dpkgDBPath: long, dpkgStatusDir + "/tini.md5sums": "d41d8 usr/bin/tini\n"},
			[]string{"error: parse " + dpkgDBPath + ":"}},
		"dpkg: status is empty, one stanza of status.d does not read": {"Debian:12", osReleaseDebian12Bookworm,
			map[string]string{dpkgDBPath: "", statusDLibc6: stanzaOf("libc6", "2.36-9"), statusDLibssl3: long},
			[]string{"error: no supported package database found", "not resolved: " + dpkgStatusDir + " (a second dpkg database, which could not be read ("}},
		"apk: the first does not read, the second has no package": {"Alpine:v3.19", osReleaseAlpine319,
			map[string]string{apkDBPath: long, apkDBPathUsrLib: "C:Q1abc\n\n"},
			[]string{"error: parse " + apkDBPath + ":"}},
		"apk: the first is empty, the second does not read": {"Alpine:v3.19", osReleaseAlpine319,
			map[string]string{apkDBPath: "", apkDBPathVarLib: long},
			[]string{"error: no supported package database found", "not resolved: " + apkDBPathVarLib + " (a second apk database, which could not be read ("}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.files[osReleasePath] = tc.release
			code, _, stderr := scanTwoDB(t, tc.eco, "openssl", tc.files, Options{})
			if code != 2 {
				t.Errorf("exit %d, want 2", code)
			}
			for _, w := range tc.want {
				if !strings.Contains(stderr, w) {
					t.Errorf("stderr does not say %q:\n%.1500s", w, stderr)
				}
			}
		})
	}
}
