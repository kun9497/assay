package scancmd

import (
	"fmt"
	"strings"
	"testing"
)

// longName is a path of n bytes, "a/" over and over, that ends in tail.
func longName(n int, tail string) string {
	s := strings.Repeat("a/", (n-len(tail))/2) + tail
	if len(s) < n {
		s = "b" + s
	}
	return s
}

// longTarget is a link target of n bytes that leads to the file at final,
// a name from the image's root: "/" , "a/../" over and over, "./" to fill.
func longTarget(n int, final string) string {
	fill := n - 1 - len(final)
	s := "/" + strings.Repeat("a/../", fill/5)
	if fill%5%2 == 1 { // an odd remainder: one "/" more
		s += "/"
	}
	return s + strings.Repeat("./", fill%5/2) + final
}

const longNamesPath = "(entries with very long names)"

const (
	oneLongName    = "1 entry in this image's layers has a name longer than 4096 bytes, the longest path Linux opens, and was not looked at"
	threeLongNames = "3 entries in this image's layers have names longer than 4096 bytes, the longest path Linux opens, and were not looked at"
)

// Second review round, hostile-input-4. archive/tar allows a name of about a
// mebibyte, and every walk over a name's ancestors was quadratic in it: one
// entry called "a/" 80,000 times took 28.9 seconds. An entry whose name is
// past 4,096 bytes is passed over, counted and listed unread, once for the
// image; one at the limit is read as ever.
func TestRun_EntriesWithVeryLongNames(t *testing.T) {
	manifest := []byte(`{"name":"minimatch","version":"3.0.4"}`)
	const tail = "node_modules/minimatch/package.json"
	at, past := longName(4096, tail), longName(4097, tail)
	if len(at) != 4096 || len(past) != 4097 {
		t.Fatalf("fixture: %d and %d bytes", len(at), len(past))
	}
	for name, tc := range map[string]struct {
		layers   [][]probeLayerEntry
		findings int
		unread   string
	}{
		"at the limit": {[][]probeLayerEntry{{{name: at, body: manifest}}}, 1, ""},
		"one past it":  {[][]probeLayerEntry{{{name: past, body: manifest}}}, 0, oneLongName},
		"a directory, a link and a file in two layers": {[][]probeLayerEntry{
			{{name: longName(5000, "dir"), dir: true}, {name: longName(6000, "link"), link: "x"}, {name: "app/" + tail, body: manifest}},
			{{name: longName(40000, "f"), body: []byte("x")}},
		}, 1, threeLongNames},
		// What is measured is the name in the image, not its spelling.
		"a short name spelled long": {[][]probeLayerEntry{{{name: strings.Repeat("./", 2100) + "app/" + tail, body: manifest}}}, 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			for _, strict := range []bool{false, true} {
				code, doc, stderr := scanD183(t, Options{FailOnIncomplete: strict}, append([][]probeLayerEntry{alpineLayer()}, tc.layers...)...)
				wantCode := 0
				if strict && tc.unread != "" {
					wantCode = 2
				}
				if code != wantCode || len(doc.Findings) != tc.findings {
					t.Errorf("strict %v: exit %d, %d findings; want %d, %d\n%.2000s", strict, code, len(doc.Findings), wantCode, tc.findings, stderr)
				}
				if tc.unread == "" {
					if len(doc.Unread) != 0 || strings.Contains(stderr, "not read: ") {
						t.Errorf("unread = %.500v, want none\n%.2000s", doc.Unread, stderr)
					}
					continue
				}
				if len(doc.Unread) != 1 || doc.Unread[0].Path != longNamesPath || doc.Unread[0].Reason != tc.unread {
					t.Errorf("unread = %.500v, want %s: %s", doc.Unread, longNamesPath, tc.unread)
				}
				if n := strings.Count(stderr, "not read: "+longNamesPath+" ("+tc.unread+")\n"); n != 1 {
					t.Errorf("stderr says it %d times, want once\n%.2000s", n, stderr)
				}
			}
		})
	}
}

func longLinkReason(n int) string {
	return fmt.Sprintf("a link whose target is %d bytes long, past the 4095 Linux allows, so it was not followed", n)
}

// The other half: a target is resolved a component at a time, and one of
// "a/../" 16,000 times took 12.4 seconds. symlink() refuses a target past
// 4,095 bytes, so no container has such a link: it does not resolve, and
// says so as a chain past forty links does. A target at the limit is
// followed as ever.
func TestRun_ALinkTargetNoLinuxHasIsNotFollowed(t *testing.T) {
	const real = "opt/release"
	for name, tc := range map[string]struct {
		link, to string // the link entry and the file it leads to
		size     int
		hard     bool
		unread   string // "" when the link is followed
	}{
		"at the limit":              {osReleasePath, real, 4095, false, ""},
		"one past it":               {osReleasePath, real, 4096, false, osReleasePath},
		"a hardlink":                {osReleasePath, real, 4096, true, osReleasePath},
		"far past it":               {osReleasePath, real, 40001, false, osReleasePath},
		"at a directory on the way": {"etc", "srv/etc", 4096, false, osReleasePath},
		"a directory, at the limit": {"etc", "srv/etc", 4095, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			target := longTarget(tc.size, tc.to)
			if len(target) != tc.size {
				t.Fatalf("fixture: a target of %d bytes", len(target))
			}
			body := tc.to
			if tc.link == "etc" {
				body += "/os-release"
			}
			entries := []probeLayerEntry{{name: "a", dir: true}, {name: body, body: []byte(osReleaseAlpine319)},
				{name: tc.link, link: target, hard: tc.hard}, {name: apkDBPath, body: []byte(apkOneRecord)}}
			_, doc, stderr := scanD183(t, Options{}, entries)
			got := map[string]string{}
			for _, u := range doc.Unread {
				got[u.Path] = u.Reason
			}
			if tc.unread == "" {
				if len(got) != 0 || doc.Summary.NotEvaluated != 0 {
					t.Errorf("unread %.500v, %d not evaluated; want none of either\n%.2000s", got, doc.Summary.NotEvaluated, stderr)
				}
				return
			}
			if got[tc.unread] != longLinkReason(tc.size) || doc.Summary.NotEvaluated != 1 {
				t.Errorf("unread %.500v, %d not evaluated; want the one package and %s: %s\n%.2000s", got, doc.Summary.NotEvaluated, tc.unread, longLinkReason(tc.size), stderr)
			}
			if len(stderr) > 8<<10 {
				t.Errorf("stderr is %d bytes: the target is in it", len(stderr))
			}
		})
	}
}

// The npm link rules resolve targets of their own (resolveNpmLinks). A link
// there no container has leaves what it stands for unread, whatever kind of
// name it is at, and never reads what stands beside it.
func TestRun_NpmLinksWithATargetNoLinuxHas(t *testing.T) {
	const root = "usr/lib/node_modules"
	manifest := []byte(`{"name":"minimatch","version":"3.0.4"}`)
	long := longTarget(4096, "opt/x")
	reason := longLinkReason(4096)
	rootReason := "npm root or one of its parent directories is behind " + reason + "; the packages behind it are not enumerated"
	for name, tc := range map[string]struct {
		entries []probeLayerEntry
		unread  string
		reason  string
	}{
		"a package directory": {[]probeLayerEntry{{name: root + "/x", link: long}}, root + "/x/package.json", reason},
		"a manifest":          {[]probeLayerEntry{{name: root + "/x/package.json", link: long}}, root + "/x/package.json", reason},
		"a hardlinked manifest": {[]probeLayerEntry{{name: root + "/x/package.json", link: long, hard: true}},
			root + "/x/package.json", reason},
		"a scope": {[]probeLayerEntry{{name: root + "/@s", link: long}}, root + "/@s", reason},
		"a root":  {[]probeLayerEntry{{name: root, link: long}}, root, rootReason},
		"above a root": {[]probeLayerEntry{{name: "usr/local/lib", link: long}}, "usr/local/lib/node_modules",
			rootReason},
		// Listed at the root's name, and not again where the root is.
		"in a root moved elsewhere": {[]probeLayerEntry{{name: "usr/local/lib", link: "/opt/moved"}, {name: "opt/moved/node_modules/x", link: long}},
			"usr/local/lib/node_modules/x/package.json", reason},
		"a hop of a package's link": {[]probeLayerEntry{{name: root + "/x", link: "hop/x"}, {name: root + "/hop", link: long}},
			root + "/x/package.json", `npm package link to "hop/x" is behind ` + reason + "; nothing was read"},
		"a hop of a manifest's link": {[]probeLayerEntry{{name: root + "/x/package.json", link: "../hop/x.json"}, {name: root + "/hop", link: long}},
			root + "/x/package.json", `npm package link to "../hop/x.json" is behind ` + reason + "; nothing was read"},
		"the manifest a package's link leads to": {[]probeLayerEntry{{name: root + "/x", link: "p/res"}, {name: root + "/p/res/package.json", link: long}},
			root + "/x/package.json", `npm package link to "p/res" does not resolve to a package.json the probe can read (missing, or behind a link outside the npm roots and the top-level layout links)`},
		"a manifest linked to a hardlink": {[]probeLayerEntry{{name: root + "/x/package.json", link: "../p/res/package.json"}, {name: root + "/p/res/package.json", link: long, hard: true}},
			root + "/x/package.json", `npm package link to "../p/res/package.json" is behind ` + reason + "; nothing was read"},
		"a link that stands for no package": {[]probeLayerEntry{{name: root + "/x/res/data", link: long}}, "", ""},
		"a hardlink anywhere": {[]probeLayerEntry{{name: "srv/node_modules/x/package.json", link: long, hard: true}},
			"srv/node_modules/x/package.json", reason},
	} {
		t.Run(name, func(t *testing.T) {
			// The manifest beside the links: a root's own, no install.
			beside := []probeLayerEntry{{name: root + "/package.json", body: manifest}, {name: root + "/@s/package.json", body: manifest}}
			if tc.unread == root || tc.unread == root+"/@s" {
				beside = nil
			}
			code, doc, stderr := scanD183(t, Options{FailOnIncomplete: true}, append(append(alpineLayer(), beside...), tc.entries...))
			if tc.unread == "" {
				if code != 0 || len(doc.Unread) != 0 {
					t.Errorf("exit %d, unread %.900v; want 0 and none", code, doc.Unread)
				}
				return
			}
			if code != 2 || len(doc.Findings) != 0 {
				t.Errorf("exit %d, %d findings; want 2 and none\n%.2000s", code, len(doc.Findings), stderr)
			}
			found, npm := "", ""
			for _, u := range doc.Unread {
				if u.Path == tc.unread {
					found = u.Reason
				} else if strings.HasPrefix(u.Path, "opt/moved/") {
					t.Errorf("%s is listed as well", u.Path)
				}
			}
			for _, a := range doc.InventoryScope.ApplicationScope {
				if a.Ecosystem == "npm" {
					npm = a.State
				}
			}
			if found != tc.reason || npm != "partial" {
				t.Errorf("unread %.900v, npm %q; want %s: %s, and partial", doc.Unread, npm, tc.unread, tc.reason)
			}
		})
	}
}
