package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/source"
)

// Second review round, os-inventory-1 and hostile-input-2. An image can
// carry both of dpkg's databases: the first that holds a package is read and
// the other is said when it holds something (findRPMDB's rule).

const (
	statusDLibssl3 = dpkgStatusDir + "/libssl3"
	statusDLibc6   = dpkgStatusDir + "/libc6"
	tooLongLine    = 16<<20 + 1 // one byte past the longest line a dpkg file may hold
)

func scanTwoDB(t *testing.T, eco, pkg string, files map[string]string, opts Options) (int, report.Document, string) {
	t.Helper()
	db := vexDB(t, eco, vexAdv{"TEST-2031-0101", "CVE-2031-0101", pkg, "99.0-r1"})
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeImageTar(t, tarPath, files)
	opts.Output = "json"
	var out, errOut bytes.Buffer
	code := Run(context.Background(), db, "docker-archive:"+tarPath, opts, &out, &errOut)
	var doc report.Document
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
	}
	return code, doc, errOut.String()
}

func TestRun_TwoDpkgDatabases(t *testing.T) {
	const notInstalled = "Package: gone\nStatus: deinstall ok config-files\nArchitecture: all\nVersion: 1.0\n\n"
	statusD := map[string]string{
		statusDLibssl3: stanzaOf("libssl3", "3.0.17-1~deb12u2"),
		statusDLibc6:   stanzaOf("libc6", "2.36-9+deb12u10"),
	}
	const (
		held   = "a second dpkg database holding "
		broken = "a second dpkg database, which could not be read ("
	)
	for name, tc := range map[string]struct {
		files      map[string]string // beside os-release
		withDir    bool              // and statusD
		packages   int
		findings   int // on libssl3
		unread     string
		reason     string
		reasonTail string
	}{
		"status.d alone": {nil, true, 2, 1, "", "", ""},
		"status alone":   {map[string]string{dpkgDBPath: stanzaOf("tini", "0.19.0-1")}, false, 1, 0, "", "", ""},
		"both hold packages": {map[string]string{dpkgDBPath: stanzaOf("tini", "0.19.0-1")}, true, 1, 0,
			dpkgStatusDir, held + "2 package record(s)", "the one at " + dpkgDBPath + " was read as this image's inventory and this one was not"},
		"an empty status":               {map[string]string{dpkgDBPath: ""}, true, 2, 1, "", "", ""},
		"a status of blank lines":       {map[string]string{dpkgDBPath: "\n\n"}, true, 2, 1, "", "", ""},
		"a status of removed packages":  {map[string]string{dpkgDBPath: notInstalled}, true, 2, 1, "", "", ""},
		"a status that does not read":   {map[string]string{dpkgDBPath: "X: " + strings.Repeat("a", tooLongLine)}, true, 2, 1, dpkgDBPath, broken, "the one at " + dpkgStatusDir + " was read as this image's inventory"},
		"a status whose journal has it": {map[string]string{dpkgDBPath: "", dpkgUpdatesDir + "/0001": stanzaOf("tini", "0.19.0-1")}, true, 1, 0, dpkgStatusDir, held + "2 package record(s)", ""},
		"an empty status, a journal dpkg refuses": {map[string]string{dpkgDBPath: "", dpkgUpdatesDir + "/0000001": stanzaOf("tini", "0.19.0-1")}, true, 2, 1,
			dpkgDBPath, broken + "dpkg journal entry", ""},
		"status.d with no package": {map[string]string{dpkgDBPath: stanzaOf("tini", "0.19.0-1"), dpkgStatusDir + "/tini.md5sums": "d41d8 usr/bin/tini\n"}, false, 1, 0, "", "", ""},
		"status.d that does not read": {map[string]string{dpkgDBPath: stanzaOf("tini", "0.19.0-1"), statusDLibc6: "X: " + strings.Repeat("a", tooLongLine)}, false, 1, 0,
			dpkgStatusDir, broken, "the one at " + dpkgDBPath + " was read as this image's inventory"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{osReleasePath: osReleaseDebian12Bookworm}
			for p, b := range tc.files {
				files[p] = b
			}
			if tc.withDir {
				for p, b := range statusD {
					files[p] = b
				}
			}
			code, doc, stderr := scanTwoDB(t, "Debian:12", "libssl3", files, Options{FailOnIncomplete: true})
			wantCode := 0
			if tc.unread != "" {
				wantCode = 2
			}
			if code != wantCode || doc.Summary.Components != tc.packages || len(doc.Findings) != tc.findings {
				t.Errorf("exit %d, %d packages, %d findings; want %d, %d, %d\n%s", code, doc.Summary.Components, len(doc.Findings), wantCode, tc.packages, tc.findings, stderr)
			}
			checkOneUnread(t, doc, tc.unread, tc.reason, tc.reasonTail)
		})
	}
}

// checkOneUnread: exactly the one database is listed, or none.
func checkOneUnread(t *testing.T, doc report.Document, path, reason, tail string) {
	t.Helper()
	if path == "" {
		if len(doc.Unread) != 0 {
			t.Errorf("unread = %+v, want none", doc.Unread)
		}
		return
	}
	if len(doc.Unread) != 1 || doc.Unread[0].Path != path || !strings.HasPrefix(doc.Unread[0].Reason, reason) || !strings.HasSuffix(doc.Unread[0].Reason, tail) {
		t.Errorf("unread = %+v, want %s: %s ... %s", doc.Unread, path, reason, tail)
	}
}

// Under an rpm inventory both of dpkg's databases are second databases, and
// each that holds something is named as one.
func TestCatalogFromImage_TwoDpkgDatabasesInAnRpmImage(t *testing.T) {
	img := archImage(t, map[string]string{
		osReleasePath:              osReleaseRHEL9,
		"var/lib/rpm/rpmdb.sqlite": string(fixtureBytes(t, rpmFixture)),
		dpkgDBPath:                 dpkgOpensslAndGlibc,
		statusDLibc6:               stanzaOf("libc6", "2.36-9"),
	})
	if names, types := namesOf(t, img); len(names) != 6 || !types["rpm"] {
		t.Fatalf("cataloged %v, want the rpmdb's 6", names)
	}
	for _, p := range []string{dpkgDBPath, dpkgStatusDir} {
		if r := unreadReasonOf(img, p); r != "a second package database; the rpm database was read as this image's inventory and this one was not" {
			t.Errorf("%s reported as %q", p, r)
		}
	}
	if n := len(img.Unresolved()); n != 2 {
		t.Errorf("%d paths unread, want 2: %+v", n, img.Unresolved())
	}
}

// Links where stanzas should be are stanzas this build does not read.
func TestCatalogFromImage_LinksInASecondStatusDAreReported(t *testing.T) {
	img := &source.Image{Layers: []source.Layer{statusDLayer(t,
		p4Entry{name: osReleasePath, body: osReleaseDebian12Bookworm},
		p4Entry{name: dpkgDBPath, body: stanzaOf("tini", "0.19.0-1")},
		p4Entry{name: statusDLibc6, link: "/opt/libc6"},
	)}}
	if names, _ := namesOf(t, img); len(names) != 1 || names[0] != "tini" {
		t.Fatalf("cataloged %v, want tini", names)
	}
	if r := unreadReasonOf(img, dpkgStatusDir); !strings.HasPrefix(r, "a second dpkg database holding 1 package record(s)") {
		t.Errorf("status.d reported as %q", r)
	}
}

// What the look costs, in layer opens: every pass opens each layer once. A
// Debian image with no status.d is read in the 5 it was read in before both
// databases were looked for; one that has the directory pays one more.
func TestCatalogFromImage_NoPassForAnAbsentStatusD(t *testing.T) {
	opens := func(files map[string]string) int {
		img := archImage(t, files)
		n, open := 0, img.Layers[0].Open
		img.Layers[0].Open = func() (io.ReadCloser, error) { n++; return open() }
		namesOf(t, img)
		return n
	}
	debian := map[string]string{osReleasePath: osReleaseDebian12Bookworm, dpkgDBPath: dpkgOpensslAndGlibc}
	base := opens(debian)
	debian[dpkgStatusDir+".old/libc6"] = stanzaOf("libc6", "2.36-9")
	if n := opens(debian); n != base {
		t.Errorf("layer opens with a status.d.old: %d, want %d", n, base)
	}
	debian[statusDLibc6] = stanzaOf("libc6", "2.36-9")
	both := opens(debian)
	if base != 5 || both != 6 {
		t.Errorf("layer opens: %d without a status.d, %d with one; want 5 and 6", base, both)
	}
}

func statusDLayer(t *testing.T, es ...p4Entry) source.Layer {
	raw := p4Tar(t, es...)
	return source.Layer{DiffID: "sha256:x", Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }}
}
