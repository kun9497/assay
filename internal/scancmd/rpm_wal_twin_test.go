package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/report"
)

// Crosscheck of 2026-12-28, item 3. An rpmdb.sqlite is two files where a
// write-ahead log stands beside it, and two databases were taken for one
// when the main files alone were equal: a package only the log held was in
// no inventory and no list, exit 0 under --fail-on-incomplete, whichever of
// the two places had the log.
func TestRun_TwoRPMDatabasesThatDifferInTheirLogAlone(t *testing.T) {
	const sys, vlr, wal = "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite", "-wal"
	main, log := fixtureBytes(t, rpmWALFixture), fixtureBytes(t, rpmWALSidecar)
	full := fixtureBytes(t, "../cataloger/rpmdb/testdata/rpmdb-wal-checkpointed.sqlite")
	bdb := fixtureBytes(t, "../cataloger/rpmdb/testdata/Packages")
	db := vexDB(t, "Red Hat:9", vexAdv{"RHSA-2031:0101", "CVE-2031-0101", "no-such-package", "99.0-1"})
	for _, tc := range []struct {
		name     string
		files    map[string]string
		links    map[string]string // symbolic, target from the image's root
		exit     int
		packages int
		unread   string
		reason   string
	}{
		{"the log beside the first", map[string]string{sys: main, sys + wal: log, vlr: main}, nil, 2, 2, sys, "write-ahead log"},
		{"the log beside the second", map[string]string{sys: main, vlr: main, vlr + wal: log}, nil, 2, 2, vlr, "write-ahead log"},
		// The checkpointed copy is the inventory whichever place it is in.
		{"checkpointed second", map[string]string{sys: main, sys + wal: log, vlr: full}, nil, 2, 3, sys, "write-ahead log"},
		{"checkpointed first", map[string]string{sys: full, vlr: main, vlr + wal: log}, nil, 2, 3, vlr, "write-ahead log"},
		// A log of no frames holds nothing the main file does not: one
		// database, as two files without a log are.
		{"an empty log beside one", map[string]string{sys: full, vlr: full, vlr + wal: ""}, nil, 0, 3, "", ""},
		{"a log header and no frames", map[string]string{sys: full, sys + wal: log[:32], vlr: full}, nil, 0, 3, "", ""},
		{"no log at all", map[string]string{sys: full, vlr: full}, nil, 0, 3, "", ""},
		// The reader is chosen by the file's name, so the same bytes under
		// another backend's do not read there: the name that reads is the
		// inventory, and nothing is lost with the other.
		{"another backend's name", map[string]string{vlr: bdb, "var/lib/rpm/Packages": bdb}, nil, 0, 6, "", ""},
		{"another backend's name, a link", map[string]string{"var/lib/rpm/Packages": bdb}, map[string]string{sys: "/var/lib/rpm/Packages"}, 0, 6, "", ""},
		// One file under two names, by the directory link relocated images have.
		{"a link to the directory", map[string]string{sys: full}, map[string]string{"var/lib/rpm": "../../usr/lib/sysimage/rpm"}, 0, 3, "", ""},
		{"a link to the file", map[string]string{sys: full}, map[string]string{vlr: "/" + sys}, 0, 3, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries := []p4Entry{{name: osReleasePath, body: osReleaseRHEL9}}
			for _, n := range sortedNames(tc.files) {
				entries = append(entries, p4Entry{name: n, body: tc.files[n]})
			}
			for _, n := range sortedNames(tc.links) {
				entries = append(entries, p4Entry{name: n, link: tc.links[n]})
			}
			var out, errOut bytes.Buffer
			code := Run(context.Background(), db, pyLayeredImage(t, entries),
				Options{Output: "json", ListPackages: true, FailOnIncomplete: true}, &out, &errOut)
			var doc report.Document
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("exit %d, %v\n%s", code, err, errOut.String())
			}
			if code != tc.exit || doc.Summary.Components != tc.packages {
				t.Errorf("exit %d, %d components; want %d, %d\n%s", code, doc.Summary.Components, tc.exit, tc.packages, errOut.String())
			}
			if tc.unread == "" {
				if len(doc.Unread) != 0 {
					t.Errorf("unread = %+v, want none", doc.Unread)
				}
				return
			}
			if len(doc.Unread) != 1 || doc.Unread[0].Path != tc.unread || !strings.Contains(doc.Unread[0].Reason, tc.reason) {
				t.Errorf("unread = %+v, want %s for its %s", doc.Unread, tc.unread, tc.reason)
			}
		})
	}
}

// One database with a log, under both names, beside an older format that
// reads: it is one database not read, and is listed once.
func TestCatalogFromImage_OneLoggedDatabaseUnderTwoNamesIsListedOnce(t *testing.T) {
	main, log := fixtureBytes(t, rpmWALFixture), fixtureBytes(t, rpmWALSidecar)
	img := rpmImage(t, map[string]string{
		osReleasePath:                           osReleaseRHEL9,
		"usr/lib/sysimage/rpm/rpmdb.sqlite":     main,
		"usr/lib/sysimage/rpm/rpmdb.sqlite-wal": log,
		"var/lib/rpm/rpmdb.sqlite":              main,
		"var/lib/rpm/rpmdb.sqlite-wal":          log,
		"var/lib/rpm/Packages":                  fixtureBytes(t, filepath.Join("..", "cataloger", "rpmdb", "testdata", "Packages")),
	})
	if _, stats, _, err := catalogFromImage(context.Background(), "test-image", img); err != nil || stats.Cataloged == 0 {
		t.Fatalf("%d cataloged, %v; want the BerkeleyDB's packages", stats.Cataloged, err)
	}
	if un := img.Unresolved(); len(un) != 1 || un[0].Path != "usr/lib/sysimage/rpm/rpmdb.sqlite" {
		t.Errorf("not read = %+v, want the logged database once", un)
	}
}
