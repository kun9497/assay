package scancmd

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/cataloger/rpmdb"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/source"
	"github.com/kun9497/assay/internal/store"
)

// The review of 2026-12-23: apk and rpm keep one database file, so a later
// layer's `apk add` made a file the image's author had put over a package's
// the package's again, and an owned application file is left out of the
// inventory. Both databases state a digest of what they installed, and a
// file that does not have it is not theirs.

func contentDigest(h crypto.Hash, data []byte) []byte {
	w := h.New()
	w.Write(data)
	return w.Sum(nil)
}

// ownerDB is one shape of package database whose record states a digest of
// its file: distro, where it is, and how to write it. other adds a second
// package, as the transaction that rewrites the database does.
type ownerDB struct {
	name, osRelease, path, owner string
	write                        func(t *testing.T, file string, content []byte, other bool) []byte
}

func apkFileRecord(file, z, flags string) string {
	rec := "C:Q1pkgpkgpkgpkgpkgpkgpkgpkgpk=\nP:the-owner\nV:1.0-r0\nA:x86_64\no:the-owner\n"
	if flags != "" {
		rec += "f:" + flags + "\n"
	}
	rec += "F:" + path.Dir(path.Dir(file)) + "\nM:0:0:755\nF:" + path.Dir(file) + "\nR:" + path.Base(file) + "\na:0:0:755\n"
	if z != "" {
		rec += "Z:" + z + "\n"
	}
	return rec + "\n"
}

const apkOtherRecord = "P:jq\nV:1.7.1-r0\nA:x86_64\no:jq\nF:usr/bin\nR:jq\na:0:0:755\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n"

func apkOwnerDB(name, flags string, z func([]byte) string) ownerDB {
	return ownerDB{name: name, osRelease: osReleaseAlpine319, path: apkDBPath, owner: "the-owner 1.0-r0",
		write: func(t *testing.T, file string, content []byte, other bool) []byte {
			db := apkFileRecord(file, z(content), flags)
			if other {
				db += apkOtherRecord
			}
			return []byte(db)
		}}
}

func rpmOwnerDB(name string, algo int32, digest func([]byte) string) ownerDB {
	return ownerDB{name: name, osRelease: osReleaseSLES15, path: "usr/lib/sysimage/rpm/Packages.db", owner: "the-owner 1.0-1",
		write: func(t *testing.T, file string, content []byte, other bool) []byte {
			files := []string{"/" + path.Dir(file), "/" + file}
			entries := []ndbFixtureEntry{{pkgidx: 1, header: rpmHeaderWithDigests("the-owner", "1.0", "1", files, []string{"", digest(content)}, algo)}}
			if other {
				entries = append(entries, ndbFixtureEntry{pkgidx: 2, header: rpmHeaderWithDigests("jq", "1.7", "1", []string{"/usr/bin/jq"}, []string{strings.Repeat("0", 32)}, 0)})
			}
			return buildNDBFixture(t, uint32(len(entries)+1), entries)
		}}
}

func hexOf(h crypto.Hash) func([]byte) string {
	return func(b []byte) string { return hex.EncodeToString(contentDigest(h, b)) }
}

func apkSHA1(b []byte) string {
	return "Q1" + base64.StdEncoding.EncodeToString(contentDigest(crypto.SHA1, b))
}

func digestDBs() []ownerDB {
	return []ownerDB{
		apkOwnerDB("apk", "", apkSHA1),
		// apk-tools 3: twenty bytes of a SHA-256 behind the same prefix.
		apkOwnerDB("apk 3", "S", func(b []byte) string {
			return "Q1" + base64.StdEncoding.EncodeToString(contentDigest(crypto.SHA256, b)[:20])
		}),
		rpmOwnerDB("rpm, MD5 by absence", 0, hexOf(crypto.MD5)),
		rpmOwnerDB("rpm, SHA-256", 8, hexOf(crypto.SHA256)),
	}
}

func ownerVulnDB(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range []struct{ eco, name, fixed string }{
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.15.0"},
		{"PyPI", "requests", "2.32.0"},
		{"npm", "lodash", "4.17.21"},
		{"RubyGems", "rack", "2.2.4"},
		{"Packagist", "twig/twig", "3.4.3"},
		{"Go", "go.etcd.io/bbolt", "99.0.0"},
	} {
		if err := w.Put(advisory.Advisory{ID: "GHSA-ownr-0000-000" + string(rune('1'+i)), Kind: advisory.KindVulnerability, Database: "GHSA",
			Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
			Affected: []advisory.Affected{{Ecosystem: a.eco, Name: a.name,
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: a.fixed}}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {
		Ecosystems: []string{"Alpine:v3.19", "SLES:15.SP6", "Maven", "PyPI", "npm", "RubyGems", "Packagist", "Go"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

type ownerDoc struct {
	Findings []struct {
		Package struct{ Name string } `json:"package"`
	} `json:"findings"`
	Packages []struct {
		Name, Version string
		Locations     []struct {
			Path    string
			OwnedBy *struct{ Name, Version string } `json:"ownedBy"`
		}
	} `json:"packages"`
	Unread []struct{ Path, Reason string } `json:"unread"`
	Scope  struct {
		Apps []struct {
			Ecosystem string `json:"ecosystem"`
			OSOwned   *int   `json:"osOwned"`
		} `json:"applicationScope"`
		Runtimes []struct{ Path string } `json:"unpackagedRuntimes"`
	} `json:"inventoryScope"`
}

// at is what the report says of the file at p: the package located there,
// and its owner, "" for none.
func (d ownerDoc) at(p string) (pkg, owner string) {
	for _, q := range d.Packages {
		for _, l := range q.Locations {
			if l.Path == p {
				if l.OwnedBy != nil {
					owner = l.OwnedBy.Name + " " + l.OwnedBy.Version
				}
				return q.Name + " " + q.Version, owner
			}
		}
	}
	return "", ""
}

func (d ownerDoc) osOwned() int {
	n := 0
	for _, a := range d.Scope.Apps {
		if a.OSOwned != nil {
			n += *a.OSOwned
		}
	}
	return n
}

func scanOwner(t *testing.T, vulnDB string, layers ...[]probeLayerEntry) (int, ownerDoc) {
	t.Helper()
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, layers...)
	high := severity.High
	var out, errOut bytes.Buffer
	code := Run(context.Background(), vulnDB, "docker-archive:"+tarPath, Options{Output: "json", FailOn: &high, ListPackages: true}, &out, &errOut)
	var doc ownerDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("exit %d, %v\n%s", code, err, errOut.String())
	}
	return code, doc
}

// The finding's shape, through the scan, for the jar it was found with: the
// author's Log4j over the package's file, then a layer that installs
// something else and rewrites the database. The jar is in the inventory and
// its finding reported. Without the replacement the same image leaves the
// jar to its OS package, as before.
func TestRun_AReplacedJarSurvivesARewrittenPackageDatabase(t *testing.T) {
	const jarAt = "usr/share/java/log4j-core.jar"
	packaged := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.0", nil)
	author := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	vulnDB := ownerVulnDB(t)
	for _, db := range digestDBs() {
		t.Run(db.name, func(t *testing.T) {
			install := []probeLayerEntry{
				{name: osReleasePath, body: []byte(db.osRelease)},
				{name: db.path, body: db.write(t, jarAt, packaged, false)},
				{name: jarAt, body: packaged},
			}
			replace := []probeLayerEntry{{name: jarAt, body: author}}
			rewrite := []probeLayerEntry{{name: db.path, body: db.write(t, jarAt, packaged, true)}}

			code, doc := scanOwner(t, vulnDB, install, replace, rewrite)
			if pkg, owner := doc.at(jarAt); code != 1 || len(doc.Findings) != 1 || pkg != "org.apache.logging.log4j:log4j-core 2.14.1" || owner != "" || doc.osOwned() != 0 {
				t.Errorf("replaced: exit %d, %d findings, %q owned by %q, %d left to the OS; want 1, 1, the author's jar with no owner, 0",
					code, len(doc.Findings), pkg, owner, doc.osOwned())
			}
			code, doc = scanOwner(t, vulnDB, install, rewrite)
			if pkg, _ := doc.at(jarAt); code != 0 || len(doc.Findings) != 0 || pkg != "" || doc.osOwned() != 1 {
				t.Errorf("not replaced: exit %d, %d findings, %q, %d left to the OS; want 0, 0, nothing, 1", code, len(doc.Findings), pkg, doc.osOwned())
			}
		})
	}
}

// ownerKind is one kind of file an owner decides something about.
type ownerKind struct {
	name, path        string
	packaged, author  []byte
	mode              int64
	pkg               string // what the author's file is cataloged as
	labelled, runtime bool   // owned: still cataloged, with its owner / a D191 runtime
}

func ownerKinds(t *testing.T) []ownerKind {
	bin, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	bbolt := "go.etcd.io/bbolt " + repoBBoltVersion(t)
	packagedBin := append(append([]byte(nil), bin...), "as packaged"...)
	jar := func(v string) []byte { return jarWith(t, "org.apache.logging.log4j", "log4j-core", v, nil) }
	pom := func(v string) []byte { _, b := pomProps("org.apache.logging.log4j", "log4j-core", v); return b }
	pomAt, _ := pomProps("org.apache.logging.log4j", "log4j-core", "")
	twig := func(v string) []byte { return []byte(`{"packages":[{"name":"twig/twig","version":"` + v + `"}]}`) }
	return []ownerKind{
		{name: "a Java archive", path: "usr/share/java/log4j-core.jar", packaged: jar("2.14.0"), author: jar("2.14.1"), pkg: "org.apache.logging.log4j:log4j-core 2.14.1"},
		{name: "an archive outside usr", path: "opt/java/log4j-core.jar", packaged: jar("2.14.0"), author: jar("2.14.1"), pkg: "org.apache.logging.log4j:log4j-core 2.14.1"},
		{name: "an unpacked application's pom.properties", path: "usr/share/webapps/app/" + pomAt, packaged: pom("2.14.0"), author: pom("2.14.1"), pkg: "org.apache.logging.log4j:log4j-core 2.14.1"},
		{name: "one outside usr", path: "srv/app/" + pomAt, packaged: pom("2.14.0"), author: pom("2.14.1"), pkg: "org.apache.logging.log4j:log4j-core 2.14.1"},
		{name: "Python metadata", path: "usr/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA", packaged: pyMeta("requests", "2.30.0"), author: pyMeta("requests", "2.31.0"), pkg: "requests 2.31.0"},
		{name: "Python metadata elsewhere", path: "opt/venv/lib/python3.11/site-packages/requests-2.31.0.dist-info/METADATA", packaged: pyMeta("requests", "2.30.0"), author: pyMeta("requests", "2.31.0"), pkg: "requests 2.31.0"},
		{name: "a package.json outside the npm roots", path: "usr/share/app/node_modules/lodash/package.json", packaged: pj("lodash", "4.17.19"), author: pj("lodash", "4.17.20"), pkg: "lodash 4.17.20"},
		{name: "a package.json under an npm root", path: "usr/lib/node_modules/npm/node_modules/lodash/package.json", packaged: pj("lodash", "4.17.19"), author: pj("lodash", "4.17.20"), pkg: "lodash 4.17.20", labelled: true},
		{name: "a gem specification", path: d187Gem, packaged: gemSpec("rack", "2.2.2"), author: gemSpec("rack", "2.2.3"), pkg: "rack 2.2.3"},
		{name: "Composer's installed.json", path: "usr/share/app/vendor/composer/installed.json", packaged: twig("v3.3.0"), author: twig("v3.4.0"), pkg: "twig/twig v3.4.0"},
		{name: "a Go binary read as a stream", path: "usr/lib/tool/helper", mode: 0o755, packaged: packagedBin, author: bin, pkg: bbolt},
		{name: "a Go binary in a bin directory", path: "usr/bin/tool", mode: 0o755, packaged: packagedBin, author: bin, pkg: bbolt, labelled: true},
		{name: "a runtime in a bin directory", path: "usr/bin/node", mode: 0o755, packaged: elfNamed("node.js/v20.12.1"), author: elfNamed("node.js/v18.0.0"), runtime: true},
		{name: "a runtime read as a stream", path: "usr/lib/node/bin/node", mode: 0o755, packaged: elfNamed("node.js/v20.12.1"), author: elfNamed("node.js/v18.0.0"), runtime: true},
	}
}

// Every place an owner is asked for, in both databases: the author's file is
// no package's after the database is rewritten, the package's own still is.
// Then the two things the digest does not decide: a record that states none
// leaves the layer rule alone, and a file with the stated digest in a layer
// after the record is still not the package's.
func TestRun_TheDigestDecidesForEveryKindOfFile(t *testing.T) {
	vulnDB := ownerVulnDB(t)
	apk, rpm := digestDBs()[0], digestDBs()[3]
	silent := map[string]ownerDB{
		apk.name: apkOwnerDB("", "", func([]byte) string { return "" }),
		rpm.name: rpmOwnerDB("", 8, func([]byte) string { return "" }),
	}
	for _, k := range ownerKinds(t) {
		for _, db := range []ownerDB{apk, rpm} {
			t.Run(k.name+", "+db.name, func(t *testing.T) {
				file := func(body []byte) probeLayerEntry { return probeLayerEntry{name: k.path, body: body, mode: k.mode} }
				layers := func(w ownerDB, extra ...[]probeLayerEntry) [][]probeLayerEntry {
					return append([][]probeLayerEntry{{
						{name: osReleasePath, body: []byte(db.osRelease)},
						{name: db.path, body: w.write(t, k.path, k.packaged, false)},
						file(k.packaged),
					}}, extra...)
				}
				rewritten := func(w ownerDB) []probeLayerEntry {
					return []probeLayerEntry{{name: db.path, body: w.write(t, k.path, k.packaged, true)}}
				}
				check := func(when string, owned bool, doc ownerDoc) {
					t.Helper()
					if k.runtime {
						if listed := len(doc.Scope.Runtimes) == 1; listed == owned {
							t.Errorf("%s: %d unpackaged runtimes, owned should be %v", when, len(doc.Scope.Runtimes), owned)
						}
						return
					}
					pkg, owner := doc.at(k.path)
					switch {
					case !owned && (pkg == "" || owner != "" || doc.osOwned() != 0):
						t.Errorf("%s: %q owned by %q, %d left to the OS; want it cataloged with no owner", when, pkg, owner, doc.osOwned())
					case owned && k.labelled && owner != db.owner:
						t.Errorf("%s: %q owned by %q, want %q", when, pkg, owner, db.owner)
					case owned && !k.labelled && (pkg != "" || doc.osOwned() != 1):
						t.Errorf("%s: %q cataloged, %d left to the OS; want it left to the OS", when, pkg, doc.osOwned())
					}
				}

				_, doc := scanOwner(t, vulnDB, layers(db, []probeLayerEntry{file(k.author)}, rewritten(db))...)
				check("replaced", false, doc)
				if pkg, _ := doc.at(k.path); !k.runtime && (pkg != k.pkg || len(doc.Findings) == 0) {
					t.Errorf("replaced: %q with %d findings, want %q with its finding", pkg, len(doc.Findings), k.pkg)
				}
				_, doc = scanOwner(t, vulnDB, layers(db, rewritten(db))...)
				check("not replaced", true, doc)
				_, doc = scanOwner(t, vulnDB, layers(silent[db.name], []probeLayerEntry{file(k.author)}, rewritten(silent[db.name]))...)
				check("replaced under a record with no digest", true, doc)
				_, doc = scanOwner(t, vulnDB, layers(db, []probeLayerEntry{file(k.packaged)})...)
				check("the package's bytes in a later layer", false, doc)
			})
		}
	}
}

// A record spelled through the directory an image links into usr/ is held to
// its digest like any other, for a file read as a stream too: which spelling
// the record will be found by is not known while the file passes.
func TestRun_TheDigestIsComparedThroughALinkedDirectory(t *testing.T) {
	vulnDB := ownerVulnDB(t)
	jar := func(v string) []byte { return jarWith(t, "org.apache.logging.log4j", "log4j-core", v, nil) }
	// Each database asks for the content in a branch of its own.
	for _, db := range []ownerDB{digestDBs()[0], digestDBs()[3]} {
		base := []probeLayerEntry{
			{name: osReleasePath, body: []byte(db.osRelease)},
			{name: "lib", link: "usr/lib"},
			{name: "usr/lib/java/log4j-core.jar", body: jar("2.14.0")},
		}
		rewrite := []probeLayerEntry{{name: db.path, body: db.write(t, "lib/java/log4j-core.jar", jar("2.14.0"), true)}}
		if _, doc := scanOwner(t, vulnDB, base, rewrite); doc.osOwned() != 1 {
			t.Errorf("%s, control: %d left to the OS, want 1", db.name, doc.osOwned())
		}
		_, doc := scanOwner(t, vulnDB, base, []probeLayerEntry{{name: "usr/lib/java/log4j-core.jar", body: jar("2.14.1")}}, rewrite)
		if len(doc.Findings) != 1 || doc.osOwned() != 0 {
			t.Errorf("%s: %d findings, %d left to the OS; want 1, 0", db.name, len(doc.Findings), doc.osOwned())
		}
	}
}

// Two packages can state digests of two files of one base name in two
// algorithms, and a file read as a stream is hashed by its base name: in
// both, or the record in the other algorithm has nothing to compare and the
// replaced file is the package's again.
func TestRun_AStreamedFileIsHashedInEveryAlgorithmItsNameIsStatedIn(t *testing.T) {
	const md5At, shaAt = "usr/share/java/a/app.jar", "usr/share/java/b/app.jar"
	vulnDB := ownerVulnDB(t)
	packaged := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.0", nil)
	author := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	db := func(other bool) []byte {
		entries := []ndbFixtureEntry{
			{pkgidx: 1, header: rpmHeaderWithDigests("in-md5", "1.0", "1", []string{"/" + path.Dir(md5At), "/" + md5At},
				[]string{"", hexOf(crypto.MD5)(packaged)}, 0)},
			{pkgidx: 2, header: rpmHeaderWithDigests("in-sha256", "1.0", "1", []string{"/" + path.Dir(shaAt), "/" + shaAt},
				[]string{"", hexOf(crypto.SHA256)(packaged)}, 8)},
		}
		if other {
			entries = append(entries, ndbFixtureEntry{pkgidx: 3, header: rpmHeaderWithDigests("jq", "1.7", "1", []string{"/usr/bin/jq"}, []string{strings.Repeat("0", 32)}, 0)})
		}
		return buildNDBFixture(t, uint32(len(entries)+1), entries)
	}
	const dbAt = "usr/lib/sysimage/rpm/Packages.db"
	install := []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseSLES15)},
		{name: dbAt, body: db(false)},
		{name: md5At, body: packaged}, {name: shaAt, body: packaged},
	}
	rewrite := []probeLayerEntry{{name: dbAt, body: db(true)}}
	if _, doc := scanOwner(t, vulnDB, install, rewrite); doc.osOwned() != 2 || len(doc.Findings) != 0 {
		t.Fatalf("control: %d left to the OS, %d findings; want 2, 0", doc.osOwned(), len(doc.Findings))
	}
	for _, at := range []string{md5At, shaAt} {
		_, doc := scanOwner(t, vulnDB, install, []probeLayerEntry{{name: at, body: author}}, rewrite)
		if pkg, owner := doc.at(at); len(doc.Findings) != 1 || pkg != "org.apache.logging.log4j:log4j-core 2.14.1" || owner != "" || doc.osOwned() != 1 {
			t.Errorf("%s replaced: %d findings, %q owned by %q, %d left to the OS; want 1, the author's jar with no owner, 1",
				at, len(doc.Findings), pkg, owner, doc.osOwned())
		}
	}
}

// A file past the per-file limit is not hashed, so the layer rule decides
// for it alone, as before the digest was read: the replaced jar here is the
// package's again. What it is for is the entry no test can afford to write,
// 2^62 sparse bytes at a path a record names, which was read to the scan's
// deadline for its digest.
func TestRun_AFilePastThePerFileLimitIsNotHashed(t *testing.T) {
	const jarAt = "usr/share/java/log4j-core.jar"
	packaged := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.0", nil)
	author := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	vulnDB := ownerVulnDB(t)
	db := digestDBs()[0]
	install := []probeLayerEntry{
		{name: osReleasePath, body: []byte(db.osRelease)},
		{name: db.path, body: db.write(t, jarAt, packaged, false)},
		{name: jarAt, body: packaged},
	}
	replace := []probeLayerEntry{{name: jarAt, body: author}}
	rewrite := []probeLayerEntry{{name: db.path, body: db.write(t, jarAt, packaged, true)}}
	if _, doc := scanOwner(t, vulnDB, install, replace, rewrite); doc.osOwned() != 0 || len(doc.Findings) != 1 {
		t.Fatalf("within the limit: %d left to the OS, %d findings; want 0, 1", doc.osOwned(), len(doc.Findings))
	}
	old := source.MaxFileBytes
	source.MaxFileBytes = int64(len(author)) - 1
	defer func() { source.MaxFileBytes = old }()
	_, doc := scanOwner(t, vulnDB, install, replace, rewrite)
	if pkg, _ := doc.at(jarAt); doc.osOwned() != 1 || len(doc.Findings) != 0 || pkg != "" {
		t.Errorf("past the limit: %d left to the OS, %d findings, %q; want 1, 0 and no package: the layer rule alone", doc.osOwned(), len(doc.Findings), pkg)
	}
}

// Two rpms can list one path (the two architectures of one package do). The
// file is the one's whose digest it has, whichever the database holds last;
// when it has neither's it is nobody's.
func TestRun_APathTwoPackagesListIsTheOneItsDigestNames(t *testing.T) {
	const jarAt = "usr/share/java/log4j-core.jar"
	jar := func(v string) []byte { return jarWith(t, "org.apache.logging.log4j", "log4j-core", v, nil) }
	header := func(name string, content []byte) []byte {
		return rpmHeaderWithDigests(name, "1.0", "1", []string{"/" + jarAt}, []string{hexOf(crypto.SHA256)(content)}, 8)
	}
	for _, tc := range []struct {
		name string
		file []byte
		want string
	}{
		{"the first's", jar("2.0"), "first"}, {"the last's", jar("2.1"), "last"}, {"neither's", jar("2.14.1"), ""},
	} {
		res, err := rpmdb.ReadNDB(buildNDBFixture(t, 3, []ndbFixtureEntry{
			{pkgidx: 1, header: header("first", jar("2.0"))}, {pkgidx: 2, header: header("last", jar("2.1"))}}), "SLES:15.SP6", "Packages.db")
		if err != nil {
			t.Fatal(err)
		}
		o := newFileOwners(nil)
		o.fromRPM(res, "")
		o.holds(jarAt, tc.file)
		if owner, _ := o.lookup(jarAt, ""); owner.Name != tc.want {
			t.Errorf("%s: owner %q, want %q", tc.name, owner.Name, tc.want)
		}
	}
}

// What a symbolic link leads to is not what the image has at the link's
// name, and apk's record of a link is a digest of its target: a manifest
// that is a link keeps the layer rule. A hardlink is a file, and is
// compared.
func TestRun_ALinkedManifestAndItsRecord(t *testing.T) {
	vulnDB := ownerVulnDB(t)
	const at = "usr/lib/node_modules/lodash/package.json"
	for _, tc := range []struct {
		name  string
		entry probeLayerEntry
		z     string
		want  string
	}{
		{"a symlink the package installed", probeLayerEntry{name: at, link: "/opt/shared/lodash.json"}, apkSHA1([]byte("/opt/shared/lodash.json")), "the-owner 1.0-r0"},
		{"a hardlink to the package's bytes", probeLayerEntry{name: at, link: "opt/shared/lodash.json", hard: true}, apkSHA1(pj("lodash", "4.17.20")), "the-owner 1.0-r0"},
		{"a hardlink to other bytes", probeLayerEntry{name: at, link: "opt/shared/lodash.json", hard: true}, apkSHA1(pj("lodash", "4.17.19")), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, doc := scanOwner(t, vulnDB, []probeLayerEntry{
				{name: osReleasePath, body: []byte(osReleaseAlpine319)},
				{name: apkDBPath, body: []byte(apkFileRecord(at, tc.z, ""))},
				{name: "opt/shared/lodash.json", body: pj("lodash", "4.17.20")},
				tc.entry,
			})
			if pkg, owner := doc.at(at); pkg != "lodash 4.17.20" || owner != tc.want {
				t.Errorf("%q owned by %q, want lodash owned by %q", pkg, owner, tc.want)
			}
		})
	}
}

// A hardlinked manifest outside the npm roots is read at its own name and
// compared there; a hardlinked archive has no bytes this scan reads, so the
// layer rule stands for it.
func TestRun_HardlinkedFilesAndTheirRecords(t *testing.T) {
	vulnDB := ownerVulnDB(t)
	jar := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	pomAt, pom := pomProps("org.apache.logging.log4j", "log4j-core", "2.14.1")
	for _, tc := range []struct {
		name, at        string
		body, packaged  []byte
		osOwned, unread int
	}{
		{"a manifest with other bytes", "usr/share/app/node_modules/lodash/package.json", pj("lodash", "4.17.20"), pj("lodash", "4.17.19"), 0, 0},
		{"a manifest with the package's bytes", "usr/share/app/node_modules/lodash/package.json", pj("lodash", "4.17.20"), pj("lodash", "4.17.20"), 1, 0},
		{"an archive", "usr/share/java/log4j-core.jar", jar, []byte("another archive"), 1, 0},
		{"an unpacked application with other bytes", "usr/share/app/" + pomAt, pom, []byte("another file"), 0, 0},
		{"an unpacked application with the package's bytes", "usr/share/app/" + pomAt, pom, pom, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, doc := scanOwner(t, vulnDB, []probeLayerEntry{
				{name: osReleasePath, body: []byte(osReleaseAlpine319)},
				{name: apkDBPath, body: []byte(apkFileRecord(tc.at, apkSHA1(tc.packaged), ""))},
				{name: "root/store/x", body: tc.body},
				{name: tc.at, link: "root/store/x", hard: true},
			})
			if doc.osOwned() != tc.osOwned || len(doc.Unread) != tc.unread {
				t.Errorf("%d left to the OS, unread %v; want %d, %d", doc.osOwned(), doc.Unread, tc.osOwned, tc.unread)
			}
		})
	}
}

// An archive the stream reader stops in the middle of still has its whole
// file's digest: the package's own broken archive is the OS inventory's, and
// one put over it is listed unread.
func TestRun_ADamagedArchiveIsComparedWhole(t *testing.T) {
	const at = "usr/share/java/x.jar"
	vulnDB := ownerVulnDB(t)
	tail := bytes.Repeat([]byte("z"), 200<<10)
	damaged := append([]byte("PK\x03\x04not a header"), tail...)
	other := append(append([]byte(nil), damaged...), '!')
	for _, tc := range []struct {
		name            string
		file            []byte
		osOwned, unread int
	}{{"the package's", damaged, 1, 0}, {"another", other, 0, 1}} {
		_, doc := scanOwner(t, vulnDB, []probeLayerEntry{
			{name: osReleasePath, body: []byte(osReleaseAlpine319)},
			{name: apkDBPath, body: []byte(apkFileRecord(at, apkSHA1(damaged), ""))},
			{name: at, body: tc.file},
		})
		if doc.osOwned() != tc.osOwned || len(doc.Unread) != tc.unread {
			t.Errorf("%s: %d left to the OS, unread %v; want %d, %d", tc.name, doc.osOwned(), doc.Unread, tc.osOwned, tc.unread)
		}
	}
}

// Only a file a record could name is hashed, in the algorithms the records
// that could name it state.
func TestFileOwners_Wanted(t *testing.T) {
	o := newFileOwners(nil)
	if got := o.wanted("usr/bin/tool"); len(got) != 0 {
		t.Errorf("no database: %v", got)
	}
	res, err := rpmdb.ReadNDB(buildNDBFixture(t, 4, []ndbFixtureEntry{
		{pkgidx: 1, header: rpmHeaderWithDigests("a", "1", "1", []string{"/lib/x/tool", "/opt/a/app.jar", "/usr/bin/silent", "/srv/tool"},
			[]string{strings.Repeat("a", 64), strings.Repeat("b", 64), "", strings.Repeat("e", 64)}, 8)},
		{pkgidx: 2, header: rpmHeaderWithDigests("b", "1", "1", []string{"/opt/a/app.jar", "/usr/sbin/tool"}, []string{strings.Repeat("c", 32), strings.Repeat("d", 32)}, 0)},
	}), "SLES:15.SP6", "Packages.db")
	if err != nil {
		t.Fatal(err)
	}
	o.fromRPM(res, "")
	if got := o.wanted("usr/lib/x/tool"); len(got) != 2 {
		t.Errorf("after the rpm database: %v, want what its records state", got)
	}
	if err := o.fromAPK([]byte(apkFileRecord("srv/b/app.jar", apkSHA1(nil), "")+apkOtherRecord), []pkgmeta.Package{{Name: "the-owner", Version: "1"}}, ""); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string][]crypto.Hash{
		"usr/lib/x/tool":  {crypto.MD5, crypto.SHA256},
		"lib64/x/tool":    {crypto.MD5, crypto.SHA256},
		"opt/a/app.jar":   {crypto.MD5, crypto.SHA256},
		"srv/b/app.jar":   {crypto.SHA1},
		"srv/c/app.jar":   nil, // the name alone, where no link respells it
		"usr/bin/silent":  nil,
		"bin/jq":          {crypto.SHA1},
		"usr/bin/unknown": nil,
	} {
		got := map[crypto.Hash]bool{}
		for _, h := range o.wanted(p) {
			got[h] = true
		}
		if len(got) != len(want) || len(o.wanted(p)) != len(want) {
			t.Errorf("%s: %v, want %v", p, o.wanted(p), want)
		}
		for _, h := range want {
			if !got[h] {
				t.Errorf("%s: %v, want %v", p, o.wanted(p), want)
			}
		}
	}
}

// A file no digest was taken of, or taken in another algorithm, contradicts
// nothing: the layer rule stands.
func TestFileOwners_NoContentToCompareIsTheLayerRule(t *testing.T) {
	o := newFileOwners(nil)
	if err := o.fromAPK([]byte(apkFileRecord("opt/x/y", apkSHA1([]byte("packaged")), "")), []pkgmeta.Package{{Name: "the-owner", Version: "1"}}, ""); err != nil {
		t.Fatal(err)
	}
	owned := func() bool { _, ok := o.lookup("/opt/x/y", ""); return ok }
	if !owned() {
		t.Error("nothing read: no owner")
	}
	o.content["opt/x/y"] = &fileContent{sums: map[crypto.Hash]string{crypto.SHA256: "other"}}
	if !owned() {
		t.Error("read in another algorithm: no owner")
	}
	o.holds("opt/x/y", nil)
	if owned() {
		t.Error("an empty file has the digest of the packaged one")
	}
	o.holds("opt/x/y", []byte("packaged"))
	if !owned() || !owned() {
		t.Error("the packaged bytes have no owner")
	}
}

// A layer that stops in the middle of a file fails the pass; until it does,
// what was hashed of the file is not passed off as its digest.
func TestFileOwners_AFileCutShortHasNoDigest(t *testing.T) {
	o := newFileOwners(nil)
	if err := o.fromAPK([]byte(apkFileRecord("opt/x/y", apkSHA1(nil), "")), nil, ""); err != nil {
		t.Fatal(err)
	}
	read := o.digesting(func(string, *tar.Header) func(io.Reader) ([]byte, bool) {
		return func(r io.Reader) ([]byte, bool) { return []byte("kept"), true }
	})("opt/x/y", nil)
	for _, tc := range []struct {
		r    io.Reader
		sums int
	}{
		{strings.NewReader("whole"), 1},
		{io.MultiReader(strings.NewReader("cut"), iotest.ErrReader(io.ErrUnexpectedEOF)), 0},
	} {
		kept, keep := read(tc.r)
		o.content = map[string]*fileContent{}
		if rest := o.takeSums("opt/x/y", kept); !keep || string(rest) != "kept" || len(o.content) != tc.sums {
			t.Errorf("kept %q (%v), %d files with a digest; want \"kept\" and %d", rest, keep, len(o.content), tc.sums)
		}
	}
}

// The digests a stream reader's result carries are read off that alone. A
// manifest's bytes are the image's, and one written to begin like such a
// result, with the package's own digest in it, is what its bytes say.
func TestRun_AManifestCannotStateItsOwnDigest(t *testing.T) {
	const at = "usr/share/app/node_modules/lodash/package.json"
	packaged := pj("lodash", "4.17.19")
	forged := append([]byte(sumsTag), 1, byte(crypto.SHA1))
	forged = append(append(forged, contentDigest(crypto.SHA1, packaged)...), pj("lodash", "4.17.20")...)
	_, doc := scanOwner(t, ownerVulnDB(t), []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkFileRecord(at, apkSHA1(packaged), ""))},
		{name: at, body: forged},
	})
	if pkg, _ := doc.at(at); doc.osOwned() != 0 || pkg != "" {
		t.Errorf("%d left to the OS and %q cataloged; want neither: the file is not the package's, and is no JSON", doc.osOwned(), pkg)
	}
}

// Every name of one install is held to the record of that name: a second
// link to the author's directory, where a package's own once was.
func TestRun_TheOtherNameOfAnInstallIsCompared(t *testing.T) {
	const second = "usr/lib/node_modules/lodash2/package.json"
	for name, tc := range map[string]struct {
		recorded []byte
		owner    string
	}{"other bytes": {pj("lodash", "4.17.19"), ""}, "the same": {pj("lodash", "4.17.20"), "the-owner 1.0-r0"}} {
		_, doc := scanOwner(t, ownerVulnDB(t), []probeLayerEntry{
			{name: osReleasePath, body: []byte(osReleaseAlpine319)},
			{name: apkDBPath, body: []byte(apkFileRecord(second, apkSHA1(tc.recorded), ""))},
			{name: "opt/mine/lodash/package.json", body: pj("lodash", "4.17.20")},
			{name: "usr/lib/node_modules/lodash1", link: "/opt/mine/lodash"},
			{name: "usr/lib/node_modules/lodash2", link: "/opt/mine/lodash"},
		})
		if pkg, owner := doc.at(second); pkg != "lodash 4.17.20" || owner != tc.owner {
			t.Errorf("%s: %q owned by %q, want lodash owned by %q", name, pkg, owner, tc.owner)
		}
	}
}
