package scancmd

import (
	"slices"
	"testing"
)

// Review of 2026-12-23, inv-F1 and the stale half of inv-F2. An upper layer
// replaced a database's parent directory by a link, so what a lower layer
// held under it is not in the image. dpkg's status, asked for by name, was
// read through the link; what is collected by directory was still read from
// the replaced copy. What is behind the link is not collected: an image whose
// only database is there says it has none (the pacman row).
func TestRun_ADatabaseDirectoryReplacedByALink(t *testing.T) {
	debian := p4Entry{name: osReleasePath, body: osReleaseDebian12Bookworm}
	arch := p4Entry{name: osReleasePath, body: osReleaseArch}
	const moved = "usr/lib/sysimage/dpkg"
	tini, curl := stanzaArch("tini", "0.19.0-1", "amd64"), stanzaArch("curl", "7.88.1-10", "amd64")
	status := p4Entry{name: moved + "/status", body: tini}
	stale := p4Entry{name: dpkgStatusDir + "/curl", body: curl}
	link := p4Entry{name: "var/lib/dpkg", link: "../../" + moved}
	marker := func(dir, version string) p4Entry {
		return p4Entry{name: dir + "/redis/.spdx-redis.spdx", body: `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"redis",` +
			`"packages":[{"SPDXID":"SPDXRef-Package-redis","name":"redis","versionInfo":"` + version + `",` +
			`"externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:bitnami/redis@` + version + `"}]}],` +
			`"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-Package-redis"}]}`}
	}
	desc := func(dir, name, version string) p4Entry {
		return p4Entry{name: dir + "/" + name + "-" + version + "/desc", body: archDesc(name, version, name)}
	}

	for _, tc := range []struct {
		name   string
		eco    string
		layers [][]p4Entry
		want   []string // the inventory, name@version
		unread string   // the one path listed unread, "" for none
		code   int      // without --fail-on-incomplete
	}{
		{"a stale status.d under a linked var/lib/dpkg", "Debian:12",
			[][]p4Entry{{debian, stale}, {status, link}}, []string{"tini@0.19.0-1"}, "", 0},
		{"a stale status.d under a linked var", "Debian:12",
			[][]p4Entry{{debian, stale}, {{name: "var", link: "data/var"}, {name: "data/var/lib/dpkg/status", body: tini}}}, []string{"tini@0.19.0-1"}, "", 0},
		{"control: status.d in the image beside a status", "Debian:12",
			[][]p4Entry{{debian, stale}, {{name: dpkgDBPath, body: tini}}}, []string{"tini@0.19.0-1"}, dpkgStatusDir, 0},
		{"a stale journal", "Debian:12",
			[][]p4Entry{{debian, {name: dpkgDBPath, body: tini}, {name: dpkgUpdatesDir + "/0000", body: curl}}, {status, link}}, []string{"tini@0.19.0-1"}, "", 0},
		{"stale Bitnami markers", "Debian:12",
			[][]p4Entry{{debian, {name: dpkgDBPath, body: tini}, marker(bitnamiDir, "6.0.0")}, {marker("data/bitnami", "7.0.0"), {name: bitnamiDir, link: "/data/bitnami"}}}, []string{"tini@0.19.0-1"}, "", 0},
		{"a stale pacman database", "Arch:rolling",
			[][]p4Entry{{arch, desc(pacmanLocalDir, "zlib", "1.3.1-2")}, {desc("usr/lib/sysimage/pacman/local", "openssl", "3.0-1"), {name: "var/lib/pacman", link: "../../usr/lib/sysimage/pacman"}}}, nil, "", 2},
	} {
		for _, gate := range []bool{false, true} {
			code, doc, got, stderr := scanLayers(t, tc.eco, Options{FailOnIncomplete: gate}, tc.layers...)
			wantCode := tc.code
			if gate && tc.unread != "" {
				wantCode = 2
			}
			if code != wantCode {
				t.Errorf("%s, --fail-on-incomplete %v: exit %d, want %d\n%s", tc.name, gate, code, wantCode, stderr)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("%s, --fail-on-incomplete %v: inventory %v, want %v", tc.name, gate, got, tc.want)
			}
			var unread []string
			for _, u := range doc.Unread {
				unread = append(unread, u.Path)
			}
			if tc.unread == "" && len(unread) != 0 || tc.unread != "" && !slices.Equal(unread, []string{tc.unread}) {
				t.Errorf("%s, --fail-on-incomplete %v: unread %+v, want %q", tc.name, gate, doc.Unread, tc.unread)
			}
		}
	}
}
