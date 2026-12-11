package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/source"
)

// D191: a language runtime no OS package installed is said to be there.

// elfNamed is an ELF that is no Go binary, long enough to be looked at, with
// text somewhere in it.
func elfNamed(text string) []byte {
	b := append([]byte("\x7fELF"), bytes.Repeat([]byte{0}, 4096)...)
	b = append(b, text...)
	return append(b, bytes.Repeat([]byte{0}, 512)...)
}

// The caller's test: through the scan, the runtime is named on stderr, in
// the JSON record and on the table's stdout, and changes no count and no
// exit code, under the strict gate too.
func TestRun_D191_AnUnpackagedRuntimeIsNamed(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(),
		probeLayerEntry{name: "usr/local/bin/node", mode: 0o755, body: elfNamed("node.js/v20.12.1")}))

	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json", FailOnIncomplete: true}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, want 0: a runtime nothing judges is a statement of scope\n%s", code, errOut.String())
	}
	const line = "1 language runtime(s) not installed by an OS package were found and compared with no advisory: Node.js 20.12.1 (usr/local/bin/node)"
	if !strings.Contains(errOut.String(), "note: "+line+"\n") {
		t.Errorf("stderr lacks the note:\n%s", errOut.String())
	}
	var doc struct {
		Summary struct {
			Components   int `json:"components"`
			NotEvaluated int `json:"notEvaluated"`
		} `json:"summary"`
		InventoryScope struct {
			UnpackagedRuntimes []struct {
				Name, Version, Path string
			} `json:"unpackagedRuntimes"`
		} `json:"inventoryScope"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Components != 1 || doc.Summary.NotEvaluated != 0 {
		t.Errorf("summary = %+v, want the OS package alone and nothing not evaluated", doc.Summary)
	}
	if rs := doc.InventoryScope.UnpackagedRuntimes; len(rs) != 1 || rs[0].Name != "Node.js" || rs[0].Version != "20.12.1" || rs[0].Path != "usr/local/bin/node" {
		t.Errorf("unpackagedRuntimes = %+v", rs)
	}

	out.Reset()
	errOut.Reset()
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{}, &out, &errOut); code != 0 {
		t.Fatalf("table exit = %d\n%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "not checked: "+line+"\n") {
		t.Errorf("stdout lacks the line:\n%s", out.String())
	}
	out.Reset()
	Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "sarif"}, &out, &errOut)
	if !strings.Contains(out.String(), "Also: "+line+".") {
		t.Errorf("the SARIF scope result lacks the sentence")
	}

	// An image with none says nothing of it, and the record has no list.
	plain := filepath.Join(t.TempDir(), "plain.tar")
	writeLayeredProbeImage(t, plain, alpineLayer())
	out.Reset()
	errOut.Reset()
	Run(context.Background(), probeDB(t), "docker-archive:"+plain, Options{Output: "json"}, &out, &errOut)
	if strings.Contains(errOut.String(), "language runtime") || strings.Contains(out.String(), "unpackagedRuntimes") {
		t.Errorf("an image with no such runtime mentions one:\n%s\n%s", errOut.String(), out.String())
	}
}

// What is a runtime and what is not.
func TestProbes_D191_WhichFilesAreRuntimes(t *testing.T) {
	bbolt, err := os.ReadFile(buildLinuxBBoltBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	img := &source.Image{Layers: []source.Layer{layerWithModes(t, "sha256:one", []probeLayerEntry{
		// In a bin directory, held whole.
		{name: "usr/local/bin/node", mode: 0o755, body: elfNamed("node.js/v20.12.1")},
		{name: "usr/local/sbin/php-fpm", mode: 0o755, body: elfNamed("X-Powered-By: PHP/8.2.27")},
		{name: "usr/local/bin/php8.2", mode: 0o755, body: elfNamed("no phrase here")},
		{name: "usr/local/bin/python3.10", mode: 0o755, body: elfNamed("3.10.14")},
		// Anywhere else, read as a stream.
		{name: "opt/conda/bin/python3.12", mode: 0o755, body: elfNamed("x")},
		{name: "opt/node/bin/node", mode: 0o755, body: elfNamed("node.js/v22.1.0")},
		// Not runtimes: a script, a file with no execute bit, a Go program
		// that happens to be called node (in a bin directory and outside
		// one), other names, a library, and a link.
		{name: "usr/local/bin/php", mode: 0o755, body: append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte{' '}, 2048)...)},
		{name: "srv/app/php", mode: 0o755, body: append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte{' '}, 2048)...)},
		{name: "srv/noexec/node", mode: 0o644, body: elfNamed("node.js/v1.0.0")},
		{name: "bin/node", mode: 0o755, body: bbolt},
		{name: "srv/go/node", mode: 0o755, body: bbolt},
		{name: "usr/local/bin/nodemon", mode: 0o755, body: elfNamed("node.js/v1.0.0")},
		{name: "usr/local/bin/python2.7", mode: 0o755, body: elfNamed("x")},
		{name: "usr/local/bin/phpize", mode: 0o755, body: elfNamed("x")},
		{name: "usr/local/lib/libpython3.10.so.1.0", mode: 0o755, body: elfNamed("x")},
		{name: "usr/local/bin/python3", link: "python3.10"},
	})}}
	_, _, _, runtimes, err := catalogApplicationProbes(context.Background(), img, newFileOwners(img), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range runtimes {
		got = append(got, r.Name+" "+r.Version+" @ "+r.Path)
	}
	want := []string{
		"Python  @ opt/conda/bin/python3.12",
		"Node.js 22.1.0 @ opt/node/bin/node",
		"Node.js 20.12.1 @ usr/local/bin/node",
		"PHP  @ usr/local/bin/php8.2",
		"Python  @ usr/local/bin/python3.10",
		"PHP 8.2.27 @ usr/local/sbin/php-fpm",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("runtimes =\n  %s\nwant, in path order,\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// A version phrase is found however the stream is cut, and the first bytes
// are kept to tell an ELF.
func TestRuntimeScan(t *testing.T) {
	// The last number has two digits: cut between them, a piece ends on a
	// version that is not the whole of it (branch review: 20.12.1).
	data := append(append([]byte("\x7fELF"), bytes.Repeat([]byte{'a'}, 5000)...), []byte("node.js/v20.12.10 and later node.js/v99.0.0, and then a good deal more of the file after both of them")...)
	for _, chunk := range []int{1, 3, 7, 64, 100, 4096, len(data)} {
		s := &runtimeScan{kind: "Node.js"}
		for i := 0; i < len(data); i += chunk {
			end := i + chunk
			if end > len(data) {
				end = len(data)
			}
			if n, err := s.Write(data[i:end]); n != end-i || err != nil {
				t.Fatalf("chunk %d: Write = %d, %v", chunk, n, err)
			}
		}
		if s.result() != "20.12.10" || !isELF(s.head) {
			t.Errorf("chunk %d: version %q, head %q; want the first phrase whole and the ELF magic", chunk, s.result(), s.head)
		}
	}
	// A file that ends on its version: what was read is the answer.
	for _, chunk := range []int{1, 5, 1000} {
		s := &runtimeScan{kind: "PHP"}
		end := []byte("\x7fELF....X-Powered-By: PHP/8.2.27")
		for i := 0; i < len(end); i += chunk {
			j := i + chunk
			if j > len(end) {
				j = len(end)
			}
			s.Write(end[i:j])
		}
		if s.result() != "8.2.27" {
			t.Errorf("chunk %d: a file ending on its version read %q", chunk, s.result())
		}
	}
	s := &runtimeScan{kind: "Python"}
	s.Write([]byte("ab"))
	if s.result() != "" || isELF(s.head) {
		t.Errorf("a short file of a runtime with no phrase: version %q, head %q", s.result(), s.head)
	}
}

// A runtime an OS package installed is in the OS inventory under the
// package's name and version, and is judged there: it is not listed. The
// same file no package owns is.
func TestRun_D191_AnOSPackagesRuntimeIsNotListed(t *testing.T) {
	const apkDB = "P:busybox-binsh\nV:1.36.1-r15\nA:x86_64\no:busybox\n\n" +
		"P:nodejs\nV:20.12.1-r0\nA:x86_64\no:nodejs\nF:usr/bin\nR:node\n\n"
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, []probeLayerEntry{
		{name: osReleasePath, body: []byte(osReleaseAlpine319)},
		{name: apkDBPath, body: []byte(apkDB)},
		{name: "usr/bin/node", mode: 0o755, body: elfNamed("node.js/v20.12.1")},
		{name: "usr/bin/php", mode: 0o755, body: elfNamed("X-Powered-By: PHP/8.2.27")},
	})
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "1 language runtime(s) not installed by an OS package were found and compared with no advisory: PHP 8.2.27 (usr/bin/php)\n") {
		t.Errorf("stderr should list php and not the packaged node:\n%s", errOut.String())
	}
}

// Branch review: two images where "no OS package owns it" is not what the
// scan can say. A distroless image's packages come from dpkg's status.d,
// which lists no files, so its packaged python3.11 has no owner on record;
// and a runtime under opt/bitnami is Bitnami's own component, inventoried
// from its marker and judged by its records.
func TestRun_D191_NotListedWhereOwnershipIsUnknownOrBitnamis(t *testing.T) {
	const stanza = "Package: python3.11-minimal\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.11.2-6+deb12u4\n"
	for name, entries := range map[string][]probeLayerEntry{
		"distroless": {
			{name: osReleasePath, body: []byte("ID=debian\nVERSION_ID=\"12\"\n")},
			{name: "var/lib/dpkg/status.d/python3.11-minimal", body: []byte(stanza)},
			{name: "usr/bin/python3.11", mode: 0o755, body: elfNamed("x")},
			// Not under /usr/local either: nothing says who owns anything.
			{name: "usr/local/bin/node", mode: 0o755, body: elfNamed("node.js/v20.12.1")},
		},
		"bitnami": append(alpineLayer(),
			probeLayerEntry{name: "opt/bitnami/node/bin/node", mode: 0o755, body: elfNamed("node.js/v20.12.1")},
			probeLayerEntry{name: "opt/bitnami/php/sbin/php-fpm", mode: 0o755, body: elfNamed("X-Powered-By: PHP/8.2.27")}),
	} {
		tarPath := filepath.Join(t.TempDir(), name+".tar")
		writeLayeredProbeImage(t, tarPath, entries)
		var out, errOut bytes.Buffer
		Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut)
		if strings.Contains(errOut.String(), "language runtime") || strings.Contains(out.String(), "unpackagedRuntimes") {
			t.Errorf("%s: a runtime was listed as installed by no OS package:\n%s", name, errOut.String())
		}
	}
	// The same node on an image whose packages do list their files is listed.
	tarPath := filepath.Join(t.TempDir(), "alpine.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(),
		probeLayerEntry{name: "opt/app/bin/node", mode: 0o755, body: elfNamed("node.js/v20.12.1")}))
	var out, errOut bytes.Buffer
	Run(context.Background(), probeDB(t), "docker-archive:"+tarPath, Options{Output: "json"}, &out, &errOut)
	if !strings.Contains(errOut.String(), "Node.js 20.12.1 (opt/app/bin/node)") {
		t.Errorf("control: the unpackaged node was not listed:\n%s", errOut.String())
	}
}

// A runtime's version is read by its own phrase: a PHP build that mentions
// Node's, or the other way round, is not given the other's number.
func TestRuntimeVersion_ByItsOwnPhrase(t *testing.T) {
	data := []byte("node.js/v1.2.3 ... X-Powered-By: PHP/8.2.27 ...")
	for kind, want := range map[string]string{"Node.js": "1.2.3", "PHP": "8.2.27", "Python": "", "Ruby": ""} {
		if got := runtimeVersion(kind, data); got != want {
			t.Errorf("%s: version %q, want %q", kind, got, want)
		}
	}
}
