//go:build windows

package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"golang.org/x/sys/windows"

	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/store"
)

// The e43f00f cross-check and the review of its first fix (QA 2026-12-08),
// on real files. Windows gives one name to `bill.cdx.json`, `bill.cdx.json.`
// and `bill.cdx.json `, and three files to a path under the extended-length
// prefix. A reader of a file URI opens its path one way or the other: as
// Win32 does (Python, .NET) or as written (Node).
//
// Every test here asks the same two questions of a scan, and neither is
// about how a URI is spelled:
//
//  1. Which file did the scan read? Taken from the scan's own report, not
//     from the path, so a wrong belief about Win32 cannot leak into the test.
//  2. Which file does each kind of reader open for each run-level location?
//
// A location may fail to open, when the run warns that it has none. It may
// never open a file other than the one that was read.

// extended is a path under the prefix that makes Windows take names as
// written.
func extended(p string) string { return `\\?\` + p }

// twoReaders opens a path the two ways readers do. An entry is nil when
// that reader finds nothing there.
func twoReaders(path string) map[string]os.FileInfo {
	got := map[string]os.FileInfo{"as Win32 reads it": nil, "as written": nil}
	if fi, err := os.Stat(path); err == nil {
		got["as Win32 reads it"] = fi
	}
	written := extended(path)
	if strings.HasPrefix(path, `\\`) {
		written = `\\?\UNC\` + path[2:]
	}
	if fi, err := os.Stat(written); err == nil {
		got["as written"] = fi
	}
	return got
}

// scanIdentity is what the scan's JSON report says it read: an SBOM's content
// hash, or an image's manifest digest.
func scanIdentity(t *testing.T, target string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d179DB(t), target, Options{Output: "json"}, &out, &errOut); code != 0 {
		t.Fatalf("%q: Run = %d\nstderr: %s", target, code, errOut.String())
	}
	var doc struct {
		Provenance struct {
			Target struct {
				SHA256 string `json:"sha256"`
				Image  struct {
					ManifestDigest string `json:"manifestDigest"`
				} `json:"image"`
			} `json:"target"`
		} `json:"provenance"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%q: JSON does not parse: %v", target, err)
	}
	id := doc.Provenance.Target.SHA256 + doc.Provenance.Target.Image.ManifestDigest
	if id == "" {
		t.Fatalf("%q: the report records no content identity", target)
	}
	return id
}

// sarifRunLevel scans target as SARIF and returns the locations of its
// run-level results (every result whose rule is assay's own) and stderr.
func sarifRunLevel(t *testing.T, target string) (uris []string, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d179DB(t), target, Options{Output: "sarif"}, &out, &errOut); code != 0 {
		t.Fatalf("%q: Run = %d\nstderr: %s", target, code, errOut.String())
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%q: SARIF does not parse: %v", target, err)
	}
	for _, r := range doc.Runs[0].Results {
		switch r.RuleID {
		case alpineScopeRule, "assay/not-evaluated", "assay/inventory-scope":
			if len(r.Locations) == 0 {
				uris = append(uris, "") // no location: the run must say so
				continue
			}
			uris = append(uris, r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
	}
	if len(uris) == 0 {
		t.Fatalf("%q: no run-level result to check", target)
	}
	return uris, errOut.String()
}

// uriPath is the path on this machine a run-level URI names, for a file
// target or a docker-archive: one.
func uriPath(t *testing.T, raw, cwd string) string {
	t.Helper()
	if rest, ok := strings.CutPrefix(raw, "docker-archive:"); ok {
		p, err := url.PathUnescape(rest)
		if err != nil {
			t.Fatalf("uri %q: %v", raw, err)
		}
		p = filepath.FromSlash(p)
		if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		return p
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("uri %q does not parse: %v", raw, err)
	}
	if u.Scheme == "file" && u.Host == "" && strings.HasPrefix(u.Path, "//") {
		return filepath.FromSlash(u.Path) // an empty authority in front of a UNC path
	}
	if u.Scheme == "" && !strings.HasPrefix(u.Path, "/") {
		return filepath.Join(cwd, filepath.FromSlash(u.Path)) // a placeholder lands here too
	}
	return resolveSARIFURI(t, raw, cwd)
}

// checkTarget holds the invariant for one target: no reader opens a file
// other than the one read; unless the run warned that it has no location,
// every reader opens that file.
func checkTarget(t *testing.T, target, cwd string, files map[string]string) {
	t.Helper()
	id := scanIdentity(t, target)
	readPath, ok := files[id]
	if !ok {
		t.Fatalf("%q: the scan read content %s, which is none of the files", target, id)
	}
	read, err := os.Stat(extended(readPath))
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, isFile := []byte(nil), !read.IsDir()
	if isFile {
		if wantBytes, err = os.ReadFile(extended(readPath)); err != nil {
			t.Fatal(err)
		}
	}
	uris, stderr := sarifRunLevel(t, target)
	warned := strings.Contains(stderr, "warning: SARIF results about "+target+" carry no location")
	for _, raw := range uris {
		if raw == "" {
			// No location is the safe outcome; silent, it would be a gap.
			if !warned {
				t.Errorf("%q: a result has no location and the run did not say so\nstderr: %s", target, stderr)
			}
			continue
		}
		if warned {
			t.Errorf("%q: warned that its results have no location, yet one points at %q", target, raw)
		}
		resolved := uriPath(t, raw, cwd)
		// Two streams of one file are one file to SameFile, so a file's
		// content is compared as well.
		for _, spelling := range []string{resolved, extended(resolved)} {
			if got, err := os.ReadFile(spelling); isFile && err == nil && !bytes.Equal(got, wantBytes) {
				t.Errorf("%q read %q, but uri %q opens other content at %s", target, filepath.Base(readPath), raw, spelling)
			}
		}
		for reader, fi := range twoReaders(resolved) {
			switch {
			case fi != nil && !os.SameFile(fi, read):
				t.Errorf("%q read %q, but uri %q, %s, opens another file (%s)", target, filepath.Base(readPath), raw, reader, resolved)
			case fi == nil && !warned:
				t.Errorf("%q read %q; uri %q, %s, opens nothing (%s) and the run did not say so\nstderr: %s",
					target, filepath.Base(readPath), raw, reader, resolved, stderr)
			}
		}
	}
}

// volumeNameOf is the volume-GUID root of the drive a path is on,
// `\\?\Volume{...}\`, or "" when Windows gives none.
func volumeNameOf(t *testing.T, path string) string {
	t.Helper()
	root, err := windows.UTF16PtrFromString(filepath.VolumeName(path) + `\`)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 64)
	if err := windows.GetVolumeNameForVolumeMountPoint(root, &buf[0], uint32(len(buf))); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf)
}

// targetSpellings is every way this test names the file at abs (a drive path) to
// the scan, with prefix in front of each ("", "sbom:", "docker-archive:").
func targetSpellings(t *testing.T, prefix, abs string) []string {
	t.Helper()
	name, slashed := filepath.Base(abs), filepath.ToSlash(abs)
	noDrive := strings.TrimPrefix(abs, filepath.VolumeName(abs))
	out := []string{
		name, `.\` + name, "./" + name, abs, slashed,
		extended(abs),                   // names as written
		`\\.\` + abs,                    // the device namespace: Win32 rules apply
		"//?/" + slashed,                // not the prefix: Win32 rules apply
		`\??\` + abs,                    // the NT spelling of the prefix
		filepath.VolumeName(abs) + name, // drive-relative
		noDrive,                         // rooted, no drive
		filepath.Join("..", filepath.Base(filepath.Dir(abs)), name),
	}
	if vol := volumeNameOf(t, abs); vol != "" {
		out = append(out, vol+strings.TrimPrefix(noDrive, `\`), strings.ToUpper(vol[:11])+vol[11:]+strings.TrimPrefix(noDrive, `\`))
	}
	for i := range out {
		out[i] = prefix + out[i]
	}
	return out
}

func TestRun_SARIFLocationNeverOpensAnotherFile_SBOM(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "bill.cdx.json")
	files := map[string]string{}
	// Three SBOMs with different content, written through the prefix or
	// Win32 would write all three to `plain`.
	for i, name := range []string{plain, plain + ".", plain + " "} {
		body := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`+
			`{"type":"library","name":"busybox","version":"1.36.1-r1%d","purl":"pkg:apk/alpine/busybox@1.36.1-r1%d?arch=x86_64&distro=alpine-3.19.1"},`+
			`{"type":"library","name":"noversion","purl":"pkg:npm/noversion"}]}`, i, i)
		if err := os.WriteFile(extended(name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		files[scanIdentity(t, extended(name))] = name
	}
	if len(files) != 3 {
		t.Fatalf("the three files do not read as three: %v", files)
	}
	t.Chdir(dir)

	for _, prefix := range []string{"", "sbom:"} {
		for _, abs := range []string{plain, plain + ".", plain + " "} {
			for _, target := range targetSpellings(t, prefix, abs) {
				if _, err := os.Stat(strings.TrimPrefix(target, prefix)); err != nil {
					continue // a spelling Windows does not open is not a scan
				}
				checkTarget(t, target, dir, files)
			}
		}
	}

	// The two outcomes are both reached, so neither arm above is idle: a
	// name only the prefix reaches is warned about, and a name Win32
	// rewrites is located.
	if _, stderr := sarifRunLevel(t, extended(plain+".")); !strings.Contains(stderr, "carry no location") {
		t.Errorf("a name only the prefix reaches was not warned about\nstderr: %s", stderr)
	}
	uris, stderr := sarifRunLevel(t, plain+".")
	if strings.Contains(stderr, "carry no location") || !strings.HasPrefix(uris[0], "file:///") {
		t.Errorf("a name Win32 rewrites: uri %q, stderr %s; want the file that was read, located", uris[0], stderr)
	}
	if vol := volumeNameOf(t, plain); vol != "" {
		uris, _ := sarifRunLevel(t, vol+strings.TrimPrefix(plain, filepath.VolumeName(plain)+`\`))
		if !strings.HasPrefix(uris[0], "file:///"+filepath.VolumeName(plain)) {
			t.Errorf("a volume path: uri %q, want it under the drive", uris[0])
		}
	}
	// Over SMB, where this machine shares its drive: the localhost server is
	// written with an empty authority, and a server that can be a URI host
	// as one. Both must still be the file.
	share := strings.TrimSuffix(filepath.VolumeName(plain), ":") + "$" + strings.TrimPrefix(plain, filepath.VolumeName(plain))
	for _, server := range []string{"localhost", "127.0.0.1"} {
		unc := `\\` + server + `\` + share
		if _, err := os.Stat(unc); err != nil {
			t.Logf("no administrative share to read %s through: %v", unc, err)
			continue
		}
		checkTarget(t, unc, dir, files)
		checkTarget(t, unc+".", dir, files)
		// An ordinary path on a share has a location; a warning here would
		// satisfy checkTarget and say nothing was wrong.
		if uris, stderr := sarifRunLevel(t, unc); strings.Contains(stderr, "carry no location") || !strings.HasPrefix(uris[0], "file://") {
			t.Errorf("%s: uri %q, stderr %s; want it located", unc, uris[0], stderr)
		}
	}
	// Alternate data streams: `s.cdx.json:alt` and `s.cdx.json:alt.` are two
	// contents of one file, and Win32 drops the dot of the second.
	host := filepath.Join(dir, "s.cdx.json")
	if err := os.WriteFile(host, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	streams := map[string]string{}
	for i, name := range []string{host + ":alt", host + ":alt."} {
		body := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`+
			`{"type":"library","name":"busybox","version":"1.36.1-r2%d","purl":"pkg:apk/alpine/busybox@1.36.1-r2%d?arch=x86_64&distro=alpine-3.19.1"},`+
			`{"type":"library","name":"noversion","purl":"pkg:npm/noversion"}]}`, i, i)
		if err := os.WriteFile(extended(name), []byte(body), 0o644); err != nil {
			t.Skipf("no alternate data streams here: %v", err)
		}
		streams[scanIdentity(t, "sbom:"+extended(name))] = name
	}
	if len(streams) != 2 {
		t.Fatalf("the two streams do not read as two: %v", streams)
	}
	for _, target := range []string{"sbom:" + host + ":alt.", "sbom:" + extended(host+":alt."), "sbom:" + host + ":alt", `sbom:s.cdx.json:alt.`} {
		checkTarget(t, target, dir, streams)
	}
	// A relative path with nothing odd about it stays relative.
	if uris, _ := sarifRunLevel(t, "bill.cdx.json"); uris[0] != "bill.cdx.json" {
		t.Errorf("a plain relative path: uri %q, want it unchanged", uris[0])
	}
}

func TestRun_SARIFLocationNeverOpensAnotherFile_DockerArchive(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "img.tar")
	files := map[string]string{}
	for i, name := range []string{plain, plain + ".", plain + " "} {
		tmp := filepath.Join(t.TempDir(), "image.tar")
		content := alpine319Files()
		content["etc/marker"] = fmt.Sprint(i) // a different layer, so a different manifest
		writeImageTar(t, tmp, content)
		body, err := os.ReadFile(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extended(name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		files[scanIdentity(t, "docker-archive:"+extended(name))] = name
	}
	if len(files) != 3 {
		t.Fatalf("the three archives do not read as three: %v", files)
	}
	t.Chdir(dir)
	for _, abs := range []string{plain, plain + ".", plain + " "} {
		for _, target := range targetSpellings(t, "docker-archive:", abs) {
			if _, err := os.Stat(strings.TrimPrefix(target, "docker-archive:")); err != nil {
				continue
			}
			checkTarget(t, target, dir, files)
		}
	}
	if _, stderr := sarifRunLevel(t, "docker-archive:"+extended(plain+".")); !strings.Contains(stderr, "carry no location") {
		t.Errorf("an archive only the prefix reaches was not warned about\nstderr: %s", stderr)
	}
	if uris, _ := sarifRunLevel(t, "docker-archive:img.tar"); uris[0] != "docker-archive:img.tar" {
		t.Errorf("a plain relative archive: uri %q, want it unchanged", uris[0])
	}
}

// A directory is read through its children, and Win32 keeps a trailing
// space on a segment that is not the last: the scan of `proj ` reads the
// directory `proj `, where the same name as a last segment opens `proj`. A
// directory scan has no run-level result to carry a location in these
// fixtures, so the path the location would be written from is checked
// directly, by the same two readers.
func TestCheckedLocalPath_ADirectoryIsTheOneItsChildrenAreReadFrom(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "proj")
	for i, name := range []string{plain, plain + ".", plain + " "} {
		if err := os.Mkdir(extended(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(extended(name)+`\marker`, []byte(fmt.Sprint(i)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	for _, target := range []string{plain, plain + ".", plain + " ", "proj", "proj.", "proj ", extended(plain), extended(plain + "."), extended(plain + " "), plain + `\`} {
		// What the scan reads: the directory whose child this spelling opens.
		marker, err := os.ReadFile(target + `\marker`)
		if err != nil {
			continue
		}
		read, err := os.Stat(extended([]string{plain, plain + ".", plain + " "}[marker[0]-'0']))
		if err != nil {
			t.Fatal(err)
		}
		got, named := checkedLocalPath(target, true)
		if !named {
			continue // no location: nothing can open another directory
		}
		abs := got
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(dir, got)
		} else if p, ok := report.WindowsURIPath(got); ok {
			abs = p
		}
		for reader, fi := range twoReaders(abs) {
			if fi == nil || !os.SameFile(fi, read) {
				t.Errorf("directory %q reads marker %s, but its location %q, %s, is not that directory", target, marker, got, reader)
			}
		}
	}
	// Both outcomes are reached.
	if _, named := checkedLocalPath(plain+" ", true); named {
		t.Errorf("the directory %q has a location; no path names it to a reader that drops the space", plain+" ")
	}
	// Win32 drops the dot here, so `proj.` reads `proj`, which has a name;
	// finding it takes the directory's final path.
	if got, named := checkedLocalPath(plain+".", true); !named || !strings.HasSuffix(got, `proj`) {
		t.Errorf("checkedLocalPath(%q) = %q, %v; want the directory that was read, located", plain+".", got, named)
	}
	if got, named := checkedLocalPath("proj", true); !named || got != "proj" {
		t.Errorf("checkedLocalPath(proj) = %q, %v; want it unchanged", got, named)
	}
}

// The same through Run for the two kinds of target that are directories: a
// directory scan, located by its frozen-data result, and an OCI layout,
// with and without the `@which` that picks one of its images.
func TestRun_SARIFLocationNeverOpensAnotherFile_Directories(t *testing.T) {
	frozenLocation := func(t *testing.T, db, target string) (string, bool) {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), db, target, Options{Output: "sarif"}, &out, &errOut); code != 0 {
			t.Fatalf("%q: Run = %d\nstderr: %s", target, code, errOut.String())
		}
		var s struct {
			Runs []struct {
				Results []struct {
					RuleID    string `json:"ruleId"`
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
						} `json:"physicalLocation"`
					} `json:"locations"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(out.Bytes(), &s); err != nil {
			t.Fatalf("%q: SARIF does not parse: %v", target, err)
		}
		for _, r := range s.Runs[0].Results {
			if r.RuleID == frozenDataRule || r.RuleID == "assay/inventory-scope" {
				warned := strings.Contains(errOut.String(), "carry no location")
				if len(r.Locations) == 0 {
					if !warned {
						t.Errorf("%q: a result has no location and the run did not say so", target)
					}
					return "", warned
				}
				return r.Locations[0].PhysicalLocation.ArtifactLocation.URI, warned
			}
		}
		t.Fatalf("%q: no run-level result to check\nstderr: %s", target, errOut.String())
		return "", false
	}
	// check holds the invariant for a directory: marker says which one the
	// scan's children came from.
	check := func(t *testing.T, raw string, warned bool, prefix, cwd, readDir string) {
		t.Helper()
		if raw == "" {
			return // no location: nothing can open another directory
		}
		read, err := os.Stat(extended(readDir))
		if err != nil {
			t.Fatal(err)
		}
		p, err := url.PathUnescape(strings.TrimPrefix(strings.TrimPrefix(raw, prefix), "file:///"))
		if err != nil {
			t.Fatal(err)
		}
		if i := strings.LastIndex(p, "@"); prefix != "" && i > 0 {
			p = p[:i]
		}
		p = filepath.FromSlash(p)
		if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		for reader, fi := range twoReaders(p) {
			switch {
			case fi != nil && !os.SameFile(fi, read):
				t.Errorf("read %q, but uri %q, %s, opens another directory (%s)", readDir, raw, reader, p)
			case fi == nil && !warned:
				t.Errorf("read %q; uri %q, %s, opens nothing (%s) and the run did not say so", readDir, raw, reader, p)
			}
		}
	}

	t.Run("directory", func(t *testing.T) {
		db := d111DB(t, map[string]store.Provenance{"osv": {
			Ecosystems: []string{"Go"}, DataAsOf: d111DataAsOf, Frozen: map[string]time.Time{"Go": d111FrozenSince},
		}})
		dir := t.TempDir()
		plain := filepath.Join(dir, "proj")
		for i, name := range []string{plain, plain + ".", plain + " "} {
			if err := os.Mkdir(extended(name), 0o755); err != nil {
				t.Fatal(err)
			}
			mod := fmt.Sprintf("module example.com/m%d\n\ngo 1.22\n\nrequire example.com/dep v1.0.%d\n", i, i)
			if err := os.WriteFile(extended(name)+`\go.mod`, []byte(mod), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		t.Chdir(plain)
		for _, target := range []string{plain, plain + ".", plain + " ", "dir:" + plain + " ", extended(plain + " "), extended(plain + "."),
			filepath.VolumeName(plain), "dir:" + filepath.VolumeName(plain), ".", `..\proj`, `..\proj `} {
			// Which directory the scan reads: the one whose go.mod this
			// spelling opens, as the scan opens it.
			typed := strings.TrimPrefix(target, "dir:")
			child := typed + `\go.mod`
			if typed == filepath.VolumeName(plain) {
				child = typed + "go.mod" // drive-relative: the current directory's
			}
			mod, err := os.ReadFile(child)
			if err != nil {
				continue
			}
			readDir := []string{plain, plain + ".", plain + " "}[mod[len("module example.com/m")]-'0']
			raw, warned := frozenLocation(t, db, target)
			check(t, raw, warned, "", plain, readDir)
			if target == filepath.VolumeName(plain) && (warned || !strings.HasSuffix(raw, "/proj")) {
				t.Errorf("a bare drive: uri %q, warned %v; want the current directory, not the drive's root", raw, warned)
			}
			if target == plain+" " && !warned {
				t.Errorf("the directory %q has a location %q; no path names it to a reader that drops the space", target, raw)
			}
		}
	})

	t.Run("oci layout", func(t *testing.T) {
		dir := t.TempDir()
		plain := filepath.Join(dir, "lay")
		digests := map[string]string{} // layout directory -> its image's manifest digest
		for i, name := range []string{plain, plain + ".", plain + " "} {
			tmpTar := filepath.Join(t.TempDir(), "image.tar")
			content := alpine319Files()
			content["etc/marker"] = fmt.Sprint(i)
			writeImageTar(t, tmpTar, content)
			img, err := tarball.ImageFromPath(tmpTar, nil)
			if err != nil {
				t.Fatal(err)
			}
			src := strings.TrimPrefix(writeLayout(t, []v1.Image{img}, []string{""}), "oci-dir:")
			err = filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				rel, _ := filepath.Rel(src, p)
				dst := extended(name)
				if rel != "." {
					dst += `\` + rel
				}
				if d.IsDir() {
					return os.MkdirAll(dst, 0o755)
				}
				body, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				return os.WriteFile(dst, body, 0o644)
			})
			if err != nil {
				t.Fatal(err)
			}
			d, err := img.Digest()
			if err != nil {
				t.Fatal(err)
			}
			digests[name] = d.String()
		}
		t.Chdir(dir)
		db := testDB(t)
		for _, target := range []string{
			"oci-dir:" + plain, "oci-dir:lay", "oci-dir:" + plain + ".", "oci-dir:lay.",
			"oci-dir:" + extended(plain+"."), "oci-dir:" + extended(plain),
			"oci-dir:" + plain + ".@" + digests[plain], "oci-dir:" + extended(plain+".") + "@" + digests[plain+"."],
			"oci-dir:lay@" + digests[plain],
			// A layout is read through its children, so the space stays.
			"oci-dir:" + plain + " ", "oci-dir:lay ", "oci-dir:" + extended(plain+" "),
		} {
			// Which layout the scan reads, from its own report.
			var out, errOut bytes.Buffer
			if code := Run(context.Background(), db, target, Options{Output: "json"}, &out, &errOut); code != 0 {
				t.Fatalf("%q: Run = %d\nstderr: %s", target, code, errOut.String())
			}
			var doc struct {
				Provenance struct {
					Target struct {
						Image struct {
							ManifestDigest string `json:"manifestDigest"`
						} `json:"image"`
					} `json:"target"`
				} `json:"provenance"`
			}
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			readDir := ""
			for name, d := range digests {
				if d == doc.Provenance.Target.Image.ManifestDigest {
					readDir = name
				}
			}
			if readDir == "" {
				t.Fatalf("%q read manifest %s, which is neither layout's", target, doc.Provenance.Target.Image.ManifestDigest)
			}
			raw, warned := frozenLocation(t, db, target)
			check(t, raw, warned, "oci-dir:", dir, readDir)
			if readDir == plain+" " && !warned {
				t.Errorf("%q read the layout %q, which no path names to a reader that drops the space, yet has a location %q", target, readDir, raw)
			}
			if strings.Contains(target, extended(plain+".")) && !warned {
				t.Errorf("%q: the layout only the prefix reaches has a location %q", target, raw)
			}
		}
	})
}

// sarifDocOf scans target as SARIF and returns each result's rule and
// locations, the run's notifications, and stderr.
func sarifDocOf(t *testing.T, db, target string) (results [][2]string, notes []string, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), db, target, Options{Output: "sarif"}, &out, &errOut); code != 0 {
		t.Fatalf("%q: Run = %d\nstderr: %s", target, code, errOut.String())
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
			Invocations []struct {
				Notifications []struct {
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%q: SARIF does not parse: %v", target, err)
	}
	for _, r := range doc.Runs[0].Results {
		uri := ""
		if len(r.Locations) > 0 {
			uri = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		}
		results = append(results, [2]string{r.RuleID, uri})
	}
	for _, inv := range doc.Runs[0].Invocations {
		for _, n := range inv.Notifications {
			notes = append(notes, n.Message.Text)
		}
	}
	return results, notes, errOut.String()
}

// The 5fbb08c review (QA 2026-12-08). A target with no safe file URI used to
// get a placeholder for a location: `target`, `sbom`. Those are relative
// paths, and here the working directory holds real files by those names.
// No run-level location may open them (a finding from an SBOM component
// still points at the cataloger's own `sbom`, which is older than this and
// not what is tested here), and the document itself must
// say that its results about the target have none.
func TestRun_SARIFNoLocationBesideFilesNamedLikeThePlaceholders(t *testing.T) {
	dir := t.TempDir()
	scanned := filepath.Join(dir, "bill.cdx.json.")
	const sbom = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` +
		`{"type":"library","name":"busybox","version":"1.36.1-r15","purl":"pkg:apk/alpine/busybox@1.36.1-r15?arch=x86_64&distro=alpine-3.19.1"},` +
		`{"type":"library","name":"noversion","purl":"pkg:npm/noversion"}]}`
	if err := os.WriteFile(extended(scanned), []byte(sbom), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"target", "sbom", "image", "bill.cdx.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("another file"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	results, notes, stderr := sarifDocOf(t, d179DB(t), "sbom:"+extended(scanned))
	seen := 0
	for _, r := range results {
		if r[0] != alpineScopeRule && r[0] != "assay/not-evaluated" {
			continue
		}
		seen++
		if r[1] != "" {
			t.Errorf("%s points at %q; with no safe URI it must point nowhere", r[0], r[1])
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(r[1]))); err == nil {
				t.Errorf("%s: and %q is a real file here, which is not the one scanned", r[0], r[1])
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d run-level results, want the scope statement and the not-evaluated one kept", seen)
	}
	said := false
	for _, n := range notes {
		said = said || strings.Contains(n, "carry no location")
	}
	if !said {
		t.Errorf("the SARIF document does not say its results have no location\nnotifications: %q", notes)
	}
	if !strings.Contains(stderr, "carry no location") {
		t.Errorf("stderr does not say it either: %s", stderr)
	}
}

// A run with no result about the target has no location to be missing, so
// it warns about none: the same awkward name, an SBOM with nothing to say.
func TestRun_SARIFNoLocationWarningNeedsAResult(t *testing.T) {
	dir := t.TempDir()
	const sbom = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[` +
		`{"type":"library","name":"is-quiet","version":"1.3.0","purl":"pkg:npm/is-quiet@1.3.0"}]}`
	for _, name := range []string{"app.cdx.json", "app.cdx.json."} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(extended(path), []byte(sbom), 0o644); err != nil {
			t.Fatal(err)
		}
		results, notes, stderr := sarifDocOf(t, d179DB(t), "sbom:"+extended(path))
		if len(results) != 0 {
			t.Fatalf("%s: %d results, want a clean run: %v", name, len(results), results)
		}
		if strings.Contains(stderr, "carry no location") || strings.Contains(strings.Join(notes, "\n"), "carry no location") {
			t.Errorf("%s: warned about locations in a run with no result\nstderr: %s\nnotifications: %q", name, stderr, notes)
		}
	}
}

// Two images in one layout are two targets. Named through a drive-relative
// path, the layout's location is rewritten to its final path, and the
// `@which` that picks the image has to come with it: scanned again from the
// location each run wrote, each must be the image it was.
func TestRun_SARIFLayoutLocationKeepsItsSelector(t *testing.T) {
	dir := t.TempDir()
	layoutDir := filepath.Join(dir, "layout")
	lp, err := layout.Write(layoutDir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	image := func(marker string) v1.Image {
		tmp := filepath.Join(t.TempDir(), "image.tar")
		content := alpine319Files()
		content["etc/marker"] = marker
		writeImageTar(t, tmp, content)
		img, err := tarball.ImageFromPath(tmp, nil)
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	// The third name holds a backslash and a slash: a selector is a name in
	// the layout, and neither is a path separator there.
	for _, name := range []string{"one", "two", `a\b/c`} {
		if err := lp.AppendImage(image(name), layout.WithAnnotations(map[string]string{"org.opencontainers.image.ref.name": name})); err != nil {
			t.Fatal(err)
		}
	}
	// A directory whose own name holds an "@" is a path, selector and all.
	atDir := filepath.Join(dir, "lay@x")
	ap, err := layout.Write(atDir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := ap.AppendImage(image("at")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	db := testDB(t)
	digestOf := func(target string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), db, target, Options{Output: "json"}, &out, &errOut); code != 0 {
			t.Fatalf("%q: Run = %d\nstderr: %s", target, code, errOut.String())
		}
		var doc struct {
			Provenance struct {
				Target struct {
					Image struct {
						ManifestDigest string `json:"manifestDigest"`
					} `json:"image"`
				} `json:"target"`
			} `json:"provenance"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Provenance.Target.Image.ManifestDigest
	}
	drive := filepath.VolumeName(dir)
	written := map[string]string{}
	for _, target := range []string{
		"oci-dir:" + drive + "layout@one", "oci-dir:" + drive + "layout@two", // drive-relative: rewritten
		"oci-dir:layout@one", "oci-dir:" + layoutDir + "@two", // written as typed
		"oci-dir:" + drive + `layout@a\b/c`, `oci-dir:layout@a\b/c`, "oci-dir:" + layoutDir + `@a\b/c`,
		"oci-dir:" + drive + "lay@x", "oci-dir:lay@x",
	} {
		want := digestOf(target)
		results, _, _ := sarifDocOf(t, db, target)
		uri := ""
		for _, r := range results {
			if r[0] == "assay/inventory-scope" {
				uri = r[1]
			}
		}
		rest, ok := strings.CutPrefix(uri, "oci-dir:")
		if !ok {
			t.Fatalf("%q: location %q is not an oci-dir: one", target, uri)
		}
		again, err := url.PathUnescape(rest)
		if err != nil {
			t.Fatal(err)
		}
		if got := digestOf("oci-dir:" + again); got != want {
			t.Errorf("%q is image %s, but its location %q scans as %s", target, want, uri, got)
		}
		written[target] = uri
	}
	if a, b := written["oci-dir:"+drive+"layout@one"], written["oci-dir:"+drive+"layout@two"]; a == b {
		t.Errorf("two images of one layout share the location %q", a)
	}

	// The review of c2e51e2. A ref name may end in a dot, and under the
	// extended-length prefix `layout@stable.` is the layout and that name.
	// The location carries no prefix, so its `...\layout@stable.` is read
	// with the dot dropped: `layout@stable`, which is nothing while no such
	// directory exists, and another layout once one does.
	if err := lp.AppendImage(image("stable."), layout.WithAnnotations(map[string]string{"org.opencontainers.image.ref.name": "stable."})); err != nil {
		t.Fatal(err)
	}
	dotted := "oci-dir:" + extended(layoutDir) + "@stable."
	wantDotted := digestOf(dotted)
	// scopeResult scans target as SARIF and returns the location of its
	// inventory-scope result, "" for none, with the run's notifications and
	// stderr. There must be exactly one such result: every check below is
	// about that result's location, and a loop that looked for it and found
	// none would check nothing and pass (the review of f286c3a: with the
	// result removed from the document, this test stayed green).
	scopeResult := func(stage, target string) (uri, notes, stderr string) {
		t.Helper()
		results, noteList, stderr := sarifDocOf(t, db, target)
		count := 0
		for _, r := range results {
			if r[0] == "assay/inventory-scope" {
				count++
				uri = r[1]
			}
		}
		if count != 1 {
			t.Fatalf("%s: %q has %d inventory-scope results, want exactly 1; the statement about the target must stay whether or not it has a location\nresults: %v",
				stage, target, count, results)
		}
		return uri, strings.Join(noteList, "\n"), stderr
	}
	// rescanned is the image a written location selects when it is decoded
	// once and scanned again.
	rescanned := func(uri string) string {
		t.Helper()
		rest, ok := strings.CutPrefix(uri, "oci-dir:")
		if !ok {
			t.Fatalf("location %q is not an oci-dir: one", uri)
		}
		again, err := url.PathUnescape(rest)
		if err != nil {
			t.Fatal(err)
		}
		return digestOf("oci-dir:" + again)
	}
	// saysWhy reports whether a run with no location said so in both places.
	saysWhy := func(notes, stderr string) bool {
		return strings.Contains(stderr, "carry no location") && strings.Contains(notes, "carry no location")
	}
	// located holds the other side: a run that wrote a location says in
	// neither place that it has none. Either one saying so is a false
	// warning, so this is an OR where saysWhy is an AND.
	located := func(stage, uri, notes, stderr string) {
		t.Helper()
		if strings.Contains(stderr, "carry no location") || strings.Contains(notes, "carry no location") {
			t.Errorf("%s: the run says its results carry no location, and one is at %q\nstderr: %s\nnotifications: %s", stage, uri, stderr, notes)
		}
	}

	// No sibling: nothing collides, so the location is written and selects
	// the image that was scanned.
	if got := digestOf(dotted); got != wantDotted {
		t.Fatalf("%q does not scan as the image it is", dotted)
	}
	uri, notes, stderr := scopeResult("no sibling", dotted)
	if uri == "" {
		t.Errorf("no sibling: the location was left out although nothing collides with it\nstderr: %s", stderr)
	} else if got := rescanned(uri); got != wantDotted {
		t.Errorf("no sibling: %q is image %s, but its location %q scans as %s", dotted, wantDotted, uri, got)
	}
	if uri != "" {
		located("no sibling", uri, notes, stderr)
	}

	// Beside a directory `layout@stable`: the scan itself is unchanged, the
	// result stays, and its location either still selects that image or is
	// left out with the reason on stderr and in a notification.
	stable := filepath.Join(dir, "layout@stable")
	stp, err := layout.Write(stable, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := stp.AppendImage(image("stable sibling")); err != nil {
		t.Fatal(err)
	}
	if got := digestOf(dotted); got != wantDotted {
		t.Fatalf("beside layout@stable: %q no longer scans as the image it is (%s, want %s)", dotted, got, wantDotted)
	}
	uri, notes, stderr = scopeResult("beside layout@stable", dotted)
	switch {
	case uri == "" && !saysWhy(notes, stderr):
		t.Errorf("beside layout@stable: no location, and stderr and the notifications do not both say why\nstderr: %s\nnotifications: %s", stderr, notes)
	case uri != "":
		located("beside layout@stable", uri, notes, stderr)
		if got := rescanned(uri); got != wantDotted {
			t.Errorf("beside layout@stable: %q is image %s, but its location %q scans as %s", dotted, wantDotted, uri, got)
		}
	}

	// The same layout through this machine's own share: `\\localhost\C$`.
	// A file URI cannot name localhost as a server, but this location is
	// read by scanning it again, and it must scan as the image it was.
	share := `\\localhost\` + strings.TrimSuffix(filepath.VolumeName(layoutDir), ":") + "$" + strings.TrimPrefix(layoutDir, filepath.VolumeName(layoutDir))
	if _, err := os.Stat(share); err != nil {
		t.Logf("no administrative share to read %s through: %v", share, err)
	} else {
		for _, sel := range []string{"@one", "@two"} {
			target := "oci-dir:" + share + sel
			want := digestOf(target)
			uri, notes, stderr := scopeResult("share", target)
			if uri == "" {
				t.Errorf("%q: no location for an ordinary share path", target)
				continue
			}
			located("share "+sel, uri, notes, stderr)
			if got := rescanned(uri); got != want {
				t.Errorf("%q is image %s, but its location %q scans as %s", target, want, uri, got)
			}
		}
	}

	// A sibling directory named `layout@one`: a path that exists as written
	// is a path, so `...\layout@one` scanned again is that directory, not
	// image "one" of `layout`. The rewritten location must not name it.
	sibling := filepath.Join(dir, "layout@one")
	sp, err := layout.Write(sibling, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.AppendImage(image("sibling")); err != nil {
		t.Fatal(err)
	}
	// With that sibling present, image "two" still scans again as itself:
	// `layout@two` is no directory, so the selector is still a selector.
	want := digestOf("oci-dir:" + drive + "layout@two")
	uri, notes, stderr = scopeResult("beside layout@one", "oci-dir:"+drive+"layout@two")
	if uri == "" {
		t.Errorf("beside layout@one: image two lost its location although nothing collides with it\nstderr: %s", stderr)
	} else {
		located("beside layout@one", uri, notes, stderr)
		if got := rescanned(uri); got != want {
			t.Errorf("image two's location %q scans as %s, want %s", uri, got, want)
		}
	}
	// And the case itself: make `layout@two` a directory too, so the
	// rewritten path with its selector IS a directory. No location then,
	// and the run says so.
	second := filepath.Join(dir, "layout@two")
	tp, err := layout.Write(second, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := tp.AppendImage(image("second sibling")); err != nil {
		t.Fatal(err)
	}
	// `oci-dir:<abs>/layout/.@two` names image two of `layout` whatever
	// siblings exist: `layout\.@two` is not a directory.
	target := "oci-dir:" + drive + `layout\.@two`
	if got := digestOf(target); got != want {
		t.Fatalf("%q is not image two of the layout (%s, want %s)", target, got, want)
	}
	uri, notes, stderr = scopeResult("beside layout@two", target)
	switch {
	case uri == "" && !saysWhy(notes, stderr):
		t.Errorf("%q: no location, and stderr and the notifications do not both say why\nstderr: %s", target, stderr)
	case uri != "":
		located("beside layout@two", uri, notes, stderr)
		if got := rescanned(uri); got != want {
			t.Errorf("%q: location %q scans as %s, the sibling directory, want %s", target, uri, got, want)
		}
	}
}
