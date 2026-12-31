package scancmd

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/dirscan"
	"github.com/kun9497/assay/internal/ignore"
	"github.com/kun9497/assay/internal/source"
)

// refuseSidecar says on stderr why --provenance's path cannot be written, and
// reports whether it cannot: it is a file the scan reads, or one the scanned
// directory holds that is no earlier record. It runs before anything can
// write a sidecar, because a scan that fails early writes one too.
func refuseSidecar(dbPath, target string, opts Options, stderr io.Writer) bool {
	if dir := sidecarReplacesProjectFile(target, opts.ProvenanceFile); dir != "" {
		fmt.Fprintf(stderr, "error: --provenance %s is a file the scan target %s already holds, and no record --provenance wrote: the sidecar would overwrite it\n",
			opts.ProvenanceFile, dir)
		return true
	}
	if in := sidecarOverwritesInput(dbPath, target, opts); in != "" {
		fmt.Fprintf(stderr, "error: --provenance %s is the same file as the scan input %s: the sidecar would overwrite it\n",
			opts.ProvenanceFile, in)
		return true
	}
	return false
}

// targetDirectory is the directory a dir: or oci-dir: target names, and
// whether it is a layout; "" when the target is no directory.
func targetDirectory(target string) (dir string, layout bool) {
	if rest, ok := strings.CutPrefix(target, "oci-dir:"); ok {
		dir, layout = source.LayoutPath(rest), true
	} else {
		dir = strings.TrimPrefix(target, "dir:")
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", false
	}
	return dir, layout
}

// sidecarReplacesProjectFile names the scanned directory when out is a file
// it already holds that is no earlier record, "" otherwise. The files the
// scan reads were not enough (second review of item 19): go.sum, a lockfile
// under node_modules and the project's own .assay.yaml seen from elsewhere
// were replaced, and which of a project's files a scan passes over is not
// something the caller knows. So nothing there is replaced but what this
// flag wrote.
func sidecarReplacesProjectFile(target, out string) string {
	if out == "" {
		return ""
	}
	if fi, err := os.Stat(out); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	dir, _ := targetDirectory(target)
	if dir == "" || !liesIn(out, dir) || isSidecar(out) {
		return ""
	}
	return dir
}

// maxSidecarBytes is the most isSidecar reads. A record names each manifest
// scanned in about two hundred bytes; one over this is refused, not replaced.
const maxSidecarBytes = 16 << 20

// isSidecar reports whether the file at path is a record --provenance wrote,
// of any version. One that cannot be read is not known to be.
func isSidecar(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSidecarBytes+1))
	if err != nil || len(b) > maxSidecarBytes {
		return false
	}
	var s struct {
		SchemaVersion int `json:"schemaVersion"`
		Provenance    struct {
			Tool struct {
				Name string `json:"name"`
			} `json:"tool"`
		} `json:"provenance"`
		Run struct {
			StartedAt  string `json:"startedAt"`
			FinishedAt string `json:"finishedAt"`
		} `json:"run"`
	}
	return json.Unmarshal(b, &s) == nil && s.SchemaVersion > 0 && s.Provenance.Tool.Name == "assay" &&
		s.Run.StartedAt != "" && s.Run.FinishedAt != ""
}

// sidecarOverwritesInput names the scan input that --provenance's path is
// the same file as, or "" when it is none of them (QA 2026-12-02 B4).
// cmd/assay refuses the same spelling at parse; this compares the files
// themselves, so a relative target beside its own absolute path, a prefixed
// target, a hardlink, a symlink, a case-folded or 8.3 Windows spelling are
// all the one file they name. A sidecar path that does not exist yet cannot
// be an existing input.
//
// The inputs are the target, tried as given and with each scheme prefix
// source.Classify and the image loader strip, the ignore file, the VEX
// documents, the database, the registry login files (whatever the target is:
// a login is never the record's to replace), and, since the crosscheck of
// 2026-12-28 (item 19), the files inside a target that is a directory: a lockfile in a scanned
// project and a layout's index.json were each replaced by the record of
// their own scan. Named by its path in there such a file is refused by
// sidecarReplacesProjectFile already; this is for one named through a link.
func sidecarOverwritesInput(dbPath, target string, opts Options) string {
	if opts.ProvenanceFile == "" {
		return ""
	}
	// Not yet written: no input can be it. (os.SameFile with a nil FileInfo
	// is false too, so dropping this return is an equivalent mutation; it
	// stays so the reason is stated rather than inherited, and so that a new
	// path costs no walk of the target.)
	out, err := os.Stat(opts.ProvenanceFile)
	if err != nil {
		return ""
	}
	inputs := []string{target}
	for _, scheme := range []string{"sbom:", "dir:", "file:", "jar:", "docker-archive:", "oci-dir:"} {
		if rest, ok := strings.CutPrefix(target, scheme); ok {
			inputs = append(inputs, rest)
		}
	}
	switch opts.IgnoreFile {
	case IgnoreNone:
	case "":
		inputs = append(inputs, ignore.DefaultFile) // the discovered one
	default:
		inputs = append(inputs, opts.IgnoreFile)
	}
	inputs = append(inputs, opts.VEXFiles...)
	inputs = append(inputs, dbPath)
	inputs = append(inputs, source.LoginFiles()...)

	// A directory that does not list gives none: what a link elsewhere
	// leads to in there cannot be told.
	if dir, layout := targetDirectory(target); layout {
		inputs = append(inputs, layoutInputs(dir)...)
	} else if dir != "" {
		if files, err := dirscan.Inputs(dir); err == nil {
			inputs = append(inputs, files...)
		}
	}
	for _, in := range inputs {
		if fi, err := os.Stat(in); err == nil && os.SameFile(out, fi) {
			return in
		}
	}
	return ""
}

// layoutInputs is what an OCI layout at dir is read from: its marker, its
// index and its blobs.
func layoutInputs(dir string) []string {
	files := []string{filepath.Join(dir, "oci-layout"), filepath.Join(dir, "index.json")}
	blobs, _ := fs.Glob(os.DirFS(dir), "blobs/*/*")
	for _, b := range blobs {
		files = append(files, filepath.Join(dir, filepath.FromSlash(b)))
	}
	return files
}

// liesIn reports whether file is somewhere beneath dir, by the path it is
// given as or by the one its links lead to. A directory that is not there
// holds nothing. The spelling is compared as well as the directories
// themselves, because one that cannot be listed may not say which directory
// it is either.
func liesIn(file, dir string) bool {
	want, err := os.Stat(dir)
	if err != nil || !want.IsDir() {
		return false
	}
	paths := []string{file}
	if p, err := filepath.EvalSymlinks(file); err == nil {
		paths = append(paths, p)
	}
	absDir, dirErr := filepath.Abs(dir)
	for _, p := range paths {
		p, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		if dirErr == nil {
			if rel, err := filepath.Rel(absDir, p); err == nil && filepath.IsLocal(rel) {
				return true
			}
		}
		for d := filepath.Dir(p); ; d = filepath.Dir(d) {
			if fi, err := os.Stat(d); err == nil && os.SameFile(fi, want) {
				return true
			}
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	return false
}
