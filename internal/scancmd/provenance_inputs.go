package scancmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/dirscan"
	"github.com/kun9497/assay/internal/ignore"
	"github.com/kun9497/assay/internal/source"
)

// refuseSidecar says on stderr why --provenance's path cannot be written, and
// reports whether it cannot: it is a file the scan reads. It runs before
// anything can write a sidecar, because a scan that fails early writes one
// too.
func refuseSidecar(dbPath, target string, opts Options, stderr io.Writer) bool {
	in := sidecarOverwritesInput(dbPath, target, opts)
	if in == "" {
		return false
	}
	fmt.Fprintf(stderr, "error: --provenance %s is the same file as the scan input %s: the sidecar would overwrite it\n",
		opts.ProvenanceFile, in)
	return true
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
// documents, the database, and, since the crosscheck of 2026-12-28 (item 19),
// the files inside a target that is a directory: a lockfile in a scanned
// project and a layout's index.json were each replaced by the record of
// their own scan. Only files the scan reads are refused, so an earlier
// record kept inside the scanned tree is still replaced by the next one.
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

	var closed []string // directories whose files the scan may read and this cannot list
	if rest, ok := strings.CutPrefix(target, "oci-dir:"); ok {
		files, dirs := layoutInputs(source.LayoutPath(rest))
		inputs, closed = append(inputs, files...), dirs
	} else {
		root := strings.TrimPrefix(target, "dir:")
		if fi, err := os.Stat(root); err == nil && fi.IsDir() {
			files, dirs, err := dirscan.Inputs(root)
			if err != nil {
				dirs = []string{root}
			}
			inputs, closed = append(inputs, files...), dirs
		}
	}
	for _, in := range inputs {
		if fi, err := os.Stat(in); err == nil && os.SameFile(out, fi) {
			return in
		}
	}
	for _, d := range closed {
		if liesIn(opts.ProvenanceFile, d) {
			return opts.ProvenanceFile
		}
	}
	return ""
}

// layoutInputs is what an OCI layout at dir is read from: its marker, its
// index and its blobs. closed are the blob directories that did not list,
// whose files can still be opened by name.
func layoutInputs(dir string) (files, closed []string) {
	files = []string{filepath.Join(dir, "oci-layout"), filepath.Join(dir, "index.json")}
	blobs := filepath.Join(dir, "blobs")
	algs, err := os.ReadDir(blobs)
	if err != nil {
		return files, []string{blobs}
	}
	for _, alg := range algs {
		d := filepath.Join(blobs, alg.Name())
		es, err := os.ReadDir(d)
		if err != nil {
			closed = append(closed, d)
			continue
		}
		for _, e := range es {
			files = append(files, filepath.Join(d, e.Name()))
		}
	}
	return files, closed
}

// liesIn reports whether file, links resolved, is somewhere beneath dir. A
// directory that is not there holds nothing. The spelling is compared as well
// as the directories themselves, because one that cannot be listed may not
// say which directory it is either.
func liesIn(file, dir string) bool {
	want, err := os.Stat(dir)
	if err != nil || !want.IsDir() {
		return false
	}
	p, err := filepath.EvalSymlinks(file)
	if err != nil {
		p = file
	}
	if p, err = filepath.Abs(p); err != nil {
		return false
	}
	if abs, err := filepath.Abs(dir); err == nil {
		if rel, err := filepath.Rel(abs, p); err == nil && filepath.IsLocal(rel) {
			return true
		}
	}
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		if fi, err := os.Stat(d); err == nil && os.SameFile(fi, want) {
			return true
		}
		if filepath.Dir(d) == d {
			return false
		}
	}
}
