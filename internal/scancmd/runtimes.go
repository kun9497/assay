package scancmd

import (
	"path"
	"regexp"
	"sort"

	"github.com/kun9497/assay/internal/report"
)

// D191: a language runtime that no OS package installed is said to be there.
//
// The official node, php and python images build the interpreter from
// upstream source into /usr/local. No package database lists it, so the OS
// inventory does not have it, and it is no application package either: until
// now nothing in the report said it exists. On verdaccio's image that is
// Node.js 20.12.1; Grype reports 52 CVEs for it by matching a CPE, of which
// the vendor's own feed confirms 20 and refutes none. This does not match it
// -- there is no advisory source for an interpreter here, and NVD's CPE
// ranges are what D27 declined -- but a scan that says nothing reads as a
// scan that found nothing.
//
// Three runtimes, by file name: the ones measured. A runtime under another
// name, or another runtime, is still not mentioned, and the note says what
// it lists, never that it lists every one.

// runtimeNames tells a runtime by the name of its executable.
var runtimeNames = []struct {
	kind string
	name *regexp.Regexp
	// version finds the release in the file's own bytes, where the
	// interpreter embeds one in a fixed phrase; nil where it does not.
	version *regexp.Regexp
}{
	{"Node.js", regexp.MustCompile(`^(node|nodejs)$`), regexp.MustCompile(`node\.js/v([0-9]+\.[0-9]+\.[0-9]+)`)},
	{"PHP", regexp.MustCompile(`^php(-fpm|-cgi)?[0-9.]*$`), regexp.MustCompile(`X-Powered-By: PHP/([0-9]+\.[0-9]+\.[0-9]+)`)},
	// CPython's version is in libpython or scattered through the
	// executable in no fixed phrase; the name carries the minor.
	// The ABI flags a build appends to its name: t for a free-threaded
	// one (python3.13t), d for a debug build, and m before 3.8.
	{"Python", regexp.MustCompile(`^python3(\.[0-9]+(t|d|td|m|dm)?)?$`), nil},
}

// runtimeKind names the runtime an executable at p is by its file name, or
// "" for any other name.
func runtimeKind(p string) string {
	base := path.Base(p)
	for _, r := range runtimeNames {
		if r.name.MatchString(base) {
			return r.kind
		}
	}
	return ""
}

// runtimeVersion is the release an executable of that runtime states in its
// own bytes, or "".
func runtimeVersion(kind string, data []byte) string {
	v, _ := runtimeVersionAt(kind, data)
	return v
}

// runtimeVersionAt is runtimeVersion, and whether the version it read runs
// to the very end of data: more digits may follow in bytes not yet seen.
func runtimeVersionAt(kind string, data []byte) (version string, atEnd bool) {
	for _, r := range runtimeNames {
		if r.kind != kind || r.version == nil {
			continue
		}
		if m := r.version.FindSubmatchIndex(data); m != nil {
			return string(data[m[2]:m[3]]), m[3] == len(data)
		}
	}
	return "", false
}

// runtimeScan reads a runtime's version from a stream it does not hold: the
// bytes are handed to it in pieces, and a phrase that straddles two pieces
// is found in the overlap it keeps.
type runtimeScan struct {
	kind    string
	head    []byte
	tail    []byte
	version string
	// pending is a version read up to the end of a piece: its last number
	// may go on in the next one (20.12.1 of 20.12.10, branch review), so it
	// is the answer only if nothing follows.
	pending string
}

// result is the version once the stream has ended.
func (s *runtimeScan) result() string {
	if s.version != "" {
		return s.version
	}
	return s.pending
}

// runtimeScanOverlap is longer than any phrase a version expression matches.
const runtimeScanOverlap = 64

func (s *runtimeScan) Write(p []byte) (int, error) {
	if len(s.head) < 4 {
		n := 4 - len(s.head)
		if n > len(p) {
			n = len(p)
		}
		s.head = append(s.head, p[:n]...)
	}
	if s.version == "" && len(p) > 0 {
		buf := append(s.tail, p...)
		v, atEnd := runtimeVersionAt(s.kind, buf)
		if atEnd {
			// Kept in the overlap, phrase and all, and read again with
			// what comes next.
			s.pending = v
		} else {
			s.version, s.pending = v, ""
		}
		if len(buf) > runtimeScanOverlap {
			buf = buf[len(buf)-runtimeScanOverlap:]
		}
		s.tail = append(s.tail[:0], buf...)
	}
	return len(p), nil
}

// runtimeRecords orders what was found for the report: by path.
func runtimeRecords(found map[string]report.RuntimeRecord) []report.RuntimeRecord {
	paths := make([]string, 0, len(found))
	for p := range found {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	out := make([]report.RuntimeRecord, 0, len(paths))
	for _, p := range paths {
		out = append(out, found[p])
	}
	return out
}
