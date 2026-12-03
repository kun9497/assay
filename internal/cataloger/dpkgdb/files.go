package dpkgdb

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// InfoDir is where dpkg keeps one `<package>[:<arch>].list` per installed
// package: the absolute path of every file it installed, one per line
// (D162). A distroless image's status.d carries no such lists.
const InfoDir = "var/lib/dpkg/info"

// ParseFileList reads one `.list` file. Lines are absolute paths; the
// conventional first line `/.` (the root) and blank lines are not files.
func ParseFileList(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line == "/." {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListOwner reads the package name and architecture a `.list` file's name
// spells: `libc6:amd64.list` is libc6 on amd64, `npm.list` is npm with no
// architecture qualifier (dpkg writes one only for a package installed from a
// Multi-Arch: same lineage). The empty string when base is not a `.list`.
func ListOwner(base string) (name, arch string) {
	stem, ok := strings.CutSuffix(base, ".list")
	if !ok {
		return "", ""
	}
	name, arch, _ = strings.Cut(stem, ":")
	return name, arch
}

// DiversionsPath is dpkg's diversion database (dpkg-divert(1)): every file
// that is installed somewhere other than where its package's list names it.
const DiversionsPath = "var/lib/dpkg/diversions"

// Diversion is one dpkg-divert record. A package's file at From is written to
// To instead, unless the package is By -- the one package a diversion lets
// write From. By is "" for a local diversion (dpkg-divert --local, stored as
// ":"), which no package may write: whatever is at From was put there by the
// administrator.
type Diversion struct {
	From, To, By string
}

// ErrDiversions is a diversions file that is not whole triples of lines.
var ErrDiversions = errors.New("malformed dpkg diversions")

// ParseDiversions reads the diversions database: records of exactly three
// lines -- the diverted path, the path it is diverted to, and the package
// that may keep the original ("" when the line is ":", a local diversion).
// dpkg itself refuses a file that ends inside a record, and so does this.
func ParseDiversions(r io.Reader) ([]Diversion, error) {
	var lines []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		lines = append(lines, strings.TrimSuffix(sc.Text(), "\r"))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(lines)%3 != 0 {
		return nil, fmt.Errorf("%w: %d lines, not whole records of three", ErrDiversions, len(lines))
	}
	out := make([]Diversion, 0, len(lines)/3)
	for i := 0; i < len(lines); i += 3 {
		d := Diversion{From: lines[i], To: lines[i+1], By: lines[i+2]}
		if d.From == "" || d.To == "" || d.By == "" {
			return nil, fmt.Errorf("%w: record %d has an empty line", ErrDiversions, i/3+1)
		}
		if d.By == ":" {
			d.By = ""
		}
		out = append(out, d)
	}
	return out, nil
}
