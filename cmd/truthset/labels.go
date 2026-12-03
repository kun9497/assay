package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// labelsSchemaVersion is the committed labels file's own contract version.
const labelsSchemaVersion = 1

// Label is one expected verdict: this package at this version, keyed the way
// its purl keys it, is -- or is not -- affected by this CVE, on the distro's
// own word.
type Label struct {
	// ID is unique across the file, "<case>/<CVE>" by convention; it is the
	// name every table and report row carries.
	ID string `json:"id"`
	// Case groups the labels that share one package and version: one SBOM
	// is written and one scan run per case.
	Case string `json:"case"`
	// Family is the metrics bucket -- a distro family (alpine, debian, leap)
	// -- so a figure is given per family a customer actually scans rather
	// than one blended number.
	Family string `json:"family"`
	// PURL is the package exactly as the image path would spell it (D121),
	// distro qualifier included: it is what keys the scan.
	PURL    string `json:"purl"`
	Name    string `json:"name"`
	Version string `json:"version"`
	CVE     string `json:"cve"`
	Expect  Expect `json:"expect"`
	// Class is "matcher" (feeds precision/recall) or "data" (a known data
	// gap: judged and printed, excluded from the metrics; Note says why).
	Class  string `json:"class"`
	Note   string `json:"note,omitempty"`
	Source Source `json:"source"`
	// ValidFrom is the earliest provider dataAsOf (YYYY-MM-DD) the
	// expectation is known to hold at; a database whose data for the
	// label's key is older is not evidence either way, and the label is
	// listed as not judged (PREDATES) rather than failed or passed.
	ValidFrom string `json:"validFrom,omitempty"`
}

// Expect is the labelled verdict. State is "affected" or "clean"; Fixed is
// the fixed version an affected finding must carry. An affected label with
// Fixed "" holds the finding to its presence alone -- the label says the
// build is affected and takes no position on the fix named, which is the
// honest shape for a build SUSE lists as released and still affected
// (leap-libopenssl3-at-released-build: the fix is "In progress" beside the
// released build, so no version is right to demand).
type Expect struct {
	State string `json:"state"`
	Fixed string `json:"fixed,omitempty"`
}

// Source is where the label's truth was read: the upstream's own statement,
// its URL, and when it was fetched -- so a label can be re-checked against
// the upstream of its day, not today's.
type Source struct {
	Statement string `json:"statement"`
	URL       string `json:"url"`
	FetchedAt string `json:"fetchedAt"`
}

// isDateOnly is validFrom's form: the full date coverage[].dataAsOf is
// written in (time.DateOnly), parsed so an impossible day is refused too,
// and compared as a string once it is one.
func isDateOnly(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

type labelsFile struct {
	SchemaVersion int     `json:"schemaVersion"`
	Description   string  `json:"description,omitempty"`
	Labels        []Label `json:"labels"`
}

var cveShape = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// purlNameVersion reads the name and version of a pkg: purl, percent-decoded
// (the purl spec encodes `:`, `+` and `@` inside a version). The name is the
// last path segment before `@`; qualifiers and subpath are dropped.
func purlNameVersion(purl string) (name, version string, err error) {
	rest := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return "", "", fmt.Errorf("no @version")
	}
	version, err = url.PathUnescape(rest[at+1:])
	if err != nil {
		return "", "", err
	}
	// The name is read the way the CycloneDX reader the scan runs reads it
	// (internal/cataloger/cyclonedx): a distro purl's name is its last
	// segment, the namespace being the distro; every other type's namespace
	// is part of the package's identity -- a Go module is its whole path,
	// an npm scope is part of the name -- joined with "/", or ":" for Maven,
	// whose advisories name "group:artifact". A label named any other way
	// would never match the finding's package.name.
	typ, path, ok := strings.Cut(rest[:at], "/")
	if !ok || path == "" {
		return "", "", fmt.Errorf("no name after the type %q", typ)
	}
	switch typ {
	case "apk", "rpm", "deb", "alpm":
		name, err = url.PathUnescape(path[strings.LastIndex(path, "/")+1:])
	case "maven":
		ns, n, hasNS := strings.Cut(path, "/")
		if hasNS {
			name, err = url.PathUnescape(ns + ":" + n)
		} else {
			name, err = url.PathUnescape(n)
		}
	default:
		name, err = url.PathUnescape(path)
	}
	if err != nil {
		return "", "", err
	}
	if name == "" || version == "" {
		return "", "", fmt.Errorf("empty name or version")
	}
	return name, version, nil
}

// loadLabels reads and validates the labels file. Every refusal names the
// label, because a labels file is edited by hand and a wrong row that loaded
// would be judged as if it were a truth.
func loadLabels(path string) ([]Label, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f labelsFile
	// Unknown keys are refused: "fixd" for "fixed" dropped the demand and let a
	// wrong fixed version score as a true positive (QA 2026-11-20).
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("labels file %s: %w", path, err)
	}
	// The file is one JSON value: Decode stops after the first, so a broken
	// or second value after a valid one was ignored and the run scored the
	// first (QA 2026-12-02, F12). Whitespace after it is all that is allowed.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("labels file %s: content after the labels object (offset %d)", path, dec.InputOffset())
	}
	if f.SchemaVersion != labelsSchemaVersion {
		return nil, fmt.Errorf("labels file %s: schemaVersion %d, this tool reads %d", path, f.SchemaVersion, labelsSchemaVersion)
	}
	if len(f.Labels) == 0 {
		return nil, fmt.Errorf("labels file %s: no labels", path)
	}
	seen := map[string]bool{}
	casePURL := map[string]string{}
	// sample is the label already judging each (package, CVE): one scan of
	// one purl answers a CVE once, so a second label for it is the same
	// sample counted again -- sixteen copies of one TP moved the Wilson lower
	// bound from 0.207 to 0.806 (QA 2026-12-02, F11) -- or, with another
	// verdict, a contradiction. The purl is the target and its context (the
	// distro qualifier keys the scan), compared with its qualifiers sorted.
	sample := map[string]Label{}
	for i, l := range f.Labels {
		where := fmt.Sprintf("labels file %s: label %d (%q)", path, i, l.ID)
		switch {
		case l.ID == "":
			return nil, fmt.Errorf("labels file %s: label %d has no id", path, i)
		case seen[l.ID]:
			return nil, fmt.Errorf("%s: duplicate id", where)
		case l.Case == "" || l.Family == "" || l.Name == "" || l.Version == "":
			return nil, fmt.Errorf("%s: case, family, name and version are all required", where)
		case !isPlainFileName(l.Case):
			return nil, fmt.Errorf("%s: case %q is not a plain file name; it names the files the run writes", where, l.Case)
		case !strings.HasPrefix(l.PURL, "pkg:"):
			return nil, fmt.Errorf("%s: purl %q must be a pkg: purl carrying the label's version", where, l.PURL)
		}
		// The purl is what keys the scan and the name/version are what the
		// SBOM component carries beside it; they must be one package, read
		// exactly (a deb epoch is `%3A`, `+dfsg` is `%2B`, and `@1.2` is not
		// `@1.20`), or the scan would judge a package the label did not name.
		pn, pv, perr := purlNameVersion(l.PURL)
		switch {
		case perr != nil:
			return nil, fmt.Errorf("%s: purl %q must be a pkg: purl carrying the label's version: %v", where, l.PURL, perr)
		case pv != l.Version:
			return nil, fmt.Errorf("%s: purl %q must be a pkg: purl carrying the label's version %q (it carries %q)", where, l.PURL, l.Version, pv)
		case pn != l.Name:
			return nil, fmt.Errorf("%s: purl names %q, label names %q", where, pn, l.Name)
		case !cveShape.MatchString(l.CVE):
			return nil, fmt.Errorf("%s: cve %q is not CVE-YYYY-NNNN", where, l.CVE)
		case l.Expect.State != "affected" && l.Expect.State != "clean":
			return nil, fmt.Errorf("%s: expect.state %q, want affected or clean", where, l.Expect.State)
		case l.Expect.State == "clean" && l.Expect.Fixed != "":
			return nil, fmt.Errorf("%s: a clean label names a fixed version %q", where, l.Expect.Fixed)
		case l.Class != "matcher" && l.Class != "data":
			return nil, fmt.Errorf("%s: class %q, want matcher or data", where, l.Class)
		case l.Class == "data" && l.Note == "":
			return nil, fmt.Errorf("%s: a data-class label needs a note saying which data gap it records", where)
		case l.Source.Statement == "" || l.Source.URL == "" || l.Source.FetchedAt == "":
			return nil, fmt.Errorf("%s: source.statement, source.url and source.fetchedAt are all required", where)
		case l.ValidFrom != "" && !isDateOnly(l.ValidFrom):
			return nil, fmt.Errorf("%s: validFrom %q is not YYYY-MM-DD", where, l.ValidFrom)
		}
		if p, ok := casePURL[l.Case]; ok && p != l.PURL {
			return nil, fmt.Errorf("%s: case %q names two purls (%s, %s); one case is one package at one version", where, l.Case, p, l.PURL)
		}
		casePURL[l.Case] = l.PURL
		key := canonicalPURL(l.PURL) + " " + strings.ToUpper(l.CVE)
		if prev, ok := sample[key]; ok {
			if prev.Expect != l.Expect || prev.Class != l.Class {
				return nil, fmt.Errorf("%s: contradicts label %q on the same purl and CVE (%s %s): expect %s/%s, class %s vs %s; one package and CVE has one truth", where, prev.ID, l.PURL, l.CVE, prev.Expect.State, l.Expect.State, prev.Class, l.Class)
			}
			return nil, fmt.Errorf("%s: repeats label %q (same purl and CVE, %s %s); one scan judges it once, and a copy would count the same sample twice", where, prev.ID, l.PURL, l.CVE)
		}
		sample[key] = l
		seen[l.ID] = true
	}
	out := append([]Label(nil), f.Labels...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Case != out[j].Case {
			return out[i].Case < out[j].Case
		}
		return out[i].CVE < out[j].CVE
	})
	return out, nil
}

// canonicalPURL is purl with its qualifiers in sorted order, so two
// spellings of one target compare equal; the rest is kept as written.
func canonicalPURL(purl string) string {
	head, q, ok := strings.Cut(purl, "?")
	if !ok {
		return purl
	}
	q, sub, hasSub := strings.Cut(q, "#")
	parts := strings.Split(q, "&")
	sort.Strings(parts)
	out := head + "?" + strings.Join(parts, "&")
	if hasSub {
		out += "#" + sub
	}
	return out
}

// isPlainFileName is scandiff's rule for a name joined into a path: one path
// element on every platform.
func isPlainFileName(name string) bool {
	if name == "." || name == ".." || strings.ContainsAny(name, `/\:`) {
		return false
	}
	return filepath.Base(name) == name
}
