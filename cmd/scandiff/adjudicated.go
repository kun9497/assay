package main

import (
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"unicode"
)

// GrypeOnlyAdjudication is one grype-only application tuple a human has
// traced to the distro package that owns it and found fixed there, or never
// built into it, with the evidence (QA 2026-12-07). grype's binary cataloger reads an upstream
// version out of a file (/usr/bin/gzip says 1.10) that the dpkg package
// installed from a patched revision (1.10-4ubuntu4.2, past Canonical's fix
// 1.10-4ubuntu4): a false positive the ceiling would otherwise count, where
// raising the ceiling would hide the next real one with it.
//
// An adjudication matches one (type, name, version, CVE) exactly, so a new
// image digest that changes the version, or a tuple nobody traced, still
// counts. One that matches nothing in a run is printed, so a stale entry is
// seen and removed rather than kept forever.
type GrypeOnlyAdjudication struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	CVE     string `json:"cve"`
	// OwnedBy is the OS package that owns the file, at its installed version
	// ("gzip 1.10-4ubuntu4.2 (dpkg)").
	OwnedBy string `json:"ownedBy"`
	// VendorFixed is the vendor's fixed version for that package and release.
	// Exactly one of VendorFixed and VendorNotAffected is set.
	VendorFixed string `json:"vendorFixed,omitempty"`
	// VendorNotAffected is the vendor's reason the owning package never
	// carried the vulnerable code, where there is no fixed version to name:
	// Canonical builds chfn and chsh from passwd, so util-linux's
	// CVE-2022-0563 is in no util-linux build, and /usr/bin/getopt, which
	// grype read 2.37.2 from, is the wrong package's file to judge it by.
	VendorNotAffected string `json:"vendorNotAffected,omitempty"`
	// Source is where the vendor states it.
	Source string `json:"source"`
}

func (a GrypeOnlyAdjudication) key() string {
	return a.Type + "\x00" + a.Name + "\x00" + a.Version + "\x00" + a.CVE
}

func (a GrypeOnlyAdjudication) String() string {
	verdict := "fixed in " + a.VendorFixed
	if a.VendorNotAffected != "" {
		verdict = "not affected: " + a.VendorNotAffected
	}
	return fmt.Sprintf("%s %s %s %s (owned by %s, %s, %s)", a.Type, a.Name, a.Version, a.CVE, a.OwnedBy, verdict, a.Source)
}

// isHTTPSURL reports whether s parses as an https URL that names a host (QA
// 2026-12-08). The check was a prefix test, which `https://` and
// `https:///ubuntu.com/security/CVE-2022-0563` both passed: a source nobody
// can open, standing as the evidence for an exception. Nothing is fetched;
// this run is offline as often as not.
//
// net/url takes almost anything for a host, so the host is held here: a
// dotted name of letters, digits and hyphens, each label starting and ending
// with a letter or digit, and no port. That refuses a URL pasted twice
// (`https://https://...`, host "https" with an empty port), a host that is a
// space or punctuation, and `https://ubuntu.com:/x`. A vendor's advisory page
// has such a name; an entry that needs a port or an address can widen this
// when it exists.
func isHTTPSURL(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" {
		return false
	}
	// u.Host, port and all: a port's colon is not a label character, so the
	// loop below is what refuses one.
	labels := strings.Split(u.Host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || !isAlnum(l[0]) || !isAlnum(l[len(l)-1]) {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !isAlnum(l[i]) && l[i] != '-' {
				return false
			}
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// blankButSet reports whether any value is non-empty and only whitespace.
func blankButSet(values ...string) bool {
	for _, v := range values {
		if v != "" && strings.TrimSpace(v) == "" {
			return true
		}
	}
	return false
}

// validateAdjudications refuses an entry missing any of its evidence, one for
// a type the ceiling never judges, an id that is not a CVE, or a duplicate.
func validateAdjudications(as []GrypeOnlyAdjudication) error {
	seen := map[string]bool{}
	for i, a := range as {
		switch {
		case blankButSet(a.Type, a.Name, a.Version, a.CVE, a.OwnedBy, a.Source, a.VendorFixed, a.VendorNotAffected):
			// QA 2026-12-08: `"vendorNotAffected": "   "` passed the checks
			// below as a stated reason and took its tuple out of the ceiling
			// with no reason given. A value that is only whitespace states
			// nothing, in any field.
			return fmt.Errorf("grypeOnlyAdjudicated[%d] has a field that is only whitespace", i)
		case a.Type == "" || a.Name == "" || a.Version == "" || a.CVE == "" || a.OwnedBy == "" || a.Source == "":
			return fmt.Errorf("grypeOnlyAdjudicated[%d] is missing a field: type, name, version, cve, ownedBy and source are all required", i)
		case (a.VendorFixed == "") == (a.VendorNotAffected == ""):
			// Neither is an entry with no verdict; both is one that says the
			// vendor fixed code it also says was never there.
			return fmt.Errorf("grypeOnlyAdjudicated[%d] needs exactly one of vendorFixed and vendorNotAffected", i)
		case isInventoriedType(a.Type):
			return fmt.Errorf("grypeOnlyAdjudicated[%d] type %q is a type an image scan inventories, which the ceiling never judges", i, a.Type)
		case !isCVE(a.CVE):
			return fmt.Errorf("grypeOnlyAdjudicated[%d] cve %q is not a CVE id", i, a.CVE)
		case !isHTTPSURL(a.Source):
			return fmt.Errorf("grypeOnlyAdjudicated[%d] source %q is not an https URL with a host", i, a.Source)
		case seen[a.key()]:
			return fmt.Errorf("grypeOnlyAdjudicated[%d] repeats %s", i, a)
		}
		seen[a.key()] = true
	}
	return nil
}

// adjudicatedTuples splits the target's adjudications into the (tuple, type)
// pairs they cover in this grype document and the ones that matched nothing.
func adjudicatedTuples(gdoc grypeDocument, as []GrypeOnlyAdjudication) (covered map[tuple]map[string]GrypeOnlyAdjudication, unused []GrypeOnlyAdjudication) {
	if len(as) == 0 {
		return nil, nil
	}
	byKey := map[string]GrypeOnlyAdjudication{}
	for _, a := range as {
		byKey[a.key()] = a
	}
	used := map[string]bool{}
	covered = map[tuple]map[string]GrypeOnlyAdjudication{}
	// A tuple is one name and CVE; two binaries of one name at different
	// versions make the same tuple, and an adjudication of one must not hide
	// the other. A (tuple, type) is covered only when every match behind it
	// is adjudicated.
	open := map[tuple]map[string]bool{}
	for _, m := range gdoc.Matches {
		for t := range grypeTuples(grypeDocument{Matches: []grypeMatch{m}}) {
			k := GrypeOnlyAdjudication{Type: m.Artifact.Type, Name: m.Artifact.Name, Version: m.Artifact.Version, CVE: t.ID}.key()
			a, ok := byKey[k]
			if !ok {
				if open[t] == nil {
					open[t] = map[string]bool{}
				}
				open[t][m.Artifact.Type] = true
				continue
			}
			used[k] = true
			if covered[t] == nil {
				covered[t] = map[string]GrypeOnlyAdjudication{}
			}
			covered[t][m.Artifact.Type] = a
		}
	}
	for t, typs := range open {
		for typ := range typs {
			delete(covered[t], typ)
		}
	}
	for _, a := range as {
		if !used[a.key()] {
			unused = append(unused, a)
		}
	}
	return covered, unused
}

// printCounted names the grype-only tuples of each application type whose
// count is over its ceiling, so the breach says which tuples a human has to
// trace -- the one left after the adjudicated ones, say -- rather than a bare
// number.
func printCounted(stderr io.Writer, t Target, counts map[string]int, named map[string][]string) {
	typs := make([]string, 0, len(counts))
	for typ := range counts {
		typs = append(typs, typ)
	}
	sort.Strings(typs)
	for _, typ := range typs {
		if counts[typ] <= t.MaxGrypeOnlyApp[typ] {
			continue
		}
		for _, n := range named[typ] {
			fmt.Fprintf(stderr, "info: target=%s grype-only %s %s counted toward maxGrypeOnlyApp, not adjudicated\n", t.Name, typ, n)
		}
	}
}

// printAdjudications says, for one target, which grype-only tuples were left
// out of the ceiling and why, and which adjudications matched nothing.
func printAdjudications(stderr io.Writer, target string, applied []GrypeOnlyAdjudication, unused []GrypeOnlyAdjudication) {
	sort.Slice(applied, func(i, j int) bool { return applied[i].key() < applied[j].key() })
	for _, a := range applied {
		fmt.Fprintf(stderr, "info: target=%s grype-only %s not counted: adjudicated a false positive\n", target, a)
	}
	for _, a := range unused {
		fmt.Fprintf(stderr, "info: target=%s adjudication matched nothing this run, remove it if the image moved on: %s\n", target, a)
	}
}
