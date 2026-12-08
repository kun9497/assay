package main

import (
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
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

// isHTTPSURL reports whether s is an https URL that names a host (QA
// 2026-12-08). The check was a prefix test, which `https://` and
// `https:///ubuntu.com/security/CVE-2022-0563` both passed: a source nobody
// can open, standing as the evidence for an exception. Nothing is fetched;
// this run is offline as often as not.
//
// net/url takes almost anything for a host, so the host and the port are
// held here, each on its own. The first version of this check read the port
// as part of the name and refused `https://ubuntu.com:443/...`, the same
// address as the URL without it; it also took `256.256.256.256` for a name.
//
//   - The port, when one is written, is a number from 1 to 65535. A colon
//     with nothing after it is refused: no one writes that on purpose, and it
//     is what a URL pasted twice looks like (`https://https://...` has the
//     host "https" and an empty port).
//   - A bracketed host is an IPv6 address.
//   - A host whose last label is a number is an IPv4 address and must be a
//     valid dotted-decimal one. A browser also reads a `0x` label as a
//     number, so that spelling is a number here too and is refused: an
//     advisory page is not cited by a hex address.
//   - Neither kind of address may be the unspecified one (`0.0.0.0`, `::`).
//   - Any other host is a name: labels of letters, digits and hyphens, none
//     empty, none starting or ending with a hyphen. One label is a name
//     (an intranet host); a final dot is the root and is allowed. Letters
//     outside ASCII are letters, and a combining mark may follow one; digits
//     are ASCII's, since a browser folds the others to those and a label of
//     fullwidth digits would be the number this rule refuses.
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
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return isURLHost(u.Hostname(), strings.HasPrefix(u.Host, "["))
}

// hostProfile is how a browser turns a host into the name it looks up: UTS
// #46 mapping (case, width, the dots that are not "."), the Bidi rule, the
// joiner rules, punycode both ways. Hyphen positions are left to the label
// check below, which holds a leading or trailing one for every label; a
// browser allows hyphens in the middle (`r3---sn-abc`), and so does this.
// StrictDomainName is the STD3 rule: an ASCII character that is not a
// letter, a digit or a hyphen (`_`, `*`) is refused, where a browser lets
// some through; a vendor's advisory host has none.
var hostProfile = idna.New(idna.MapForLookup(), idna.StrictDomainName(true), idna.BidiRule(), idna.CheckJoiners(true), idna.CheckHyphens(false), idna.Transitional(false))

// isURLHost reports whether h, a URL's host with its port and brackets
// removed, is an address or a name someone could open.
//
// The host is normalised FIRST and judged after (QA 2026-12-08). Judged as
// typed, `256.256.256.0ｘ10` with a fullwidth x was a name of letters and
// digits, while a browser folds the x, reads the last label as a number and
// refuses the address; a label mixing Hebrew and Latin passed although the
// Bidi rule forbids it; and a host written with the ideographic full stop,
// which is a dot to a browser, was one label holding a symbol. After
// normalisation the host is ASCII and the rules below are about ASCII only.
func isURLHost(h string, bracketed bool) bool {
	if bracketed {
		addr, err := netip.ParseAddr(h)
		return err == nil && addr.Is6() && addr.Zone() == "" && !addr.IsUnspecified()
	}
	h, err := hostProfile.ToASCII(h)
	if err != nil {
		return false
	}
	h = strings.TrimSuffix(h, ".")
	labels := strings.Split(h, ".")
	if isNumberLabel(labels[len(labels)-1]) {
		addr, err := netip.ParseAddr(h)
		return err == nil && addr.Is4() && !addr.IsUnspecified()
	}
	// Which characters a label may hold is the profile's STD3 rule: letters,
	// digits and hyphens once the name is ASCII. What is left for here is
	// where a hyphen may not be, and a label that is not there at all.
	for _, l := range labels {
		if l == "" || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
	}
	return true
}

// isNumberLabel reports whether a host's last label makes the host a number
// to a URL parser: decimal digits, or `0x` and hex digits. An empty label
// counts as one, and then fails as an address, which is the right answer for
// a host that ends in two dots or is empty.
func isNumberLabel(l string) bool {
	if rest, ok := strings.CutPrefix(strings.ToLower(l), "0x"); ok {
		return strings.Trim(rest, "0123456789abcdef") == ""
	}
	return strings.Trim(l, "0123456789") == ""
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
