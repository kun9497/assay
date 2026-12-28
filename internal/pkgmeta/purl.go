package pkgmeta

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
)

type PURL struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
	// Conflicting lists, sorted, each qualifier key ParsePURL saw more than
	// once with different values (QA 2026-12-07). The lenient reader keeps
	// the first value in Qualifiers, so that a purl stays usable for
	// identity; a cataloger must not judge a package on it, because which
	// value came first is the only thing that chose it -- an Oracle purl
	// naming arch=aarch64&arch=x86_64 was judged clean in one order and
	// vulnerable in the other, both counted as evaluated. The same value
	// repeated states one thing and is not listed.
	//
	// Two spellings of one epoch, 1 and 01, are the same value (policy B).
	Conflicting []string
	// EmptyVersion is true for a purl whose name ends in "@" with nothing
	// after it. Version is "" for it as for a purl that states no version,
	// and to a reader for whom the second means every version the two are not
	// one: a version was meant and is missing (crosscheck of 2026-12-28).
	EmptyVersion bool
	// epochs is every value an epoch qualifier after the first states
	// (DistroPURLResult.OtherEpochs).
	epochs []string
}

// ConflictReason is why a package whose purl p repeats a qualifier with
// different values is not judged, "" when it does not.
func (p PURL) ConflictReason(name, version string) string {
	if len(p.Conflicting) == 0 {
		return ""
	}
	return fmt.Sprintf("the purl for %s %s states the qualifier %s more than once with different values; it is not judged on any of them",
		name, version, strings.Join(p.Conflicting, ", "))
}

var errNotPURL = errors.New("not a package URL")

// ParsePURL handles the subset of the purl spec that appears in SBOMs:
// pkg:type/namespace/name@version?qualifiers. Subpath (#…) is discarded.
// String spells p back as a purl, qualifiers in sorted order and escaped
// as purlEscape escapes them (OSPackagePURL's spelling). Used where two
// listings of one install are joined and the kept purl must carry what both
// stated (cyclonedx.mergePURL).
func (p PURL) String() string {
	var b strings.Builder
	b.WriteString("pkg:" + p.Type + "/")
	if p.Namespace != "" {
		b.WriteString(purlEscape(p.Namespace) + "/")
	}
	b.WriteString(purlEscape(p.Name))
	if p.Version != "" {
		b.WriteString("@" + purlEscape(p.Version))
	}
	keys := make([]string, 0, len(p.Qualifiers))
	for k := range p.Qualifiers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		if i == 0 {
			b.WriteByte('?')
		} else {
			b.WriteByte('&')
		}
		b.WriteString(k + "=" + purlEscape(p.Qualifiers[k]))
	}
	return b.String()
}

func ParsePURL(s string) (PURL, error) { return parsePURL(s, false) }

// ParsePURLStrict is ParsePURL that also refuses a qualifier key given more
// than once. ECMA-427 §5.6.6 makes the keys unique, so such a purl is not a
// purl at all, and the first-value-wins reading ParsePURL keeps for SBOM
// input makes the meaning depend on the order the values were written in:
// "arch=amd64&arch=arm64" and "arch=arm64&arch=amd64" named different
// packages. A VEX product is a waiver's scope, where an order-dependent
// reading turns into an order-dependent suppression (QA 2026-12-02 E9), so
// the VEX reader parses with this one and refuses the product instead.
func ParsePURLStrict(s string) (PURL, error) { return parsePURL(s, true) }

// ErrDuplicateQualifier is ParsePURLStrict's refusal of a repeated key.
var ErrDuplicateQualifier = errors.New("qualifier key given more than once")

func parsePURL(s string, strict bool) (PURL, error) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return PURL{}, fmt.Errorf("parse purl %q: %w", s, errNotPURL)
	}
	// ECMA-427 §5.6.1: a parser accepts and ignores slashes after the
	// scheme, so "pkg://oci/app" is "pkg:oci/app". Without this the
	// "//" spelling failed to parse: a VEX image product spelled that way
	// stopped scoping its statement, and a package product spelled that way
	// matched nothing, so its retraction never retracted (QA 2026-12-02 E5).
	rest = strings.TrimLeft(rest, "/")
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}

	var p PURL
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		// Parsed by hand rather than url.ParseQuery: that function decodes '+'
		// as a space (the application/x-www-form-urlencoded convention), and
		// old-syft purls carry a raw, unencoded '+' in qualifier values — RPM
		// module EVRs ("module+el8.10.0+23091+...") and SLES upstream
		// filenames ("aaa_base-84.87+git20180409...") both do, measured
		// against real syft 0.84.1 output. url.PathUnescape leaves '+' alone,
		// which is what a purl qualifier needs.
		p.Qualifiers = make(map[string]string)
		for _, pair := range strings.Split(rest[i+1:], "&") {
			if pair == "" {
				continue
			}
			rawKey, rawVal, _ := strings.Cut(pair, "=")
			key, err := url.PathUnescape(rawKey)
			if err != nil {
				return PURL{}, fmt.Errorf("parse purl %q qualifier key: %w", s, err)
			}
			key = strings.ToLower(key)
			if _, dup := p.Qualifiers[key]; dup {
				if strict {
					return PURL{}, fmt.Errorf("parse purl %q qualifier %q: %w", s, key, ErrDuplicateQualifier)
				}
				// First value wins, matching url.Values' v[0] semantics — the
				// behavior this replaces. A different value is recorded, so
				// no caller judges on the order (Conflicting).
				val, err := url.PathUnescape(rawVal)
				if key == "epoch" && !slices.Contains(p.epochs, val) {
					p.epochs = append(p.epochs, val)
				}
				first := p.Qualifiers[key]
				sameEpoch := key == "epoch" && allDigits(val) && allDigits(first) && SameEpoch(val, first)
				if err != nil || (val != first && !sameEpoch) {
					if !slices.Contains(p.Conflicting, key) {
						p.Conflicting = append(p.Conflicting, key)
						sort.Strings(p.Conflicting)
					}
				}
				continue
			}
			val, err := url.PathUnescape(rawVal)
			if err != nil {
				return PURL{}, fmt.Errorf("parse purl %q qualifier %q: %w", s, key, err)
			}
			p.Qualifiers[key] = val
		}
		rest = rest[:i]
	}

	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" || path == "" {
		return PURL{}, fmt.Errorf("parse purl %q: %w", s, errNotPURL)
	}
	// Only the type is case-insensitive. Lowercasing a name would silently
	// fail to match OSV, which is case-sensitive per ecosystem.
	p.Type = strings.ToLower(typ)

	if i := strings.LastIndexByte(path, '@'); i >= 0 {
		v, err := url.PathUnescape(path[i+1:])
		if err != nil {
			return PURL{}, fmt.Errorf("parse purl %q version: %w", s, err)
		}
		p.Version, p.EmptyVersion = v, v == ""
		path = path[:i]
	}

	segs := strings.Split(path, "/")
	for i, seg := range segs {
		d, err := url.PathUnescape(seg)
		if err != nil {
			return PURL{}, fmt.Errorf("parse purl %q segment %d: %w", s, i, err)
		}
		segs[i] = d
	}
	if segs[len(segs)-1] == "" {
		return PURL{}, fmt.Errorf("parse purl %q: empty name", s)
	}
	p.Name = segs[len(segs)-1]
	p.Namespace = strings.Join(segs[:len(segs)-1], "/")
	return p, nil
}

// GoModuleName is the module a pkg:golang purl names in a document that also
// names the component itself, as documentName. It is the purl's namespace and
// name, except where a producer writes a purl those two do not spell the
// module path in, and the document's own name says so (review 2026-12-23,
// second round):
//
//   - syft from 1.3 to 1.20 keeps the path's first three segments and writes
//     the rest as the subpath: pkg:golang/github.com/go-git/go-git@v5.4.2#v5
//     for github.com/go-git/go-git/v5. Looked up under the short path, that
//     showed 5 findings of 14, and a module nothing is filed under the short
//     path of showed none, counted as evaluated. The document's name is taken
//     only when it is exactly the path with the subpath joined back. The
//     subpath alone says nothing: the purl specification's golang subpath is
//     a package inside the module.
//   - Trivy lower-cases the path (measured on Trivy 0.74.0:
//     pkg:golang/github.com/azure/... for github.com/Azure/...), and Go
//     module paths, and the advisories filed under them, are case-sensitive.
//     The document's name is taken when case is all it differs in. Of equal
//     length, so that a letter outside ASCII that folds to one within it
//     (KELVIN SIGN to k) is not a difference of case.
//
// A purl with no namespace is left alone: a module path's first element is
// lower-case by Go's own rule, so it has no other spelling, and the one name
// that is no module path, the toolchain's "stdlib", is a module only so
// spelled. raw is the purl p was parsed from, which holds the subpath.
func GoModuleName(p PURL, raw, documentName string) string {
	if p.Namespace == "" {
		return p.Name
	}
	path := p.Namespace + "/" + p.Name
	if sub := purlSubpath(raw); sub != "" && documentName == path+"/"+sub {
		return documentName
	}
	if len(documentName) == len(path) && strings.EqualFold(documentName, path) {
		return documentName
	}
	return path
}

// GoPURLPath is the module path a pkg:golang purl spells: its namespace and
// name, and the subpath joined on where raw, the purl p was parsed from, has
// one. Whether that subpath is part of a module's path or a package inside
// the module the purl alone does not say (GoModuleName); the caller compares
// the whole with a module path it knows.
func GoPURLPath(p PURL, raw string) string {
	path := p.Name
	if p.Namespace != "" {
		path = p.Namespace + "/" + path
	}
	if sub := purlSubpath(raw); sub != "" {
		path += "/" + sub
	}
	return path
}

// purlSubpath is a purl's subpath, its segments percent-decoded and the
// slashes around it dropped, or "" when it has none or it does not decode.
// ParsePURL discards it: it identifies nothing a package is looked up by.
func purlSubpath(raw string) string {
	_, sub, _ := strings.Cut(raw, "#")
	sub, err := url.PathUnescape(strings.Trim(sub, "/"))
	if err != nil {
		return ""
	}
	return sub
}

// purlTypeToEcosystem maps purl types to OSV ecosystem keys. Distro types (apk,
// deb, rpm) are absent on purpose: their ecosystem key includes the release
// (D6), which a purl does not carry, so they cannot be resolved here.
var purlTypeToEcosystem = map[string]string{
	"golang": "Go",
	"npm":    "npm",
	"pypi":   "PyPI",
	// OSV writes pkg:cargo/<crate> and keys the ecosystem "crates.io"; the
	// purl type and the ecosystem name differ, which is why this map exists.
	"cargo": "crates.io",
	// gem, nuget and composer also differ from their OSV ecosystem key;
	// maven happens to share its spelling, but is listed all the same so the
	// map stays the single place every purl type is resolved.
	"gem":      "RubyGems",
	"nuget":    "NuGet",
	"composer": "Packagist",
	"maven":    "Maven",
	// D99: Bitnami is a purl-type-keyed ecosystem, not a distro, even though
	// it names applications rather than a language package manager — it has
	// no os-release of its own (current images are Photon-based, frozen
	// legacy images Debian-based, D96/D7), so a Bitnami app package keys the
	// same way a Go or npm one does: by its purl type alone, with no release
	// axis (D6 does not apply, the same way it does not for Wolfi/Echo).
	// Measured 2026-08-27: OSV's own "Bitnami" ecosystem string is bare on
	// 100% of the 9,059-record archive, and syft's own purl type for these
	// packages is "bitnami" (pkg:bitnami/postgresql@18.6.0-3).
	"bitnami": "Bitnami",
}

func EcosystemForPURLType(typ string) (string, bool) {
	e, ok := purlTypeToEcosystem[strings.ToLower(typ)]
	return e, ok
}

// NormalizeName renders a package name in the form its ecosystem's advisory
// database is keyed on. It is the single definition of that mapping: the store
// applies it when indexing and when looking up, and the matcher applies it when
// filtering affected entries. If any of those three stopped agreeing, the
// mismatch would surface as a lookup that returns nothing — no error, no skip,
// just a package silently reported as clean.
//
// PyPI is the case that matters most. PEP 503 lowercases and folds runs of
// "-", "_" and "." into a single "-", and OSV publishes only normalized names:
// all 1,586 distinct PyPI names in the live dump are already in that form.
// syft is not — it emits pkg:pypi/Jinja2 and pkg:pypi/PyYAML verbatim from the
// installed metadata, so without this every mixed-case PyPI package missed
// every advisory it had.
//
// NuGet package IDs are case-insensitive — the NuGet client and gallery both
// treat "Newtonsoft.Json" and "newtonsoft.json" as one package — and OSV's own
// advisory names are not consistently cased: measured, 98% of advisory names
// in the live NuGet dump are mixed-case. A lowercase fold is enough; NuGet has
// no PEP 503-style separator folding to also apply.
//
// Packagist and crates.io names are case-insensitive too, and canonically
// lower-case where it matters here: Composer requires a lower-case
// vendor/name and composer.lock records it that way, and crates.io refuses a
// name that differs from an existing one only by case. OSV's records are not
// consistent about it -- measured 2026-11-20, GHSA files KnpLabs/knp-snappy,
// WWBN/AVideo, SurrealDB, Deno, Tauri and mdBook under capitals -- so a
// lockfile's own lower-case name reached none of those advisories: evaluated,
// no skip, clean. A lower-case fold on both sides joins them. crates.io also
// treats '-' and '_' as one for uniqueness, which is NOT folded: a lockfile
// and an advisory both carry the crate's one published spelling.
//
// Go, RubyGems and Maven names are case-sensitive in their own registries.
// npm's are lower-case by rule since 2017 but its registry still holds legacy
// mixed-case packages that are distinct from their lower-case namesakes
// (JSONStream and jsonstream), so a fold there would join two packages. They
// — and every other ecosystem — are returned unchanged.
func NormalizeName(ecosystem, name string) string {
	switch ecosystem {
	case "PyPI":
		var b strings.Builder
		b.Grow(len(name))
		var lastSep bool
		for _, r := range strings.ToLower(name) {
			if r == '-' || r == '_' || r == '.' {
				if !lastSep {
					b.WriteByte('-')
					lastSep = true
				}
				continue
			}
			lastSep = false
			b.WriteRune(r)
		}
		return b.String()
	case "NuGet", "Packagist", "crates.io":
		return strings.ToLower(name)
	default:
		return name
	}
}
