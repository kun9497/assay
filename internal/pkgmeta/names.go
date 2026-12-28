package pkgmeta

import (
	"regexp"
	"strings"
	"unicode"
)

// Whether a name is one its ecosystem can hold. A lockfile reader asks before
// it catalogs a package: a name with a stray blank or an invisible character
// matches no advisory, so cataloged it is a package counted as evaluated and
// clean. Such a name is refused, never repaired: which package the file meant
// is what the damage took away.
//
// Each rule is what the ecosystem's own tool accepts from any package ever
// published, not what it asks of a new one: npm's registry still holds names
// with capitals.

// npmSegment is a run of the characters encodeURIComponent leaves alone,
// which is validate-npm-package-name's test, not beginning with a dot.
var npmSegment = regexp.MustCompile(`^[A-Za-z0-9\-_!~*'()][A-Za-z0-9\-_.!~*'()]*$`)

// ValidNPMName reports whether npm can have a package of this name:
// "lodash" or "@scope/lodash".
func ValidNPMName(name string) bool {
	if scoped, ok := strings.CutPrefix(name, "@"); ok {
		scope, rest, cut := strings.Cut(scoped, "/")
		return cut && npmSegment.MatchString(scope) && npmSegment.MatchString(rest)
	}
	return npmSegment.MatchString(name)
}

// pypiName is the name grammar of PEP 508 and the packaging specifications.
var pypiName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// ValidPyPIName reports whether name is a Python distribution's.
func ValidPyPIName(name string) bool { return pypiName.MatchString(name) }

// ValidCrateName reports whether name is one Cargo accepts for a package.
// crates.io itself takes ASCII only; Cargo lets a local crate use any letter.
func ValidCrateName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
	})
}
