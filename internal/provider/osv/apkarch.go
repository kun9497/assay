package osv

import (
	"cmp"
	"hash/fnv"
	"io"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
)

// apkEntryArches is the architecture a Chainguard or Wolfi entry is written
// for, from its purl's arch qualifier, or nil (D184).
//
// The feed changed shape after D88 measured it: it now publishes one record
// per (package, architecture), and 13,942 Chainguard (package, CVE) groups
// state different ranges per architecture. Read without the qualifier, an
// amd64 package was judged by the aarch64 record too: twice the rows, and the
// other architecture's fixed version among them. Stored on Affected.Arches,
// the gate Oracle's entries already pass through (QA L4) holds each record to
// its own architecture, and applies it where the scan cannot tell one. (Since
// 2026-12-24 the matcher also reads a record for the other architecture when
// that one has no record of the vulnerability and this one states a fix:
// loneArchRecord.)
//
// Only these two keys: no other apk feed was measured to scope its records
// this way, and an arch read off a purl that merely names where a package
// was built would drop real findings.
func apkEntryArches(ecosystem, purl string) []string {
	if purl == "" || !perArchFeed(ecosystem) {
		return nil
	}
	u, err := pkgmeta.ParsePURL(purl)
	if err != nil {
		return nil
	}
	arch := strings.ToLower(u.Qualifiers["arch"])
	if arch == "" {
		return nil
	}
	return []string{arch}
}

// perArchFeed names the two keys of the feed that writes a record per
// architecture. The matcher holds the same pair.
func perArchFeed(ecosystem string) bool {
	return ecosystem == "Chainguard" || ecosystem == "Wolfi"
}

// archStatements is what a per-architecture feed says and has taken back,
// collected while its archive is read, to answer one question at the end:
// which vulnerabilities of a package were withdrawn for one architecture
// while the record of another still stands (D184 revised 2026-12-28). The
// withdrawn records are not stored (D16), and without this the matcher could
// not tell such a counterpart from one the feed never wrote.
//
// standing is keyed by a hash because Chainguard's archive makes about a
// million of these statements, and a set of strings that size is memory the
// nightly build does not have to spare. Two that shared a 64-bit hash would
// at worst add or drop one line of evidence.
type archStatements struct {
	standing  map[uint64]uint64          // statement -> the architectures with a standing record
	bits      map[string]uint64          // architecture -> its bit; "" is a record for every one
	withdrawn map[archStatement]struct{} // every withdrawn statement that names an architecture
}

type archStatement struct{ ecosystem, name, arch, vulnerability string }

func (s archStatement) hash() uint64 {
	h := fnv.New64a()
	for _, part := range []string{s.ecosystem, s.name, s.vulnerability} {
		_, _ = io.WriteString(h, part)
		_, _ = h.Write([]byte{0})
	}
	return h.Sum64()
}

func (s *archStatements) bit(arch string) uint64 {
	b, ok := s.bits[arch]
	if !ok {
		// Past 64 architectures the shift is 0 and the statement is not
		// recorded; the feed writes two.
		b = 1 << len(s.bits)
		s.bits[arch] = b
	}
	return b
}

// observe records what a converted record states, or stated until it was
// withdrawn. Its names are the ones the matcher joins two records by: aliases
// and upstream, never its own id. Nil-safe, for a conversion nobody counts.
func (s *archStatements) observe(a advisory.Advisory, withdrawn bool) {
	if s == nil {
		return
	}
	for _, aff := range a.Affected {
		if !perArchFeed(aff.Ecosystem) || (withdrawn && len(aff.Arches) == 0) {
			continue
		}
		if s.bits == nil {
			s.standing, s.bits, s.withdrawn = map[uint64]uint64{}, map[string]uint64{}, map[archStatement]struct{}{}
		}
		arches := aff.Arches
		if len(arches) == 0 {
			arches = []string{""}
		}
		for _, names := range [][]string{a.Aliases, a.Upstream} {
			for _, v := range names {
				if v = strings.ToUpper(strings.TrimSpace(v)); v == "" {
					continue
				}
				for _, arch := range arches {
					st := archStatement{aff.Ecosystem, aff.Name, arch, v}
					if withdrawn {
						s.withdrawn[st] = struct{}{}
					} else {
						s.standing[st.hash()] |= s.bit(arch)
					}
				}
			}
		}
	}
}

// counterparts is the withdrawn statements another architecture's standing
// record would otherwise be read in place of, sorted. A statement with a
// standing record for its own architecture too was replaced, not taken back,
// and one nobody states any more changes no reading; neither is kept.
func (s *archStatements) counterparts() []store.WithdrawnArch {
	if s == nil {
		return nil
	}
	type scope struct{ ecosystem, name, arch string }
	found := map[scope][]string{}
	for st := range s.withdrawn {
		standing := s.standing[st.hash()]
		if standing == 0 || standing&(s.bit(st.arch)|s.bit("")) != 0 {
			continue
		}
		k := scope{st.ecosystem, st.name, st.arch}
		found[k] = append(found[k], st.vulnerability)
	}
	out := make([]store.WithdrawnArch, 0, len(found))
	for k, ids := range found {
		slices.Sort(ids)
		out = append(out, store.WithdrawnArch{Ecosystem: k.ecosystem, Name: k.name, Arch: k.arch, Vulnerabilities: ids})
	}
	slices.SortFunc(out, func(a, b store.WithdrawnArch) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Arch, b.Arch))
	})
	return out
}
