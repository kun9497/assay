// Package apkdb turns /lib/apk/db/installed into the normalized inventory.
//
// This is where D8 actually starts mattering for Alpine: apk's "origin" field
// (o:) is the source package an advisory may be keyed on, and it is populated
// here, at catalog time, exactly as it is from cyclonedx's
// syft:metadata:originPackage property. Nothing downstream — matcher, store,
// comparer — changes for this being a different Cataloger.
//
// D95 adds a second, narrower join for the same reason: apk's "provides"
// field (p:) is populated here too, because BellSoft's Alpaquita advisories
// are written against names (e.g. "openjdk26-lite") that are neither an
// installed package's own name nor its D8 origin — only reachable through a
// sibling package's provides clause. See pkgmeta.Package.Provides' own doc
// comment for the measurement, and internal/matcher for the join itself.
package apkdb

import (
	"bufio"
	"bytes"
	"io"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// installedPath is recorded on every Location produced here. It never varies
// per package — this whole cataloger only ever reads one file — so it is a
// constant rather than something threaded through every call.
const installedPath = "/lib/apk/db/installed"

// record is the subset of one apk-db record this cataloger reads. Keeping
// architecture here even though pkgmeta.Package has no field for it is what
// makes the case-sensitivity dispatch below testable in isolation: without
// it, the A:/a: collision this format invites would only be observable by
// accident, if a file's permission string happened to overwrite a field
// Package actually exposes.
type record struct {
	name     string // P: package name
	version  string // V: package version
	arch     string // A: architecture — the purl's arch qualifier (D121), never part of a lookup key
	origin   string // o: origin/source package (D8)
	provides string // p: provides clause, raw and unparsed (D95)
	fields   bool   // any <letter>:<value> line: not the gap between two blank lines
}

// Parse reads an apk installed-database (/lib/apk/db/installed) and returns
// the packages it names.
//
// ecosystem is supplied by the caller — Distro.Ecosystem(), e.g. "Alpine:v3.19"
// — rather than derived here, because a bare package record cannot know its
// distro's release (D6, D7): the same apk record means a different set of
// fixed versions on 3.18 versus 3.19.
func Parse(r io.Reader, ecosystem string) ([]pkgmeta.Package, error) {
	recs, err := parseRecords(r)
	if err != nil {
		return nil, err
	}

	pkgs := make([]pkgmeta.Package, 0, len(recs))
	for _, rec := range recs {
		if rec.name == "" {
			// No P: line means this was never a package record. Emitting one
			// anyway would hand the matcher a lookup key of "" that can only
			// ever miss — a silent false negative, not a harmless empty entry.
			continue
		}
		pkgs = append(pkgs, toPackage(rec, ecosystem))
	}
	return pkgs, nil
}

// HasPackage reports whether an apk installed-database contains a package
// named exactly want (case-sensitive, exact match — never a prefix: an
// image carrying "clnstrt-baselayout-data" but not "clnstrt-baselayout"
// itself must not match).
//
// D101's marker probe: CleanStart ships no /etc/os-release at all, so the
// only signal scancmd has for routing a no-os-release apk image to
// CleanStart is a specific package's presence inside the SAME database
// Parse would otherwise ingest — "clnstrt-baselayout", measured present in
// 11/11 real pulled CleanStart images. This is deliberately narrower than a
// full Parse: the caller needs a yes/no answer BEFORE it knows what
// ecosystem key to hand Parse, so building full pkgmeta.Package values here
// would be wasted work on the (overwhelmingly common) path where the
// answer is no.
func HasPackage(r io.Reader, want string) (bool, error) {
	recs, err := parseRecords(r)
	if err != nil {
		return false, err
	}
	for _, rec := range recs {
		if rec.name == want {
			return true, nil
		}
	}
	return false, nil
}

// UnnamedRecord reports whether an installed-database holds a record with no
// P: line, which Parse passes over. Data that does not read is Parse's to
// say, and is not one.
func UnnamedRecord(data []byte) bool {
	recs, err := parseRecords(bytes.NewReader(data))
	return err == nil && slices.ContainsFunc(recs, func(r record) bool { return r.fields && r.name == "" })
}

func toPackage(rec record, ecosystem string) pkgmeta.Package {
	p := pkgmeta.Package{
		Name:      rec.name,
		Version:   rec.version,
		Type:      "apk",
		Ecosystem: ecosystem,
		// D121: only the purl's arch qualifier reads it.
		Arch:      rec.arch,
		Locations: []pkgmeta.Location{{Path: installedPath}},
	}
	if rec.origin != "" {
		// D8: only Name is set. Alpine binary packages carry their source
		// package's own version, so SourcePackage.Version staying empty is
		// correct here, not a gap — the comparer uses rec.version above.
		p.Source = &pkgmeta.SourcePackage{Name: rec.origin}
	}
	if provides, versions := parseProvides(rec.provides); len(provides) > 0 {
		p.Provides = provides
		p.ProvidesVersion = versions
	}
	return p
}

// provideCapabilityPrefixes are the apk provides-clause prefixes that name a
// file, command or pkg-config capability rather than a package (D95): so:
// (shared-library soname), cmd: (an executable on PATH), pc: (a pkg-config
// module). No advisory this project has measured is ever authored against
// one of these — joining on them would be a different, unsound mechanism
// from the plain package-name join Package.Provides exists for — so every
// token carrying one is dropped entirely rather than stored stripped of its
// prefix, which would make it indistinguishable from a real package name.
var provideCapabilityPrefixes = []string{"so:", "cmd:", "pc:"}

func isCapabilityProvide(token string) bool {
	for _, prefix := range provideCapabilityPrefixes {
		if strings.HasPrefix(token, prefix) {
			return true
		}
	}
	return false
}

// parseProvides splits one apk `p:` clause's raw value into the bare package
// names it declares and, for the entries that carried one, the version
// alongside each (D95). Order is preserved and duplicates are not folded —
// this is a straight per-token parse, not a set; the matcher is what dedupes
// against a package's own Name and Source name.
//
// A single real provides clause carries both a bare name ("java-jdk") and a
// version-qualified one ("openjdk26-lite-jdk=26.0.2.1_p1-r0") side by side —
// measured on a Liberica JDK package's own installed record — so both shapes
// have to be handled, not just whichever this project's first measured
// example happened to show.
func parseProvides(raw string) ([]string, map[string]string) {
	if raw == "" {
		return nil, nil
	}
	var names []string
	var versions map[string]string
	for _, tok := range strings.Fields(raw) {
		if isCapabilityProvide(tok) {
			continue
		}
		name, version, hasVersion := strings.Cut(tok, "=")
		if name == "" {
			continue
		}
		names = append(names, name)
		if hasVersion && version != "" {
			if versions == nil {
				versions = make(map[string]string)
			}
			versions[name] = version
		}
	}
	return names, versions
}

// parseRecords splits the file on blank lines and reads the four fields this
// cataloger cares about from each block.
//
// Records are separated by a blank line; the real fixture also ends with one,
// and a doubled blank line between two records is legal too — both are just
// "no fields since the last flush" and must not fabricate an empty record.
//
// Every line is <letter>:<value>. Keys are case-sensitive on purpose: A
// (architecture) and a (a file's owner/permission triple) are unrelated
// fields that happen to share a letter, and so are T (description) and t
// (build timestamp) — 'P' (name) and 'p' (provides) is the pair that matters
// most, since 'p' sits later in this file's own field order and a
// case-folded dispatch would let a provides-clause line overwrite the name a
// P: line already set. In the real fixture file-level fields (a, F, R, Z, M)
// outnumber package-level ones roughly 5:1, so this is the common line, not
// the edge case. Dispatch happens on the raw first byte of the key, never on
// a case-folded copy of it.
func parseRecords(r io.Reader) ([]record, error) {
	var (
		recs []record
		cur  record
	)

	flush := func() {
		recs = append(recs, cur)
		cur = record{}
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}

		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			// Not a <letter>:<value> line. Skipped rather than treated as a
			// parse failure: one stray line says nothing about whether the
			// rest of the file is trustworthy, the same reasoning osrelease
			// applies to its own malformed lines.
			continue
		}

		cur.fields = true
		switch key[0] {
		case 'P':
			cur.name = value
		case 'V':
			cur.version = value
		case 'A':
			cur.arch = value
		case 'o':
			cur.origin = value
		case 'p':
			cur.provides = value
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	// The last record has no trailing blank line to trigger a flush unless
	// the producer added one (the real fixture does). Flushing unconditionally
	// after the loop is safe either way: a file that already ended on a blank
	// line leaves cur zeroed, and Parse already treats a zero-value record
	// (no P: line) as "not a package" — the same rule a doubled blank line's
	// phantom empty block needs, so no separate handling belongs here.
	flush()
	return recs, nil
}

// maxLine bounds one line of a package database. Not bufio.Scanner's default
// 64 KiB, which real packages' dependency and provides lines exceed (QA
// 2026-11-20); past this a line still fails loudly through sc.Err().
const maxLine = 16 << 20
