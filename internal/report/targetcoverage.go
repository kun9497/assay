package report

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/matcher"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/store"
	"github.com/kun9497/assay/internal/version"
	"sort"
)

// The four states a scanned ecosystem key can be in (D111). Each reuses a
// question the matcher already asks, in the order it asks it, so a key's state
// is the reason its packages were or were not judged: version.For (D9), then
// Covers (D20), then Provenance.Frozen (D110).
const (
	// CoverageLive is a key the database holds and still refreshes.
	CoverageLive = "live"
	// CoverageFrozen is a key the database holds from data carried forward
	// because the upstream stopped publishing some or all of it (D110).
	// Its packages ARE evaluated — against data that will not be refreshed.
	CoverageFrozen = "frozen"
	// CoverageNotInDatabase is a key this build can compare versions for and
	// the database does not hold: a routed release the data lacks.
	CoverageNotInDatabase = "not-in-database"
	// CoverageNoComparer is a key this build cannot compare versions for at
	// all, which includes "" — the key an inventory from an /etc/os-release
	// assay does not route is cataloged under.
	CoverageNoComparer = "no-comparer"
)

// The values each InventoryScopeRecord field takes (D111). ScopePartial is
// D160's fourth, for applicationPackages only: the image probes read npm
// packages under fixed roots and Go binaries in the bin directories, and
// nothing else inside the image, so the half is neither read nor not-read.
// A new value is a change of meaning for a consumer switching on the three,
// which is why schema 18 is a breaking bump (docs/compatibility.md).
const (
	ScopeRead    = "read"
	ScopeNone    = "none"
	ScopeNotRead = "not-read"
	ScopePartial = "partial"
)

// CoverageRecord is what the database could do for one ecosystem key the
// scanned inventory holds (D111) — present for every key, whether or not a
// finding sits under it. That is the point: D110 put frozenSince on a
// finding, and a clean scan has no finding to carry it, so an image whose only
// key was frozen read exactly like a clean scan on current data.
//
// No omitempty except FrozenSince, on SkippedRecord.Cause's reasoning: an empty
// provider or dataAsOf is an answer ("no provider declares this key", "the
// provider recorded no date"), and the shape must not vary per record.
// FrozenSince is omitted on a live key the way FindingRecord.FrozenSince is.
type CoverageRecord struct {
	Ecosystem string `json:"ecosystem"`
	// Packages is how many inventory packages sit under the key; Evaluated is
	// how many of them the matcher judged — Summarize's own definition, split
	// by key, so these sum to summary.evaluated.
	Packages  int    `json:"packages"`
	Evaluated int    `json:"evaluated"`
	State     string `json:"state"`
	// Provider is the Meta.Providers entry that declares the key, "" when
	// none does. DataAsOf is when that provider's data for THIS key was
	// current (D12) as a full-date -- the key's own archive date where the
	// provider recorded one (Provenance.KeyAsOf, D113 revised), its DataAsOf
	// otherwise -- and "" when it recorded neither.
	Provider    string `json:"provider"`
	DataAsOf    string `json:"dataAsOf"`
	FrozenSince string `json:"frozenSince,omitempty"`
}

// DistroRecord is the scanned target's /etc/os-release identity (D111). It
// exists so a distro assay does not route (CentOS, D50) is NAMED in the
// result: before it, the only trace was the skip reason
// `no version comparer for ecosystem ""`, indistinguishable by cause from a
// routed release the database happens to lack, and D36 forbids a policy to
// match on reason text.
//
// No omitempty: recognized false and ecosystem "" are the statement this
// record exists to make.
type DistroRecord struct {
	ID         string `json:"id"`
	VersionID  string `json:"versionId"`
	Ecosystem  string `json:"ecosystem"`
	Recognized bool   `json:"recognized"`
}

// InventoryScopeRecord says which halves of an image's contents the inventory
// came from (D111), each ScopeRead, ScopeNone or ScopeNotRead — so the limit
// D70 recorded (application packages inside an image are not read) reaches the
// reader of the document, not only the reader of the docs.
//
// Image targets only. A directory, an SBOM or a binary has no OS database or
// /opt/bitnami to have read or not, and an object saying so would be three
// claims about things that are not there.
type InventoryScopeRecord struct {
	OSPackages          string `json:"osPackages"`
	Bitnami             string `json:"bitnami"`
	ApplicationPackages string `json:"applicationPackages"`
	// ApplicationScope is applicationPackages per ecosystem (D160): which
	// application inventories the image path probed, where, and what it
	// found; and which it never reads. Present whenever applicationPackages
	// is partial, so a consumer can tell "npm was probed at these roots and
	// held nothing" from "Python was not looked at".
	ApplicationScope []ApplicationScopeRecord `json:"applicationScope,omitempty"`
	// UnpackagedRuntimes (schema 35, D191) lists the language runtimes the
	// image holds that no OS package installed: Node.js, PHP and Python
	// executables by name. They are in no inventory and were compared with
	// no advisory. The list is what was recognised, never every runtime:
	// one under another name is not in it.
	UnpackagedRuntimes []RuntimeRecord `json:"unpackagedRuntimes,omitempty"`
}

// RuntimeRecord is one such runtime: which, the version its executable
// states ("" when it states none this reads), and where it is.
type RuntimeRecord struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Path    string `json:"path"`
}

// UnpackagedRuntimesLine is the sentence for D191's list, or "" when it is
// empty. Ten are named, as for the unversioned Go binaries.
func UnpackagedRuntimesLine(s *InventoryScopeRecord) string {
	if s == nil || len(s.UnpackagedRuntimes) == 0 {
		return ""
	}
	shown := s.UnpackagedRuntimes
	more := ""
	if len(shown) > 10 {
		more = fmt.Sprintf(" and %d more", len(shown)-10)
		shown = shown[:10]
	}
	parts := make([]string, 0, len(shown))
	for _, r := range shown {
		name := r.Name
		if r.Version != "" {
			name += " " + r.Version
		}
		parts = append(parts, name+" ("+r.Path+")")
	}
	return fmt.Sprintf("%d language runtime(s) not installed by an OS package were found and compared with no advisory: %s%s",
		len(s.UnpackagedRuntimes), strings.Join(parts, ", "), more)
}

// ApplicationScopeRecord is one ecosystem's share of an image's application
// scope (D160): State is ScopeRead (the probe ran and found content there --
// installed package.json files, or a Go binary -- whether or not each became
// a package; a version-less package.json is a counted skip, D36, and the
// tree it sits in was read), ScopeNone (the probe ran and found nothing at
// its roots), ScopePartial (the probe ran and a candidate at its roots was a
// link that did not resolve -- npm only, QA 2026-11-10; the candidate is in
// the document's unread list) or ScopeNotRead (nothing reads this ecosystem
// inside an image),
// and Roots names the fixed locations a probe reads, so "read" is never
// mistaken for "the whole image".
//
// D180 (schema 29). Reach says how far the probe looks: ReachImage is the
// whole image (npm and PyPI by the shape of a path, Go by reading every
// executable's build info); ReachRoots is the listed Roots and nothing
// else, which no probe is any more since Go left the bin directories in
// D180's stage 2 -- the value stays for a probe that is. On an npm record of reach image, Roots are
// no longer where packages are read but where symbolic links are followed:
// everywhere else a manifest is read only as a file at its own path. A PyPI
// record of reach image has no Roots.
//
// OSOwned is how many manifests the probe found and left to the OS
// inventory because an OS package installed them; present, zero included,
// on every record whose probe applies that rule. Archives is how many Java
// archives the image holds, on the Maven record, by any name one goes by:
// the ones read, and with them the ones left to the OS inventory and the
// ones listed unread (D193). A pom.properties that stands unpacked in the
// image is no archive and not among them, though it makes State read and is
// counted in OSOwned and Unidentified like one. Unreadable lists the Yarn Plug'n'Play
// loaders (.pnp.cjs, .pnp.js) in the image, on the npm record: the packages such an
// install holds sit in zip files under no node_modules, and are not read.
type ApplicationScopeRecord struct {
	Ecosystem string   `json:"ecosystem"`
	State     string   `json:"state"`
	Reach     string   `json:"reach,omitempty"`
	Roots     []string `json:"roots,omitempty"`
	OSOwned   *int     `json:"osOwned,omitempty"`
	Archives  *int     `json:"archives,omitempty"`
	// Unidentified (schema 37, D193) is, on the Maven record, how many Java
	// archives, nested ones included, carry no pom.properties this could
	// take an identity from, and pom.properties files, in an archive or
	// unpacked in the image, that state none. Each is one counted skip in the
	// summary: it is there and nothing in it was compared with an advisory.
	Unidentified *int `json:"unidentified,omitempty"`
	// UnidentifiedList carries what Unidentified counts from the probes to
	// the scan, which reports it as the document's unidentifiedArchives[]
	// (D196). Not part of this record's JSON: a directory or jar scan has
	// the same list and no scope record to hold it.
	UnidentifiedList []UnidentifiedArchive `json:"-"`
	Unreadable       []string              `json:"unreadable,omitempty"`
	// Unversioned (schema 31, D183) names, on the Go record, the binaries
	// no OS package owns whose main module states no version, as
	// "path (module)": the program itself was compared with no advisory,
	// only its dependencies and toolchain were. Each is one counted skip in
	// the summary (notEvaluated, targetIncomplete), as it is when the
	// binary is scanned as a file.
	Unversioned []string `json:"unversioned,omitempty"`
}

// OSPackagesSentence says, for an image scan that went on without an OS
// package inventory (D183), why there is none; "" when OS packages were read.
func OSPackagesSentence(s *InventoryScopeRecord) string {
	if s == nil {
		return ""
	}
	switch s.OSPackages {
	case ScopeNone:
		return "no OS package database was found in the image, so no OS package was checked"
	case ScopeNotRead:
		return "the image names an OS distribution but its package database was not found, so its OS packages were not checked"
	}
	return ""
}

// UnversionedGoLine is the sentence for the Go binaries whose own module
// carries no version (D183), or "" when there is none.
func UnversionedGoLine(s *InventoryScopeRecord) string {
	if s == nil {
		return ""
	}
	for _, a := range s.ApplicationScope {
		if a.Ecosystem != "Go" || len(a.Unversioned) == 0 {
			continue
		}
		// Ten are named; an image of hundreds of plugin binaries would
		// otherwise print one line of tens of kilobytes. The JSON record
		// holds them all.
		shown := a.Unversioned
		more := ""
		if len(shown) > 10 {
			more = fmt.Sprintf(" and %d more", len(shown)-10)
			shown = shown[:10]
		}
		return fmt.Sprintf("%d Go binary(ies) state no version for their own module (%s%s): advisories for the program itself were not checked, its dependencies and toolchain were",
			len(a.Unversioned), strings.Join(shown, ", "), more)
	}
	return ""
}

// The values of ApplicationScopeRecord.Reach.
const (
	ReachImage = "image"
	ReachRoots = "roots"
)

// loaderNames is the file names the loaders at these paths go by, each once,
// in order: the sentence names what was found, not the one usual name.
func loaderNames(paths []string) string {
	seen := map[string]bool{}
	var names []string
	for _, p := range paths {
		if n := path.Base(p); !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// ApplicationScopeSentence is the one wording the stderr note (D141) and the
// SARIF inventory-scope result share for what the image probes read and did
// not, built from the record so the two cannot drift: "npm packages under
// usr/lib/node_modules, usr/local/lib/node_modules and opt/app-root/src/node_modules
// and Go binaries in usr/bin, ..." on one side, "Python, Java, ..." on the
// other. Either half is "" when the record names nothing on that side.
func ApplicationScopeSentence(s *InventoryScopeRecord) (read, notRead string) {
	if s == nil {
		return "", ""
	}
	var reads, misses []string
	for _, a := range s.ApplicationScope {
		switch a.State {
		case ScopeRead, ScopeNone, ScopePartial:
			what := scopeProse(a.Ecosystem)
			switch {
			case a.Reach == ReachImage && a.Ecosystem == "npm":
				// D180: every installed package.json, and every
				// package.json outside node_modules; a link is followed
				// only under the roots.
				what += " anywhere in the image"
				if len(a.Roots) > 0 {
					what += " (symbolic links followed only under " + joinAnd(a.Roots) + ")"
				}
			case a.Reach == ReachImage && a.Ecosystem == "PyPI":
				what += " in any python3 site-packages or dist-packages directory"
			case a.Reach == ReachImage && a.Ecosystem == "Go":
				// D180 stage 2: every executable in the image is looked at.
				what += " anywhere in the image"
			case a.Reach == ReachImage && a.Ecosystem == "Maven":
				// D193: by the pom.properties inside each archive, and by
				// the one an application unpacked in the image keeps.
				what += " named by the pom.properties of any Java archive or unpacked application in the image"
				if a.Unidentified != nil && *a.Unidentified > 0 {
					what += fmt.Sprintf(" (%d archive(s) or entries with no Maven identity are not evaluated)", *a.Unidentified)
				}
			case a.Reach == ReachImage && a.Ecosystem == "RubyGems":
				// D187: by the record of installation each ecosystem keeps,
				// wherever in the image it is.
				what += " by their installed specifications anywhere in the image"
			case a.Reach == ReachImage && a.Ecosystem == "Packagist":
				what += " in any vendor directory's composer/installed.json"
			case a.Reach == ReachImage && a.Ecosystem == "NuGet":
				what += " named by any .deps.json in the image"
			case len(a.Roots) > 0:
				// npm trees are read at any depth under their roots; Go
				// binaries only as direct children of their directories.
				prep := " under "
				switch a.Ecosystem {
				case "Go":
					prep = " directly in "
				case "PyPI":
					// D178: a distribution's metadata directly in a site
					// directory, not a tree walked at any depth.
					prep = " in "
				}
				what += prep + joinAnd(a.Roots)
			}
			switch {
			case a.OSOwned == nil || *a.OSOwned == 0:
			case a.Ecosystem == "Packagist":
				// The count is of records, and one installed.json holds
				// any number of packages (D187 review).
				what += fmt.Sprintf(" (%d installed.json file(s) installed by OS packages are left to the OS inventory)", *a.OSOwned)
			default:
				what += fmt.Sprintf(" (%d installed by OS packages are left to the OS inventory)", *a.OSOwned)
			}
			// What a probe of fixed roots leaves, and what an npm probe
			// cannot read at all, belong on the other side.
			if a.Reach == ReachRoots {
				misses = append(misses, scopeProse(a.Ecosystem)+" elsewhere")
			}
			if n := len(a.Unreadable); n > 0 {
				misses = append(misses, fmt.Sprintf("the npm packages of %d Yarn Plug'n'Play install(s) (%s)", n, loaderNames(a.Unreadable)))
			}
			if a.State == ScopePartial {
				// QA 2026-11-10: a candidate there was a link that did not
				// resolve; it is listed unread, and the half must not read
				// as complete (or, with nothing else found, as empty).
				if a.Ecosystem == "Go" || a.Ecosystem == "Maven" {
					// A Go binary whose build info the stream reader could
					// not finish, or (D193) a Java archive that could not be
					// read forward or is a hardlink entry; no link failed to
					// resolve.
					what += " (some could not be read, listed unread)"
				} else {
					what += " (some behind links that did not resolve, listed unread)"
				}
			}
			reads = append(reads, what)
		case ScopeNotRead:
			misses = append(misses, scopeProse(a.Ecosystem))
		}
	}
	return joinAnd(reads), joinAnd(misses)
}

// UnidentifiedArchive is one unit a Java archive holds that could not be
// named as a Maven package (schema 39, D196). It was read; what it is could
// not be told, so it was compared with no advisory. An archive that could
// not be READ is in unread[] instead, and never here.
type UnidentifiedArchive struct {
	// Path is the archive: a path in the image, relative to the scanned
	// directory, or the jar the scan was given. For an application unpacked
	// in an image it is the pom.properties itself, which is no archive's
	// entry, and Entry is absent.
	Path string `json:"path"`
	// Entry is the unit inside the archive, nesting levels joined by "!";
	// absent when the unit is the file at Path itself.
	Entry string `json:"entry,omitempty"`
	// EntryPath (schema 41) is Entry one element per nesting level, each
	// the entry's name verbatim; present exactly when Entry is. Entry
	// cannot be split back into its levels, because "!" is a legal
	// character in a zip entry's name: an entry named "a.jar!b.jar" and a
	// b.jar inside a nested a.jar both read "a.jar!b.jar" there.
	EntryPath []string `json:"entryPath,omitempty"`
	// Reason is why: one of the jar reader's reason words.
	Reason string `json:"reason"`
	// Detail is the limit a pom-properties-unreadable was over, for a
	// person to read; absent when the file was damaged instead, and with
	// every other reason.
	Detail string `json:"detail,omitempty"`
	// LayerDigest is the image layer the archive is in; absent outside an
	// image scan.
	LayerDigest string `json:"layerDigest,omitempty"`
}

// unidentifiedReasonText words a reason, and its detail, for a person.
func unidentifiedReasonText(reason, detail string) string {
	switch reason {
	case "no-pom-properties":
		return "no pom.properties, so the archive does not say which Maven package it is"
	case "pom-properties-unreadable":
		if detail != "" {
			return "its pom.properties was not read: " + detail
		}
		return "its pom.properties could not be read: it is damaged"
	case "pom-properties-invalid":
		return "its pom.properties is not a properties file a JVM loads"
	case "pom-properties-incomplete":
		return "its pom.properties lacks groupId, artifactId or version"
	case "nested-archive-unreadable":
		return "a nested archive that could not be read"
	case "nested-archive-too-deep":
		return "a nested archive below the depth that is read"
	}
	return reason
}

// UnidentifiedArchiveLines is the text renderers' list of them: a heading
// and up to ten, one a line, with the count of the rest. The JSON report
// holds every one. Nil when there is none.
func UnidentifiedArchiveLines(us []UnidentifiedArchive) []string {
	if len(us) == 0 {
		return nil
	}
	out := []string{fmt.Sprintf("Java archives or entries with no Maven identity (%d), compared with no advisory:", len(us))}
	shown := us
	if len(shown) > 10 {
		shown = shown[:10]
	}
	for _, u := range shown {
		at := u.Path
		if u.Entry != "" {
			at += "!" + u.Entry
		}
		// The path and the entry are the image's own text: printed
		// through Text, as every other name a terminal is shown is.
		out = append(out, "  "+Text(at)+": "+unidentifiedReasonText(u.Reason, u.Detail))
	}
	if len(us) > len(shown) {
		out = append(out, fmt.Sprintf("  and %d more: --output json lists every one in unidentifiedArchives[]", len(us)-len(shown)))
	}
	return out
}

// sortedUnidentified is the list in report order: by path, entry, entry
// path level by level, reason. Two units with one entry string and
// different levels are told apart by the levels, so their order does not
// depend on the order the archive stored them in.
func sortedUnidentified(us []UnidentifiedArchive) []UnidentifiedArchive {
	out := append([]UnidentifiedArchive{}, us...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Entry != b.Entry {
			return a.Entry < b.Entry
		}
		if c := slices.Compare(a.EntryPath, b.EntryPath); c != 0 {
			return c < 0
		}
		return a.Reason < b.Reason
	})
	return out
}

// unreadArchivesLine is the table's line for the Java archives an image
// holds and the scan did not read, "" when the record counts none.
func unreadArchivesLine(s *InventoryScopeRecord) string {
	if s == nil {
		return ""
	}
	for _, a := range s.ApplicationScope {
		if a.Unidentified != nil && *a.Unidentified > 0 {
			return fmt.Sprintf("not evaluated: %d Java archive(s) or entries in the image carry no Maven identity "+
				"(pom.properties), and were compared with no advisory", *a.Unidentified)
		}
	}
	return ""
}

// scopeProse is how the sentence names an ecosystem: the record keeps the OSV
// key (PyPI, Maven) a machine joins on, the sentence the word a reader
// recognises, so D141's note still says "Python" and "Java".
func scopeProse(eco string) string {
	switch eco {
	case "Go":
		return "Go binaries"
	case "PyPI":
		return "Python packages"
	case "Maven":
		return "Java packages"
	case "RubyGems":
		return "Ruby gems"
	case "Packagist":
		return "Composer packages"
	case "crates.io":
		return "Rust crates"
	}
	return eco + " packages"
}

// joinAnd renders a list for prose: "a", "a and b", "a, b and c".
func joinAnd(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}

// Coverage carries D111's target-level facts from scancmd.Run to every
// renderer, the way EOLStatus carries D87's: computed once, so the table, the
// JSON and the SARIF cannot disagree about what the scan covered.
//
// The zero value is what a caller with nothing to say passes, and every
// renderer prints exactly what it printed before D111 for it — no coverage
// line, no frozen-data result, an empty coverage array.
type Coverage struct {
	Keys           []CoverageRecord
	Distro         *DistroRecord
	InventoryScope *InventoryScopeRecord
	// UnidentifiedArchives (D196) names each Java archive, nested archive
	// or pom.properties the scan counted and could not name as a Maven
	// package: what cat.SkippedNoVersion counts for archives, by path.
	UnidentifiedArchives []UnidentifiedArchive
	// TargetFile is the path of the one file a Go binary or jar scan read,
	// as its packages' locations spell it, and "" for every other kind of
	// target. SARIF alone reads it (resultFileURI).
	TargetFile string
	// NothingRead is a directory scan in which no manifest could be read: it
	// exits 2, and Summary cannot tell it from an empty directory.
	NothingRead bool
	// Image is D119's record of which platform an image scan read, carried
	// here beside InventoryScope because it is the same kind of fact: about
	// the target, set only by the image branch, nil for every other kind.
	// Only the JSON renders it; the table and SARIF leave it to the stderr
	// record line scancmd prints.
	Image *ImageRecord
	// Provenance is what produced the verdict (D120), carried here for the
	// same reason Image is: a fact about the scan that every renderer reads
	// from one place. The JSON and SARIF render it; the table does not.
	Provenance *Provenance
	// ListPackages asks the JSON for the inventory itself (D194), and
	// Packages is that inventory: what was handed to the matcher.
	ListPackages bool
	Packages     []pkgmeta.Package
}

// CoverageOf builds one record per ecosystem key in t's inventory, sorted by
// key. m is the Meta scancmd.Run already read for --db-max-age, and skipped
// is the matcher's Result.Skipped, for the per-key Evaluated count.
//
// Always non-nil, so Document.Coverage encodes as [] for an empty inventory —
// the shape discipline Skipped and Unread follow.
func CoverageOf(t pkgmeta.Target, m store.Meta, skipped []matcher.Skipped) []CoverageRecord {
	packages := map[string]int{}
	for _, p := range t.Packages {
		packages[p.Ecosystem]++
	}
	unevaluated := map[string]int{}
	for _, s := range skipped {
		if wholePackage(s) {
			unevaluated[s.Package.Ecosystem]++
		}
	}
	// Meta.Ecosystems, not a second derivation from the providers: it is the
	// exact set store.Bolt.Covers hands the matcher, so a key's state here
	// cannot disagree with whether the matcher looked it up.
	covered := make(map[string]bool, len(m.Ecosystems))
	for _, e := range m.Ecosystems {
		covered[e] = true
	}
	frozen := frozenSinceByKey(m)

	out := make([]CoverageRecord, 0, len(packages))
	for _, key := range slices.Sorted(maps.Keys(packages)) {
		rec := CoverageRecord{
			Ecosystem: key,
			Packages:  packages[key],
			Evaluated: packages[key] - unevaluated[key],
		}
		rec.Provider, rec.DataAsOf = providerOf(m, key)
		since, isFrozen := frozen[key]
		// The matcher's own order (matcher.Match): a key with no comparer is
		// skipped before coverage is consulted, and an uncovered key before any
		// advisory is read, so neither can be "frozen" in any sense a reader
		// could act on even if a hand-built Meta said so.
		_, hasComparer := version.For(key)
		switch {
		case !hasComparer:
			rec.State = CoverageNoComparer
		case !covered[key]:
			rec.State = CoverageNotInDatabase
		case isFrozen:
			rec.State = CoverageFrozen
			rec.FrozenSince = dateOnly(since)
		default:
			rec.State = CoverageLive
		}
		out = append(out, rec)
	}
	return out
}

// DistroOf builds the document's distro object, nil when the target carries no
// distro identity (every SPDX SBOM, D84; every directory and binary), which
// omitempty then drops — the EOLRecord precedent.
func DistroOf(d *pkgmeta.Distro) *DistroRecord {
	if d == nil {
		return nil
	}
	rec := &DistroRecord{ID: d.ID, VersionID: d.VersionID}
	if eco, err := d.Ecosystem(); err == nil {
		rec.Ecosystem, rec.Recognized = eco, true
	}
	return rec
}

// providerOf names the provider that declares key and when its data for that
// key was current: the key's own date where the provider recorded one
// (Provenance.KeyAsOf), its DataAsOf otherwise. The build refuses two
// providers declaring one key, so normally there is one candidate. If a
// hand-built database ever has two, the one whose data is OLDEST wins — a zero
// date, "not recorded", counting as oldest — and among equals the first by
// name. matcher.frozenKeys keeps the earlier freeze date on the same
// reasoning: a disclosure that understates staleness is the one that misleads
// (D12). Ranged over sorted names so the answer never depends on map order.
func providerOf(m store.Meta, key string) (string, string) {
	var (
		name  string
		asOf  time.Time
		found bool
	)
	for _, n := range slices.Sorted(maps.Keys(m.Providers)) {
		p := m.Providers[n]
		if !slices.Contains(p.Ecosystems, key) {
			continue
		}
		at := p.DataAsOf
		// The IsZero guard is belt and braces: no provider writes a zero
		// KeyAsOf entry (an undated archive is skipped, not recorded), so a
		// mutation dropping it is a true equivalent.
		if k, ok := p.KeyAsOf[key]; ok && !k.IsZero() {
			at = k
		}
		if !found || at.Before(asOf) {
			name, asOf, found = n, at, true
		}
	}
	return name, dateOnly(asOf)
}

// frozenSinceByKey flattens every provider's Frozen map (D110) by key, keeping
// the earlier date where two disagree. It is matcher.frozenKeys' rule, repeated
// here because the matcher is untouched by D111 and keeps it unexported: the
// two must agree, or a finding's frozenSince and its key's coverage record
// would name different dates for one freeze.
func frozenSinceByKey(m store.Meta) map[string]time.Time {
	out := map[string]time.Time{}
	for _, p := range m.Providers {
		for key, since := range p.Frozen {
			if cur, ok := out[key]; !ok || since.Before(cur) {
				out[key] = since
			}
		}
	}
	return out
}

// dateOnly renders a time as a full-date, or "" for the zero time. A date, not
// a timestamp: what a reader weighs is the day (D110's frozenDate reasoning).
func dateOnly(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.DateOnly)
}

// wholePackage is the one definition of "the matcher never judged this
// package": a skip with no AdvisoryID (matcher.Skipped's own contract).
// Summarize counts evaluated with it and CoverageOf splits the same count by
// key, so the per-key numbers sum to the summary's.
func wholePackage(s matcher.Skipped) bool {
	return s.AdvisoryID == ""
}

// records returns the keys as a non-nil slice, so a zero Coverage still
// encodes as [] rather than null.
func (c Coverage) records() []CoverageRecord {
	if c.Keys == nil {
		return []CoverageRecord{}
	}
	return c.Keys
}

// frozenCount is Summary.FrozenKeys.
func (c Coverage) frozenCount() int {
	n := 0
	for _, k := range c.Keys {
		if k.State == CoverageFrozen {
			n++
		}
	}
	return n
}

// coverageLines is the table's coverage block (D111): one line for every live
// key together, then one line per key in any other state, in key order.
//
// The live keys share a line because they are the expected case and a line per
// key would bury the exceptions under it; the line still carries the oldest
// data date among them, because data age otherwise reached no renderer at all
// (only `db status` and a failed --db-max-age said it), and the oldest is the
// one that bounds how current the scan is (D12).
//
// Nothing at all for an empty inventory: there is no key to have covered, and
// the summary line already says 0 components.
func coverageLines(keys []CoverageRecord) []string {
	var (
		live   int
		oldest string
		other  []string
	)
	for _, k := range keys {
		if k.State == CoverageLive {
			live++
			// Full-dates compare correctly as strings.
			if k.DataAsOf != "" && (oldest == "" || k.DataAsOf < oldest) {
				oldest = k.DataAsOf
			}
			continue
		}
		line := fmt.Sprintf("coverage: %s %s", coverageKeyLabel(k.Ecosystem), k.State)
		if k.FrozenSince != "" {
			line += " since " + k.FrozenSince
		}
		// Named for its provider: on a frozen key the provider's date is
		// later than the key's own, and an unattributed "data as of" beside
		// "frozen since" would read as the key's.
		if k.DataAsOf != "" {
			line += fmt.Sprintf(", %s data as of %s", k.Provider, k.DataAsOf)
		}
		other = append(other, line)
	}
	var out []string
	if live > 0 {
		line := fmt.Sprintf("coverage: %d key(s) live", live)
		if oldest != "" {
			line += ", data as of " + oldest
		}
		out = append(out, line)
	}
	return append(out, other...)
}

// coverageKeyLabel renders the empty key as "" — the matcher's own %q spelling
// of it in the skip reason, so a reader grepping either finds both — because
// an empty field between two spaces reads as a formatting slip, not a key.
func coverageKeyLabel(key string) string {
	if key == "" {
		return `""`
	}
	return key
}

// frozenFootnotes is every key the table's '@' footnote must explain, with its
// date: each frozen coverage key — whether or not a finding sits under it, the
// gap D111 closes — and each key an active or suppressed row is marked under.
// Through scancmd.Run the second set is inside the first; it is unioned anyway
// so no row can wear the marker without the footnote that explains it, for a
// caller that passes no coverage. Where two dates disagree the earlier wins
// (frozenSinceByKey's rule).
func frozenFootnotes(res matcher.Result, cov Coverage) map[string]string {
	out := map[string]string{}
	add := func(key, date string) {
		if date == "" {
			return
		}
		if cur, ok := out[key]; !ok || date < cur {
			out[key] = date
		}
	}
	for _, k := range cov.Keys {
		if k.State == CoverageFrozen {
			add(k.Ecosystem, k.FrozenSince)
		}
	}
	for _, f := range res.Findings {
		add(f.Package.Ecosystem, dateOnly(f.FrozenSince))
	}
	for _, s := range res.Suppressed {
		add(s.Finding.Package.Ecosystem, dateOnly(s.Finding.FrozenSince))
	}
	return out
}
