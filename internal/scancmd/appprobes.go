package scancmd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/composerlock"
	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/cataloger/dpkgdb"
	"github.com/kun9497/assay/internal/cataloger/geminstalled"
	"github.com/kun9497/assay/internal/cataloger/gobinary"
	"github.com/kun9497/assay/internal/cataloger/jar"
	"github.com/kun9497/assay/internal/cataloger/npminstalled"
	"github.com/kun9497/assay/internal/cataloger/nugetdeps"
	"github.com/kun9497/assay/internal/cataloger/pythoninstalled"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/report"
	"github.com/kun9497/assay/internal/source"
)

// D160: the two fixed-location probes for application packages inside an
// image. An image scan inventories the OS and Bitnami's markers (D70, D99);
// the 2026-11-09 measurement of all 26 scanner-diff targets put every
// grype-only application tuple in exactly two places -- the global npm tree
// under usr/lib/node_modules and Go binaries directly in the standard bin
// directories -- and nothing in a lockfile, a jar or a Python dist-info. So
// the probes read those two places and nothing else, under D112's existing
// budget, and the scope record says per ecosystem what was probed, where, and
// what is still not read.

// goBinDirs are the directories the Go-binary probe reads, direct children
// only, fixed like npminstalled.Roots. The measured binaries (bci156's
// container-suseconnect, cleanstart's gosu, archlinux's captree) all sit in
// usr/bin; the other six are where a distro or an image author puts an
// executable they mean to be on PATH. A Go binary anywhere else -- /opt,
// /app, a language runtime's own tree -- is disclosed as not read.
var goBinDirs = []string{"usr/bin", "usr/local/bin", "bin", "sbin", "usr/sbin", "usr/libexec", "usr/local/sbin"}

// applicationEcosystemsNotRead are the application ecosystems the image path
// knows exist inside images and does not read, named so the disclosure can
// list them rather than say "others". Since D180 the Maven record carries
// how many archives the image holds; reading them is stage 2. 0 grype-only java tuples were
// measured; it is the next probe the day its D117 ceiling trips. Python left
// this list in D178 (QA 2026-12-07): a requests wheel in an image's
// site-packages was 4 CVEs Grype and Trivy reported and the image scan did
// not, under a strict gate that still exited 0. D162's file ownership, which
// had not existed when Python was deferred, is what lets the probe drop the
// distributions an OS package installed instead of reporting them twice.
// RubyGems, Packagist and NuGet were never on this list and were not read
// either, which is what D187 found: 78 tuples both peers reported on three
// images, under a note that named Java alone. They are read now. crates.io
// joins the list in their place: a Rust binary's crates are readable only
// from cargo-auditable data, which needs the file's section table and so
// the file held whole, and no image measured carries any.
//
// Maven left it in D193: a Java archive is read from the layer stream by
// its pom.properties, and an unpacked application by the same file on disk.
var applicationEcosystemsNotRead = []string{"crates.io"}

// installedManifest names the ecosystem whose record of installed packages
// name is, by the shape of the path alone (D187): an installed gem's
// specification, Composer's installed.json, a .NET dependency manifest. ""
// for every other name.
func installedManifest(name string) string {
	switch {
	case geminstalled.IsSpecification(name):
		return "RubyGems"
	case composerlock.IsInstalledJSON(name):
		return "Packagist"
	case nugetdeps.IsDepsJSON(name):
		return "NuGet"
	}
	return ""
}

// installedManifestEcosystems is the order their records are reported in.
var installedManifestEcosystems = []string{"RubyGems", "Packagist", "NuGet"}

// isELF is the sniff the Go probe hands ExecutablesIn: the four-byte ELF
// magic. A non-ELF executable in a bin directory (a shell script, a Python
// entry point) costs four bytes and is never read.
func isELF(head []byte) bool {
	return len(head) == 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F'
}

// catalogApplicationProbes runs both probes over img and returns their
// packages (each located at its image path with the layer it came from),
// their counts and the per-ecosystem scope records, in a stable order.
//
// Not finding anything is not an error, for catalogBitnami's reason: most
// images have no global npm tree and no Go binary in /usr/bin, and the probe
// says so with ScopeNone. An installed package.json with no version is
// counted in SkippedNoVersion (D36): a component whose version is unknown,
// not one silently dropped.
//
// owned is the file ownership the OS database already yielded (rpm, apk);
// osPkgs the OS inventory, for the dpkg and pacman lists this pass reads
// (D162). Both may be nil: the probes then locate without an owner. hashes are
// what a Java archive is hashed under beside SHA-256.
func catalogApplicationProbes(ctx context.Context, img *source.Image, owned *fileOwners, osPkgs []pkgmeta.Package, hashes ...string) ([]pkgmeta.Package, cyclonedx.Stats, []report.ApplicationScopeRecord, []report.RuntimeRecord, error) {
	var (
		pkgs  []pkgmeta.Package
		stats cyclonedx.Stats
		scope []report.ApplicationScopeRecord
	)

	// ONE pass over the layers for both probes (D123 makes every pass a full
	// read of every layer): package.json at any depth under the npm roots,
	// and executables directly in the bin directories whose first bytes are
	// ELF. A package.json is accepted at the sniff unread; a non-ELF
	// executable is declined there and costs four bytes. D162 adds the two
	// ownership roots to the same pass: dpkg's `.list` files and pacman's
	// `files`, accepted unread like a package.json.
	roots := append(append([]string{}, npminstalled.Roots...), goBinDirs...)
	roots = append(roots, dpkgdb.InfoDir, pacmanLocalDir)
	// D178: the Python site directories' prefixes. Broad as prefixes, but
	// the match admits only a core-metadata file directly in a site
	// directory (pythoninstalled.IsMetadata); everything else under them is
	// declined at the header and never read.
	roots = append(roots, pythoninstalled.Prefixes...)
	// The exact names are the top-level layout links (D162) and the npm
	// roots themselves: a root that is a symlink holds every package behind
	// it, and the pass sees nothing under its name (PR #271 review).
	exact := append(append(append([]string{}, mergedUsrDirs...), npminstalled.Roots...), rootAncestors...)
	// D180: the same pass looks at the rest of the image too. What it
	// returns for the roots and the exact names is what the rooted pass
	// returned; wideCandidate adds the manifests outside them.
	if owned == nil {
		owned = newFileOwners(img)
	}
	// The image's archives and unpacked applications, in the pass and after
	// it, share the limit on what is read of their pom.properties.
	javaScan := jar.NewScan()
	files, links, err := img.FilesProbedAnywhere(ctx, roots, exact, probeCandidate, probeSniff, wideCandidate, isPnpLoader, owned.digesting(probeDigest(javaScan, hashes)))
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, nil, fmt.Errorf("application probes: %w", err)
	}
	// The link rules below were written for the three npm roots and stay
	// theirs (D180 rule 3): they are handed exactly the links the rooted
	// pass recorded. A link the wide match accepted -- a hardlinked
	// manifest outside the roots -- is kept apart.
	//
	// The test is the three npm roots, not every root of the pass: usr/lib
	// and usr/local/lib are roots too (Python's prefixes), and a hardlinked
	// manifest beneath them is not the npm rules' -- left with them it was
	// read by nobody and reported by nobody (D180 review).
	wideLinks := map[string]source.Link{}
	exactNames := map[string]bool{}
	for _, e := range exact {
		exactNames[e] = true
	}
	for name, l := range links {
		// A link under an npm root is the root rules' only when they read
		// its kind (npmRootRulesLink). Every other hardlink there was read
		// by nobody and listed by nobody: D187's review moved its own three
		// records out, and Python metadata, an archive and a Plug'n'Play
		// loader stayed behind (Codex review 2026-12-14, P1-2).
		if !exactNames[name] && (!underAny(name, npminstalled.Roots) || !npmRootRulesLink(name, l)) {
			wideLinks[name] = l
			delete(links, name)
		}
	}
	// A root that lives elsewhere -- its own entry a link, or an ancestor's
	// (`/usr/local/lib -> /opt/new-global`, the release check of 2026-11-11:
	// the installs there read as npm `none`) -- is read where it physically
	// is: a second pass over the physical directories the chains end in,
	// outside every root the first pass covered, whose files and links are
	// then re-homed under the root's own name by the alias rules below. One
	// extra pass, only for an image that moves a root, and only over the
	// directories the fixed paths lead to: no wider search of the image.
	extra, unreadRoots, err := readPhysicalRoots(ctx, img, files, links, owned.layerOf)
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, nil, fmt.Errorf("application probes: %w", err)
	}

	// D162, revised by the 2026-11-10 QA: a path is spelled through this
	// image's own top-level directory links (bin -> usr/bin on a merged-/usr
	// Debian, sbin -> usr/bin on Fedora and Arch, lib64 -> usr/lib), never
	// through a table that assumes them. The same pass recorded those links
	// (mergedUsrDirs are its exact names), so this costs no extra read.
	owned.links = topLevelLinks(links, owned.layerOf)
	npmFiles := map[string][]byte{}
	layerOf := map[string]string{}
	pyFiles := map[string][]byte{}
	type goBin struct {
		path string
		file source.FileFromLayer
	}
	var bins []goBin
	// wideNpm is every package.json the pass read outside the three roots
	// and outside a moved root's physical directory (which the root rules
	// read and re-home under the root's name).
	wideNpm := map[string][]byte{}
	// widePy is every distribution's metadata outside the standard site
	// directories, or beneath one rather than directly in it.
	widePy := map[string][]byte{}
	// manifests is every gem specification, installed.json and deps.json
	// the pass read (D187), told apart again by installedManifest.
	manifests := map[string][]byte{}
	// A manifest directly in the physical directory is not under it in the
	// sense that matters: re-homed it would be <root>/package.json, which is
	// no install, and where it stands it is the application's own manifest
	// (a root linked to /app, with /app/package.json beside /app's tree).
	underMovedRoot := func(p string) bool {
		for d := range extra {
			if strings.HasPrefix(p, d+"/") && p != d+"/package.json" {
				return true
			}
		}
		return false
	}
	// What is taken by its name (D180 rules 5 and 7): Java archives, read since D193, and
	// the loader a Yarn Plug'n'Play install leaves instead of node_modules.
	javaArchives := 0
	// jars is what the stream reader made of each archive (D193), by path,
	// and of each pom.properties of an unpacked application. The second are
	// not archives and are not counted as any: unpackedPoms is only that
	// there was one.
	jars := map[string]jar.StreamResult{}
	unpackedPoms := false
	// linkedJars are the archives that are hardlink entries: seen, and not
	// read at that name.
	var linkedJars []string
	var plugAndPlay []string
	for _, p := range source.SortedNames(files) {
		f := files[p]
		if !readUnseen(p) {
			f.Data = owned.takeSums(p, f.Data)
		}
		// What was read whole is there to hold a package's record against;
		// what a stream reader kept is not the file's bytes.
		if probeSniff(p, f.Data[:min(len(f.Data), sniffLen)]) {
			owned.holds(p, f.Data)
		}
		switch {
		case isPnpLoader(p) || bytes.HasPrefix(f.Data, []byte(jarTag)):
			if isPnpLoader(p) {
				plugAndPlay = append(plugAndPlay, p)
			} else {
				if jar.IsUnpackedPom(p) {
					unpackedPoms = true
				} else {
					javaArchives++
				}
				var res jar.StreamResult
				if rest, ok := bytes.CutPrefix(f.Data, []byte(jarTag)); !ok || json.Unmarshal(rest, &res) != nil {
					res = jar.StreamResult{Unreadable: "its reading was not recorded"}
				}
				// Package.Digests does not cross the JSON the result was
				// carried in; the archive's hash does.
				res.Stamp(p)
				jars[p] = res
				layerOf[p] = f.DiffID
			}
		case isOwnershipList(p):
			owned.addList(p, f, osPkgs)
		case pythoninstalled.IsMetadata(p):
			pyFiles[p] = f.Data
			layerOf[p] = f.DiffID
		case path.Base(p) == "package.json":
			if underAny(p, npminstalled.Roots) || underMovedRoot(p) {
				npmFiles[p] = f.Data
			} else {
				wideNpm[p] = f.Data
			}
			layerOf[p] = f.DiffID
		case pythoninstalled.IsMetadataAnywhere(p):
			widePy[p] = f.Data
			layerOf[p] = f.DiffID
		case installedManifest(p) != "":
			// Before the default, which is the Go reader's: handed there a
			// manifest is "not a Go binary" and gone without a count.
			manifests[p] = f.Data
			layerOf[p] = f.DiffID
		default:
			bins = append(bins, goBin{p, f})
		}
	}
	// D180 rule 3: a manifest whose own name is a hardlink entry is read at
	// that name: the file its target was in the layer that made the link
	// (source.HardlinkedFiles). One more pass for all of them, and only when
	// there is one: an image without such a link pays nothing.
	unresolvedWideNpm, unresolvedWidePy, unresolvedPoms := 0, 0, 0
	unresolvedManifests := map[string]int{}
	want := map[string]source.Link{}
	for name, l := range wideLinks {
		switch {
		case !l.Hard:
		case presenceOnly(name):
			// A hardlinked archive or loader is counted like any other.
			if isPnpLoader(name) {
				plugAndPlay = append(plugAndPlay, name)
			} else {
				javaArchives++
				linkedJars = append(linkedJars, name)
				layerOf[name] = l.DiffID
			}
		case underMovedRoot(name) && npmRootRulesLink(name, l):
			// (Only what the root rules read: Python metadata hardlinked
			// into a moved root's directory was dropped here.)
			// A moved root's physical directory is the root's: the root
			// rules read a link there and report it at the root's name.
			// (Reading it here as well changes no result -- the root's
			// read ends at this same name and claims it below -- so a
			// mutation dropping this case survives; it saves the read.)
		default:
			want[name] = l
		}
	}
	sort.Strings(plugAndPlay)
	if len(want) > 0 {
		// Python metadata over the per-file limit is declined, as the pass
		// declines it as a regular file, and an unpacked application's
		// pom.properties over its own is counted, as it is as a regular
		// file; a package.json over the per-file limit fails the scan, as it
		// does everywhere. The files come back all at once, so what is asked
		// for is held to the budget here and not only when each is read.
		var pomsAsked int64
		pomRefused := map[string]string{}
		got, declined, err := img.HardlinkedFiles(ctx, want, func(name string, size int64) bool {
			if jar.IsUnpackedPom(name) {
				if why := javaScan.PomRefused(size, pomsAsked); why != "" {
					pomRefused[name] = why
					return true
				}
				pomsAsked += size
				return false
			}
			return size > source.MaxFileBytes && pythoninstalled.IsMetadataAnywhere(name)
		})
		if err != nil {
			return nil, cyclonedx.Stats{}, nil, nil, fmt.Errorf("read the hardlinked manifests: %w", err)
		}
		names := make([]string, 0, len(want))
		for name := range want {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			isNpm := path.Base(name) == "package.json"
			kind := installedManifest(name)
			f, ok := got[name]
			if !ok {
				if declined[name] {
					if jar.IsUnpackedPom(name) {
						jars[name] = jar.UnreadUnpacked(name, pomRefused[name])
						unpackedPoms = true
						layerOf[name] = want[name].DiffID
					}
					continue
				}
				switch {
				case isNpm:
					unresolvedWideNpm++
				case kind != "":
					unresolvedManifests[kind]++
				case jar.IsUnpackedPom(name):
					unresolvedPoms++
				default:
					unresolvedWidePy++
				}
				why := fmt.Sprintf("hardlink to %q does not resolve to a file the probe can read", want[name].Target)
				if n := want[name].TooLong; n > 0 {
					why = source.LongTarget(n)
				}
				img.NoteUnresolved(name, why)
				continue
			}
			// A hardlinked METADATA directly in a standard site directory
			// (uv pip install --system) goes with the regular files of
			// that directory, by the same name rule that sorts those. It
			// had gone with the anywhere set, which is cataloged apart: a
			// distribution with a dist-info and an egg-info in one
			// directory was one package as two regular files and two when
			// one was a hardlink, each with its own findings (Codex review
			// 2026-12-14, R2).
			switch {
			case isNpm:
				wideNpm[name] = f.Data
			case kind != "":
				manifests[name] = f.Data
			case jar.IsUnpackedPom(name):
				jars[name] = javaScan.ReadUnpacked(bytes.NewReader(f.Data), name)
				unpackedPoms = true
			case pythoninstalled.IsMetadata(name):
				pyFiles[name] = f.Data
			default:
				widePy[name] = f.Data
			}
			// The link's own layer: that is when the image got a manifest
			// at this name.
			layerOf[name] = f.DiffID
			owned.holds(name, f.Data)
		}
	}
	// Rule 2, before anything is cataloged: outside the roots a manifest an
	// OS package installed is left to the OS inventory whether or not it
	// would have made a package. Cataloged first, one without a version was
	// a counted skip the strict gate saw, for a file that is the OS
	// package's to answer for (D180 review).
	npmOSOwned, widePyOSOwned := 0, 0
	for p := range wideNpm {
		if _, ok := owned.lookup(p, layerOf[p]); ok {
			delete(wideNpm, p)
			npmOSOwned++
		}
	}
	for p := range widePy {
		if _, ok := owned.lookup(p, layerOf[p]); ok {
			delete(widePy, p)
			widePyOSOwned++
		}
	}
	// D187 holds its manifests to the same rule, wherever they are: the gems
	// a distribution packages (Alpine's ruby-libs owns 69 of fluentd's 101
	// specifications, Debian's ruby-* packages their own) are judged by the
	// distribution on its own revisions. A gem no package owns -- every one
	// of a Ruby built from source -- is read. The test is the file list,
	// never the path: `specifications/default` says a gem came with Ruby,
	// not who answers for it.
	manifestsFound := map[string]bool{}
	manifestsOSOwned := map[string]int{}
	for p := range manifests {
		kind := installedManifest(p)
		manifestsFound[kind] = true
		if kind == "NuGet" {
			// Not a deps.json (D187 review). The rule exists because a
			// distribution patches what it packages without changing the
			// upstream version, and judges that on its own revisions. A
			// .NET package is not such a thing: a distribution that ships
			// .NET ships upstream's versions, Debian ships none, and the
			// package that owns a deps.json is as often Microsoft's own
			// repository's, or a vendor's application, which no
			// distribution's advisories name. Left to the OS inventory
			// those were judged by nobody. Read, the package names its
			// owner (D162), and on a distribution that does publish for
			// its .NET both findings appear.
			continue
		}
		if _, ok := owned.lookup(p, layerOf[p]); ok {
			delete(manifests, p)
			manifestsOSOwned[kind]++
		}
	}

	// QA 2026-11-10: a package.json that is a link, or a package directory
	// under node_modules that is a link, is still an installed package at
	// that logical path. The pass recorded those links; they are resolved
	// here, through the image's own resolver (layers, D123; hardlinks by the
	// layer that made them, D130; the link bound and cycles), reading
	// exactly one package.json per candidate -- a directory link's target
	// is resolved through the recorded links (resolveLink) and not walked (D160's unit is the logical install candidate under a
	// fixed root, not a new root). One that does not resolve is unread with
	// its reason, so the strict gate sees it, and the npm scope is partial
	// rather than none.
	claimed := map[string]bool{}
	unresolvedNpm, aliases, err := resolveNpmLinks(ctx, img, links, npmFiles, layerOf, owned.layerOf, extra, claimed)
	if err != nil {
		return nil, cyclonedx.Stats{}, nil, nil, err
	}
	// One install, one package (D180): a manifest a root's link led to is
	// the package at the root's name. The same file, read by the wide match
	// at the name it physically has, is not a second one.
	for p := range claimed {
		delete(wideNpm, p)
	}
	unresolvedNpm += unreadRoots
	// The manifests at the names the link rules gave them. Not at one that
	// is a link itself: see holds.
	holdsNpm := func(name string, data []byte) {
		if l, ok := links[name]; !ok || l.Hard {
			owned.holds(name, data)
		}
	}
	for p, data := range npmFiles {
		holdsNpm(p, data)
		for _, a := range aliases[p] {
			holdsNpm(a, data)
		}
	}
	npmPkgs, npmStats := npminstalled.Catalog(npmFiles)
	for i := range npmPkgs {
		for j := range npmPkgs[i].Locations {
			npmPkgs[i].Locations[j].LayerDigest = layerOf[npmPkgs[i].Locations[j].Path]
		}
		// Several links to one install are one package with every name
		// the image gives it (PR #275 review: the other names were lost).
		for _, l := range npmPkgs[i].Locations {
			for _, a := range aliases[l.Path] {
				npmPkgs[i].Locations = append(npmPkgs[i].Locations, pkgmeta.Location{Path: a, LayerDigest: layerOf[a]})
			}
		}
	}
	pkgs = append(pkgs, npmPkgs...)
	addStats(&stats, npmStats)
	// D180: the installs outside the roots, and the manifests outside every
	// node_modules. Each is located at its own path; nothing is followed.
	widePkgs, wideStats := npminstalled.Catalog(wideNpm)
	widePkgs = append(widePkgs, npminstalled.CatalogStandalone(wideNpm)...)
	wideStats.Components += len(widePkgs) - wideStats.Cataloged
	wideStats.Cataloged = len(widePkgs)
	for i := range widePkgs {
		for j := range widePkgs[i].Locations {
			widePkgs[i].Locations[j].LayerDigest = layerOf[widePkgs[i].Locations[j].Path]
		}
	}
	// (Rule 2's manifests were taken out above: the distro judges a file of
	// its own on its own revisions -- Debian's node-ip 2.0.0+~1.1.0-1ubuntu1
	// carries the fix its package.json's "2.0.0" does not show -- and the OS
	// finding already covers it. Under the roots D162 keeps both and names
	// the owner; that is unchanged.)
	npmFound := npmStats.Components > 0 || wideStats.Components > 0 || npmOSOwned > 0
	pkgs = append(pkgs, widePkgs...)
	addStats(&stats, wideStats)
	npmState := scopeState(npmFound)
	if unresolvedWideNpm > 0 {
		npmState = report.ScopePartial
	}
	if unresolvedNpm > 0 {
		npmState = report.ScopePartial
	}
	scope = append(scope, report.ApplicationScopeRecord{
		Ecosystem: "npm", State: npmState, Reach: report.ReachImage, Roots: npminstalled.Roots,
		OSOwned: &npmOSOwned, Unreadable: plugAndPlay,
	})

	// D178: the Python distributions in the site directories, less the ones
	// an OS package installed. Those are the OS package's files (Debian's
	// python3-requests, an RPM's python3-urllib3): the distro's advisories
	// judge them on the distro's backports, and a PyPI range read against
	// the same files would report the backported fix as missing -- the
	// double report that kept Python off the image path until D162 gave the
	// probe the owner of every file. Trivy draws the same line.
	pyPkgs, pyStats := pythoninstalled.Catalog(pyFiles)
	for i := range pyPkgs {
		for j := range pyPkgs[i].Locations {
			pyPkgs[i].Locations[j].LayerDigest = layerOf[pyPkgs[i].Locations[j].Path]
		}
	}
	owned.stamp(pyPkgs)
	pyFound := pyStats.Components > 0
	kept := pyPkgs[:0]
	// pyOSOwned and npmOSOwned count what rule 2 leaves to the OS
	// inventory, for the scope record.
	pyOSOwned := 0
	for _, p := range pyPkgs {
		if osOwned(p) {
			pyStats.Components--
			pyStats.Cataloged--
			pyOSOwned++
			continue
		}
		kept = append(kept, p)
	}
	pkgs = append(pkgs, kept...)
	addStats(&stats, pyStats)
	// D180: the distributions everywhere else. An OS package's own files are
	// left to the OS inventory here too (rule 2), for the reason above.
	widePyPkgs, widePyStats := pythoninstalled.CatalogAnywhere(widePy)
	for i := range widePyPkgs {
		for j := range widePyPkgs[i].Locations {
			widePyPkgs[i].Locations[j].LayerDigest = layerOf[widePyPkgs[i].Locations[j].Path]
		}
	}
	if widePyStats.Components > 0 || widePyOSOwned > 0 {
		pyFound = true
	}
	pyOSOwned += widePyOSOwned
	pkgs = append(pkgs, widePyPkgs...)
	addStats(&stats, widePyStats)
	pyState := scopeState(pyFound)
	if unresolvedWidePy > 0 {
		pyState = report.ScopePartial
	}
	scope = append(scope, report.ApplicationScopeRecord{Ecosystem: "PyPI", State: pyState, Reach: report.ReachImage, OSOwned: &pyOSOwned})

	// Sorted, so two scans of one image list the binaries' packages in one
	// order (design goal #3 reaches the inventory too).
	sort.Slice(bins, func(i, j int) bool { return bins[i].path < bins[j].path })
	goFound := false
	// unreadGo and goOSOwned are the two things the Go record says beyond
	// read or none: binaries listed unread, and binaries left to the OS.
	unreadGo, goOSOwned := 0, 0
	// goUnversioned names the binaries no OS package owns whose main module
	// states no version (D183), as "path (module)".
	var goUnversioned []string
	// runtimes is D191's list: interpreters no OS package installed, by
	// path.
	runtimes := map[string]report.RuntimeRecord{}
	noteRuntime := func(p, diffID, version string) {
		kind := runtimeKind(p)
		if kind == "" {
			return
		}
		// Branch review. Two places where "no OS package owns it" is not
		// what this can say. An image with OS packages and no file list at
		// all (distroless: dpkg's status.d) gives no evidence of who owns
		// anything, and its packaged python3.11 was listed as unpackaged.
		// And a runtime under opt/bitnami is the component Bitnami's own
		// marker inventories and its records judge (D99).
		if (len(osPkgs) > 0 && !owned.knowsFiles()) || strings.HasPrefix(p, "opt/bitnami/") {
			return
		}
		// One an OS package installed is in the OS inventory, under the
		// package's own name and version, and is judged there.
		if _, ok := owned.lookup(p, diffID); ok {
			return
		}
		runtimes[p] = report.RuntimeRecord{Name: kind, Version: version, Path: p}
	}
	for _, b := range bins {
		var (
			t        pkgmeta.Target
			s        cyclonedx.Stats
			err      error
			mainName string
		)
		switch {
		case bytes.HasPrefix(b.file.Data, []byte(runtimeTag)):
			// D191, read as a stream: an ELF executable named as a runtime
			// that is not a Go binary.
			noteRuntime(b.path, b.file.DiffID, string(b.file.Data[len(runtimeTag):]))
			continue
		case bytes.HasPrefix(b.file.Data, []byte(goUnreadTag)), bytes.HasPrefix(b.file.Data, []byte(goInfoTag)):
			// Read as a stream: outside the bin directories, or in one and
			// over the per-file limit.
			inBinDir := isBinDirChild(b.path)
			if !inBinDir {
				// Rule 5: outside the bin directories a binary an OS
				// package installed is the OS inventory's, whether or not
				// its build info could be read (an owned one that could not
				// was listed unread, for a file that is the OS package's
				// to answer for; D180 review). In them D162 stands and
				// both are reported.
				if _, ok := owned.lookup(b.path, b.file.DiffID); ok {
					goFound = true
					goOSOwned++
					continue
				}
			}
			if bytes.HasPrefix(b.file.Data, []byte(goUnreadTag)) {
				// An executable the stream reader could not finish (D180
				// stage 2): said, never passed over as "not a Go binary".
				goFound = true
				unreadGo++
				why := string(b.file.Data[len(goUnreadTag):])
				noteUnreadGo(img, b.path, why)
				if why == gobinary.ErrPacked.Error() {
					noteRuntime(b.path, b.file.DiffID, "")
				}
				continue
			}
			vers, mod, _ := strings.Cut(string(b.file.Data[len(goInfoTag):]), "\x00")
			// D183: a binary no OS package installed is the application,
			// and its unversioned main module is a thing nothing judged.
			// Here an owned one is in a bin directory (the others were
			// left to the OS above).
			// A build that records no main module at all has nothing to
			// name, and is not counted: a skip nobody can identify is a
			// number without a remedy.
			if _, osOwned := owned.lookup(b.path, b.file.DiffID); !osOwned {
				mainName = gobinary.UnversionedMain(mod)
			}
			t, s, err = gobinary.ParseInfo(vers, mod, b.path, mainName != "")
		default:
			if _, osOwned := owned.lookup(b.path, b.file.DiffID); !osOwned {
				mainName = gobinary.UnversionedMainOf(b.file.Data)
			}
			t, s, err = gobinary.ParseBytes(b.file.Data, b.path, mainName != "")
		}
		if err != nil && !errors.Is(err, gobinary.ErrNotGo) {
			// Build info is there and does not parse: a Go binary whose
			// modules this scan does not know, said like one the stream
			// could not finish. It was dropped below as "not a Go binary",
			// and a scan that read none of its modules was a clean one.
			unreadGo++ // the Go record reads partial from this alone
			noteUnreadGo(img, b.path, errors.Unwrap(err).Error())
			if errors.Is(err, gobinary.ErrPacked) {
				// Packed, it is not known to be a Go binary, and an
				// interpreter D191 names is still one. The version it
				// states is compressed with the rest.
				noteRuntime(b.path, b.file.DiffID, "")
			}
			continue
		}
		if err != nil {
			// An ELF that carries no Go build info is not a Go binary -- a C
			// program, a stripped runtime -- and so not a package: skipped
			// without a count, the way a non-ELF executable was skipped at
			// the sniff.
			//
			// D191: unless its name is a language runtime's. Held whole (a
			// bin directory's own child), so its version is read from the
			// bytes in hand; it is an ELF, the sniff admitted nothing else
			// here, and it is no Go program that happens to be called node.
			if kind := runtimeKind(b.path); kind != "" {
				noteRuntime(b.path, b.file.DiffID, runtimeVersion(kind, b.file.Data))
			}
			continue
		}
		goFound = true
		if mainName != "" {
			goUnversioned = append(goUnversioned, b.path+" ("+mainName+")")
		}
		for i := range t.Packages {
			for j := range t.Packages[i].Locations {
				t.Packages[i].Locations[j].LayerDigest = b.file.DiffID
			}
		}
		pkgs = append(pkgs, t.Packages...)
		addStats(&stats, s)
	}
	goState := scopeState(goFound)
	if unreadGo > 0 {
		goState = report.ScopePartial
	}
	sort.Strings(goUnversioned)
	scope = append(scope, report.ApplicationScopeRecord{Ecosystem: "Go", State: goState, Reach: report.ReachImage, OSOwned: &goOSOwned,
		Unversioned: goUnversioned})

	// D187: the gems, Composer packages and NuGet packages the image's own
	// records of installation name, each located at the record that names
	// it. One package per record and path (D180 rule 1): two applications
	// with one dependency are two packages.
	gemFiles := map[string][]byte{}
	for p, data := range manifests {
		if installedManifest(p) == "RubyGems" {
			gemFiles[p] = data
		}
	}
	found := map[string][]pkgmeta.Package{}
	gemPkgs, gemStats := geminstalled.Catalog(gemFiles)
	found["RubyGems"] = gemPkgs
	addStats(&stats, gemStats)
	for _, p := range sortedNames(manifests) {
		var (
			got []pkgmeta.Package
			s   cyclonedx.Stats
			err error
		)
		kind := installedManifest(p)
		switch kind {
		case "Packagist":
			// A package Composer installed from a path repository is the
			// application's own code under a name of its choosing: no
			// component, as in a composer.lock, and nothing here lists it.
			got, s, _, err = composerlock.Installed(manifests[p], p)
		case "NuGet":
			got, s, err = nugetdeps.Catalog(manifests[p], p)
		default:
			continue
		}
		if err != nil {
			// A record that is not the JSON it should be: one counted skip,
			// as an installed package.json that does not parse is.
			s = cyclonedx.Stats{Components: 1, SkippedNoVersion: 1}
		}
		found[kind] = append(found[kind], got...)
		addStats(&stats, s)
	}
	for _, kind := range installedManifestEcosystems {
		for i := range found[kind] {
			for j := range found[kind][i].Locations {
				found[kind][i].Locations[j].LayerDigest = layerOf[found[kind][i].Locations[j].Path]
			}
		}
		pkgs = append(pkgs, found[kind]...)
		state := scopeState(manifestsFound[kind])
		if unresolvedManifests[kind] > 0 {
			state = report.ScopePartial
		}
		rec := report.ApplicationScopeRecord{Ecosystem: kind, State: state, Reach: report.ReachImage}
		if kind != "NuGet" {
			// Present, zero included, where the rule is applied.
			n := manifestsOSOwned[kind]
			rec.OSOwned = &n
		}
		scope = append(scope, rec)
	}

	// D193: the Maven packages each archive's pom.properties name, the
	// archives with none counted as not evaluated (D36), as a dir: scan of
	// the same jar counts them. An archive an OS package installed is left
	// to the OS inventory (rule 2). One that could not be read front to
	// back, or is a hardlink entry, is listed unread: its packages are not
	// in this inventory, and the strict gate says so. An unpacked
	// application's pom.properties goes the same way: owned, it is the OS
	// inventory's; without an identity, it is counted and named.
	mavenOSOwned, mavenUnread, mavenUnidentified := 0, 0, 0
	var mavenUnidentifiedList []report.UnidentifiedArchive
	for _, p := range sortedNames(jars) {
		res := jars[p]
		if _, ok := owned.lookup(p, layerOf[p]); ok {
			mavenOSOwned++
			continue
		}
		if res.Unreadable != "" {
			mavenUnread++
			img.NoteUnresolved(p, "Java archive could not be read: "+res.Unreadable)
			continue
		}
		for i := range res.Packages {
			for j := range res.Packages[i].Locations {
				res.Packages[i].Locations[j].LayerDigest = layerOf[p]
			}
		}
		pkgs = append(pkgs, res.Packages...)
		addStats(&stats, res.Stats)
		mavenUnidentified += res.Stats.SkippedNoVersion
		for _, u := range res.Unidentified {
			mavenUnidentifiedList = append(mavenUnidentifiedList, report.UnidentifiedArchive{
				Path: p, Entry: u.Entry, EntryPath: u.EntryPath, Reason: u.Reason, Detail: u.Detail, LayerDigest: layerOf[p]})
		}
	}
	sort.Strings(linkedJars)
	for _, p := range linkedJars {
		if _, ok := owned.lookup(p, layerOf[p]); ok {
			mavenOSOwned++
			continue
		}
		mavenUnread++
		img.NoteUnresolved(p, "Java archive is a hardlink entry and was not read at this name")
	}
	mavenState := scopeState(javaArchives > 0 || unpackedPoms)
	if mavenUnread > 0 || unresolvedPoms > 0 {
		mavenState = report.ScopePartial
	}
	scope = append(scope, report.ApplicationScopeRecord{Ecosystem: "Maven", State: mavenState, Reach: report.ReachImage,
		OSOwned: &mavenOSOwned, Archives: &javaArchives, Unidentified: &mavenUnidentified,
		UnidentifiedList: mavenUnidentifiedList})

	for _, eco := range applicationEcosystemsNotRead {
		scope = append(scope, report.ApplicationScopeRecord{Ecosystem: eco, State: report.ScopeNotRead})
	}
	// D162: every probed location the OS inventory owns says so.
	owned.stamp(pkgs)
	return pkgs, stats, scope, runtimeRecords(runtimes), nil
}

// noteUnreadGo lists a Go binary whose build info could not be read, or an
// executable packed so that nobody can tell whether it is one. why is the
// reader's own reason, without the path the entry already carries.
func noteUnreadGo(img *source.Image, p, why string) {
	img.NoteUnresolved(p, "executable whose Go build info could not be read: "+why)
}

// probeCandidate is the one pass's match: a package.json anywhere under an
// npm root, or a regular file of at least a kilobyte with an execute bit
// directly inside a bin directory. The roots are told apart by the path
// itself, so one match serves both probes; which root a name is under was
// already decided by FilesProbed.
func probeCandidate(name string, h *tar.Header) bool {
	// D178: a Python distribution's core metadata, a regular file directly
	// in a site directory's .dist-info or .egg-info.
	if pythoninstalled.IsMetadata(name) {
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
			return h.Size <= source.MaxFileBytes
		}
		return false
	}
	// D162: a dpkg `.list` or a pacman `files` under its root, a regular
	// file; anything else under those roots (a `.md5sums`, a `desc`) is
	// declined here and never read.
	if isOwnershipList(name) {
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
			return h.Size <= source.MaxFileBytes
		}
		return false
	}
	return probeCandidateUnder(name, h, npminstalled.Roots)
}

// probeCandidateUnder is probeCandidate's npm and Go half with the npm
// roots given: the second pass over a moved root's physical directory
// (readPhysicalRoots) matches under that directory.
func probeCandidateUnder(name string, h *tar.Header, npmRoots []string) bool {
	if path.Base(name) == "package.json" {
		return underAny(name, npmRoots)
	}
	// Every symlink under an npm root is recorded for resolveNpmLinks;
	// nothing is read from it here. A package directory (usr/lib/
	// node_modules/x, a scoped @s/x) or a scope directory that is a link is
	// a candidate there; any other -- a link inside a package, one under a
	// directory another root is linked to (PR #275 review) -- is known so
	// it can be re-homed or followed, and costs a map entry.
	if h.Typeflag == tar.TypeSymlink && underAny(name, npmRoots) {
		return true
	}
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
	default:
		return false
	}
	if h.Mode&0o111 == 0 || h.Size < minExecutableBytes {
		return false
	}
	// An executable the per-file limit would refuse is declined here, before
	// a byte of it is read: it cannot be a Go binary this scan may read, and
	// reading it only to fail the whole scan (the OS verdict with it) would
	// turn a 600 MiB C++ program in /usr/bin into exit 2 for the image. The
	// decline still shadows a lower layer's file at the name (FilesProbed's
	// scope rule), so nothing else surfaces in its place. Not disclosed as a
	// skip: it is not a package, and nothing says it is a Go binary.
	if h.Size > source.MaxFileBytes {
		return false
	}
	d := path.Clean(path.Dir(name))
	for _, dir := range goBinDirs {
		if d == dir {
			return true
		}
	}
	return false
}

// wideCandidate is the pass's match outside the roots (D180): a regular
// package.json that is an installed package's (node_modules/<pkg>/, any
// depth) or lies outside every node_modules. A package.json elsewhere
// inside node_modules -- a subdirectory's {"type":"module"}, a test
// fixture -- is declined at the header and never read. A symlink is not a
// candidate: nothing is followed outside the roots.
//
// And the pom.properties of an unpacked Java application
// (jar.IsUnpackedPom), whatever its size: over the limit on one it is
// counted like an archive's (probeDigest).
//
// And a Python distribution's metadata in or beneath a site directory
// anywhere (pythoninstalled.IsMetadataAnywhere), up to the per-file limit,
// as probeCandidate takes it in the standard directories.
//
// A HARDLINK entry at either kind of name is taken too, and recorded as a
// link: pnpm links every package file into node_modules from its store, uv
// from its cache, and when the store sorts first in the layer the manifest's
// own name is the hardlink entry and its bytes sit at a content-addressed
// name no rule here matches. catalogApplicationProbes reads those at their
// own names afterwards.
func wideCandidate(name string, h *tar.Header) bool {
	if isPnpLoader(name) || javaArchiveHere(name) {
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont, tar.TypeLink:
			return true
		}
		return false
	}
	manifest := wideManifestName(name)
	if !manifest {
		// An ownership list the rooted match declined (over the per-file
		// limit) is not an executable to look into, execute bit or not:
		// taken here it was read whole and failed the scan (D180 review).
		if isOwnershipList(name) {
			return false
		}
		// D180 stage 2: an executable anywhere may be a Go binary. It is
		// not read whole: goDigest reads its build info from the stream.
		return goStreamCandidate(name, h)
	}
	switch h.Typeflag {
	case tar.TypeLink:
		return true
	case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
		// Python metadata over the per-file limit is declined, as the
		// rooted match declines it. A package.json or one of D187's records
		// is taken whatever its size, and over the limit its read fails the
		// scan: declined, a record of installed packages was silently no
		// inventory at all.
		if pythoninstalled.IsMetadataAnywhere(name) {
			return h.Size <= source.MaxFileBytes
		}
		return true
	}
	return false
}

// pnpLoaders are the names of the file a Yarn Plug'n'Play install has where
// others have node_modules: its packages are zip files in a cache, and
// nothing here reads them. Yarn 2 and later write .pnp.cjs; Yarn 1 writes
// .pnp.js (PNP_FILENAME in its src/constants.js), and so did Yarn 2 before
// it took the other name (Yarn's CHANGELOG).
var pnpLoaders = map[string]bool{".pnp.cjs": true, ".pnp.js": true}

// javaArchiveHere says whether the entry is taken as a Java archive: any
// file with an archive's name, whatever its mode, its size or the directory
// it stands in. What reads it is decided from its first bytes
// (probeDigest), never from its header.
//
// D193 left an executable directly in a bin directory to the Go probe by
// its header alone, because a name ending .jar there may be a Go binary
// (D180). The Go probe keeps nothing of a file that is no ELF, so a real
// archive at /usr/local/bin/tool.jar with mode 0755 was read by nobody and
// listed by nobody: a critical finding became exit 0 on a chmod (Codex
// review 2026-12-14, P1-3).
func javaArchiveHere(name string) bool {
	return source.IsJavaArchiveName(name)
}

// presenceOnly names what the pass takes by its name alone (D180): a
// Plug'n'Play loader, reported for being there, and a Java archive, by any
// of the suffixes one goes by. Since D193 the archive is read, as a stream.
func presenceOnly(name string) bool {
	return isPnpLoader(name) || source.IsJavaArchiveName(name)
}

// isPnpLoader is the pass's name-only rule: the one thing still reported
// for its presence and never read.
func isPnpLoader(name string) bool { return pnpLoaders[path.Base(name)] }

// jarTag marks what probeDigest kept of a Java archive: the stream reader's
// result, as JSON.
const jarTag = "assay-jar\x00"

// probeDigest is the pass's stream reader: a Java archive is read for its
// Maven identities (D193), an executable for its Go build info (D180 stage
// 2). Neither is held.
//
// The pom.properties of an unpacked application is read here too, though it
// is small: the archive's reader counts one over its limit as an identity it
// could not read, and a file the pass holds fails the scan. One whose header
// states such a size is counted without a byte of it read. java is the
// scan's, whose budget for them every reader here draws on.
func probeDigest(java *jar.Scan, hashes []string) source.Digest {
	return func(name string, h *tar.Header) func(io.Reader) ([]byte, bool) {
		return probeDigestOf(java, hashes, name, h)
	}
}

func probeDigestOf(java *jar.Scan, hashes []string, name string, h *tar.Header) func(io.Reader) ([]byte, bool) {
	if jar.IsUnpackedPom(name) {
		return func(r io.Reader) ([]byte, bool) {
			if why := java.PomRefused(h.Size, 0); why != "" {
				return keepJar(jar.UnreadUnpacked(name, why))
			}
			return keepJar(java.ReadUnpacked(r, name))
		}
	}
	if javaArchiveHere(name) {
		return func(r io.Reader) ([]byte, bool) {
			// The first bytes say which reader the file is for: an ELF
			// executable with an archive's name is the Go reader's (D180:
			// a Go binary named tool.jar), and everything else the Java
			// reader's, which lists what it cannot read. Peek consumes
			// nothing, so either reader starts at the file's first byte.
			br := bufio.NewReaderSize(r, 512)
			if head, _ := br.Peek(4); isELF(head) {
				if b, keep, taken := goNamedAsArchive(name, h, br); taken {
					return b, keep
				}
			}
			return keepJar(java.ReadStream(br, name, hashes...))
		}
	}
	return goDigest(name, h)
}

// keepJar is what the pass keeps of what a jar reader found.
func keepJar(res jar.StreamResult) ([]byte, bool) {
	b, err := json.Marshal(res)
	if err != nil {
		return nil, false
	}
	return append([]byte(jarTag), b...), true
}

// The marks goDigest leaves on what it kept: build info it read (the
// toolchain version, a NUL, the module information), or the reason it could
// not read a file that is a Go binary. A file read whole begins with the
// ELF magic and can carry neither.
const (
	goInfoTag   = "assay-go-buildinfo\x00"
	goUnreadTag = "assay-go-unread\x00"
	// runtimeTag marks an executable named as a language runtime (D191)
	// that is an ELF and no Go binary; what follows is the version its
	// bytes state, or nothing.
	runtimeTag = "assay-runtime\x00"
)

// isBinDirChild reports whether name is a direct child of a bin directory.
func isBinDirChild(name string) bool {
	d := path.Dir(name)
	for _, dir := range goBinDirs {
		if d == dir {
			return true
		}
	}
	return false
}

// goStreamCandidate is the executable the stream reader is owed a look at
// (D180 stage 2): a regular file of at least a kilobyte with an execute
// bit, anywhere but directly in a bin directory -- those are read whole,
// as before, which also reads a binary built before Go 1.18 -- unless it is
// over the per-file limit there, where it was not read at all
// (hashicorp/vault's /bin/vault is 527 MiB, and its 495 modules were a Go
// scope of `none`).
//
// The execute bit is the test Trivy uses too. All 24 Go binaries measured
// in five application images carry it; a Go binary without one is not read.
func goStreamCandidate(name string, h *tar.Header) bool {
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
	default:
		return false
	}
	// (The size floor changes no result -- nothing that small carries build
	// info, and the reader would say so -- it saves opening every stub; a
	// mutation dropping it survives.)
	if h.Mode&0o111 == 0 || h.Size < minExecutableBytes {
		return false
	}
	return !isBinDirChild(name) || h.Size > source.MaxFileBytes
}

// goDigest is the pass's stream reader for those executables: what it keeps
// of a Go binary is its build info, a few kilobytes whatever the file's
// size. An executable that is not a Go binary keeps nothing, as one the
// sniff declines; a Go binary the reader cannot finish keeps the reason.
func goDigest(name string, h *tar.Header) func(io.Reader) ([]byte, bool) {
	if wideManifestName(name) || isPnpLoader(name) || javaArchiveHere(name) || isOwnershipList(name) || !goStreamCandidate(name, h) {
		return nil
	}
	return func(r io.Reader) ([]byte, bool) { return goStreamRead(name, r) }
}

// goNamedAsArchive reads an ELF file whose name is a Java archive's as the
// Go probe reads any executable, and reports whether it took the file. It
// takes one the Go probe would have taken under another name: an execute
// bit and at least a kilobyte. Directly in a bin directory and within the
// per-file limit it is read whole, as the rooted match reads its
// neighbours (which also reads a binary built before Go 1.18); anywhere
// else its build info is read from the stream. An ELF it does not take is
// left to the Java reader, which lists it unread.
//
// An ELF it takes that turns out to be no Go binary is listed unread too
// (notAnArchive). Kept by nobody, as the Go probe keeps nothing of any
// other executable, a file named app.jar would be in no inventory and no
// list: an ELF launcher with the archive appended to it is such a file, and
// before this the Java reader had at least listed it (branch review).
//
// Which of the two reads a bin directory's file shows in one built before
// Go 1.18, which only the whole read can finish: a name does not change how
// a bin directory's executable is read.
func goNamedAsArchive(name string, h *tar.Header, r io.Reader) (data []byte, keep, taken bool) {
	if h.Mode&0o111 == 0 || h.Size < minExecutableBytes {
		return nil, false, false
	}
	if isBinDirChild(name) && h.Size <= source.MaxFileBytes {
		b, err := io.ReadAll(io.LimitReader(r, source.MaxFileBytes+1))
		if err != nil || int64(len(b)) > source.MaxFileBytes {
			return notAnArchive(), true, true
		}
		if _, _, err := gobinary.ParseBytes(b, name, false); errors.Is(err, gobinary.ErrNotGo) {
			return notAnArchive(), true, true
		}
		return b, true, true
	}
	if data, keep = goStreamRead(name, r); !keep {
		return notAnArchive(), true, true
	}
	return data, keep, true
}

// notAnArchive is what is kept of an executable under an archive's name
// that no reader could make anything of: the Java reader's own record of an
// archive it could not read, so the file is counted and listed like one.
func notAnArchive() []byte {
	b, _ := json.Marshal(jar.StreamResult{Unreadable: "it is an executable and not a Go binary, and was not read as an archive"})
	return append([]byte(jarTag), b...)
}

// goStreamRead is goDigest's reader.
func goStreamRead(name string, r io.Reader) ([]byte, bool) {
	// D191: a file named as a runtime is watched as it is read, for the
	// ELF magic and the version its bytes state.
	var scan *runtimeScan
	if kind := runtimeKind(name); kind != "" {
		scan = &runtimeScan{kind: kind}
		r = io.TeeReader(r, scan)
	}
	vers, mod, err := gobinary.ReadStream(r)
	switch {
	case err == nil:
		return []byte(goInfoTag + vers + "\x00" + mod), true
	case errors.Is(err, gobinary.ErrNotStreamable), errors.Is(err, gobinary.ErrPacked):
		return []byte(goUnreadTag + err.Error()), true
	}
	if scan != nil {
		// The Go reader stops where it can tell; the version may be
		// anywhere in the file.
		if _, err := io.Copy(io.Discard, r); err == nil && isELF(scan.head) {
			return []byte(runtimeTag + scan.result()), true
		}
	}
	return nil, false
}

// wideManifestName is wideCandidate's name half.
func wideManifestName(name string) bool {
	if path.Base(name) == "package.json" {
		return npminstalled.IsInstalledPackageJSON(name) || npminstalled.OutsideNodeModules(name)
	}
	return pythoninstalled.IsMetadataAnywhere(name) || installedManifest(name) != "" || jar.IsUnpackedPom(name)
}

// probeSniff accepts every package.json unread and an executable only when
// its first four bytes are the ELF magic.
func probeSniff(name string, head []byte) bool {
	return readUnseen(name) || isELF(head)
}

// sniffLen is how many bytes probeSniff's head has: the ELF magic's four.
const sniffLen = 4

// readUnseen names the files the pass reads whole by their name, whatever
// they begin with: the ownership lists and every kind of manifest.
func readUnseen(name string) bool {
	return isOwnershipList(name) || path.Base(name) == "package.json" || pythoninstalled.IsMetadataAnywhere(name) || installedManifest(name) != ""
}

// isPackageDir reports whether name is a package's own directory inside a
// node_modules tree: its parent is node_modules, or a scope directory
// (@scope) whose parent is.
func isPackageDir(name string) bool {
	base := path.Base(name)
	if strings.HasPrefix(base, ".") {
		// npm's own dot directories (.bin, a link to /usr/bin on some
		// images; pnpm's .pnpm): never a package, so never a candidate
		// whose package.json the gate would wait for (QA 2026-11-11).
		return false
	}
	parent := path.Dir(name)
	if path.Base(parent) == "node_modules" {
		return !strings.HasPrefix(base, "@")
	}
	return strings.HasPrefix(path.Base(parent), "@") && path.Base(path.Dir(parent)) == "node_modules"
}

// isScopeDir reports whether name is a scope directory (@scope) directly
// under node_modules: a directory of packages, not a package.
func isScopeDir(name string) bool {
	return strings.HasPrefix(path.Base(name), "@") && path.Base(path.Dir(name)) == "node_modules"
}

// resolveNpmLinks reads, for every link the probe pass found at an npm
// candidate, the one package.json it leads to, and adds it to files under
// its logical path -- the path under the fixed root the package is
// installed at -- with the layer of the file actually read. A package.json
// that is itself a link is read through the image's resolver at its own
// path; a package directory that is a link is resolved from the root the
// way the kernel resolves it and its package.json read. Links outside the
// npm roots (bin directories, the top-level layout links) are not npm
// candidates and are left alone. It returns how many candidates did not
// resolve; each is recorded on the image as unread, with its reason.
//
// A directory link's target is resolved through the links the pass recorded
// (the npm-root links themselves and the top-level layout links such as
// lib -> usr/lib), component by component as the kernel would; a link
// elsewhere in the target's path was not recorded and is not followed, and
// the candidate is then unread with that reason. A target already read at
// its own path under a root (pnpm's node_modules/x -> .pnpm/x@v/node_modules/x)
// is that package, not a second copy, and is skipped. Packages nested under a
// linked directory's target are node_modules outside the roots and are not
// read (D160 revised) -- the scope sentence's "node_modules elsewhere".
//
// An error reading the image (the scan's budget, its deadline, a layer) is
// returned, as the probe pass returns it: D112's "an error, never a shorter
// result".
//
// claimed, when given, receives the name each candidate's manifest
// physically has in the image (source.FileFromLayer.EntryPath): the file
// that name holds is the install at the candidate's logical path.
func resolveNpmLinks(ctx context.Context, img *source.Image, links map[string]source.Link, files map[string][]byte, layerOf map[string]string, layerIndex func(string) int, extra map[string]bool, claimed map[string]bool) (unresolved int, aliases map[string][]string, err error) {
	aliases = map[string][]string{}
	// readRoot is aliasOfReadRoot plus the physical directories the second
	// pass read (readPhysicalRoots).
	underExtra := func(t string) bool {
		for d := range extra {
			if t == d || strings.HasPrefix(t, d+"/") {
				return true
			}
		}
		return false
	}
	readRoot := func(t string) bool {
		return aliasOfReadRoot(t, links) || underExtra(t)
	}
	type alias struct {
		logical, link string
		changed       []string
	}
	type cand struct {
		logical, read, link string
		// changed is every layer the logical path's meaning depends on:
		// the link's own and each link followed on the way; the file's own
		// layer joins it once the bytes are read.
		changed []string
		// aliases are the install's other names, each with the layers ITS
		// own chain changed in: an alias re-pointed in an upper layer is
		// located there, not in the representative's layer (release check
		// 2026-11-11: the representative's layer put the OS package's
		// ownership on a path the upper layer had re-pointed).
		aliases []alias
	}
	var cands []cand
	// A root the image replaced with a link has nothing under its name: a
	// lower layer's packages there are gone from the filesystem (a symlink
	// over a directory carries no whiteout, so the pass did not shadow
	// them), and so are the links it recorded there (PR #271 review).
	var linkedRoots []string
	for n, l := range links {
		if isNpmRoot(n) && !l.Hard {
			linkedRoots = append(linkedRoots, n)
		}
	}
	sort.Strings(linkedRoots)
	for _, r := range linkedRoots {
		for f := range files {
			if strings.HasPrefix(f, r+"/") {
				delete(files, f)
				delete(layerOf, f)
			}
		}
	}
	// A root linked to a directory UNDER another root is an alias of what
	// the pass already read there: its files are re-homed under the root's
	// own name (rehomeRoot), and so are its links -- a package directory or
	// manifest that is itself a link there is an install at the logical
	// path too, judged below by the same arms as any other link (PR #275
	// review: a linked install under the alias target was a silent miss).
	// A relative target is made absolute from its physical directory, and
	// a hardlink's logical twin points at the physical name, so the image's
	// resolver still follows it by inode (D130).
	rehomed := map[string]string{} // physical path of each synthesized logical link
	aliased := map[string]bool{}   // roots handled here
	// homes is, per physical file, the logical name it was re-homed under
	// first: two roots leading to one physical install are one package
	// with both names (release check of main b732cac: 4 findings counted
	// as 8).
	homes := map[string]string{}
	for _, r := range linkedRoots {
		l := links[r]
		final, followed, cyclic := resolveChain(path.Dir(r), l.Target, links)
		if cyclic || !readRoot(final) || final == rootOf(final) {
			continue
		}
		any := rehomeRoot(r, final, files, layerOf, layerIndex, append(followed, r), links, underExtra, homes, aliases)
		// Walked in name order. With the root's own link and the root
		// ancestors skipped below, the order decides nothing any more (a
		// mutation walking the map survives); it is kept so a future tie
		// reads the same every run.
		for _, n := range sortedNames(links) {
			nl := links[n]
			if !strings.HasPrefix(n, final+"/") || isNpmRoot(n) || isRootAncestor(n) || rehomed[n] != "" {
				continue
			}
			logical := r + strings.TrimPrefix(n, final)
			if !(isPackageDir(logical) || isScopeDir(logical) || npminstalled.IsInstalledPackageJSON(logical)) {
				continue
			}
			any = true
			switch {
			case nl.Hard:
				nl = source.Link{Target: "/" + n, DiffID: nl.DiffID}
			case !strings.HasPrefix(nl.Target, "/"):
				// Spelled from the physical directory UNFOLDED: a ".." in
				// the target is applied by resolveChain after the link
				// before it, as the kernel applies it. path.Join had folded
				// `hop/../meta.json` to `meta.json` before `hop` (a link to
				// another directory) was followed, and read the wrong file
				// (release check 2026-11-11).
				nl.Target = "/" + path.Dir(n) + "/" + nl.Target
			}
			// The logical link's layer is the latest of the root link's
			// chain and the physical link's own: the root re-pointed in an
			// upper layer changed what the logical path means, and the OS
			// package that owned the physical manifest does not own that
			// (release check 2026-11-11: the owner had been kept).
			nl.DiffID = newestLayer(append(linkLayers(append(followed, r), links), nl.DiffID), layerIndex)
			links[logical] = nl
			rehomed[logical] = n
		}
		if any {
			aliased[r] = true
		}
	}
	names := make([]string, 0, len(links))
	for n := range links {
		names = append(names, n)
	}
	sort.Strings(names)
	// A package directory link points at an install; several may point at
	// one. Grouped by where the chain ends, so an install reached by two
	// links is one package, and a chain that leads nowhere -- a cycle, a
	// missing target -- leaves every link in it unread (QA 2026-11-11: two
	// links pointing at each other each took the other for an install
	// already made, and the strict gate saw nothing).
	type dirLink struct {
		n, link  string
		followed []string
		hops     int
	}
	groups := map[string][]dirLink{}
	var finals []string
	for _, n := range names {
		l := links[n]
		if underAny(n, linkedRoots) && rehomed[n] == "" {
			continue
		}
		switch {
		case l.TooLong > 0 && underAny(n, npminstalled.Roots):
			// A link no container can have, at any of the names below: what
			// it stands for is unread, by the name the arm for it uses. (A
			// root that is one was listed by readPhysicalRoots.)
			switch {
			case isPackageDir(n):
				n += "/package.json"
			case !isScopeDir(n) && !npminstalled.IsInstalledPackageJSON(n):
				continue
			}
			unresolved++
			img.NoteUnresolved(n, source.LongTarget(l.TooLong))
		case isNpmRoot(n):
			// A global node_modules root that is itself a link. Its target
			// is enumerated when the pass already read it -- a directory
			// under another root, re-homed above (QA 2026-11-11: a root
			// linked to another root's vendor/assets read 0 of lodash's 4
			// findings, exit 0) -- and otherwise listed unread, so npm is
			// partial rather than none.
			if aliased[n] {
				continue
			}
			final, _, cyclic := resolveChain(path.Dir(n), l.Target, links)
			switch {
			case l.Hard || cyclic || !readRoot(final):
				unresolved++
				img.NoteUnresolved(n, fmt.Sprintf("npm root is a link to %q; the packages behind it are not enumerated", l.Target))
			case final == rootOf(final):
				// The whole of another root: every install there is
				// already inventoried at its own path.
			default:
				unresolved++
				img.NoteUnresolved(n, fmt.Sprintf("npm root is a link to %q, which holds nothing the probe read", l.Target))
			}
		case !underAny(n, npminstalled.Roots):
			// The statement of scope, and load-bearing since the release
			// check of main 5197df4: a link the second pass recorded under a
			// moved root's PHYSICAL directory is re-homed above and is no
			// install at its physical name (a package-directory link there
			// would otherwise be read twice, once at each name). The pass's
			// other links -- the layout names (bin, lib), the root
			// ancestors -- match no arm below either.
		case !l.Hard && isScopeDir(n):
			// A linked scope holds any number of packages; reading them
			// means walking the link's target, which a probe does not do
			// (D160's unit is one install candidate). Unread, not none.
			unresolved++
			img.NoteUnresolved(n, fmt.Sprintf("npm scope directory is a link to %q; the packages behind it are not read", l.Target))
		case path.Base(n) == "package.json":
			// Only an installed package's manifest is a candidate -- the
			// rule npminstalled.Catalog applies to regular files: a link at
			// a package's examples/package.json is nobody's install, and
			// its target is not this scan's to resolve (PR #271 review).
			if !npminstalled.IsInstalledPackageJSON(n) {
				continue
			}
			if l.Hard {
				// Read at its own name: the image's resolver follows a
				// hardlink to the inode of the layer that made it (D130).
				cands = append(cands, cand{logical: n, read: n, link: l.Target, changed: []string{l.DiffID}})
				continue
			}
			// A symlink's target is walked here through the links the pass
			// recorded, a component at a time, so a top-level layout link
			// (lib64 -> usr/lib) and a later ".." resolve as the kernel
			// resolves them (QA 2026-11-11: /lib64/../qa-pkg/package.json
			// read the wrong package, and /lib64/qa-package/package.json
			// read nothing); whatever link remains at the end -- one
			// outside the roots -- the image's resolver follows by name.
			final, followed, cyclic := resolveChain(path.Dir(n), l.Target, links)
			if cyclic {
				unresolved++
				img.NoteUnresolved(n, fmt.Sprintf("npm package link to %q %s; nothing was read", l.Target, whyNotFollowed(final, links)))
				continue
			}
			cands = append(cands, cand{logical: n, read: final, link: l.Target, changed: linkLayers(append(followed, n), links)})
		case !l.Hard && isPackageDir(n):
			final, followed, cyclic := resolveChain(path.Dir(n), l.Target, links)
			if cyclic {
				// Named by the install the link stands for, as a missing
				// target is, so one shape reads the same whatever failed.
				unresolved++
				img.NoteUnresolved(n+"/package.json", fmt.Sprintf("npm package link to %q %s; nothing was read", l.Target, whyNotFollowed(final, links)))
				continue
			}
			if _, ok := groups[final]; !ok {
				finals = append(finals, final)
			}
			groups[final] = append(groups[final], dirLink{n: n, link: l.Target, followed: followed, hops: len(followed)})
		}
	}
	sort.Strings(finals)
	for _, final := range finals {
		members := groups[final]
		// A target that is itself an install this pass inventories is that
		// package, not a second copy: pnpm's node_modules/x ->
		// .pnpm/x@v/node_modules/x, whose manifest may be a regular file or
		// a hardlink into the store, or a link from one root into another.
		// A package.json the probe merely read -- inside another package's
		// resources, say -- is no install of its own, and the link is the
		// only one this package has (PR #271 review).
		if inventoried(final, files, links) {
			continue
		}
		// Several links to one install are one package, at the name that
		// lands on it most directly; the rest are its other names.
		sort.Slice(members, func(i, j int) bool {
			if members[i].hops != members[j].hops {
				return members[i].hops < members[j].hops
			}
			return members[i].n < members[j].n
		})
		m := members[0]
		logical := m.n + "/package.json"
		c := cand{logical: logical, read: final + "/package.json", link: m.link, changed: linkLayers(append(m.followed, m.n), links)}
		for _, o := range members[1:] {
			c.aliases = append(c.aliases, alias{logical: o.n + "/package.json", link: o.link, changed: linkLayers(append(o.followed, o.n), links)})
		}
		// The manifest at the install may itself be a link the pass
		// recorded (it sits under a root): walked here like a manifest link
		// at the logical path, through the links the pass knows, so a
		// `/lib64/../x` target reads the same file either way (release
		// check 2026-11-11: a package directory linked to a directory whose
		// package.json was a link lost lodash's 4 findings -- the image's
		// resolver folded the ".." before following lib64). A hardlink is
		// read at its own name, by inode (D130).
		if ml, ok := links[c.read]; ok && !ml.Hard {
			mfinal, mfollowed, mcyclic := resolveChain(final, ml.Target, links)
			if mcyclic {
				unresolved += 1 + len(c.aliases)
				img.NoteUnresolved(logical, fmt.Sprintf("npm package link to %q leads to a manifest link to %q that %s; nothing was read", m.link, ml.Target, whyNotFollowed(mfinal, links)))
				for _, a := range c.aliases {
					img.NoteUnresolved(a.logical, fmt.Sprintf("npm package link to %q leads to a manifest link to %q that %s; nothing was read", a.link, ml.Target, whyNotFollowed(mfinal, links)))
				}
				continue
			}
			c.read = mfinal
			c.changed = append(c.changed, linkLayers(append(mfollowed, final+"/package.json"), links)...)
			for i := range c.aliases {
				c.aliases[i].changed = append(c.aliases[i].changed, linkLayers(append(mfollowed, final+"/package.json"), links)...)
			}
		}
		cands = append(cands, c)
	}
	// What the second pass read under a moved root's physical directory
	// was re-homed under the root's name: the physical names are not
	// installs of their own (release check 2026-11-11: the fixed path is
	// what the scan reads; the physical directory is where it led).
	for f := range files {
		if underExtra(f) && rootOf(f) == "" {
			delete(files, f)
			delete(layerOf, f)
		}
	}
	if len(cands) == 0 {
		return unresolved, aliases, nil
	}
	// Root aliases of the same physical manifest link are one install. Use
	// the manifest's own physical name, not its target: distinct installs may
	// legitimately link to one shared file. Keep each logical path's layers.
	unique := cands[:0]
	byPhysical := map[string]int{}
	for _, c := range cands {
		physical := rehomed[c.logical]
		if physical == "" {
			physical = c.logical
		}
		if idx, ok := byPhysical[physical]; ok {
			rep := &unique[idx]
			rep.aliases = append(rep.aliases, alias{logical: c.logical, link: c.link, changed: c.changed})
			rep.aliases = append(rep.aliases, c.aliases...)
			continue
		}
		byPhysical[physical] = len(unique)
		unique = append(unique, c)
	}
	cands = unique
	want := make([]string, 0, len(cands))
	for _, c := range cands {
		want = append(want, c.read)
	}
	got, err := img.Files(ctx, want)
	if err != nil {
		return 0, nil, fmt.Errorf("read the npm packages behind links: %w", err)
	}
	// endsAt is, per file a read ended at, the logical name that holds it:
	// seeded with what a re-homed root already placed (homes), then filled
	// by the candidates in order.
	endsAt := map[string]string{}
	for physical, logical := range homes {
		endsAt[physical] = logical
	}
	for _, c := range cands {
		f, ok := got[c.read]
		if !ok {
			// Every name of the install is unread, not only the one the
			// probe would have read it under (release check 2026-11-11: two
			// links to one missing target reported one unread path).
			unresolved += 1 + len(c.aliases)
			img.NoteUnresolved(c.logical, fmt.Sprintf("npm package link to %q does not resolve to a package.json the probe can read (missing, or behind a link outside the npm roots and the top-level layout links)", c.link))
			for _, a := range c.aliases {
				img.NoteUnresolved(a.logical, fmt.Sprintf("npm package link to %q does not resolve to a package.json the probe can read (missing, or behind a link outside the npm roots and the top-level layout links)", a.link))
			}
			continue
		}
		// Two names whose reads end at one file are one install (D180
		// review). The grouping above goes by the target as the recorded
		// links spell it; a second spelling -- through a link the pass did
		// not record, or into the physical directory of a root that was
		// re-homed -- ends at the same file and was a second package. The
		// first name to reach a file holds it; the rest are its aliases. A
		// hardlink's read ends at the hardlink's own name, so it is never
		// merged with its target's: two names, two packages, as before.
		if owner, ok := endsAt[f.EntryPath]; ok && f.EntryPath != "" {
			for _, name := range append([]alias{{logical: c.logical, changed: c.changed}}, c.aliases...) {
				aliases[owner] = append(aliases[owner], name.logical)
				layerOf[name.logical] = newestLayer(append(name.changed, f.DiffID, f.ViaDiffID), layerIndex)
			}
			continue
		}
		if f.EntryPath != "" {
			endsAt[f.EntryPath] = c.logical
		}
		files[c.logical] = f.Data
		if claimed != nil && f.EntryPath != "" {
			claimed[f.EntryPath] = true
		}
		for _, a := range c.aliases {
			aliases[c.logical] = append(aliases[c.logical], a.logical)
			layerOf[a.logical] = newestLayer(append(a.changed, f.DiffID, f.ViaDiffID), layerIndex)
		}
		// The logical path's meaning changed in whichever layer is latest:
		// the one the bytes came from, the one that made the link, or one
		// that made a link on the way (a middle link retargeted in an
		// upper layer, QA 2026-11-11). An upper layer that replaces an
		// OS-owned manifest with a link to a file of its own has put
		// something new at that path, and the OS package's record (D162's
		// layer rule) no longer names it. A hardlink's bytes already come
		// from the layer that made it (D130).
		layerOf[c.logical] = newestLayer(append(c.changed, f.DiffID, f.ViaDiffID), layerIndex)
	}
	return unresolved, aliases, nil
}

// readPhysicalRoots finds, for each npm root, the directory it physically is
// -- through the links the pass recorded at the root and at its ancestors --
// and reads, in one more pass, those that lie outside every root. A root
// moved by an ancestor's link gets a synthesized link entry of its own, so
// the alias rules (resolveNpmLinks) re-home what was read; its layer is the
// latest of the ancestor links', since those are what moved it. It returns
// the physical directories read. A chain that cycles is left to the alias
// rules, which report the root unread.
//
// The chain may continue behind the physical directory's own ancestors
// (`/opt/active -> /opt/runtime` above a root linked to
// `/opt/active/node_modules`): each pass records those ancestors as exact
// names, so a link there is seen and the tree beneath the old name is
// shadowed as replaced, and the roots are resolved again until the
// directories stand still (release check of main b732cac: the second hop
// was never looked at, and the lower layer's stale copy under the old name
// was read as the install). At most physicalRootPasses passes.
//
// A chain that cycles, or that lands on the root itself or one of its own
// ancestors (`/usr/local/lib/node_modules -> /usr/local/lib`, whose
// node_modules is the link again), is no directory to read: the root is
// reported unread with the reason, so the strict gate sees it. It returns
// the physical directories read and how many roots were so reported.
func readPhysicalRoots(ctx context.Context, img *source.Image, files map[string]source.FileFromLayer, links map[string]source.Link, layerIndex func(string) int) (map[string]bool, int, error) {
	extra := map[string]bool{}
	unread := 0
	// resolved is each root's physical directory after the pass before.
	resolved := map[string]string{}
	noted := map[string]bool{}
	for pass := 0; pass < physicalRootPasses; pass++ {
		var phys []string
		changed := false
		for _, r := range npminstalled.Roots {
			final, followed, cyclic := resolveChain("", "/"+r, links)
			switch {
			case cyclic:
				if !noted[r] {
					noted[r] = true
					unread++
					img.NoteUnresolved(r, "npm root or one of its parent directories "+whyNotFollowed(final, links)+"; the packages behind it are not enumerated")
				}
				continue
			case final == r || final == "":
				continue
			}
			if _, own := links[r]; !own || resolved[r] != final {
				// Moved by an ancestor's link, or moved further by a link
				// the pass before recorded: a link of the root's own, so
				// resolveNpmLinks treats it as one (the lower tree under the
				// root's name is gone, the alias target is re-homed).
				links[r] = source.Link{Target: "/" + final, DiffID: newestLayer(linkLayers(followed, links), layerIndex)}
			}
			if resolved[r] != final {
				changed = true
			}
			resolved[r] = final
			if rootOf(final) == "" && !strings.Contains("/"+final+"/", "/../") && !extra[final] {
				phys = append(phys, final)
			}
		}
		if !changed || len(phys) == 0 {
			break
		}
		sort.Strings(phys)
		// The physical directory ITSELF is an exact name too, not only its
		// ancestors: a link an upper layer put at that name is the next hop
		// (`/usr/local/lib/node_modules -> /opt/current`, with `/opt/current
		// -> /opt/release` above the lower layer's directory of that name),
		// and a file there replaced the lower layer's tree, which is not
		// the install (release check of main 60c512c: the lower layer's
		// stale copy was read under the old name in both shapes -- 0
		// findings for the install the image has, 4 for one it does not).
		var exact []string
		for _, d := range phys {
			exact = append(exact, d)
			for p := path.Dir(d); p != "." && p != "/" && p != ""; p = path.Dir(p) {
				exact = append(exact, p)
			}
		}
		more, moreLinks, err := img.FilesProbedLinks(ctx, phys, exact, func(name string, h *tar.Header) bool {
			return probeCandidateUnder(name, h, phys)
		}, probeSniff)
		if err != nil {
			return nil, 0, err
		}
		for n, f := range more {
			if path.Base(n) == "package.json" {
				files[n] = f
			}
		}
		for n, l := range moreLinks {
			if _, ok := links[n]; !ok {
				links[n] = l
			}
		}
		for _, d := range phys {
			extra[d] = true
		}
	}
	return extra, unread, nil
}

// physicalRootPasses bounds the passes readPhysicalRoots makes: each follows
// one more link above a physical directory, and a chain longer than this
// is reported as the last directory reached.
const physicalRootPasses = 4

// sortedNames is the keys of m in order, so a walk over a map reads the
// same every run (release check of main b732cac: a re-homing walk in map
// order made one image's incomplete count vary between 1 and 8).
func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// isRootAncestor reports whether name is a strict ancestor of an npm root.
func isRootAncestor(name string) bool {
	for _, a := range rootAncestors {
		if name == a {
			return true
		}
	}
	return false
}

// rehomeRoot re-homes, under root (a link), every package.json the pass
// read under target, a directory beneath another root: the install shape
// (npminstalled.IsInstalledPackageJSON) is judged at the logical path, and
// one already an install at its physical path is left there, counted once.
// It reports whether anything at all was read under target.
//
// A physical file already an install under another root -- its own name
// under a root, or re-homed there first (homes) -- is that one package, and
// this root's name for it is an alias.
func rehomeRoot(root, target string, files map[string][]byte, layerOf map[string]string, layerIndex func(string) int, followed []string, links map[string]source.Link, physical func(string) bool, homes map[string]string, aliases map[string][]string) bool {
	any := false
	for _, f := range sortedNames(files) {
		if !strings.HasPrefix(f, target+"/") {
			continue
		}
		any = true
		logical := root + strings.TrimPrefix(f, target)
		if !npminstalled.IsInstalledPackageJSON(logical) {
			continue
		}
		// Every name the install is given is located in its own layer: the
		// latest of the root link's chain and the file's (release check of
		// main 60c512c: the second logical name carried no layer, and the
		// OS package that owned the path before the root was re-pointed
		// was reported as its owner).
		layer := newestLayer(append(linkLayers(followed, links), layerOf[f]), layerIndex)
		if npminstalled.IsInstalledPackageJSON(f) && (!physical(f) || rootOf(f) != "") {
			// Read as an install at its own name already.
			if logical != f {
				aliases[f] = append(aliases[f], logical)
				layerOf[logical] = layer
			}
			continue
		}
		if first, ok := homes[f]; ok {
			if first != logical {
				aliases[first] = append(aliases[first], logical)
				layerOf[logical] = layer
			}
			continue
		}
		homes[f] = logical
		files[logical] = files[f]
		layerOf[logical] = layer
	}
	return any
}

// rootOf is the npm root t sits under or is, "" for none.
func rootOf(t string) string {
	for _, r := range npminstalled.Roots {
		if t == r || strings.HasPrefix(t, r+"/") {
			return r
		}
	}
	return ""
}

// linkLayers is the layer of every link in names.
func linkLayers(names []string, links map[string]source.Link) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if l, ok := links[n]; ok {
			out = append(out, l.DiffID)
		}
	}
	return out
}

// newestLayer is the latest of diffIDs by index; "" entries are ignored.
func newestLayer(diffIDs []string, layerIndex func(string) int) string {
	best, bestIdx := "", -1
	for _, d := range diffIDs {
		if d == "" {
			continue
		}
		if i := layerIndex(d); best == "" || i > bestIdx {
			best, bestIdx = d, i
		}
	}
	return best
}

// inventoried reports whether dir is a package directory this pass already
// inventories as an installed package: its manifest an installed
// package.json read as a file or recorded as a link candidate, or the
// directory itself a package-directory link under a root.
func inventoried(dir string, files map[string][]byte, links map[string]source.Link) bool {
	pj := dir + "/package.json"
	if !npminstalled.IsInstalledPackageJSON(pj) {
		return false
	}
	if _, ok := files[pj]; ok {
		return true
	}
	_, ok := links[pj]
	return ok
}

// aliasOfReadRoot reports whether t, a root link's resolved target, is
// another npm root (or a directory under one) that is not itself a link:
// everything there was read by this pass.
func aliasOfReadRoot(t string, links map[string]source.Link) bool {
	for _, r := range npminstalled.Roots {
		if t == r || strings.HasPrefix(t, r+"/") {
			_, linked := links[r]
			return !linked
		}
	}
	return false
}

// rootAncestors are the strict ancestors of the npm roots: recorded by the
// pass as exact names, so a root whose parent is a link (`/usr/local/lib ->
// /opt/new-global`) is known to live elsewhere (physicalRoots).
var rootAncestors = func() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range npminstalled.Roots {
		for p := path.Dir(r); p != "." && p != "/" && p != ""; p = path.Dir(p) {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
}()

// isNpmRoot reports whether name is one of the global node_modules roots
// itself.
func isNpmRoot(name string) bool {
	for _, r := range npminstalled.Roots {
		if name == r {
			return true
		}
	}
	return false
}

// resolveLink resolves a link's target the way the kernel walks a path:
// from dir (the link's own directory) for a relative target, from / for an
// absolute one, one component at a time, following any recorded symlink a
// component names BEFORE a later ".." is applied -- so /lib64/../qa-pkg
// through lib64 -> usr/lib is usr/qa-pkg, not qa-pkg (PR #271 review). The
// links known are the ones the pass recorded (the npm-root links and the
// top-level layout links); a component no recorded link names is taken as a
// directory. Bounded like the image's own resolver, so a cycle ends.
func resolveLink(dir, target string, links map[string]source.Link) string {
	return resolveLinkTo(dir, target, links, true)
}

// resolveChain is resolveLink that also reports the links it followed (in
// order) and whether it met one twice -- a cycle, which Linux refuses with
// ELOOP and this scan reports as unread rather than taking the last link
// seen for an install (QA 2026-11-11). A link whose target no Linux link can
// have ends the chain the same way; final is then the link it ended at, and
// whyNotFollowed tells the two apart.
func resolveChain(dir, target string, links map[string]source.Link) (final string, followed []string, cyclic bool) {
	var cur []string
	if !strings.HasPrefix(target, "/") {
		for _, c := range strings.Split(dir, "/") {
			if c != "" && c != "." {
				cur = append(cur, c)
			}
		}
	}
	// A link met twice with the same path still to walk is a cycle; met
	// twice on different remainders it is one link crossed twice, which
	// "/lib64/../../lib64/qa" does and Linux resolves (PR #275 review).
	seen := map[string]string{}
	queue := strings.Split(target, "/")
	// own counts the target's own components pushed since the target (or
	// a followed link's) began: a ".." before any applies to the directory
	// the link sits in, a real directory, and climbs it; one after applies
	// to the target's own component, which may be a link the pass never
	// saw, so it is left in the path for the image's resolver, which
	// applies a ".." only over a component the layers show as a directory
	// and follows a link there first (source.Files, lazyDotDot). Folded
	// here it skipped both: `/opt/route/../qa-package` read
	// `opt/qa-package` before opt/route, a link, was followed (release
	// check 2026-11-11), and `managed/absent/../x` read x through an
	// `absent` no layer has (release check of main b732cac).
	own := 0
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			switch {
			case own == 0 && len(cur) > 0:
				cur = cur[:len(cur)-1]
			case own > 0:
				cur = append(cur, "..")
				own++
			}
			continue
		}
		cur = append(cur, c)
		own++
		name := strings.Join(cur, "/")
		l, ok := links[name]
		if l.TooLong > 0 {
			return name, followed, true
		}
		if !ok || l.Hard || l.Target == "" {
			continue
		}
		// A repeat is a cycle; the bound alone would also end it, so a
		// mutation dropping the repeat check survives -- the check only
		// spares the forty hops.
		rest := strings.Join(queue, "/")
		if prev, ok := seen[name]; (ok && prev == rest) || len(followed) >= 40 {
			return name, followed, true
		}
		seen[name] = rest
		followed = append(followed, name)
		cur = cur[:len(cur)-1]
		if strings.HasPrefix(l.Target, "/") {
			cur = nil
		}
		own = 0
		queue = append(strings.Split(l.Target, "/"), queue...)
	}
	return strings.Join(cur, "/"), followed, false
}

// whyNotFollowed says, after what it is said of, why resolveChain gave up at
// the link at.
func whyNotFollowed(at string, links map[string]source.Link) string {
	if n := links[at].TooLong; n > 0 {
		return "is behind " + source.LongTarget(n)
	}
	return "is a symbolic link cycle"
}

// resolveLinkTo is resolveLink; with followFinal false, a link at the last
// component is left unfollowed -- the place the link first lands.
func resolveLinkTo(dir, target string, links map[string]source.Link, followFinal bool) string {
	var cur []string
	if !strings.HasPrefix(target, "/") {
		for _, c := range strings.Split(dir, "/") {
			if c != "" && c != "." {
				cur = append(cur, c)
			}
		}
	}
	queue := strings.Split(target, "/")
	own := 0 // as in resolveChain
	for hops := 0; len(queue) > 0; {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			switch {
			case own == 0 && len(cur) > 0:
				cur = cur[:len(cur)-1]
			case own > 0:
				cur = append(cur, "..")
				own++
			}
			continue
		}
		cur = append(cur, c)
		own++
		if !followFinal && len(queue) == 0 {
			break
		}
		l, ok := links[strings.Join(cur, "/")]
		if !ok || l.Hard || l.Target == "" {
			continue
		}
		if hops++; hops > 40 {
			break
		}
		cur = cur[:len(cur)-1]
		if strings.HasPrefix(l.Target, "/") {
			cur = nil
		}
		own = 0
		queue = append(strings.Split(l.Target, "/"), queue...)
	}
	return strings.Join(cur, "/")
}

// minExecutableBytes is the smallest file the Go probe considers: no ELF
// with Go build info is shorter than a kilobyte, and the floor keeps wrapper
// scripts with the execute bit from being sniffed one by one.
const minExecutableBytes = 1024

func underAny(name string, roots []string) bool {
	for _, r := range roots {
		if strings.HasPrefix(name, r+"/") {
			return true
		}
	}
	return false
}

// osOwned reports whether an OS package owns every location of p (D162).
func osOwned(p pkgmeta.Package) bool {
	if len(p.Locations) == 0 {
		return false
	}
	for _, l := range p.Locations {
		if l.OwnedBy == nil {
			return false
		}
	}
	return true
}

// scopeState is ScopeRead when a probe found something and ScopeNone when it
// ran and found nothing -- the D111 distinction catalogBitnami draws.
func scopeState(found bool) string {
	if found {
		return report.ScopeRead
	}
	return report.ScopeNone
}

// addStats folds one cataloger's counts into the image's.
func addStats(into *cyclonedx.Stats, s cyclonedx.Stats) {
	into.Components += s.Components
	into.Cataloged += s.Cataloged
	into.SkippedNoVersion += s.SkippedNoVersion
	into.SkippedNoPURL += s.SkippedNoPURL
	into.SkippedUnsupportedEcosystem += s.SkippedUnsupportedEcosystem
}

// applicationScopeNote is D141's stderr disclosure, rebuilt from the scope
// record (D160): what the probes read, where, and what is still not read,
// with the remedy for the latter. One function so the test that holds the
// wording holds the one that is printed.
func applicationScopeNote(w io.Writer, s *report.InventoryScopeRecord) {
	read, notRead := report.ApplicationScopeSentence(s)
	osHalf := "reads OS packages (and Bitnami markers)"
	if missing := report.OSPackagesSentence(s); missing != "" {
		// D183: the scan went on without an OS inventory, and says so
		// first.
		fmt.Fprintln(w, "note: "+missing)
		osHalf = "read no OS package"
	}
	switch {
	case read == "":
		fmt.Fprintln(w, "note: an image scan "+osHalf+", not application "+
			"packages installed in the image -- npm, Python, Ruby, PHP, .NET, Java and Go binaries were not checked")
	default:
		fmt.Fprintf(w, "note: an image scan %s plus %s; %s were not checked\n", osHalf, read, notRead)
	}
	fmt.Fprintln(w, "  scan the application's lockfile, directory or binary, or an SBOM of the image, "+
		"for those (D70, D180)")
	if line := report.UnversionedGoLine(s); line != "" {
		// The paths and module names are the image's own text.
		fmt.Fprintln(w, "note: "+report.Text(line))
	}
	if line := report.UnpackagedRuntimesLine(s); line != "" {
		fmt.Fprintln(w, "note: "+report.Text(line))
	}
}

// npmRootRulesLink reports whether a link under an npm root, or in a moved
// root's physical directory, is one the npm root rules read: a symlink (a
// package or scope directory, a manifest, a hop of a chain) or a hardlinked
// package.json. Every other hardlink is the wide reader's at its own name,
// wherever it stands.
//
// By kind first and place second, and in one function for both callers: the
// test was a list of the kinds exempted from the root rules, patched once
// per ecosystem, and each kind added to the image scan reopened the gap.
func npmRootRulesLink(name string, l source.Link) bool {
	return !l.Hard || path.Base(name) == "package.json"
}
