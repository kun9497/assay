package scancmd

import (
	"bytes"
	"path"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/cataloger/apkdb"
	"github.com/kun9497/assay/internal/cataloger/dpkgdb"
	"github.com/kun9497/assay/internal/cataloger/pacmandb"
	"github.com/kun9497/assay/internal/cataloger/rpmdb"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/source"
)

// D162: which OS package owns a probed file. The D160 probes read an npm
// tree and the Go binaries in the bin directories without saying who put
// them there, and on the measured images most of what they find is the
// distro's own -- ubi8/nodejs-18's node_modules is the npm and
// nodejs-nodemon RPMs' bundled tree, archlinux's captree is libcap's binary
// -- so a reader could not tell the distro's bundled copy, whose advisory is
// the OS package's, from one the image author installed. Every OS package
// database records its files: rpm in three header tags, apk inline in
// `installed`, dpkg in one `.list` per package, pacman in the `files` beside
// each `desc`. The rpm and apk lists come with the database already read;
// the dpkg and pacman files ride the probes' own layer pass (one more root
// each, no extra pass).
//
// Two rules make a match an ownership claim rather than a path coincidence.
// Exact file: a package that owns a directory says nothing about the files
// under it, which is how an image author's globally installed module under
// the RPM-owned usr/lib/node_modules stays unowned. Layer order: a package
// manager writes a file and its database (or list) in the same layer, so a
// file in a LATER layer than the record that names it was put there by
// something else -- `npm install -g npm@latest` over the npm RPM's tree --
// and is unowned, whatever its path says.
//
// Ownership is additive information: a location without an owner is still
// located and still judged. So nothing here fails a scan or counts a skip --
// an unreadable list, a list for a package the inventory does not hold, a
// header whose file tags disagree, all own nothing.

// fileOwners resolves a probed location to the OS package whose file list
// names it. The rpm and apk sources are kept as the databases gave them and
// consulted per probed path; only the dpkg and pacman lists, which arrive
// one file at a time, are folded into a map.
type fileOwners struct {
	// layerIndex orders the image's diff ids, base first; a diff id not in
	// it (no image, or a test's synthetic layer) sorts as the base.
	layerIndex map[string]int

	rpm      *rpmdb.Result
	rpmLayer int

	apkFiles  map[string]string // path -> package name, as apk spells both
	apkByName map[string]pkgmeta.Package
	apkLayer  int

	lists map[string]listOwner // dpkg and pacman: path (no leading slash) -> owner

	// QA 2026-12-03 I5: dpkg's diversions. A path a diversion moves is not
	// owned by every package whose list names it: dpkg writes another
	// package's file to the diverted-to path, and at the original keeps only
	// the diverting package's -- or, for a local diversion, nobody's. So for
	// those paths every dpkg list that names them is kept (debLists), and
	// listAt decides. divertUnknown is a diversions file that did not read:
	// no dpkg list owns anything then, because which of them a diversion
	// moved cannot be told.
	debLists      map[string][]listOwner
	divertedFrom  map[string]dpkgdb.Diversion // From (no leading slash) -> record
	divertedTo    map[string]string           // To -> From
	divertUnknown bool

	// links maps each top-level directory this image makes a symlink to the
	// directory it resolves to (topLevelLinks): bin -> usr/bin, sbin ->
	// usr/bin, lib64 -> usr/lib. A path is spelled through these and nothing
	// else, so an image whose /lib and /usr/lib are two directories has two
	// files, and a package that owns one does not own the other (QA
	// 2026-11-10). Nil -- no link evidence, or a caller that did not run the
	// probe pass -- means exact paths only, the safe answer. Each link keeps
	// the layer that made it: a record written BEFORE the link existed (an
	// upper layer that deletes a real lib64 and relinks it to usr/lib) was
	// written through the old directory, so the link does not make its paths
	// twins (PR #267 review).
	links map[string]topLink

	// Built once, on the first list: the inventory by the names a list's
	// filename or location spells.
	debByName  map[string]pkgmeta.Package // "name" and "name:arch"
	alpmByDesc map[string]pkgmeta.Package // desc path -> package
}

type listOwner struct {
	owner pkgmeta.Owner
	layer int
	deb   bool // a dpkg list, which a diversion can move
}

// topLink is one top-level directory link: where it resolves and the layer
// index that made it.
type topLink struct {
	target string
	layer  int
}

// spelling is one way of writing a probed path. via is the layer of the
// link that makes it equivalent to the probed path, -1 for the path itself.
type spelling struct {
	path string
	via  int
}

func newFileOwners(img *source.Image) *fileOwners {
	o := &fileOwners{layerIndex: map[string]int{}, lists: map[string]listOwner{}}
	if img != nil {
		for i, l := range img.Layers {
			o.layerIndex[l.DiffID] = i
		}
	}
	return o
}

func (o *fileOwners) layerOf(diffID string) int { return o.layerIndex[diffID] }

// knowsFiles reports whether any file list was read at all. An image whose
// packages came from dpkg's status.d (distroless, D54) has none: nothing
// there says which package a file belongs to, so "no owner found" is not
// "no owner" (D191 review).
func (o *fileOwners) knowsFiles() bool {
	// An apk or rpm database is its own file list, whatever it holds: read
	// at all, it has said who owns what. dpkg and pacman say so only in
	// lists beside the database.
	return o != nil && (o.rpm != nil || o.apkByName != nil || len(o.lists) > 0 || len(o.debLists) > 0)
}

// fromRPM takes the file lists an rpmdb read collected, with the layer the
// database came from.
func (o *fileOwners) fromRPM(res rpmdb.Result, diffID string) {
	r := res
	o.rpm, o.rpmLayer = &r, o.layerOf(diffID)
}

// fromAPK reads the F:/R: lines of the installed database the packages came
// from. A file whose record names a package Parse did not return (a record
// with no version, say) owns nothing.
func (o *fileOwners) fromAPK(installed []byte, pkgs []pkgmeta.Package, diffID string) error {
	files, err := apkdb.ParseFiles(bytes.NewReader(installed))
	if err != nil {
		return err
	}
	o.apkFiles, o.apkLayer = files, o.layerOf(diffID)
	o.apkByName = make(map[string]pkgmeta.Package, len(pkgs))
	for _, p := range pkgs {
		o.apkByName[p.Name] = p
	}
	return nil
}

// fromDiversions reads the final image's dpkg diversions (I5). Called before
// the probe pass reads the lists, so every list is seen against them.
func (o *fileOwners) fromDiversions(data []byte) {
	ds, err := dpkgdb.ParseDiversions(bytes.NewReader(data))
	if err != nil {
		o.divertUnknown = true
		return
	}
	o.divertedFrom, o.divertedTo = map[string]dpkgdb.Diversion{}, map[string]string{}
	for _, d := range ds {
		from, to := strings.TrimPrefix(d.From, "/"), strings.TrimPrefix(d.To, "/")
		o.divertedFrom[from] = d
		o.divertedTo[to] = from
	}
}

// listAt is the list owner of one spelling of a path, diversions applied.
// A path no diversion touches is answered as before; at a diversion's
// original path only the diverting package owns its file (a local
// diversion: none does); at the diverted-to path the file is the one
// another package's list names at the original.
func (o *fileOwners) listAt(s string) (listOwner, bool) {
	lo, ok := o.lists[s]
	if ok && lo.deb && o.divertUnknown {
		return listOwner{}, false
	}
	if d, diverted := o.divertedFrom[s]; diverted {
		for _, l := range o.debLists[s] {
			if d.By != "" && l.owner.Name == d.By {
				return l, true
			}
		}
		if ok && !lo.deb {
			return lo, true
		}
		return listOwner{}, false
	}
	if from, isTo := o.divertedTo[s]; isTo {
		// The one non-diverting package whose list names the original. Two
		// such lists are two packages' files sent to one path -- which of
		// them is there cannot be told, so neither is claimed, and the path
		// is answered as any other: by a list that names it as it is, which
		// none ordinarily does. (Dropping the len > 1 return is therefore
		// equivalent on every image without such a list, verified by
		// mutation 2026-12-03; it is kept so the rule is stated.)
		by := o.divertedFrom[from].By
		var found []listOwner
		for _, l := range o.debLists[from] {
			if l.owner.Name != by {
				found = append(found, l)
			}
		}
		if len(found) == 1 {
			return found[0], true
		}
		if len(found) > 1 {
			return listOwner{}, false
		}
	}
	return lo, ok
}

// isOwnershipList says whether a probed path is a dpkg `.list` or a pacman
// `files`, the two ownership records that live as files under a fixed root
// rather than inside the package database.
func isOwnershipList(name string) bool {
	switch {
	case strings.HasPrefix(name, dpkgdb.InfoDir+"/"):
		return strings.HasSuffix(name, ".list")
	case strings.HasPrefix(name, pacmanLocalDir+"/"):
		return path.Base(name) == "files"
	}
	return false
}

// index builds the name lookups the lists resolve against, once.
func (o *fileOwners) index(osPkgs []pkgmeta.Package) {
	if o.debByName != nil {
		return
	}
	o.debByName, o.alpmByDesc = map[string]pkgmeta.Package{}, map[string]pkgmeta.Package{}
	for _, p := range osPkgs {
		switch p.Type {
		case "deb":
			if _, dup := o.debByName[p.Name]; !dup {
				o.debByName[p.Name] = p
			}
			if p.Arch != "" {
				o.debByName[p.Name+":"+p.Arch] = p
			}
		case "alpm":
			if len(p.Locations) > 0 {
				o.alpmByDesc[p.Locations[0].Path] = p
			}
		}
	}
}

// addList reads one ownership list the probe pass collected and records its
// files against the OS package it belongs to: a dpkg list by the name (and
// arch) its filename spells, a pacman files by the desc beside it. A list
// for a package the inventory does not hold (removed but not purged, a desc
// this build skipped), or one that does not read (a line past the scanner's
// bound), owns nothing -- additive information never fails the scan.
func (o *fileOwners) addList(name string, f source.FileFromLayer, osPkgs []pkgmeta.Package) {
	o.index(osPkgs)
	var (
		owner pkgmeta.Package
		ok    bool
		files []string
		err   error
	)
	switch {
	case strings.HasPrefix(name, dpkgdb.InfoDir+"/"):
		pkgName, arch := dpkgdb.ListOwner(path.Base(name))
		key := pkgName
		if arch != "" {
			key += ":" + arch
		}
		if owner, ok = o.debByName[key]; !ok {
			return
		}
		files, err = dpkgdb.ParseFileList(bytes.NewReader(f.Data))
	case strings.HasPrefix(name, pacmanLocalDir+"/"):
		if owner, ok = o.alpmByDesc[path.Dir(name)+"/desc"]; !ok {
			return
		}
		files, err = pacmandb.ParseFiles(bytes.NewReader(f.Data))
	default:
		return
	}
	// Both readers return nil files with an error, so falling through would
	// record nothing either; the return states the intent (an equivalent
	// mutation, verified 2026-11-09).
	if err != nil {
		return
	}
	lo := listOwner{owner: pkgmeta.Owner{Name: owner.Name, Version: owner.Version}, layer: o.layerOf(f.DiffID), deb: owner.Type == "deb"}
	for _, p := range files {
		p = strings.TrimPrefix(p, "/")
		o.lists[p] = lo
		if lo.deb {
			if _, diverted := o.divertedFrom[p]; diverted {
				if o.debLists == nil {
					o.debLists = map[string][]listOwner{}
				}
				o.debLists[p] = append(o.debLists[p], lo)
			}
		}
	}
}

// mergedUsrDirs are the directories a merged-/usr Debian or Ubuntu makes
// symlinks into usr/: a deb's list may say /bin/foo for the regular file
// the probe found at usr/bin/foo (rpm records the canonical usr/ path).
var mergedUsrDirs = []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"}

// topLevelLinks reads, from the final link entries a probe pass found, the
// directory each of mergedUsrDirs resolves to when the image makes it a
// symlink: the target resolved from the root the way the kernel does it
// ("usr/bin", "/usr/bin", "./usr/bin", "../usr/bin" and "//usr/bin" all
// mean usr/bin at /), kept only when it lands under usr/. A hardlink names
// a file, not a directory, and is not a layout link.
func topLevelLinks(links map[string]source.Link, layerOf func(string) int) map[string]topLink {
	out := map[string]topLink{}
	for _, d := range mergedUsrDirs {
		l, ok := links[d]
		if !ok || l.Hard || l.Target == "" {
			continue
		}
		// Resolved through the other top-level links, a component at a
		// time, as the kernel walks it: lib64 -> lib -> usr/lib reaches
		// usr/lib, and /sbin/../usr/lib through sbin -> usr/bin is
		// usr/usr/lib, not usr/lib (QA 2026-11-11: the fold-first spelling
		// named an APK the owner of the independent usr/lib file, and the
		// two-step chain lent nothing). The link's layer is the latest of
		// every link on the way.
		target, followed, cyclic := resolveChain("", l.Target, links)
		if cyclic || !strings.HasPrefix(target, "usr/") || target == d {
			continue
		}
		layer := layerOf(l.DiffID)
		for _, f := range followed {
			if i := layerOf(links[f].DiffID); i > layer {
				layer = i
			}
		}
		out[d] = topLink{target: target, layer: layer}
	}
	return out
}

// spellings is the path as given plus the spellings this image's top-level
// links make equivalent, without a leading slash: bin/x is usr/bin/x when bin
// links there, and usr/bin/x is bin/x and sbin/x when both link to it.
func spellings(p string, links map[string]topLink) []spelling {
	p = strings.TrimPrefix(p, "/")
	out := []spelling{{p, -1}}
	seen := map[string]bool{p: true}
	add := func(s string, via int) {
		if !seen[s] {
			seen[s] = true
			out = append(out, spelling{s, via})
		}
	}
	// Sorted, so the order lookup tries spellings in does not depend on map
	// iteration.
	dirs := make([]string, 0, len(links))
	for d := range links {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		target := links[d].target
		switch {
		case strings.HasPrefix(p, d+"/"):
			add(target+strings.TrimPrefix(p, d), links[d].layer)
		case strings.HasPrefix(p, target+"/"):
			add(d+strings.TrimPrefix(p, target), links[d].layer)
		}
	}
	return out
}

// lookup resolves one location: the owner whose record names the path (or
// its merged-/usr twin) and whose record is in the file's layer or a later
// one. A file in a layer after the record was put there by something other
// than the package manager that wrote the record. A twin spelling counts
// only for a record no older than the link that makes it a twin: a record
// from before the link was written through the directory the link replaced.
func (o *fileOwners) lookup(p string, diffID string) (pkgmeta.Owner, bool) {
	fileLayer := o.layerOf(diffID)
	for _, sp := range spellings(p, o.links) {
		s := sp.path
		if o.rpm != nil && o.rpmLayer >= fileLayer && o.rpmLayer >= sp.via {
			if i, ok := o.rpm.Files["/"+s]; ok {
				pkg := o.rpm.Packages[i]
				return pkgmeta.Owner{Name: pkg.Name, Version: pkg.Version}, true
			}
		}
		if o.apkFiles != nil && o.apkLayer >= fileLayer && o.apkLayer >= sp.via {
			if name, ok := o.apkFiles[s]; ok {
				if pkg, ok := o.apkByName[name]; ok {
					return pkgmeta.Owner{Name: pkg.Name, Version: pkg.Version}, true
				}
			}
		}
		if lo, ok := o.listAt(s); ok && lo.layer >= fileLayer && lo.layer >= sp.via {
			return lo.owner, true
		}
	}
	return pkgmeta.Owner{}, false
}

// stamp sets OwnedBy on every location of pkgs an OS package owns.
func (o *fileOwners) stamp(pkgs []pkgmeta.Package) {
	for i := range pkgs {
		for j := range pkgs[i].Locations {
			l := &pkgs[i].Locations[j]
			if owner, ok := o.lookup(l.Path, l.LayerDigest); ok {
				l.OwnedBy = &owner
			}
		}
	}
}
