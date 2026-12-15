// Package nugetdeps reads the NuGet packages a published .NET application
// runs with (D187) from its `<app>.deps.json`, the dependency manifest the
// SDK writes beside the application's assemblies and the host reads at
// start-up.
package nugetdeps

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
	"github.com/kun9497/assay/internal/version"
)

// IsDepsJSON reports whether name (an image path) is a dependency manifest
// by its name: `<something>.deps.json`.
func IsDepsJSON(name string) bool {
	base := path.Base(name)
	return strings.HasSuffix(base, ".deps.json") && base != ".deps.json"
}

// doc is the part of a deps.json this reads. Every key of targets[t] and of
// libraries is "<id>/<version>".
type doc struct {
	RuntimeTarget struct {
		Name string `json:"name"`
	} `json:"runtimeTarget"`
	Targets map[string]map[string]assets `json:"targets"`
	// Libraries is a pointer so a document without the member is told from
	// one whose object is empty.
	Libraries *map[string]struct {
		Type string `json:"type"`
	} `json:"libraries"`
}

// assets are the three kinds of file a library contributes to the running
// application. Their values are not read, only whether there are any.
type assets struct {
	Runtime        map[string]json.RawMessage `json:"runtime"`
	RuntimeTargets map[string]json.RawMessage `json:"runtimeTargets"`
	Native         map[string]json.RawMessage `json:"native"`
}

// notPackageTypes are the library types a deps.json can carry that are not
// a NuGet package and name nothing an advisory is written against. The SDK
// writes "project", "reference" and "referenceassembly" itself
// (dotnet/sdk, Microsoft.NET.Build.Tasks/DependencyContextBuilder.cs, read
// 2026-12-14), and copies "package" or "project" from the assets file;
// "msbuildproject" is the project.json-era CLI's spelling of a csproj
// reference. "package" and "runtimepack" are read. Any other value, or none,
// is not a type the format defines, and is counted where it is deployed.
var notPackageTypes = map[string]bool{
	"project":           true,
	"reference":         true,
	"referenceassembly": true,
	"msbuildproject":    true,
}

// runtimePackPrefix is what the SDK puts before the id of a runtime pack: a
// self-contained application carries the .NET runtime itself, as the
// package `Microsoft.NETCore.App.Runtime.<rid>`, and names it
// `runtimepack.Microsoft.NETCore.App.Runtime.<rid>` in its manifest.
const runtimePackPrefix = "runtimepack."

// Catalog returns the NuGet packages the deps.json at p (an image path)
// says the application runs with, in id order. It returns an error only for
// a document that is not the JSON this reads.
//
// Three rules, measured on kavita's 289 libraries (2026-12-10):
//
//   - A library of type package is kept when the runtime target gives it a
//     runtime, runtimeTargets or native asset, and when the target does not
//     list it at all (so a manifest this cannot place is read in full, never
//     emptied). One the target lists with no such asset is a compile-time
//     reference -- 202 of kavita's 285 -- whose files are not in the image;
//     reading those reported 12 advisories for assemblies that were never
//     deployed.
//   - A runtimepack is kept under the package's own id, the prefix removed:
//     it is the runtime the image runs, at the version stated, and the
//     advisories for a .NET runtime are published against that id.
//   - A project is the application or a project it references, not a
//     released package, and is no component: its name is whatever the
//     author called it, and a version of 1.0.0 is the SDK's default.
//
// A key that is not "<id>/<version>" with both halves is counted in
// SkippedNoVersion (D36), and so is a library the runtime target deploys --
// or any library, where no runtime target places it -- whose type is
// missing, empty or not one notPackageTypes, "package" or "runtimepack".
func Catalog(data []byte, p string) ([]pkgmeta.Package, cyclonedx.Stats, error) {
	var d doc
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}), &d); err != nil {
		return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: %w", p, err)
	}
	// `libraries` is where a deps.json names what the application is made
	// of. A document that parses and has none -- `null`, `{}`, targets with
	// no libraries -- is not a manifest of an application with no package:
	// the SDK writes the object for every application, with the project in
	// it at least. Read as empty it was a clean scan of an unknown
	// inventory, exit 0 (Codex review 2026-12-14, R3).
	if d.Libraries == nil {
		return nil, cyclonedx.Stats{}, fmt.Errorf("parse %s: the document has no libraries object", p)
	}
	libraries := *d.Libraries
	// A runtime target the document does not hold is a nil map: nothing is
	// listed in it, so every library is kept.
	target, placed := d.Targets[d.RuntimeTarget.Name]

	keys := make([]string, 0, len(libraries))
	for k := range libraries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var (
		pkgs  []pkgmeta.Package
		stats cyclonedx.Stats
		// seen is nugetlock's rule for one id resolved twice: ids are
		// case-insensitive and 12.0.1 is 12.0.1.0, by the comparer that owns
		// the ordering (D9).
		seen = map[string][]string{}
	)
	for _, k := range keys {
		if a, listed := target[k]; listed && len(a.Runtime) == 0 && len(a.RuntimeTargets) == 0 && len(a.Native) == 0 {
			// Compile-only, whatever its type says: nothing of it is in
			// the image.
			continue
		}
		typ := strings.ToLower(libraries[k].Type)
		if notPackageTypes[typ] {
			continue
		}
		if typ != "package" && typ != "runtimepack" {
			// Deployed (or not placed by a runtime target, the rule above)
			// and of no type the format defines: `null`, `{}`, a missing
			// or an unknown type. Whether it is a package is the one thing
			// the entry exists to say, and it does not say it; passed over,
			// a library the application runs with was gone without a count
			// (Codex review of db37d0c3, N-META-4).
			stats.Components++
			stats.SkippedNoVersion++
			continue
		}
		i := strings.LastIndex(k, "/")
		if i <= 0 || i == len(k)-1 {
			stats.Components++
			stats.SkippedNoVersion++
			continue
		}
		id, ver := k[:i], k[i+1:]
		if typ == "runtimepack" {
			id = strings.TrimPrefix(id, runtimePackPrefix)
		}
		if strings.TrimSpace(id) == "" || strings.TrimSpace(ver) == "" || strings.ContainsFunc(id, unicode.IsSpace) {
			// No NuGet id holds whitespace, and blanks alone are no
			// version (review after db37d0c3).
			stats.Components++
			stats.SkippedNoVersion++
			continue
		}
		lower := strings.ToLower(id)
		if sameRelease(seen[lower], ver) {
			continue
		}
		seen[lower] = append(seen[lower], ver)
		stats.Components++
		stats.Cataloged++
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      id,
			Version:   ver,
			Type:      "nuget",
			Ecosystem: "NuGet",
			PURL:      "pkg:nuget/" + id + "@" + ver,
			Locations: []pkgmeta.Location{{Path: p}},
		})
	}
	// A key the runtime target gives a file to and `libraries` does not
	// list: the two sections of the document disagree about what is
	// deployed, and its type, the one thing that says whether it is a
	// package, is not stated. Counted (D36), where it was passed over.
	//
	// When the runtime target cannot be placed -- runtimeTarget missing, or
	// naming a target the document does not hold -- which target runs is
	// not known, and none is guessed: a key ANY target deploys a file of
	// is held against `libraries`, each key counted once. Holding the
	// placed target alone, an unplaced one held nothing, and a document
	// whose only library was deployed and unlisted was a clean scan, exit 0
	// (review after db37d0c3).
	held := map[string]map[string]assets{d.RuntimeTarget.Name: target}
	if !placed {
		held = d.Targets
	}
	unlisted := map[string]bool{}
	for _, t := range held {
		for k, a := range t {
			if _, ok := libraries[k]; !ok && deployed(a) {
				unlisted[k] = true
			}
		}
	}
	stats.Components += len(unlisted)
	stats.SkippedNoVersion += len(unlisted)
	return pkgs, stats, nil
}

// deployed reports whether a target gives a library a file the running
// application loads.
func deployed(a assets) bool {
	return len(a.Runtime) > 0 || len(a.RuntimeTargets) > 0 || len(a.Native) > 0
}

func sameRelease(seen []string, v string) bool {
	for _, s := range seen {
		if s == v {
			return true
		}
		if c, err := (version.NuGet{}).Compare(s, v); err == nil && c == 0 {
			return true
		}
	}
	return false
}
