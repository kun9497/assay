// Package gobinary turns a Go executable's embedded build info into the
// normalized package inventory. Unlike an SBOM, nobody hands us a manifest for
// a binary — the module list has to be read back out of the binary itself.
package gobinary

import (
	"bytes"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// isUnversioned reports whether version is not a real, comparable version:
// either empty, or "(devel)" - what an un-stamped main module reports. Split
// out as its own function so both halves can be tested directly against
// values debug/buildinfo has never been observed to produce from a fixture
// this package can build (an empty string in particular - every reachable
// build shape reports either "(devel)" or a real version, never ""), rather
// than leaving one arm of the check exercised only by luck.
func isUnversioned(version string) bool {
	return version == "" || version == "(devel)"
}

// Parse reads path as a Go executable and returns its module inventory: the
// main module plus every dependency the linker actually kept. Distro stays
// nil — a binary is not a distro (D7).
//
// A Mach-O universal binary is read slice by slice (QA 2026-12-03 I3): its
// inventory is every slice's, and a slice whose build info cannot be read
// while another's can is returned in unread for the caller to report.
func Parse(path string) (pkgmeta.Target, cyclonedx.Stats, []UnreadSlice, error) {
	if f, err := os.Open(path); err == nil {
		var size int64
		if info, serr := f.Stat(); serr == nil {
			size = info.Size()
		}
		t, s, unread, ok, uerr := parseUniversal(f, size, path, true)
		f.Close()
		if ok {
			if uerr != nil {
				return pkgmeta.Target{}, cyclonedx.Stats{}, nil, uerr
			}
			return t, s, unread, nil
		}
	}
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		// debug/buildinfo says "not a Go executable" of a Go program packed
		// with UPX, which is false, and not what an image scan says of the
		// same bytes. Only that answer is taken from the stream reader here:
		// what this path reads is still debug/buildinfo's to decide.
		if packedFile(path) {
			return pkgmeta.Target{}, cyclonedx.Stats{}, nil, fmt.Errorf("read Go build info from %s: %w", path, ErrPacked)
		}
		// No %s for path here: buildinfo.ReadFile's own message already
		// names it in every rejection shape this cataloger cares about (not
		// a Go binary, a directory, a missing file - verified directly
		// against each), so adding our own would only double it up ("read
		// build info from X: ...from X: ..."). TestParse_Rejects still
		// fails if a future standard library version ever stops mentioning
		// the path in its own error.
		return pkgmeta.Target{}, cyclonedx.Stats{}, nil, fmt.Errorf("read Go build info: %w", err)
	}
	t, s := inventory(bi, path, true)
	return t, s, nil, nil
}

// packedFile reports whether the file at path is an executable packed with
// UPX that shows no build info (ErrPacked).
func packedFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	_, _, err = ReadStream(f)
	return errors.Is(err, ErrPacked)
}

// ParseBytes is Parse for a binary already in memory -- an executable read
// out of a container image layer by the D160 probe, located at path inside
// the image. buildinfo.Read on a bytes.Reader reads the same sections
// ReadFile does; the whole file is in memory because the image path hands
// bytes, not a file, and D112 already bounded them.
//
// One rule differs from Parse: a main module with no version -- "(devel)",
// what every distro-built binary reports -- is not counted as a component
// the scan could not evaluate. A `file:` target IS the binary, so its
// unversioned main module is a thing the caller asked about and was not
// told (D36). A binary found inside an image is identified by the OS
// package that installed it, which the OS inventory already judged; the
// probe's contribution is the binary's dependencies and toolchain, and
// counting its unstamped main module would add one `targetIncomplete` per
// Go binary to every image that ships one (measured: container-suseconnect,
// gosu, captree -- all unstamped), tripping `--fail-on-incomplete=target`
// and the nightly D114 gate for a version nobody could supply.
//
// It reads a thin binary only: the probe admits ELF alone at its sniff, so a
// Mach-O universal binary never reaches here, and Parse's slice-by-slice read
// (QA 2026-12-03 I3) is not repeated for bytes nothing hands it.
//
// D183: that holds for a binary an OS package installed, and for no other.
// Since D180 the probe reads the application itself (/kube-state-metrics,
// /bin/vault), which no OS package owns and no OS inventory judged; its
// unversioned main module is the program the image exists to run, and
// leaving it uncounted reported "everything evaluated" over the one module
// nothing was compared for. ownMain says the binary is such a one, and its
// main module is then counted as Parse counts it.
//
// The error says which of two things happened. ErrNotGo: the file carries no
// Go build info, and is no package. Any other: it does, and what is there
// cannot be read, which the caller reports as a part of the image it did not
// see. debug/buildinfo returns both without telling them apart, and calls a
// binary whose build info it cannot locate "not a Go executable" too: what
// the search ReadStream makes finds in the same bytes is then the answer.
// ErrPacked is the third: UPX leaves nothing that would tell the two apart.
func ParseBytes(data []byte, path string, ownMain bool) (pkgmeta.Target, cyclonedx.Stats, error) {
	bi, err := readHeld(data)
	if err != nil {
		return pkgmeta.Target{}, cyclonedx.Stats{}, fmt.Errorf("read Go build info from %s: %w", path, err)
	}
	t, s := inventory(bi, path, ownMain)
	return t, s, nil
}

// readHeld reads the build info of a binary held whole: debug/buildinfo's
// answer, and heldBuildInfo's when that has none.
func readHeld(data []byte) (*buildinfo.BuildInfo, error) {
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err == nil {
		return bi, nil
	}
	vers, mod, err := heldBuildInfo(data)
	if err != nil {
		return nil, err
	}
	return infoOf(vers, mod)
}

// inventory is Parse's and ParseBytes's shared body: one rule for what a
// binary's module list becomes, however the bytes arrived.
// countUnversionedMain is the one place they differ (see ParseBytes).
func inventory(bi *buildinfo.BuildInfo, path string, countUnversionedMain bool) (pkgmeta.Target, cyclonedx.Stats) {
	t, skipped := inventoryOf(bi, path, countUnversionedMain)
	stats := cyclonedx.Stats{
		Components:       len(t.Packages) + len(skipped),
		Cataloged:        len(t.Packages),
		SkippedNoVersion: len(skipped),
	}
	return t, stats
}

// inventoryOf is inventory's body, returning the names it skipped rather
// than their count, so a universal binary's slices can be merged without
// counting one unstamped module twice.
func inventoryOf(bi *buildinfo.BuildInfo, path string, countUnversionedMain bool) (pkgmeta.Target, []string) {
	var (
		pkgs    []pkgmeta.Package
		skipped []string
	)
	// D181: the platform the binary was built for, kept on every package
	// read from it so an advisory limited to other platforms is not held
	// against it. Absent settings leave both empty, which is "unknown".
	var goos, goarch string
	for _, s := range bi.Settings {
		switch s.Key {
		case "GOOS":
			goos = s.Value
		case "GOARCH":
			goarch = s.Value
		}
	}
	add := func(name, version string) {
		if isUnversioned(version) {
			// Not a version any advisory range can be compared against, so
			// it is a counted skip rather than a package with a version
			// that looks real.
			skipped = append(skipped, name)
			return
		}
		pkgs = append(pkgs, pkgmeta.Package{
			Name:      name,
			Version:   version,
			Type:      "golang",
			Ecosystem: "Go",
			PURL:      "pkg:golang/" + name + "@" + version,
			Locations: []pkgmeta.Location{{Path: path}},
			GoOS:      goos,
			GoArch:    goarch,
		})
	}

	if countUnversionedMain || !isUnversioned(bi.Main.Version) {
		add(bi.Main.Path, bi.Main.Version)
	}
	for _, d := range bi.Deps {
		// A replaced module is a different module: reporting the path that
		// was replaced away would look up advisories against code that is
		// not in this binary (false positive) while missing the advisories
		// for what IS in this binary (false negative, silent).
		if d.Replace != nil {
			d = d.Replace
		}
		add(d.Path, d.Version)
	}
	var stdStats cyclonedx.Stats
	addStdlib(&pkgs, &stdStats, bi.GoVersion, path)
	if stdStats.SkippedNoVersion > 0 {
		skipped = append(skipped, stdlibName)
	} else {
		std := &pkgs[len(pkgs)-1]
		std.GoOS, std.GoArch = goos, goarch
	}
	return pkgmeta.Target{Packages: pkgs}, skipped
}

// stdlibName is the name the Go vulnerability database files standard-library
// advisories under. The live database holds 159 of them. Any other spelling —
// "go", "golang", "std" — looks up an empty bucket and reports clean, which is
// a silent false negative on data already in hand (D24).
const stdlibName = "stdlib"

// addStdlib records the toolchain that built the binary as a package.
//
// A binary built by a vulnerable toolchain is vulnerable, and build info
// carries the toolchain version, so declining to match it would leave 159
// advisories unusable.
//
// It is a function rather than inline in Parse so the cannot-normalize path is
// reachable from a test: no toolchain reports a development version on demand,
// and a branch that can only be exercised by luck is a branch with no test.
func addStdlib(pkgs *[]pkgmeta.Package, stats *cyclonedx.Stats, goVersion, path string) {
	stats.Components++
	v, ok := normalizeGoVersion(goVersion)
	if !ok {
		// A development toolchain names no released version. Counting the
		// skip keeps an unevaluated stdlib visible in the summary; dropping
		// it silently would remove it from the inventory without removing it
		// from what the scan claims to have evaluated.
		stats.SkippedNoVersion++
		return
	}
	stats.Cataloged++
	*pkgs = append(*pkgs, pkgmeta.Package{
		Name:      stdlibName,
		Version:   v,
		Type:      "golang",
		Ecosystem: "Go",
		PURL:      "pkg:golang/" + stdlibName + "@" + v,
		Locations: []pkgmeta.Location{{Path: path}},
	})
}
