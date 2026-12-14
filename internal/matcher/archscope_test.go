package matcher

import (
	"slices"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// QA 2026-12-03 L4 at the matcher: an entry scoped to x86_64 judges a
// package on an x86_64 system -- its own architecture, or, for a noarch or
// multilib one, the system's the inventory names -- and nothing else.
func TestMatch_AnArchScopedEntryJudgesItsArchitectureOnly(t *testing.T) {
	adv := advisory.Advisory{ID: "ELSA-2026-13284", Kind: advisory.KindVulnerability, Database: "ELSA",
		Affected: []advisory.Affected{{Ecosystem: "Oracle Linux:8", Name: "LibRaw", Arches: []string{"x86_64"},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:0.19.5-6.el8_10"}}}}}}}
	st := fakeStore{byKey: map[string][]advisory.Advisory{"Oracle Linux:8\x00LibRaw": {adv}}}
	libraw := func(arch, purl string) pkgmeta.Package {
		return pkgmeta.Package{Name: "LibRaw", Version: "0.19.5-3.el8", Type: "rpm", Ecosystem: "Oracle Linux:8", Arch: arch, PURL: purl}
	}
	other := func(arch string) pkgmeta.Package {
		return pkgmeta.Package{Name: "bash", Version: "1", Type: "rpm", Ecosystem: "Oracle Linux:8", Arch: arch}
	}
	for name, tc := range map[string]struct {
		pkgs []pkgmeta.Package
		want int
	}{
		"x86_64 package":                    {[]pkgmeta.Package{libraw("x86_64", "")}, 1},
		"aarch64 package":                   {[]pkgmeta.Package{libraw("aarch64", "")}, 0},
		"aarch64 from the purl":             {[]pkgmeta.Package{libraw("", "pkg:rpm/ol/LibRaw@0.19.5-3.el8?arch=aarch64&distro=ol-8")}, 0},
		"X86_64 spelled upper case":         {[]pkgmeta.Package{libraw("X86_64", "")}, 1},
		"noarch on an aarch64 system":       {[]pkgmeta.Package{libraw("noarch", ""), other("aarch64")}, 0},
		"noarch on an x86_64 system":        {[]pkgmeta.Package{libraw("noarch", ""), other("x86_64")}, 1},
		"i686 multilib on an x86_64 system": {[]pkgmeta.Package{libraw("i686", ""), other("x86_64")}, 1},
		"i686 with no system named":         {[]pkgmeta.Package{libraw("i686", "")}, 1},
		"noarch, system unknown":            {[]pkgmeta.Package{libraw("noarch", "")}, 1},
		// The aarch64 one last: a fold that kept the last word it saw would
		// call this an aarch64 system and drop the entry.
		"noarch, two systems named": {[]pkgmeta.Package{libraw("noarch", ""), other("x86_64"), other("aarch64")}, 1},
	} {
		res, err := New(st).Match(pkgmeta.Target{Packages: tc.pkgs})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != tc.want {
			t.Errorf("%s: %d findings, want %d", name, len(res.Findings), tc.want)
		}
	}
}

// Entries of different architecture scopes are not coalesced into one.
func TestCoalesceAffected_KeepsArchitecturesApart(t *testing.T) {
	in := []advisory.Affected{
		{Ecosystem: "Oracle Linux:8", Name: "p", Arches: []string{"x86_64"}},
		{Ecosystem: "Oracle Linux:8", Name: "p", Arches: []string{"aarch64"}},
		{Ecosystem: "Oracle Linux:8", Name: "p", Arches: []string{"x86_64"}},
	}
	if got := coalesceAffected(in); len(got) != 2 {
		t.Errorf("coalesced to %d entries, want 2", len(got))
	}
}

// D195, the caller first. A package that does not state its own
// architecture is judged by the system its own ecosystem key names, and by
// nothing else in the inventory: not a package of another distribution, not
// an application package, and not a word that names no CPU. Before, one
// `arch=all` Debian component in an SBOM named the system "all" and a Wolfi
// package beside it lost every record scoped to a real architecture, with
// no skip reported and exit 0.
func TestMatch_D195_AnotherSystemsArchitectureDecidesNothing(t *testing.T) {
	rec := func(id, arch string) advisory.Advisory {
		return advisory.Advisory{ID: id, Kind: advisory.KindVulnerability, Database: "CGA",
			Affected: []advisory.Affected{{Ecosystem: "Wolfi", Name: "zlib", Arches: []string{arch},
				Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.3-r0"}}}}}}}
	}
	st := fakeStore{covers: []string{"Wolfi", "Debian:12", "npm", "Go"}, byKey: map[string][]advisory.Advisory{
		"Wolfi\x00zlib": {rec("CGA-zlib-x86", "x86_64"), rec("CGA-zlib-arm", "aarch64")}}}
	zlib := func(arch string) pkgmeta.Package {
		return pkgmeta.Package{Name: "zlib", Version: "1.2.13-r0", Type: "apk", Ecosystem: "Wolfi", Arch: arch}
	}
	wolfi := func(name, arch string) pkgmeta.Package {
		return pkgmeta.Package{Name: name, Version: "1-r0", Type: "apk", Ecosystem: "Wolfi", Arch: arch}
	}
	deb := func(arch string) pkgmeta.Package {
		return pkgmeta.Package{Name: "tzdata", Version: "2025b-1", Type: "deb", Ecosystem: "Debian:12",
			PURL: "pkg:deb/debian/tzdata@2025b-1?arch=" + arch + "&distro=debian-12"}
	}
	npm := pkgmeta.Package{Name: "left-pad", Version: "1.3.0", Type: "npm", Ecosystem: "npm", PURL: "pkg:npm/left-pad@1.3.0?arch=any"}
	both := []string{"CGA-zlib-arm", "CGA-zlib-x86"}
	for name, tc := range map[string]struct {
		pkgs []pkgmeta.Package
		want []string
	}{
		"alone, architecture unstated":           {[]pkgmeta.Package{zlib("")}, both},
		"beside a Debian arch=all package":       {[]pkgmeta.Package{zlib(""), deb("all")}, both},
		"beside an npm arch=any package":         {[]pkgmeta.Package{zlib(""), npm}, both},
		"beside both":                            {[]pkgmeta.Package{deb("all"), npm, zlib("")}, both},
		"beside a Debian arm64 package":          {[]pkgmeta.Package{zlib(""), deb("arm64")}, both},
		"beside a Go binary built for arm64":     {[]pkgmeta.Package{zlib(""), {Name: "m", Version: "v1.0.0", Type: "go-module", Ecosystem: "Go", Arch: "arm64"}}, both},
		"a word that names no CPU, same key":     {[]pkgmeta.Package{zlib(""), wolfi("busybox", "any")}, both},
		"its own word that names no CPU":         {[]pkgmeta.Package{zlib("all")}, both},
		"an invented word, same key":             {[]pkgmeta.Package{zlib(""), wolfi("busybox", "universal")}, both},
		"noarch beside its own system's aarch64": {[]pkgmeta.Package{zlib("noarch"), wolfi("busybox", "aarch64")}, []string{"CGA-zlib-arm"}},
		"unstated beside its own system's amd64": {[]pkgmeta.Package{zlib(""), wolfi("busybox", "amd64")}, []string{"CGA-zlib-x86"}},
		"its own system's, with a Debian arm64":  {[]pkgmeta.Package{zlib(""), wolfi("busybox", "x86_64"), deb("arm64")}, []string{"CGA-zlib-x86"}},
		"its own word against its system's":      {[]pkgmeta.Package{zlib("aarch64"), wolfi("busybox", "x86_64")}, []string{"CGA-zlib-arm"}},
		"two systems under one key":              {[]pkgmeta.Package{zlib(""), wolfi("a", "x86_64"), wolfi("b", "aarch64"), wolfi("c", "x86_64")}, both},
		"a CPU no record names":                  {[]pkgmeta.Package{zlib("s390x")}, nil},
		// The key, not the package format and not the distribution's
		// family: another apk distribution is another system, and so is
		// another release of the same one.
		"beside an Alpine apk built for aarch64": {[]pkgmeta.Package{zlib(""), {Name: "busybox", Version: "1-r0", Type: "apk", Ecosystem: "Alpine:v3.19", Arch: "aarch64"}}, both},
		"beside a keyless package with a CPU":    {[]pkgmeta.Package{zlib(""), {Name: "x", Version: "1", Type: "apk", Arch: "aarch64"}}, both},
		// A package the scan does not judge names no system.
		"beside an unevaluable package of its key": {[]pkgmeta.Package{zlib(""), {Name: "busybox", Version: "1-r0", Type: "apk", Ecosystem: "Wolfi", Arch: "aarch64", Unevaluable: "its purl repeats arch"}}, both},
		"beside one whose OS evidence conflicts":   {[]pkgmeta.Package{zlib(""), {Name: "busybox", Version: "1-r0", Type: "apk", Ecosystem: "Wolfi", Arch: "aarch64", OSConflict: "two releases"}}, both},
		"a purl that states two architectures":     {[]pkgmeta.Package{{Name: "zlib", Version: "1.2.13-r0", Type: "apk", Ecosystem: "Wolfi", PURL: "pkg:apk/wolfi/zlib@1.2.13-r0?arch=aarch64&arch=x86_64"}}, both},
	} {
		res, err := New(st).Match(pkgmeta.Target{Packages: tc.pkgs})
		if err != nil {
			t.Fatal(err)
		}
		got := findingIDs(res.Findings)
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: judged by %v, want %v", name, got, tc.want)
		}
		for _, s := range res.Skipped {
			if s.Package.Name == "zlib" {
				t.Errorf("%s: zlib skipped (%s); it is evaluated", name, s.Reason)
			}
		}
	}
}

// One release of a distribution is one system: an Oracle Linux 8 package
// built for aarch64 does not make an Oracle Linux 9 noarch package's system
// aarch64. Keyed by the family before the colon, it did.
func TestMatch_D195_AnotherReleaseIsAnotherSystem(t *testing.T) {
	adv := advisory.Advisory{ID: "ELSA-2026-0001", Kind: advisory.KindVulnerability, Database: "ELSA",
		Affected: []advisory.Affected{{Ecosystem: "Oracle Linux:9", Name: "kernel-doc", Arches: []string{"x86_64"},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:5.14.0-2.el9"}}}}}}}
	st := fakeStore{covers: []string{"Oracle Linux:8", "Oracle Linux:9"}, byKey: map[string][]advisory.Advisory{"Oracle Linux:9\x00kernel-doc": {adv}}}
	res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{
		{Name: "kernel-doc", Version: "5.14.0-1.el9", Type: "rpm", Ecosystem: "Oracle Linux:9", Arch: "noarch"},
		{Name: "bash", Version: "4.4-1.el8", Type: "rpm", Ecosystem: "Oracle Linux:8", Arch: "aarch64"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Errorf("%d findings, want the Oracle Linux 9 record: the aarch64 package is Oracle Linux 8's", len(res.Findings))
	}
}

// The words that name a CPU, and the ones that only look like they might.
func TestDecisiveArch(t *testing.T) {
	for _, a := range []string{"x86_64", "aarch64", "ppc64le", "s390x", "riscv64", "armv7", "armhf", "loongarch64"} {
		if !decisiveArch(canonArch(a)) {
			t.Errorf("%q names a CPU and is not decisive", a)
		}
	}
	for a, want := range map[string]string{"amd64": "x86_64", "arm64": "aarch64", "ppc64el": "ppc64le", "loong64": "loongarch64"} {
		if got := canonArch(a); got != want || !decisiveArch(got) {
			t.Errorf("canonArch(%q) = %q, decisive %v; want %q, decisive", a, got, decisiveArch(got), want)
		}
	}
	for _, a := range []string{"", "all", "any", "noarch", "src", "nosrc", "source", "(none)", "universal", "x86", "i386", "i686", "athlon", "unknown", "x86_64 "} {
		if decisiveArch(a) {
			t.Errorf("%q is read as the name of a CPU", a)
		}
	}
}

// D197 with a record kept apart by architecture, on a package that states
// none: both entries apply, one sets the row, and the version advised is one
// neither holds, whichever entry the record lists first. The entry after
// the one that matched had not been asked: the row named the aarch64 fix,
// and at that version the x86_64 entry still reported (branch review).
func TestMatch_D197_EntriesKeptApartAreBothAsked(t *testing.T) {
	entry := func(arch, fixed string) advisory.Affected {
		return advisory.Affected{Ecosystem: "Oracle Linux:7", Name: "binutils", Arches: []string{arch},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}}
	}
	for _, entries := range [][]advisory.Affected{
		{entry("aarch64", "0:2.27-44.base.0.2.el7"), entry("x86_64", "0:2.27-44.base.0.3.el7")},
		{entry("x86_64", "0:2.27-44.base.0.3.el7"), entry("aarch64", "0:2.27-44.base.0.2.el7")},
	} {
		st := fakeStore{covers: []string{"Oracle Linux:7"}, byKey: map[string][]advisory.Advisory{"Oracle Linux:7\x00binutils": {
			{ID: "ELSA-2021-4033", Kind: advisory.KindVulnerability, Database: "ELSA", Affected: entries}}}}
		scan := func(v string) []Finding {
			res, err := New(st).Match(pkgmeta.Target{Packages: []pkgmeta.Package{{Name: "binutils", Version: v, Type: "rpm", Ecosystem: "Oracle Linux:7"}}})
			if err != nil {
				t.Fatal(err)
			}
			return res.Findings
		}
		fs := scan("2.27-44.base.el7")
		if len(fs) != 1 {
			t.Fatalf("%d findings, want one", len(fs))
		}
		if got := fs[0].FixToUpgradeTo(); got != "0:2.27-44.base.0.3.el7" || fs[0].FixUnverified {
			t.Errorf("first entry %s: upgrade to %q, unverified %v; want the fix both entries are cleared at", entries[0].Arches[0], got, fs[0].FixUnverified)
		}
		if again := scan("2.27-44.base.0.3.el7"); len(again) != 0 {
			t.Errorf("scanned again at the advised version the record still reports")
		}
	}
}

// D195 revised: the system is the ecosystem key and the system the document
// lists the package under. A package listed under more than one system
// (pkgmeta.SystemUnknown) is on none for certain: it names no system's CPU
// and takes none.
func TestMatch_D195_SystemsShareNothingAcrossTheirBoundary(t *testing.T) {
	adv := advisory.Advisory{ID: "ELSA-2026-0002", Kind: advisory.KindVulnerability, Database: "ELSA",
		Affected: []advisory.Affected{{Ecosystem: "Oracle Linux:9", Name: "kernel-doc", Arches: []string{"x86_64"},
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:9-1.el9"}}}}}}}
	st := fakeStore{covers: []string{"Oracle Linux:9"}, byKey: map[string][]advisory.Advisory{"Oracle Linux:9\x00kernel-doc": {adv}}}
	p := func(name, arch, system string) pkgmeta.Package {
		return pkgmeta.Package{Name: name, Version: "5.14.0-1.el9", Type: "rpm", Ecosystem: "Oracle Linux:9", Arch: arch, System: system}
	}
	for name, tc := range map[string]struct {
		pkgs []pkgmeta.Package
		want int
	}{
		"its own system is aarch64":                 {[]pkgmeta.Package{p("kernel-doc", "noarch", "/0"), p("bash", "aarch64", "/0")}, 0},
		"another system is aarch64":                 {[]pkgmeta.Package{p("kernel-doc", "noarch", "/0"), p("bash", "aarch64", "/1")}, 1},
		"the one system of a flat document":         {[]pkgmeta.Package{p("kernel-doc", "noarch", ""), p("bash", "aarch64", "")}, 0},
		"a nested system beside the document's own": {[]pkgmeta.Package{p("kernel-doc", "noarch", "/0"), p("bash", "aarch64", "")}, 1},
		// Listed under two systems: it takes no system's CPU, though one
		// package of that unknown "system" states aarch64.
		"listed under more than one system":           {[]pkgmeta.Package{p("kernel-doc", "noarch", pkgmeta.SystemUnknown), p("bash", "aarch64", pkgmeta.SystemUnknown)}, 1},
		"a package of unknown system names no system": {[]pkgmeta.Package{p("kernel-doc", "noarch", ""), p("bash", "aarch64", pkgmeta.SystemUnknown)}, 1},
	} {
		res, err := New(st).Match(pkgmeta.Target{Packages: tc.pkgs})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != tc.want {
			t.Errorf("%s: %d findings, want %d", name, len(res.Findings), tc.want)
		}
	}
}
