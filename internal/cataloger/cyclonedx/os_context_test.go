package cyclonedx

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// D166: the Target's own distro -- what the report's EOL line and coverage
// read -- is the top-level context's, else the one distro every OS component
// in the document agrees on, else none.
func TestParse_D166_TargetDistro(t *testing.T) {
	const (
		start   = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,`
		alpine  = `{"type":"operating-system","name":"alpine","version":"3.19.9"}`
		debian  = `{"type":"operating-system","name":"debian","version":"11"}`
		busybox = `{"type":"library","name":"busybox","version":"1.36.1-r20","purl":"pkg:apk/alpine/busybox@1.36.1-r20?arch=x86_64"}`
	)
	for _, tc := range []struct{ name, body, want string }{
		{"top-level OS", start + `"components":[` + alpine + `,` + busybox + `]}`, "alpine 3.19.9"},
		{"only a nested OS", start + `"components":[],"metadata":{"component":{"type":"container","name":"d","components":[` + alpine + `,` + busybox + `]}}}`, "alpine 3.19.9"},
		{"top-level wins over a nested one", start + `"components":[` + debian + `],"metadata":{"component":{"type":"container","name":"d","components":[` + alpine + `]}}}`, "debian 11"},
		// An OS in an unrelated branch keys that branch only; the subject's
		// own OS names the target.
		{"OS only in a top-level branch", start + `"components":[{"type":"application","name":"a","components":[` + debian + `]}]}`, ""},
		{"a branch's OS and the subject's", start + `"components":[{"type":"application","name":"a","components":[` + debian + `]}],"metadata":{"component":{"type":"container","name":"d","components":[` + alpine + `]}}}`, "alpine 3.19.9"},
		{"the subject is the OS", start + `"components":[` + busybox + `],"metadata":{"component":` + alpine + `}}`, "alpine 3.19.9"},
		{"no OS", start + `"components":[` + busybox + `]}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, _, err := Parse(strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if target.Distro != nil {
				got = target.Distro.ID + " " + target.Distro.VersionID
			}
			if got != tc.want {
				t.Errorf("Target.Distro = %q, want %q", got, tc.want)
			}
		})
	}
}

// Two OS components of one release are one declaration, by ecosystem key.
func TestParse_D166_SameReleaseIsOneDeclaration(t *testing.T) {
	const doc = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` +
		`{"type":"operating-system","name":"alpine","version":"3.19.9"},{"type":"operating-system","name":"alpine","version":"3.19.1"},` +
		`{"type":"library","name":"busybox","version":"1.36.1-r20","purl":"pkg:apk/alpine/busybox@1.36.1-r20?arch=x86_64"}]}`
	target, _, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(target.Packages) != 1 || target.Packages[0].Ecosystem != "Alpine:v3.19" {
		t.Errorf("packages = %+v, want busybox keyed Alpine:v3.19", target.Packages)
	}
}

// A package at the top (no OS there, unkeyed) and again under a subject
// that keys it is one package, keyed by the subject's listing (PR #270
// review).
func TestParse_D166_UnkeyedTopTwinOfAKeyedSubjectListingIsOnePackage(t *testing.T) {
	const busybox = `{"type":"library","name":"busybox","version":"1.36.1-r20","purl":"pkg:apk/alpine/busybox@1.36.1-r20?arch=x86_64"}`
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[` + busybox + `],` +
		`"metadata":{"component":{"type":"container","name":"d","components":[{"type":"operating-system","name":"alpine","version":"3.19.9"},` + busybox + `]}}}`
	target, stats, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(target.Packages) != 1 || target.Packages[0].Ecosystem != "Alpine:v3.19" || stats.Components != 1 {
		t.Errorf("packages = %+v, components = %d, want one busybox keyed Alpine:v3.19", target.Packages, stats.Components)
	}
}

// Main QA of 67e2cf6 (2026-11-13): syft's operating-system component
// carries os-release's VERSION_CODENAME as syft:distro:versionCodename, and
// the Target's distro reads it -- from the top-level OS, from the subject's
// own, from the later of two declarations of one release -- while an OS
// declared only in some other branch names no target at all (D166), so its
// codename reaches no statement.
func TestParse_D166_TargetDistroCarriesTheCodename(t *testing.T) {
	const (
		start      = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,`
		jammy      = `{"type":"operating-system","name":"ubuntu","version":"22.04","properties":[{"name":"syft:distro:id","value":"ubuntu"},{"name":"syft:distro:versionID","value":"22.04"},{"name":"syft:distro:versionCodename","value":"jammy"}]}`
		bare       = `{"type":"operating-system","name":"ubuntu","version":"22.04","properties":[{"name":"syft:distro:id","value":"ubuntu"},{"name":"syft:distro:versionID","value":"22.04"}]}`
		noble      = `{"type":"operating-system","name":"ubuntu","version":"22.04","properties":[{"name":"syft:distro:id","value":"ubuntu"},{"name":"syft:distro:versionID","value":"22.04"},{"name":"syft:distro:versionCodename","value":"noble"}]}`
		jammyUpper = `{"type":"operating-system","name":"ubuntu","version":"22.04","properties":[{"name":"syft:distro:id","value":"ubuntu"},{"name":"syft:distro:versionID","value":"22.04"},{"name":"syft:distro:versionCodename","value":"JAMMY"}]}`
		apt        = `{"type":"library","name":"apt","version":"2.4.14","purl":"pkg:deb/ubuntu/apt@2.4.14?arch=amd64&distro=ubuntu-22.04"}`
		noOS       = ""
		wantOS     = "ubuntu 22.04"
	)
	for _, tc := range []struct{ name, body, want, codename string }{
		{"top-level OS", start + `"components":[` + jammy + `,` + apt + `]}`, wantOS, "jammy"},
		{"nested under the subject", start + `"components":[` + apt + `],"metadata":{"component":{"type":"container","name":"d","components":[` + jammy + `]}}}`, wantOS, "jammy"},
		{"the subject is the OS", start + `"components":[` + apt + `],"metadata":{"component":` + jammy + `}}`, wantOS, "jammy"},
		{"codename on the second of two declarations", start + `"components":[` + bare + `,` + jammy + `,` + apt + `]}`, wantOS, "jammy"},
		{"codename on the first of two declarations", start + `"components":[` + jammy + `,` + bare + `,` + apt + `]}`, wantOS, "jammy"},
		// Two declarations of 22.04 that disagree on the codename carry
		// a contradiction, in either order (PR #323 review; main QA of
		// f554fb2: a contradiction, not none, so no later listing papers
		// over it).
		{"jammy then noble", start + `"components":[` + jammy + `,` + noble + `,` + apt + `]}`, wantOS, pkgmeta.ContradictedCodename},
		{"noble then jammy", start + `"components":[` + noble + `,` + jammy + `,` + apt + `]}`, wantOS, pkgmeta.ContradictedCodename},
		{"jammy, bare, JAMMY", start + `"components":[` + jammy + `,` + bare + `,` + jammyUpper + `,` + apt + `]}`, wantOS, "jammy"},
		{"no codename property", start + `"components":[` + bare + `,` + apt + `]}`, wantOS, ""},
		{"OS only in an unrelated branch", start + `"components":[{"type":"application","name":"a","components":[` + jammy + `]},` + apt + `]}`, noOS, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, _, err := Parse(strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			got, codename := "", ""
			if target.Distro != nil {
				got = target.Distro.ID + " " + target.Distro.VersionID
				codename = target.Distro.VersionCodename
			}
			if got != tc.want || codename != tc.codename {
				t.Errorf("Target.Distro = %q codename %q, want %q codename %q", got, codename, tc.want, tc.codename)
			}
		})
	}
}

// Check target identity and advisory key together. The codename consumer
// accepts the same spelling variants as the package lookup.
func TestParse_CompatibleOSIDs(t *testing.T) {
	// The package is of the format the distribution uses: a deb under Azure
	// Linux is D198's contradiction, and is keyed to nothing.
	for _, tc := range []struct{ name, a, b, version, want, typ string }{
		{"ubuntu", "UBUNTU", "ubuntu", "22.04", "Ubuntu:22.04:LTS", "deb"},
		{"mariner", "azurelinux", "mariner", "2.0", "Azure Linux:2", "rpm"},
	} {
		for _, ids := range [][2]string{{tc.a, tc.b}, {tc.b, tc.a}} {
			raw := fmt.Sprintf(`{"bomFormat":"CycloneDX","components":[{"type":"operating-system","name":%q,"version":%q,"properties":[{"name":"syft:distro:id","value":%q},{"name":"syft:distro:id","value":%q}]},{"type":"library","purl":"pkg:%s/test@1"}]}`, tc.name, tc.version, ids[0], ids[1], tc.typ)
			target, _, err := Parse(strings.NewReader(raw))
			if err != nil || target.Distro == nil || len(target.Packages) != 1 || target.Packages[0].Ecosystem != tc.want {
				t.Fatalf("%v: inventory %+v, %v", ids, target, err)
			}
		}
	}
}

// A listing folded into another keeps the system only when both were under
// the same one (D195 revised): under two, the merged package is on neither
// for certain.
func TestKeepEvidence_TwoSystemsAreNoSystem(t *testing.T) {
	kept := pkgmeta.Package{Name: "a", System: "/0"}
	keepEvidence(&kept, pkgmeta.Package{Name: "a", System: "/0"})
	if kept.System != "/0" {
		t.Errorf("same system twice: %q", kept.System)
	}
	keepEvidence(&kept, pkgmeta.Package{Name: "a", System: "/1"})
	if kept.System != pkgmeta.SystemUnknown {
		t.Errorf("two systems: %q, want SystemUnknown", kept.System)
	}
}

// A system is named by the operating-system component that declares it:
// the packages beside a declaration and the packages beneath it are one
// system, two declarations of one release are two, wherever in the document
// they stand, and a document with no declaration is one system.
func TestParse_SystemsAreTheOperatingSystemNodes(t *testing.T) {
	systems := func(doc string) map[string]string {
		t.Helper()
		target, _, err := Parse(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		sys := map[string]string{}
		for _, p := range target.Packages {
			sys[p.Name] = p.System
		}
		return sys
	}
	const os9 = `{"type":"operating-system","name":"ol","version":"9"`
	lib := func(n string) string { return `{"type":"library","purl":"pkg:rpm/oracle/` + n + `@1?distro=ol-9"}` }
	for name, tc := range map[string]struct {
		doc        string
		same, diff [][2]string
	}{
		"two nodes with children": {`[` + os9 + `,"components":[` + lib("a") + `]},` + os9 + `,"components":[` + lib("b") + `,{"type":"application","name":"app","components":[` + lib("c") + `]}]}]`,
			[][2]string{{"b", "c"}}, [][2]string{{"a", "b"}}},
		"beside the declaration and beneath it": {`[` + os9 + `,"components":[` + lib("a") + `]},` + lib("b") + `]`,
			[][2]string{{"a", "b"}}, nil},
		"a flat document": {`[` + os9 + `},` + lib("a") + `,` + lib("b") + `]`, [][2]string{{"a", "b"}}, nil},
		// Each image a wrapper holding its declaration and its packages.
		"declared as a sibling inside two wrappers": {`[{"type":"file","name":"x","components":[` + os9 + `},` + lib("a") + `]},{"type":"file","name":"y","components":[` + os9 + `},` + lib("b") + `]}]`,
			nil, [][2]string{{"a", "b"}}},
		// Two nodes at the same position of two different lists.
		"one node under each of two applications": {`[{"type":"application","name":"x","components":[` + os9 + `,"components":[` + lib("a") + `]}]},{"type":"application","name":"y","components":[` + os9 + `,"components":[` + lib("b") + `]}]}]`,
			nil, [][2]string{{"a", "b"}}},
		"no declaration": {`[` + lib("a") + `,` + lib("b") + `]`, [][2]string{{"a", "b"}}, nil},
	} {
		sys := systems(`{"bomFormat":"CycloneDX","components":` + tc.doc + `}`)
		for _, p := range tc.same {
			if sys[p[0]] != sys[p[1]] {
				t.Errorf("%s: %s and %s are under %q and %q, want one system", name, p[0], p[1], sys[p[0]], sys[p[1]])
			}
		}
		for _, p := range tc.diff {
			if sys[p[0]] == sys[p[1]] {
				t.Errorf("%s: %s and %s are both under %q, want two systems", name, p[0], p[1], sys[p[0]])
			}
		}
	}
	// A subject that is the operating system is the document's system,
	// with or without a declaration at the top level; so is a declaration
	// among the subject's children when the top level has none.
	for name, doc := range map[string]string{
		"subject is the OS":                  `{"bomFormat":"CycloneDX","metadata":{"component":` + os9 + `,"components":[` + lib("a") + `]}},"components":[` + lib("b") + `]}`,
		"subject is the OS, and one beside":  `{"bomFormat":"CycloneDX","metadata":{"component":` + os9 + `,"components":[` + lib("a") + `]}},"components":[` + os9 + `},` + lib("b") + `]}`,
		"declared among the subject's parts": `{"bomFormat":"CycloneDX","metadata":{"component":{"type":"container","name":"img","components":[` + os9 + `},` + lib("a") + `]}},"components":[` + lib("b") + `]}`,
	} {
		if sys := systems(doc); sys["a"] != sys["b"] || sys["a"] == "" {
			t.Errorf("%s: a and b are under %q and %q, want one declared system", name, sys["a"], sys["b"])
		}
	}
	// Two declarations at one level: nothing says which sibling belongs
	// to which, so the level's packages are of no known system.
	for name, doc := range map[string]string{
		"two declarations, then the packages":   `[` + os9 + `},` + os9 + `},` + lib("a") + `,` + lib("b") + `]`,
		"declarations and packages interleaved": `[` + os9 + `},` + lib("a") + `,` + os9 + `},` + lib("b") + `]`,
	} {
		sys := systems(`{"bomFormat":"CycloneDX","components":` + doc + `}`)
		if sys["a"] != pkgmeta.SystemUnknown || sys["b"] != pkgmeta.SystemUnknown {
			t.Errorf("%s: a and b are under %q and %q, want the unknown system", name, sys["a"], sys["b"])
		}
	}
	// A subject that is not the OS, holding a declaration of its own
	// beside a top-level one: two declarations, two systems.
	sys := systems(`{"bomFormat":"CycloneDX","metadata":{"component":{"type":"container","name":"img","components":[` + os9 + `},` + lib("a") + `]}},"components":[` + os9 + `,"components":[` + lib("b") + `]}]}`)
	if sys["a"] == sys["b"] {
		t.Errorf("the subject's declaration and a top-level node: both %q, want two systems", sys["a"])
	}
}

// Codex review of 3d4d7321 (2026-12-15). One name and version under two
// operating-system declarations is two installs. Folded into one, the
// listing that states an architecture gave it to both, and the other
// system's records for every other CPU were dropped (a Wolfi zlib: 5
// findings where the two systems alone read 10 and 5), and whether they
// folded turned on where the application stood in the document.
func TestParse_ListingsOfTwoSystemsAreNotFolded(t *testing.T) {
	const os = `{"type":"operating-system","name":"wolfi","version":"20230201","components":[`
	const bare = `{"type":"library","name":"zlib","version":"1.2.13-r0","purl":"pkg:apk/wolfi/zlib@1.2.13-r0?distro=wolfi-20230201"}`
	const arm = `{"type":"library","name":"zlib","version":"1.2.13-r0","purl":"pkg:apk/wolfi/zlib@1.2.13-r0?distro=wolfi-20230201&arch=aarch64"}`
	app := func(inner string) string {
		return `{"type":"application","name":"qa","version":"1.0.0","purl":"pkg:npm/qa@1.0.0","components":[` + os + inner + `]}]}`
	}
	for name, tc := range map[string]struct {
		doc  string
		want int
	}{
		"the application at the top level": {`{"bomFormat":"CycloneDX","components":[` + os + bare + `]},` + app(arm) + `]}`, 2},
		"the application as the subject":   {`{"bomFormat":"CycloneDX","metadata":{"component":` + app(arm) + `},"components":[` + os + bare + `]}]}`, 2},
		"the bare listing in the subject":  {`{"bomFormat":"CycloneDX","metadata":{"component":` + app(bare) + `},"components":[` + os + arm + `]}]}`, 2},
		// One system listed twice is still one package (syft lists a
		// package under the subject and at the top level).
		"one declaration, listed twice": {`{"bomFormat":"CycloneDX","metadata":{"component":{"type":"container","name":"img","components":[` + arm + `]}},"components":[{"type":"operating-system","name":"wolfi","version":"20230201"},` + bare + `]}`, 1},
	} {
		target, _, err := Parse(strings.NewReader(tc.doc))
		if err != nil {
			t.Fatal(err)
		}
		var zlibs []pkgmeta.Package
		for _, p := range target.Packages {
			if p.Name == "zlib" {
				zlibs = append(zlibs, p)
			}
		}
		if len(zlibs) != tc.want {
			t.Errorf("%s: %d zlib package(s), want %d: %+v", name, len(zlibs), tc.want, zlibs)
			continue
		}
		if tc.want == 2 && (zlibs[0].System == zlibs[1].System || (zlibs[0].Arch == "") == (zlibs[1].Arch == "")) {
			t.Errorf("%s: systems %q and %q, arches %q and %q; want two systems, one listing stating aarch64 and one stating none", name, zlibs[0].System, zlibs[1].System, zlibs[0].Arch, zlibs[1].Arch)
		}
	}
}
