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

// Each operating-system component with children is a system of its own,
// two declarations of one release included; packages beside a declaration
// at the document's level are the document's one system.
func TestParse_SystemsAreTheOperatingSystemNodes(t *testing.T) {
	const doc = `{"bomFormat":"CycloneDX","components":[
 {"type":"operating-system","name":"ol","version":"9","components":[{"type":"library","purl":"pkg:rpm/oracle/a@1?distro=ol-9"}]},
 {"type":"operating-system","name":"ol","version":"9","components":[{"type":"library","purl":"pkg:rpm/oracle/b@1?distro=ol-9"},
   {"type":"application","name":"app","components":[{"type":"library","purl":"pkg:rpm/oracle/c@1?distro=ol-9"}]}]},
 {"type":"library","purl":"pkg:npm/d@1"}]}`
	target, _, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	sys := map[string]string{}
	for _, p := range target.Packages {
		sys[p.Name] = p.System
	}
	if sys["a"] == "" || sys["b"] == "" || sys["a"] == sys["b"] || sys["c"] != sys["b"] || sys["d"] != "" {
		t.Errorf("systems = %v; want a and b under two different ones, c with b, d under the document's", sys)
	}
	const flat = `{"bomFormat":"CycloneDX","components":[
 {"type":"operating-system","name":"ol","version":"9"},
 {"type":"library","purl":"pkg:rpm/oracle/a@1?distro=ol-9"},{"type":"library","purl":"pkg:rpm/oracle/b@1?distro=ol-9"}]}`
	target, _, err = Parse(strings.NewReader(flat))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range target.Packages {
		if p.System != "" {
			t.Errorf("flat document: %s under system %q, want the document's own", p.Name, p.System)
		}
	}
}
