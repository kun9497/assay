package oracle

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// lineFix is one definition of a build-line case: the packages it fixes at
// one EVR on OL9, its issue date, and the affected_cpe_list entries it was
// published with, spelled after "cpe:/a:oracle:linux:".
type lineFix struct {
	issued string
	evr    string
	cpes   string // space separated
	pkgs   string // space separated
}

const (
	appstream = "9::appstream"
	kvmUtils  = "9::kvm_utils"
)

// startsOf normalizes one definition per fix, each for a CVE of its own, and
// returns where the window of pkg's fix at evr opens.
func startsOf(t *testing.T, pkg string, fixes ...lineFix) (map[string]string, stats) {
	t.Helper()
	o := &ovalBuilder{}
	var defs []string
	for i, f := range fixes {
		crit := o.platformCriterion(9)
		for _, p := range strings.Fields(f.pkgs) {
			crit += o.fixCriterion(p, f.evr)
		}
		var pub strings.Builder
		if f.issued != "" {
			fmt.Fprintf(&pub, `<issued date=%q/>`, f.issued)
		}
		pub.WriteString(`<affected_cpe_list>`)
		for _, c := range strings.Fields(f.cpes) {
			if !strings.HasPrefix(c, "cpe:") {
				c = "cpe:/a:oracle:linux:" + c
			}
			fmt.Fprintf(&pub, `<cpe>%s</cpe>`, c)
		}
		pub.WriteString(`</affected_cpe_list></advisory>`)
		def := definitionXML(fmt.Sprintf("ELSA-2026-%d", 8000+i), "elsa", "lines",
			[]cveFixture{{fmt.Sprintf("CVE-2026-%d", 5000+i), ""}}, "IMPORTANT", crit)
		defs = append(defs, strings.Replace(def, `</advisory>`, pub.String(), 1))
	}
	advs, st := normalized(t, o.doc(defs...))
	starts := map[string]string{}
	for _, a := range advs {
		if aff, ok := affectedFor(a, ol9, pkg); ok {
			starts[fixedOf(aff)] = aff.Ranges[0].Events[0].Introduced
		}
	}
	return starts, st
}

func TestBuildLines_ToldFromAnEpochBump(t *testing.T) {
	const lo1, hi, lo2 = "17:6.2.0-11.el9", "30:6.1.1-4.el9", "17:7.0.0-13.el9"
	for _, tc := range []struct {
		name  string
		fixes []lineFix
		want  string // where the fix at hi opens
	}{
		{"the lower epoch is fixed again in a repository the higher never reached", []lineFix{
			{"2022-07-04", lo1, appstream, "qemu-kvm"},
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "18:0"},
		{"a day later is after", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-10-11", lo2, appstream, "qemu-kvm"}}, "18:0"},
		{"the same day is not after", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-10-10", lo2, appstream, "qemu-kvm"}}, "0"},
		{"no lower fix since: the name may have moved", []lineFix{
			{"2022-07-04", lo1, appstream, "qemu-kvm"},
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"}}, "0"},
		{"a late fix of an epoch its own repository left behind", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, kvmUtils, "qemu-kvm"}}, "0"},
		{"the higher was published where the lower is, and elsewhere", []lineFix{
			{"2022-10-10", hi, kvmUtils + " " + appstream, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "0"},
		{"the lower was published where the higher is, and elsewhere", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream + " " + kvmUtils, "qemu-kvm"}}, "0"},
		{"each also names a repository of the other's architecture", []lineFix{
			{"2022-10-10", hi, kvmUtils + " 9::latest", "qemu-kvm"},
			{"2022-11-22", lo2, appstream + " 9::latest", "qemu-kvm"}}, "18:0"},
		{"point-release copies of one repository are not two", []lineFix{
			{"2022-10-10", hi, "9:6:appstream_patch " + appstream, "qemu-kvm"},
			{"2022-11-22", lo2, "9:5:appstream_patch " + appstream, "qemu-kvm"}}, "0"},
		// OL9's openssl and gnutls have sixteen fixes published to
		// u3_security_validation alone.
		{"a late lower fix in a frozen update level alone", []lineFix{
			{"2022-07-04", lo1, appstream, "qemu-kvm"},
			{"2022-10-10", hi, appstream + " 9::olcne17", "qemu-kvm"},
			{"2022-11-22", lo2, "9::u3_security_validation", "qemu-kvm"}}, "0"},
		{"the higher has only a frozen update level of its own", []lineFix{
			{"2022-10-10", hi, appstream + " 9::u10_patch", "qemu-kvm"},
			{"2022-11-22", lo2, appstream + " 9::codeready_builder", "qemu-kvm"}}, "0"},
		{"a later fix of the higher epoch reached the lower's repository", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"},
			{"2023-05-16", "30:6.1.1-6.el9", kvmUtils + " " + appstream, "qemu-kvm"}}, "0"},
		{"another major's repository says nothing about this one", []lineFix{
			{"2022-10-10", hi, "8::kvm_appstream " + appstream, "qemu-kvm"},
			{"2022-11-22", lo2, "8::appstream " + appstream + " 9::codeready_builder", "qemu-kvm"}}, "0"},
		{"another product's entry says nothing either", []lineFix{
			{"2022-10-10", hi, "cpe:/a:oracle:exadata_dbserver:9::ol9 " + appstream, "qemu-kvm"},
			{"2022-11-22", lo2, "9::codeready_builder " + appstream, "qemu-kvm"}}, "0"},
		{"the higher fix states no date", []lineFix{
			{"", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "0"},
		{"the higher fix states no repository", []lineFix{
			{"2022-10-10", hi, "", "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "0"},
		{"one lower fix states no repository", []lineFix{
			{"2022-07-04", lo1, "", "qemu-kvm"},
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "0"},
		{"a date that is no date", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"November 2022", lo2, appstream, "qemu-kvm"}}, "0"},
		// Epoch 16 may be this line's own past: opening above 17 would leave
		// its builds unjudged.
		{"an earlier epoch of the higher line lies below the other line", []lineFix{
			{"2022-01-01", "16:5.0.0-1.el9", kvmUtils, "qemu-kvm"},
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "0"},
		{"an earlier epoch of the lower line does not matter", []lineFix{
			{"2022-01-01", "16:5.0.0-1.el9", appstream, "qemu-kvm"},
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "18:0"},
		{"after the higher epoch's first fix, not its last", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"},
			{"2023-05-16", "30:6.1.1-6.el9", kvmUtils, "qemu-kvm"}}, "18:0"},
		{"two epochs of the lower line since: the higher one bounds", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm"},
			{"2022-11-21", "16:7.0.0-12.el9", appstream, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-kvm"}}, "18:0"},
		{"the package beside it, at the same version, shows the line", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm qemu-img"},
			{"2022-11-22", lo2, appstream, "qemu-img"}}, "18:0"},
		{"but not when another definition fixes it alone", []lineFix{
			{"2022-10-10", hi, kvmUtils, "qemu-kvm qemu-img"},
			{"2022-10-12", "30:6.1.1-5.el9", kvmUtils, "qemu-kvm"},
			{"2022-11-22", lo2, appstream, "qemu-img"}}, "0"},
		{"nor over an earlier epoch of its own", []lineFix{
			{"2022-01-01", "0:5.0.0-1.el9", kvmUtils, "qemu-kvm"},
			{"2022-10-10", hi, kvmUtils, "qemu-kvm qemu-img"},
			{"2022-11-22", lo2, appstream, "qemu-img"}}, "0"},
		{"nor over one that states no repository", []lineFix{
			{"2022-01-01", "0:5.0.0-1.el9", "", "qemu-kvm"},
			{"2022-10-10", hi, kvmUtils, "qemu-kvm qemu-img"},
			{"2022-11-22", lo2, appstream, "qemu-img"}}, "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := startsOf(t, "qemu-kvm", tc.fixes...)
			if got[hi] != tc.want {
				t.Errorf("the fix at %s opens at %q, want %q", hi, got[hi], tc.want)
			}
			for evr, start := range got {
				if epochOf(evr) < 30 && start != "0" {
					t.Errorf("the lower fix %s opens at %q, want 0", evr, start)
				}
			}
		})
	}
}

// A package beside the line's at ANOTHER version is another build of the same
// definition and takes nothing from it.
func TestBuildLines_SharedByOneBuildOnly(t *testing.T) {
	o := &ovalBuilder{}
	pub := func(issued, cpe, def string) string {
		return strings.Replace(def, `</advisory>`, fmt.Sprintf(
			`<issued date=%q/><affected_cpe_list><cpe>cpe:/a:oracle:linux:%s</cpe></affected_cpe_list></advisory>`, issued, cpe), 1)
	}
	both := o.platformCriterion(9) + o.fixCriterion("libvirt-libs", "30:9.0.0-5.el9") + o.fixCriterion("seabios", "30:1.16-1.el9")
	low := o.platformCriterion(9) + o.fixCriterion("libvirt-libs", "0:10.5.0-7.el9_5")
	advs, st := normalized(t, o.doc(
		pub("2024-06-03", kvmUtils, definitionXML("ELSA-2026-8101", "elsa", "libvirt", []cveFixture{{"CVE-2026-5101", ""}}, "LOW", both)),
		pub("2024-11-14", appstream, definitionXML("ELSA-2026-8102", "elsa", "libvirt", []cveFixture{{"CVE-2026-5102", ""}}, "LOW", low))))
	a, _ := findAdvisory(advs, "ELSA-2026-8101")
	for name, want := range map[string]string{"libvirt-libs": "1:0", "seabios": "0"} {
		aff, ok := affectedFor(a, ol9, name)
		if !ok || aff.Ranges[0].Events[0].Introduced != want {
			t.Errorf("%s = %+v, want a window opening at %q", name, aff, want)
		}
	}
	if st.LineFixes != 1 || st.LineNames != 1 {
		t.Errorf("LineFixes %d, LineNames %d, want 1 and 1", st.LineFixes, st.LineNames)
	}
}

// Of two builds the one definition offers a floor from, the lower floor is
// taken: it leaves fewer builds unjudged. A package whose own history shows
// its line keeps that one, whatever is built beside it.
func TestBuildLines_TheLowestSharedFloor(t *testing.T) {
	for pkg, want := range map[string]string{
		"qemu-virtiofsd": "10:0", "qemu-img": "18:0", "qemu-ga": "10:0",
	} {
		got, st := startsOf(t, pkg,
			lineFix{"2022-10-10", "30:6.1.1-4.el9", kvmUtils, "qemu-virtiofsd qemu-img qemu-ga"},
			lineFix{"2022-11-22", "17:7.0.0-13.el9", appstream, "qemu-img"},
			lineFix{"2022-11-23", "9:7.0.0-13.el9", appstream, "qemu-ga"})
		if got["30:6.1.1-4.el9"] != want {
			t.Errorf("%s opens at %q, want %s", pkg, got["30:6.1.1-4.el9"], want)
		}
		if st.LineFixes != 3 || st.LineNames != 3 {
			t.Errorf("LineFixes %d, LineNames %d, want 3 and 3", st.LineFixes, st.LineNames)
		}
	}
}

// A line is one module stream's and one architecture's. OL7 publishes the KVM
// stack's epoch in aarch64's own "latest", and there it is the only line: a
// later fix of the lower epoch on x86_64, or in another stream, says nothing
// about it.
func TestBuildLines_AStreamAndAnArchitectureEach(t *testing.T) {
	const hi, lo = "30:6.1.1-4.el9", "17:7.0.0-13.el9"
	pub := func(issued, cpe, def string) string {
		return strings.Replace(def, `</advisory>`, fmt.Sprintf(
			`<issued date=%q/><affected_cpe_list><cpe>cpe:/a:oracle:linux:%s</cpe></affected_cpe_list></advisory>`, issued, cpe), 1)
	}
	for _, tc := range []struct {
		name     string
		in, only func(o *ovalBuilder) string // the branch both epochs fix, and the one the higher fixes alone
		is       func(aff advisory.Affected) bool
	}{
		{"architecture",
			func(o *ovalBuilder) string { return o.archCriterion("x86_64") },
			func(o *ovalBuilder) string { return o.archCriterion("aarch64") },
			func(aff advisory.Affected) bool { return slices.Equal(aff.Arches, []string{"x86_64"}) }},
		{"module stream",
			func(o *ovalBuilder) string { return o.moduleGateCriterion("virt", "ol") },
			func(o *ovalBuilder) string { return o.moduleGateCriterion("virt", "kvm_utils3") },
			func(aff advisory.Affected) bool { return aff.ModuleStream == "virt:ol" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &ovalBuilder{}
			both := o.platformCriterion(9) + orBranches(
				tc.in(o)+o.fixCriterion("qemu-kvm", hi), tc.only(o)+o.fixCriterion("qemu-kvm", hi))
			low := o.platformCriterion(9) + tc.in(o) + o.fixCriterion("qemu-kvm", lo)
			advs, _ := normalized(t, o.doc(
				pub("2022-10-10", kvmUtils, definitionXML("ELSA-2026-8301", "elsa", "qemu", []cveFixture{{"CVE-2026-5301", ""}}, "LOW", both)),
				pub("2022-11-22", appstream, definitionXML("ELSA-2026-8302", "elsa", "qemu", []cveFixture{{"CVE-2026-5302", ""}}, "LOW", low))))
			a, _ := findAdvisory(advs, "ELSA-2026-8301")
			if len(a.Affected) != 2 {
				t.Fatalf("%+v, want one entry per branch", a.Affected)
			}
			for _, aff := range a.Affected {
				want := "0"
				if tc.is(aff) {
					want = "18:0"
				}
				if got := aff.Ranges[0].Events[0].Introduced; got != want {
					t.Errorf("%v %q opens at %q, want %q", aff.Arches, aff.ModuleStream, got, want)
				}
			}
		})
	}
}

// Both lines fixed one CVE: D144's trains divide it, and the KVM stack's
// lowest train opens where its line does. Held to its own epoch:version, a
// 30:6.0 build of that stack was read clean of the fix at 30:6.1.1.
func TestBuildLines_ComposeWithTrains(t *testing.T) {
	floor := map[int]int{30: 18, 31: 18}
	group := map[string]bool{"17:7.0.0-13.el9": true, "30:6.1.1-4.el9": true, "31:7.2.0-37.el9": true}
	for fix, want := range map[string]string{
		"17:7.0.0-13.el9": "0",
		"30:6.1.1-4.el9":  "18:0",
		// The same line's second train, divided as D144 divides it.
		"31:7.2.0-37.el9": "31:7.2.0",
	} {
		got := windowsFor(map[string]bool{fix: true}, group, floor)
		if !eventsEqual(got, []advisory.Event{{Introduced: want}, {Fixed: fix}}) {
			t.Errorf("%s: %+v, want a window opening at %s", fix, got, want)
		}
	}
}

// A definition whose CVE groups give it different windows falls back to its
// own statement (D144), which is held to its line as well.
func TestBuildLines_TheFallbackKeepsTheLine(t *testing.T) {
	o := &ovalBuilder{}
	def := func(id, issued, cpe, evr string, cves ...string) string {
		var fx []cveFixture
		for _, c := range cves {
			fx = append(fx, cveFixture{c, ""})
		}
		return strings.Replace(
			definitionXML(id, "elsa", "qemu", fx, "LOW", o.platformCriterion(9)+o.fixCriterion("qemu-kvm", evr)),
			`</advisory>`, fmt.Sprintf(`<issued date=%q/><affected_cpe_list><cpe>cpe:/a:oracle:linux:%s</cpe></affected_cpe_list></advisory>`, issued, cpe), 1)
	}
	advs, st := normalized(t, o.doc(
		def("ELSA-2026-8201", "2022-10-10", kvmUtils, "30:6.1.1-4.el9", "CVE-2026-5201"),
		def("ELSA-2026-8202", "2022-10-12", kvmUtils, "30:6.1.1-6.el9", "CVE-2026-5201", "CVE-2026-5202"),
		def("ELSA-2026-8203", "2022-11-22", appstream, "17:7.0.0-13.el9", "CVE-2026-5203")))
	if st.ConflictingWindows != 1 {
		t.Fatalf("ConflictingWindows = %d, want 1: the case is not the fallback's", st.ConflictingWindows)
	}
	a, _ := findAdvisory(advs, "ELSA-2026-8202")
	aff, ok := affectedFor(a, ol9, "qemu-kvm")
	if !ok || !eventsEqual(aff.Ranges[0].Events, []advisory.Event{{Introduced: "18:0"}, {Fixed: "30:6.1.1-6.el9"}}) {
		t.Errorf("%+v, want [18:0, 30:6.1.1-6.el9)", aff)
	}
}

func TestChannelOf(t *testing.T) {
	for cpe, want := range map[string]string{
		"cpe:/a:oracle:linux:9::kvm_utils":                   "9 kvm_utils",
		" cpe:/a:oracle:linux:10::appstream\n":               "10 appstream",
		"cpe:/a:oracle:linux:9:4:appstream_patch":            "",
		"cpe:/a:oracle:linux:9::u3_security_validation":      "",
		"cpe:/a:oracle:linux:5::u10_patch":                   "",
		"cpe:/a:oracle:linux:9::u_utils":                     "9 u_utils",
		"cpe:/a:oracle:linux:7::userspace_ksplice":           "7 userspace_ksplice",
		"cpe:/a:oracle:linux:9::menu3_tools":                 "9 menu3_tools",
		"cpe:/a:oracle:linux:9::":                            "",
		"cpe:/a:oracle:linux:x::appstream":                   "",
		"cpe:/a:oracle:exadata_dbserver:26.2.1.0.0::ol9":     "",
		"cpe:/a:oracle:linux_automation_manager:2::ol9_olam": "",
	} {
		got := ""
		if major, c, ok := channelOf(cpe); ok {
			got = fmt.Sprintf("%d %s", major, c)
		}
		if got != want {
			t.Errorf("channelOf(%q) = %q, want %q", cpe, got, want)
		}
	}
}
