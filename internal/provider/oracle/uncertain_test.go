package oracle

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/scancmd"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// kvmStackDoc is Oracle Linux 7's qemu as its archive tells it: `latest` is
// at epoch 10, the KVM stack at 12 and 15, and the stack's qemu-common, which
// `latest` does not ship, has no fix at 10. withMain adds the main line's own
// fix of the CVE the stack's last ELSA names.
func kvmStackDoc(withMain bool) string {
	o := &ovalBuilder{}
	def := func(id, issued, channel, cve, evr string, pkgs ...string) string {
		crit := o.platformCriterion(7) + o.archCriterion("x86_64")
		for _, p := range pkgs {
			crit += o.fixCriterion(p, evr)
		}
		return strings.Replace(definitionXML(id, "elsa", "qemu", []cveFixture{{cve, ""}}, "IMPORTANT", crit), `</advisory>`,
			fmt.Sprintf(`<issued date=%q/><affected_cpe_list><cpe>cpe:/a:oracle:linux:7::%s</cpe></affected_cpe_list></advisory>`, issued, channel), 1)
	}
	defs := []string{
		def("ELSA-2018-4289", "2018-11-20", "kvm_utils", "CVE-2018-1001", "15:3.0.0-1.el7", "qemu-img", "qemu-common", "qemu-system-x86"),
		def("ELSA-2019-2078", "2019-08-13", "latest", "CVE-2019-1002", "10:1.5.3-167.el7", "qemu-img"),
		def("ELSA-2023-12065", "2023-01-20", "kvm_utils", "CVE-2022-1003", "15:4.2.1-24.el7", "qemu-img", "qemu-common", "qemu-system-x86"),
	}
	if withMain {
		defs = append(defs, def("ELSA-2023-9999", "2023-02-20", "latest", "CVE-2022-1003", "10:1.5.3-176.el7", "qemu-img"))
	}
	return o.doc(defs...)
}

func scanOracle7(t *testing.T, doc, pkg, evr string) (int, []string) {
	t.Helper()
	var st stats
	defs, _, err := parseOVAL(strings.NewReader(doc), &st)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "v.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range normalize(defs, &st) {
		if err := w.Put(a); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{BuiltAt: time.Now(),
		Providers: map[string]store.Provenance{"oracle": {DataAsOf: time.Now(), Ecosystems: []string{"Oracle Linux:7"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	epoch, vr, ok := strings.Cut(evr, ":")
	if !ok {
		epoch, vr = "0", evr
	}
	sbom := filepath.Join(dir, "s.cdx.json")
	if err := os.WriteFile(sbom, []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
		{"type":"library","name":%q,"version":%q,"purl":"pkg:rpm/ol/%s@%s?arch=x86_64&distro=ol-7.9&epoch=%s"}]}`,
		pkg, evr, pkg, vr, epoch)), 0o600); err != nil {
		t.Fatal(err)
	}
	high := severity.High
	var out, errOut bytes.Buffer
	rc := scancmd.Run(context.Background(), db, sbom, scancmd.Options{Output: "json", FailOn: &high}, &out, &errOut)
	var rep struct {
		Summary struct {
			Evaluated    int `json:"evaluated"`
			Undetermined int `json:"undetermined"`
		} `json:"summary"`
		Findings []struct {
			Advisory struct{ ID string } `json:"advisory"`
			FixState string              `json:"fixState"`
			Evidence struct {
				Fixed string `json:"fixed"`
			} `json:"evidence"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	if rep.Summary.Evaluated != 1 {
		t.Fatalf("%s %s: evaluated %d, want 1\n%s", pkg, evr, rep.Summary.Evaluated, errOut.String())
	}
	got, n := []string{}, 0
	for _, f := range rep.Findings {
		if f.FixState == string(advisory.FixStateUndetermined) {
			n++
		}
		got = append(got, strings.TrimSpace(f.Advisory.ID+" "+f.FixState+" "+f.Evidence.Fixed))
	}
	if n != rep.Summary.Undetermined {
		t.Errorf("summary.undetermined = %d, want %d", rep.Summary.Undetermined, n)
	}
	slices.Sort(got)
	return rc, got
}

// Decision B7 (2026-12-28). A build at an epoch no definition names, below the
// KVM stack's line -- qemu 2:2.0.0 of Oracle 7's developer_EPEL -- went from
// 50 findings to none when the stack's fixes stopped judging the main line's
// builds (D144 revised 2026-12-24). Nothing says which line it is of, so the
// stack's fixes are undetermined for it: reported and counted, and no
// `--fail-on high`. A build of a line the archive does name is judged as it
// was.
func TestScan_ABuildOfAnEpochTheArchiveNeverNamesIsUndetermined(t *testing.T) {
	for _, tc := range []struct {
		name     string
		withMain bool
		pkg, evr string
		rc       int
		want     []string
	}{
		{"developer_EPEL's build, of a package only the stack is fixed in", false, "qemu-system-x86", "2:2.0.0-1.el7.6", 0,
			[]string{"ELSA-2018-4289 undetermined", "ELSA-2023-12065 undetermined"}},
		{"and its other package", false, "qemu-common", "2:2.0.0-1.el7.6", 0,
			[]string{"ELSA-2018-4289 undetermined", "ELSA-2023-12065 undetermined"}},
		{"no epoch at all", false, "qemu-common", "2.0.0-1.el7.6", 0,
			[]string{"ELSA-2018-4289 undetermined", "ELSA-2023-12065 undetermined"}},
		{"the main line's epoch, named by the package built beside it", false, "qemu-common", "10:1.5.3-175.el7", 0, []string{}},
		{"the main line's current build", false, "qemu-img", "10:1.5.3-175.el7_9.6", 0, []string{}},
		{"an unfixed main build is held to the main line's fix", false, "qemu-img", "10:1.5.3-160.el7", 1,
			[]string{"ELSA-2019-2078 fixed 10:1.5.3-167.el7"}},
		{"the stack's own unfixed build", false, "qemu-common", "15:4.2.1-10.el7", 1, []string{"ELSA-2023-12065 fixed 15:4.2.1-24.el7"}},
		{"the stack's earlier epoch", false, "qemu-common", "12:3.1.0-1.el7", 1,
			[]string{"ELSA-2018-4289 fixed 15:3.0.0-1.el7", "ELSA-2023-12065 fixed 15:4.2.1-24.el7"}},
		{"the stack's fixed build", false, "qemu-common", "15:4.2.1-24.el7", 0, []string{}},
		// The main line's own fix holds a lower epoch as it always did.
		{"an unnamed epoch where the main line is fixed too", true, "qemu-img", "2:2.0.0-1.el7.6", 1,
			[]string{"ELSA-2018-4289 undetermined", "ELSA-2019-2078 fixed 10:1.5.3-167.el7",
				"ELSA-2023-12065 undetermined", "ELSA-2023-9999 fixed 10:1.5.3-176.el7"}},
	} {
		rc, got := scanOracle7(t, kvmStackDoc(tc.withMain), tc.pkg, tc.evr)
		if rc != tc.rc || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %s %s: exit %d, %q\n want exit %d, %q", tc.name, tc.pkg, tc.evr, rc, got, tc.rc, tc.want)
		}
	}
}
