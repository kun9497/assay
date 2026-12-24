package dbcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/provider/oracle"
	"github.com/kun9497/assay/internal/scancmd"
)

// Review of 3c259232, distro-G2, from the vendor's own data to the verdict.
// The fixture is sixteen definitions cut from the live archive of 2026-12-24
// with everything they reference: qemu-kvm fixed in AppStream (epoch 17) and
// in Oracle's KVM stack (30, 31) on OL9, qemu at 10 and at 12 and 15 on OL7,
// libvirt at 0 and 30, and podman moving 2, 4, 5 inside AppStream. Every
// AppStream qemu was reported for each fix only the KVM stack had needed.
func TestOracleBuildLines_EndToEnd(t *testing.T) {
	compressed, err := os.ReadFile(filepath.Join("..", "provider", "oracle", "testdata", "build-lines.xml.bz2"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(compressed) }))
	defer srv.Close()
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	var log bytes.Buffer
	if rc := Update(context.Background(), db, "", "", false,
		[]provider.Provider{oracle.New(oracle.Options{URL: srv.URL, Progress: &log})}, nil, nil, nil, &log, &log); rc != 0 {
		t.Fatalf("build exit %d\n%s", rc, log.String())
	}
	for _, tc := range []struct {
		name, version string
		major         int
		want          []string
	}{
		// AppStream's newest build: no fix of its own line is above it.
		{"qemu-guest-agent", "17:10.1.0-24.el9_9.1", 9, nil},
		// An older one is told its own line's fix alone.
		{"qemu-kvm", "17:9.0.0-10.el9_5", 9, []string{"ELSA-2026-88421"}},
		// The KVM stack is still held to its own fixes, at either epoch.
		{"qemu-kvm", "30:6.1.1-3.el9", 9, []string{"ELSA-2022-9869", "ELSA-2026-500640", "ELSA-2026-50241"}},
		{"qemu-kvm", "31:7.2.0-37.el9", 9, []string{"ELSA-2026-500640"}},
		{"qemu-kvm", "31:7.2.0-44.el9", 9, nil},
		// Fixed for the KVM stack only, so its own history shows one epoch;
		// the packages built with it show the line.
		{"python3-libvirt", "11.10.0-2.el9", 9, nil},
		{"python3-libvirt", "30:9.0.0-4.el9", 9, []string{"ELSA-2024-12406"}},
		// AppStream has not fixed this one since the stack appeared.
		{"libvirt-lock-sanlock", "9.0.0-10.3.0.1.el9_2", 9, nil},
		// An epoch that rose inside one repository: the old build IS below.
		{"podman", "2:4.9.4-0.1.0.1.el9", 9, []string{"ELSA-2024-2548", "ELSA-2025-7391"}},
		{"podman", "4:4.9.4-3.0.1.el9_4", 9, []string{"ELSA-2025-7391"}},
		// OL7: 10 is the RHEL line; 12 and 15 are one repository's, so 12 is
		// still below a fix stated at 15.
		{"qemu-img", "10:1.5.3-175.el7_9.6", 7, nil},
		{"qemu-img", "12:2.9.0-19.el7", 7, []string{"ELSA-2018-4285"}},
		// OL7 for aarch64 publishes epoch 15 in "latest" itself, and x86_64's
		// two lines say nothing about it.
		{"qemu-img.aarch64", "10:1.5.3-175.el7_9.6", 7, []string{"ELSA-2018-4285"}},
	} {
		t.Run(tc.name+" "+tc.version, func(t *testing.T) {
			epoch, evr, ok := strings.Cut(tc.version, ":")
			if !ok {
				epoch, evr = "0", tc.version
			}
			name, arch := tc.name, "x86_64"
			if n, ok := strings.CutSuffix(name, ".aarch64"); ok {
				name, arch = n, "aarch64"
			}
			purl := fmt.Sprintf("pkg:rpm/ol/%s@%s?arch=%s&distro=ol-%d&epoch=%s", name, evr, arch, tc.major, epoch)
			bom := filepath.Join(t.TempDir(), "bom.cdx.json")
			doc := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[`+
				`{"type":"library","name":%q,"version":%q,"purl":%q}]}`, name, tc.version, purl)
			if err := os.WriteFile(bom, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			rc := scancmd.Run(context.Background(), db, "sbom:"+bom,
				scancmd.Options{Output: "json", IgnoreFile: scancmd.IgnoreNone}, &out, &errOut)
			var rep struct {
				Findings []struct {
					Advisory struct{ ID string } `json:"advisory"`
				} `json:"findings"`
				Summary struct{ Evaluated int } `json:"summary"`
			}
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("exit %d, %v\n%s", rc, err, errOut.String())
			}
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.Advisory.ID)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) || rep.Summary.Evaluated != 1 {
				t.Errorf("findings %v (evaluated %d), want %v\n%s", got, rep.Summary.Evaluated, tc.want, errOut.String())
			}
		})
	}
	if want := "held to their own epoch line"; !strings.Contains(log.String(), want) {
		t.Errorf("the build log does not say %q:\n%s", want, log.String())
	}
}
