package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/severity"
	"github.com/kun9497/assay/internal/store"
)

// platformDB holds one standard-library record open far past any toolchain,
// limited to goos, and nothing else for Go.
func platformDB(t *testing.T, goos string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "GO-2099-0001", Kind: advisory.KindVulnerability, Database: "GO",
		Aliases:  []string{"CVE-2099-10001"},
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "Go", Name: "stdlib",
			Ranges:      []advisory.Range{{Type: advisory.RangeSemver, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "99.0.0"}}}},
			GoPlatforms: []advisory.GoPlatform{{GOOS: []string{goos}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19", "Go"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

type platformDoc struct {
	Findings []struct {
		Advisory struct {
			ID string `json:"id"`
		} `json:"advisory"`
	} `json:"findings"`
	NotApplicable []struct {
		Advisory struct {
			ID string `json:"id"`
		} `json:"advisory"`
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Reason string `json:"reason"`
		Cause  string `json:"cause"`
	} `json:"notApplicable"`
}

// D181 end to end, the caller's test: the platform a real binary's build
// info states reaches the matcher on both paths that read one -- the binary
// scanned as a file (read whole) and the binary inside an image (read as a
// stream). A critical record limited to windows does not fail the gate on a
// linux binary and is listed as not applicable with its reason; the same
// record limited to linux does fail it.
func TestRun_D181_APlatformLimitedRecordOnALinuxBinary(t *testing.T) {
	bin := buildLinuxBBoltBinary(t)
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	writeLayeredProbeImage(t, tarPath, append(alpineLayer(),
		probeLayerEntry{name: "app/tool", body: bboltBinary(t), mode: 0o755}))

	critical := severity.Critical
	for name, target := range map[string]string{"binary": bin, "image": "docker-archive:" + tarPath} {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), platformDB(t, "windows"), target, Options{Output: "json", FailOn: &critical}, &out, &errOut)
		if code != 0 {
			t.Fatalf("%s, windows-only record: exit = %d, want 0\nstderr: %s", name, code, errOut.String())
		}
		var doc platformDoc
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Findings) != 0 || len(doc.NotApplicable) != 1 {
			t.Fatalf("%s: findings %d, notApplicable %d; want 0 and 1\n%s", name, len(doc.Findings), len(doc.NotApplicable), out.String())
		}
		na := doc.NotApplicable[0]
		const want = "GO-2099-0001 is limited to GOOS windows by the Go vulnerability database; this binary's build info says it was built for linux/amd64"
		if na.Advisory.ID != "GO-2099-0001" || na.Package.Name != "stdlib" || na.Cause != "platform" || na.Reason != want {
			t.Errorf("%s: notApplicable[0] = %+v", name, na)
		}

		out.Reset()
		errOut.Reset()
		code = Run(context.Background(), platformDB(t, "linux"), target, Options{Output: "json", FailOn: &critical}, &out, &errOut)
		doc = platformDoc{}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if code != 1 || len(doc.Findings) != 1 || doc.Findings[0].Advisory.ID != "GO-2099-0001" || len(doc.NotApplicable) != 0 {
			t.Errorf("%s, linux-only record: exit %d, findings %d, notApplicable %d; want 1, the finding, 0",
				name, code, len(doc.Findings), len(doc.NotApplicable))
		}
	}
}
