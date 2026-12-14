package photon

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// N-DB-3. A major's file is keyed by the URL it was asked for, and before
// this nothing read what the file itself says: Photon 5's rows answered at
// cve_data_photon4.0.json were stored under Photon OS:4 at exit 0. Every
// Fixed res_ver ends in its major's ".phN" dist tag (2026-12-14, the live
// files: 301,878 Fixed rows, 0 naming another major, 4 with no tag), so a
// file one of whose rows names another major is refused, named by its URL.
func TestFetch_AMajorsFileThatNamesAnotherMajorIsRefused(t *testing.T) {
	srv := photonServer(t, map[string][]rawRow{
		"3.0": {{CVEID: "CVE-2026-20001", Pkg: "krb5", ResVer: "1.20.2-9.ph3", Status: "Fixed"}},
		// One row of its own and one of Photon 5's: a single stray row is
		// enough, because no real file carries one.
		"4.0": {
			{CVEID: "CVE-2026-20002", Pkg: "openssl", ResVer: "3.0.8-1.ph4", Status: "Fixed"},
			{CVEID: "CVE-2026-20003", Pkg: "curl", ResVer: "8.5.0-1.ph5", Status: "Fixed"},
		},
		"5.0": {{CVEID: "CVE-2026-20004", Pkg: "curl", ResVer: "8.5.0-1.ph5", Status: "Fixed"}},
	}, nil)
	defer srv.Close()

	advisories, _, err := runFetch(t, srv, threeMajors)
	if err == nil {
		t.Fatalf("Fetch accepted Photon 5's row in Photon 4's file; emitted %d advisories", len(advisories))
	}
	for _, want := range []string{
		"photon: Photon OS:4: ",
		"/cve_data_photon4.0.json",
		"CVE-2026-20003 curl 8.5.0-1.ph5",
		"names Photon 5",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err, want)
		}
	}
	if len(advisories) != 0 {
		t.Errorf("%d advisories were emitted before the refusal, want none", len(advisories))
	}
}

// The real shapes the rule must accept: a release with more than one segment
// before its tag, a Fixed row with no tag at all (gstreamer-plugins-base
// 1.22.7-2 in both the 4.0 and 5.0 files), a tag-like string inside the
// version that is not the trailing dist tag, and Not Affected rows, whose
// res_ver is "NA" -- and one that carried another major's version would
// still be stored nowhere, so it is not read either. The untagged row is
// counted on the summary line.
func TestFetch_RealDistTagShapesAreAccepted(t *testing.T) {
	srv := photonServer(t, map[string][]rawRow{
		"5.0": {
			{CVEID: "CVE-2026-20011", Pkg: "gmp", ResVer: "6.2.1-5.1.ph5", Status: "Fixed"},
			{CVEID: "CVE-2026-20012", Pkg: "gstreamer-plugins-base", ResVer: "1.22.7-2", Status: "Fixed"},
			{CVEID: "CVE-2026-20013", Pkg: "demo", ResVer: "1.0.ph4-1.ph5", Status: "Fixed"},
			{CVEID: "CVE-2026-20014", Pkg: "zlib", AffVer: "NA", ResVer: "NA", Status: "Not Affected"},
			{CVEID: "CVE-2026-20015", Pkg: "zlib", ResVer: "1.3-1.ph4", Status: "Not Affected"},
		},
	}, nil)
	defer srv.Close()

	var progress bytes.Buffer
	p := New(Options{Majors: oneMajor5, BaseURL: srv.URL + "/", Progress: &progress})
	var emitted []advisory.Advisory
	if _, err := p.Fetch(context.Background(), func(a advisory.Advisory) error {
		emitted = append(emitted, a)
		return nil
	}); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(emitted) != 3 {
		t.Errorf("emitted %d advisories, want 3", len(emitted))
	}
	if want := "1 Fixed row(s) carried no .phN dist tag"; !strings.Contains(progress.String(), want) {
		t.Errorf("progress = %q, want it to contain %q", progress.String(), want)
	}
}
