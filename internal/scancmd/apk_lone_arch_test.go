package scancmd

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// cgaRecord is one record of Chainguard's feed as it is written since late
// 2026: one architecture, the vulnerability's names in `upstream`, and the
// same statement under both of the feed's keys.
func cgaRecord(id, name, arch, fixed string, upstream ...string) advisory.Advisory {
	events := []advisory.Event{{Introduced: "0"}}
	if fixed != "" {
		events = append(events, advisory.Event{Fixed: fixed})
	}
	var arches []string
	if arch != "" {
		arches = []string{arch}
	}
	entry := func(ecosystem string) advisory.Affected {
		return advisory.Affected{Ecosystem: ecosystem, Name: name, Arches: arches,
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: events}}}
	}
	return advisory.Advisory{ID: id, Database: "CGA", Kind: advisory.KindVulnerability, Upstream: upstream,
		Affected: []advisory.Affected{entry("Chainguard"), entry("Wolfi")}}
}

func cgaDB(t *testing.T, recs ...advisory.Advisory) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if err := w.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Chainguard", "Wolfi"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// Chainguard's feed writes one record per package and architecture, made
// from what its scanner saw in that architecture's build. For 3% of them the
// other architecture has no record at all: 6,141 records written for aarch64
// alone and 6,076 for x86_64 alone in the Wolfi archive of 2026-12-24, over
// 919 and 980 packages. D184 held every record to its own architecture, so
// an x86_64 package was never asked about a vulnerability recorded for
// aarch64 alone, with nothing counted: conftest, k9s, delve and runc lost 21
// CVEs on x86_64 that the x86_64 binaries carry (review of 2026-12-24,
// fourth round). A record with no counterpart is the only statement there is
// about the vulnerability, and it is read for the other architecture too.
func TestRun_ARecordWrittenForOneArchitectureAloneIsReadForTheOther(t *testing.T) {
	const (
		armOnly      = "CGA-r4la-0001-arm0" // aarch64 alone, fixed above the installed build
		pairX86      = "CGA-r4la-0002-x860" // a pair with different fixes: D184's case
		pairArm      = "CGA-r4la-0002-arm0"
		x86OnlyOpen  = "CGA-r4la-0003-x860" // x86_64 alone, no fix
		x86OnlyFixed = "CGA-r4la-0010-x860" // x86_64 alone, fixed above the installed build
		armOnlyNever = "CGA-r4la-0004-arm0" // aarch64 alone, fixed "0": never affected
		sharedArm    = "CGA-r4la-0005-arm0" // shares one of two names with an x86_64 record
		sharedX86    = "CGA-r4la-0005-x860"
		namelessArm  = "CGA-r4la-0006-arm0" // names no vulnerability at all
		bothArches   = "CGA-r4la-0007-none" // written for no architecture
		twinArm      = "CGA-r4la-0009-arm0" // aarch64, beside a record for no architecture
		twinNone     = "CGA-r4la-0009-none"
	)
	db := cgaDB(t,
		cgaRecord(armOnly, "gitops-agent", "aarch64", "1.4.0-r2", "CVE-2031-7401", "GHSA-r4la-7401-aaaa"),
		cgaRecord(pairX86, "gitops-agent", "x86_64", "1.3.0-r1", "CVE-2031-7402"),
		cgaRecord(pairArm, "gitops-agent", "aarch64", "1.5.0-r0", "CVE-2031-7402"),
		cgaRecord(x86OnlyOpen, "gitops-agent", "x86_64", "", "CVE-2031-7403"),
		cgaRecord(x86OnlyFixed, "gitops-agent", "x86_64", "1.6.0-r0", "CVE-2031-7410"),
		cgaRecord(armOnlyNever, "gitops-agent", "aarch64", "0", "CVE-2031-7404"),
		cgaRecord(sharedArm, "gitops-agent", "aarch64", "9.0.0-r0", "CVE-2031-7405"),
		cgaRecord(sharedX86, "gitops-agent", "x86_64", "1.2.0-r0", "GHSA-r4la-7405-aaaa", "CVE-2031-7405"),
		cgaRecord(namelessArm, "gitops-agent", "aarch64", "9.9.9-r0"),
		cgaRecord(bothArches, "gitops-agent", "", "1.3.9-r0", "CVE-2031-7407"),
		// A record for no architecture is a statement about x86_64 too, so
		// the aarch64 one beside it is not the only one.
		cgaRecord(twinArm, "gitops-agent", "aarch64", "9.0.0-r0", "CVE-2031-7409"),
		cgaRecord(twinNone, "gitops-agent", "", "1.0.0-r0", "CVE-2031-7409"),
		// Another package's aarch64 record names the same vulnerability as a
		// lone record here: it is no counterpart of this package's.
		cgaRecord("CGA-r4la-0008-x860", "another-agent", "x86_64", "0.1.0-r0", "CVE-2031-7401"),
	)
	for _, tc := range []struct{ purl, want, readFor string }{
		// x86_64: the aarch64-only record is read, the aarch64 half of the
		// pair is not (the x86_64 half says 1.3.0-r1, and 1.3.5 is past it).
		{"pkg:apk/wolfi/gitops-agent@1.3.5-r0?arch=x86_64&distro=wolfi-20230201", armOnly + " " + x86OnlyOpen + " " + x86OnlyFixed + " " + bothArches, armOnly},
		{"pkg:apk/wolfi/gitops-agent@1.3.5-r0?arch=amd64&distro=wolfi-20230201", armOnly + " " + x86OnlyOpen + " " + x86OnlyFixed + " " + bothArches, armOnly},
		// Past the lone record's fix it is as clean as on aarch64.
		{"pkg:apk/wolfi/gitops-agent@1.4.0-r2?arch=x86_64&distro=wolfi-20230201", x86OnlyOpen + " " + x86OnlyFixed, ""},
		// aarch64: its own records as before, and the x86_64-only one that
		// states a fix. The x86_64-only one that states none is not read: a
		// record with no end, wrongly read, is a finding no upgrade clears.
		{"pkg:apk/wolfi/gitops-agent@1.3.5-r0?arch=aarch64&distro=wolfi-20230201",
			armOnly + " " + pairArm + " " + x86OnlyFixed + " " + sharedArm + " " + namelessArm + " " + bothArches + " " + twinArm, x86OnlyFixed},
		// The same under the feed's other key.
		{"pkg:apk/chainguard/gitops-agent@1.3.5-r0?arch=x86_64&distro=chainguard-20230214", armOnly + " " + x86OnlyOpen + " " + x86OnlyFixed + " " + bothArches, armOnly},
	} {
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"gitops-agent","version":"x","purl":"`+tc.purl+`"}]}`)
		r := runQA(t, db, sbom, Options{FailOnUnknown: true, FailOnIncomplete: true})
		var got []string
		for _, f := range r.doc.Findings {
			got = append(got, f.Advisory.ID)
			// D10: a finding made from another architecture's record says
			// so, and no other finding does.
			said := strings.Contains(f.Evidence.Reason, "the record is written for ") && strings.Contains(f.Evidence.Reason, "no record written for ")
			if said != (f.Advisory.ID == tc.readFor) {
				t.Errorf("%s: %s reason %q; only %q is read from another architecture's record", tc.purl, f.Advisory.ID, f.Evidence.Reason, tc.readFor)
			}
		}
		sort.Strings(got)
		want := strings.Fields(tc.want)
		sort.Strings(want)
		if strings.Join(got, " ") != strings.Join(want, " ") || r.code != 1 || len(r.doc.Skipped) != 0 {
			t.Errorf("%s:\n findings %v\n want     %v\n exit %d, %d skipped", tc.purl, got, want, r.code, len(r.doc.Skipped))
		}
	}
}

// The sentence names both architectures, each in the right place.
func TestRun_AFindingFromAnotherArchitecturesRecordSaysWhich(t *testing.T) {
	db := cgaDB(t, cgaRecord("CGA-r4la-0011-arm0", "gitops-agent", "aarch64", "1.4.0-r2", "CVE-2031-7411"))
	sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"gitops-agent","version":"1.3.5-r0",
	 "purl":"pkg:apk/wolfi/gitops-agent@1.3.5-r0?arch=x86_64&distro=wolfi-20230201"}]}`)
	r := runQA(t, db, sbom, Options{FailOnUnknown: true, FailOnIncomplete: true})
	if len(r.doc.Findings) != 1 {
		t.Fatalf("%d findings, want 1\n%s", len(r.doc.Findings), r.out)
	}
	want := "(the record is written for aarch64, and no record written for x86_64 names this vulnerability for the package: it is read for this package as well)"
	if got := r.doc.Findings[0].Evidence.Reason; !strings.HasSuffix(got, want) {
		t.Errorf("reason %q, want it to end %q", got, want)
	}
}
