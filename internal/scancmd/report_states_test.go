package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// The Codex review of main 78af9b56 (N-OUT-1): --explain said nothing of a
// finding's fix state, which JSON (fixState), the table's FIXED IN cell and
// SARIF all state, so "the vendor will never fix this" read the same as "no
// fix yet" and as "no source records a fix". Each no-fix state now has a
// line, worded as the JSON spells the state and as SARIF words it.
func TestRun_ExplainStatesTheFixState(t *testing.T) {
	db := buildMatrixDB(t, []matrixAdv{
		{id: "GHSA-state-wontfix", pkg: "wontfix", vectors: []string{vecCritical}, unfixable: true, fixState: advisory.FixStateWontFix},
		{id: "GHSA-state-notfixed", pkg: "notfixed", vectors: []string{vecCritical}, unfixable: true, fixState: advisory.FixStateNotFixed},
		{id: "GHSA-state-unknown", pkg: "unknown", vectors: []string{vecCritical}, unfixable: true},
		{id: "GHSA-state-undet", pkg: "undet", vectors: []string{vecCritical}, unfixable: true, fixState: advisory.FixStateUndetermined},
		{id: "GHSA-state-fixed", pkg: "fixed", fixed: "2.0.0", vectors: []string{vecCritical}},
	})
	sbom := buildMatrixSBOM(t, []matrixPkg{
		{name: "wontfix", purlType: "golang"}, {name: "notfixed", purlType: "golang"},
		{name: "unknown", purlType: "golang"}, {name: "undet", purlType: "golang"},
		{name: "fixed", purlType: "golang"},
	})

	// What the JSON says of each, so the explain line is held to it.
	var out, errOut bytes.Buffer
	Run(context.Background(), db, sbom, Options{Output: "json"}, &out, &errOut)
	var doc struct {
		Findings []struct {
			Advisory struct{ ID string } `json:"advisory"`
			FixState string              `json:"fixState"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	state := map[string]string{}
	for _, f := range doc.Findings {
		state[f.Advisory.ID] = f.FixState
	}

	for id, want := range map[string]string{
		"GHSA-state-wontfix":  "fix:      wont-fix: the vendor has said this will not be fixed\n",
		"GHSA-state-notfixed": "fix:      not-fixed: affected, with no fix published yet\n",
		"GHSA-state-unknown":  "fix:      unknown: no source records a version that fixes this\n",
		"GHSA-state-undet":    "fix:      undetermined: the distribution has not determined whether the package is affected\n",
	} {
		out.Reset()
		errOut.Reset()
		Run(context.Background(), db, sbom, Options{Explain: id}, &out, &errOut)
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: --explain lacks %q:\n%s", id, want, out.String())
		}
		if w := strings.TrimSpace(strings.TrimPrefix(want, "fix:")); !strings.HasPrefix(w, state[id]+":") {
			t.Errorf("%s: explain says %q, the JSON's fixState is %q", id, w, state[id])
		}
	}
	// A finding with a fix says so in its range and upgrade lines already,
	// and gains no line.
	out.Reset()
	Run(context.Background(), db, sbom, Options{Explain: "GHSA-state-fixed"}, &out, &errOut)
	if strings.Contains(out.String(), "\nfix:") {
		t.Errorf("a fixed finding gained a fix-state line:\n%s", out.String())
	}
}

// N-OUT-2: --explain with --fail-on-eol exited 1 on an end-of-life target
// and printed no reason anywhere. The EOL line every other renderer shows
// is now said on stderr, gate or no gate, as the table prints it either
// way; stdout stays the explanation alone.
func TestRun_ExplainSaysTheTargetIsEndOfLife(t *testing.T) {
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "ALPINE-EOL-0001", Kind: advisory.KindVulnerability, Database: "ALPINE",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecMedium}},
		Affected: []advisory.Affected{{Ecosystem: "Alpine:v3.19", Name: "busybox",
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.37.0-r0"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{
		Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Alpine:v3.19"}}},
		EOL:       []store.EOLRelease{{DistroID: "alpine", Release: "3.19", EOLFrom: "2026-01-01", EOLLabel: "Security Support"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	pinClock(t, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	const line = "note: EOL: alpine 3.19 reached end of Security Support on 2026-01-01\n"

	for _, tc := range []struct {
		name string
		opts Options
		want int
	}{
		{"with the gate", Options{Explain: "ALPINE-EOL-0001", FailOnEOL: true}, 1},
		{"without it", Options{Explain: "ALPINE-EOL-0001"}, 0},
	} {
		out, errOut, code := alpine319Image(t, db, tc.opts)
		if code != tc.want {
			t.Errorf("%s: exit %d, want %d\n%s", tc.name, code, tc.want, errOut)
		}
		if !strings.Contains(errOut, line) {
			t.Errorf("%s: stderr lacks %q:\n%s", tc.name, line, errOut)
		}
		if !strings.HasPrefix(out, "package:  busybox-binsh") || strings.Contains(out, "EOL:") {
			t.Errorf("%s: stdout is not the explanation alone:\n%s", tc.name, out)
		}
	}
	// A current release says nothing, as in the table.
	pinClock(t, time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
	if _, errOut, code := alpine319Image(t, db, Options{Explain: "ALPINE-EOL-0001", FailOnEOL: true}); code != 0 || strings.Contains(errOut, "EOL:") {
		t.Errorf("a current release: exit %d, stderr\n%s", code, errOut)
	}
}

// N-OUT-3: two installs of one package with one advisory rendered as two
// identical explain blocks and two identical table rows, so a reader could
// not tell which file to fix. --explain names each install's location; the
// table keeps its columns (D162: it prints no locations) and says beneath
// it that a row repeats another, and which renderers tell them apart.
func TestRun_TwoInstallsOfOnePackageAreToldApart(t *testing.T) {
	log4j := jarWith(t, "org.apache.logging.log4j", "log4j-core", "2.14.1", nil)
	dir := t.TempDir()
	for _, name := range []string{"a/lib/log4j.jar", "b/lib/log4j.jar"} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, log4j, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	if code := Run(context.Background(), d193DB(t), "dir:"+dir, Options{Explain: "GHSA-d193-0000-0001"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	blocks := strings.Split(strings.TrimSpace(out.String()), "\n\npackage:")
	if len(blocks) != 2 {
		t.Fatalf("%d blocks, want 2:\n%s", len(blocks), out.String())
	}
	for i, want := range []string{"\nlocation: a/lib/log4j.jar\n", "\nlocation: b/lib/log4j.jar\n"} {
		if !strings.Contains(blocks[i], want) {
			t.Errorf("block %d lacks %q:\n%s", i, want, blocks[i])
		}
	}

	out.Reset()
	Run(context.Background(), d193DB(t), "dir:"+dir, Options{}, &out, &errOut)
	rows := 0
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "GHSA-d193-0000-0001") {
			rows++
		}
	}
	const note = repeatNote1
	if rows != 2 || !strings.Contains(out.String(), note) {
		t.Errorf("rows %d, want 2, and the table to carry %q:\n%s", rows, note, out.String())
	}
	// Two different findings do not earn it.
	out.Reset()
	Run(context.Background(), d193DB(t), "dir:"+filepath.Join(dir, "a"), Options{}, &out, &errOut)
	if strings.Contains(out.String(), "repeats another row") {
		t.Errorf("one install earned the note:\n%s", out.String())
	}
}

// The table's note for a repeated row, for one repeat. It claims only that
// the rows differ in what the table does not print: the review of D201 found
// the first wording ("the same package and advisory at more than one
// location") false for one deb listed at two architectures in one SBOM.
const repeatNote1 = "1 row repeats another row exactly: findings the table prints alike, which may differ in what it does not print, " +
	"such as location or architecture, or be one package listed twice; --explain <id> or --output json shows each\n"

// The review of D201 (catalog-report/t1): an SBOM listing zlib1g at
// arch=amd64 and arch=i386 gave two findings per advisory that --explain
// printed as two identical blocks, since an SBOM names no location. Each
// block now states the package's architecture, and the table's note does not
// call the two a location apart.
func TestRun_ExplainTellsTwoArchitecturesApart(t *testing.T) {
	db := filepath.Join(t.TempDir(), "vulnerability.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Put(advisory.Advisory{ID: "DEBIAN-ARCH-0001", Kind: advisory.KindVulnerability, Database: "DEBIAN",
		Severity: []advisory.Severity{{Type: "CVSS_V3", Score: vecCritical}},
		Affected: []advisory.Affected{{Ecosystem: "Debian:11", Name: "zlib",
			Ranges: []advisory.Range{{Type: advisory.RangeEcosystem, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1:1.2.11.dfsg-2+deb11u2"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetMeta(store.Meta{Providers: map[string]store.Provenance{"osv": {Ecosystems: []string{"Debian:11"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	comp := func(ref, arch string) string {
		return `{"type":"library","name":"zlib1g","version":"1:1.2.11.dfsg-2+deb11u1","bom-ref":"` + ref + `",` +
			`"purl":"pkg:deb/debian/zlib1g@1:1.2.11.dfsg-2+deb11u1?arch=` + arch + `&distro=debian-11&upstream=zlib"}`
	}
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,` +
		`"metadata":{"component":{"type":"container","name":"x"}},"components":[` +
		`{"type":"operating-system","name":"debian","version":"11","bom-ref":"os"},` +
		comp("a", "amd64") + `,` + comp("b", "i386") + `]}`
	sbom := filepath.Join(t.TempDir(), "multiarch.cdx.json")
	if err := os.WriteFile(sbom, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := Run(context.Background(), db, sbom, Options{Explain: "DEBIAN-ARCH-0001"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	blocks := strings.Split(strings.TrimSpace(out.String()), "\n\npackage:")
	if len(blocks) != 2 {
		t.Fatalf("%d blocks, want 2:\n%s", len(blocks), out.String())
	}
	for i, want := range []string{"\narch:     amd64\n", "\narch:     i386\n"} {
		if !strings.Contains(blocks[i], want) {
			t.Errorf("block %d lacks %q:\n%s", i, want, blocks[i])
		}
	}

	out.Reset()
	Run(context.Background(), db, sbom, Options{}, &out, &errOut)
	if !strings.Contains(out.String(), repeatNote1) {
		t.Errorf("the table lacks %q:\n%s", repeatNote1, out.String())
	}
	if strings.Contains(out.String(), "more than one location") {
		t.Errorf("the table calls two architectures two locations:\n%s", out.String())
	}

	// A package that states no architecture gains no line.
	db2 := buildMatrixDB(t, []matrixAdv{{id: "GHSA-arch-none", pkg: "noarch", vectors: []string{vecCritical}, unfixable: true}})
	out.Reset()
	Run(context.Background(), db2, buildMatrixSBOM(t, []matrixPkg{{name: "noarch", purlType: "golang"}}), Options{Explain: "GHSA-arch-none"}, &out, &errOut)
	if !strings.Contains(out.String(), "package:  example.com/noarch") || strings.Contains(out.String(), "\narch:") {
		t.Errorf("a package with no architecture:\n%s", out.String())
	}
}

// N-OUT-5: a SARIF result a VEX not_affected statement (or an ignore rule)
// suppressed still read "<id> affects <pkg> ... Fixed in X.", against the
// justification it carried. Its message now says it is suppressed and by
// what, and asserts nothing about the package; every other field of the
// result is the one the same finding has unsuppressed.
func TestRun_SARIFSuppressedResultSaysItIsWaived(t *testing.T) {
	db := buildMatrixDB(t, []matrixAdv{
		{id: "GHSA-vex-e2e", pkg: "vexpkg", fixed: "2.0.0", vectors: []string{vecCritical}},
	})
	sbom := buildMatrixSBOM(t, []matrixPkg{{name: "vexpkg", purlType: "golang"}})
	vexPath := filepath.Join(t.TempDir(), "vex.json")
	if err := os.WriteFile(vexPath, []byte(vexFixtureDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), ".assay.yaml")
	if err := os.WriteFile(cfg, []byte("ignore:\n  - vulnerability: GHSA-vex-e2e\n    reason: accepted for the test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	type result struct {
		RuleID              string                `json:"ruleId"`
		Level               string                `json:"level"`
		Message             struct{ Text string } `json:"message"`
		Locations           json.RawMessage       `json:"locations"`
		PartialFingerprints map[string]string     `json:"partialFingerprints"`
		Suppressions        json.RawMessage       `json:"suppressions"`
	}
	sarif := func(opts Options) result {
		t.Helper()
		opts.Output = "sarif"
		var out, errOut bytes.Buffer
		Run(context.Background(), db, sbom, opts, &out, &errOut)
		var doc struct {
			Runs []struct {
				Results []result `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Runs) != 1 {
			t.Fatalf("%v\n%s", err, errOut.String())
		}
		for _, r := range doc.Runs[0].Results {
			if r.RuleID != "" && strings.HasPrefix(r.Message.Text, "GHSA-vex-e2e") {
				return r
			}
		}
		t.Fatalf("no result for the finding:\n%s", out.String())
		return result{}
	}
	plain := sarif(Options{})
	if !strings.Contains(plain.Message.Text, "GHSA-vex-e2e affects ") {
		t.Fatalf("the unsuppressed result no longer says affects: %q", plain.Message.Text)
	}
	for name, tc := range map[string]struct {
		opts Options
		want string
	}{
		"vex":         {Options{VEXFiles: []string{vexPath}}, " is suppressed by vex and not counted toward the verdict: VEX: not_affected (vulnerable_code_not_present)"},
		"ignore-file": {Options{IgnoreFile: cfg}, " is suppressed by ignore-file and not counted toward the verdict: accepted for the test."},
	} {
		got := sarif(tc.opts)
		if !strings.Contains(got.Message.Text, tc.want) || strings.Contains(got.Message.Text, " affects ") || strings.Contains(got.Message.Text, "Fixed in") {
			t.Errorf("%s: message %q, want %q and no claim that it affects the package", name, got.Message.Text, tc.want)
		}
		if !strings.HasPrefix(got.Message.Text, "GHSA-vex-e2e for example.com/vexpkg 1.0.0 in ") {
			t.Errorf("%s: message %q does not name the advisory, package and target", name, got.Message.Text)
		}
		if got.RuleID != plain.RuleID || got.Level != plain.Level || !reflect.DeepEqual(got.PartialFingerprints, plain.PartialFingerprints) ||
			!bytes.Equal(got.Locations, plain.Locations) || len(got.Suppressions) == 0 {
			t.Errorf("%s: result %+v differs from the unsuppressed %+v beyond its message and suppressions", name, got, plain)
		}
	}
}

// An SBOM names no file a component was read from, and the JSON report says
// so with the placeholder location path "sbom". --explain worded that
// placeholder as "location: sbom", a file nobody can open. It prints no
// location line for it; a component whose SBOM does name a path (syft's
// location property) still gets its line.
func TestRun_ExplainPrintsNoLocationForTheSBOMPlaceholder(t *testing.T) {
	db := buildMatrixDB(t, []matrixAdv{
		{id: "GHSA-loc-none", pkg: "nopath", vectors: []string{vecCritical}, unfixable: true},
		{id: "GHSA-loc-path", pkg: "withpath", vectors: []string{vecCritical}, unfixable: true},
	})
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[` +
		`{"type":"library","name":"nopath","version":"1.0.0","purl":"pkg:golang/example.com/nopath@1.0.0"},` +
		`{"type":"library","name":"withpath","version":"1.0.0","purl":"pkg:golang/example.com/withpath@1.0.0",` +
		`"properties":[{"name":"syft:location:0:path","value":"/app/go.mod"}]}]}`
	sbom := filepath.Join(t.TempDir(), "s.cdx.json")
	if err := os.WriteFile(sbom, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	// The JSON's own mark for "no file": the placeholder path, alone.
	var out, errOut bytes.Buffer
	Run(context.Background(), db, sbom, Options{Output: "json"}, &out, &errOut)
	var rep struct {
		Findings []struct {
			Advisory struct{ ID string } `json:"advisory"`
			Package  struct {
				Locations []map[string]any `json:"locations"`
			} `json:"package"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("%v\n%s", err, errOut.String())
	}
	locs := map[string][]map[string]any{}
	for _, f := range rep.Findings {
		locs[f.Advisory.ID] = f.Package.Locations
	}
	if want := []map[string]any{{"path": "sbom"}}; !reflect.DeepEqual(locs["GHSA-loc-none"], want) {
		t.Fatalf("the JSON marks a pathless component as %v, want %v: the test no longer holds the placeholder", locs["GHSA-loc-none"], want)
	}

	out.Reset()
	errOut.Reset()
	Run(context.Background(), db, sbom, Options{Explain: "GHSA-loc-none"}, &out, &errOut)
	if !strings.Contains(out.String(), "package:  example.com/nopath 1.0.0") {
		t.Fatalf("no explanation:\n%s\n%s", out.String(), errOut.String())
	}
	if strings.Contains(out.String(), "location:") {
		t.Errorf("--explain names the SBOM placeholder as a location:\n%s", out.String())
	}

	out.Reset()
	Run(context.Background(), db, sbom, Options{Explain: "GHSA-loc-path"}, &out, &errOut)
	if !strings.Contains(out.String(), "\nlocation: /app/go.mod\n") {
		t.Errorf("a component whose SBOM names its file lost the location line:\n%s", out.String())
	}
}
