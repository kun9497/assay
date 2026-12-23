package scancmd

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/report"
)

// A CycloneDX component of type "file" that states a purl is the package its
// purl names. Dropped with syft's purl-less file listing, a log4j-core jar
// written as a file read as a complete scan of nothing: 8 findings and exit 1
// as a library, 0 and exit 0 as a file, in no counter (review 2026-12-23).
// Each shape is scanned twice, as a library and as a file, and the whole
// verdict must be the same one; want pins what that verdict is.
func TestScan_CycloneDXFileComponentWithAPURLIsAPackage(t *testing.T) {
	db := qaDB(t,
		qaRec{"GHSA-file-0001", "Maven", "org.example:widget", "2.15.0"},
		qaRec{"DSA-file-0002", "Debian:12", "gadget", "9.0-1"},
		qaRec{"GHSA-file-0003", "npm", "covers-the-ecosystem", "1.0.0"},
	)
	const jar = `"name":"widget-2.14.1.jar","version":"2.14.1","purl":"pkg:maven/org.example/widget@2.14.1"`
	doc := func(subject string, components ...string) string {
		meta := ""
		if subject != "" {
			meta = `"metadata":{"component":` + subject + `},`
		}
		return `{"bomFormat":"CycloneDX","specVersion":"1.5",` + meta + `"components":[` + strings.Join(components, ",") + `]}`
	}
	const (
		pad     = `{"type":"library","name":"left","version":"1.3.0","purl":"pkg:npm/left@1.3.0"}`
		found   = "org.example:widget@2.14.1 GHSA-file-0001"
		deb     = "gadget@1.0-1 DSA-file-0002"
		subject = `{"type":"application","name":"app"}`
	)
	for _, tc := range []struct {
		name string
		// doc is the document with every TYPE replaced by the type under test.
		doc        string
		exit       int
		findings   []string
		components int
		evaluated  int
	}{
		{"top level", doc("", `{"type":"TYPE",`+jar+`}`, pad), 1, []string{found}, 2, 2},
		{"nested under another component", doc("", `{"type":"application","name":"app","components":[{"type":"TYPE",`+jar+`}]}`), 2, []string{found}, 2, 1},
		{"the document's subject", doc(`{"type":"TYPE",` + jar + `}`), 1, []string{found}, 1, 1},
		{"nested under the subject", doc(`{"type":"container","name":"img","components":[{"type":"TYPE",` + jar + `}]}`), 1, []string{found}, 1, 1},
		{"a distro package", doc("", `{"type":"TYPE","name":"gadget","version":"1.0-1","purl":"pkg:deb/debian/gadget@1.0-1?arch=amd64&distro=debian-12"}`), 1, []string{deb}, 1, 1},
		// The skips a library gets are counted, not dropped.
		{"a purl that does not parse", doc(subject, `{"type":"TYPE","name":"x","version":"1","purl":"not-a-purl"}`, pad), 2, nil, 2, 1},
		{"a purl with no version anywhere", doc(subject, `{"type":"TYPE","name":"x","purl":"pkg:npm/x"}`, pad), 2, nil, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			library := qaScan(t, db, writeSBOM(t, "cyclonedx", strings.ReplaceAll(tc.doc, "TYPE", "library")))
			file := qaScan(t, db, writeSBOM(t, "cyclonedx", strings.ReplaceAll(tc.doc, "TYPE", "file")))
			for typ, v := range map[string]qaVerdict{"library": library, "file": file} {
				if v.exit != tc.exit || !reflect.DeepEqual(v.findings, tc.findings) || v.components != tc.components || v.evaluated != tc.evaluated {
					t.Errorf("as %s: exit %d findings %v components %d evaluated %d; want %d %v %d %d\nstderr: %s",
						typ, v.exit, v.findings, v.components, v.evaluated, tc.exit, tc.findings, tc.components, tc.evaluated, v.stderr)
				}
			}
			if file.targetIncomplete != library.targetIncomplete || !reflect.DeepEqual(file.reasons, library.reasons) {
				t.Errorf("as file: targetIncomplete %d reasons %v; as library: %d %v", file.targetIncomplete, file.reasons, library.targetIncomplete, library.reasons)
			}
		})
	}

	// The control: a file that states no purl is a listed file, not a
	// package, wherever it sits, and what is nested in one is still read.
	const listed = `{"type":"file","name":"/usr/bin/x"}`
	v := qaScan(t, db, writeSBOM(t, "cyclonedx", doc(`{"type":"file","name":"/img","components":[`+listed+`]}`,
		listed, `{"type":"file","name":"/usr/lib/y","purl":"","components":[{"type":"library",`+jar+`}]}`, pad)))
	if v.exit != 1 || !reflect.DeepEqual(v.findings, []string{found}) || v.components != 2 || v.targetIncomplete != 0 {
		t.Errorf("purl-less files: exit %d findings %v components %d targetIncomplete %d; want 1, the nested library, 2, 0\nstderr: %s",
			v.exit, v.findings, v.components, v.targetIncomplete, v.stderr)
	}
}

// cdxgen lists each executable it finds as a file with a pkg:generic purl
// (cdxgen 13 inside a Debian 12 container: pkg:generic/node#usr/local/bin/
// node). "generic" names no package registry, so such a component is a file
// listing with a purl on it, in no counter, as it was before a file's purl
// was read: counted, it turned the bare --fail-on-incomplete to exit 2 on a
// document that says nothing it had not said before.
func TestScan_CycloneDXGenericFileComponentIsAFileListing(t *testing.T) {
	db := qaDB(t, qaRec{"GHSA-file-0003", "npm", "covers-the-ecosystem", "1.0.0"})
	const pad = `{"type":"library","name":"left","version":"1.3.0","purl":"pkg:npm/left@1.3.0"}`
	for _, tc := range []struct {
		name, component string
		counted         bool
	}{
		{"cdxgen's executable", `{"type":"file","name":"node","purl":"pkg:generic/node#usr/local/bin/node"}`, false},
		{"with a version", `{"type":"file","name":"node","version":"20.1.0","purl":"pkg:generic/node@20.1.0"}`, false},
		{"the type in capitals", `{"type":"file","name":"node","purl":"pkg:GENERIC/node"}`, false},
		{"nested", `{"type":"file","name":"/listed","components":[{"type":"file","name":"node","purl":"pkg:generic/node"}]}`, false},
		// Only a file, and only generic.
		{"a generic library", `{"type":"library","name":"node","version":"20.1.0","purl":"pkg:generic/node@20.1.0"}`, true},
		{"a file of another unsupported type", `{"type":"file","name":"node","version":"20.1.0","purl":"pkg:github/nodejs/node@20.1.0"}`, true},
		{"a file whose generic purl does not parse", `{"type":"file","name":"node","purl":"pkg:generic/"}`, true},
	} {
		sbom := writeSBOM(t, "cyclonedx", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`+tc.component+`,`+pad+`]}`)
		var out, errOut bytes.Buffer
		code := Run(context.Background(), db, sbom, Options{Output: "json", FailOnIncomplete: true, IgnoreFile: IgnoreNone}, &out, &errOut)
		var doc report.Document
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: %v\nstderr: %s", tc.name, err, errOut.String())
		}
		wantCode, wantComponents, wantNot := 0, 1, 0
		if tc.counted {
			wantCode, wantComponents, wantNot = 2, 2, 1
		}
		if s := doc.Summary; code != wantCode || s.Components != wantComponents || s.Evaluated != 1 || s.NotEvaluated != wantNot {
			t.Errorf("%s: exit %d components %d evaluated %d not evaluated %d; want %d %d 1 %d\nstderr: %s",
				tc.name, code, s.Components, s.Evaluated, s.NotEvaluated, wantCode, wantComponents, wantNot, errOut.String())
		}
	}
}
