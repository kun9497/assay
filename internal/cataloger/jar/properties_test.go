package jar

import (
	"errors"
	"strings"
	"testing"
)

// bs is one backslash, assembled rather than typed (CLAUDE.md, "Writing
// escape sequences into files").
var bs = string(rune(0x5c))

// QA 2026-12-03 E2: the JVM's Properties.load reads all three spellings as
// org.apache.logging.log4j:log4j-core@2.14.1, and so must the scan -- the
// caller's test, through Parse, so a Parse that stopped consulting the
// parser (or kept the old line splitter) fails here.
func TestParse_PomPropertiesIsReadAsTheJVMReadsIt(t *testing.T) {
	for _, tt := range []struct {
		name string
		body string
	}{
		{"plain", "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"},
		{"continuation", "groupId=org.apache.logging.log4j\nartifactId=log4j-" + bs + "\n   core\nversion=2.14.1\n"},
		{"unicode escape", "groupId=org.apache.logging.log4j\nartifactId=log4j" + bs + "u002dcore\nversion=2.14.1\n"},
		{"colon separator and CR endings", "groupId:org.apache.logging.log4j\rartifactId : log4j-core\rversion 2.14.1\r"},
		// A comment never continues: read as data, this line would swallow
		// the groupId line after it.
		{"bang comment ending in a backslash", "! generated " + bs + "\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"},
		{"hash comment ending in a backslash", "# generated " + bs + "\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := writeZip(t, "example.jar", []zipEntry{
				{"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", []byte(tt.body)},
			})
			pkgs, stats, err := Parse(path)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(pkgs) != 1 || pkgs[0].Name != "org.apache.logging.log4j:log4j-core" || pkgs[0].Version != "2.14.1" {
				t.Fatalf("packages = %+v, want exactly org.apache.logging.log4j:log4j-core@2.14.1", pkgs)
			}
			if pkgs[0].PURL != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
				t.Errorf("PURL = %q", pkgs[0].PURL)
			}
			if stats.Cataloged != 1 || stats.SkippedNoVersion != 0 {
				t.Errorf("stats = %+v, want 1 cataloged, 0 skipped", stats)
			}
		})
	}
}

// A file the JVM refuses names no identity: counted as not evaluated, never
// cataloged under its raw text.
func TestParse_PomPropertiesTheJVMRefusesIsASkip(t *testing.T) {
	body := "groupId=org.apache.logging.log4j\nartifactId=log4j" + bs + "u00zzcore\nversion=2.14.1\n"
	path := writeZip(t, "example.jar", []zipEntry{
		{"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", []byte(body)},
	})
	pkgs, stats, err := Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 0 {
		t.Fatalf("packages = %+v, want none", pkgs)
	}
	if stats.Components != 1 || stats.SkippedNoVersion != 1 || stats.Cataloged != 0 {
		t.Errorf("stats = %+v, want 1 component skipped", stats)
	}
}

func TestParseProperties_FollowsPropertiesLoad(t *testing.T) {
	for _, tt := range []struct {
		name string
		in   string
		want map[string]string
	}{
		{"escaped separator in key", "a" + bs + "=b=c\n", map[string]string{"a=b": "c"}},
		{"escaped space in key", "a" + bs + " b = c\n", map[string]string{"a b": "c"}},
		{"white space separator then equals", "k \t = v\n", map[string]string{"k": "v"}},
		{"second equals is value", "k==v\n", map[string]string{"k": "=v"}},
		{"key only", "lonely\n", map[string]string{"lonely": ""}},
		{"even backslashes do not continue", "k=v" + bs + bs + "\nn=m\n", map[string]string{"k": "v" + bs, "n": "m"}},
		{"continued comment-looking line is content", "k=a" + bs + "\n  #b\n", map[string]string{"k": "a#b"}},
		{"continuation into empty line ends", "k=a" + bs + "\n\nn=m\n", map[string]string{"k": "a", "n": "m"}},
		{"continuation at end of input", "k=a" + bs, map[string]string{"k": "a"}},
		{"CRLF continuation", "k=a" + bs + "\r\n b\r\n", map[string]string{"k": "ab"}},
		{"leading white space", "   \f\tk=v\n", map[string]string{"k": "v"}},
		{"escapes", "k=" + bs + "t" + bs + "x" + bs + "u0041\n", map[string]string{"k": "\tx" + "A"}},
		{"later key replaces", "k=1\nk=2\n", map[string]string{"k": "2"}},
		{"latin-1 byte", "k=caf\xe9\n", map[string]string{"k": "caf" + string(rune(0xe9))}},
		{"trailing white space trimmed", "k=v \t\n", map[string]string{"k": "v"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseProperties([]byte(tt.in))
			if err != nil {
				t.Fatalf("parseProperties: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Errorf("[%q] = %q, want %q (all: %q)", k, got[k], v, got)
				}
			}
		})
	}
}

func TestParseProperties_MalformedUnicodeIsRefused(t *testing.T) {
	for _, in := range []string{
		"k=" + bs + "u12\n",
		"k=" + bs + "u123",
		"k=" + bs + "u12g4\n",
		"k" + bs + "uzzzz=v\n",
	} {
		_, err := parseProperties([]byte(in))
		if !errors.Is(err, errMalformedUnicode) {
			t.Errorf("parseProperties(%q) err = %v, want errMalformedUnicode", in, err)
		}
	}
	// Exactly four digits at the very end is well formed.
	got, err := parseProperties([]byte("k=" + bs + "u0041"))
	if err != nil || got["k"] != "A" {
		t.Errorf("got %q, %v; want k=A", got, err)
	}
	if !strings.Contains(errMalformedUnicode.Error(), "uxxxx") {
		t.Errorf("message %q", errMalformedUnicode)
	}
}
