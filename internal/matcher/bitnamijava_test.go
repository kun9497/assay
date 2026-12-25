package matcher

import "testing"

// The rule's own table. internal/scancmd drives it through a scan
// (TestRun_ABitnamiJavaComponentInTheOldNumberingIsReadInBoth); these are the
// spellings a scan row would only repeat.
func TestBitnamiJavaVersion(t *testing.T) {
	for _, tc := range []struct{ ecosystem, name, version, want string }{
		{"Bitnami", "java", "1.8.432-7-1", "8.0.432-7-1"},
		{"Bitnami", "jre", "1.8.0", "8.0.0"},
		{"Bitnami", "java-min", "1.7.80-0-0", "7.0.80-0-0"},
		{"Bitnami", "java", "1.1.8", "1.0.8"},
		// Java 9 dropped the leading "1.": nothing above 1.8 is the old
		// numbering, and 1.0 never numbered a Java so.
		{"Bitnami", "java", "1.9.0-0-0", ""},
		{"Bitnami", "java", "1.10.2", ""},
		{"Bitnami", "java", "1.80.2", ""},
		{"Bitnami", "java", "1.0.2", ""},
		// No update number, the new numbering, and anything that is not a
		// Bitnami Java component.
		{"Bitnami", "java", "1.8", ""},
		{"Bitnami", "java", "8.0.432-7-1", ""},
		{"Bitnami", "java", "11.8.3", ""},
		{"Bitnami", "harbor", "1.8.432", ""},
		{"npm", "java", "1.8.432", ""},
	} {
		got, ok := bitnamiJavaVersion(tc.ecosystem, tc.name, tc.version)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s %s %s: %q, %t; want %q", tc.ecosystem, tc.name, tc.version, got, ok, tc.want)
		}
	}
}
