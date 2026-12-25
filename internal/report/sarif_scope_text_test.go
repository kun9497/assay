package report

import (
	"strings"
	"testing"
)

// The rule's description names what an image scan reads. It said Python
// site-packages were not read for three weeks after D178 read the standard
// site directories, while the same report's result message listed them as
// read: nothing held the sentence to the probes.
func TestInventoryScopeRule_NamesWhatIsRead(t *testing.T) {
	text := inventoryScopeRule().FullDescription.Text
	for _, want := range []string{
		"npm packages, Python distributions and Go binaries anywhere in the image (D180)",
		"Ruby gems, Composer packages and NuGet packages by the image's own records of what is installed (D187)",
		"and Java packages by the pom.properties inside each archive and of each application unpacked in the image (D193)",
		"a Java archive with no pom.properties is read, counted not evaluated and named in the JSON report's unidentifiedArchives[] (D196)",
		"Rust crates, npm packages reached only through a symbolic link outside the global node_modules roots and the packages of a Yarn Plug'n'Play install are not read",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rule description does not say %q:\n%s", want, text)
		}
	}
	for _, stale := range []string{"two fixed locations", "three fixed locations", "Python site-packages, jars", "node_modules, Python packages or Go binaries anywhere else", "standard bin directories", "Go binaries anywhere else", "a Java archive with no pom.properties, npm"} {
		if strings.Contains(text, stale) {
			t.Errorf("rule description still says %q:\n%s", stale, text)
		}
	}
}
