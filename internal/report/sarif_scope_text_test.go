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
		"npm packages under the global node_modules roots",
		"Go binaries in the standard bin directories (D160)",
		"Python packages in the standard site directories (D178)",
		"Jars, and node_modules, Python packages or Go binaries anywhere else, are not read",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rule description does not say %q:\n%s", want, text)
		}
	}
	for _, stale := range []string{"two fixed locations", "Python site-packages, jars"} {
		if strings.Contains(text, stale) {
			t.Errorf("rule description still says %q:\n%s", stale, text)
		}
	}
}
