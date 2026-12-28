package jar

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/kun9497/assay/internal/cataloger/cyclonedx"
)

// The counts a scan adds up, which its summary restates another way and so
// cannot hold: one component whether or not it was named.
func TestReadUnpacked_CountsOneComponent(t *testing.T) {
	for body, want := range map[string]cyclonedx.Stats{
		"groupId=g\nartifactId=a\nversion=1\n": {Components: 1, Cataloged: 1},
		"groupId=g\nartifactId=a\n":            {Components: 1, SkippedNoVersion: 1},
	} {
		res := NewScan().ReadUnpacked(strings.NewReader(body), "x/META-INF/maven/g/a/pom.properties")
		if !reflect.DeepEqual(res.Stats, want) || len(res.Packages) != want.Cataloged || len(res.Unidentified) != want.SkippedNoVersion || res.Unreadable != "" {
			t.Errorf("%q: %+v, want %+v and as many packages and named skips", body, res, want)
		}
	}
}

// A file whose read fails, whatever it stated before, is the one skip that
// is given for a file known unreadable from its size, and no package.
func TestReadUnpacked_AFailedReadIsUnreadable(t *testing.T) {
	const at = "x/META-INF/maven/g/a/pom.properties"
	r := io.MultiReader(strings.NewReader("groupId=g\nartifactId=a\nversion=1\n"), iotest.ErrReader(errors.New("gone")))
	want := StreamResult{Stats: cyclonedx.Stats{Components: 1, SkippedNoVersion: 1},
		Unidentified: []Unidentified{{Path: at, Reason: ReasonPomUnreadable}}}
	if got := NewScan().ReadUnpacked(r, at); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}
