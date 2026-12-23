package report

import "testing"

// resultFileURI takes the host's convention as an argument, so both are held
// on every CI leg.
func TestResultFileURI(t *testing.T) {
	const drive = `C:\work\app.jar`
	const driveURI = "file:///C:/work/app.jar"
	for _, tc := range []struct {
		name, path, file, target string
		windows                  bool
		want                     string
	}{
		{"the file", drive, drive, driveURI, true, driveURI},
		{"an entry in it", drive + "!BOOT-INF/lib/a b.jar", drive, driveURI, true, driveURI + "%21BOOT-INF/lib/a%20b.jar"},
		// An entry's name is the archive's own: a backslash in it is a letter.
		{"an entry with a backslash", `bin\app.jar!lib\x.jar`, `bin\app.jar`, "bin/app.jar", true, "bin/app.jar%21lib%5Cx.jar"},
		// A colon in a relative reference's first segment would be a scheme.
		{"an entry with a colon", `app.jar!a:b.jar`, `app.jar`, "app.jar", true, "app.jar%21a%3Ab.jar"},
		{"another file whose name starts the same", drive + "x", drive, driveURI, true, "C%3A%5Cwork%5Capp.jarx"},
		{"not a file target, a name that starts with the entry mark", "!x/go.mod", "", driveURI, true, "%21x/go.mod"},
		{"not a file target", "services/app/go.mod", "", driveURI, true, "services/app/go.mod"},
		// The target has no file URI every reader opens as this file: the
		// result keeps the location it had rather than losing it.
		{"no safe URI", `\\?\C:\d\app.jar.`, `\\?\C:\d\app.jar.`, "", true, "%5C%5C%3F%5CC%3A%5Cd%5Capp.jar."},
		// On any other host nothing changes, even where the run-level
		// results spell the path another way.
		{"posix", "//tmp/app.jar", "//tmp/app.jar", "file:////tmp/app.jar", false, "//tmp/app.jar"},
	} {
		if got := resultFileURI(tc.path, tc.file, tc.target, tc.windows); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
