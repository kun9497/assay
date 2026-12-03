package nugetlock

import "testing"

// A project reference is one component across frameworks whatever case each
// framework spells its name in, the same id rule a resolved package gets.
func TestParse_ProjectReferenceDedupIgnoresCase(t *testing.T) {
	path := write(t, `{"dependencies": {
  "net6.0": {"My.Project": {"type": "Project"}},
  "net7.0": {"my.project": {"type": "Project"}}}}`)
	_, stats, err := Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if stats.Components != 1 || stats.SkippedNoVersion != 1 {
		t.Errorf("stats = %+v, want one project reference counted once", stats)
	}
}

// sameRelease: NuGet equality, not string equality, and an unreadable
// version only ever equals itself.
func TestSameRelease(t *testing.T) {
	for _, tt := range []struct {
		seen []string
		v    string
		want bool
	}{
		{nil, "1.0.0", false},
		{[]string{"1.0.0"}, "1.0.0", true},
		{[]string{"1.0.0"}, "1.0.0.0", true},
		{[]string{"1.0.1"}, "1.0.01", true},
		{[]string{"1.0.0-BETA"}, "1.0.0-beta", true},
		{[]string{"1.0.0"}, "1.0.0.1", false},
		{[]string{"1.0.0", "2.0.0"}, "2.0.0.0", true},
		{[]string{"not a version"}, "not a version", true},
		{[]string{"not a version"}, "1.0.0", false},
	} {
		if got := sameRelease(tt.seen, tt.v); got != tt.want {
			t.Errorf("sameRelease(%v, %q) = %v, want %v", tt.seen, tt.v, got, tt.want)
		}
	}
}
