package photon

import "testing"

func TestDistTagMajor(t *testing.T) {
	for _, tt := range []struct {
		resVer, want string
		ok           bool
	}{
		{"1.20.2-10.ph5", "5", true},
		{"6.2.1-5.1.ph5", "5", true},
		{"3.0.8-1.ph4", "4", true},
		{"1.0.ph4-1.ph5", "5", true},
		{"1.22.7-2", "", false},
		{"1.0-1.ph", "", false},
		{"1.0-1.ph5x", "", false},
		{"NA", "", false},
	} {
		got, ok := distTagMajor(tt.resVer)
		if got != tt.want || ok != tt.ok {
			t.Errorf("distTagMajor(%q) = %q, %v; want %q, %v", tt.resVer, got, ok, tt.want, tt.ok)
		}
	}
}
