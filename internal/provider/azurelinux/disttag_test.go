package azurelinux

import "testing"

func TestDistTagRelease(t *testing.T) {
	for _, tt := range []struct {
		evr, want string
		ok        bool
	}{
		{"0:1.8.11-1.azl3", "3", true},
		{"0:1.3.2-30.cm2", "2", true},
		{"0:3.2.0.azl4-1.azl3", "3", true},
		{"0:3.2.0.azl2-1.cm2", "2", true},
		{"0:2023.05.07-1.cm2.azl3", "3", true},
		{"0:29.3.azl3", "3", true},
		{" 0:1.0-1.azl3\n", "3", true},
		{"0:1.0-1", "", false},
		{"0:1.0-1.azl", "", false},
		{"0:1.0-1.azl3x", "", false},
		{"0:1.0-1.el9", "", false},
	} {
		got, ok := distTagRelease(tt.evr)
		if got != tt.want || ok != tt.ok {
			t.Errorf("distTagRelease(%q) = %q, %v; want %q, %v", tt.evr, got, ok, tt.want, tt.ok)
		}
	}
}
