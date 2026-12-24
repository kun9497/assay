package matcher

import "testing"

// The names a kernel signing template takes (D8 revised). The callers'
// tests are in internal/scancmd (deb_signed_kernel_test.go); these are the
// spellings. The amd64 and Ubuntu names are source names of Debian 12 and 13
// and Ubuntu 22.04 and 24.04 as measured on 2026-12-24; the arm64 and i386
// rows are the same template for architectures that were not measured.
func TestUnsignedKernelSource(t *testing.T) {
	for _, tc := range []struct {
		eco, source, want string
	}{
		// Debian: linux-signed<line>-<arch>.
		{"Debian:12", "linux-signed-amd64", "linux"},
		{"Debian:13", "linux-signed-arm64", "linux"},
		{"Debian:11", "linux-signed-i386", "linux"},
		{"Debian:12", "linux-signed-6.12-amd64", "linux-6.12"},
		// Ubuntu: linux-signed<flavour>, with no architecture.
		{"Ubuntu:22.04:LTS", "linux-signed", "linux"},
		{"Ubuntu:22.04:LTS", "linux-signed-hwe-6.8", "linux-hwe-6.8"},
		{"Ubuntu:24.04:LTS", "linux-signed-aws", "linux-aws"},
		{"Ubuntu:24.04:LTS", "linux-signed-azure-fde-6.14", "linux-azure-fde-6.14"},
		{"Ubuntu:22.04:LTS", "linux-signed-lowlatency-hwe-6.5", "linux-lowlatency-hwe-6.5"},

		// Not a kernel template.
		{"Ubuntu:22.04:LTS", "grub2-signed", ""},
		{"Ubuntu:22.04:LTS", "shim-signed", ""},
		{"Debian:12", "grub-efi-amd64-signed", ""},
		{"Ubuntu:24.04:LTS", "linux-main-signed-hwe-7.0", ""},
		{"Ubuntu:22.04:LTS", "linux-nvidia-tegra-igx-modules-signed", ""},
		{"Debian:12", "linux", ""},
		{"Ubuntu:22.04:LTS", "linux-signedness", ""}, // made up: the prefix alone is not the name
		// Debian's template always names an architecture.
		{"Debian:12", "linux-signed", ""},
		// The convention is these two distributions'.
		{"Alpine:v3.19", "linux-signed-amd64", ""},
		{"Rocky Linux:9", "linux-signed", ""},
		{"Echo", "linux-signed-amd64", ""},
	} {
		got, ok := unsignedKernelSource(tc.eco, tc.source)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("unsignedKernelSource(%q, %q) = %q, %v; want %q", tc.eco, tc.source, got, ok, tc.want)
		}
	}
}
