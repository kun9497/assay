package poetrylock

import (
	"strings"
	"testing"
)

// QA E3: poetry.lock's lines come from tomlblock.Lines, and its headers are
// named by tomlblock.Header, so each spelling TOML gives [[package]] and
// [package.source] is read as that table.
func TestParse_HeaderSpellingsAndComments(t *testing.T) {
	p := write(t, `[[package]] # locked
name = "requests" # its name
version = "2.20.0"

[ "package" . source ]
type = "git" # a fork

[[ package ]]
name = "urllib3"
version = "1.24.1"
`)
	pkgs, stats, skipped, err := Parse(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "urllib3" || pkgs[0].Version != "1.24.1" {
		t.Errorf("packages = %+v, want urllib3 1.24.1 alone", pkgs)
	}
	if stats.Components != 2 || len(skipped) != 1 || skipped[0].Name != "requests" {
		t.Errorf("stats = %+v, skipped = %+v; want requests counted as a git source", stats, skipped)
	}
}

// A file tomlblock cannot follow, and a header it cannot name, are errors
// that say why - not "no [[package]] blocks", and not a shorter list.
func TestParse_WhatTOMLCannotFollowIsAnError(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{"[[package]]\nname = \"a\"\nversion = \"1\"\ndescription = \"\"\"open\n", "never closed"},
		{"[[package]]\nname = \"a\"\nversion = \"1\"\n[[package]] x\nname = \"b\"\nversion = \"2\"\n", "not one this reader can name"},
	} {
		p := write(t, tc.body)
		pkgs, _, _, err := Parse(p)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), p) {
			t.Errorf("Parse = %+v, %v; want an error naming %s and %q", pkgs, err, p, tc.want)
		}
	}
}
