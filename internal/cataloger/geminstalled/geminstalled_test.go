package geminstalled

import "testing"

// The forms a name or version takes in a specification, and which of them
// are the literals this reads.
func TestLiterals(t *testing.T) {
	for _, tc := range []struct {
		name, src, wantName, wantVersion string
	}{
		{"generated", "Gem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"2.2.3\"\nend\n", "rack", "2.2.3"},
		{"before RubyGems froze strings", "Gem::Specification.new do |s|\n  s.name = \"rack\"\n  s.version = \"2.2.3\"\n", "rack", "2.2.3"},
		{"another receiver, a frozen version, CRLF", "Gem::Specification.new do |spec|\r\n  spec.name = \"a-b_c\".freeze\r\n  spec.version = \"1.0.0.pre\".freeze\r\n", "a-b_c", "1.0.0.pre"},
		{"the first assignment of each", "  s.name = \"one\"\n  s.version = \"1\"\n  s.name = \"two\"\n  s.version = \"2\"\n", "one", "1"},
		{"RubyGems 1.3's quoting", "Gem::Specification.new do |s|\n  s.name = %q{rails}\n  s.version = \"2.3.5\"\n", "rails", "2.3.5"},
		{"both quoted that way", "  s.name = %q{a}\n  s.version = %q{1.0}\n", "a", "1.0"},
		{"a brace inside is not read", "  s.name = %q{a{b}c}\n  s.version = %q{1.0}\n", "", "1.0"},
		{"an interpolating quote is not a literal", "  s.name = %Q{a}\n  s.version = %{1.0}\n", "", ""},
		{"a constant", "  s.name = \"x\"\n  s.version = X::VERSION\n", "x", ""},
		{"a constructed version", "  s.name = \"x\"\n  s.version = Gem::Version.new(\"1.0\")\n", "x", ""},
		{"interpolation", "  s.name = \"x\"\n  s.version = \"1.#{PATCH}\"\n", "x", ""},
		{"single quotes are not what RubyGems writes", "  s.name = 'x'\n  s.version = '1.0'\n", "", ""},
		{"another attribute ending in name or version", "  s.rubygems_version = \"3.4.19\".freeze\n  s.metadata_name = \"x\"\n", "", ""},
		{"a comment is not an assignment", "# s.version = \"9.9.9\"\n  s.name = \"x\"\n", "x", ""},
		{"empty", "", "", ""},
	} {
		n, v := literals([]byte(tc.src))
		if n != tc.wantName || v != tc.wantVersion {
			t.Errorf("%s: literals = %q, %q; want %q, %q", tc.name, n, v, tc.wantName, tc.wantVersion)
		}
	}
}

func TestIsSpecification(t *testing.T) {
	for name, want := range map[string]bool{
		"usr/lib/ruby/gems/3.2.0/specifications/rack-2.2.3.gemspec":         true,
		"usr/lib/ruby/gems/3.2.0/specifications/default/uri-0.12.1.gemspec": true,
		"specifications/rack-2.2.3.gemspec":                                 true,
		"rack-2.2.3.gemspec":                                                false,
		"default/rack-2.2.3.gemspec":                                        false,
		"usr/lib/ruby/gems/3.2.0/gems/rack-2.2.3/rack.gemspec":              false,
		"usr/lib/ruby/gems/3.2.0/specifications/default/x/a.gemspec":        false,
		"usr/lib/ruby/gems/3.2.0/default/a.gemspec":                         false,
		"usr/lib/ruby/gems/3.2.0/specifications/rack-2.2.3.gemspec.bak":     false,
		"usr/lib/ruby/gems/3.2.0/specifications/.gemspec":                   false,
		"usr/lib/ruby/gems/3.2.0/specifications":                            false,
	} {
		if got := IsSpecification(name); got != want {
			t.Errorf("IsSpecification(%q) = %v, want %v", name, got, want)
		}
	}
}

// One gem recorded in a gem home's specifications and again in default is
// one component, not two with one cataloged.
func TestCatalog_OneGemInBothDirectoriesIsOneComponent(t *testing.T) {
	spec := []byte("  s.name = \"json\".freeze\n  s.version = \"2.6.3\"\n")
	pkgs, stats := Catalog(map[string][]byte{
		"usr/lib/ruby/gems/3.2.0/specifications/json-2.6.3.gemspec":         spec,
		"usr/lib/ruby/gems/3.2.0/specifications/default/json-2.6.3.gemspec": spec,
	})
	if len(pkgs) != 1 || len(pkgs[0].Locations) != 2 || stats.Components != 1 || stats.Cataloged != 1 {
		t.Errorf("packages %+v, stats %+v; want one package at two locations, one component", pkgs, stats)
	}
}
