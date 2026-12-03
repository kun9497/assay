package pnpmlock

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// findMapValue sees through an alias on the map, the key and the value.
func TestFindMapValue_FollowsAliases(t *testing.T) {
	var doc yaml.Node
	src := "a: &v hello\nk: &k name\nm: &m {name: x}\nvia: *m\nbykey: {*k : y}\nval: *v\n"
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	if got := scalarValue(findMapValue(root, "val")); got != "hello" {
		t.Errorf("aliased value = %q, want hello", got)
	}
	if got := scalarValue(findMapValue(findMapValue(root, "via"), "name")); got != "x" {
		t.Errorf("value under an aliased map = %q, want x", got)
	}
	if got := scalarValue(findMapValue(findMapValue(root, "bykey"), "name")); got != "y" {
		t.Errorf("value under an aliased key = %q, want y", got)
	}
	if deref(nil) != nil {
		t.Error("deref(nil) is not nil")
	}
}
