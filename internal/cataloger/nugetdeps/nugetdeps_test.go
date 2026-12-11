package nugetdeps

import (
	"strings"
	"testing"
)

// One id listed twice is one package: ids are case-insensitive, and a
// fourth zero is the same release.
func TestCatalog_OneIdTwice(t *testing.T) {
	pkgs, stats, err := Catalog([]byte(`{"libraries":{
		"Newtonsoft.Json/12.0.1":{"type":"package"},
		"newtonsoft.json/12.0.1.0":{"type":"Package"},
		"Newtonsoft.Json/13.0.1":{"type":"package"},
		"Upper.Case/1.0.0":{"type":"Package"},
		"runtimepack./1.0.0":{"type":"runtimepack"},
		"/1.0.0":{"type":"package"},
		"NoVersion/":{"type":"package"}}}`), "app/App.deps.json")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pkgs {
		got = append(got, p.Name+"@"+p.Version)
	}
	if strings.Join(got, " ") != "Newtonsoft.Json@12.0.1 Newtonsoft.Json@13.0.1 Upper.Case@1.0.0" {
		t.Errorf("packages = %v", got)
	}
	if stats.Components != 6 || stats.Cataloged != 3 || stats.SkippedNoVersion != 3 {
		t.Errorf("stats = %+v, want 6 components, 3 cataloged, 3 skipped", stats)
	}
}

// The error names the file, not a hard-coded "deps.json".
func TestCatalog_ErrorNamesTheFile(t *testing.T) {
	_, _, err := Catalog([]byte(`[`), "srv/one/Zeta.deps.json")
	if err == nil || !strings.Contains(err.Error(), "srv/one/Zeta.deps.json") {
		t.Errorf("err = %v, want it to name srv/one/Zeta.deps.json", err)
	}
}
