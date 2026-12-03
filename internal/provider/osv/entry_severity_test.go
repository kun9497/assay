package osv

import "testing"

// QA 2026-12-03 C9: each entry keeps its own rating, and only its own.
func TestConvert_KeepsEachAffectedEntrysOwnSeverity(t *testing.T) {
	const (
		crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		low  = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	)
	rec := `{"id":"BIT-a","affected":[
	 {"package":{"name":"a","ecosystem":"Bitnami"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"severity":[{"type":"CVSS_V3","score":"` + low + `"},{"type":"CVSS_V3","score":"` + low + `"}]},
	 {"package":{"name":"b","ecosystem":"Bitnami"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"severity":[{"type":"CVSS_V3","score":"` + crit + `"}]},
	 {"package":{"name":"c","ecosystem":"Bitnami"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`
	got, ok, err := convert([]byte(rec), "Bitnami", &stats{}, nil)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	want := map[string]string{"a": low, "b": crit, "c": ""}
	for _, aff := range got.Affected {
		var score string
		if len(aff.Severity) > 0 {
			score = aff.Severity[0].Score
		}
		if score != want[aff.Name] || len(aff.Severity) > 1 {
			t.Errorf("%s: severity %v, want only %q", aff.Name, aff.Severity, want[aff.Name])
		}
	}
	// A record that rates itself leaves its entries unrated.
	rec = `{"id":"BIT-b","severity":[{"type":"CVSS_V3","score":"` + low + `"}],"affected":[
	 {"package":{"name":"a","ecosystem":"Bitnami"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"severity":[{"type":"CVSS_V3","score":"` + crit + `"}]}]}`
	got, _, _ = convert([]byte(rec), "Bitnami", &stats{}, nil)
	if len(got.Affected[0].Severity) != 0 {
		t.Errorf("an entry of a self-rated record kept %v", got.Affected[0].Severity)
	}
}
