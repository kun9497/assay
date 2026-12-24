package suse

import (
	"strings"
	"testing"
)

// SUSE names one product two ways: "SUSE Linux Enterprise Server 11
// SP4-LTSS" and, on SLES 11 alone, "... 11 SP4 LTSS". cve-2025-14524.json
// says curl is affected there with no fix, under the second name and no
// other this provider keys, and SLES 11.4 was reported clean. The delta path
// serves the document, so this runs what `db build` runs.
func TestFetch_AnLTSSNameWrittenWithASpace(t *testing.T) {
	const sp4 = "SUSE Linux Enterprise Server 11 SP4"
	for _, tc := range []struct {
		platform string
		key      string // "" where the name stays refused
	}{
		{sp4 + " LTSS", "SLES:11.SP4/curl"},
		{sp4 + "-LTSS", "SLES:11.SP4/curl"},
		{"SUSE Linux Enterprise Server 11 SP1 LTSS", "SLES:11.SP1/curl"},

		// Every other LTSS name D91 refuses, and each one's spaced form.
		{sp4 + " LTSS EXTREME CORE", ""},
		{sp4 + "-LTSS EXTREME CORE", ""},
		{"SUSE Linux Enterprise Server 12 SP3-LTSS-TERADATA", ""},
		{"SUSE Linux Enterprise Server 12 SP3 LTSS-TERADATA", ""},
		{"SUSE Linux Enterprise Server 12 SP3 LTSS TERADATA", ""},
		{"SLES-LTSS-TERADATA 15 SP2", ""},
		{"SUSE Linux Enterprise Server 12 SP5-LTSS Extended Security", ""},
		{"SUSE Linux Enterprise Server 12 SP5 LTSS Extended Security", ""},
		{"SUSE Linux Enterprise High Performance Computing 15 SP5-LTSS", ""},
		{"SUSE Linux Enterprise High Performance Computing 15 SP5 LTSS", ""},
		{"SUSE Linux Enterprise Server for SAP Applications 11 SP4 LTSS", ""},
		{sp4 + "  LTSS", ""},
		{sp4 + "LTSS", ""},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			const path = "2026/cve-2025-14524.json"
			s := serve(t, &feed{
				archive:         fixture(t, "archive.tar.bz2"),
				archiveModified: archiveBuilt2026,
				changes:         changesCSV([2]string{path, "2026-08-20T00:00:00Z"}),
				docs: map[string]string{path: docJSONForTest("CVE-2025-14524",
					[]string{tc.platform},
					map[string]string{"curl": "pkg:rpm/suse/curl@?upstream=curl.src.rpm"},
					nil, []string{tc.platform + ":curl"})},
			})
			advs, _, err := fetchAll(t, s)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, a := range advs {
				if a.ID != "SUSE-CVE-2025-14524" {
					continue
				}
				for key, aff := range affectedByName(a) {
					got += key
					if len(aff.Ranges) != 1 || len(aff.Ranges[0].Events) != 1 || aff.Ranges[0].Events[0].Introduced != "0" {
						t.Errorf("%s ranges = %+v, want the one open range", key, aff.Ranges)
					}
				}
			}
			if got != tc.key {
				t.Errorf("stored under %q, want %q", got, tc.key)
			}
		})
	}
}

// The spaced name is the same support channel, so what D91 and D149 decide
// between a release and its LTSS twin holds for it as well.
func TestConvert_AnLTSSNameWrittenWithASpaceKeepsTheTieBreak(t *testing.T) {
	const sp4 = "SUSE Linux Enterprise Server 11 SP4"
	packages := map[string]string{
		"openssl-0.9.8j-0.106.68.1": "pkg:rpm/suse/openssl@0.9.8j-0.106.68.1?upstream=openssl-0.9.8j-0.106.68.1.src.rpm",
		"curl":                      "pkg:rpm/suse/curl@?upstream=curl.src.rpm",
		"curl-7.37.0-70.66.1":       "pkg:rpm/suse/curl@7.37.0-70.66.1?upstream=curl-7.37.0-70.66.1.src.rpm",
		"curl-7.37.0-70.77.1":       "pkg:rpm/suse/curl@7.37.0-70.77.1?upstream=curl-7.37.0-70.77.1.src.rpm",
	}
	for _, tc := range []struct {
		name                  string
		recommended, affected []string
		want                  string // the fixed version of each range, "open" for one with none
		counted               int    // LTSSAffectedBesideHyphenFix
	}{
		{"a mainline fix shadows an LTSS affected",
			[]string{sp4 + ":curl-7.37.0-70.66.1"}, []string{sp4 + " LTSS:curl"}, "7.37.0-70.66.1", 0},
		{"an LTSS fix replaces a mainline affected",
			[]string{sp4 + " LTSS:curl-7.37.0-70.77.1"}, []string{sp4 + ":curl"}, "7.37.0-70.77.1", 0},
		// CVE-2021-22898: the fix under one spelling, "affected" under the
		// other. SUSE's page lists the build as released.
		{"the hyphenated name's fix stands against the spaced name's affected",
			[]string{sp4 + "-LTSS:curl-7.37.0-70.66.1"}, []string{sp4 + " LTSS:curl"}, "7.37.0-70.66.1", 1},
		// Another package's fix says nothing about curl.
		{"another package's fix",
			[]string{sp4 + "-LTSS:openssl-0.9.8j-0.106.68.1"}, []string{sp4 + " LTSS:curl"}, "open", 0},
		// Both statements under one name are both kept, whichever name.
		{"the hyphenated name on its own",
			[]string{sp4 + "-LTSS:curl-7.37.0-70.66.1"}, []string{sp4 + "-LTSS:curl"}, "7.37.0-70.66.1 open", 0},
		{"the spaced name on its own",
			[]string{sp4 + " LTSS:curl-7.37.0-70.66.1"}, []string{sp4 + " LTSS:curl"}, "7.37.0-70.66.1 open", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var st stats
			adv, ok := convert(buildDoc(t, "CVE-2031-1100", []string{sp4, sp4 + " LTSS", sp4 + "-LTSS"}, packages, tc.recommended, tc.affected, nil), &st)
			if !ok {
				t.Fatal("convert dropped the document")
			}
			var got []string
			for _, r := range affectedByName(adv)["SLES:11.SP4/curl"].Ranges {
				v := "open"
				if len(r.Events) == 2 {
					v = r.Events[1].Fixed
				}
				got = append(got, v)
			}
			if strings.Join(got, " ") != tc.want {
				t.Errorf("ranges %q, want %q", got, tc.want)
			}
			if st.LTSSAffectedBesideHyphenFix != tc.counted {
				t.Errorf("LTSSAffectedBesideHyphenFix = %d, want %d", st.LTSSAffectedBesideHyphenFix, tc.counted)
			}
		})
	}
	const line = "3 LTSS no-fix entries not stored because the product's other spelling carries the fix"
	if got := (stats{LTSSAffectedBesideHyphenFix: 3}).String(); !strings.Contains(got, line) {
		t.Errorf("stats.String() = %q, want it to contain %q", got, line)
	}
}
