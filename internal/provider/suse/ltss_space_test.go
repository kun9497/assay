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
		{sp4 + " LTSS ", ""},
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
		// Where the release's own fix shadows both LTSS statements, that is
		// what is counted: the 67 are the pairs no mainline entry settles.
		{"a mainline fix is the shadow that is counted",
			[]string{sp4 + ":curl-7.37.0-70.66.1", sp4 + "-LTSS:curl-7.37.0-70.77.1"}, []string{sp4 + " LTSS:curl"}, "7.37.0-70.66.1", 0},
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

// cve-2013-4353.json calls openssl not affected on SLES 11 SP4 under the
// release's own name and under "11 SP4-LTSS", and affected under "11 SP4
// LTSS" alone. Read by itself the spaced name stored the package as affected
// at every version with no fix: 61 pairs of the archive, none of them
// reported while the name was refused.
func TestConvert_AnLTSSNameWrittenWithASpaceYieldsToNotAffected(t *testing.T) {
	const sp4 = "SUSE Linux Enterprise Server 11 SP4"
	const sp3LTSS = "SUSE Linux Enterprise Server 11 SP3-LTSS"
	packages := map[string]string{
		"openssl":                   "pkg:rpm/suse/openssl@?upstream=openssl.src.rpm",
		"openssl-0.9.8j-0.106.68.1": "pkg:rpm/suse/openssl@0.9.8j-0.106.68.1?upstream=openssl-0.9.8j-0.106.68.1.src.rpm",
		"curl":                      "pkg:rpm/suse/curl@?upstream=curl.src.rpm",
	}
	spaced := []string{sp4 + " LTSS:openssl"}
	for _, tc := range []struct {
		name                               string
		recommended, affected, notAffected []string
		want                               string // openssl's ranges on SLES:11.SP4: "" for no entry
		counted                            int    // LTSSAffectedBesideHyphenNotAffected
	}{
		{"both other names say not affected",
			nil, spaced, []string{sp4 + ":openssl", sp4 + "-LTSS:openssl"}, "", 1},
		{"the hyphenated name alone",
			nil, spaced, []string{sp4 + "-LTSS:openssl"}, "", 1},
		// The release and its support channel are two products. Only the
		// two spellings are one.
		{"the release's name alone",
			nil, spaced, []string{sp4 + ":openssl"}, "open", 0},
		{"another package",
			nil, spaced, []string{sp4 + "-LTSS:curl"}, "open", 0},
		{"another service pack",
			nil, spaced, []string{sp3LTSS + ":openssl"}, "open", 0},
		// One name saying both is not two names disagreeing.
		{"the spaced name says both",
			nil, spaced, []string{sp4 + " LTSS:openssl"}, "open", 0},
		{"the hyphenated name says both",
			nil, []string{sp4 + "-LTSS:openssl"}, []string{sp4 + "-LTSS:openssl"}, "open", 0},
		// As with the fix: what a mainline entry settles is counted there.
		{"a mainline fix is the shadow that is counted",
			[]string{sp4 + ":openssl-0.9.8j-0.106.68.1"}, spaced, []string{sp4 + "-LTSS:openssl"}, "0.9.8j-0.106.68.1", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var st stats
			// curl is affected under the release's own name in every row, so
			// the document always stores something and the rows differ in
			// openssl alone.
			adv, ok := convert(buildDocWith(t, "CVE-2031-1101", []string{sp4, sp4 + " LTSS", sp4 + "-LTSS", sp3LTSS}, packages,
				tc.recommended, append([]string{sp4 + ":curl"}, tc.affected...), tc.notAffected, nil), &st)
			if !ok {
				t.Fatal("convert dropped the document")
			}
			byName := affectedByName(adv)
			if _, kept := byName["SLES:11.SP4/curl"]; !kept {
				t.Errorf("the release's own curl entry is gone: %+v", adv.Affected)
			}
			var got []string
			for _, r := range byName["SLES:11.SP4/openssl"].Ranges {
				v := "open"
				if len(r.Events) == 2 {
					v = r.Events[1].Fixed
				}
				got = append(got, v)
			}
			if strings.Join(got, " ") != tc.want {
				t.Errorf("ranges %q, want %q", got, tc.want)
			}
			if st.LTSSAffectedBesideHyphenNotAffected != tc.counted {
				t.Errorf("LTSSAffectedBesideHyphenNotAffected = %d, want %d", st.LTSSAffectedBesideHyphenNotAffected, tc.counted)
			}
			if st.LTSSAffectedBesideHyphenFix != 0 {
				t.Errorf("LTSSAffectedBesideHyphenFix = %d, want 0: no row has a fix under the hyphenated name", st.LTSSAffectedBesideHyphenFix)
			}
		})
	}
	const line = "3 LTSS no-fix entries not stored because the product's other spelling carries the fix and 5 because it calls the package not affected"
	if got := (stats{LTSSAffectedBesideHyphenFix: 3, LTSSAffectedBesideHyphenNotAffected: 5}).String(); !strings.Contains(got, line) {
		t.Errorf("stats.String() = %q, want it to contain %q", got, line)
	}
}
