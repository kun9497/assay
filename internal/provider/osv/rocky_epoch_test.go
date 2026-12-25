package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// epochFetch serves the archives given, each a list of records, fetches the
// families in the order given, and returns every Rocky bound stored, as
// "name bound", with the build log.
func epochFetch(t *testing.T, families []string, archives map[string][]string) (bounds []string, log string) {
	t.Helper()
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		files := map[string]string{}
		for _, rec := range archives[strings.Split(r.URL.Path, "/")[1]] {
			var id struct{ ID string }
			if err := json.Unmarshal([]byte(rec), &id); err != nil {
				t.Error(err)
			}
			files[id.ID+".json"] = rec
		}
		w.Write(zipWith(t, files))
	}))
	defer srv.Close()
	var out bytes.Buffer
	_, err := New(families, srv.URL).WithProgress(&out).Fetch(context.Background(), func(a advisory.Advisory) error {
		for _, aff := range a.Affected {
			if !strings.HasPrefix(aff.Ecosystem, "Rocky Linux:") {
				continue
			}
			for _, r := range aff.Ranges {
				for _, ev := range r.Events {
					for _, v := range []string{ev.Introduced, ev.Fixed, ev.LastAffected} {
						if v != "" && v != "0" {
							bounds = append(bounds, aff.Name+" "+v)
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Each archive once: the epochs come out of the read the build makes anyway.
	if len(asked) != len(families) {
		t.Errorf("requests = %v, want one for each of %v", asked, families)
	}
	slices.Sort(bounds)
	return bounds, out.String()
}

// When a bound is given AlmaLinux's epoch, and when it is left as published.
// The log's five counts are held on every row.
func TestFetch_ARockyBoundTakesTheEpochAlmaLinuxStates(t *testing.T) {
	const title = "Moderate: security update"
	rocky := func(major string, entries ...[2]string) string {
		return titledRecord(t, "RLSA-2031:0001", "Rocky Linux:"+major, title, entries)
	}
	alma := func(id, major string, entries ...[2]string) string {
		return titledRecord(t, id, "AlmaLinux:"+major, title, entries)
	}
	// An AlmaLinux record of el8 whose title names the sources it is for.
	of := func(id, sources string, entries ...[2]string) string {
		return titledRecord(t, id, "AlmaLinux:8", "Low: "+sources+" security, bug fix, and enhancement update", entries)
	}
	for _, tc := range []struct {
		name  string
		rocky string
		alma  []string
		want  []string
		// repaired, stated, disagree, unknown, of those with an epoch above 0
		counts [5]int
	}{
		{"the package of that name, in another record of the major",
			rocky("8", [2]string{"qemu-kvm", "5:4.2.0-48.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"qemu-kvm", "15:6.2.0-1.el8"})},
			[]string{"qemu-kvm 15:4.2.0-48.el8"}, [5]int{1, 0, 0, 0, 0}},
		{"a bug-fix advisory states epochs too",
			rocky("8", [2]string{"libpcap", "4:1.9.1-5.el8"}),
			[]string{alma("ALBA-2030:0009", "8", [2]string{"libpcap", "14:1.9.1-4.el8"}),
				alma("ALSA-2030:0010", "8", [2]string{"zlib", "1.2.11-1.el8"})},
			[]string{"libpcap 14:1.9.1-5.el8"}, [5]int{1, 0, 0, 0, 0}},
		{"an epoch lost to 0",
			rocky("8", [2]string{"tiered", "0:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"tiered", "20:1.0-1.el8"})},
			[]string{"tiered 20:1.0-1.el8"}, [5]int{1, 0, 0, 0, 0}},
		{"a bound that kept its two digits",
			rocky("8", [2]string{"bind", "32:9.11.36-3.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"bind", "32:9.11.36-3.el8"})},
			[]string{"bind 32:9.11.36-3.el8"}, [5]int{}},
		{"a bound that states no epoch",
			rocky("8", [2]string{"bind", "9.11.36-3.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"bind", "20:9.11.36-3.el8"})},
			[]string{"bind 9.11.36-3.el8"}, [5]int{}},
		{"AlmaLinux at the same single digit",
			rocky("8", [2]string{"vim", "2:8.0.1763-19.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"vim", "2:8.0.1763-19.el8"})},
			[]string{"vim 2:8.0.1763-19.el8"}, [5]int{0, 1, 0, 0, 0}},
		{"AlmaLinux at none, which is 0",
			rocky("8", [2]string{"curl", "0:7.61.1-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"curl", "7.61.1-1.el8"})},
			[]string{"curl 0:7.61.1-1.el8"}, [5]int{0, 1, 0, 0, 0}},
		{"AlmaLinux at both the digit and an epoch ending in it",
			rocky("8", [2]string{"both", "2:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"both", "2:1.0-1.el8"}),
				alma("ALSA-2030:0010", "8", [2]string{"both", "32:1.1-1.el8"})},
			[]string{"both 2:1.0-1.el8"}, [5]int{0, 1, 0, 0, 0}},
		{"AlmaLinux at two epochs ending in the digit",
			rocky("8", [2]string{"twice", "2:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"twice", "12:1.0-1.el8"}),
				alma("ALSA-2030:0010", "8", [2]string{"twice", "32:1.1-1.el8"})},
			[]string{"twice 2:1.0-1.el8"}, [5]int{0, 0, 1, 0, 0}},
		{"AlmaLinux at an epoch that does not end in the digit",
			rocky("8", [2]string{"conmon", "2:2.1.4-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"conmon", "13:2.1.4-1.el8"})},
			[]string{"conmon 2:2.1.4-1.el8"}, [5]int{0, 0, 1, 0, 0}},
		{"AlmaLinux at three digits, which is another loss",
			rocky("8", [2]string{"third", "2:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"third", "102:1.0-1.el8"})},
			[]string{"third 2:1.0-1.el8"}, [5]int{0, 0, 1, 0, 0}},
		{"another major's epoch is not this one's",
			rocky("9", [2]string{"qemu-kvm", "5:4.2.0-48.el9"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"qemu-kvm", "15:4.2.0-48.el8"})},
			[]string{"qemu-kvm 5:4.2.0-48.el9"}, [5]int{0, 0, 0, 1, 1}},
		{"a source name, by the binaries of its version",
			rocky("8", [2]string{"dhcp", "2:4.3.6-44.el8_4.1"}),
			[]string{of("ALEA-2030:0009", "dhcp", [2]string{"dhcp-client", "12:4.3.6-47.el8"}, [2]string{"dhcp-libs", "12:4.3.6-47.el8"}),
				alma("ALSA-2030:0010", "8", [2]string{"zlib", "1.2.11-1.el8"})},
			[]string{"dhcp 12:4.3.6-44.el8_4.1"}, [5]int{1, 0, 0, 0, 0}},
		{"a source name of two parts, by a binary of three",
			rocky("8", [2]string{"python-thing", "2:4.3.6-44.el8"}),
			[]string{of("ALSA-2030:0009", "python-thing", [2]string{"python-thing-libs", "12:4.3.6-47.el8"})},
			[]string{"python-thing 12:4.3.6-44.el8"}, [5]int{1, 0, 0, 0, 0}},
		{"a source name among several in the title, by a longer binary name",
			rocky("8", [2]string{"dhcp", "2:4.3.6-44.el8"}),
			[]string{of("ALSA-2030:0009", "bind, dhcp, zlib", [2]string{"dhcp-client-libs", "12:4.3.6-47.el8"})},
			[]string{"dhcp 12:4.3.6-44.el8"}, [5]int{1, 0, 0, 0, 0}},
		{"a name-* package of a source the title does not say is this one",
			rocky("8", [2]string{"foo", "2:1.0-1.el8"}),
			[]string{of("ALSA-2030:0009", "foo-bar", [2]string{"foo-bar", "12:1.0-1.el8"}, [2]string{"foo-bar-libs", "12:1.0-1.el8"})},
			[]string{"foo 2:1.0-1.el8"}, [5]int{0, 0, 0, 1, 1}},
		{"the packages of the other source in the title",
			rocky("8", [2]string{"foo", "2:1.0-1.el8"}),
			[]string{of("ALSA-2030:0009", "foo and foo-bar", [2]string{"foo-bar", "12:1.0-1.el8"}, [2]string{"foo-bar-libs", "12:1.0-1.el8"})},
			[]string{"foo 2:1.0-1.el8"}, [5]int{0, 0, 0, 1, 1}},
		{"the package itself before its name-* packages",
			rocky("8", [2]string{"foo", "2:1.0-1.el8"}),
			[]string{of("ALSA-2030:0009", "foo", [2]string{"foo", "12:0.9-1.el8"}, [2]string{"foo-libs", "32:1.0-1.el8"})},
			[]string{"foo 12:1.0-1.el8"}, [5]int{1, 0, 0, 0, 0}},
		{"binaries of another version say nothing",
			rocky("8", [2]string{"dhcp", "2:4.3.6-44.el8"}),
			[]string{of("ALSA-2030:0009", "dhcp", [2]string{"dhcp-client", "12:4.4.2-1.el8"})},
			[]string{"dhcp 2:4.3.6-44.el8"}, [5]int{0, 0, 0, 1, 1}},
		{"a name that only starts alike says nothing",
			rocky("8", [2]string{"dhcp", "2:4.3.6-44.el8"}),
			[]string{of("ALSA-2030:0009", "dhcp", [2]string{"dhcpcd", "12:4.3.6-44.el8"})},
			[]string{"dhcp 2:4.3.6-44.el8"}, [5]int{0, 0, 0, 1, 1}},
		{"a debug package, by the package built with it",
			rocky("8", [2]string{"libpcap-debuginfo", "4:1.9.1-5.el8"}, [2]string{"libpcap", "4:1.9.1-5.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"libpcap", "14:1.9.1-5.el8"})},
			[]string{"libpcap 14:1.9.1-5.el8", "libpcap-debuginfo 14:1.9.1-5.el8"}, [5]int{2, 0, 0, 0, 0}},
		{"not by a package of another build",
			rocky("8", [2]string{"other-debuginfo", "4:2.0-1.el8"}, [2]string{"libpcap", "4:1.9.1-5.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"libpcap", "14:1.9.1-5.el8"})},
			[]string{"libpcap 14:1.9.1-5.el8", "other-debuginfo 4:2.0-1.el8"}, [5]int{1, 0, 0, 1, 1}},
		{"nor when a package of the build has the digit itself",
			rocky("8", [2]string{"x-debuginfo", "4:1.0-1.el8"}, [2]string{"x", "4:1.0-1.el8"}, [2]string{"y", "4:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"x", "14:1.0-1.el8"}, [2]string{"y", "4:1.0-1.el8"})},
			[]string{"x 14:1.0-1.el8", "x-debuginfo 4:1.0-1.el8", "y 4:1.0-1.el8"}, [5]int{1, 1, 0, 1, 1}},
		{"a bound whose epoch is no number",
			rocky("8", [2]string{"garbled", "x:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"garbled", "32:1.0-1.el8"})},
			[]string{"garbled x:1.0-1.el8"}, [5]int{}},
		{"an AlmaLinux epoch that is no number says nothing",
			rocky("8", [2]string{"garbled", "0:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"garbled", "x:1.0-1.el8"}, [2]string{"zlib", "1.2.11-1.el8"})},
			[]string{"garbled 0:1.0-1.el8"}, [5]int{0, 0, 0, 1, 0}},
		{"nothing to go by, at epoch 0",
			rocky("8", [2]string{"alone", "0:1.0-1.el8"}),
			[]string{alma("ALSA-2030:0009", "8", [2]string{"zlib", "1.2.11-1.el8"})},
			[]string{"alone 0:1.0-1.el8"}, [5]int{0, 0, 0, 1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archives := map[string][]string{"Rocky Linux": {tc.rocky}, "AlmaLinux": tc.alma}
			got, log := epochFetch(t, []string{"Rocky Linux", "AlmaLinux"}, archives)
			if !slices.Equal(got, tc.want) {
				t.Errorf("stored %q, want %q", got, tc.want)
			}
			// The same with the two listed the other way round.
			if got, _ := epochFetch(t, []string{"AlmaLinux", "Rocky Linux"}, archives); !slices.Equal(got, tc.want) {
				t.Errorf("AlmaLinux listed first: stored %q, want %q", got, tc.want)
			}
			c := tc.counts
			want := (&rockyEpochs{byName: map[[2]string][]int{{}: {0}}, bounds: c[0] + c[1] + c[2] + c[3],
				repaired: c[0], stated: c[1], disagree: c[2], unknown: c[3], unknownNonzero: c[4]}).String()
			if !strings.Contains(log, "osv: "+want+"\n") {
				t.Errorf("log = %q\nwant the line %q", log, want)
			}
		})
	}
}

// One record for two majors whose builds share a version-release, there being
// no dist tag in it: the package AlmaLinux names on el8 says nothing of el9's.
func TestFetch_ARockyBuildIsOfOneMajor(t *testing.T) {
	rocky := `{"id":"RLSA-2031:0001","affected":[
	 {"package":{"name":"x","ecosystem":"Rocky Linux:8"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4:1.0-1"}]}]},
	 {"package":{"name":"x-debuginfo","ecosystem":"Rocky Linux:9"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4:1.0-1"}]}]}]}`
	got, _ := epochFetch(t, []string{"Rocky Linux", "AlmaLinux"}, map[string][]string{"Rocky Linux": {rocky},
		"AlmaLinux": {titledRecord(t, "ALSA-2030:0009", "AlmaLinux:8", "Moderate: x security update", [][2]string{{"x", "14:1.0-1"}})}})
	if want := []string{"x 14:1.0-1", "x-debuginfo 4:1.0-1"}; !slices.Equal(got, want) {
		t.Errorf("stored %q, want %q", got, want)
	}
}

// The line itself, once, with five numbers that cannot stand for each other.
func TestRockyEpochs_LogLine(t *testing.T) {
	e := rockyEpochs{byName: map[[2]string][]int{{}: {0}}, bounds: 100, repaired: 11, stated: 53, disagree: 7, unknown: 29, unknownNonzero: 13}
	want := "rocky epochs: 11 of 100 bound(s) with a one-digit epoch given the two-digit epoch AlmaLinux states; left as published: " +
		"53 at the epoch AlmaLinux states, 7 at another, 29 AlmaLinux does not name (13 with an epoch above 0)"
	if got := e.String(); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// A withdrawn AlmaLinux record states nothing, and the other two kinds of
// bound are repaired as a fix is.
func TestFetch_RockyEpochsOfOtherBoundsAndWithdrawnRecords(t *testing.T) {
	rocky := `{"id":"RLSA-2031:0001","affected":[{"package":{"name":"bind","ecosystem":"Rocky Linux:9"},"ranges":[
	 {"type":"ECOSYSTEM","events":[{"introduced":"2:9.0-1.el9"},{"last_affected":"2:9.1-1.el9"}]}]}]}`
	alma := `{"id":"ALSA-2030:0001","affected":[{"package":{"name":"bind","ecosystem":"AlmaLinux:9"},"ranges":[
	 {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"last_affected":"32:9.1-1.el9"}]}]}]}`
	gone := `{"id":"ALSA-2030:0002","withdrawn":"2030-01-01T00:00:00Z","affected":[{"package":{"name":"bind","ecosystem":"AlmaLinux:9"},"ranges":[
	 {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:9.1-1.el9"}]}]}]}`
	got, _ := epochFetch(t, []string{"Rocky Linux", "AlmaLinux"},
		map[string][]string{"Rocky Linux": {rocky}, "AlmaLinux": {alma, gone}})
	if want := []string{"bind 32:9.0-1.el9", "bind 32:9.1-1.el9"}; !slices.Equal(got, want) {
		t.Errorf("stored %q, want %q", got, want)
	}
}

// A build narrowed to Rocky has nothing to compare with. It changes nothing
// and says that it did not look, which is not "nothing found".
func TestFetch_RockyWithoutAlmaLinuxIsSaidToBeUnchecked(t *testing.T) {
	got, log := epochFetch(t, []string{"Rocky Linux"}, map[string][]string{"Rocky Linux": {
		titledRecord(t, "RLSA-2031:0001", "Rocky Linux:9", "Moderate: x", [][2]string{{"bind", "2:9.16.23-5.el9_1"}})}})
	if want := []string{"bind 2:9.16.23-5.el9_1"}; !slices.Equal(got, want) {
		t.Errorf("stored %q, want %q", got, want)
	}
	if want := "osv: rocky epochs: AlmaLinux's archive is not in this build, so none of 1 bound(s) could be checked"; !strings.Contains(log, want) {
		t.Errorf("log = %q, want it to contain %q", log, want)
	}
	// And a build without Rocky says nothing about it.
	_, log = epochFetch(t, []string{"AlmaLinux"}, map[string][]string{"AlmaLinux": {
		titledRecord(t, "ALSA-2031:0001", "AlmaLinux:9", "Moderate: x", [][2]string{{"bind", "32:9.16.23-5.el9_1"}})}})
	if strings.Contains(log, "rocky epochs") {
		t.Errorf("log = %q, want no line about Rocky", log)
	}
}
