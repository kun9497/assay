package fedora

import (
	"os"
	"strings"
	"testing"
)

// Koji's own answer, recorded 2026-12-28 for these six names in this order.
func TestReadKoji_ARecordedAnswer(t *testing.T) {
	data, err := os.ReadFile("testdata/koji-multicall.xml")
	if err != nil {
		t.Fatal(err)
	}
	asked := []string{"rubygem-rack-3.1.16-1.fc43", "s390utils-2.35.0-5.fc43", "vlc-3.0.23-11.fc45",
		"zlib-ng-2.2.4-3.fc43", "nosuchbuild-1-1.fc43", "bad"}
	got := map[string]int{}
	if err := readKoji(data, asked, got); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"rubygem-rack-3.1.16-1.fc43": 1, "s390utils-2.35.0-5.fc43": 2, "vlc-3.0.23-11.fc45": 1, "zlib-ng-2.2.4-3.fc43": 0}
	if len(got) != len(want) {
		t.Errorf("answers = %v, want %v", got, want)
	}
	for nvr, epoch := range want {
		if e, ok := got[nvr]; !ok || e != epoch {
			t.Errorf("%s = %d, %v; want %d", nvr, e, ok, epoch)
		}
	}

	// Asked in another order, no build takes a neighbour's epoch.
	asked[0], asked[1] = asked[1], asked[0]
	got = map[string]int{}
	if err := readKoji(data, asked, got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[asked[0]] != 0 || got[asked[1]] != 0 {
		t.Errorf("answers out of step = %v, want only the two still in step", got)
	}
}

func TestReadKoji_WhatIsNoAnswer(t *testing.T) {
	list := func(s string) string {
		return "<methodResponse><params><param><value><array><data>" + s + "</data></array></value></param></params></methodResponse>"
	}
	build := func(state, epoch string) string {
		return "<value><array><data><value><struct><member><name>nvr</name><value><string>a-1-1</string></value></member>" +
			"<member><name>state</name><value><int>" + state + "</int></value></member>" + epoch + "</struct></value></data></array></value>"
	}
	epoch := func(v string) string { return "<member><name>epoch</name><value>" + v + "</value></member>" }
	for _, tc := range []struct{ name, body, err string }{
		{"a challenge page", "<html><body>Making sure you're not a bot!</body></html>", "decode"},
		{"a fault", "<methodResponse><fault><value><struct><member><name>faultString</name><value><string>offline</string></value></member></struct></value></fault></methodResponse>", "offline"},
		{"fewer elements than asked", list(""), "one element for each build"},
		{"a cut answer", list(build("1", epoch("<int>1</int>")))[:200], "decode"},
		{"a failed build", list(build("3", epoch("<int>1</int>"))), ""},
		{"no epoch member", list(build("1", "")), ""},
		{"an epoch of another type", list(build("1", epoch("<string>1</string>"))), ""},
		{"a negative epoch", list(build("1", epoch("<int>-1</int>"))), ""},
	} {
		got := map[string]int{}
		err := readKoji([]byte(tc.body), []string{"a-1-1"}, got)
		if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: error %v, want %q", tc.name, err, tc.err)
		}
		if len(got) != 0 {
			t.Errorf("%s: answers %v, want none", tc.name, got)
		}
	}
}
