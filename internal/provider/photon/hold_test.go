package photon

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider"
)

// runHold is runFetchProgress with Options.HoldWhenMissing chosen.
func runHold(t *testing.T, hold bool, script map[string][]int) (emitted int, calls func(string) int, err error) {
	t.Helper()
	defer fetchBackoffForTest()()
	srv, calls := scriptedServer(t, retryRows, script)
	defer srv.Close()
	p := New(Options{Majors: threeMajors, BaseURL: srv.URL + "/", HoldWhenMissing: hold})
	_, err = p.Fetch(context.Background(), func(advisory.Advisory) error {
		emitted++
		return nil
	})
	return emitted, calls, err
}

func always(status int) []int { return []int{status, status, status, status, status} }

func allGone() map[string][]int {
	return map[string][]int{"3.0": always(http.StatusNotFound), "4.0": always(http.StatusNotFound), "5.0": always(http.StatusNotFound)}
}

// with returns allGone with one major's script replaced.
func with(version string, script []int) map[string][]int {
	m := allGone()
	if script == nil {
		delete(m, version)
	} else {
		m[version] = script
	}
	return m
}

// D110 revised 2026-12-28. Every file "not found" on every request is the
// one state the provider offers to have held, and only when asked:
// dbcmd.Update reads provider.ErrHoldFromSeed off this error. One file that
// answers -- well or badly -- or one other answer among a file's three, and
// the build fails as it did.
func TestFetch_FeedNotFoundAsksToBeHeldOnlyWhenAllOfItIsGoneAndTheOperatorSaidSo(t *testing.T) {
	flaky := []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusNotFound, http.StatusNotFound, http.StatusNotFound}
	for _, tc := range []struct {
		name    string
		hold    bool
		script  map[string][]int
		want    bool
		errSays string
	}{
		{"every file gone, hold on", true, allGone(), true, "cve_data_photon5.0.json: 404 Not Found"},
		{"every file gone, hold off", false, allGone(), false, "cve_data_photon3.0.json: 404 Not Found"},
		{"first file answers", true, with("3.0", nil), false, "2 of 3 file(s) not found while the rest answered"},
		{"last file answers", true, with("5.0", nil), false, "2 of 3 file(s) not found while the rest answered"},
		{"only the first file gone", true, map[string][]int{"3.0": always(http.StatusNotFound)}, false, "1 of 3 file(s) not found while the rest answered"},
		{"a later file is cut short", true, with("4.0", always(statusTruncate)), false, "decode"},
		{"a later file is a server error", true, with("5.0", always(http.StatusServiceUnavailable)), false, "503"},
		{"a later file is 410", true, with("4.0", always(http.StatusGone)), false, "410"},
		{"a file was 503 twice before its 404", true, with("4.0", flaky), false, "cve_data_photon4.0.json: 404 Not Found"},
		{"bad request", true, with("3.0", always(http.StatusBadRequest)), false, "400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			emitted, _, err := runHold(t, tc.hold, tc.script)
			if err == nil {
				t.Fatal("Fetch succeeded; want an error")
			}
			if got := errors.Is(err, provider.ErrHoldFromSeed); got != tc.want {
				t.Errorf("errors.Is(err, ErrHoldFromSeed) = %v, want %v: %v", got, tc.want, err)
			}
			if !strings.Contains(err.Error(), tc.errSays) {
				t.Errorf("error does not say %q: %v", tc.errSays, err)
			}
			if emitted != 0 {
				t.Errorf("Fetch emitted %d record(s) before failing, want none", emitted)
			}
		})
	}
}

// The held error still says what the unheld one said: the address, the
// status and the attempt count, after the same three requests.
func TestFetch_HeldErrorKeepsTheAddressStatusAndAttempts(t *testing.T) {
	_, calls, err := runHold(t, true, allGone())
	if err == nil {
		t.Fatal("Fetch succeeded against a persistent 404; want an error")
	}
	if got := calls("4.0"); got != 3 {
		t.Errorf("the 4.0 path saw %d request(s), want exactly 3", got)
	}
	for _, want := range []string{"/cve_data_photon4.0.json: 404 Not Found", "after 3 attempts", "Photon OS:4"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err.Error(), want)
		}
	}
}
