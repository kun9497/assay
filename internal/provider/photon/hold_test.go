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

// D110 revised 2026-12-28. A file that stays "not found" through every
// attempt is the one failure the provider offers to have held, and only
// when asked: dbcmd.Update reads provider.ErrHoldFromSeed off this error.
func TestFetch_FileNotFoundAsksToBeHeldOnlyWhenTheOperatorSaidSo(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hold   bool
		script map[string][]int
		want   bool
	}{
		{"first file gone, hold on", true, map[string][]int{"3.0": always(http.StatusNotFound)}, true},
		{"last file gone, hold on", true, map[string][]int{"5.0": always(http.StatusNotFound)}, true},
		{"first file gone, hold off", false, map[string][]int{"3.0": always(http.StatusNotFound)}, false},
		{"server error, hold on", true, map[string][]int{"3.0": always(http.StatusServiceUnavailable)}, false},
		{"bad request, hold on", true, map[string][]int{"3.0": always(http.StatusBadRequest)}, false},
		{"gone 410, hold on", true, map[string][]int{"3.0": always(http.StatusGone)}, false},
		{"cut short, hold on", true, map[string][]int{"3.0": always(statusTruncate)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			emitted, _, err := runHold(t, tc.hold, tc.script)
			if err == nil {
				t.Fatal("Fetch succeeded; want an error")
			}
			if got := errors.Is(err, provider.ErrHoldFromSeed); got != tc.want {
				t.Errorf("errors.Is(err, ErrHoldFromSeed) = %v, want %v: %v", got, tc.want, err)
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
	_, calls, err := runHold(t, true, map[string][]int{"4.0": always(http.StatusNotFound)})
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
