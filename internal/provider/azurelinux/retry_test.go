package azurelinux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// noBackoff replaces the pause between attempts for one test and returns the
// attempts it was asked to pause after.
func noBackoff(t *testing.T) *[]int {
	t.Helper()
	orig := fetchBackoff
	t.Cleanup(func() { fetchBackoff = orig })
	asked := &[]int{}
	fetchBackoff = func(attempt int) time.Duration {
		*asked = append(*asked, attempt)
		return 0
	}
	return asked
}

func retryDoc() string {
	o := &ovalBuilder{}
	return o.doc("2026-08-27T13:07:55.105138033Z",
		definitionXML("1", "foo fix", "CVE-2026-1", "", "Medium", o.fixedCriterion("foo", "0:1.0-1")))
}

// flakyServer answers the first `failures` requests with fail and every later
// one with the document.
func flakyServer(t *testing.T, failures int32, fail http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	doc := retryDoc()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= failures {
			fail(w, r)
			return
		}
		io.WriteString(w, doc)
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func answer(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }
}

func hangUp(w http.ResponseWriter, r *http.Request) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		conn.Close()
	}
}

// cutShort declares more than it sends. What it does send is longer than the
// real document and is not XML, so bytes of it left in the spool file, before
// or after the next attempt's, fail the parse.
func cutShort(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Length", "1000000")
	io.WriteString(w, strings.Repeat("<cut", 25000))
}

func fetchIDs(ctx context.Context, p *Provider) ([]string, error) {
	var ids []string
	_, err := p.Fetch(ctx, func(a advisory.Advisory) error {
		ids = append(ids, a.ID)
		return nil
	})
	return ids, err
}

// One transient failure on the LAST file ended a build that had run for
// 1h28m. The whole Fetch must now give what an undisturbed one gives.
func TestFetch_RetriesATransientFailure(t *testing.T) {
	for _, tt := range []struct {
		name string
		fail http.HandlerFunc
	}{
		{"connection closed before an answer", hangUp},
		{"503", answer(http.StatusServiceUnavailable)},
		{"429", answer(http.StatusTooManyRequests)},
		{"body cut short", cutShort},
	} {
		t.Run(tt.name, func(t *testing.T) {
			noBackoff(t)
			steady := serveDoc(t, retryDoc())
			defer steady.Close()
			flaky, hits := flakyServer(t, 1, tt.fail)

			var progress strings.Builder
			ids, err := fetchIDs(context.Background(),
				New(Options{AZL3URL: steady.URL, Mariner2URL: flaky.URL, Progress: &progress}))
			if err != nil {
				t.Fatalf("Fetch: %v -- a transient failure was not retried", err)
			}
			if got := strings.Join(ids, " "); got != "AZURELINUX-3-1 AZURELINUX-2-1" {
				t.Errorf("emitted %q, want both files' advisories once each", got)
			}
			if got := hits.Load(); got != 2 {
				t.Errorf("server saw %d requests, want 2", got)
			}
			if got := strings.Count(progress.String(), "retrying (attempt 2 of 3)"); got != 1 {
				t.Errorf("progress states the retry %d times, want 1: %q", got, progress.String())
			}
		})
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// handshakeTimeout has the shape of net/http's own unexported error, the one
// a real build failed on.
type handshakeTimeout struct{}

func (handshakeTimeout) Error() string   { return "net/http: TLS handshake timeout" }
func (handshakeTimeout) Timeout() bool   { return true }
func (handshakeTimeout) Temporary() bool { return true }

// A timeout of one request is transient while the build itself has not been
// told to stop -- also when it reads as context.DeadlineExceeded, as
// http.Client's own timeout does.
func TestFetch_RetriesARequestTimeout(t *testing.T) {
	for _, cause := range []error{handshakeTimeout{}, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			noBackoff(t)
			srv := serveDoc(t, retryDoc())
			defer srv.Close()
			p := New(Options{AZL3URL: srv.URL, Mariner2URL: srv.URL})
			calls := 0
			p.client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
				if calls++; calls == 1 {
					return nil, cause
				}
				return http.DefaultTransport.RoundTrip(r)
			})
			if _, err := fetchIDs(context.Background(), p); err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if calls != 3 {
				t.Errorf("%d requests, want 3 (one failure, one per file)", calls)
			}
		})
	}
}

// A file that stays unavailable still fails the build, after exactly
// fetchAttempts requests, naming the URL and the cause.
func TestFetch_GivesUpAfterFetchAttempts(t *testing.T) {
	for _, tt := range []struct {
		name, cause string
		fail        http.HandlerFunc
	}{
		{"status", "503 Service Unavailable", answer(http.StatusServiceUnavailable)},
		{"cut body", io.ErrUnexpectedEOF.Error(), cutShort},
	} {
		t.Run(tt.name, func(t *testing.T) {
			asked := noBackoff(t)
			srv, hits := flakyServer(t, 1000, tt.fail)
			ids, err := fetchIDs(context.Background(), New(Options{AZL3URL: srv.URL, Mariner2URL: srv.URL}))
			if err == nil {
				t.Fatal("Fetch: no error from a file that never arrived")
			}
			if len(ids) != 0 {
				t.Errorf("emitted %v from a file that never arrived", ids)
			}
			for _, want := range []string{srv.URL, tt.cause, "after 3 attempts"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not state %q", err, want)
				}
			}
			if got := hits.Load(); got != 3 {
				t.Errorf("server saw %d requests, want 3", got)
			}
			if got := fmt.Sprint(*asked); got != "[1 2]" {
				t.Errorf("paused after attempts %s, want [1 2]", got)
			}
		})
	}
}

func TestFetch_DoesNotRetryAPermanentStatus(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusGone} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			noBackoff(t)
			srv, hits := flakyServer(t, 1, answer(status))
			_, err := fetchIDs(context.Background(), New(Options{AZL3URL: srv.URL, Mariner2URL: srv.URL}))
			if err == nil {
				t.Fatalf("Fetch: no error for a %d", status)
			}
			if got := hits.Load(); got != 1 {
				t.Errorf("server saw %d requests, want 1", got)
			}
		})
	}
}

// Cancelled during a request, the build stops without a pause; cancelled
// during the pause, it stops without waiting the pause out.
func TestFetch_StopsOnCancellation(t *testing.T) {
	t.Run("during the request", func(t *testing.T) {
		asked := noBackoff(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p := New(Options{AZL3URL: "http://azl3.invalid", Mariner2URL: "http://m2.invalid"})
		calls := 0
		p.client.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
			calls++
			cancel()
			return nil, ctx.Err()
		})
		_, err := fetchIDs(ctx, p)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if calls != 1 || len(*asked) != 0 {
			t.Errorf("%d requests and %d pauses, want 1 and 0", calls, len(*asked))
		}
	})
	t.Run("during the pause", func(t *testing.T) {
		noBackoff(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fetchBackoff = func(int) time.Duration {
			cancel()
			return time.Hour
		}
		srv, hits := flakyServer(t, 1000, answer(http.StatusServiceUnavailable))
		var progress strings.Builder
		_, err := fetchIDs(ctx, New(Options{AZL3URL: srv.URL, Mariner2URL: srv.URL, Progress: &progress}))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		// The failure it was waiting after is the one worth reading.
		if err == nil || !strings.Contains(err.Error(), "503 Service Unavailable") {
			t.Errorf("err = %v, want it to name the 503 that came before the pause", err)
		}
		if strings.Contains(progress.String(), "retrying") {
			t.Errorf("progress announces an attempt that was not made: %q", progress.String())
		}
		if got := hits.Load(); got != 1 {
			t.Errorf("server saw %d requests, want 1", got)
		}
	})
}

// A full disk arrives under status 200, as a cut body does, and is not the
// network's doing. Fetch cannot be made to meet one portably.
func TestRetryable_ASpoolWriteFailureIsNotTransient(t *testing.T) {
	full := fmt.Errorf("download: %w", &os.PathError{Op: "write", Path: "spool", Err: syscall.ENOSPC})
	if retryable(context.Background(), full, http.StatusOK) {
		t.Error("a failed write to the spool file would be retried")
	}
}

// The shipped schedule, which every test above replaces.
func TestFetchBackoff(t *testing.T) {
	for i, want := range []time.Duration{500 * time.Millisecond, time.Second} {
		if got := fetchBackoff(i + 1); got != want {
			t.Errorf("fetchBackoff(%d) = %v, want %v", i+1, got, want)
		}
	}
}
