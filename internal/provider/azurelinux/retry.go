package azurelinux

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"time"
)

// fetchAttempts is how many times one OVAL file is downloaded before the
// build fails. Three, the figure every other provider's retry uses (D58):
// a file that is really gone must fail loudly, not be asked for forever.
//
// This provider used to make exactly one request per file, and one
// "TLS handshake timeout" on its last download ended a `db build` that had
// already run for 1h28m.
const fetchAttempts = 3

// fetchBackoff is the pause before attempt n+1, so 0.5s then 1s --
// redhat.deltaBackoff's schedule. A package variable so a test can replace
// it, the shape photon.fetchBackoff and epss.fetchBackoff take.
var fetchBackoff = func(attempt int) time.Duration {
	return time.Duration(1<<uint(attempt-1)) * 500 * time.Millisecond
}

// retryable reports whether a failed download is worth another attempt. err
// is non-nil; status is 0 when no response arrived.
//
// epss.retryable's policy: the caller's own ctx, not the error, answers "was
// I told to stop", because http.Client's timeout also satisfies
// errors.Is(err, context.DeadlineExceeded) and is not a cancellation.
//
// Retried: 429 and 5xx; no response at all (reset, timeout, DNS); and a 200
// whose body was cut short. Nothing is parsed during the download, so a
// failure reading the body can only be the transport's.
//
// Not retried: any other status, 404 included -- unlike photon, which was
// seen to answer a momentary 404 for a file it still had -- and a failure
// writing the spool file, which is this machine's disk. The latter needs its
// own check: it arrives under status 200 exactly as a cut body does.
func retryable(ctx context.Context, err error, status int) bool {
	if ctx.Err() != nil {
		return false
	}
	if status == http.StatusTooManyRequests || status >= 500 {
		return true
	}
	if status != 0 && status != http.StatusOK {
		return false
	}
	var local *fs.PathError
	return !errors.As(err, &local)
}

// sleepOrDone waits for d, or returns the context's error if it ends first
// (redhat.sleepOrDone).
func sleepOrDone(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
