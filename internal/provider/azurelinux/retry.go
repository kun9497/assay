package azurelinux

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"time"
)

// fetchAttempts is how many times one OVAL file is downloaded before the
// build fails. Three, the figure the per-file retries of photon, fedora, epss
// and kev use (D58; the whole-archive downloads of redhat and suse make
// four): a file that is really gone must fail loudly, not be asked for
// forever. Each attempt has the client's own ten-minute limit, so a server
// that accepts and stalls holds one file for up to thirty.
//
// This provider used to make exactly one request per file, and one
// "TLS handshake timeout" on its last download ended a `db build` that had
// already run for 1h28m.
const fetchAttempts = 3

// fetchBackoff is the pause before attempt n+1: 30s, then two minutes. A
// package variable so a test can replace it, the shape photon.fetchBackoff
// and epss.fetchBackoff take.
//
// The first form used the 0.5s and 1s of the other providers, and the first
// real build with it, on 2026-12-31, failed all the same: three handshake
// timeouts in 31 seconds, 1h24m in, on a network where the host did not
// answer for over a minute and then did. This provider runs last, so giving
// up costs the whole build and waiting costs minutes. The pauses are sized
// to that outage, not to a server asking for a moment.
var fetchBackoff = func(attempt int) time.Duration {
	if attempt <= 1 {
		return 30 * time.Second
	}
	return 2 * time.Minute
}

// retryable reports whether a failed download is worth another attempt. err
// is non-nil; status is 0 when no response arrived.
//
// epss.retryable's policy: the caller's own ctx, not the error, answers "was
// I told to stop", because http.Client's timeout also satisfies
// errors.Is(err, context.DeadlineExceeded) and is not a cancellation.
//
// Retried: 429 and 5xx; no response at all (reset, timeout, DNS, and also a
// failure that will not pass, such as an untrusted certificate, which costs
// two short pauses before the same error); and a 200 whose body was cut
// short where the transport can tell (a stated length or chunking). Nothing is parsed during the download, so a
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
