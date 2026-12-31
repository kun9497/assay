package azurelinux

import (
	"context"
	"fmt"
	"io"
	"os"
)

// spool downloads url to a temporary file and returns it, positioned at the
// start. The caller closes and removes it.
//
// D64 applied to a plain (uncompressed) XML file rather than Oracle's
// bzip2 archive (oracle.spool's own comment has the full reasoning): the
// point is not the file's size, it is getting the HTTP response body OFF
// the wire and the connection closed before anything downstream starts
// parsing it, so a slow or interrupted parse never holds the connection
// open the whole time.
func (p *Provider) spool(ctx context.Context, url string) (*os.File, error) {
	f, err := os.CreateTemp("", "assay-azurelinux-*.xml")
	if err != nil {
		return nil, fmt.Errorf("azurelinux: spool %s: %w", url, err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(f.Name())
		}
	}()

	if err := p.download(ctx, url, f); err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("azurelinux: rewind spool of %s: %w", url, err)
	}
	ok = true
	return f, nil
}

// download fills f from url, trying again after a transient failure up to
// fetchAttempts times. The whole download is the unit, not the request
// alone: a body cut off half way is the same failure arriving later.
func (p *Provider) download(ctx context.Context, url string, f *os.File) error {
	var lastErr error
	for attempt := 1; attempt <= fetchAttempts; attempt++ {
		if attempt > 1 {
			if err := sleepOrDone(ctx, fetchBackoff(attempt-1)); err != nil {
				// The build was stopped while waiting to try again: say what
				// it was waiting after, which is the failure worth reading.
				return fmt.Errorf("azurelinux: fetch %s: %w (stopped before retrying after: %v)", url, err, lastErr)
			}
			fmt.Fprintf(p.progress, "%v; retrying (attempt %d of %d)\n", lastErr, attempt, fetchAttempts)
			// What the failed attempt wrote is not part of the next one.
			if err := f.Truncate(0); err != nil {
				return fmt.Errorf("azurelinux: reset spool of %s: %w", url, err)
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return fmt.Errorf("azurelinux: reset spool of %s: %w", url, err)
			}
		}
		status, err := p.downloadOnce(ctx, url, f)
		if err == nil {
			return nil
		}
		if !retryable(ctx, err, status) {
			return err
		}
		lastErr = err
	}
	return fmt.Errorf("after %d attempts: %w", fetchAttempts, lastErr)
}

func (p *Provider) downloadOnce(ctx context.Context, url string, f *os.File) (int, error) {
	body, status, err := p.get(ctx, url)
	if err != nil {
		return status, err
	}
	defer body.Close()
	if _, err := io.Copy(f, body); err != nil {
		return status, fmt.Errorf("azurelinux: download %s: %w", url, err)
	}
	return status, nil
}
