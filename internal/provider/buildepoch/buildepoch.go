// Package buildepoch is what the Fedora and Arch providers share when they
// hold the epoch of a published fix against the distribution's own record of
// that build: Koji for Fedora, the Arch Linux Archive for Arch (D75 and D97
// revised 2026-12-28).
//
// Both feeds leave the epoch out of some fixes, and rpm and pacman compare
// the epoch first, so a fix without its epoch is below every installed build
// and the package reads clean. The second record names the same build of the
// same package in the same distribution, so its epoch is a fact about that
// fix and not a guess. It is read while a database is built and never by a
// scan (D14), and it can only add: where it does not answer, the fix stays
// as the feed published it.
package buildepoch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// Key names a published fix in store.Provenance.BuildEpochs: the package and
// the version exactly as the feed wrote it.
func Key(name, published string) string { return name + "-" + published }

// Evr writes a version with its epoch, or without one for 0.
func Evr(epoch int, vr string) string {
	if epoch == 0 {
		return vr
	}
	return strconv.Itoa(epoch) + ":" + vr
}

// Judge is what a second record's epochs for exactly this build make of the
// epoch the feed states, 0 when it states none. ok is false when there is
// nothing to keep: the record has no such build, or it holds it as stated.
//
// One agreement is an answer: a feed that states none and a record that holds
// this build without one and under no other. The feed's silence alone can be
// read as an epoch left out, so what the record settled has to be remembered
// for the night it does not answer.
//
// A feed that states none is silent, so the record settles it. A feed that
// states another epoch, or a record that holds the build under two of which
// neither is the stated one, is a contradiction neither side can settle, and
// the epochs named bound it.
func Judge(stated int, recorded []int) (e store.BuildEpoch, ok bool) {
	if len(recorded) == 0 {
		return e, false
	}
	if stated == 0 && !slices.ContainsFunc(recorded, func(r int) bool { return r != 0 }) {
		return e, true
	}
	e = store.BuildEpoch{Low: recorded[0], High: recorded[0]}
	for _, r := range recorded {
		if r == stated {
			return store.BuildEpoch{}, false
		}
		e.Low, e.High = min(e.Low, r), max(e.High, r)
	}
	if stated > 0 {
		e.Low, e.High = min(e.Low, stated), max(e.High, stated)
	}
	return e, true
}

// Ranges is the ranges of a fix whose epoch is e. An epoch that is settled
// gives the one range a fix has. One that is not splits the installed builds
// in three: below the fix at the lower epoch they are affected whichever is
// right, at or above it at the higher they are fixed whichever is right, and
// between the two the comparison is uncertain and said to be
// (advisory.FixStateUndetermined, D188): reported, and not enough on its own
// to fail a severity gate. No version is named as the fix of that part,
// because none is known.
func Ranges(e store.BuildEpoch, vr string) []advisory.Range {
	low := Evr(e.Low, vr)
	out := []advisory.Range{{
		Type:   advisory.RangeEcosystem,
		Events: []advisory.Event{{Introduced: "0"}, {Fixed: low}},
	}}
	if e.Low != e.High {
		out = append(out, advisory.Range{
			Type:     advisory.RangeEcosystem,
			Events:   []advisory.Event{{Introduced: low}, {Limit: Evr(e.High, vr)}},
			FixState: advisory.FixStateUndetermined,
		})
	}
	return out
}

// Budget bounds one provider's whole cross-check. It took under two minutes
// for either source when measured (2026-12-28); a source that is slower than
// this is treated as one that did not answer.
const Budget = 10 * time.Minute

// giveUpAfter is how many requests in a row may fail before a source is
// taken for one that is not answering.
const giveUpAfter = 5

// Each asks for every item in turn. One that fails is passed over, so that
// one bad page does not cost the items after it; giveUpAfter in a row, or the
// end of ctx, ends the asking. The error says how many were not answered for
// and why the first was not.
func Each[T any](ctx context.Context, items []T, ask func(T) error) error {
	var first error
	failed, inARow := 0, 0
	for i, item := range items {
		err := ask(item)
		if err == nil {
			inARow = 0
			continue
		}
		if first == nil {
			first = err
		}
		failed++
		inARow++
		if inARow == giveUpAfter || ctx.Err() != nil {
			failed += len(items) - i - 1
			break
		}
	}
	if failed == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d request(s) not answered, the first because: %w", failed, len(items), first)
}

const (
	attempts       = 3
	requestTimeout = 2 * time.Minute
	userAgent      = "assay-db-build/1.0 (+https://github.com/kun9497/assay)"
)

// backoff is the pause before the first retry, doubled for the next. A
// variable so a test of a source that is down need not wait for it.
var backoff = 500 * time.Millisecond

var errTooLong = errors.New("the answer is longer than the bound")

var client = &http.Client{Timeout: requestTimeout}

// Request asks a second source for one document of at most limit bytes. A
// body is posted as XML, nil is a GET. A transport failure, 429 or 5xx is
// tried again; any other status is returned with its error, so a caller can
// tell "no such package" (404) from a source that is not answering.
func Request(ctx context.Context, url string, body []byte, limit int64) ([]byte, int, error) {
	var lastErr error
	var status int
	for n := range attempts {
		if n > 0 {
			if err := pause(ctx, backoff<<(n-1)); err != nil {
				return nil, status, errors.Join(lastErr, err)
			}
		}
		var data []byte
		data, status, lastErr = once(ctx, url, body, limit)
		if lastErr == nil {
			return data, status, nil
		}
		if ctx.Err() != nil || errors.Is(lastErr, errTooLong) || (status != 0 && status != http.StatusOK && status != http.StatusTooManyRequests && status < 500) {
			break
		}
	}
	return nil, status, lastErr
}

func once(ctx context.Context, url string, body []byte, limit int64) ([]byte, int, error) {
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "text/xml")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("%s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read %s: %w", url, err)
	}
	if int64(len(data)) > limit {
		return nil, resp.StatusCode, fmt.Errorf("%s: %w of %d bytes", url, errTooLong, limit)
	}
	return data, resp.StatusCode, nil
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
