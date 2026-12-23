package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider"
	"github.com/kun9497/assay/internal/store"
)

// Checked here, not just at the first caller: a method added to
// provider.Annotator without a matching change here should fail this
// package's own build, not surface as a missing-method error somewhere else
// entirely.
var _ provider.Annotator = (*Provider)(nil)

// DefaultBaseURL is NVD's CVE 2.0 API.
const DefaultBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// defaultPageSize is the measured shape of a full sync: 2,000 records per
// request is ~4.3 MB and ~33 s, and 187 requests cover the whole feed.
const defaultPageSize = 2000

// defaultPause and defaultPauseWithKey space sequential requests to stay
// under NVD's published rate limit: 5 requests per rolling 30 s without a
// key, 50 with one. The limit is per source IP, so this is a spacing between
// requests, never a budget for concurrency.
const (
	defaultPause        = 6500 * time.Millisecond
	defaultPauseWithKey = 650 * time.Millisecond
)

// Options configures New. Most callers set only APIKey and BaseURL; PageSize
// and Pause exist so tests can shrink a page and remove the real rate-limit
// delay without changing the production defaults.
type Options struct {
	APIKey  string
	BaseURL string
	// Until bounds the window's LATE end. Zero means "up to now", which is
	// every run except a backfill slice (D65): restoring ratings for records
	// nobody has touched recently means asking for a range that ENDS in the
	// past, and without this the window always ran to the present and no
	// amount of re-running could reach them.
	Until time.Time
	// PageSize and BaseURL default from their zero value (0 and "") because
	// neither is ever a meaningful request on its own - nobody wants a
	// literal zero-record page or an empty URL, so the zero value is a safe,
	// unambiguous "not set" sentinel.
	PageSize int
	// Pause is the delay between requests, or nil to use the rate-limit
	// default (6.5s, or 0.65s with an API key).
	//
	// A *time.Duration, not a bare time.Duration, for the same reason
	// scancmd.Options.FailOn is a *severity.Band rather than a bare Band
	// (internal/scancmd/scancmd.go): zero is a real, requestable value - "no
	// pause at all", which a test or a caller pointed at a local mirror
	// might genuinely want - and Duration's zero value, so it cannot also
	// mean "not set" without colliding with that explicit request. Unlike
	// PageSize and BaseURL above, 0 is not a safe sentinel here.
	Pause *time.Duration
	// Since bounds the sync to CVEs modified on or after this instant, using
	// NVD's lastModStartDate filter. Zero means the whole feed.
	//
	// It exists because the whole feed is not a 20-minute job. Measured
	// 2026-08-03: a 2,000-record page takes 114-136 seconds regardless of
	// page size or compression, because NVD generates the response rather
	// than serving a file - 500 records took 41s, so the cost is roughly
	// linear per record. 372,628 records is therefore about seven hours, and
	// the rate-limit pauses this code is careful about are 20 minutes of it.
	//
	// NVD's own answer to that is incremental sync, and this is it: after one
	// full pass, a daily run asks only for what changed. The window may not
	// exceed 120 days, which the caller has to respect - a longer span is
	// rejected by the API, not silently truncated.
	Since time.Time
	// Progress is where retry notices go, or nil for io.Discard.
	//
	// It is an option rather than a parameter because provider.Annotator's
	// signature is Annotate(ctx, emit) and must stay that way — every
	// annotator shares it, and threading a writer through the interface to
	// serve one implementation's diagnostics is the wrong trade. A sync that
	// pauses 40 seconds with no output is indistinguishable from one that
	// has hung, and this one already runs for hours, so the notice is worth
	// an option field.
	Progress io.Writer
}

type Provider struct {
	since       time.Time
	until       time.Time
	apiKey      string
	baseURL     string
	pageSize    int
	pause       time.Duration
	client      *http.Client
	progress    io.Writer
	resumeSince time.Time
	// resumeSource names which seed field resumeSince was derived from, so
	// Annotate's window line can say whether a delta was widened from the
	// seed's recorded request end or from a legacy response timestamp.
	resumeSource string
}

func New(opts Options) *Provider {
	baseURL := opts.BaseURL
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	pageSize := opts.PageSize
	if pageSize == 0 {
		pageSize = defaultPageSize
	}
	// The rate-limit default applies only when Pause is left nil - an
	// explicit zero (or any other value) is used verbatim, never overridden,
	// per the Options.Pause doc comment above.
	pause := defaultPause
	if opts.APIKey != "" {
		pause = defaultPauseWithKey
	}
	if opts.Pause != nil {
		pause = *opts.Pause
	}
	progress := opts.Progress
	if progress == nil {
		progress = io.Discard
	}
	return &Provider{
		apiKey:   opts.APIKey,
		baseURL:  baseURL,
		pageSize: pageSize,
		pause:    pause,
		// A single page is ~4.3 MB at the default page size (measured); a
		// generous timeout leaves room for a slow connection without hanging
		// forever.
		since: opts.Since,
		until: opts.Until,
		// Measured, not guessed: a single 2,000-record page took 114.5s
		// uncompressed and 135.8s with gzip on 2026-08-03, and the same
		// request had taken 33s earlier the same day. Two minutes - the
		// first value here - failed a real sync on the first page. NVD
		// generates these responses, so the variance is theirs and a margin
		// of a few seconds is not a margin.
		client:   &http.Client{Timeout: 10 * time.Minute},
		progress: progress,
	}
}

func (p *Provider) Name() string { return SourceName }

// defaultRetryWaits paces retries of a single page. A multi-hour sync makes
// a transient failure a near-certainty rather than an edge case: two real
// bootstrap attempts died at 42 and 116 minutes, one on a 503 and one on an
// HTTP/2 stream error, each losing every record it had fetched — Update
// builds into a temporary database and installs it only at the end, so there
// is no resume point.
//
// Values, not a fixed count, for the same reason replaceWaits is a slice in
// internal/dbcmd: the schedule IS the policy, and a test that shrinks it
// should not also change how many attempts happen.
//
// The budget is ~12 minutes, and the first version's ~1 minute was the
// mistake. A run that had already spent 5h52m and reached startIndex 246000
// hit a 503, waited 62 seconds, gave up, and discarded everything. Sixty-two
// seconds is not a proportionate thing to risk six hours on: the retry
// budget has to be measured against what is lost by giving up, not against
// what feels like a polite pause. Twelve minutes still fits inside the
// daily workflow's 60-minute timeout, so a delta run that meets a genuine
// outage fails rather than hanging.
//
// Held separately from retryWaits so a test can assert the shipped values
// are non-zero even though TestMain zeroes the working copy. Without that
// split, zeroing the production schedule — turning every retry into a hot
// loop against NVD — would pass the suite.
var defaultRetryWaits = []time.Duration{
	5 * time.Second,
	20 * time.Second,
	time.Minute,
	3 * time.Minute,
	8 * time.Minute,
}

// retryWaits is the working copy the retry loop reads. TestMain replaces it
// with a same-length, all-zero slice so the suite does not sleep.
var retryWaits = defaultRetryWaits

// retryable decides whether an error is worth another attempt.
//
// The policy is deny-list, not allow-list, and that is the correction of a
// real mistake. The first version retried HTTP status errors only, because a
// 503 was the failure that had just been observed. The next run died at
// 116 minutes on `stream error: stream ID 91; INTERNAL_ERROR` -- an HTTP/2
// transport failure surfacing during body decode, not a status at all -- and
// the retry never fired. Enumerating the transient cases means the next
// unenumerated one costs another two hours.
//
// So: everything is retryable except the two categories that are definitely
// not.
//
//   - The CALLER's context being cancelled or expired is the caller saying
//     stop. Retrying it ignores ^C and outlives the deadline it was given.
//   - A 4xx other than 403 and 429 is this code getting the request wrong.
//     Retrying makes the same mistake more slowly. 404 in particular was the
//     window-wider-than-maxWindow bug, which a retry loop would have buried
//     under a minute of silence before reporting the same error anyway.
//
// 403 is the exception because it is NVD's rate-limit answer: a client over
// the rolling-window limit gets 403 Forbidden, not 429. NVD's documentation
// states the limits without naming the status; the 403 is what its clients
// measure, and what this project's syncs have met. Held permanent, one
// throttled page ended a multi-hour sync on its first refusal (audit
// 2026-10-22 P4, re-verified 2026-11-02). A 403 that is not throttling -- a
// rejected key, a blocked address -- is retried too, and that is accepted
// rather than told apart: this code reads the status alone (fetchPage keeps
// no header or body of an error response), and the cost is the bounded
// schedule above (defaultRetryWaits) before the same 403 is reported,
// against a sync lost to a pause NVD asked for.
//
// Everything else -- 5xx, 429, connection resets, stream errors, truncated
// or malformed bodies -- is NVD or the network having a bad moment. A
// genuinely malformed feed still fails, just after four attempts instead of
// one, and that is the cheaper direction to be wrong in when the alternative
// costs a multi-hour sync.
//
// The first argument is ctx and not err, and that is the second correction
// to this function rather than a style choice. Asking the ERROR whether it
// is a cancellation -- errors.Is(err, context.DeadlineExceeded), which is
// what this did -- also matches OUR OWN client timeout: net/http's
// timeoutError reports Is(context.DeadlineExceeded) as true, for the
// response-header timeout and the body-read timeout alike (verified against
// Go 1.26). Client.Timeout here is ten minutes because a 2,000-record page
// has taken 136 seconds and varies with NVD's load, so a page that overruns
// it is the most ordinary transient failure this provider has -- and it was
// classified permanent, aborting a sync that may already have run for hours
// having retried nothing. Only the caller's own context can answer "was I
// told to stop", so only the caller's context is asked.
func retryable(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var se *httpStatusError
	if errors.As(err, &se) {
		return se.code >= 500 || se.code == http.StatusTooManyRequests || se.code == http.StatusForbidden
	}
	return true
}

// httpStatusError carries the status code so fetchPageRetrying can decide
// whether to retry without parsing an error string.
type httpStatusError struct {
	code int
	msg  string
}

func (e *httpStatusError) Error() string { return e.msg }

// fetchPageRetrying retries one page through transient failures, reporting
// each attempt on stderr. Silence here would be worse than the failure: a
// sync that stalls for a minute with no output is indistinguishable from one
// that has hung, and this one already takes hours.
func (p *Provider) fetchPageRetrying(ctx context.Context, startIndex int, since, until time.Time, mayBeEmpty bool, held int) (apiResponse, time.Time, error) {
	for attempt := 0; ; attempt++ {
		page, asOf, err := p.fetchPage(ctx, startIndex, since, until, mayBeEmpty, held)
		if err == nil {
			return page, asOf, nil
		}
		if !retryable(ctx, err) || attempt >= len(retryWaits) {
			return apiResponse{}, time.Time{}, err
		}
		wait := retryWaits[attempt]
		fmt.Fprintf(p.progress, nlFmt("nvd: page at startIndex %d failed (%v); retrying in %s (attempt %d of %d)"),
			startIndex, err, wait, attempt+1, len(retryWaits))
		if err := sleep(ctx, wait); err != nil {
			return apiResponse{}, time.Time{}, err
		}
	}
}

// nlFmt appends a newline to a format string. Assembled rather than typed,
// because a literal escape inside a tool argument or a generating script has
// silently become the byte it denotes three times on this repository -- see
// CLAUDE.md. One helper is cheaper than remembering that at every call site.
func nlFmt(s string) string { return s + string(rune(10)) }

// maxWindow is NVD's hard limit on any lastModStartDate/lastModEndDate
// range: 120 consecutive days, measured at request time. Exceeding it by
// even seconds is answered with 404, not a helpful error.
const maxWindow = 120 * 24 * time.Hour

// emptyWindowLimit is the shortest request window for which zero results is a
// failed answer rather than a quiet stretch. Every scheduled delta is at
// least this wide: ResumeFrom steps back 24 hours from the seed's checkpoint.
//
// It is also how far before the run a window may end and still be held to
// that. NVD filters on each record's CURRENT lastModified, so a period that
// closed longer ago empties as its records are modified again, and zero is
// then the true answer: every window sampled between 2022-01 and 2023-08
// returned totalResults 0 on 2026-12-23. Refused, one such slice ended the
// documented backfill for good.
const emptyWindowLimit = 24 * time.Hour

// windowLabel describes what a run covered, for Provenance.Window. An
// unbounded run says so in words rather than returning "" — an empty Window
// is indistinguishable from a database built before this field existed, and
// "the whole feed" is precisely the claim a reader needs to be able to tell
// apart from "the last 30 days".
func windowLabel(since, until time.Time) string {
	if since.IsZero() {
		return "the whole feed"
	}
	return fmt.Sprintf("modified %s..%s",
		since.UTC().Format("2006-01-02"), until.UTC().Format("2006-01-02"))
}

// Annotate pages through NVD's CVE 2.0 API from startIndex 0 until it covers
// totalResults, emitting one Rating per record that carries at least one
// CVSS metric (D13, D27).
//
// Requests are made one at a time, in order, never in parallel: NVD's rate
// limit is per source IP, so concurrency would not buy throughput and would
// risk a block.
// The binding dbcmd's type assertion relies on, held at compile time: a
// signature drift that kept every direct call compiling would otherwise make
// the assertion fail quietly and NVD withdraw nothing in a real build (D136's
// review).
var _ provider.WithdrawingAnnotator = (*Provider)(nil)

// Annotate is AnnotateWithdrawing with no one to tell about withdrawn
// scores -- the shape provider.Annotator requires. dbcmd calls the other.
func (p *Provider) Annotate(ctx context.Context, emit func(advisory.Rating) error) (store.Provenance, error) {
	return p.AnnotateWithdrawing(ctx, emit, func(string) error { return nil })
}

// AnnotateWithdrawing implements provider.WithdrawingAnnotator (D136): a CVE
// the API returns with no CVSS metrics at all -- Rejected, or reset to
// Awaiting Analysis -- is NVD stating that it carries no score now, and
// withdraw is called with its id so a rating seeded from an earlier
// artifact does not outlive NVD's own withdrawal of it (2026-10-22 external
// review, #5). Only records the API actually returned are withdrawn; a CVE
// outside the window is not mentioned and keeps whatever it had.
func (p *Provider) AnnotateWithdrawing(ctx context.Context, emit func(advisory.Rating) error, withdraw func(cve string) error) (store.Provenance, error) {
	now := nowUTC()
	until := now
	// A slice with an explicit end asks for a range that closed in the past.
	// A future or zero end stays "now": clamping to now rather than refusing
	// keeps a clock skew from turning into a failed seven-hour build.
	if !p.until.IsZero() && p.until.Before(until) {
		until = p.until
	}
	// Clamped here, where both ends are finally known, rather than where
	// Since was chosen.
	//
	// NVD rejects any date range wider than 120 consecutive days, and it
	// measures the span at request time. Since is computed when the options
	// are read, `until` when Annotate starts — and in between, db update runs
	// every advisory provider, which takes minutes. So NVD_SINCE_DAYS=120
	// arrived as 120 days plus the OSV fetch and was answered with a bare
	// 404, meaning the documented maximum could never actually be used. Found
	// by running it: the first real bootstrap died after 2m51s.
	//
	// Narrowing rather than failing is safe because the result is disclosed:
	// windowLabel below records the range actually requested, and db status
	// prints it, so a clamped run cannot report coverage it does not have.
	since := p.since
	if !p.resumeSince.IsZero() && p.resumeSince.Before(since) {
		since = p.resumeSince
	}
	if p.resumeSince.IsZero() && !since.IsZero() && until.Sub(since) > maxWindow {
		since = until.Add(-maxWindow)
	}
	if !since.IsZero() && !since.Before(until) {
		return store.Provenance{}, fmt.Errorf("nvd: window start must precede end")
	}
	prov := store.Provenance{Source: p.baseURL}
	// Record this fetch's actual span; dbcmd merges it with seed coverage.
	prov.Window = windowLabel(since, until)
	// The same bound in comparable form. `since` here is the CLAMPED
	// value, so what is recorded is what was actually requested, not
	// what the caller asked for -- the publish-side coverage guard
	// compares these, and comparing an unhonoured request would let a
	// narrower artifact claim to be as broad as the flag it was given.
	prov.CoversSince, prov.CoversSinceKnown = since, true
	// The end is recorded whether or not it was asked for, because "ran up
	// to now" and "not recorded" are different facts and the merge below
	// has to tell a slice that ENDS in the past from one that does not.
	prov.CoversUntil, prov.CoversUntilKnown = until, true
	// Announced before the first request, because a job log is the only place
	// a post-merge check can see which window was actually asked for and why
	// its start landed there. Provenance records the window, but not the
	// reason — a delta widened back to the seed's checkpoint and one that kept
	// its configured start are indistinguishable in the artifact — and the
	// only other place the window leaks at all is the retry path's error
	// string, which a healthy run never prints. So the one nightly that
	// exercises the resume logic for real would otherwise leave no evidence
	// that it ran.
	var origin string
	switch {
	case since.IsZero():
		origin = "whole feed"
	case !p.resumeSince.IsZero() && since.Equal(p.resumeSince):
		origin = fmt.Sprintf("start widened to %s minus 24h; configured start was %s",
			p.resumeSource, p.since.UTC().Format("2006-01-02"))
	case !p.resumeSince.IsZero() && !since.Equal(p.resumeSince):
		origin = fmt.Sprintf("configured start kept; %s minus 24h (%s) is not earlier",
			p.resumeSource, p.resumeSince.UTC().Format("2006-01-02"))
	case p.resumeSince.IsZero() && !p.since.IsZero() && !since.Equal(p.since):
		origin = "configured start clamped to NVD's 120-day maximum"
	default:
		origin = "configured start"
	}
	// The same split the loop below makes, stated up front: knowing a span is
	// three requests rather than one is what tells a stalled sync from a slow
	// one while it is still running.
	windows := 1
	if !since.IsZero() {
		windows = int((until.Sub(since) + maxWindow - 1) / maxWindow)
	}
	withdrawn := 0
	fmt.Fprintf(p.progress, nlFmt("nvd: requesting %s in %d window(s) of at most 120 days -- %s"),
		prov.Window, windows, origin)
	for start := since; ; {
		end := until
		if !start.IsZero() && until.Sub(start) > maxWindow {
			end = start.Add(maxWindow)
		}
		// Judged by the run's one clock reading, so a retry minutes later
		// cannot turn a refused answer into an accepted one. A zero start is
		// a request with no dates at all, whatever until says.
		mayBeEmpty := !start.IsZero() && now.Sub(end) > emptyWindowLimit
		part, unscored, err := p.annotateWindow(ctx, emit, withdraw, start, end, mayBeEmpty)
		if err != nil {
			return store.Provenance{}, err
		}
		withdrawn += unscored
		prov.Records += part.Records
		if prov.DataAsOf.IsZero() || (!part.DataAsOf.IsZero() && part.DataAsOf.Before(prov.DataAsOf)) {
			prov.DataAsOf = part.DataAsOf
		}
		if end.Equal(until) {
			break
		}
		if err := sleep(ctx, p.pause); err != nil {
			return store.Provenance{}, err
		}
		start = end // NVD endpoints are inclusive; repeating the boundary is safe.
	}
	// Said once per sync, because the store's own count of what it removed
	// (Provenance.Withdrawn, set by the caller) is the number that matters
	// and this is how to reconcile it: a CVE returned without a score may
	// never have had one stored.
	fmt.Fprintf(p.progress, nlFmt("nvd: %d returned without a score (rating withdrawn)"), withdrawn)
	return prov, nil
}

// ResumeFrom widens a nightly delta to the seed's last successful request,
// including a day of overlap. It never changes an explicit backfill window.
func (p *Provider) ResumeFrom(seed store.Provenance) error {
	p.resumeSince, p.resumeSource = time.Time{}, ""
	if p.since.IsZero() || !p.until.IsZero() {
		return nil
	}
	end := seed.CoversUntil
	source := "the seed's recorded request end (CoversUntil)"
	if end.IsZero() {
		// Legacy artifacts stored the response timestamp only.
		end, source = seed.DataAsOf, "the seed's legacy response timestamp (DataAsOf)"
	}
	if end.IsZero() {
		if seed.CoversSinceKnown || seed.Window != "" {
			return fmt.Errorf("seed has no NVD checkpoint; rebuild or explicitly backfill its missing interval")
		}
		return nil
	}
	// Assigned together, on the one path that actually widens: a source left
	// behind by a seed that did not produce a checkpoint would have the
	// window line describe a widening that never happened.
	p.resumeSince, p.resumeSource = end.Add(-24*time.Hour), source
	return nil
}

// annotateWindow syncs one API window. The int is how many returned records
// carried no score and were withdrawn (D136).
func (p *Provider) annotateWindow(ctx context.Context, emit func(advisory.Rating) error, withdraw func(cve string) error, since, until time.Time, mayBeEmpty bool) (store.Provenance, int, error) {
	var startIndex, total, records, unscored, rewinds int
	var asOf time.Time
	first := true
	// A do-while shape: the total is unknown before the first response, so
	// the loop condition alone cannot gate the first request.
	for first || startIndex < total {
		// Checked explicitly rather than left to fetchPage's own request:
		// every request is made with http.NewRequestWithContext, so a
		// cancelled ctx already fails the next RoundTrip on its own (mutation
		// tested - removing this check does not make the suite pass a
		// cancelled context through undetected, since the client aborts the
		// call itself). This check exists for the case that guarantee does
		// not cover: skipping the sleep AND the wasted request attempt
		// entirely when the cancellation is already known at the top of the
		// loop, rather than discovering it one HTTP call later.
		if err := ctx.Err(); err != nil {
			return store.Provenance{}, 0, err
		}
		if !first {
			// Paced between requests, not just checked between them: a
			// cancellation arriving mid-pause must not wait out the rest of
			// it before Annotate notices. Called through the sleep variable
			// (defaults to sleepCtx) rather than sleepCtx directly, so a test
			// can substitute a recording stub and assert pacing actually
			// happens without spending the real 6.5s to prove it.
			if err := sleep(ctx, p.pause); err != nil {
				return store.Provenance{}, 0, err
			}
		}
		first = false

		// total is still 0 at a window's first request and is what the walk
		// was last told the window holds at every later one.
		page, pageAsOf, err := p.fetchPageRetrying(ctx, startIndex, since, until, mayBeEmpty, total)
		if err != nil {
			return store.Provenance{}, 0, err
		}
		// A total that SHRANK since the last page means records left the
		// window while it was being walked: the end date is pinned, so
		// nothing enters, but a record NVD modifies mid-walk gets a
		// lastModified past that end and leaves. If it sat at an offset
		// already consumed, every later record slid down by one and the
		// page just fetched began one record too late -- the record that
		// crossed the cursor was never emitted or withdrawn, the walk
		// ended clean and the window was recorded as covered (QA
		// 2026-11-20; a nightly's overlapping windows mostly heal it, a
		// backfill slice or a reconciliation build does not).
		//
		// So the page is not used: the cursor steps back by the shrink and
		// the page is asked for again. Where the departed record sat is
		// not knowable, so the step assumes the worst; when it sat ahead of
		// the cursor instead, the cost is that many records read twice,
		// which emit and withdraw both absorb.
		pageTotal := *page.TotalResults
		if shrink := total - pageTotal; shrink > 0 && startIndex > 0 {
			rewinds++
			if rewinds > maxRewinds {
				return store.Provenance{}, 0, fmt.Errorf(
					"nvd: totalResults shrank on %d pages of one window (now %d at startIndex %d) - the window will not hold still, refusing to record it as covered",
					rewinds, pageTotal, startIndex)
			}
			startIndex = max(0, startIndex-shrink)
			total = pageTotal
			fmt.Fprintf(p.progress, nlFmt("nvd: totalResults fell by %d mid-walk; stepping back to startIndex %d"), shrink, startIndex)
			continue
		}
		total = pageTotal
		// The earliest page timestamp wins, mirroring OSV's "the oldest
		// upstream wins" (D12): a multi-page sync spans many timestamps, one
		// per request, and reporting the latest would claim a freshness the
		// earliest page fetched does not have.
		if !pageAsOf.IsZero() && (asOf.IsZero() || pageAsOf.Before(asOf)) {
			asOf = pageAsOf
		}
		for _, v := range page.Vulnerabilities {
			rating, ok := convert(v)
			if !ok {
				// A record with an id and no score is NVD's statement that
				// the CVE carries none now (D136). An id-less record is
				// nothing anyone could have stored, so there is nothing to
				// withdraw either.
				if v.CVE.ID != "" {
					if err := withdraw(v.CVE.ID); err != nil {
						return store.Provenance{}, 0, err
					}
					unscored++
				}
				continue
			}
			if err := emit(rating); err != nil {
				return store.Provenance{}, 0, err
			}
			records++
		}
		n := len(page.Vulnerabilities)
		// A page that returns zero records while startIndex has not yet
		// reached totalResults would otherwise re-request the exact same
		// startIndex on every following iteration, forever: nothing above
		// this point changes startIndex except this line, so a zero-length
		// page is the one response shape that leaves the loop with no way to
		// make progress. On a real ~187-page sync that is a hang with no
		// output and no error - the worst failure shape for something that
		// already takes 20 minutes - so it is refused outright rather than
		// retried. totalResults == 0, a shrinking total, a short final page,
		// and even a page repeating an earlier one's content are all fine;
		// this guards specifically against zero records with more still
		// expected.
		if n == 0 && startIndex < total {
			return store.Provenance{}, 0, fmt.Errorf(
				"nvd: page at startIndex %d returned zero records but totalResults is %d - refusing to loop forever",
				startIndex, total)
		}
		// Advanced by what the page actually returned, not by the requested
		// page size: NVD's own resultsPerPage can be smaller on the last
		// page, and advancing by the request size would either skip records
		// or loop forever short of totalResults.
		startIndex += n
		// Progress, once per page.
		//
		// Without it this loop prints nothing between "annotating with NVD"
		// and its result, which for a full pass is about seven hours of
		// silence. During the bootstrap runs the only way to tell a working
		// sync from a hung one was to watch the temporary database grow from
		// outside the process -- a diagnostic nobody who is not already
		// debugging this code would think to run.
		//
		// Per page, not per record: a page is minutes, so this is at most a
		// few hundred lines across the longest sync, and it doubles as the
		// pacing signal -- lines that stop arriving mean stalled, not slow.
		fmt.Fprintf(p.progress, nlFmt("nvd: %d/%d records, %d rated"), startIndex, total, records)
	}
	return store.Provenance{Records: records, DataAsOf: asOf}, unscored, nil
}

// apiResponse is one page of NVD's CVE 2.0 API.
type apiResponse struct {
	// A pointer, so a 200 that is not a CVE page (an error envelope, {})
	// is told from one that holds none.
	TotalResults *int `json:"totalResults"`
	// StartIndex is the offset NVD says this page begins at. A pointer for
	// the same reason as TotalResults: an absent one says nothing, a present
	// one that is not the offset asked for says the page is another page.
	StartIndex *int `json:"startIndex"`
	// Timestamp is when NVD generated this page (D12): the feed's own clock,
	// not ours. A mirror replaying a stale snapshot today would still carry
	// an old Timestamp even though we fetched it just now.
	Timestamp       string             `json:"timestamp"`
	Vulnerabilities []rawVulnerability `json:"vulnerabilities"`
}

// nowUTC is a seam so a test can pin the lastModEndDate it expects.
var nowUTC = func() time.Time { return time.Now().UTC() }

// fetchPage requests one page. The window's upper bound is passed in rather
// than read from the clock here, because this is called once per page and
// pagination is by startIndex INTO the set the window defines: recomputing
// the end date per request would move that set while it is being walked.
// A 30-day sync is ~11 pages over ~25 minutes, and any CVE NVD modifies
// during those 25 minutes would enter the window mid-walk and shift every
// later offset by one — pushing a record past an offset already consumed,
// where it is never emitted. That is a rating silently absent from the
// database, so a finding keeps the lower band. NVD's own guidance is to
// hold the range fixed across a paged read.
//
// mayBeEmpty is whether zero results is an answer to the window's first
// request (emptyWindowLimit). held is what an earlier page of the same walk
// said the window holds, 0 before the first answer.
func (p *Provider) fetchPage(ctx context.Context, startIndex int, since, until time.Time, mayBeEmpty bool, held int) (apiResponse, time.Time, error) {
	u := fmt.Sprintf("%s?resultsPerPage=%d&startIndex=%d", p.baseURL, p.pageSize, startIndex)
	if !since.IsZero() {
		// NVD requires both bounds together and caps the span at 120 days.
		// The end is a real timestamp rather than open-ended, because an
		// absent lastModEndDate is rejected rather than treated as "until
		// now".
		u += fmt.Sprintf("&lastModStartDate=%s&lastModEndDate=%s",
			url.QueryEscape(since.UTC().Format("2006-01-02T15:04:05.000-07:00")),
			url.QueryEscape(until.UTC().Format("2006-01-02T15:04:05.000-07:00")))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return apiResponse{}, time.Time{}, err
	}
	// Sent only when set: a provider that silently required a key would work
	// for whoever configured one and for nobody else.
	if p.apiKey != "" {
		req.Header.Set("apiKey", p.apiKey)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return apiResponse{}, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return apiResponse{}, time.Time{}, &httpStatusError{
			code: resp.StatusCode,
			msg:  fmt.Sprintf("GET %s: %s", u, resp.Status),
		}
	}

	var body apiResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return apiResponse{}, time.Time{}, fmt.Errorf("decode nvd response: %w", err)
	}
	// Read as an empty page it ended the sync as complete, at page 0 or
	// mid-walk, under a window recorded as covered (QA 2026-11-20).
	if body.TotalResults == nil {
		return apiResponse{}, time.Time{}, fmt.Errorf("nvd: a 200 response without totalResults is not a CVE page")
	}
	// Nor is a day or more of NVD, up to the present, holding nothing: an
	// empty answer was read as the window's content, nothing was emitted, and CoversUntil moved to
	// the request's end, so the next delta resumed past ratings nobody had
	// read (review of c68ec056). A zero `since` is the whole feed and needs
	// no case of its own: measured from the year 1 it is the longest window
	// there is. Refused here, beside the other 200s that are
	// not the answer asked for, so fetchPageRetrying asks again first.
	//
	// A window closed in the past may be empty (emptyWindowLimit), but only as
	// the answer to its first request. Zero from a later page says that every
	// record an earlier page counted left the window between two requests,
	// which a failed answer explains and NVD's edits do not: taken as the
	// window's content, the shrink rule stepped back to nothing, the walk
	// ended as complete with the remaining pages unread, and the bound moved
	// past them, so no later backfill slice came back for their ratings
	// (review of the closed-window rule, 2026-12-23).
	if *body.TotalResults == 0 {
		switch {
		case held > 0:
			return apiResponse{}, time.Time{}, fmt.Errorf(
				"nvd: totalResults 0 for %s at startIndex %d, after an earlier page of the same walk reported %d; a window does not empty between two requests, so the answer is a failed one and the window is not recorded as covered",
				windowLabel(since, until), startIndex, held)
		case !mayBeEmpty && until.Sub(since) >= emptyWindowLimit:
			return apiResponse{}, time.Time{}, fmt.Errorf(
				"nvd: totalResults 0 for %s; NVD modifies records every day, so an empty answer for %d hours or more up to the present is a failed one and the window is not recorded as covered",
				windowLabel(since, until), int(emptyWindowLimit/time.Hour))
		}
	}
	// A page that begins somewhere other than where it was asked to is not
	// the page asked for. Read as it was, an answer repeating page one for
	// page two advanced the cursor past records never emitted, the window
	// was recorded as covered, and a CVE NVD had raised to Critical kept
	// its Low (QA 2026-12-03 C15). Not a retryable status, but a transient
	// answer all the same, so fetchPageRetrying asks again and the build
	// fails once the retries are spent.
	if body.StartIndex != nil && *body.StartIndex != startIndex {
		return apiResponse{}, time.Time{}, fmt.Errorf(
			"nvd: asked for the page at startIndex %d and was answered with the page at startIndex %d",
			startIndex, *body.StartIndex)
	}

	var asOf time.Time
	if body.Timestamp != "" {
		if t, err := parseTimestamp(body.Timestamp); err == nil {
			asOf = t
		}
	}
	return body, asOf, nil
}

// nvdTimeLayouts covers the shapes NVD's "timestamp" field is documented to
// take: fractional seconds and without, always without a UTC offset.
var nvdTimeLayouts = []string{
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05",
	time.RFC3339,
}

func parseTimestamp(s string) (time.Time, error) {
	for _, layout := range nvdTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized NVD timestamp %q", s)
}

// sleep is the pacing hook Annotate actually calls. A package variable
// rather than a direct call to sleepCtx so a test can substitute a
// recording stub - the alternative, asserting on elapsed wall-clock time,
// is exactly the flakiness a rate-limit pause should not force onto the
// test suite.
var sleep = sleepCtx

// sleepCtx pauses for d, or returns early with ctx's error if it is
// cancelled mid-wait. A ^C during a 20-minute sync depends on this, not just
// the check made between pages.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// maxRewinds bounds how often one window's walk may step back for a
// shrinking total. A record or two leaving mid-walk is ordinary; a window
// that shrinks on page after page is not being walked at all.
const maxRewinds = 50
