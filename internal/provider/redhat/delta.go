package redhat

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/kun9497/assay/internal/advisory"
)

// changesFile lists every published document with the time it last changed,
// newest first.
const changesFile = "changes.csv"

// maxDelta is the number of changed documents past which a delta pass asks
// whether the archive is still being rebuilt, and maxArchiveAge is how that
// question is answered. Past BOTH, the archive has stopped being rebuilt and
// the build fails: fetching a third of the corpus document by document every
// night is the wrong answer and saying so is the right one. Past the count
// alone the documents are fetched, and the progress line says how many.
//
// Measured 2026-08-07 against a 2026-08-05 archive: 1,827 documents had
// changed, so a day of drift is roughly 900 and 20,000 is about three weeks
// of it. Until QA 2026-11-06 the count alone refused, on the reading that
// nothing but a stalled archive could exceed it -- and then Red Hat
// regenerated its corpus: 20,514 documents on 2026-11-05 alone, from every
// year 1999 to 2026, each carrying a new "Last generated version" revision,
// 27,679 since an archive five days old that Red Hat rebuilds weekly. The
// count measures what Red Hat did that week; the archive's age measures what
// this guard is about, and 21 days is the three weeks the count had stood
// for. The cost the count was guarding is real but small: the 9,341 delta
// documents of 2026-11-05 were fetched in 5m18s, so even the whole corpus is
// under an hour, inside the publish job's budget.
const maxDelta = 20000

// maxArchiveAge is how old the archive may be before an overlarge delta is
// read as the archive having stopped being rebuilt (see maxDelta).
const maxArchiveAge = 21 * 24 * time.Hour

// ageDays is an archive's age as the messages print it: whole days, rounded
// UP, never negative. The decision compares durations exactly, so an age of
// 21 days and an hour is past a 21-day limit -- and truncation would have
// printed it as "21 days old, past ... 21 days" (review of QA 2026-11-06).
// A clock behind the archive's own date (a mirror with a future-dated name)
// is a zero-day-old archive, not a negative one.
func ageDays(age time.Duration) int {
	if age <= 0 {
		return 0
	}
	return int((age + 24*time.Hour - 1) / (24 * time.Hour))
}

// deltaRequestTimeout bounds ONE document fetch. The archive read gets the
// client's hour because it is 262 MB; a single document is at most 94 MB and
// usually a few hundred kilobytes, so a request still running after this has
// hung rather than being slow.
const deltaRequestTimeout = 3 * time.Minute

// cveOf is the identity one document has: its vulnerability's CVE, else the
// tracking id. convert keys the record on it, and D129's delta pass keys the
// set of superseded archive documents on it too -- the spelling of a file
// name is not shared between changes.csv and the archive, the document's own
// id is. Identical to suse.cveOf.
func cveOf(d *document) string {
	if len(d.Vulnerabilities) > 0 && d.Vulnerabilities[0].CVE != "" {
		return d.Vulnerabilities[0].CVE
	}
	return d.Document.Tracking.ID
}

// changesPath is the shape a row in changes.csv may have. Its contents become
// a URL, so it is validated for the same reason archive_latest.txt's is: a
// misrouted response, or a feed that started listing absolute URLs, must not
// turn into a request somewhere else.
var changesPath = regexp.MustCompile(`^[0-9]{4}/cve-[0-9]{4}-[0-9]+\.json$`)

// deltaSince fetches every document that changed on or after the archive's own
// date, and emits what they convert to.
//
// The archive is a snapshot and Red Hat rebuilds it on its own schedule, so a
// database built from it alone is behind by however long that has been. The
// gap is not theoretical: on both differential runs against grype — ubi9 and
// ubi8 — EVERY finding grype had and assay did not came from documents written
// after the archive was built, and nothing else did.
//
// The cutoff is the archive's DATE at midnight UTC rather than the time it was
// built, which nothing publishes. That over-fetches by up to a day of
// documents that are already in the archive, and over-fetching is the harmless
// direction: a re-emitted advisory replaces its own record (Bolt.Put keys on
// the ID) and the index append is idempotent.
//
// Run BEFORE the archive walk since D129 and AFTER the archive download since
// D135, returning the CVE ids of the documents it fetched with each copy's
// revision date, so the walk skips the archive copies that are no newer. It
// used to run after the walk, relying on last-write-wins by ID to let the
// newer document replace the archive's — which has nothing to win with when
// the newer document converts to nothing (a finding Red Hat corrected away):
// the archive's stale record stood until the archive was regenerated, about
// two days (2026-10-20 external review, #5). Only a FETCHED document
// supersedes; one listed and gone (DeltaGone) keeps its archive copy, so a
// transient 404 never drops a live advisory.
func (p *Provider) deltaSince(ctx context.Context, cutoff time.Time,
	emit func(advisory.Advisory) error, st *stats, covered map[string]bool) (map[string]time.Time, error) {

	paths, err := p.changedSince(ctx, cutoff)
	if err != nil {
		return nil, err
	}
	st.DeltaListed = len(paths)
	if len(paths) > maxDelta {
		// The clock is consulted here and nowhere else in this provider, and
		// it is not the substitution D12 forbids: the data's own date stays
		// the archive's (DataAsOf), and what the clock measures is whether the
		// FEED is still being maintained -- a question about today.
		age := p.now().Sub(cutoff)
		days := ageDays(age)
		if age > maxArchiveAge {
			return nil, fmt.Errorf(
				"redhat: %d documents have changed since the %s archive was built and that archive "+
					"is %d days old, past the %d documents and %d days this will fetch one at a time; "+
					"the archive has stopped being rebuilt rather than merely lagging",
				len(paths), cutoff.Format("2006-01-02"), days, maxDelta, int(maxArchiveAge/(24*time.Hour)))
		}
		fmt.Fprintf(p.progress,
			"redhat: %d documents have changed since the %s archive was built, past the %d a delta "+
				"usually holds, but that archive is %d days old and still being rebuilt, so they are "+
				"fetched one at a time (QA 2026-11-06: Red Hat regenerated its corpus)\n",
			len(paths), cutoff.Format("2006-01-02"), maxDelta, days)
	}

	fetched := map[string]time.Time{}
	err = p.eachDocument(ctx, paths, func(rel string, d *document) error {
		if d == nil {
			// The document is listed and no longer served. changes.csv and
			// deletions.csv are written separately, so a document withdrawn
			// between the two being generated is a race rather than a fault —
			// counted, and not a reason to fail a build.
			st.DeltaGone++
			return nil
		}
		st.DeltaFetched++
		// By the document's own id, never by file name: keyed on the base
		// name, any spelling drift between a changes.csv row and the archive
		// entry would make the walk emit the archive's stale copy AFTER the
		// delta's -- the failure direction the old order never had. The id
		// is what convert keys the record on, so skip and record agree. The
		// value is this copy's revision date, which the walk compares
		// against the archive copy's (D135).
		if id := cveOf(d); id != "" {
			fetched[id] = revisionOf(d)
		}
		adv, ok := convert(d, st)
		if !ok {
			return nil
		}
		for _, a := range adv.Affected {
			covered[a.Ecosystem] = true
		}
		if err := emit(adv); err != nil {
			return err
		}
		st.DeltaAdvisories++
		return nil
	})
	return fetched, err
}

// deltaWorkers is how many documents are fetched at once.
//
// Sequentially, 1,827 documents took about nineteen minutes — the requests are
// latency-bound, not bandwidth-bound, so the machine spends almost all of it
// waiting. Eight is enough to make the pass a few minutes without being rude to
// a service that is giving the data away, and it is what lets the daily publish
// job fit its timeout at all.
const deltaWorkers = 8

// eachDocument fetches paths concurrently and hands them to fn IN ORDER.
//
// The ordering is not cosmetic. Documents are emitted in the order the caller
// receives them, and the store's last-write-wins is what makes a re-emitted
// advisory replace its own record — so an out-of-order pass would make which
// version survives depend on which request happened to finish first.
//
// At most deltaWorkers fetches are outstanding OR waiting to be consumed. The
// semaphore is released by the CONSUMER rather than by the fetching goroutine,
// which is the part that bounds memory: releasing on completion would let a
// slow document at the front of the queue accumulate every later result behind
// it, and a single CSAF document can be 94 MB.
func (p *Provider) eachDocument(ctx context.Context, paths []string,
	fn func(rel string, d *document) error) error {

	type result struct {
		doc *document
		err error
	}
	// Cancelled on the way out, so a failure stops the fetches still running
	// rather than leaving them to finish into a slice nobody reads.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, deltaWorkers)
	slots := make([]chan result, len(paths))
	for i := range slots {
		slots[i] = make(chan result, 1)
	}
	go func() {
		for i, rel := range paths {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			go func(i int, rel string) {
				d, err := p.document(ctx, rel)
				slots[i] <- result{d, err}
			}(i, rel)
		}
	}()

	for i, rel := range paths {
		// Checked BEFORE the select, not only inside it. A select whose cases
		// are both ready picks at RANDOM, so the ctx.Done() arm alone makes
		// cancellation probabilistic rather than prompt: with results already
		// buffered the loop kept consuming, and the test asserting otherwise
		// failed three runs in ten. With this check it is 12 for 12.
		//
		// The two are redundant for CORRECTNESS and a mutation of either
		// survives, which is recorded here rather than left to be rediscovered:
		// delete this and the select still stops eventually, delete the select
		// arm and this still stops. What only this one gives is stopping at a
		// known point, and a flaky test is worse than no test.
		if err := ctx.Err(); err != nil {
			return err
		}
		var r result
		select {
		case r = <-slots[i]:
		case <-ctx.Done():
			return ctx.Err()
		}
		// Every slot that can be received from was spawned, and every spawn
		// took a token, so this cannot block.
		<-sem
		if r.err != nil {
			return r.err
		}
		if err := fn(rel, r.doc); err != nil {
			return err
		}
	}
	return nil
}

// changedSince reads changes.csv and returns the paths modified on or after
// cutoff.
//
// The file is sorted NEWEST FIRST, and the scan stops at the first row older
// than the cutoff instead of reading all 62,989.
//
// That early exit is a COST decision, not a correctness one, and the
// distinction is worth stating because a mutation of it survives the whole
// test table: replacing the break with a continue reads the rest of the file
// and produces exactly the same delta. What makes stopping early SAFE is the
// sort-order check below, which is tested — and the two belong together, since
// a continue would need no such check.
func (p *Provider) changedSince(ctx context.Context, cutoff time.Time) ([]string, error) {
	body, err := p.get(ctx, p.baseURL+"/"+changesFile)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	r := csv.NewReader(body)
	r.FieldsPerRecord = 2
	r.ReuseRecord = true

	var (
		out  []string
		last time.Time
		rows int
	)
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("redhat: read %s: %w", changesFile, err)
		}
		rows++
		when, err := time.Parse(time.RFC3339, rec[1])
		if err != nil {
			return nil, fmt.Errorf("redhat: %s row %d has an unreadable timestamp %q: %w",
				changesFile, rows, rec[1], err)
		}
		if rows > 1 && when.After(last) {
			return nil, fmt.Errorf(
				"redhat: %s is not sorted newest first (row %d is %s, after the row before it at "+
					"%s); stopping early on it would silently miss documents",
				changesFile, rows, when.Format(time.RFC3339), last.Format(time.RFC3339))
		}
		last = when
		if when.Before(cutoff) {
			break
		}
		if !changesPath.MatchString(rec[0]) {
			return nil, fmt.Errorf(
				"redhat: %s row %d names %q, which is not a document path", changesFile, rows, rec[0])
		}
		// rec is reused by the reader, so the string has to be copied out.
		out = append(out, string([]byte(rec[0])))
	}
	// The file lists every document published, so one with no rows is a
	// failed answer behind a 200 -- a truncated regeneration, a proxy's empty
	// body -- and not the statement "nothing changed since the archive",
	// which is rows that are all older than the cutoff.
	if rows == 0 {
		return nil, fmt.Errorf("redhat: %s lists no documents; the feed lists every document it "+
			"publishes, so an empty file is a failed download and not an archive with nothing newer", changesFile)
	}
	return out, nil
}

// document fetches one CSAF document, or nil if it is no longer published.
//
// Only a 404 yields nil. Every other failure — a network error, a 5xx, a body
// that will not parse — fails the build, because this pass exists to close a
// known gap and a delta that quietly closed only part of it would be worse
// than not having one: the database would look complete and be somewhere in
// between.
// document fetches one CSAF document, retrying a transient failure (D58).
//
// The retry exists because a single closed connection killed a 42-minute
// build on 2026-08-13, on document 2,448 of a delta pass. D49's rule is
// unchanged and is why that hurt: only a 404 yields nil, and everything else
// fails the build rather than quietly closing part of the gap this pass
// exists for. What that rule did not do is separate "the feed is gone" from
// "the socket hiccuped", and retryable() is where that separation lives.
func (p *Provider) document(ctx context.Context, rel string) (*document, error) {
	var lastErr error
	for attempt := 1; attempt <= deltaAttempts; attempt++ {
		if attempt > 1 {
			if err := sleepOrDone(ctx, deltaBackoff(attempt-1)); err != nil {
				return nil, err
			}
		}
		if attempt > 1 {
			p.retried.Add(1)
		}
		d, status, err := p.documentOnce(ctx, rel)
		if err == nil {
			// Counted only when a retry is what produced the answer, so
			// the two numbers say different things: retried is how much
			// extra work the pass did, rescued is how many builds it saved.
			if attempt > 1 {
				p.rescued.Add(1)
			}
			return d, nil
		}
		lastErr = err
		if !retryable(err, status) {
			return nil, err
		}
	}
	// The last error, not a summary of all of them. A reader needs the one
	// that ended it and the document it names; "3 attempts failed" without
	// the cause is a worse message than the cause alone.
	return nil, fmt.Errorf("redhat: %d attempts: %w", deltaAttempts, lastErr)
}

// documentOnce is one attempt. It returns the HTTP status alongside the error
// so the caller can tell a 503 from a closed connection without parsing a
// message; status is 0 when the request never produced a response.
func (p *Provider) documentOnce(ctx context.Context, rel string) (*document, int, error) {
	ctx, cancel := context.WithTimeout(ctx, deltaRequestTimeout)
	defer cancel()

	url := p.baseURL + "/" + rel
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("redhat: fetch %s: %w", url, err)
	}
	// Drained, not just closed. json.Decode stops at the end of the VALUE, so
	// any trailing byte left in the body makes net/http give up on the
	// connection instead of returning it to the pool — and this loop runs
	// 1,827 times against a two-day-old archive. Without the drain every
	// document costs a fresh TCP and TLS handshake and leaves a socket in
	// TIME_WAIT; it showed up first as an unrelated package's tests failing to
	// bind a port during `go test ./...`.
	defer func() {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
	}()
	if resp.StatusCode == http.StatusNotFound {
		return nil, resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("redhat: fetch %s: %s", url, resp.Status)
	}
	var d document
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDocument)).Decode(&d); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("redhat: parse %s: %w", url, err)
	}
	return &d, resp.StatusCode, nil
}
