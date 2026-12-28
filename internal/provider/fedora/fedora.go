// Package fedora converts Fedora's Bodhi security updates into the internal
// advisory shape (D1) -- the last of the buildable RPM-family distros
// (D75), following Amazon Linux (D73) and Oracle Linux (D74) as assay's
// third non-OSV *advisory* provider.
//
// There is no OSV shortcut here at all, unlike Rocky and AlmaLinux: measured
// 2026-08-19, osv-vulnerabilities.storage.googleapis.com/Fedora/all.zip is a
// bare 404, the bucket lists nothing under a "Fedora" prefix, and
// api.osv.dev/v1/query rejects both "Fedora" and "Fedora:43" as an invalid
// ecosystem. ossf/osv-schema simply has no Fedora ecosystem. So this
// provider reads Bodhi's own updates REST API -- the same feed grype/vunnel
// use -- and normalizes it into OSV shape itself, the same move D74 made for
// Oracle's OVAL archive.
//
// Three hazards ship with this slice, counted and disclosed rather than
// hidden:
//
//  1. EPEL fold-in. EPEL-9's release.version field is literally "9" -- keying
//     on version digits alone would fold RHEL-9 add-on advisories into
//     "Fedora:9". This provider filters on release.id_prefix == "FEDORA"
//     defensively (dropAndCount, see convertUpdate), on top of querying each
//     release by its own Bodhi name ("F43", not a bare "43").
//  2. CVE extraction is regex-over-prose, not structured. Bodhi's REST API
//     carries no dedicated CVE reference field at all (measured 2026-08-19:
//     even updateinfo.xml, the rejected alternative, has zero structured
//     reference type="cve" entries) -- vunnel's title-only method reaches
//     62.7% of updates, and scanning the notes field too raises that to a
//     measured ceiling of 81.7%. The remaining 18.3% is not silently
//     dropped: every update with no extractable CVE anywhere in title+notes
//     still becomes a finding, reachable by its own FEDORA-* id, and is
//     counted in stats.NoExtractableCVE so the miss is loud rather than a
//     number nobody sees.
//  3. Feeds freeze at EOL. A Fedora release is supported for about 13
//     months; F42 archived 2026-05-27 and its Bodhi data is now a
//     permanently frozen lower bound. Fetch prints which releases it asked
//     for and names this hazard explicitly (eolDisclosure below) -- the scan
//     side has no way to know a release went EOL, so the disclosure has to
//     live at build time.
//
// No CVSS vector exists anywhere in Bodhi's data (measured 2026-08-19: 0%).
// Severity is Bodhi's own five-word ladder -- urgent/high/medium/low/
// unspecified -- stored losslessly as a VENDOR_WORD entry (D13, D71
// decision 2) rather than renamed onto RHSA's Critical/Important/Moderate/
// Low vocabulary; the NVD join carries the rest via the CVE this provider
// places in Related.
package fedora

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
)

// SourceName identifies records this provider supplied.
const SourceName = "fedora"

// DefaultBaseURL is Bodhi's updates REST endpoint.
const DefaultBaseURL = "https://bodhi.fedoraproject.org/updates/"

// pageSize is Bodhi's own documented maximum rows per page (measured
// 2026-08-19).
const pageSize = 100

// Release names one Bodhi release to fetch: the Bodhi release NAME the
// releases= query parameter takes ("F43", never a bare "43" -- release
// names are what tells Fedora and EPEL apart before id_prefix is even
// read) and the release-qualified ecosystem key it populates (D6).
type Release struct {
	Name      string
	Ecosystem string
}

// DefaultReleases is Bodhi's current stable Fedora releases, measured
// 2026-11-23 against https://bodhi.fedoraproject.org/releases/?rows_per_page=100:
// F43 (end of life 2026-12-02), F44 and F45; F46 is pending (rawhide) and
// F42 was archived 2026-05-27. Fedora's ~6-month cadence and ~13-month
// support window mean this list changes roughly twice a year.
//
// It is a list a person keeps, and it had fallen behind: measured
// 2026-08-19 as F43 and F44 and not looked at again, so F45 -- current for
// weeks, 685 stable security updates -- was never fetched, every Fedora 45
// scan reported its packages not evaluated, and the build log went on
// calling the pair "Bodhi's current stable releases" (QA 2026-11-20). The
// revisit is recorded in docs/deferred-decisions.md; a release dropped from
// here is frozen by D110, not lost.
var DefaultReleases = []Release{
	{Name: "F43", Ecosystem: "Fedora:43"},
	{Name: "F44", Ecosystem: "Fedora:44"},
	{Name: "F45", Ecosystem: "Fedora:45"},
}

// totalShortfallPercent is how far short of Bodhi's own total a release's
// walk may fall and still be taken as complete. Not zero: an update can
// leave the stable set while the pages are being walked, and the total is
// the one page 1 reported.
const totalShortfallPercent = 2

// pageRequestTimeout bounds ONE page fetch. Measured 2026-08-19: ~18s/100
// rows, heavier than a typical REST page because Bodhi embeds full comment
// threads. Generous margin over that, the same reasoning nvd.Provider's own
// client.Timeout doc comment gives for NVD's page latency: a page that is
// still running after this has hung rather than being slow.
const pageRequestTimeout = 2 * time.Minute

// maxPageBytes caps one page response. Bodhi's heaviest measured slice (3
// full releases, comment threads and all) was 30MB across ~32 pages, so a
// single page is ordinarily a few MB; this is a defensive ceiling against a
// misrouted response (an HTML error page, a redirect target) being read as
// an unbounded stream, not a bound expected to bind in practice.
const maxPageBytes = 64 << 20

// userAgent is descriptive rather than a browser string on purpose. Bodhi is
// fronted by the Anubis anti-bot proxy, and the research this slice shipped
// from measured a browser User-Agent getting "Access Denied" while plain
// curl/urllib passed -- Go's own default transport already looks nothing
// like a browser, and naming this build explicitly is the polite version of
// that same fact rather than an attempt to look like something else.
const userAgent = "assay-db-build/1.0 (+https://github.com/kun9497/assay)"

// eolDisclosure names which releases were fetched and the EOL-freeze hazard
// (#3 in the package doc comment): a scan of an EOL'd Fedora image has no
// in-band way to know its data stopped moving, so the warning has to live
// here, at build time, and in FEDORA_ENABLE's usage text -- mirroring how
// amazon.extrasDisclosure's own doc comment justifies printing a coverage
// gap rather than leaving it to a comment nobody reads.
func eolDisclosure(releases []Release) string {
	names := make([]string, len(releases))
	for i, r := range releases {
		names[i] = r.Name
	}
	return fmt.Sprintf(
		"fedora: fetching %s only (this build's list of current releases) -- Fedora's ~13-month "+
			"support window means an EOL'd release (F42 archived 2026-05-27) gets NO new "+
			"advisories from this feed ever again; a scan of an EOL'd Fedora image is a frozen "+
			"lower bound with no in-band signal that it stopped moving (docs/deferred-decisions.md)",
		strings.Join(names, ", "))
}

type Options struct {
	// Releases defaults to DefaultReleases. A test seam, the same role
	// amazon.Options.Repos and oracle.Options.URL play: it lets a test point
	// at an httptest server without DefaultReleases' live Bodhi endpoint
	// ever being reached.
	Releases []Release
	// BaseURL defaults to DefaultBaseURL. A test seam for the same reason.
	BaseURL string
	// KojiURL is the build system each fix's epoch is held against, or ""
	// to ask none (crossCheck). Not defaulted here, so a Provider built
	// without it reaches no second host; `db build` passes DefaultKojiURL.
	KojiURL string
	// Progress is where the EOL disclosure, per-page lines and the fetch
	// summary go, or nil for io.Discard.
	Progress io.Writer
}

type Provider struct {
	releases []Release
	baseURL  string
	kojiURL  string
	progress io.Writer
	client   *http.Client
	// prior is what the seed's build learned about its fixes' epochs.
	prior map[string]store.BuildEpoch
}

func New(opts Options) *Provider {
	releases := opts.Releases
	if len(releases) == 0 {
		releases = DefaultReleases
	}
	baseURL := opts.BaseURL
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	progress := opts.Progress
	if progress == nil {
		progress = io.Discard
	}
	return &Provider{
		releases: releases,
		baseURL:  baseURL,
		kojiURL:  opts.KojiURL,
		progress: progress,
		client:   &http.Client{Timeout: pageRequestTimeout},
	}
}

func (p *Provider) Name() string { return "Fedora Bodhi Updates" }

// ReadSeed implements provider.SeedReader.
func (p *Provider) ReadSeed(prior store.Provenance) { p.prior = prior.BuildEpochs }

// Fetch pages Bodhi's updates REST API for every configured release and
// emits one advisory per FEDORA-* update.
func (p *Provider) Fetch(ctx context.Context, emit func(advisory.Advisory) error) (store.Provenance, error) {
	fmt.Fprintln(p.progress, eolDisclosure(p.releases))

	var st stats
	var sources []string
	covered := map[string]bool{}
	var asOf time.Time
	haveAsOf := true
	total := 0
	// Each release key dated by its own updates (D113 revised, QA 2026-12-03
	// F5): with only the provider-wide minimum below, a week-old F43 made
	// every F44 scan under --db-max-age 24h exit 2 on data it never read.
	keyAsOf := map[string]time.Time{}
	// Held until every release is read: the update that states a package's
	// epoch may come after the one that lost it, or in another release
	// (restoreEpochs).
	var held []advisory.Advisory
	hold := func(a advisory.Advisory) error {
		held = append(held, a)
		return nil
	}

	for _, r := range p.releases {
		if err := ctx.Err(); err != nil {
			return store.Provenance{}, err
		}
		kept, relAsOf, err := p.fetchRelease(ctx, r, hold, &st)
		if err != nil {
			return store.Provenance{}, fmt.Errorf("fedora: %s: %w", r.Ecosystem, err)
		}
		// D20's guard, the same shape amazon.Fetch and oracle.Fetch both end
		// on: a release yielding zero advisories means the security-type
		// filter broke, the id_prefix guard ate everything, or the feed's
		// shape changed -- not that Bodhi published no security update for a
		// current release. A database that silently holds none turns every
		// later scan of that release into a clean report at exit 0.
		if kept == 0 {
			return store.Provenance{}, fmt.Errorf(
				"fedora: %s yielded no advisories out of %d updates; "+
					"the feed's shape may have changed or the security-type/id_prefix filter no longer matches",
				r.Ecosystem, st.Updates)
		}
		total += kept
		covered[r.Ecosystem] = true
		sources = append(sources, p.pageURL(r.Name, 1))
		if relAsOf.IsZero() {
			haveAsOf = false
			continue
		}
		keyAsOf[r.Ecosystem] = relAsOf
		// The stalest release wins (amazon.Fetch's own reasoning, applied
		// here across two releases instead of two repos): a database is
		// only as fresh as its least current source.
		if asOf.IsZero() || relAsOf.Before(asOf) {
			asOf = relAsOf
		}
	}
	if !haveAsOf {
		// If any release gave no timestamp at all, the aggregate is unknown
		// rather than the other release's date: reporting a floor we cannot
		// establish is the over-claim D12 exists to prevent.
		asOf = time.Time{}
	}

	answered, learned, split := p.crossCheck(ctx, held, &st)
	if err := ctx.Err(); err != nil {
		return store.Provenance{}, err
	}
	restoreEpochs(held, answered, &st)
	split()
	for _, a := range held {
		if err := emit(a); err != nil {
			return store.Provenance{}, err
		}
	}

	fmt.Fprintln(p.progress, "fedora: "+st.String())

	ecos := make([]string, 0, len(covered))
	for e := range covered {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)

	prov := store.Provenance{
		Source:     strings.Join(sources, ", "),
		DataAsOf:   asOf,
		Records:    total,
		Ecosystems: ecos,
	}
	if len(learned) > 0 {
		prov.BuildEpochs = learned
	}
	if len(keyAsOf) > 0 {
		prov.KeyAsOf = keyAsOf
	}
	return prov, nil
}

// progressEveryPages gates the per-page line. 1, not a larger stride:
// mirroring nvd.Provider.Annotate's own reasoning verbatim -- a page here is
// ~18s measured, so a full current-releases sync is on the order of twenty
// pages, and the line doubles as the pacing signal (nvd's own doc comment:
// "lines that stop arriving mean stalled, not slow"). A named constant
// rather than a bare "print every time" so a future release count that made
// per-page output too noisy has one place to widen the stride.
const progressEveryPages = 1

// fetchRelease pages through one release's security updates and emits every
// advisory it converts. asOf is the LATEST date_stable seen among this
// release's updates, computed even for one that is later skipped (D12).
func (p *Provider) fetchRelease(ctx context.Context, r Release, emit func(advisory.Advisory) error, st *stats) (int, time.Time, error) {
	var asOf time.Time
	kept := 0
	page := 1
	// received is every DISTINCT update the walk was handed; promised is the
	// total page 1 said the release holds. Distinct, because a page boundary
	// that moves while the walk runs hands the same update over twice and
	// another not at all: counting rows, ten rows holding nine updates met a
	// promise of ten and the release was declared read with an advisory
	// missing (QA 2026-12-03 K4).
	received, promised := 0, 0
	seenAlias := map[string]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return kept, asOf, err
		}
		resp, err := p.fetchPageRetrying(ctx, r.Name, page, st)
		if err != nil {
			return kept, asOf, err
		}
		if page == 1 {
			promised = resp.Total
		}
		for _, u := range resp.Updates {
			// An update without an alias cannot be told from another, so it
			// is counted as received, as every row was before; convertUpdate
			// skips it as SkippedNoID either way.
			if u.Alias == "" || !seenAlias[u.Alias] {
				received++
			}
			if u.Alias != "" {
				if seenAlias[u.Alias] {
					st.RepeatedUpdates++
					continue
				}
				seenAlias[u.Alias] = true
			}
			st.Updates++
			// Defense in depth against the EPEL fold-in hazard (#1 in the
			// package doc comment): releases= already scopes the query to
			// "F43"/"F44", which EPEL's own release names ("EPEL-9") never
			// collide with, but a server-side change to that filter must
			// not silently start folding EPEL-9 advisories (whose
			// release.version is literally "9") into a Fedora key.
			if !strings.EqualFold(u.Release.IDPrefix, "FEDORA") {
				st.SkippedWrongPrefix++
				continue
			}
			// An update of another release answering this release's query
			// would be stored under this release's key with the other
			// release's fixed builds: an F44 package at 1.5.0 judged against
			// F43's fix 1.0.0 and passed (QA 2026-12-03 F6). The release
			// names itself in release.name ("F44") and release.version
			// ("44"); each is checked when present, and an absent one is no
			// evidence either way. Refused rather than skipped: Bodhi
			// answering one release's query with another's updates is a
			// broken filter, and the release it was asked about was not read.
			if got, ok := wrongRelease(u.Release, r); ok {
				return kept, asOf, fmt.Errorf(
					"update %s names release %s in a response to the query for %s: the response is not %s's, so the release was not read",
					u.Alias, got, r.Name, r.Name)
			}
			adv, when, ok := convertUpdate(u, r.Ecosystem, st)
			if when.After(asOf) {
				asOf = when
			}
			if !ok {
				continue
			}
			if err := emit(adv); err != nil {
				return kept, asOf, err
			}
			st.Advisories++
			kept++
		}
		if page%progressEveryPages == 0 || page >= resp.Pages {
			fmt.Fprintf(p.progress, nlFmt("fedora: %s page %d/%d, %d updates -> %d advisories so far"),
				r.Name, page, resp.Pages, st.Updates, st.Advisories)
		}
		if resp.Pages <= 0 || page >= resp.Pages {
			break
		}
		page++
	}
	// The loop above stops on each response's OWN "pages", so a 200 that
	// decodes to nothing ({} or null), or a later page reporting fewer
	// pages than page 1 did, ended the release as complete: 100 of 1,721
	// updates, the release declared covered, its scans clean (QA
	// 2026-11-20). Bodhi says how many updates there are; a walk that got
	// materially fewer did not read the release.
	if short := promised - received; promised > 0 && short*100 > promised*totalShortfallPercent {
		return kept, asOf, fmt.Errorf(
			"received %d of the %d updates Bodhi reported for %s: the walk ended early (an empty or reshaped page), so the release was not read",
			received, promised, r.Name)
	}
	return kept, asOf, nil
}

// wrongRelease reports the release an update names when it is not r: its
// release.name against r.Name, its release.version against the number in
// r.Name. A field Bodhi left empty is not a contradiction.
func wrongRelease(got bodhiRelease, r Release) (string, bool) {
	if name := strings.TrimSpace(got.Name); name != "" && !strings.EqualFold(name, r.Name) {
		return name, true
	}
	want := strings.TrimLeft(r.Name, "Ff")
	if v := strings.TrimSpace(got.Version); v != "" && want != r.Name && v != want {
		return "version " + v, true
	}
	return "", false
}

// nlFmt appends a newline to a format string. Assembled rather than typed,
// per CLAUDE.md's "never type an escape sequence as a literal": one helper
// is cheaper than remembering that at every call site (nvd.nlFmt's own
// doc comment gives the identical reasoning).
func nlFmt(s string) string { return s + string(rune(10)) }

// pageURL builds one page's request URL.
func (p *Provider) pageURL(release string, page int) string {
	v := url.Values{}
	v.Set("status", "stable")
	v.Set("type", "security")
	v.Set("releases", release)
	v.Set("rows_per_page", strconv.Itoa(pageSize))
	v.Set("page", strconv.Itoa(page))
	return p.baseURL + "?" + v.Encode()
}

// fetchPageOnce is one attempt at one page. It returns the HTTP status
// alongside the error so the caller can classify without parsing a message;
// status is 0 when the request never produced a response.
func (p *Provider) fetchPageOnce(ctx context.Context, release string, page int) (bodhiPage, int, error) {
	u := p.pageURL(release, page)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return bodhiPage{}, 0, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := p.client.Do(req)
	if err != nil {
		return bodhiPage{}, 0, fmt.Errorf("fedora: fetch %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return bodhiPage{}, resp.StatusCode, fmt.Errorf("fedora: fetch %s: %s", u, resp.Status)
	}
	var page_ bodhiPage
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxPageBytes)).Decode(&page_); err != nil {
		return bodhiPage{}, resp.StatusCode, fmt.Errorf("fedora: decode %s: %w", u, err)
	}
	return page_, resp.StatusCode, nil
}

// fetchPageRetrying retries one page through a transient failure (D58's
// shape, narrowed per this package's own retryable -- see retry.go).
func (p *Provider) fetchPageRetrying(ctx context.Context, release string, page int, st *stats) (bodhiPage, error) {
	var lastErr error
	for attempt := 1; attempt <= pageAttempts; attempt++ {
		if attempt > 1 {
			if err := sleepOrDone(ctx, pageBackoff(attempt-1)); err != nil {
				return bodhiPage{}, err
			}
			st.Retried++
		}
		resp, status, err := p.fetchPageOnce(ctx, release, page)
		if err == nil {
			// Counted only when a retry is what produced the answer, the
			// same split redhat.document keeps between "retried" (extra
			// work) and "rescued" (builds saved).
			if attempt > 1 {
				st.Rescued++
			}
			return resp, nil
		}
		lastErr = err
		if stopped := ctx.Err(); stopped != nil {
			return bodhiPage{}, stopped
		}
		if !retryable(err, status) {
			return bodhiPage{}, err
		}
	}
	return bodhiPage{}, fmt.Errorf("fedora: %d attempts fetching %s page %d: %w",
		pageAttempts, release, page, lastErr)
}

// stats accumulates what a sync discarded, for Options.Progress -- the same
// discipline amazon.stats and oracle.stats exist for.
type stats struct {
	Updates              int
	Advisories           int
	Packages             int
	SkippedNonSecurity   int
	SkippedWrongPrefix   int
	SkippedNoID          int
	SkippedNoPackages    int
	SkippedBadNVR        int
	SkippedNonRPMBuild   int
	UnrecognizedSeverity int
	// NoExtractableCVE is hazard #2's own counter (package doc comment): an
	// update whose title+notes carried no regex-matchable CVE anywhere.
	// Still emitted -- reachable by its own FEDORA-* id -- but counted so
	// the measured 18.3% ceiling is loud rather than invisible.
	NoExtractableCVE int
	// RepeatedUpdates counts rows whose alias an earlier row of the same
	// release's walk already carried (QA 2026-12-03 K4). Not counted toward
	// the promised total, and not converted twice.
	RepeatedUpdates int
	Retried         int
	Rescued         int
	// EpochsRestored counts fixes Bodhi gave epoch 0 that were stored at the
	// epoch the package's other updates state; EpochsContradicted counts those
	// left at 0 although the package has an epoch elsewhere (restoreEpochs).
	EpochsRestored     int
	EpochsContradicted int
	// The Koji cross-check (crossCheck): the builds asked about and
	// answered, the fixes given Koji's epoch, those Koji holds without one
	// although the package has one elsewhere, those whose epoch Bodhi and
	// Koji state differently, and those of the three taken from the seed
	// because Koji did not answer.
	KojiAsked       int
	KojiAnswered    int
	EpochsFromKoji  int
	EpochsFromSeed  int
	EpochsConfirmed int
	EpochsUncertain int
}

func (s stats) String() string {
	return fmt.Sprintf(
		"%d updates -> %d advisories, %d package builds; skipped %d non-security, "+
			"%d wrong id_prefix (EPEL guard), %d with no id, %d with no packages, "+
			"%d unparseable NVRs, %d non-rpm builds; %d advisories carried no recognized "+
			"severity word; %d updates carried no extractable CVE; %d row(s) repeated an update "+
			"already read; %d page fetch(es) retried, %d rescued by retry; %d fix(es) at epoch 0 given the "+
			"epoch the package's other updates state, %d left at 0 although another update states one; "+
			"Koji answered for %d of %d builds: %d fix(es) given the epoch it records, %d confirmed to have "+
			"none although the package has one elsewhere, %d uncertain because "+
			"Bodhi states another (%d of these known from the seed)",
		s.Updates, s.Advisories, s.Packages,
		s.SkippedNonSecurity, s.SkippedWrongPrefix, s.SkippedNoID, s.SkippedNoPackages,
		s.SkippedBadNVR, s.SkippedNonRPMBuild, s.UnrecognizedSeverity, s.NoExtractableCVE,
		s.RepeatedUpdates, s.Retried, s.Rescued, s.EpochsRestored, s.EpochsContradicted,
		s.KojiAnswered, s.KojiAsked, s.EpochsFromKoji, s.EpochsConfirmed, s.EpochsUncertain, s.EpochsFromSeed)
}
