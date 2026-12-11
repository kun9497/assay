package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/pkgmeta"
)

// D188: Debian's security tracker says three things about a source package,
// a CVE and a release: resolved, open, or undetermined -- "it is not known
// whether the package is affected". OSV's Debian export writes undetermined
// exactly as it writes open, a range from 0 with no fix, and carries no
// field that tells them apart. Read from OSV alone, a CVE nobody at Debian
// has looked into was reported as affected, took NVD's band and failed
// `--fail-on high` (pam CVE-2025-8941 on every Debian 12 image, undetermined
// since August 2025). Trivy and Grype both drop these at database build.
//
// The tracker's own JSON is the one place the word is published, so
// `db build` reads it when it fetches Debian, the way it reads Canonical's
// tracker for Ubuntu (D85), and stamps the fix-less range. The scan never
// fetches it (D14).

// DefaultDebianTrackerURL is the tracker's whole state as one JSON document:
// source package, then CVE or temporary id, then release codename.
const DefaultDebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"

// debianTracker holds, for every (release key, source package, id) the
// tracker records as not resolved, whether its status is undetermined.
// Resolved entries are not kept: they carry a fixed version or the
// not-affected "0", and OSV's own range already says which.
type debianTracker struct {
	undetermined map[string]bool
	// tuples is every release entry read, kept or not, under a release this
	// build keys: zero means the document held nothing this could use.
	tuples int
	asOf   time.Time
}

func debianTrackerKey(ecosystem, pkg, id string) string {
	return ecosystem + "\x00" + pkg + "\x00" + id
}

// lookup reports whether the tracker names the tuple as not resolved, and
// whether its status is undetermined. Nil-safe: no tracker names nothing.
func (t *debianTracker) lookup(ecosystem, pkg, id string) (undetermined, found bool) {
	if t == nil {
		return false, false
	}
	undetermined, found = t.undetermined[debianTrackerKey(ecosystem, pkg, id)]
	return undetermined, found
}

// debianTrackerEntry is the part of one CVE's record under one package that
// this reads.
type debianTrackerEntry struct {
	Releases map[string]struct {
		Status string `json:"status"`
	} `json:"releases"`
}

// parseDebianTracker reads the tracker document from r one source package at
// a time: the document is about 100 MB, and decoded whole it is several
// times that in maps.
//
// A release the store does not key by a codename this build knows (sid, a
// codename newer than pkgmeta's table) is skipped: there is no Debian:sid
// key to stamp.
func parseDebianTracker(r io.Reader) (*debianTracker, error) {
	keys := map[string]string{}
	for codename, release := range pkgmeta.DebianReleases() {
		keys[codename] = "Debian:" + release
	}
	t := &debianTracker{undetermined: map[string]bool{}}
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("read the document: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("the document is not a JSON object")
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("read a package name: %w", err)
		}
		pkg, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("a package name is not a string")
		}
		var entries map[string]debianTrackerEntry
		if err := dec.Decode(&entries); err != nil {
			return nil, fmt.Errorf("package %s: %w", pkg, err)
		}
		for id, e := range entries {
			for codename, rel := range e.Releases {
				eco, ok := keys[codename]
				if !ok {
					continue
				}
				t.tuples++
				switch rel.Status {
				case "undetermined":
					t.undetermined[debianTrackerKey(eco, pkg, id)] = true
				case "open":
					t.undetermined[debianTrackerKey(eco, pkg, id)] = false
				}
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("read the end of the document: %w", err)
	}
	return t, nil
}

// loadDebianTracker fetches and parses the tracker. A document that cannot
// be fetched, does not parse, or holds no tuple for a release this build
// keys is an error: built without it, every undetermined entry would be
// reported as affected again, and a night's database would differ from the
// night before for no reason a reader could see (D157's reasoning).
func (p *Provider) loadDebianTracker(ctx context.Context) (*debianTracker, error) {
	u := p.debianTrackerURL
	if u == "" {
		u = DefaultDebianTrackerURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w; set DEBIAN_TRACKER_ENABLE=0 to build without Debian's undetermined states", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s; set DEBIAN_TRACKER_ENABLE=0 to build without Debian's undetermined states", u, resp.Status)
	}
	t, err := parseDebianTracker(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w; set DEBIAN_TRACKER_ENABLE=0 to build without Debian's undetermined states", u, err)
	}
	if t.tuples == 0 {
		return nil, fmt.Errorf("%s: no entry for any release this build keys -- the tracker's format or its "+
			"codenames have changed; set DEBIAN_TRACKER_ENABLE=0 to build without Debian's undetermined states", u)
	}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if when, err := http.ParseTime(lm); err == nil {
			t.asOf = when.UTC()
		}
	}
	n := 0
	for _, und := range t.undetermined {
		if und {
			n++
		}
	}
	asOf := "unknown"
	if !t.asOf.IsZero() {
		asOf = t.asOf.Format(time.RFC3339)
	}
	fmt.Fprintf(p.progress, "osv: debian tracker (D188): %d release entr(y/ies) read, %d undetermined, as of %s\n", t.tuples, n, asOf)
	return t, nil
}

// debianCVERe is the id the tracker files an entry under, as an OSV record
// names it: DEBIAN-CVE-2025-8941 is the tracker's CVE-2025-8941.
var debianCVERe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]+$`)

// debianTrackerIDs are the tracker ids an OSV Debian record may be filed
// under: its own id less OSV's DEBIAN- prefix, and each CVE it names as
// upstream (D3).
func debianTrackerIDs(a advisory.Advisory) []string {
	var ids []string
	if id := strings.TrimPrefix(a.ID, "DEBIAN-"); debianCVERe.MatchString(id) {
		ids = append(ids, id)
	}
	for _, u := range append(append([]string{}, a.Upstream...), a.Aliases...) {
		if debianCVERe.MatchString(u) && (len(ids) == 0 || ids[0] != u) {
			ids = append(ids, u)
		}
	}
	return ids
}

// stampDebianUndetermined marks every fix-less Debian range of a whose
// tuple the tracker records as undetermined. A tuple the tracker does not
// name, or names as open, is left as it was: a miss must fail toward
// reporting, and the two snapshots are fetched minutes apart.
//
// A record naming several CVEs is stamped only when every one the tracker
// knows for the package and release is undetermined: one open CVE among
// them is an affected range.
func stampDebianUndetermined(a *advisory.Advisory, t *debianTracker, st *stats) {
	if t == nil {
		return
	}
	ids := debianTrackerIDs(*a)
	for i := range a.Affected {
		aff := &a.Affected[i]
		if !strings.HasPrefix(aff.Ecosystem, "Debian:") {
			continue
		}
		for j := range aff.Ranges {
			rng := &aff.Ranges[j]
			if !rangeIsFixless(*rng) || rng.FixState != "" {
				continue
			}
			if st != nil {
				st.DebianFixless++
			}
			named, all := false, true
			for _, id := range ids {
				und, found := t.lookup(aff.Ecosystem, aff.Name, id)
				if !found {
					continue
				}
				named = true
				if !und {
					all = false
				}
			}
			if !named {
				continue
			}
			if st != nil {
				st.DebianTrackerNamed++
			}
			if all {
				rng.FixState = advisory.FixStateUndetermined
				if st != nil {
					st.DebianStampedUndetermined++
				}
			}
		}
	}
}

// WithDebianTracker gates D188's sub-fetch and returns p for chaining. Off
// from New(), on in production through DEBIAN_TRACKER_ENABLE, for the
// reason WithUbuntuTracker gives: the tests that fetch a Debian archive
// have no tracker beside them.
func (p *Provider) WithDebianTracker(enabled bool) *Provider {
	p.debianTrackerEnabled = enabled
	return p
}

// DebianTrackerEnabled reports whether D188's tracker is on, for the wiring
// test in cmd/assay.
func (p *Provider) DebianTrackerEnabled() bool { return p.debianTrackerEnabled }

// debianTrackerDisabledDisclosure is printed when Debian is fetched with the
// tracker off: a build that narrows what it knows must say so.
const debianTrackerDisabledDisclosure = "osv: DEBIAN_TRACKER_ENABLE=0 -- a CVE Debian's tracker records as " +
	"undetermined will be reported as affected, as OSV exports it; the tracker was not consulted"
