package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/store"
	"github.com/kun9497/assay/internal/version"
)

// D190: Alpine's own security database, read beside OSV's Alpine archive.
//
// OSV builds its Alpine records from secdb and loses a fix row whenever the
// row's first identifier is not in OSV's copy of NVD (a reserved or
// unpublished CVE, or one published in the last day or two), whenever the CVE
// is the second identifier of a row, and whenever the row's version fails
// its pattern. Measured 2026-12-10: 9 of 7,903 fix pairs on Alpine 3.19, 51
// of 9,255 on 3.21, 234 of 11,380 on 3.25. Trivy and Grype read secdb
// themselves and report these. libpng CVE-2026-46675, fixed in 1.6.59-r0 and
// public since September, was the one the comparison of 2026-12-10 met.
//
// The supplement adds a (release, package, CVE) only where the archive holds
// no record for it at all, under an id of its own, so it never replaces what
// OSV says: OSV's record, when it exists, may carry an introduced bound secdb
// does not have.

// DefaultAlpineSecDBURL is where Alpine publishes secdb: one directory per
// release, one JSON file per repository.
const DefaultAlpineSecDBURL = "https://secdb.alpinelinux.org"

// alpineSecDBRepos are the repositories secdb publishes for a release, and
// the ones OSV's converter reads.
var alpineSecDBRepos = []string{"main", "community"}

// alpineSecDBPrefix is the supplement's id namespace. Never ALPINE-CVE-,
// which is OSV's: the store keeps one record per id.
const alpineSecDBPrefix = "ALPINE-SECDB-"

var alpineCVERe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]+$`)

// alpineCoverage is what the Alpine archive holds: every (release key,
// package, CVE) any record in it names, withdrawn records included. A
// withdrawn record is OSV saying the entry should not stand, and the
// supplement does not put it back.
type alpineCoverage struct {
	triples map[string]bool
}

func newAlpineCoverage() *alpineCoverage {
	return &alpineCoverage{triples: map[string]bool{}}
}

func alpineTriple(ecosystem, pkg, cve string) string {
	return ecosystem + "\x00" + pkg + "\x00" + cve
}

// observe notes the triples one raw archive record names. Nil-safe. A record
// that does not parse is left to convert, which reports it.
func (c *alpineCoverage) observe(data []byte) {
	if c == nil {
		return
	}
	var r struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Upstream []string `json:"upstream"`
		Related  []string `json:"related"`
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
		} `json:"affected"`
	}
	if json.Unmarshal(data, &r) != nil {
		return
	}
	ids := append(append(append([]string{strings.TrimPrefix(r.ID, "ALPINE-")}, r.Aliases...), r.Upstream...), r.Related...)
	for _, a := range r.Affected {
		if !strings.HasPrefix(a.Package.Ecosystem, "Alpine:") {
			continue
		}
		for _, id := range ids {
			if alpineCVERe.MatchString(id) {
				c.triples[alpineTriple(a.Package.Ecosystem, a.Package.Name, id)] = true
			}
		}
	}
}

// alpineSecDBFile is the part of one secdb file this reads: per package, the
// fixed version and the identifiers that version fixes. An entry is a string
// of one or more identifiers separated by spaces.
//
// DistroVersion and RepoName are the file's own statement of what it is,
// and Packages is a pointer so a document without the member is told from
// one whose list is empty: v3.3's community file is `"packages": []`, and is
// a file; `null`, `{}` and `{"packages": null}` are not (Codex review
// 2026-12-14, R7).
//
// Each element and its pkg are pointers for the same reason: `null`, `{}`
// and `{"pkg":null}` decode to a zero struct otherwise, and a zero struct is
// a package with no name and no fixes that the loop below skips -- which is
// how `"packages":[null]` emptied v3.25's community file without an error
// (Codex review 2026-12-14, R2). Secfixes is a pointer so `"secfixes":null`
// is told from a map.
type alpineSecDBFile struct {
	DistroVersion string              `json:"distroversion"`
	RepoName      string              `json:"reponame"`
	Packages      *[]*alpineSecDBItem `json:"packages"`
}

type alpineSecDBItem struct {
	Pkg *struct {
		Name     string               `json:"name"`
		Secfixes *map[string][]string `json:"secfixes"`
	} `json:"pkg"`
}

// maxSecDBFileBytes bounds one secdb file read into memory. The largest
// measured on 2026-12-14 is v3.25's community file at 187,113 bytes. A
// variable so a test can lower it.
var maxSecDBFileBytes = 64 << 20

// secdbUnreadableFloor is the fewest unreadable fixes in one file that can
// refuse the build.
const secdbUnreadableFloor = 10

// readAlpineSecDB decodes one secdb file and holds it to what was asked
// for. A body that parses is not yet the file: measured on 2026-12-14, all
// 47 files secdb serves for the 24 releases OSV covers name their own
// release and repository, so one that names another is another file, and
// stored under the requested key it would be that release's fixes on this
// one's packages.
//
// Nor is a list that parses yet a list of packages. In the same 47 files,
// every one of the 10,451 elements of packages is an object holding one pkg
// object with a non-empty name and a secfixes object of at least one fixed
// version, each version naming at least one identifier, no name, version or
// identifier null or blank, and no object anywhere repeats a key. An element of another shape contributes nothing,
// so it is refused with the file named rather than read as a package
// without fixes -- secdb lists only packages that have fixes. A repeated
// key is refused because encoding/json keeps the last one: a second
// "packages" member, however it got there, replaced the first.
func readAlpineSecDB(r io.Reader, release, repo string) (alpineSecDBFile, error) {
	var f alpineSecDBFile
	// Read whole, bounded, because the document is walked twice: once
	// decoded and once token by token for repeated keys, which the decoder
	// cannot see.
	data, err := io.ReadAll(io.LimitReader(r, int64(maxSecDBFileBytes)+1))
	if err != nil {
		return f, err
	}
	if len(data) > maxSecDBFileBytes {
		return f, fmt.Errorf("the document is larger than %d bytes", maxSecDBFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&f); err != nil {
		return f, err
	}
	// One document and nothing after it: a decoder stops at the end of the
	// first value, and an error page appended to it was read as a file.
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return f, errors.New("data follows the JSON document")
	}
	if err := secdbRepeatedKey(data); err != nil {
		return f, err
	}
	if f.Packages == nil {
		return f, errors.New("the document has no packages list")
	}
	if f.DistroVersion != release || f.RepoName != repo {
		return f, fmt.Errorf("the document says it is %q %q, not %s %s", f.DistroVersion, f.RepoName, release, repo)
	}
	for i, it := range *f.Packages {
		switch {
		case it == nil:
			return f, fmt.Errorf("packages[%d] is null, not a package", i)
		case it.Pkg == nil:
			return f, fmt.Errorf("packages[%d] has no pkg object", i)
		case blank(it.Pkg.Name):
			return f, fmt.Errorf("packages[%d] names no package", i)
		case it.Pkg.Name != strings.TrimSpace(it.Pkg.Name):
			// A padded name joins no record of the archive, so the
			// package's fixes would all read as absent and be added under
			// a name no installed package has (0 of 10,451 real names).
			return f, fmt.Errorf("packages[%d] has white space around its name %q", i, it.Pkg.Name)
		case it.Pkg.Secfixes == nil:
			return f, fmt.Errorf("packages[%d] (%s) has no secfixes object", i, it.Pkg.Name)
		case len(*it.Pkg.Secfixes) == 0:
			return f, fmt.Errorf("packages[%d] (%s) lists no fixed version", i, it.Pkg.Name)
		}
		// In key order, so the first bad version reported is the same on
		// every run.
		versions := make([]string, 0, len(*it.Pkg.Secfixes))
		for v := range *it.Pkg.Secfixes {
			versions = append(versions, v)
		}
		sort.Strings(versions)
		for _, v := range versions {
			rows := (*it.Pkg.Secfixes)[v]
			if blank(v) {
				return f, fmt.Errorf("packages[%d] (%s) has a blank fixed version %q", i, it.Pkg.Name, v)
			}
			if v != strings.TrimSpace(v) {
				// The apk comparer does not read such a version, and the
				// pair would be counted as one "this does not read".
				return f, fmt.Errorf("packages[%d] (%s) has white space around its fixed version %q", i, it.Pkg.Name, v)
			}
			if len(rows) == 0 {
				return f, fmt.Errorf("packages[%d] (%s) version %q names no identifier", i, it.Pkg.Name, v)
			}
			// Each identifier, not the list: a null one decodes to "" and,
			// like a blank one, yields no token, so a version whose every
			// row was blanked still counted its package -- the per-file
			// record `db push` holds stayed where it was while the file's
			// fixes went (review after db37d0c3, 2026-12-15: v3.25's
			// community file, 198 supplement rows to 73). What a row holds
			// beyond that is not judged here: the files write several
			// identifiers to a row, notes in parentheses and identifiers
			// that are not CVEs, and the reader takes the CVEs among them.
			for j, row := range rows {
				if blank(row) {
					return f, fmt.Errorf("packages[%d] (%s) version %q: identifier %d is null or blank", i, it.Pkg.Name, v, j)
				}
			}
		}
	}
	return f, nil
}

// blank reports a value secdb never writes and that names nothing: empty,
// null (which decodes to empty) or white space alone. Measured 2026-12-14:
// none of the 47 files' 10,451 names, 42,038 version keys or 124,415
// identifiers is one. The version "0", secdb's "not affected", is not blank.
func blank(s string) bool { return strings.TrimSpace(s) == "" }

// secdbRepeatedKey reports the first key that appears twice in one object of
// the first JSON value in data. Keys of the three outer objects (the file,
// an element, its pkg) are compared as encoding/json matches them to a
// field, case-insensitively -- "Packages" fills the same field "packages"
// does; deeper keys (secfixes' versions, which decode into a map) exactly.
func secdbRepeatedKey(data []byte) error {
	type frame struct {
		object, wantKey bool
		keys            map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []*frame
	objects := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			if top.object {
				objects--
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return nil
			}
			continue
		}
		if top != nil && top.object && top.wantKey {
			key, _ := tok.(string)
			k := key
			if objects <= 3 {
				k = foldKey(key)
			}
			if top.keys[k] {
				return fmt.Errorf("the key %q appears twice in one object; only its last value would be read", key)
			}
			top.keys[k] = true
			top.wantKey = false
			continue
		}
		// A value: whatever follows it at this level is a key again.
		if top != nil && top.object {
			top.wantKey = true
		}
		if d, ok := tok.(json.Delim); ok {
			f := &frame{object: d == '{', wantKey: d == '{', keys: map[string]bool{}}
			if f.object {
				objects++
			}
			stack = append(stack, f)
			continue
		}
		if len(stack) == 0 {
			return nil // a scalar document has no keys
		}
	}
}

// foldKey maps s to one spelling per case-folding class, the equivalence
// encoding/json uses to match a key to a field (bytes.EqualFold): each rune
// becomes the least rune of its simple-fold orbit.
func foldKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < least {
				least = f
			}
		}
		b.WriteRune(least)
	}
	return b.String()
}

// alpineSecDBStats is what the supplement prints.
type alpineSecDBStats struct {
	files, missing int // files read, and files a release does not publish
	pairs          int // (release, package, CVE) fix pairs read
	absent         int // of those, the ones the archive has no record for
	rejected       int // of the absent, the ones whose version this does not read
	malformed      int // tokens that begin as a CVE id and are not one
	records        int // records emitted
	asOf           time.Time
	// perFile is each file read ("v3.25/community") and the distinct
	// packages it names, counted within that file alone: the record
	// Provenance.SecDBFiles carries to `db push`.
	perFile map[string]int
	// fixBearing is, per file read, the distinct packages in it that name
	// at least one CVE fix under a version that reads (D190 revised
	// 2026-12-16 and 2026-12-28): the record
	// Provenance.SecDBFixBearing carries to `db push`.
	fixBearing map[string]int
	// packages is Provenance.SecDBPackages.
	packages map[store.SecDBPackageKey]store.SecDBPackage
}

// supplementAlpine reads secdb for every release key the archive covered and
// emits a record for each CVE with a fix pair the archive lacks.
//
// Every identifier of a row is read, not the first alone, and a trailing
// comma is not part of one. Only CVE identifiers are taken: an XSA or a
// GHSA written beside a CVE names the same fix, and one written alone has
// nothing to join a rating or a VEX statement on. The pseudo-version "0",
// secdb's "not affected", is D179's second step: no record is made of it. Its
// CVEs are only noted (SecDBPackages), so that a fix secdb moved there is not
// taken for one the file lost.
//
// A fixed version the apk comparer cannot read is counted and not stored
// (D9): stored, every scan of the package would carry an incomplete check
// for a bound nobody can evaluate.
func (p *Provider) supplementAlpine(ctx context.Context, cov *alpineCoverage, covered map[string]struct{}, emit func(advisory.Advisory) error, st *stats) (alpineSecDBStats, error) {
	s := alpineSecDBStats{perFile: map[string]int{}, fixBearing: map[string]int{},
		packages: map[store.SecDBPackageKey]store.SecDBPackage{}}
	base := p.alpineSecDBURL
	if base == "" {
		base = DefaultAlpineSecDBURL
	}
	var keys []string
	for k := range covered {
		// (covered is the Alpine archive's own keys, all of this shape, so
		// the test changes nothing today and a mutation dropping it
		// survives; it keeps a key of another shape from becoming a URL.)
		if strings.HasPrefix(k, "Alpine:v") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	type entry struct{ eco, pkg, fixed string }
	byCVE := map[string][]entry{}
	seen := map[string]bool{}
	pairsOf := map[string]int{}
	for _, key := range keys {
		cmp, ok := version.For(key)
		if !ok {
			return s, fmt.Errorf("no comparer for %s", key)
		}
		release := strings.TrimPrefix(key, "Alpine:")
		for _, repo := range alpineSecDBRepos {
			u := fmt.Sprintf("%s/%s/%s.json", base, release, repo)
			file := release + "/" + repo
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return s, err
			}
			resp, err := p.client.Do(req)
			if err != nil {
				return s, err
			}
			if resp.StatusCode == http.StatusNotFound {
				// A release with no such repository in secdb (v3.2 has no
				// community file). Counted, not an error. A file an earlier
				// build read that now answers 404 lands here too; the build
				// cannot tell the two apart without a baseline, and `db push`
				// refuses the loss against the published record
				// (secdbFileRegression).
				resp.Body.Close()
				s.missing++
				continue
			}
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				return s, fmt.Errorf("GET %s: %s", u, resp.Status)
			}
			f, err := readAlpineSecDB(resp.Body, release, repo)
			resp.Body.Close()
			if err != nil {
				return s, fmt.Errorf("%s: %w", u, err)
			}
			s.files++
			if lm := resp.Header.Get("Last-Modified"); lm != "" {
				if when, err := http.ParseTime(lm); err == nil && when.After(s.asOf) {
					s.asOf = when.UTC()
				}
			}
			// The packages the file names, each once, whatever their
			// fixes: secdb trims a large package's history on its own
			// (dotnet11-runtime, 11 versions to 1, in the week to
			// 2026-12-14), which a count of fix pairs would read as a loss,
			// while a file emptied, replaced or gone names none.
			named := map[string]bool{}
			for _, pk := range *f.Packages {
				named[pk.Pkg.Name] = true
			}
			s.perFile[file] = len(named)
			// The packages of this file that name a CVE fix, each once
			// (D190 revised 2026-12-16). A package counts when one of its
			// rows, under a version other than "0", holds an identifier
			// the reader below takes as a CVE (alpineCVERe, a trailing
			// comma trimmed), whether or not the archive already has it and
			// whether or not another file named it first. It does not
			// count for the version "0" (secdb's "not affected"), for an
			// XSA-, GHSA- or other identifier that is not a CVE, or for a
			// token written as a CVE and not one (`CVE-2017-17434-1`).
			// The package count above does not move when a file keeps its
			// packages and their CVE rows are rewritten into other
			// identifiers or their versions turned into "0"; this does. A
			// trimmed history leaves each package its newest fix, and this
			// where it was: 10,293 of the 10,451 packages of 2026-12-14.
			//
			// Nor does it count for a version the apk comparer does not
			// read (revised 2026-12-28): the fix is not stored, so the
			// package has none here. It was counted before the version was
			// looked at, and v3.25's community file with "!invalid-" before
			// every version left both records where they were while the
			// supplement went from 198 rows to 73.
			bearing := map[string]bool{}
			fixes, unreadable, example := 0, 0, ""
			for _, pk := range *f.Packages {
				// readAlpineSecDB has held every element to a pkg with a
				// name and a non-empty secfixes object.
				pkey := store.SecDBPackageKey{Ecosystem: key, Name: pk.Pkg.Name}
				said := s.packages[pkey]
				for fixed, rows := range *pk.Pkg.Secfixes {
					if fixed == "0" {
						for _, tok := range strings.Fields(strings.Join(rows, " ")) {
							if id := strings.TrimRight(tok, ","); alpineCVERe.MatchString(id) {
								if said.NotAffected == nil {
									said.NotAffected = map[string]bool{}
								}
								said.NotAffected[id] = true
							}
						}
						continue
					}
					_, err := cmp.Compare(fixed, fixed)
					readable := err == nil
					for _, row := range rows {
						for _, tok := range strings.Fields(row) {
							id := strings.TrimRight(tok, ",")
							if !alpineCVERe.MatchString(id) {
								// `CVE-2017-17434-1`, `CVE-2021-35940.patch`,
								// `CVE_2019-2426`: written as a CVE and not
								// one. Not repaired, which would be this
								// reader's guess at what was meant; counted,
								// so it is not a silence (branch review).
								if up := strings.ToUpper(id); strings.HasPrefix(up, "CVE-") || strings.HasPrefix(up, "CVE_") {
									s.malformed++
								}
								continue
							}
							fixes++
							if readable {
								bearing[pk.Pkg.Name] = true
								if c, err := cmp.Compare(fixed, said.Newest); said.Newest == "" || (err == nil && c > 0) {
									said.Newest = fixed
								}
							} else {
								unreadable++
								if ex := pk.Pkg.Name + " " + fixed; example == "" || ex < example {
									example = ex
								}
							}
							t := alpineTriple(key, pk.Pkg.Name, id) + "\x00" + fixed
							if seen[t] {
								continue
							}
							seen[t] = true
							s.pairs++
							if readable {
								pairsOf[key]++
							}
							if cov.triples[alpineTriple(key, pk.Pkg.Name, id)] {
								continue
							}
							s.absent++
							if !readable {
								s.rejected++
								continue
							}
							byCVE[id] = append(byCVE[id], entry{key, pk.Pkg.Name, fixed})
						}
					}
				}
				s.packages[pkey] = said
			}
			// A few versions of secdb's own do not read (`4.8.0.-r1`,
			// `2.4.4-40`): counted, and the build goes on. A file in which
			// more than that stopped reading is one this cannot read, which
			// is the build's to refuse (D157's division). Measured on the 47
			// files of 2026-12-14 and again on 2026-12-28: at most 34 fixes
			// of a file, and under 1% of any file's. Fewer than
			// secdbUnreadableFloor are left to `db push`, which holds the
			// count below, so one typo in a file of a few rows does not
			// stop a build that has no way past it.
			if unreadable >= secdbUnreadableFloor && store.CountFell(fixes, fixes-unreadable) {
				return s, fmt.Errorf("%s: %d of the %d CVE fix(es) in it are under a version the apk comparer does not read (%s) -- its versions are damaged or their format has changed", u, unreadable, fixes, example)
			}
			s.fixBearing[file] = len(bearing)
		}
	}
	// A release the archive covers has fixes in secdb: OSV's Alpine records
	// are converted from it, and all 24 covered releases held some when
	// measured. One with none is a file that went blank or was not served
	// (a 404 on a release's only file is counted as "not published" and
	// nothing else), and that release's supplement would vanish from a
	// build that says it succeeded. A zero, not a share: the per-release
	// ratio D190 weighed and left out is a different test.
	for _, key := range keys {
		if pairsOf[key] == 0 {
			return s, fmt.Errorf("%s: no fix pair was read for %s, which OSV's Alpine archive covers -- its secdb files are empty, missing or hold no version that reads", base, key)
		}
	}
	if s.files == 0 || s.pairs == 0 {
		return s, fmt.Errorf("%s: %d file(s) read and %d fix pair(s) in them -- secdb's layout or format has changed", base, s.files, s.pairs)
	}
	// The join is by release, package name and CVE. Were any of the three
	// spelled differently from the archive's, every pair would look absent
	// and the supplement would duplicate the whole feed under its own ids.
	// A few percent are absent on the newest release; a fifth is a join that
	// no longer meets.
	if s.absent*5 > s.pairs {
		return s, fmt.Errorf("%d of %d secdb fix pair(s) have no record in OSV's Alpine archive -- the two no longer name releases, packages or CVEs alike", s.absent, s.pairs)
	}

	cves := make([]string, 0, len(byCVE))
	for cve := range byCVE {
		cves = append(cves, cve)
	}
	sort.Strings(cves)
	for _, cve := range cves {
		es := byCVE[cve]
		sort.Slice(es, func(i, j int) bool {
			if es[i].eco != es[j].eco {
				return es[i].eco < es[j].eco
			}
			if es[i].pkg != es[j].pkg {
				return es[i].pkg < es[j].pkg
			}
			// By version, so a range's fixes are in order; every version
			// here was read by the comparer above.
			if cmp, ok := version.For(es[i].eco); ok {
				if c, err := cmp.Compare(es[i].fixed, es[j].fixed); err == nil && c != 0 {
					return c < 0
				}
			}
			return es[i].fixed < es[j].fixed
		})
		type rawRange struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		}
		type rawAffected struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Ranges []rawRange `json:"ranges"`
		}
		raw := struct {
			ID       string        `json:"id"`
			Modified time.Time     `json:"modified"`
			Summary  string        `json:"summary"`
			Upstream []string      `json:"upstream"`
			Affected []rawAffected `json:"affected"`
		}{
			ID:       alpineSecDBPrefix + cve,
			Modified: s.asOf,
			Summary:  "Alpine's secdb records a fix for " + cve + " that OSV's Alpine feed does not carry",
			Upstream: []string{cve},
		}
		for _, e := range es {
			var a rawAffected
			a.Package.Name, a.Package.Ecosystem = e.pkg, e.eco
			a.Ranges = []rawRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": e.fixed}}}}
			// One CVE fixed at two versions of one package is one range
			// with both fixes, as OSV writes the same secdb row (462 such
			// triples in its archive): a build at or past the first fix is
			// clear. Two ranges from 0 said it was affected until the
			// second (branch review). es is sorted, so the fixes of one
			// package and release are adjacent.
			if n := len(raw.Affected); n > 0 && raw.Affected[n-1].Package == a.Package {
				raw.Affected[n-1].Ranges[0].Events = append(raw.Affected[n-1].Ranges[0].Events, map[string]string{"fixed": e.fixed})
				continue
			}
			raw.Affected = append(raw.Affected, a)
		}
		data, err := json.Marshal(raw)
		if err != nil {
			return s, err
		}
		// Through convert, so a supplement record is read by the rules an
		// archive record is: the same bound repair, the same identifiers.
		adv, ok, err := convert(data, "Alpine", st, nil)
		if err != nil {
			return s, fmt.Errorf("convert %s: %w", raw.ID, err)
		}
		if !ok {
			continue
		}
		if err := emit(adv); err != nil {
			return s, err
		}
		s.records++
	}
	return s, nil
}

func (s alpineSecDBStats) String() string {
	asOf := "unknown"
	if !s.asOf.IsZero() {
		asOf = s.asOf.Format(time.RFC3339)
	}
	return fmt.Sprintf("alpine secdb (D190): %d file(s) read (%d not published), %d fix pair(s), newest file %s; "+
		"%d absent from OSV's archive: %d record(s) added, %d pair(s) with a version this does not read; "+
		"%d identifier(s) written as a CVE and not one, not read",
		s.files, s.missing, s.pairs, asOf, s.absent, s.records, s.rejected, s.malformed)
}

// recordLine says how many files the per-file record holds: what `db push`
// holds the next candidate's files to (Provenance.SecDBFiles), by the
// packages each names, and how many of those name a CVE fix
// (Provenance.SecDBFixBearing).
func (s alpineSecDBStats) recordLine() string {
	named, bearing := 0, 0
	for file, n := range s.perFile {
		named += n
		bearing += s.fixBearing[file]
	}
	return fmt.Sprintf("alpine secdb (D190): recorded %d file(s) and the packages each names for `db push` to hold the next build to; "+
		"%d of %d package(s) the files name a CVE fix", len(s.perFile), bearing, named)
}

// WithAlpineSecDB gates D190's sub-fetch and returns p for chaining. Off
// from New(), on in production through ALPINE_SECDB_ENABLE, for the reason
// WithUbuntuTracker gives.
func (p *Provider) WithAlpineSecDB(enabled bool) *Provider {
	p.alpineSecDBEnabled = enabled
	return p
}

// AlpineSecDBEnabled reports whether D190's supplement is on, for the wiring
// test in cmd/assay.
func (p *Provider) AlpineSecDBEnabled() bool { return p.alpineSecDBEnabled }

const alpineSecDBDisabledDisclosure = "osv: ALPINE_SECDB_ENABLE=0 -- an Alpine fix that OSV's feed does not " +
	"carry (a CVE not yet in NVD, a second CVE in one secdb row) will not be in this database; Alpine's secdb was not consulted"
