// Package ignore applies a user's suppression rules to a scan's findings —
// the "ignore rules" half of VEX/ignore (the OpenVEX document half is a
// later slice). A rule waives a finding the user has judged irrelevant or
// accepted; the matcher never sees these rules (it stays a pure function of
// target and store), so suppression is a step the scan path runs AFTER
// Match, moving waived findings into matcher.Result.Suppressed rather than
// dropping them.
//
// The discipline that separates this from a naive "just delete it" is the
// same one the whole project rests on (D11, D36): a suppressed finding is
// counted and its reason kept, never silently folded into a clean verdict.
// So a rule MUST state a reason (an unexplained waiver is refused), MAY
// carry an expiry (an expired rule stops waiving and warns, so a waiver
// cannot outlive its own justification in silence), and the report shows
// every suppression with its reason.
package ignore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/kun9497/assay/internal/matcher"
	"gopkg.in/yaml.v3"
)

// DefaultFile is the config file discovered in a directory when the caller
// names no explicit path — grype's own `.grype.yaml` convention, which
// users already reach for.
const DefaultFile = ".assay.yaml"

// Config is a parsed .assay.yaml. Only the ignore list exists today; the
// file is a struct rather than a bare list so a later slice can add sibling
// keys (an openvex path, output defaults) without breaking a file that only
// carries ignore rules.
type Config struct {
	Ignore []Rule `yaml:"ignore"`
	// SHA256 is the file's content hash, set by Load from the bytes it
	// parsed, for the scan's provenance record (D120): an ignore file edited
	// between two runs is a different waiver list under the same name.
	SHA256 string `yaml:"-"`
}

// RuleResult is what one rule did in one Apply (D120): its 1-based position,
// its expiry, whether that had passed — an expired rule waives nothing — and
// how many findings it waived.
type RuleResult struct {
	Rule    int
	Expires string
	Expired bool
	Matched int
}

// Rule waives a finding that matches EVERY field it names (AND within a
// rule; OR across rules). At least one match field is required — a rule with
// only a reason would waive the whole scan, which is never what a reader
// intends and is refused at load time.
type Rule struct {
	// Vulnerability matches against a finding's identifiers — its advisory ID
	// and every CVE/GHSA alias — so `CVE-2024-1234` waives a finding whose
	// advisory merely aliases it, which is how a user thinks about it.
	Vulnerability string `yaml:"vulnerability"`
	// Package matches Finding.Package.Name exactly.
	Package string `yaml:"package"`
	// Ecosystem matches Finding.Package.Ecosystem exactly ("Alpine:v3.19",
	// "Go") — the escape hatch for "waive this CVE, but only on this distro".
	Ecosystem string `yaml:"ecosystem"`
	// Reason is mandatory: an ignore with no stated reason is refused. The
	// reason rides into the report next to the suppressed finding, so an
	// auditor sees why each waiver exists.
	Reason string `yaml:"reason"`
	// Expires is an optional YYYY-MM-DD date. A rule whose date is in the
	// past stops waiving anything and warns on stderr — a waiver cannot
	// outlive its justification unnoticed. Absent means "no expiry", a
	// deliberate choice a reader can see, not a silent forever.
	Expires string `yaml:"expires"`
}

// Discover returns the path to DefaultFile in dir if it exists. A caller
// uses it for the "no --config given, look in the working directory"
// default; an explicit path goes straight to Load.
func Discover(dir string) (string, bool) {
	p := filepath.Join(dir, DefaultFile)
	if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
		return p, true
	}
	return "", false
}

// onlyCommentsAndBlanks reports whether every line of a file is blank or a
// comment. The YAML reader agrees that such a file holds no document, except
// where a tab stands on one of those lines: it refuses a tab as the start of
// a token before it sees that no token follows.
//
// A line and a blank are the YAML reader's own, not Go's. It ends a line at a
// carriage return, a line feed, and Unicode's next-line mark, line separator
// and paragraph separator; split at line feeds alone, a file written with
// another of them and opened by a comment was one long comment, so its rules
// were dropped without a word and a rule that must be refused was accepted.
// And only a space and a tab are white space to it: whatever else Unicode
// calls a space starts a scalar or is a character it does not allow, and a
// file holding one was refused before this check existed (review of the
// check, 2026-12-23).
func onlyCommentsAndBlanks(body string) bool {
	for _, line := range strings.FieldsFunc(strings.TrimPrefix(body, string(rune(0xFEFF))), yamlBreak) {
		if line = strings.TrimLeftFunc(line, yamlBlank); line != "" && line[0] != '#' {
			return false
		}
	}
	return true
}

// yamlBreak reports whether the YAML reader ends a line at r.
func yamlBreak(r rune) bool {
	return r == 0x0A || r == 0x0D || r == 0x85 || r == 0x2028 || r == 0x2029
}

// yamlBlank reports whether r is white space to the YAML reader.
func yamlBlank(r rune) bool { return r == 0x20 || r == 0x09 }

// Load reads and validates a config file. Every rule is checked here, not at
// apply time: a malformed ignore file is a mistake the user wants told about
// before a scan runs on it, not one that silently waives nothing (or
// everything). The date format is checked too, so a typo'd expiry fails loud
// rather than being read as "already expired" or "never".
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ignore config %s: %w", path, err)
	}
	var c Config
	// KnownFields so a mistyped key ("vulnerabilty:", "reasn:") is an error
	// rather than a rule that silently matches nothing or everything.
	body := string(data)
	if onlyCommentsAndBlanks(body) {
		body = ""
	}
	dec := yaml.NewDecoder(strings.NewReader(body))
	dec.KnownFields(true)
	// io.EOF from the first Decode is a file that holds no document -- empty,
	// or nothing but comments -- which asks for nothing, as "ignore: []" does.
	// Refused, it ended every scan in the directory with exit 2 once the last
	// rule of a discovered .assay.yaml was commented out (review 2026-12-23).
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse ignore config %s: %w", path, err)
	}
	// The config is one document. Decode reads only the first, so a second
	// one -- even one that does not parse -- was never looked at: a valid
	// waiver followed by "---" and broken YAML applied the waiver and
	// reported nothing wrong, where the broken half alone was exit 2 (QA
	// 2026-12-02 E11). Read to the end, and refuse anything after the first
	// document rather than apply part of a file.
	var rest yaml.Node
	switch err := dec.Decode(&rest); {
	case errors.Is(err, io.EOF):
	case err != nil:
		return nil, fmt.Errorf("parse ignore config %s: after the first document: %w", path, err)
	default:
		return nil, fmt.Errorf("parse ignore config %s: holds more than one YAML document; the ignore file is a single document", path)
	}
	if err := refuseEmptyConditions(body, path); err != nil {
		return nil, err
	}
	for i, r := range c.Ignore {
		if strings.TrimSpace(r.Reason) == "" {
			return nil, fmt.Errorf("%s: ignore rule %d has no reason — an unexplained waiver is refused", path, i+1)
		}
		if r.Vulnerability == "" && r.Package == "" && r.Ecosystem == "" {
			return nil, fmt.Errorf("%s: ignore rule %d names no vulnerability, package, or ecosystem — it would waive the whole scan", path, i+1)
		}
		if r.Expires != "" {
			if _, err := time.Parse("2006-01-02", r.Expires); err != nil {
				return nil, fmt.Errorf("%s: ignore rule %d has an unparseable expires %q — want YYYY-MM-DD", path, i+1, r.Expires)
			}
		}
	}
	sum := sha256.Sum256(data)
	c.SHA256 = hex.EncodeToString(sum[:])
	return &c, nil
}

// refuseEmptyConditions refuses a rule in which a condition or the expiry is
// written with nothing in it: the key alone, null, "", or blanks.
//
// Decoded into Rule, every one of those is the empty string, which is also
// what a key left out is, and a key left out means "no such condition". So
// `vulnerability:` with its value lost -- a templating variable that
// expanded to nothing -- left a rule that named a package alone and waived
// every finding of it (five where one was meant, QA 2026-12-23 item 21), and
// `expires:` with no date was a waiver with no end. Leaving a key out is how
// a condition is left out (D102's package-wide rule); writing it is a
// promise of a value. reason is not asked here: an empty one is refused
// either way, with its own message.
//
// Read from the document's nodes, the one place the two still differ. The
// document has already decoded into Config, so it is one mapping at most and
// every rule is a mapping of scalars.
func refuseEmptyConditions(body, path string) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "ignore" {
			continue
		}
		for n, rule := range root.Content[i+1].Content {
			if key := emptyCondition(rule, 0); key != "" {
				return fmt.Errorf("%s: ignore rule %d writes %s with no value — a condition left empty is not a condition left out; "+
					"give it a value, or remove the line if the rule is meant without it", path, n+1, key)
			}
		}
	}
	return nil
}

// emptyCondition returns the first condition key the mapping m writes with
// no value, or "". A merge key's mappings are the rule's own keys to the
// YAML reader, so they are read as that here: `<<: {vulnerability: }` left
// the same empty condition and was passed over (review of 2026-12-28).
// depth bounds an alias that leads back to itself.
func emptyCondition(m *yaml.Node, depth int) string {
	if m.Kind == yaml.AliasNode && m.Alias != nil {
		m = m.Alias
	}
	if m.Kind != yaml.MappingNode || depth > 8 {
		return ""
	}
	for k := 0; k+1 < len(m.Content); k += 2 {
		key, val := m.Content[k].Value, m.Content[k+1]
		if val.Kind == yaml.AliasNode && val.Alias != nil {
			val = val.Alias
		}
		switch key {
		case "<<":
			merged := []*yaml.Node{val}
			if val.Kind == yaml.SequenceNode {
				merged = val.Content
			}
			for _, sub := range merged {
				if key := emptyCondition(sub, depth+1); key != "" {
					return key
				}
			}
		case "vulnerability", "package", "ecosystem", "expires":
			if val.Tag == "!!null" || strings.TrimFunc(val.Value, yamlSpace) == "" {
				return key
			}
		}
	}
	return ""
}

// yamlSpace is what an empty-looking value is made of: the YAML reader's
// blanks and line ends, and Unicode's other spaces, which no identifier,
// package name or date holds either.
func yamlSpace(r rune) bool { return yamlBlank(r) || yamlBreak(r) || unicode.IsSpace(r) }

// Apply partitions findings into those kept and those waived by the config's
// rules, evaluated against now. A rule that has expired is skipped and
// reported through warn (never nil at the call site) so its expiry is
// visible rather than silently no longer waiving. The returned slices never
// alias the input.
//
// now is passed in rather than read from the clock so the decision is
// testable and a scan is reproducible within one run.
//
// results has one entry per rule, in file order, saying whether it had
// expired and how many findings it waived (D120) — an expired rule and a rule
// that matched nothing both waive nothing, and only this tells them apart.
func (c *Config) Apply(findings []matcher.Finding, now time.Time, warn func(string)) (kept []matcher.Finding, suppressed []matcher.Suppressed, results []RuleResult) {
	// Filter the rules to the live ones once, warning about the expired.
	live := make([]liveRule, 0, len(c.Ignore))
	results = make([]RuleResult, len(c.Ignore))
	for i, r := range c.Ignore {
		results[i] = RuleResult{Rule: i + 1, Expires: r.Expires}
		if r.Expires != "" {
			// Parse cannot fail here: Load already validated every Expires.
			exp, _ := time.Parse("2006-01-02", r.Expires)
			// Expired at the START of the day AFTER the named date — the
			// named date is the last day the waiver holds, inclusive, which
			// is how a person reads "expires 2026-12-31".
			if !now.Before(exp.AddDate(0, 0, 1)) {
				warn(fmt.Sprintf("ignore rule %d expired %s and no longer applies: %s", i+1, r.Expires, ruleLabel(r)))
				results[i].Expired = true
				continue
			}
		}
		live = append(live, liveRule{Rule: r, index: i})
	}

	for _, f := range findings {
		if r, ok := firstMatch(live, f); ok {
			results[r.index].Matched++
			// Source "ignore-file" (D104): the table and JSON both show which
			// waiver mechanism suppressed a finding, since a .assay.yaml rule
			// and an OpenVEX document statement are read by different people
			// for different reasons.
			suppressed = append(suppressed, matcher.Suppressed{Finding: f, Reason: r.Reason, Source: "ignore-file"})
			continue
		}
		// D171. No rule names the finding itself. A rule naming one of the
		// CVEs it bundles waives that CVE alone: the errata is still
		// reported for the others, and is suppressed only once none is
		// left. A rule is counted once per finding it touched, however many
		// of its CVEs it named.
		counted := map[int]bool{}
		for _, cve := range f.WaivableParts() {
			if f.IsWaived(cve) {
				continue
			}
			r, ok := firstBundledMatch(live, f, cve)
			if !ok {
				continue
			}
			if !counted[r.index] {
				counted[r.index] = true
				results[r.index].Matched++
			}
			f = f.WithWaived(matcher.Waived{CVE: cve, Reason: r.Reason, Source: "ignore-file"})
		}
		if f.FullyWaived() {
			suppressed = append(suppressed, matcher.Suppressed{Finding: f, Reason: f.WaivedReason(), Source: "ignore-file"})
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed, results
}

// NoticeWarnings returns one line for each live rule that waived nothing and
// names a distributor's notice which a finding in reported only lists as
// related, and which the rule would otherwise have matched (D172 revised
// 2026-12-24). Until then such a rule waived the finding, and its author is
// owed the reason it stopped. A finding another rule waives is not asked:
// the first rule to match was always the one that waived it.
//
// reported is what the scan reports once every waiver has been applied, a
// VEX document's included, and results is Apply's. Decided inside Apply, the
// line said a finding was "still reported" that a statement then waived, and
// told its author to waive what was waived (the final review, 2026-12-25).
func (c *Config) NoticeWarnings(reported []matcher.Finding, results []RuleResult) []string {
	var lines []string
	for i, r := range c.Ignore {
		if r.Vulnerability == "" || i >= len(results) || results[i].Expired || results[i].Matched > 0 {
			continue
		}
		for _, f := range reported {
			if f.RelatedNotice(r.Vulnerability) && r.matchesPackage(f) {
				lines = append(lines, fmt.Sprintf("ignore rule %d names a distributor's notice (%s), which a finding still reported only lists as related: "+
					"a notice is no name of such a finding, and the rule waived nothing; name the CVE to waive it", i+1, r.Vulnerability))
				break
			}
		}
	}
	return lines
}

// liveRule is an unexpired rule and its position in the file, so a match can
// be counted against the rule that made it.
type liveRule struct {
	Rule
	index int
}

// firstMatch returns the first live rule that waives f, if any. First rather
// than best because reasons do not compose: a finding waived by two rules is
// waived for the first-listed reason, which is the one the file's author put
// first.
func firstMatch(rules []liveRule, f matcher.Finding) (liveRule, bool) {
	for _, r := range rules {
		if r.matches(f) {
			return r, true
		}
	}
	return liveRule{}, false
}

// firstBundledMatch returns the first live rule that names cve, one of the
// CVEs f bundles, and whose other fields f satisfies.
func firstBundledMatch(rules []liveRule, f matcher.Finding, cve string) (liveRule, bool) {
	for _, r := range rules {
		// BundledNames: the CVE, a distributor's spelling of it, and the id
		// of a joined record that is that one CVE.
		named := slices.ContainsFunc(f.BundledNames(cve), func(n string) bool { return strings.EqualFold(n, r.Vulnerability) })
		if (named || matcher.SameCVE(r.Vulnerability, cve)) && r.matchesPackage(f) {
			return r, true
		}
	}
	return liveRule{}, false
}

// matches reports whether every field the rule names is satisfied by f.
func (r Rule) matches(f matcher.Finding) bool {
	if r.Vulnerability != "" && !identifierMatches(f, r.Vulnerability) {
		return false
	}
	return r.matchesPackage(f)
}

// matchesPackage is the package and ecosystem half of matches.
func (r Rule) matchesPackage(f matcher.Finding) bool {
	if r.Package != "" && f.Package.Name != r.Package {
		return false
	}
	if r.Ecosystem != "" && f.Package.Ecosystem != r.Ecosystem {
		return false
	}
	return true
}

// identifierMatches reports whether want is one of the finding's own
// names. Compared case-insensitively: a user writing `cve-2024-1234`
// should waive `CVE-2024-1234`, and advisory IDs are not case-normalized
// upstream.
//
// A CVE the finding only bundles is not one of its names (D171): an errata
// is not any single CVE it fixes, and a rule naming one of them had waived
// the whole update, siblings included. Apply waives such a CVE by itself.
//
// Nor is a notice the finding only relates to (D172, matcher.RelatedNotice):
// Canonical's record for a CVE relates to every USN that mentioned it, and
// a rule naming the rsync notice had waived zlib's finding.
func identifierMatches(f matcher.Finding, want string) bool {
	if _, bundled := f.BundledCVE(want); bundled {
		return false
	}
	if f.RelatedNotice(want) {
		return false
	}
	for _, id := range f.Identifiers {
		if strings.EqualFold(id, want) {
			return true
		}
	}
	return false
}

func ruleLabel(r Rule) string {
	parts := make([]string, 0, 3)
	if r.Vulnerability != "" {
		parts = append(parts, r.Vulnerability)
	}
	if r.Package != "" {
		parts = append(parts, "package "+r.Package)
	}
	if r.Ecosystem != "" {
		parts = append(parts, "ecosystem "+r.Ecosystem)
	}
	return strings.Join(parts, ", ")
}
