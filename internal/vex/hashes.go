package vex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/kun9497/assay/internal/filedigest"
)

// A product's "hashes" restrict it to one build, and every entry is part of
// the restriction (the crosscheck of 2026-12-28). An absent field, null and
// {} state nothing and restrict nothing. An entry that is there and cannot
// be read -- no algorithm, no value, two values, a value that is not one --
// is a restriction whose content is lost, not a missing one: it was dropped,
// and the statement then waived every build.

// What an entry's value is replaced by when it cannot be compared. Neither is
// a hash's spelling.
const (
	// contradictoryHash stands for an algorithm a product gave two values for.
	contradictoryHash = "(two values)"
	// noHashValue stands for an entry with an empty, blank or null value.
	noHashValue = "(no value)"
)

// rawHashes is a "hashes" object as written. encoding/json keeps the last of
// a repeated key, which made two values for one algorithm a matter of which
// was written later; decoded by hand, they are contradictoryHash.
type rawHashes map[string]string

func (h *rawHashes) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil // null: the field states nothing
	}
	if tok != json.Delim('{') {
		return fmt.Errorf("hashes: %s is not an object", b)
	}
	if *h == nil {
		*h = rawHashes{}
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		var v string // null leaves it empty
		if err := dec.Decode(&v); err != nil {
			return fmt.Errorf("hashes: %w", err)
		}
		k := key.(string)
		if prev, seen := (*h)[k]; seen && prev != v {
			v = contradictoryHash
		}
		(*h)[k] = v
	}
	_, err = dec.Token()
	return err
}

// normHashes spells a hashes map the way pkgmeta.Package.Digests does:
// algorithm lowercased with its dashes and underscores removed ("sha-256"
// is "sha256"), value lowercased and trimmed. nil when the map is empty.
//
// Two spellings of one algorithm with different values ("sha-256" and
// "sha256") become contradictoryHash, which equals no digest. One of the two
// used to win by the order the map happened to be walked in, and one
// document gave two verdicts over repeated scans (the branch's verification,
// 2026-12-25). An entry with no value becomes noHashValue, and one with no
// algorithm is kept under "" (hashProblems).
func normHashes(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		algo := hashAlgorithm(k)
		if v = strings.ToLower(strings.TrimSpace(v)); v == "" {
			v = noHashValue
		}
		if prev, seen := out[algo]; seen && prev != v {
			v = contradictoryHash
		}
		out[algo] = v
	}
	return out
}

func hashAlgorithm(s string) string {
	return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(strings.TrimSpace(s)))
}

// StatedHashes is every algorithm a product of docs states a hash under, for
// the scan to compute beside SHA-256.
func StatedHashes(docs []*Document) []string {
	var out []string
	seen := map[string]bool{}
	var add func([]Product)
	add = func(ps []Product) {
		for _, p := range ps {
			for a := range p.Hashes {
				if !seen[a] {
					seen[a] = true
					out = append(out, a)
				}
			}
			add(p.Subcomponents)
		}
	}
	for _, d := range docs {
		for _, s := range d.Statements {
			add(s.Products)
		}
	}
	sort.Strings(out)
	return out
}

// hashProblems says why hashes cannot be held to any content, one reason for
// each entry at fault, in one order; none when they can. SHA-256 must be
// among them: it is what an image is named by, and what a scan told two
// builds of one jar apart by before it computed any other (D104, D121).
func hashProblems(hashes map[string]string) []string {
	if len(hashes) == 0 {
		return nil
	}
	algos := make([]string, 0, len(hashes))
	for a := range hashes {
		algos = append(algos, a)
	}
	sort.Strings(algos)
	var out []string
	for _, a := range algos {
		v, size := hashes[a], filedigest.ContentHashSize(a)
		switch {
		case a == "":
			out = append(out, "states a hash with no algorithm")
		case v == noHashValue:
			out = append(out, "states no value for its "+a+" hash")
		case v == contradictoryHash:
			out = append(out, "states two different values for its "+a+" hash")
		case size == 0:
			out = append(out, "states a "+a+" hash, which a scan does not compute, so it cannot be checked")
		case !isHash(a, v):
			out = append(out, fmt.Sprintf("states a %s hash that is not %d hex digits", a, size))
		}
	}
	if _, ok := hashes["sha256"]; !ok && len(out) == 0 {
		out = append(out, "states no sha256 hash, which is what a scan identifies a build by")
	}
	return out
}

func isHash(algo, v string) bool {
	return v != "" && len(v) == filedigest.ContentHashSize(algo) && strings.Trim(v, "0123456789abcdef") == ""
}

// hashesMayAgree reports whether what can be read of want leaves have open,
// for a statement that withdraws a waiver (reading): one stated hash is this
// content's, or none that can be read is another's and the SHA-256, which
// would have decided, is not among them.
func hashesMayAgree(want, have map[string]string) bool {
	another := false
	for a, v := range want {
		if have[a] == "" || !isHash(a, v) {
			continue
		}
		if have[a] == v {
			return true
		}
		another = true
	}
	return !another && !isHash("sha256", want["sha256"])
}

// hashesAgree reports whether have, the hashes of one content, identify the
// build want names: the same SHA-256, and every other stated hash the same.
// Content whose hashes the scan did not compute agrees with nothing -- a
// statement about one build is never read as being about a build that could
// not be told apart from it. why is set when the SHA-256 is this content's
// and another is not, which no one build can satisfy.
func hashesAgree(want, have map[string]string) (ok bool, why string) {
	if want["sha256"] == "" || want["sha256"] != have["sha256"] {
		return false, ""
	}
	var off []string
	for a, v := range want {
		if have[a] != v {
			off = append(off, a)
		}
	}
	if len(off) == 0 {
		return true, ""
	}
	sort.Strings(off)
	return false, "the sha256 it states is this build's and its " + strings.Join(off, " and its ") + " is not"
}
