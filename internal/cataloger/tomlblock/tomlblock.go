// Package tomlblock reads the one TOML shape several lockfiles share: a flat
// sequence of [[package]] tables whose name and version are bare quoted
// scalars.
//
// It is not a TOML parser and does not try to be. Cargo.lock, uv.lock and
// poetry.lock are machine-written in this exact subset, which is why a line
// scanner is honest for them and dishonest for pnpm-lock.yaml (D61): YAML's
// nesting means a restricted reader works on fixtures and quietly mis-reads a
// real file, where here anything outside the subset produces no field rather
// than a wrong one.
//
// It exists as its own package so the catalogers built on it cannot drift.
// Duplicating the scanner would mean a fix to one reader silently not reaching
// the other, and the failure that produces — a package that is not cataloged —
// is a false negative.
package tomlblock

import (
	"fmt"
	"strings"
)

// Block is one [[package]] table. Either field may be empty: an incomplete
// block is returned rather than dropped, because the caller has to COUNT it.
// A block that vanishes here is indistinguishable from one that was never in
// the file, which breaks the Components == Cataloged + skips invariant every
// cataloger in this repo holds.
type Block struct {
	Name    string
	Version string
	// Source is the block's own `source = ...` value: unquoted when it is a
	// quoted scalar (Cargo.lock's "registry+https://..." / "git+https://..."),
	// verbatim when it is anything else (uv.lock's inline table
	// `{ git = "..." }`), whose one key the caller reads. Empty when the block
	// has none - Cargo writes none for a path or workspace crate.
	Source string
}

// Scan returns one Block per [[package]] table, in file order. An error means
// the file could not be followed (Lines) or holds a table header this subset
// does not read: either way, which blocks it holds is not known, and a
// shorter list would be reported as the whole file.
func Scan(data []byte) ([]Block, error) {
	lines, err := Lines(data)
	if err != nil {
		return nil, err
	}
	var (
		blocks []Block
		open   bool
		cur    Block
	)

	closeBlock := func() {
		if !open {
			return
		}
		blocks = append(blocks, cur)
		open, cur = false, Block{}
	}

	// Lines splits in memory rather than through bufio.Scanner. A Scanner
	// stops at its first line over 64 KiB, and the stop is a truncation:
	// every block after the long line is gone, and the caller, which gets no
	// error, counts what is left as the whole file (QA 2026-10-30: a 70 KiB
	// comment in a Cargo.lock hid the critical package below it). The caller
	// already holds the whole file, so there is no line too long to read.
	// Lines also drops comments, so no comment line reaches this loop.
	for _, line := range lines {
		if strings.HasPrefix(line, "[") {
			key, array, ok := Header(line)
			if !ok {
				return nil, fmt.Errorf("table header %q is not one this reader can name", line)
			}
			if array && key == "package" {
				closeBlock()
				open = true
				continue
			}
			// Any other table header ends the block. Cargo.lock v1 closes
			// with a [metadata] table whose keys name every package again,
			// and uv.lock writes [package.metadata] and
			// [package.dev-dependencies] sub-tables - reading on past either
			// lets a stray assignment complete a block whose own version
			// never arrived.
			closeBlock()
			continue
		}
		if !open {
			// The lockfile's own preamble: `version = 1`, `requires-python`,
			// and anything else above the first [[package]].
			continue
		}

		// Only the FIRST assignment of each field is taken. Both fields sit at
		// the top of a block, and a later one belongs to something else -
		// uv.lock writes inline tables naming dependencies inside the same
		// block, and letting the last win renames the package to one of them.
		// That name is itself real, so the lookup succeeds and reports another
		// package's advisories.
		if cur.Name == "" {
			if v, ok := stringField(line, "name"); ok {
				cur.Name = v
				continue
			}
		}
		if cur.Version == "" {
			if v, ok := stringField(line, "version"); ok {
				cur.Version = v
				continue
			}
		}
		// First assignment again, for the same reason: a dependency inline
		// table can name a source of its own, and taking it would refuse (or
		// admit) this package on another one's provenance. A dependency line
		// starts with "{", so its key never compares equal to "source" anyway.
		if cur.Source == "" {
			if v, ok := rawField(line, "source"); ok {
				cur.Source = v
			}
		}
	}
	// The last block has no header after it to close it.
	closeBlock()

	return blocks, nil
}

// rawField matches `key = <value>` and returns the value: unquoted when it is
// a quoted scalar (stringField's rule), trimmed and verbatim otherwise.
func rawField(line, key string) (string, bool) {
	if v, ok := stringField(line, key); ok {
		return v, true
	}
	eq := strings.Index(line, "=")
	if eq < 0 || strings.TrimSpace(line[:eq]) != key {
		return "", false
	}
	v := strings.TrimSpace(line[eq+1:])
	return v, v != ""
}

// stringField matches `key = "value"` and returns the value.
//
// The key is compared exactly rather than by prefix, so a future "name_hint"
// field cannot silently become the name. A value that is not a quoted scalar -
// an inline table, an array, a multi-line string - yields nothing rather than a
// guess: uv.lock writes `source = { registry = "..." }` and `wheels = [`, and
// neither field this reads is ever written that way.
func stringField(line, key string) (string, bool) {
	eq := strings.Index(line, "=")
	if eq < 0 {
		return "", false
	}
	if strings.TrimSpace(line[:eq]) != key {
		return "", false
	}
	v := strings.TrimSpace(line[eq+1:])
	// A literal string ('...') names the same value as a basic one; a basic
	// string holding a backslash carries an escape this reader does not
	// decode, and is refused rather than returned undecoded. The line has
	// been through Lines, so a trailing comment is already gone.
	if len(v) < 2 || (v[0] != '"' && v[0] != '\'') || v[len(v)-1] != v[0] {
		return "", false
	}
	quote := v[0]
	v = v[1 : len(v)-1]
	// A value of blanks alone names nothing, as an empty one does: Cargo's
	// and uv's names and versions cannot be blank, and `name = "   "` had
	// been a crate cataloged to match nothing (review after db37d0c3).
	if strings.TrimSpace(v) == "" || strings.IndexByte(v, quote) >= 0 || (quote == '"' && strings.ContainsRune(v, '\\')) {
		return "", false
	}
	return v, true
}

// TopLevel returns the assignments above a file's first table header -- a
// lockfile's own preamble, `version = 3` -- keyed by name, each value
// trimmed and verbatim. It is how a reader tells a file of its format that
// locks nothing from a file that is not of its format at all, which Scan's
// block list alone cannot: both have no block.
func TopLevel(data []byte) (map[string]string, error) {
	lines, err := Lines(data)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range lines {
		if strings.HasPrefix(line, "[") {
			break
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		if key := strings.TrimSpace(line[:eq]); key != "" {
			out[key] = strings.TrimSpace(line[eq+1:])
		}
	}
	return out, nil
}
