// Package tomlblock reads what Cargo.lock, uv.lock and poetry.lock share: a
// TOML document whose packages are the tables of one top-level "package"
// array.
//
// It exists as its own package so the catalogers built on it cannot drift: a
// fix to one reader would otherwise not reach the others, and the failure
// that produces -- a package that is not cataloged -- is a false negative.
//
// The document is parsed as TOML (Parse), in full. It had been a scanner of
// the lines these tools are known to write, and equivalent spellings of one
// lock were judged differently (the 2026-12-28 crosscheck, items 9 to 11).
package tomlblock

import "fmt"

// Block is one [[package]] table. Name and Version are empty when the table
// has none, or has something other than a string there: an incomplete block
// is returned rather than dropped, because the caller has to COUNT it. One
// that vanished here would be indistinguishable from one that was never in
// the file, which breaks the Components == Cataloged + skips invariant every
// cataloger in this repo holds.
type Block struct {
	Name    string
	Version string
	// Source is the block's own source as the document holds it: a string in
	// Cargo.lock, a *Table in uv.lock and poetry.lock, nil when the block has
	// none. What it means is each format's own.
	Source any
}

// Doc is a parsed lockfile.
type Doc struct {
	*Table
	// Blocks is one per [[package]] table, in file order.
	Blocks []Block
	// Listed is whether the document has a package array at all, an empty
	// one included.
	Listed bool
}

// Scan parses a lockfile. An error means which packages it holds is not
// known: the document is not TOML, or its "package" is not an array of
// tables.
//
// aliases are other names the format's own tool reads the array under. A
// document with the array under two names is an error, as it is to uv.
func Scan(data []byte, aliases ...string) (Doc, error) {
	root, err := Parse(data)
	if err != nil {
		return Doc{}, err
	}
	doc := Doc{Table: root}
	key := "package"
	v, ok := root.Get(key)
	for _, alias := range aliases {
		other, has := root.Get(alias)
		if !has {
			continue
		}
		if ok {
			return Doc{}, fmt.Errorf("%s and %s are the same array under two names", key, alias)
		}
		key, v, ok = alias, other, true
	}
	if !ok {
		return doc, nil
	}
	list, isArray := v.([]any)
	if !isArray {
		return Doc{}, fmt.Errorf("%s is not an array of tables", key)
	}
	doc.Listed = true
	for _, e := range list {
		t, isTable := e.(*Table)
		if !isTable {
			return Doc{}, fmt.Errorf("%s is not an array of tables", key)
		}
		var b Block
		b.Name = t.Str("name")
		b.Version = t.Str("version")
		b.Source, _ = t.Get("source")
		doc.Blocks = append(doc.Blocks, b)
	}
	return doc, nil
}

// Str returns the string at key, or "" when there is none or it is not one.
func (t *Table) Str(key string) string {
	v, _ := t.Get(key)
	s, _ := v.(string)
	return s
}

// Versions checks the top-level integer `version` Cargo.lock and uv.lock
// state their format in. One that is there and is not a positive integer is
// not a lockfile its tool reads. newest is the highest version whose meaning
// is known: a file with no package is an empty lock only at one of those,
// since a later format may keep its packages elsewhere. ok is false when the
// file states no version.
func (d Doc) Versions(newest int64) (ok bool, err error) {
	v, ok := d.Get("version")
	if !ok {
		return false, nil
	}
	n, isInt := v.(int64)
	switch {
	case !isInt:
		return false, fmt.Errorf("the lockfile version is not an integer")
	case n < 1:
		return false, fmt.Errorf("the lockfile version is %d", n)
	case n > newest && len(d.Blocks) == 0:
		return false, fmt.Errorf("the lockfile version is %d, a format this reader does not know, and it lists no package", n)
	}
	return true, nil
}
