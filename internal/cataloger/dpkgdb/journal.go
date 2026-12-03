package dpkgdb

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/kun9497/assay/internal/pkgmeta"
)

// File is one file of the database: the status file, or one entry of dpkg's
// journal directory, /var/lib/dpkg/updates. Name is the entry's base name,
// Path where a report says the package came from, DiffID the layer.
type File struct {
	Name   string
	Path   string
	DiffID string
	Data   []byte
}

// maxUpdateName is dpkg's IMPORTANTMAXLEN (lib/dpkg/dpkg.h): the longest
// journal entry name it will read.
const maxUpdateName = 5

// Journaled is what ParseJournaled read.
type Journaled struct {
	Packages []pkgmeta.Package
	// Applied names the journal entries applied over the status file, in the
	// order dpkg applies them.
	Applied []string
	// Ignored names the entries dpkg does not read, whose names are not all
	// digits (tmp.i, tmp.ci: a write in progress, not a committed change).
	Ignored []string
	// Refused is why the journal could not be applied as dpkg applies it, ""
	// when it was. Packages then holds the status file alone, and the
	// caller reports the database as not fully read.
	Refused string
}

// ParseJournaled reads the status file with dpkg's journal applied, as dpkg
// itself reads its database (QA 2026-12-03 L1). dpkg writes every change to
// a numbered file under updates/ first and folds the journal into status
// only at its next checkpoint, so an image built from a layer taken between
// the two holds an installed package only in the journal: reading status
// alone had reported such a curl clean, and a removal recorded there as
// still installed.
//
// The rules are dbmodify.c's (dpkg 1.21.22, cleanupdates and ulist_select):
// only entries whose names are all digits are read, in name order, each
// stanza replacing the record of the same package and architecture; a name
// longer than five digits, or names of different lengths, make dpkg refuse
// the database, and an entry dpkg cannot parse fails it. Each of those is
// Refused here: the status file alone is returned, so the scan neither
// invents a state dpkg would not reach nor drops what status says.
func ParseJournaled(status File, updates []File, ecosystem string) (Journaled, error) {
	base, err := readRecords(bytes.NewReader(status.Data), status.Path)
	if err != nil {
		return Journaled{}, err
	}
	recs := make([]origin, 0, len(base))
	for _, f := range base {
		recs = append(recs, origin{fields: f, file: status})
	}

	var out Journaled
	var numbered []File
	for _, u := range updates {
		if !allDigits(u.Name) {
			out.Ignored = append(out.Ignored, u.Name)
			continue
		}
		numbered = append(numbered, u)
	}
	sort.Strings(out.Ignored)
	sort.Slice(numbered, func(i, j int) bool { return numbered[i].Name < numbered[j].Name })

	applied, refused := applyUpdates(recs, numbered)
	if refused != "" {
		out.Refused = refused
	} else {
		recs = applied
		for _, u := range numbered {
			out.Applied = append(out.Applied, u.Name)
		}
	}

	for _, r := range recs {
		p, ok, err := toPackage(r.fields, ecosystem, r.file.Path)
		if err != nil {
			return Journaled{}, err
		}
		if !ok {
			continue
		}
		for i := range p.Locations {
			p.Locations[i].LayerDigest = r.file.DiffID
		}
		out.Packages = append(out.Packages, p)
	}
	return out, nil
}

// origin is one record and the file it was read from.
type origin struct {
	fields map[string]string
	file   File
}

// applyUpdates returns recs with every journal entry applied in order, or
// why dpkg would not apply them.
func applyUpdates(recs []origin, numbered []File) ([]origin, string) {
	if len(numbered) == 0 {
		return recs, ""
	}
	length := len(numbered[0].Name)
	for _, u := range numbered {
		if len(u.Name) > maxUpdateName {
			return nil, fmt.Sprintf("dpkg journal entry %s has a name longer than %d digits, which dpkg refuses; the journal was not applied", u.Path, maxUpdateName)
		}
		if len(u.Name) != length {
			return nil, fmt.Sprintf("dpkg journal entries of different name lengths (%s and %s), which dpkg refuses; the journal was not applied", numbered[0].Path, u.Path)
		}
	}
	out := append([]origin(nil), recs...)
	at := map[string]int{}
	for i, r := range out {
		at[recordKey(r.fields)] = i
	}
	for _, u := range numbered {
		stanzas, err := readRecords(bytes.NewReader(u.Data), u.Path)
		if err != nil {
			return nil, fmt.Sprintf("dpkg journal entry %s could not be read (%v); the journal was not applied", u.Path, err)
		}
		for _, f := range stanzas {
			if f["package"] == "" {
				return nil, fmt.Sprintf("dpkg journal entry %s holds a record with no Package field, which dpkg refuses; the journal was not applied", u.Path)
			}
			k := recordKey(f)
			if i, ok := at[k]; ok {
				out[i] = origin{fields: f, file: u}
				continue
			}
			at[k] = len(out)
			out = append(out, origin{fields: f, file: u})
		}
	}
	return out, ""
}

// recordKey is the package a record describes: dpkg keys an installed
// instance by name and architecture (Multi-Arch: same packages hold one per
// architecture).
func recordKey(f map[string]string) string {
	return f["package"] + "\x00" + f["architecture"]
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
