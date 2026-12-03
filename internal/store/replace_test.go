package store

import (
	"testing"

	"github.com/kun9497/assay/internal/advisory"
)

// QA 2026-12-01 A3: replacing a record drops the index entries only the old
// one held, whether the replacement arrives in a later batch, in the same
// batch, or through Put. An entry the new record still names stays.
func TestPutMany_ReplacementDropsTheOldIndexEntries(t *testing.T) {
	old := advisory.Advisory{ID: "REC-1", Affected: []advisory.Affected{
		{Ecosystem: "Debian:11", Name: "demo"}, {Ecosystem: "Debian:12", Name: "demo"},
	}}
	newer := advFor("REC-1", "Debian:12", "demo")
	for name, write := range map[string]func(b *Bolt) error{
		"later batch": func(b *Bolt) error {
			if err := b.PutMany([]advisory.Advisory{old}); err != nil {
				return err
			}
			return b.PutMany([]advisory.Advisory{newer})
		},
		"same batch": func(b *Bolt) error { return b.PutMany([]advisory.Advisory{old, newer}) },
		"put": func(b *Bolt) error {
			if err := b.Put(old); err != nil {
				return err
			}
			return b.Put(newer)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := openTmp(t)
			if err := write(b); err != nil {
				t.Fatal(err)
			}
			if ids, err := b.IDsUnder("Debian:11"); err != nil || len(ids) != 0 {
				t.Errorf("IDsUnder(Debian:11) = %v, %v; want none -- the final record does not name it", ids, err)
			}
			if ids, err := b.IDsUnder("Debian:12"); err != nil || len(ids) != 1 {
				t.Errorf("IDsUnder(Debian:12) = %v, %v; want REC-1, which the final record still names", ids, err)
			}
			if got, err := b.Lookup("Debian:11", "demo"); err != nil || len(got) != 0 {
				t.Errorf("Lookup(Debian:11 demo) = %v, %v; want nothing", got, err)
			}
		})
	}
}
