package dbcmd

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/store"
	"github.com/kun9497/assay/internal/version"
)

// secdbSupplementPrefix is the id namespace of the fixes the osv provider
// adds from Alpine's secdb (osv's alpineSecDBPrefix, D190).
const secdbSupplementPrefix = "ALPINE-SECDB-"

// recordSecDBRowsLost asks, for every row the seed's secdb supplement held,
// whether this build holds a fix for the same key, package and CVE under any
// record (D190 revised 2026-12-28), and records per key how many it does
// not. The per-file counts `db push` holds are of packages, and stay put
// when each package keeps an older fix and loses its newest -- the ones the
// supplement is made of.
//
// A row OSV's own archive has taken over is held, by its record. A row
// secdb took back is not lost, and tookBack says how that is known. A
// withdrawal that takes a package's newest fix away and leaves no statement
// reads as a file without its newest entries does, and is counted as lost.
// Between the files of 2026-12-14 and of 2026-12-28 no row of any of the 47
// left secdb, and 123 of the supplement's 722 went over to OSV.
//
// Only for a provider that read secdb this run: a build with it off is
// refused by the files it did not read.
func recordSecDBRowsLost(w *store.Bolt, supplement []advisory.Advisory, owner map[string]string, running map[string]store.Provenance, stderr io.Writer) error {
	type row struct{ key, pkg string }
	named := map[row]map[string]bool{} // the CVEs the build's records name
	lost := map[string]store.SecDBRowsLost{}
	gone := map[row]bool{}
	notAffected, takenOut := map[string]int{}, map[string]int{}
	for _, a := range supplement {
		cve := strings.TrimPrefix(a.ID, secdbSupplementPrefix)
		for _, aff := range a.Affected {
			r := row{aff.Ecosystem, aff.Name}
			if running[owner[r.key]].SecDBFiles == nil {
				continue
			}
			if named[r] == nil {
				held, err := w.Lookup(r.key, r.pkg)
				if err != nil {
					return err
				}
				named[r] = map[string]bool{}
				for _, h := range held {
					for _, id := range slices.Concat([]string{h.ID}, h.Aliases, h.Upstream) {
						named[r][strings.TrimPrefix(strings.TrimPrefix(id, secdbSupplementPrefix), "ALPINE-")] = true
					}
				}
			}
			l := lost[r.key]
			l.Held++
			zero, out := false, false
			if !named[r][cve] {
				zero, out = tookBack(running[owner[r.key]].SecDBPackages[store.SecDBPackageKey{Ecosystem: r.key, Name: r.pkg}], cve, aff)
			}
			switch {
			case named[r][cve]:
			case zero:
				notAffected[r.key]++
			case out:
				takenOut[r.key]++
			default:
				l.Gone++
				if !gone[r] {
					gone[r] = true
					l.Packages++
				}
				// The records come in id order, so the first is the same
				// on every run.
				if l.First == "" {
					l.First = a.ID + " " + r.pkg
				}
			}
			lost[r.key] = l
		}
	}
	for _, key := range sortedKeys(lost) {
		l := lost[key]
		if n, m := notAffected[key], takenOut[key]; n+m > 0 {
			fmt.Fprintf(stderr, "%s: secdb took back %d of the %d fixes it gave the seed: %d as not affected, %d taken out of a package it still states a fix for at that version or later (D190)\n",
				key, n+m, l.Held, n, m)
		}
		if l.Gone == 0 {
			continue
		}
		p := running[owner[key]]
		if p.SecDBRowsLost == nil {
			p.SecDBRowsLost = map[string]store.SecDBRowsLost{}
		}
		p.SecDBRowsLost[key] = l
		running[owner[key]] = p
		fmt.Fprintf(stderr, "%s: %d of the %d fixes secdb gave the seed are in no record of this build (%d package(s), %s first); `db push` refuses more than 5%% over two packages or more (D190)\n",
			key, l.Gone, l.Held, l.Packages, l.First)
	}
	return nil
}

// tookBack reports whether secdb's files account for a fix they gave the
// seed and no longer state: zero when they list the CVE under the version
// "0", which is secdb saying the package is not affected, and out when they
// still name a CVE fix of the package at that version or a later one. A file
// cut short, or an old copy, ends before the fixes it lost: replayed on the
// real files, no fix gone from the files without each package's newest
// version, or from the two-week-old ones, meets either.
//
// Files damaged so that an identifier goes and its version stays, or a
// version becomes "0", are therefore not seen here. What is left for them is
// the per-file count of packages that name a CVE fix (secdbFixRegression),
// and that a second version turned into "0" repeats a key, which fails the
// build.
func tookBack(said store.SecDBPackage, cve string, aff advisory.Affected) (zero, out bool) {
	if said.NotAffected[cve] {
		return true, false
	}
	cmp, ok := version.For(aff.Ecosystem)
	if !ok || said.Newest == "" {
		return false, false
	}
	stated := false
	for _, r := range aff.Ranges {
		for _, e := range r.Events {
			if e.Fixed == "" {
				continue
			}
			if c, err := cmp.Compare(said.Newest, e.Fixed); err != nil || c < 0 {
				return false, false
			}
			stated = true
		}
	}
	return false, stated
}

// secdbRowsRegression refuses a candidate that lost, under one release, more
// of the rows its seed's secdb supplement held than store.CountFell allows
// (5%), over two packages or more. It asked for a fifth and five packages
// first, and the main.json files of 2026-12-28 without each package's newest
// version passed it for every release, v3.21 with 16 of 41 rows gone over
// three packages: a supplement is a few packages with many rows each.
//
// One package alone never refuses, whatever its share, because secdb trims
// one package's history on its own (dotnet11-runtime, 11 versions to 1). So
// what is not refused is a loss under one package, or within the 5%: those
// are the build's line on stderr. Refused here and not by the build, for
// secdbFileRegression's reason: --force is the way past a change that is
// real.
func secdbRowsRegression(incoming dbartifact.Meta) string {
	var lost []string
	for _, key := range sortedKeys(incoming.SecDBRowsLost) {
		if l := incoming.SecDBRowsLost[key]; l.Packages > 1 && store.CountFell(l.Held, l.Held-l.Gone) {
			lost = append(lost, fmt.Sprintf("%s %d of %d (%d package(s), %s first)", key, l.Gone, l.Held, l.Packages, l.First))
		}
	}
	if len(lost) == 0 {
		return ""
	}
	return fmt.Sprintf("fixes Alpine's secdb gave the seed are in no record of this build, and OSV did not take them over: %s "+
		"(what a secdb file cut short or an old copy of one leaves; a withdrawal of a package's newest fix looks the same)", strings.Join(lost, ", "))
}
