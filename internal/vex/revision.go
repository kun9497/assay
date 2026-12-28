package vex

import (
	"fmt"
	"sort"
	"time"
)

// docRole is what a document's revision makes of it in one ApplyAll.
type docRole int

const (
	roleApplied docRole = iota
	// roleSuperseded: a newer revision of the same document was given, so
	// this one's statements are not read.
	roleSuperseded
	// roleConflicting: another document of the same @id and author has
	// different content, and which of the two is the newer revision cannot be
	// told. Its statements still take part in
	// "latest statement wins", but none of them suppresses: which of the two
	// a producer meant cannot be told, and the order the files were given
	// in must not decide it.
	roleConflicting
)

// revisionRoles decides, for every document, whether it is the revision of
// its document to apply (QA 2026-12-03 L2). OpenVEX numbers each revision of
// a document: one @id and author, "version" incremented and "last_updated"
// set on every change. Given an old and a new revision together, the old
// one's "fixed" had been applied whenever it was given last, since the
// statements tie on timestamp and the last document given wins a tie, so a
// withdrawn waiver came back.
//
// A document without both an @id and an author is no revision of anything
// and is applied as before; so is every document of a group whose members
// all have one revision. Two revisions are ordered by version when both
// carry one, else by when each was made (compareRevision). That does not
// order three: version 2 is newer than version 1 by number, version 1 than
// an unnumbered revision by date, and the unnumbered one than version 2 by
// date. So the group is judged whole (newestRevisions): what is left is the
// revisions no other is known to replace, in whatever order they were given.
// One of them is applied; several with one content are one document given
// more than once; several that differ conflict.
func revisionRoles(docs []*Document, warn func(string)) []docRole {
	roles := make([]docRole, len(docs))
	groups := map[string][]int{}
	var order []string
	for i, d := range docs {
		if d.ID == "" || d.Author == "" {
			continue
		}
		k := d.Author + "\x00" + d.ID
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], i)
	}
	for _, k := range order {
		members := groups[k]
		if len(members) < 2 {
			continue
		}
		top := newestRevisions(docs, members)
		newest := map[int]bool{}
		for _, i := range top {
			newest[i] = true
		}
		conflict := false
		for _, i := range top[1:] {
			if docs[i].SHA256 != docs[top[0]].SHA256 {
				conflict = true
			}
		}
		for _, i := range members {
			d := docs[i]
			switch {
			case !newest[i]:
				roles[i] = roleSuperseded
				warn(fmt.Sprintf("vex document %s is superseded by %s (same @id %s and author, %s); its statements are not applied",
					d.Path, docs[top[0]].Path, d.ID, revisionLabel(docs[top[0]])))
			case conflict:
				roles[i] = roleConflicting
				warn(fmt.Sprintf("vex document %s (%s) and another document of the same @id %s and author differ in content, and which revision is the newest cannot be told from their versions and dates; none of their statements suppresses a finding",
					d.Path, revisionLabel(d), d.ID))
			}
		}
	}
	return roles
}

// newestRevisions is the members of one group that no member outside them is
// as new as, sorted by path so that what is said of them does not follow the
// order the files were given in.
//
// It is the smallest such set: "at least as new as" holds one way or the
// other between any two revisions, so whichever is at least as new as the
// most others is in it, and with it everything that reaches it by steps of
// "at least as new as" -- a ring is taken whole or not at all.
func newestRevisions(docs []*Document, members []int) []int {
	start, most := members[0], -1
	for _, i := range members {
		n := 0
		for _, j := range members {
			if compareRevision(docs[i], docs[j]) >= 0 {
				n++
			}
		}
		if n > most {
			start, most = i, n
		}
	}
	in := map[int]bool{start: true}
	top := []int{start}
	for k := 0; k < len(top); k++ {
		for _, i := range members {
			if !in[i] && compareRevision(docs[i], docs[top[k]]) >= 0 {
				in[i] = true
				top = append(top, i)
			}
		}
	}
	sort.Slice(top, func(a, b int) bool { return docs[top[a]].Path < docs[top[b]].Path })
	return top
}

// compareRevision orders two revisions of one document: by version when both
// carry one and they differ, else by date. 0 is "neither is known to be the
// newer", which is also the answer where either date is missing.
func compareRevision(a, b *Document) int {
	if a.HasVersion && b.HasVersion && a.Version != b.Version {
		if a.Version > b.Version {
			return 1
		}
		return -1
	}
	ta, tb := updatedAt(a), updatedAt(b)
	if ta.IsZero() || tb.IsZero() {
		return 0
	}
	return ta.Compare(tb)
}

// updatedAt is when a revision was made: last_updated, else the issue
// timestamp, else zero -- which a last_updated that is no date is too.
func updatedAt(d *Document) time.Time {
	switch {
	case d.HasLastUpdated:
		return d.LastUpdated
	case d.HasTimestamp && !d.UnreadUpdate:
		return d.Timestamp
	}
	return time.Time{}
}

func revisionLabel(d *Document) string {
	s := "no version"
	if d.HasVersion {
		s = fmt.Sprintf("version %d", d.Version)
	}
	if t := updatedAt(d); !t.IsZero() {
		s += ", updated " + t.UTC().Format(time.RFC3339)
	}
	return s
}
