package vex

import (
	"fmt"
	"time"
)

// docRole is what a document's revision makes of it in one ApplyAll.
type docRole int

const (
	roleApplied docRole = iota
	// roleSuperseded: a newer revision of the same document was given, so
	// this one's statements are not read.
	roleSuperseded
	// roleConflicting: another document claims the same @id, author and
	// revision with different content. Its statements still take part in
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
// all have one revision. Revisions are ordered by version when both carry
// one, else by last_updated (the issue timestamp when absent). Two
// documents of one group equal on both and identical in content are one
// document given twice; different in content, they conflict.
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
		top := []int{members[0]}
		for _, i := range members[1:] {
			switch c := compareRevision(docs[i], docs[top[0]]); {
			case c > 0:
				top = []int{i}
			case c == 0:
				top = append(top, i)
			}
		}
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
				warn(fmt.Sprintf("vex document %s and another document claim the same @id %s, author and revision (%s) with different content; none of their statements suppresses a finding",
					d.Path, d.ID, revisionLabel(d)))
			}
		}
	}
	return roles
}

// compareRevision orders two revisions of one document.
func compareRevision(a, b *Document) int {
	if a.HasVersion && b.HasVersion && a.Version != b.Version {
		if a.Version > b.Version {
			return 1
		}
		return -1
	}
	ta, tb := updatedAt(a), updatedAt(b)
	switch {
	case ta.After(tb):
		return 1
	case ta.Before(tb):
		return -1
	}
	return 0
}

// updatedAt is when a revision was made: last_updated, else the issue
// timestamp, else zero.
func updatedAt(d *Document) time.Time {
	if d.HasLastUpdated {
		return d.LastUpdated
	}
	if d.HasTimestamp {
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
