package scancmd

import (
	"strings"
	"testing"
)

// A requirements.txt or a uv.lock below the walk's depth limit is named and
// counted like any other lockfile there. Until 2026-12-23 these two kinds
// were left out of the disclosure, on a comment that said they are read at no
// depth: a pinned Django one level past the limit gave no package, no line
// and exit 0 under the incompleteness gate, where the same file one level up
// was read. The second half is that control: at the limit the file is read.
func TestRun_ARequirementsOrUVLockPastTheDepthCapIsNamed(t *testing.T) {
	const uvLock = "version = 1\n\n[[package]]\nname = \"qa-depth\"\nversion = \"1.0.0\"\n"
	for name, body := range map[string]string{"requirements.txt": "qa-depth==1.0.0\n", "uv.lock": uvLock} {
		deep := "l1/l2/l3/l4/l5/l6/l7/" + name
		files := map[string]string{"package-lock.json": lodashLock("4.17.21"), deep: body}
		r := dirScopeRun(t, files, Options{FailOn: &bandHigh, FailOnIncomplete: true, FailOnIncompleteTarget: true})
		if r.code != 2 || r.doc.Summary.UnreadManifests != 1 || len(r.doc.Unread) != 1 || r.doc.Unread[0].Path != deep {
			t.Errorf("%s past the limit: exit=%d unreadManifests=%d unread=%+v; want 2, 1, the deep file\n%s",
				name, r.code, r.doc.Summary.UnreadManifests, r.doc.Unread, r.stderr)
		}
		if !strings.Contains(r.stderr, deep) || !strings.Contains(r.stderr, "depth limit") {
			t.Errorf("%s past the limit: stderr does not name the file and the limit:\n%s", name, r.stderr)
		}

		atLimit := "l1/l2/l3/l4/l5/l6/" + name
		files = map[string]string{"package-lock.json": lodashLock("4.17.21"), atLimit: body}
		// Read: its one package reaches the matcher. The fixture database
		// covers no PyPI package, so that package is what the gate counts
		// as not evaluated, and nothing is listed unread.
		r = dirScopeRun(t, files, Options{FailOn: &bandHigh, FailOnIncomplete: true})
		if len(r.doc.Unread) != 0 || strings.Contains(r.stderr, "depth limit") || !strings.Contains(r.stderr, "1 package(s) not evaluated") {
			t.Errorf("%s at the limit: unread=%+v; want none, and its package handed to the matcher\n%s", name, r.doc.Unread, r.stderr)
		}
	}
}
