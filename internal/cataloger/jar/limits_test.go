package jar

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// endless is a pom.properties that never ends, and counts what was taken.
type endless struct{ n int64 }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '#'
	}
	e.n += int64(len(p))
	return len(p), nil
}

// The read is bounded by itself, whatever a size in front of it said: one
// byte past the limit is where it stops, and the budget is charged for it.
func TestScan_TheReadIsBounded(t *testing.T) {
	const at = "x/META-INF/maven/g/a/pom.properties"
	s, e := NewScan(), &endless{}
	if res := s.ReadUnpacked(e, at); len(res.Unidentified) != 1 || res.Unidentified[0].Reason != ReasonPomUnreadable {
		t.Errorf("a file without end = %+v, want one unreadable", res)
	}
	if e.n > 2*MaxPomBytes {
		t.Errorf("%d bytes taken, want the limit's %d and a buffer", e.n, MaxPomBytes)
	}
	if left := MaxPomScanBytes - s.PomsLeft(); left != MaxPomBytes+1 {
		t.Errorf("charged %d, want the %d read", left, MaxPomBytes+1)
	}
	// Spent to nothing, never below, and an empty file is still a file.
	s = &Scan{poms: 10}
	s.ReadUnpacked(io.LimitReader(&endless{}, 100), at)
	if s.PomsLeft() != 0 || s.PomLimit() != 0 {
		t.Errorf("left %d, limit %d; want 0, 0", s.PomsLeft(), s.PomLimit())
	}
	if res := s.ReadUnpacked(strings.NewReader(""), at); len(res.Unidentified) != 1 || res.Unidentified[0].Reason != ReasonPomIncomplete {
		t.Errorf("an empty file = %+v, want it incomplete", res)
	}
}

// One Scan's archives draw on one budget, and an archive read on its own
// starts from a full one.
func TestScan_ArchivesShareTheBudget(t *testing.T) {
	old := MaxPomScanBytes
	MaxPomScanBytes = 100
	t.Cleanup(func() { MaxPomScanBytes = old })
	name, body := "META-INF/maven/g/a/pom.properties", "groupId=g\nartifactId=a\nversion=1\n#"+strings.Repeat("x", 25)
	data := rawZip(t, rawEntry{name: name, body: []byte(body)})
	s := NewScan()
	if a, b := s.ReadStream(bytes.NewReader(data), "a.jar"), s.ReadStream(bytes.NewReader(data), "b.jar"); len(a.Packages) != 1 || len(b.Packages) != 0 || b.Unreadable != "" || b.Stats.SkippedNoVersion != 1 {
		t.Errorf("first %+v, second %+v; want one package, then one unidentified", a, b)
	}
	for range 2 {
		if r := ReadStream(bytes.NewReader(data), "c.jar"); len(r.Packages) != 1 {
			t.Errorf("read alone = %+v, want its package", r)
		}
	}
}
