package jar

import (
	"errors"
	"fmt"

	"github.com/kun9497/assay/internal/source"
)

// A pom.properties is read whole and parsed in memory, wherever it stands:
// alone in an image, in an archive, or in an archive inside one. It was held
// to the limit of any file, 512 MiB, and parsing costs about twenty times
// what is read: 48 MiB of one took 0.9 GB (crosscheck of 2026-12-28, B9).
// One past either limit is counted not evaluated and named
// (ReasonPomUnreadable); everything beside it is read as before, because
// failing the scan for it would take the operating system's verdict with it.
//
// Variables so a test can lower them.
var (
	// MaxPomBytes is the most one pom.properties may hold. Maven writes
	// three coordinates and a comment or two, 100 to 200 bytes; a mebibyte
	// is thousands of times that, and costs about 20 MB while it is parsed.
	MaxPomBytes int64 = 1 << 20
	// MaxPomScanBytes is what one scan parses of them together. The limit on
	// one bounds the memory of a parse and not the number of parses, nor
	// what their names add up to in the inventory, and a mebibyte of
	// padding is a kilobyte in a layer. 64 MiB is over 300,000 files of the
	// ordinary size -- the largest images hold a few thousand -- and a few
	// seconds of parsing.
	MaxPomScanBytes int64 = 64 << 20
)

// Scan is what the archives and files of one scan are read under together:
// how much of MaxPomScanBytes is left. A scan that reads more than one makes
// one Scan and reads them all through it; the package's own functions make
// one for a single archive. It is not for use by two goroutines at once.
type Scan struct{ poms int64 }

// NewScan is a scan that has read nothing yet.
func NewScan() *Scan { return &Scan{poms: MaxPomScanBytes} }

// onePom is the most any one pom.properties may hold.
func onePom() int64 { return min(MaxPomBytes, source.MaxFileBytes) }

// pomLimit is the most the next pom.properties may hold: the limit on one,
// or what is left of the scan's where that is less.
func (s *Scan) pomLimit() int64 { return min(onePom(), s.poms) }

// PomRefused says why a pom.properties of size bytes is not read, naming the
// limit it is over, or "" when it may be. A caller that knows a file's size
// asks before it reads any of it; pending is the size of those it asked for
// and has not read yet. It gives the limit and not the size, which a file
// refused part way through its read does not say either.
func (s *Scan) PomRefused(size, pending int64) string {
	switch {
	case size > onePom():
		return fmt.Sprintf("it holds more than %d bytes, the limit on one pom.properties", onePom())
	case size > s.poms-pending:
		return fmt.Sprintf("it would take the pom.properties this scan reads past %d bytes, the limit on all of them together", MaxPomScanBytes)
	}
	return ""
}

// pomLimitError is a pom.properties refused for its size, as opposed to one
// that is damaged: the report tells the two apart by it.
type pomLimitError struct{ why string }

func (e *pomLimitError) Error() string { return e.why }

// limitDetail is what a pom.properties' failed read says of a limit, "" when
// none was the reason.
func limitDetail(err error) string {
	var le *pomLimitError
	if errors.As(err, &le) {
		return le.why
	}
	return ""
}

// overLimit is the refusal of an entry that holds size bytes or more.
func (p *parser) overLimit(name string, size int64, pom bool) error {
	if pom {
		return &pomLimitError{p.scan.PomRefused(size, 0)}
	}
	return fmt.Errorf("%s: decompressed size exceeds the %d byte cap", name, source.MaxFileBytes)
}

// charge takes a pom.properties about to be parsed from the scan's budget. One
// that was refused costs it nothing, whether a header gave its size away or
// it was read as far as its limit to learn it: were the second charged, a
// few dozen of them would leave the ordinary files after them unread.
func (s *Scan) charge(n int64) { s.poms -= n }
