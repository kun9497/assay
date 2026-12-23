package source

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/klauspost/compress/zstd"
)

// MaxSpoolBytes is the most temporary disk one registry scan uses to hold
// compressed layers between passes (D186). A layer that does not fit in what
// is left of it is streamed from the registry on every pass, as every layer
// was before. A variable for the reason MaxFileBytes is one: a test lowers it.
var MaxSpoolBytes int64 = 2 << 30

// spoolTemp makes the file a layer is held in. A variable so a test can make
// it fail and can count what was made. The file it returns has no name
// anyone else can open and is gone when it is closed or the process ends,
// whichever way it ends (spool_unix.go, spool_windows.go).
var spoolTemp = unlinkedTemp

// layerSpool holds a registry image's compressed layers on disk for one scan
// (D186).
//
// A scan reads an image in several passes over every layer, and a registry
// layer's Open is a new blob request each time: 84 requests for a 14-layer
// image, 65 of that scan's 68 seconds. With the spool the first pass that
// opens a layer writes its compressed blob to a temporary file and every pass
// reads the file.
//
// What it does not change: nothing is extracted (the file is the blob as the
// registry sent it, so walk.go's reason for not writing to disk still holds),
// every pass still decompresses, drains to EOF and is held to the diff id
// (D123), and the one download is held to the manifest's digest and size by
// the library as each of the several were.
//
// It can only fall back, never fail a scan that would have run: a temporary
// file that cannot be made or written, or a layer past the budget, is read
// from the registry as before. A registry error is returned to the pass that
// met it and is not remembered, so the next pass asks again, as before.
//
// Not safe for concurrent use, like the Image it belongs to.
type layerSpool struct {
	// ctx is the scan's, the one the registry requests carry. A read of a
	// held blob is checked against it, so a pass over the file stops for an
	// expired --timeout where a pass over the response body did (D112).
	ctx   context.Context
	files []*os.File
	used  int64
	// off is set when the temporary directory refused a file or a write:
	// asking again for every remaining layer would fail the same way.
	off bool
}

// spoolOpen counts the temporary files held across every image in the
// process, for SpoolFilesOpen.
var spoolOpen atomic.Int64

// SpoolFilesOpen is how many temporary layer files are held right now. The
// files have no name to look for, so this is how a test of a caller sees
// that it released them.
func SpoolFilesOpen() int64 { return spoolOpen.Load() }

// close releases every file, which removes it.
func (s *layerSpool) close() {
	if s == nil {
		return
	}
	for _, f := range s.files {
		f.Close()
		spoolOpen.Add(-1)
	}
	s.files = nil
}

// spooledLayer is one registry layer read through the spool.
type spooledLayer struct {
	sp     *layerSpool
	remote v1.Layer
	// held is the temporary file the blob is in, once it is there, and size
	// how much of it is the blob.
	held *os.File
	size int64
}

// uncompressed is the layer's tar stream: from the file when the blob is
// held, from the registry when it could not be.
func (l *spooledLayer) uncompressed() (io.ReadCloser, error) {
	if l.held == nil && !l.sp.off {
		if err := l.fetch(); err != nil {
			return nil, err
		}
	}
	if l.held != nil {
		// A fresh reader over the same file for every pass: ReadAt does not
		// move a shared offset, so a pass that is still open is not disturbed.
		return decompressed(&ctxReader{ctx: l.sp.ctx, r: io.NewSectionReader(l.held, 0, l.size)})
	}
	return l.remote.Uncompressed()
}

// ctxReader fails a read once the context is done. One read gives at most
// ctxReadBytes, so whoever reads through it, however large its buffer, is
// held to the context at least that often.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > ctxReadBytes {
		p = p[:ctxReadBytes]
	}
	return c.r.Read(p)
}

// ctxReadBytes is the most one read through a ctxReader gives: at the
// slowest rate measured over an entry's bytes, a Java archive's hash at
// about 2.3 GiB a second, half a millisecond of work.
const ctxReadBytes = 1 << 20

var (
	gzipMagic = []byte{0x1f, 0x8b}
	zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

// decompressed is the tar stream of a layer blob: gzip, zstd or already a
// tar, told apart by the blob's first bytes and not by its media type, which
// is how the library reads the same blob off the registry. It reads nothing
// past those bytes before the caller does: the library's own file-backed
// layer hashes the whole blob and its whole expansion when it is built,
// outside any context, which the first version of this did (branch review).
func decompressed(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(r)
	// A blob shorter than the magic is not compressed; the error, if it was
	// one, comes back on the caller's first Read.
	magic, _ := br.Peek(len(zstdMagic))
	switch {
	case bytes.HasPrefix(magic, gzipMagic):
		return gzip.NewReader(br)
	case bytes.HasPrefix(magic, zstdMagic):
		d, err := zstd.NewReader(br)
		if err != nil {
			return nil, err
		}
		return d.IOReadCloser(), nil
	}
	return io.NopCloser(br), nil
}

// fetch writes the compressed blob to a temporary file. It returns an error
// only for what the registry did; anything the local disk did leaves held
// nil, and the caller streams.
func (l *spooledLayer) fetch() error {
	// The manifest's size, which costs no request. The library holds the
	// download to it, so a blob cannot grow past what was budgeted here.
	size, err := l.remote.Size()
	if err != nil || size < 0 || size > MaxSpoolBytes-l.sp.used {
		return nil
	}
	f, err := spoolTemp()
	if err != nil {
		l.sp.off = true
		return nil
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()

	rc, err := l.remote.Compressed()
	if err != nil {
		return err
	}
	defer rc.Close()
	// Not io.Copy: which side failed decides what happens next, and io.Copy
	// returns either side's error as one value.
	n, werr, rerr := copyTelling(f, rc)
	if rerr != nil {
		return rerr
	}
	if werr != nil {
		l.sp.off = true
		return nil
	}
	keep = true
	l.sp.files = append(l.sp.files, f)
	spoolOpen.Add(1)
	l.sp.used += n
	l.held, l.size = f, n
	return nil
}

// copyTelling copies src to dst and says which side stopped it.
func copyTelling(dst io.Writer, src io.Reader) (n int64, werr, rerr error) {
	buf := make([]byte, 64<<10)
	for {
		m, err := src.Read(buf)
		if m > 0 {
			w, e := dst.Write(buf[:m])
			n += int64(w)
			if e != nil {
				return n, e, nil
			}
			if w < m {
				return n, io.ErrShortWrite, nil
			}
		}
		if errors.Is(err, io.EOF) {
			return n, nil, nil
		}
		if err != nil {
			return n, nil, err
		}
	}
}
