package source

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// zeros is a stream of zero bytes that counts what was read of it.
type zeros struct{ n int64 }

func (z *zeros) Read(p []byte) (int, error) {
	clear(p)
	z.n += int64(len(p))
	return len(p), nil
}

// An entry nobody wants is passed over by reading its bytes, and an entry
// can be as long as a layer inflates to: the deadline holds there as well
// (D112). An OCI layout's layers have nothing beneath the tar reader that
// looks at the context.
func TestFiles_TheDeadlineHoldsWhileAnEntryIsPassedOver(t *testing.T) {
	var head bytes.Buffer
	if err := tar.NewWriter(&head).WriteHeader(&tar.Header{Name: "opt/data", Mode: 0o644, Size: 1 << 62, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	img := &Image{Layers: []Layer{{DiffID: "sha256:big", Open: func() (io.ReadCloser, error) {
		return io.NopCloser(io.MultiReader(bytes.NewReader(head.Bytes()), &zeros{})), nil
	}}}}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	end := make(chan error, 1)
	go func() {
		_, err := img.Files(ctx, []string{"etc/os-release"})
		end <- err
	}()
	select {
	case err := <-end:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the deadline's", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("still reading 15 seconds past the deadline")
	}
}

// A reader with a buffer as large as the file is held to the context once a
// mebibyte, not once a buffer.
func TestCtxReader_AtMostOneMiBBetweenChecks(t *testing.T) {
	z := &zeros{}
	r := &ctxReader{ctx: context.Background(), r: z}
	if n, err := r.Read(make([]byte, 8<<20)); n != 1<<20 || err != nil || z.n != 1<<20 {
		t.Errorf("one read gave %d bytes (%v) and took %d, want 1 MiB of each", n, err, z.n)
	}
	if n, err := r.Read(make([]byte, 100)); n != 100 || err != nil {
		t.Errorf("a small read gave %d, %v", n, err)
	}
}
