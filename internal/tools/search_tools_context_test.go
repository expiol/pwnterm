package tools

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"
	"testing/fstest"
)

type cancelAfterOpenFS struct {
	fsys     fs.FS
	cancel   context.CancelFunc
	cancelAt int
	opens    int
}

func (f *cancelAfterOpenFS) Open(name string) (fs.File, error) {
	f.opens++
	if f.opens == f.cancelAt {
		f.cancel()
	}
	return f.fsys.Open(name)
}

func TestGlobWithContextStopsTraversalAfterCancellation(t *testing.T) {
	files := fstest.MapFS{}
	for i := 0; i < 100; i++ {
		files[fmt.Sprintf("dir-%03d/file.txt", i)] = &fstest.MapFile{Data: []byte("x")}
	}

	ctx, cancel := context.WithCancel(context.Background())
	fsys := &cancelAfterOpenFS{
		fsys:     files,
		cancel:   cancel,
		cancelAt: 3,
	}

	_, err := globWithContext(ctx, fsys, "**/SECURITY*")

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("glob error = %v, want context.Canceled", err)
	}
	if fsys.opens != fsys.cancelAt {
		t.Fatalf("underlying filesystem opened %d paths, want traversal to stop at %d", fsys.opens, fsys.cancelAt)
	}
}
