//go:build windows

package cli

import (
	"io"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// waitReadable waits up to timeout for a console/pipe handle to become
// readable. This lets a lone ESC key decode without blocking on Windows just
// like the poll(2)-based Unix implementation.
func waitReadable(r io.Reader, timeout time.Duration) (bool, error) {
	f, ok := r.(*os.File)
	if !ok {
		return true, nil
	}
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 1
	}
	event, err := windows.WaitForSingleObject(windows.Handle(f.Fd()), ms)
	if err != nil {
		return false, err
	}
	if event == uint32(windows.WAIT_TIMEOUT) {
		return false, nil
	}
	return true, nil
}
