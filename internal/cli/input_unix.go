//go:build !windows

package cli

import (
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// waitReadable reports whether r has a byte available within timeout. For
// non-file readers (tests, in-memory streams) it assumes data is ready so reads
// stay immediate.
func waitReadable(r io.Reader, timeout time.Duration) (bool, error) {
	f, ok := r.(*os.File)
	if !ok {
		return true, nil
	}
	fd := int(f.Fd())
	for {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(timeout.Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		if n == 0 {
			return false, nil
		}
		return fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0, nil
	}
}
