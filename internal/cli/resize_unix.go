//go:build !windows

package cli

import (
	"os"
	"os/signal"
	"syscall"
)

// notifyResizeSignal subscribes to terminal resize notifications. The returned
// stop function releases the signal registration on TUI exit.
func notifyResizeSignal() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	return ch, func() { signal.Stop(ch) }
}
