//go:build windows

package cli

import "os"

// notifyResizeSignal is a no-op on Windows (no SIGWINCH); mouse/event polling
// still refreshes dimensions on interaction.
func notifyResizeSignal() (<-chan os.Signal, func()) {
	return nil, func() {}
}
